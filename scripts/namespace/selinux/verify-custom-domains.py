#!/usr/bin/env python3
"""Qualify provisioned custom profiles on a disposable enforcing SELinux host.

Requires matching daemon/signer rules, a registered acme_backup_job_t descriptor,
labeled /srv/acme-backup/{source,archive,secret}, and the real root-TTY approver.
--policy-changes additionally reloads policy, commits a boolean change and
switches global enforcement; never run on a shared production host.
"""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import stat
import subprocess
from tempfile import TemporaryDirectory, mkdtemp
import time
import tomllib
import uuid

HERE = Path(__file__).resolve().parent
ARCHIVE = Path('/srv/acme-backup/archive/output')
SECRET = Path('/srv/acme-backup/secret/input')
SOURCE = Path('/srv/acme-backup/source/input')


def fixture_label(path, expected_type):
    label = os.getxattr(path, 'security.selinux').rstrip(b'\0').decode()
    if label.split(':')[2:3] != [expected_type]:
        raise AssertionError((path, label, expected_type))
    return label


def source_fixture(root=Path('/')):
    path = root / SOURCE.relative_to('/')
    if not stat.S_ISREG(path.lstat().st_mode):
        raise AssertionError(f'expected regular source file {path}')
    fixture_label(path, 'acme_backup_source_t')
    data = path.read_bytes()
    if not data:
        raise AssertionError(f'empty source fixture {path}')
    return data


def verify_archive(path, payload):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise AssertionError(f'expected regular archive file {path}')
    fixture_label(path, 'acme_backup_archive_t')
    if path.read_bytes() != payload:
        raise AssertionError(f'archive write did not reach {path} with the expected bytes')


def changed_registration(original):
    descriptor = tomllib.loads(original.decode())
    summary = 'Changed qualification declaration'
    descriptor['summary'] = summary + '.' if descriptor['summary'] == summary else summary
    # Registration descriptors are flat TOML tables of strings and a boolean.
    return ''.join(f'{key} = {json.dumps(value, ensure_ascii=False)}\n'
                   for key, value in descriptor.items())


@contextmanager
def preserve_registration(registration):
    private = Path(mkdtemp(prefix='.qualification-', dir=registration.parent))
    original = private / registration.name
    try:
        registration.rename(original)
        try:
            yield original
        finally:
            # Replace any disposable inode. An open writer on it must never
            # see the original registration after restoration.
            original.replace(registration)
    finally:
        if not original.exists():
            private.rmdir()


def expect_config_rejection(operation):
    unit = 'sigrund.service'
    subprocess.run(['systemctl', 'reset-failed', unit], capture_output=True)
    try:
        started = subprocess.run(['systemctl', 'start', unit], capture_output=True)
        status = subprocess.run(['systemctl', 'show', '-p', 'ExecMainCode', '-p', 'ExecMainStatus', unit],
                                capture_output=True, text=True, check=True).stdout
        properties = dict(line.split('=', 1) for line in status.splitlines())
        if (started.returncode == 0
                or properties.get('ExecMainCode') != str(os.CLD_EXITED)
                or properties.get('ExecMainStatus') != '78'):
            raise AssertionError(
                f'{operation}: expected configuration exit 78, got '
                f'systemctl status {started.returncode}, {status.strip()!r}, {started.stderr!r}'
            )
        return int(properties['ExecMainStatus'])
    finally:
        subprocess.run(['systemctl', 'stop', unit], check=True)


def verify_policy_change_exit(api, process, execution):
    _, stderr = process.communicate(timeout=10)
    # sigrun returns 128 + signal for a validated workload exit result.
    if process.returncode != 128 + signal.SIGKILL:
        raise AssertionError(f'requester did not report a SIGKILL result for {execution}: '
                             f'exit {process.returncode}, stderr {stderr!r}')
    rows = api.assert_execution(execution, namespace=False)
    exit_record = next(row for row in rows if row['event_type'] == 'EXEC_EXIT')
    assert exit_record['signal'] == signal.SIGKILL, exit_record


def stop_requester(process, name, *, podman):
    try:
        # Stop the launcher first so it cannot create the requester after
        # cleanup looks up its name. Waiting on the launcher needs no pipe EOF.
        if process.poll() is None:
            process.kill()
        process.wait(timeout=10)
    finally:
        if podman:
            subprocess.run(['podman', 'rm', '--force', '--ignore', name], check=True, timeout=30)
        else:
            unit = name + '.service'
            stopped = subprocess.run(['systemctl', 'stop', unit], capture_output=True, text=True, timeout=30)
            if stopped.returncode:
                state = subprocess.run(['systemctl', 'show', '-p', 'LoadState', '--value', unit],
                                       capture_output=True, text=True, timeout=10)
                if state.stdout.strip() != 'not-found':
                    raise RuntimeError(f'failed to stop {unit}: {stopped.stderr.strip()}')


def review_matches_client(api, approver, execution, client_pid, target):
    client = os.pidfd_open(client_pid)
    try:
        peer_pid = approver.requester_pid(execution)
        if target == 'self':
            # The self connector makes the socket connection on behalf of sigrun.
            peer = os.pidfd_open(peer_pid)
            try:
                matches = api.process_parent(peer) == client_pid
            finally:
                os.close(peer)
        else:
            matches = peer_pid == client_pid
        return matches and not select.select([client], [], [], 0)[0]
    finally:
        os.close(client)


def registration_digest(domain):
    # The descriptor has fixed ASCII keys and only string and boolean values.
    # Compact sorted UTF-8 JSON matches RegisteredDomain::sha256.
    canonical = json.dumps(domain, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(canonical).hexdigest()


def verify_execution_audit(api, execution, scope, profile):
    domain = profile['custom_domain']
    expected_registration = registration_digest(domain)
    rows = api.assert_execution(execution, namespace=False)
    ready = next(row for row in rows if row['event_type'] == 'EXEC_READY_TO_EXEC')
    facts = ready['execution_observed']
    if scope == 'host':
        observed = facts['selinux_context']
        audited = facts
    else:
        observed = facts['ambient_lsm']['context']
        audited = facts['custom_domain']
        if audited['context'] != domain['context']:
            raise AssertionError(f'audited custom_domain context differs from selected registration: {ready}')
    if observed != domain['context']:
        raise AssertionError(f'observed SELinux context differs from selected registration: {ready}')
    if audited['registration_sha256'] != expected_registration:
        raise AssertionError(f'audited registration_sha256 differs from selected registration: {ready}')
    if audited['policy_sha256'] != domain['policy_sha256']:
        raise AssertionError(f'audited policy_sha256 differs from selected registration: {ready}')
    return ready, observed


def approve_expected(api, approver, process, client_pid, owner, target, profile, program, payload=None,
                     *, profile_digest):
    review = approver.capture_review(process, timeout=60)
    fields = {}
    for line in review.splitlines():
        field, separator, value = line.partition(' = ')
        if separator:
            if field in fields:
                raise AssertionError(f'duplicate approval field {field}')
            fields[field] = value
    domain = profile['custom_domain']
    domain_prefix = 'verified_process["custom_domain"]["descriptor"]' if target == 'self' else None
    expected = {
        'csr["requester_uid"]': owner.pw_uid,
        'csr["requester_gid"]': owner.pw_gid,
        'csr["intent"]["target"]["kind"]': target,
        'csr["intent"]["security_profile"]': profile['profile_id'],
        'csr["security_constraints"]["profile_sha256"]': profile_digest,
        'csr["execution_context"]["target_uid"]': 0,
        'csr["execution_context"]["target_gid"]': 0,
        'csr["execution_context"]["supplementary_gids"]': [],
        'csr["execution_context"]["capabilities"]': [],
        'csr["command"]["cwd"]': '/',
        'csr["command"]["executable_path"]': program[0],
        'csr["command"]["stdin_policy"]': 'null' if payload is None else 'sha256',
        'csr["command"]["stdin_sha256"]': None if payload is None else hashlib.sha256(payload).hexdigest(),
        f'{domain_prefix}["context"]' if domain_prefix else 'custom_domain_context': domain['context'],
        f'{domain_prefix}["policy_sha256"]' if domain_prefix else 'custom_domain_policy_sha256': domain['policy_sha256'],
    }
    for name, value in expected.items():
        if fields.get(name) != json.dumps(value):
            raise AssertionError(f'approval field {name} differs from the expected request')
    digest = registration_digest(domain)
    if target == 'self':
        digest_field = 'verified_process["custom_domain"]["registration_sha256"]'
        rendered_digest = json.dumps(digest)
    else:
        digest_field = 'custom_domain_registration_sha256'
        rendered_digest = digest
    if fields.get(digest_field) != rendered_digest:
        raise AssertionError(f'approval field {digest_field} differs from the selected registration')
    argv = {name: value for name, value in fields.items() if name.startswith('csr["command"]["argv"]')}
    if argv != {f'csr["command"]["argv"][{i}]': json.dumps(arg) for i, arg in enumerate(program)}:
        raise AssertionError('approval argv differs from the expected request')
    if not review_matches_client(api, approver, json.loads(fields['exec_id']), client_pid, target):
        raise AssertionError('pending approval belongs to a different requester process')
    if process.poll() is not None:
        raise AssertionError('request ended before approval')
    approver.approve()
    return review


def secret_fixture(root=Path('/')):
    path = root / SECRET.relative_to('/')
    # World-readable/searchable, with no ACL on the path that can override
    # those mode bits for the job's mapped identity.
    for directory in path.parents:
        mode = (directory.stat() if directory == root else directory.lstat()).st_mode
        assert stat.S_ISDIR(mode) and mode & 0o111 == 0o111, directory
        assert 'system.posix_acl_access' not in os.listxattr(directory), directory
        if directory == root:
            break
    mode = path.lstat().st_mode
    assert stat.S_ISREG(mode) and mode & 0o444 == 0o444, path
    assert 'system.posix_acl_access' not in os.listxattr(path), path
    targets = {}
    for expected_path, kind, permissions in [(SECRET, 'file', {'open', 'read'}),
                                             (SECRET.parent, 'dir', {'search'})]:
        entry = root / expected_path.relative_to('/')
        label = fixture_label(entry, 'acme_backup_secret_t')
        targets[kind] = (expected_path, entry.stat().st_ino, label, permissions)
    return targets


def secret_avc(pid, context, targets, since_ms):
    result = subprocess.run(['ausearch', '--input-logs', '--start', 'recent', '--message', 'AVC',
                             '--pid', str(pid), '--raw'], capture_output=True, text=True,
                            timeout=10)
    if result.returncode == 1:
        return None
    result.check_returncode()
    for line in result.stdout.splitlines():
        denial = re.match(r'(?:node=\S+ )?type=AVC msg=audit\((\d+)\.(\d{3}):\d+\):'
                          r' avc:\s+denied\s+\{([^}]+)\}', line)
        if not denial or int(denial[1]) * 1000 + int(denial[2]) < since_ms:
            continue
        fields = dict(re.findall(r'\b(\w+)=("[^"]*"|\S+)', line[denial.end():]))
        target = targets.get(fields.get('tclass'))
        if target is None:
            continue
        path, inode, label, permissions = target
        matches_location = (fields.get('path') == f'"{path}"'
                            or fields.get('name') == f'"{path.name}"')
        # A sealed executable can report the memfd name as comm.
        if (fields.get('pid') == str(pid)
                and fields.get('scontext') == context and fields.get('permissive') == '0'
                and fields.get('tcontext') == label and fields.get('ino') == str(inode)
                and matches_location and permissions.intersection(denial[3].split())):
            return line
    return None


def select_profile(config, scope, domain_id, profile_id):
    candidates = [profile for profile in config.get(scope + '_profiles', [])
                  if profile.get('custom_domain', {}).get('id') == domain_id]
    if profile_id is not None:
        candidates = [profile for profile in candidates if profile['profile_id'] == profile_id]
    if not candidates:
        requested = f' {profile_id!r}' if profile_id is not None else ''
        raise ValueError(f'no {scope} profile{requested} uses registration {domain_id!r}')
    if len(candidates) != 1:
        ids = ', '.join(profile['profile_id'] for profile in candidates)
        raise ValueError(f'multiple {scope} profiles use registration {domain_id!r}. '
                         f'Select one with --{scope}-profile from {ids}')
    return candidates[0]


def export_profile_digests(config_text, profiles):
    # Resolve both digests from the same config bytes used for profile selection.
    with TemporaryDirectory(prefix='sigrund-qualification-') as directory:
        snapshot = Path(directory) / 'config.toml'
        snapshot.write_text(config_text, encoding='utf-8')
        digests = {}
        for scope, profile in profiles.items():
            output = subprocess.check_output([
                '/usr/bin/sigrundctl', 'profile', 'export', profile['profile_id'],
                '--target', scope, '--config', str(snapshot),
            ])
            digests[scope] = json.loads(output)['profile']['profile_sha256']
        return digests


def podman_requester(owner, name, image, command):
    executable, *arguments = command
    # The inspected container PID must be the sigrun process that forks the connector.
    return ['podman', 'run', '--rm', '-i', '--pull=never', '--network=none', '--name=' + name,
            '--entrypoint=' + executable, '--init=false',
            '--user=' + str(owner.pw_uid) + ':' + str(owner.pw_gid),
            '--security-opt=label=type:spc_t', '--security-opt=label=level:s0', '--security-opt=seccomp=unconfined',
            '-v', '/run/sigrund:/run/sigrund:ro', '-v', '/sys/fs/selinux:/sys/fs/selinux:rw',
            '-v', '/srv/acme-backup:/srv/acme-backup:rw', image, *arguments]


def main():
    if not __debug__:
        raise SystemExit('SELinux qualification requires assertions enabled; disable Python optimization')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--identity', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--owner', default='lab')
    parser.add_argument('--domain-id', default='acme-backup', help='Registration ID (default: %(default)s)')
    parser.add_argument('--host-profile', help='Host profile ID when the registration has multiple host profiles')
    parser.add_argument('--namespace-profile', help='Namespace profile ID when multiple namespace profiles match')
    parser.add_argument('--policy-changes', action='store_true')
    parser.add_argument('--registration-checks', action='store_true')
    parser.add_argument('--podman-image', help='Run namespace cases in this local rootful image')
    args = parser.parse_args()
    assert os.geteuid() == 0
    assert subprocess.check_output(['getenforce'], text=True).strip() == 'Enforcing'
    config_text = Path('/etc/sigrund/config.toml').read_text(encoding='utf-8')
    config = tomllib.loads(config_text)
    try:
        profiles = {
            'host': select_profile(config, 'host', args.domain_id, args.host_profile),
            'namespace': select_profile(config, 'namespace', args.domain_id, args.namespace_profile),
        }
    except ValueError as error:
        parser.error(str(error))
    profile_digests = export_profile_digests(config_text, profiles)
    args.artifacts.mkdir(mode=0o700)
    spec = importlib.util.spec_from_file_location('installed', HERE / 'verify-installed.py')
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    owner = pwd.getpwnam(args.owner)
    result = {'passed': False, 'kernel': os.uname().release, 'domain_id': args.domain_id,
              'profiles': {scope: profile['profile_id'] for scope, profile in profiles.items()},
              'profile_sha256': profile_digests, 'cases': []}

    def systemd_client_pid(unit):
        return api.wait_for(
            lambda: int(subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value',
                                                  unit + '.service'], text=True).strip() or '0'),
            'requester input handoff',
        )

    def execute(scope, operation, program, expected, payload=None):
        profile = profiles[scope]
        podman = scope == 'namespace' and args.podman_image
        context = profile['custom_domain']['context']
        targets = secret_fixture() if operation == 'denied' else None
        source = source_fixture() if operation == 'read' else None
        target = 'host' if scope == 'host' else 'self'
        command = ['/usr/bin/sigrun', '--target', target,
                   '--security-profile', profile['profile_id'], '--target-uid', '0', '--target-gid', '0', '--cwd', '/']
        if payload is not None:
            command += ['--stdin', 'sha256']
        command += ['--', *program]
        approver = api.Approver(args.identity)
        requester_name = f'sigrund-custom-domain-client-{uuid.uuid4().hex}'
        if podman:
            invocation = podman_requester(owner, requester_name, args.podman_image, command)
        else:
            invocation = api.requester(args.owner, requester_name, command)
        process = None
        try:
            process = subprocess.Popen(invocation,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            # Keep the pipe live until systemd-run has transferred it. Closing
            # before transient-unit creation can lose finite input on Fedora.
            if podman:
                pid = api.wait_for(
                    lambda: int(subprocess.run(['podman', 'inspect', '--format={{.State.Pid}}',
                                                requester_name], capture_output=True,
                                               text=True).stdout.strip() or '0'),
                    'container requester input handoff',
                )
                if targets or source is not None:
                    root = Path(f'/proc/{pid}/root')
                    if targets:
                        assert (root / SECRET.relative_to('/')).samefile(SECRET), 'secret bind mount differs'
                        assert secret_fixture(root) == targets, 'container secret fixture differs'
                    if source is not None:
                        if not (root / SOURCE.relative_to('/')).samefile(SOURCE) or source_fixture(root) != source:
                            raise AssertionError('container source fixture differs from host')
            else:
                pid = systemd_client_pid(requester_name)
            process.stdin.write(payload or b'')
            process.stdin.flush()
            process.stdin.close()
            process.stdin = None
            since_ms = time.time_ns() // 1_000_000
            review = approve_expected(api, approver, process, pid, owner, target, profile, program, payload,
                                      profile_digest=profile_digests[scope])
            stdout, stderr = process.communicate(timeout=30)
            case = dict(scope=scope, operation=operation, returncode=process.returncode,
                        stdout=stdout.decode(errors='replace'), stderr=stderr.decode(errors='replace'))
            result['cases'].append(case)
            assert process.returncode == expected, case
            if source is not None and stdout != source:
                raise AssertionError(f'backup read returned different bytes for {scope}')
            execution = api.execution_id(review)
            ready, observed = verify_execution_audit(api, execution, scope, profile)
            pid = ready['child_pid']
            case.update(exec_id=execution, child_pid=pid, observed_context=observed)
            if targets:
                case['selinux_denial'] = api.wait_for(lambda: secret_avc(pid, context, targets, since_ms),
                                                     'enforcing SELinux AVC for the secret fixture')
            if payload is not None:
                assert stdout == payload, case
                verify_archive(ARCHIVE, payload)
            case['passed'] = True
        except BaseException:
            if process is not None:
                stop_requester(process, requester_name, podman=podman)
            raise
        finally:
            try:
                (args.artifacts / (scope + '-' + operation + '-approval.log')).write_bytes(approver.transcript)
            finally:
                approver.close()

    try:
        for scope in ['host', 'namespace']:
            execute(scope, 'read', ['/usr/bin/cat', str(SOURCE)], 0)
            execute(scope, 'denied', ['/usr/bin/cat', str(SECRET)], 1)
            payload = f'{scope} archive payload {uuid.uuid4().hex}\n'.encode()
            execute(scope, 'finite-input', ['/usr/bin/tee', str(ARCHIVE)], 0, payload)
        if args.registration_checks:
            registration = Path('/etc/sigrund/selinux-domains.d') / (args.domain_id + '.toml')
            def reject_start(name):
                status = expect_config_rejection(name)
                result['cases'].append(dict(operation=name, passed=True, daemon_exit_status=status))
            subprocess.run(['systemctl', 'stop', 'sigrund'], check=True)
            try:
                with preserve_registration(registration) as original:
                    reject_start('missing-registration')
                    registration.write_bytes(original.read_bytes())
                    registration.chmod(0o666)
                    reject_start('unsafe-registration-permissions')
                    registration.unlink()
                    changed = changed_registration(original.read_bytes())
                    fd = os.open(registration, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, 'w', encoding='utf-8') as fixture:
                        fixture.write(changed)
                    subprocess.run(['restorecon', str(registration)], check=True)
                    reject_start('changed-registration')
            finally:
                subprocess.run(['systemctl', 'reset-failed', 'sigrund'], capture_output=True)
                subprocess.run(['systemctl', 'start', 'sigrund'], check=True)
        if args.policy_changes:
            profile = profiles['host']
            boolean = 'httpd_can_network_connect'
            before = subprocess.check_output(['getsebool', boolean], text=True).strip().endswith('on')

            def verify_policy_change(change):
                subprocess.run(['systemctl', 'reset-failed', 'sigrund'], capture_output=True)
                subprocess.run(['systemctl', 'restart', 'sigrund'], check=True)
                with ExitStack() as cleanup:
                    cleanup.callback(subprocess.run, ['systemctl', 'stop', 'sigrund'], check=True)
                    approver = api.Approver(args.identity)
                    cleanup.callback(approver.close)
                    program = ['/usr/bin/sleep', '300']
                    command = ['/usr/bin/sigrun', '--target', 'host', '--security-profile', profile['profile_id'],
                               '--target-uid', '0', '--target-gid', '0', '--cwd', '/', '--', *program]
                    unit = f'sigrund-custom-domain-client-{uuid.uuid4().hex}'
                    # Allow time for approval, the policy command and the exit
                    # result before systemd can time out the requester.
                    invocation = api.requester(args.owner, unit, command, runtime_max_sec=300)
                    process = subprocess.Popen(invocation, stdin=subprocess.PIPE,
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    cleanup.callback(stop_requester, process, unit, podman=False)
                    pid = systemd_client_pid(unit)
                    review = approve_expected(api, approver, process, pid, owner, 'host', profile, program,
                                              profile_digest=profile_digests['host'])
                    process.stdin.close()
                    process.stdin = None
                    execution = api.execution_id(review)
                    api.wait_for(lambda: any(r['event_type'] == 'EXEC_READY_TO_EXEC' for r in api.audit(execution)), 'custom workload execution')
                    assert process.poll() is None, 'requester ended before the policy change'
                    policy_command = {
                        'boolean': ['setsebool', boolean, 'off' if before else 'on'],
                        'reload': ['semodule', '-B'],
                        'enforcement': ['setenforce', '0'],
                    }[change]
                    if change == 'enforcement':
                        cleanup.callback(subprocess.run, ['setenforce', '1'], check=True)
                    elif change == 'boolean':
                        restore = ['setsebool', boolean, 'on' if before else 'off']
                        cleanup.callback(subprocess.run, restore, check=True)
                    subprocess.run(policy_command, check=True, timeout=120)
                    verify_policy_change_exit(api, process, execution)
                    result['cases'].append(dict(operation=change, passed=True))
                    if change == 'boolean':
                        subprocess.run(['systemctl', 'stop', 'sigrund'], check=True)
                        status = expect_config_rejection('stale-policy-restart')
                        result['cases'].append(dict(operation='stale-policy-restart', passed=True,
                                                    daemon_exit_status=status))

            try:
                for change in ['boolean', 'reload', 'enforcement']:
                    verify_policy_change(change)
            finally:
                subprocess.run(['systemctl', 'reset-failed', 'sigrund'], capture_output=True)
                subprocess.run(['systemctl', 'restart', 'sigrund'], check=True)
            result['cases'].append(dict(operation='restored-policy-restart', passed=True))
        result['passed'] = True
    finally:
        (args.artifacts / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
