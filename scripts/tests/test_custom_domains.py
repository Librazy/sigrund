"""Custom-domain qualification checks the request, fixtures and enforcing AVC."""
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

RUNNER_PATH = Path(__file__).resolve().parents[1] / 'namespace/selinux/verify-custom-domains.py'
RUNNER = runpy.run_path(str(RUNNER_PATH))
CONTEXT = 'system_u:system_r:acme_backup_job_t:s0'
LABEL = 'unconfined_u:object_r:acme_backup_secret_t:s0'
SECRET = RUNNER['SECRET']


class QualificationStartupTests(unittest.TestCase):
    def test_rejects_python_optimization_at_startup(self):
        result = subprocess.run([sys.executable, '-O', str(RUNNER_PATH), '--help'],
                                capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('qualification requires assertions enabled', result.stderr)


class ProfileSelectionTests(unittest.TestCase):
    def test_selects_the_same_registration_in_both_scopes(self):
        select_profile = RUNNER['select_profile']
        for scope in ['host', 'namespace']:
            with self.subTest(scope=scope):
                backup = {'profile_id': f'{scope}-backup', 'custom_domain': {'id': 'acme-backup'}}
                unrelated = {'profile_id': f'{scope}-other', 'custom_domain': {'id': 'other'}}
                config = {f'{scope}_profiles': [unrelated, {'profile_id': 'built-in'}, backup]}
                self.assertEqual(select_profile(config, scope, 'acme-backup', None), backup)
                with self.assertRaisesRegex(ValueError, 'no .* profile.*uses registration'):
                    select_profile(config, scope, 'acme-backup', unrelated['profile_id'])
                with self.assertRaisesRegex(ValueError, 'no .* profile.*uses registration'):
                    select_profile(config, scope, 'missing', None)

    def test_requires_a_profile_id_to_disambiguate_a_scope(self):
        select_profile = RUNNER['select_profile']
        profiles = [{'profile_id': profile_id, 'custom_domain': {'id': 'acme-backup'}}
                    for profile_id in ['host-first', 'host-second']]
        config = {'host_profiles': profiles}
        with self.assertRaisesRegex(ValueError, 'Select one with --host-profile'):
            select_profile(config, 'host', 'acme-backup', None)
        self.assertEqual(select_profile(config, 'host', 'acme-backup', 'host-second'), profiles[1])


class ArchiveFixtureTests(unittest.TestCase):
    def test_requires_the_current_payload_and_archive_label(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'output'
            path.write_bytes(b'previous target payload\n')
            payload = b'current target payload\n'
            with patch('os.getxattr', return_value=b'unconfined_u:object_r:acme_backup_archive_t:s0'):
                with self.assertRaisesRegex(AssertionError, 'expected bytes'):
                    RUNNER['verify_archive'](path, payload)
                path.write_bytes(payload)
                RUNNER['verify_archive'](path, payload)
            with patch('os.getxattr', return_value=LABEL.encode()):
                with self.assertRaises(AssertionError):
                    RUNNER['verify_archive'](path, payload)


class RegistrationFixtureTests(unittest.TestCase):
    def test_restores_original_inode_while_a_disposable_writer_is_still_open(self):
        with TemporaryDirectory() as directory:
            registry = Path(directory)
            registration = registry / 'example.toml'
            registration.write_bytes(b'original')
            registration.chmod(0o640)
            inode = registration.stat().st_ino
            disposable = registry / 'disposable'
            with disposable.open('wb') as writer:
                disposable.chmod(0o666)
                with self.assertRaisesRegex(RuntimeError, 'simulated qualification failure'):
                    with RUNNER['preserve_registration'](registration) as original:
                        self.assertFalse(registration.exists())
                        self.assertEqual(original.stat().st_ino, inode)
                        self.assertEqual(original.parent.stat().st_mode & 0o777, 0o700)
                        disposable.replace(registration)
                        raise RuntimeError('simulated qualification failure')
                writer.write(b'disposable')
                writer.flush()
                self.assertEqual(registration.read_bytes(), b'original')
                self.assertEqual(registration.stat().st_ino, inode)
                self.assertEqual(registration.stat().st_mode & 0o777, 0o640)
                self.assertEqual(list(registry.iterdir()), [registration])

    def test_changes_only_the_summary_in_an_escaped_descriptor(self):
        source = (Path(__file__).resolve().parents[2] / 'config/selinux-domain.toml.example').read_text()
        source = source.replace('REPLACE_WITH_CURRENT_POLICY_FINGERPRINT', 'a' * 64)
        original = '\n'.join(r'summary = "\u0041 \"quoted\" declaration"' if line.startswith('summary = ')
                             else line for line in source.splitlines())
        before = tomllib.loads(original)
        self.assertNotIn(before['summary'], original)
        after = tomllib.loads(RUNNER['changed_registration'](original.encode()))
        self.assertNotEqual(after.pop('summary'), before.pop('summary'))
        self.assertEqual(after, before)


class StartupRejectionTests(unittest.TestCase):
    def test_requires_normal_configuration_exit_before_stopping_unit(self):
        for start_status, main_code, main_status, accepted in [
            (1, os.CLD_EXITED, 78, True),
            (0, os.CLD_EXITED, 78, False),
            (1, os.CLD_EXITED, 101, False),
            (1, os.CLD_DUMPED, 11, False),
            (1, 0, 0, False),
        ]:
            status = f'ExecMainCode={main_code}\nExecMainStatus={main_status}\n'
            responses = [
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], start_status),
                subprocess.CompletedProcess([], 0, stdout=status),
                subprocess.CompletedProcess([], 0),
            ]
            with self.subTest(start_status=start_status, status=status), patch('subprocess.run', side_effect=responses) as run:
                if accepted:
                    self.assertEqual(RUNNER['expect_config_rejection']('test-startup'), 78)
                else:
                    with self.assertRaisesRegex(AssertionError, 'expected configuration exit 78'):
                        RUNNER['expect_config_rejection']('test-startup')
                self.assertEqual([call.args[0][1] for call in run.call_args_list],
                                 ['reset-failed', 'start', 'show', 'stop'])


class PolicyChangeTests(unittest.TestCase):
    def test_requires_both_requester_result_and_audited_sigkill(self):
        killed = 128 + signal.SIGKILL
        for requester_exit, workload_signal, accepted in [
            (killed, signal.SIGKILL, True),
            (1, signal.SIGKILL, False),  # systemd service timeout
            (-signal.SIGKILL, signal.SIGKILL, False),  # launcher killed
            (254, signal.SIGKILL, False),  # daemon disconnected without sending a result
            (killed, signal.SIGTERM, False),
        ]:
            with self.subTest(requester_exit=requester_exit, workload_signal=workload_signal):
                process = Mock(returncode=requester_exit)
                process.communicate.return_value = (b'', b'')
                api = SimpleNamespace(assert_execution=Mock(return_value=[
                    {'event_type': 'EXEC_EXIT', 'signal': workload_signal},
                ]))
                verify = RUNNER['verify_policy_change_exit']
                if accepted:
                    verify(api, process, 'test-execution')
                else:
                    with self.assertRaises(AssertionError):
                        verify(api, process, 'test-execution')
                process.communicate.assert_called_once_with(timeout=10)


class PodmanRequesterTests(unittest.TestCase):
    def test_launches_sigrun_as_the_container_init_process(self):
        owner = SimpleNamespace(pw_uid=1000, pw_gid=1001)
        image = 'local-qualification-image'
        arguments = ['--target', 'self', '--', '/usr/bin/cat', str(RUNNER['SOURCE'])]
        invocation = RUNNER['podman_requester'](owner, 'requester-test', image, ['/usr/bin/sigrun', *arguments])
        image_index = invocation.index(image)
        self.assertIn('--entrypoint=/usr/bin/sigrun', invocation[:image_index])
        self.assertIn('--init=false', invocation[:image_index])
        self.assertEqual(invocation[image_index + 1:], arguments)


class RequesterCleanupTests(unittest.TestCase):
    def test_cleans_up_the_named_requester_even_if_the_launcher_already_exited(self):
        name = 'custom-domain-requester-test'
        for podman, command in [
            (False, ['systemctl', 'stop', name + '.service']),
            (True, ['podman', 'rm', '--force', '--ignore', name]),
        ]:
            for launcher_exit in [None, 1]:
                with self.subTest(podman=podman, launcher_exit=launcher_exit):
                    process = Mock()
                    process.poll.return_value = launcher_exit

                    def stop(args, **kwargs):
                        self.assertEqual(args, command)
                        process.wait.assert_called_once_with(timeout=10)
                        return subprocess.CompletedProcess(args, 0)

                    with patch('subprocess.run', side_effect=stop) as run:
                        RUNNER['stop_requester'](process, name, podman=podman)
                    run.assert_called_once()
                    self.assertEqual(process.kill.call_count, int(launcher_exit is None))

    def test_only_a_missing_systemd_unit_can_ignore_a_failed_stop(self):
        for load_state in ['not-found', 'loaded', '']:
            with self.subTest(load_state=load_state):
                process = Mock()
                stop = subprocess.CompletedProcess([], 5, stderr='stop failed')
                show = subprocess.CompletedProcess([], 0, stdout=load_state)
                with patch('subprocess.run', side_effect=[stop, show]):
                    if load_state == 'not-found':
                        RUNNER['stop_requester'](process, 'requester-test', podman=False)
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'failed to stop requester-test'):
                            RUNNER['stop_requester'](process, 'requester-test', podman=False)


class SecretAvcTests(unittest.TestCase):
    def lookup(self, line):
        targets = {'file': (SECRET, 35132, LABEL, {'open', 'read'})}
        with patch('subprocess.run', return_value=subprocess.CompletedProcess([], 0, stdout=line)):
            return RUNNER['secret_avc'](42, CONTEXT, targets, 1700000000123)

    def record(self, location):
        return ('type=AVC msg=audit(1700000000.123:99): avc:  denied  { open } for'
                f'  pid=42 comm="memfd:sigrun-ex" {location} dev="sda3" ino=35132'
                f' scontext={CONTEXT} tcontext={LABEL} tclass=file permissive=0')

    def test_accepts_exact_path_or_basename(self):
        for location in [f'path="{SECRET}"', 'name="input"']:
            with self.subTest(location=location):
                line = self.record(location)
                self.assertEqual(self.lookup(line), line)

    def test_rejects_wrong_path_or_unrelated_denial(self):
        line = self.record(f'path="{SECRET}"')
        for before, after in [
            (str(SECRET), '/different/secret/input'),
            ('ino=35132', 'ino=35133'),
            ('pid=42', 'pid=43'),
            (CONTEXT, 'system_u:system_r:other_t:s0'),
            (LABEL, 'unconfined_u:object_r:other_secret_t:s0'),
            ('permissive=0', 'permissive=1'),
            ('{ open }', '{ write }'),
            ('.123:', '.122:'),
        ]:
            with self.subTest(field=before):
                self.assertIsNone(self.lookup(line.replace(before, after)))


class QualificationRequestTests(unittest.TestCase):
    # Canonical digest from sigrundctl profile export for the descriptor below.
    registration_digest = '6a38c63b3448706d3cbff869d27fb65c1f3ae0c83481cb20b113d6d1557b162c'
    profile_digest = 'c' * 64
    profile_digest_field = 'csr["security_constraints"]["profile_sha256"]'

    def setUp(self):
        self.program = ['/usr/bin/cat', str(RUNNER['SOURCE'])]
        self.owner = SimpleNamespace(pw_uid=1000, pw_gid=1001)
        self.profile = {'profile_id': 'host-acme-backup-v1', 'custom_domain': {
            'schema': 'sigrund.selinux-domain.v1', 'id': 'acme-backup', 'context': CONTEXT,
            'summary': 'Read café and write the "archive"', 'enforcing': True,
            'policy_change': 'detect_and_terminate', 'policy_sha256': 'a' * 64,
        }}
        self.process = Mock()
        self.process.poll.return_value = None
        self.client_pid = os.getpid()
        self.approver = Mock()
        self.execution = '0192d8f4-0000-7000-8000-000000000003'
        self.approver.requester_pid.return_value = self.client_pid
        self.fields = {
            'exec_id': self.execution,
            'csr["requester_uid"]': 1000,
            'csr["requester_gid"]': 1001,
            'csr["intent"]["target"]["kind"]': 'host',
            'csr["intent"]["security_profile"]': 'host-acme-backup-v1',
            self.profile_digest_field: self.profile_digest,
            'csr["execution_context"]["target_uid"]': 0,
            'csr["execution_context"]["target_gid"]': 0,
            'csr["execution_context"]["supplementary_gids"]': [],
            'csr["execution_context"]["capabilities"]': [],
            'csr["command"]["cwd"]': '/',
            'csr["command"]["executable_path"]': '/usr/bin/cat',
            'csr["command"]["stdin_policy"]': 'null',
            'csr["command"]["stdin_sha256"]': None,
            'csr["command"]["argv"][0]': '/usr/bin/cat',
            'csr["command"]["argv"][1]': str(RUNNER['SOURCE']),
            'custom_domain_context': CONTEXT,
            'custom_domain_policy_sha256': 'a' * 64,
            'custom_domain_registration_sha256': self.registration_digest,
        }

    def check_review(self, target='host', api=None):
        digest_field = 'custom_domain_registration_sha256'
        review = ''.join(f'{name} = {value if name == digest_field else json.dumps(value)}\r\n'
                         for name, value in self.fields.items())
        self.approver.capture_review.return_value = review
        return RUNNER['approve_expected'](api, self.approver, self.process, self.client_pid, self.owner, target,
                                          self.profile, self.program, profile_digest=self.profile_digest)

    def test_rejects_stale_digests_in_host_and_namespace_reviews(self):
        old_digest = 'b' * 64
        host_digest_field = 'custom_domain_registration_sha256'
        for field, digest_name in [(host_digest_field, 'registration_sha256'),
                                   (self.profile_digest_field, 'profile_sha256')]:
            with self.subTest(target='host', field=field), patch.dict(self.fields, {field: old_digest}):
                with self.assertRaisesRegex(AssertionError, digest_name):
                    self.check_review()
                self.approver.approve.assert_not_called()
        self.check_review()
        self.approver.approve.assert_called_once_with()
        self.approver.approve.reset_mock()

        prefix = 'verified_process["custom_domain"]'
        self.fields['csr["intent"]["target"]["kind"]'] = 'self'
        self.fields[f'{prefix}["descriptor"]["context"]'] = self.fields.pop('custom_domain_context')
        self.fields[f'{prefix}["descriptor"]["policy_sha256"]'] = self.fields.pop('custom_domain_policy_sha256')
        self.fields.pop(host_digest_field)
        namespace_digest_field = f'{prefix}["registration_sha256"]'
        api = SimpleNamespace(process_parent=Mock(return_value=self.client_pid))
        self.fields[namespace_digest_field] = self.registration_digest
        for field, digest_name in [(namespace_digest_field, 'registration_sha256'),
                                   (self.profile_digest_field, 'profile_sha256')]:
            with self.subTest(target='self', field=field), patch.dict(self.fields, {field: old_digest}):
                with self.assertRaisesRegex(AssertionError, digest_name):
                    self.check_review('self', api)
                self.approver.approve.assert_not_called()
        self.check_review('self', api)
        self.approver.approve.assert_called_once_with()

    def test_approves_matching_request(self):
        self.assertIn('csr["command"]["argv"][0]', self.check_review())
        self.approver.requester_pid.assert_called_once_with(self.execution)
        self.approver.approve.assert_called_once_with()

    def test_rejects_identical_request_from_another_client(self):
        competing_execution = '0192d8f4-0000-7000-8000-000000000004'
        self.approver.requester_pid.side_effect = {
            self.execution: self.client_pid,
            competing_execution: os.getppid(),
        }.__getitem__
        with patch.dict(self.fields, {'exec_id': competing_execution}):
            with self.assertRaisesRegex(AssertionError, 'different requester process'):
                self.check_review()
        self.approver.approve.assert_not_called()
        self.check_review()
        self.approver.approve.assert_called_once_with()

    def test_self_connector_must_belong_to_launched_client(self):
        api = SimpleNamespace(process_parent=Mock())
        with subprocess.Popen(['/bin/sleep', '60']) as connector:
            try:
                self.approver.requester_pid.return_value = connector.pid
                for parent in [self.client_pid, os.getppid()]:
                    with self.subTest(parent=parent):
                        api.process_parent.return_value = parent
                        self.assertEqual(
                            RUNNER['review_matches_client'](api, self.approver, self.execution,
                                                           self.client_pid, 'self'),
                            parent == self.client_pid,
                        )
            finally:
                connector.terminate()

    def test_mismatched_request_is_never_approved(self):
        for field, value in [
            ('csr["requester_uid"]', 1003),
            ('csr["requester_gid"]', 1003),
            ('csr["intent"]["target"]["kind"]', 'self'),
            ('csr["intent"]["security_profile"]', 'another-profile'),
            ('csr["execution_context"]["target_uid"]', 123),
            ('csr["execution_context"]["capabilities"]', ['CAP_DAC_OVERRIDE']),
            ('csr["command"]["executable_path"]', '/usr/bin/tee'),
            ('csr["command"]["argv"][1]', str(SECRET)),
            ('csr["command"]["argv"][2]', 'unexpected-extra-argument'),
        ]:
            with self.subTest(field=field), patch.dict(self.fields, {field: value}):
                with self.assertRaises(AssertionError):
                    self.check_review()
                self.approver.approve.assert_not_called()

    def test_source_fixture_must_have_its_label_and_nonempty_bytes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / RUNNER['SOURCE'].relative_to('/')
            path.parent.mkdir(parents=True)
            path.write_bytes(b'backup data\x00\n')
            with patch('os.getxattr', return_value=LABEL.encode()):
                with self.assertRaises(AssertionError):
                    RUNNER['source_fixture'](root)
            with patch('os.getxattr', return_value=b'unconfined_u:object_r:acme_backup_source_t:s0'):
                self.assertEqual(RUNNER['source_fixture'](root), b'backup data\x00\n')
                path.write_bytes(b'')
                with self.assertRaises(AssertionError):
                    RUNNER['source_fixture'](root)


class ExecutionAuditTests(unittest.TestCase):
    def setUp(self):
        self.profile = {'profile_id': 'host-acme-backup-v1', 'custom_domain': {
            'schema': 'sigrund.selinux-domain.v1', 'id': 'acme-backup', 'context': CONTEXT,
            'summary': 'Read café and write the "archive"', 'enforcing': True,
            'policy_change': 'detect_and_terminate', 'policy_sha256': 'a' * 64,
        }}
        self.registration_digest = RUNNER['registration_digest'](self.profile['custom_domain'])

    def check(self, scope, facts):
        ready = {'event_type': 'EXEC_READY_TO_EXEC', 'child_pid': 42, 'execution_observed': facts}
        api = SimpleNamespace(assert_execution=Mock(return_value=[ready]))
        return RUNNER['verify_execution_audit'](api, 'test-execution', scope, self.profile), api

    def test_verifies_host_and_namespace_context_and_digests(self):
        host_facts = {
            'selinux_context': CONTEXT,
            'registration_sha256': self.registration_digest,
            'policy_sha256': 'a' * 64,
        }
        (ready, observed), api = self.check('host', host_facts)
        self.assertEqual(observed, CONTEXT)
        self.assertEqual(ready['child_pid'], 42)
        api.assert_execution.assert_called_once_with('test-execution', namespace=False)

        for field, value in [
            ('selinux_context', 'system_u:system_r:other_t:s0'),
            ('registration_sha256', 'b' * 64),
            ('policy_sha256', 'b' * 64),
        ]:
            with self.subTest(scope='host', field=field):
                bad = dict(host_facts, **{field: value})
                with self.assertRaises(AssertionError):
                    self.check('host', bad)

        namespace_facts = {
            'ambient_lsm': {'state': 'observed', 'context': CONTEXT},
            'custom_domain': {
                'context': CONTEXT,
                'registration_sha256': self.registration_digest,
                'policy_sha256': 'a' * 64,
            },
        }
        (_, observed), _ = self.check('namespace', namespace_facts)
        self.assertEqual(observed, CONTEXT)

        for mutation in [
            lambda f: f['ambient_lsm'].update(context='system_u:system_r:other_t:s0'),
            lambda f: f['custom_domain'].update(context='system_u:system_r:other_t:s0'),
            lambda f: f['custom_domain'].update(registration_sha256='b' * 64),
            lambda f: f['custom_domain'].update(policy_sha256='b' * 64),
        ]:
            with self.subTest(scope='namespace', mutation=mutation):
                bad = json.loads(json.dumps(namespace_facts))
                mutation(bad)
                with self.assertRaises(AssertionError):
                    self.check('namespace', bad)
