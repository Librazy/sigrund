# User, Mandator, and Administrator Ergonomics Roadmap

Status: milestone 1 implemented. Subsequent milestones below define planned
ergonomic improvements across requesters (`sigrun`), mandators/approvers
(`sigrund-approve`, `sigrund-approve-tui`, offline signers), and administrators
(`sigrund`, `sigrundctl`, `/etc/sigrund/`).

## Goal

Make `sigrun` and `sigrund` fast to discover, hard to misconfigure, and clear to
diagnose for humans and automated agents—without weakening independent daemon
and signer policy, cryptographic warrant binding, or the anti-oracle boundary
around private target and authorization state.

## Security Boundary: Public Context vs. Anti-Oracle Hold

`sigrund` intentionally withholds detailed failure outcomes on `client.sock`
(holding failed or unauthorized thin requests silent until `TIMEOUT`) so an
unprivileged caller cannot probe private filesystem paths, destination accounts,
cross-owner containers, or private authorization rules via error codes or timing
differentials.

Not every parameter belongs behind that anti-oracle curtain. Static profile
schemas and request bounds are intended to be known by `sigrun` callers; keeping
them opaque only forces callers to guess or duplicate configuration flags and
turns ordinary CLI typos into 120-second silent hangs.

| Classification | Examples | Behavior |
| --- | --- | --- |
| **Public context** (`client.sock.context`, `0666`) | `host_id`, protocol version, `executable_trust_models`, `csr_allowed_executable_dirs`, `limits`, `features`, `host_bundles` (host profile constraints, capability ceilings, `profile_sha256`, live host acquisition), `namespace_profiles` (constraints, capability ceilings, `profile_sha256`) | Published to any authenticated local peer without consuming execution admission or approval slots. `sigrun` validates against these locally and fails immediately with exit status `64` (`EX_USAGE`) before touching `client.sock`. |
| **Anti-oracle protected** (`client.sock`, root audit only) | Target file existence, permissions, symlinks and digests; destination `/etc/passwd` or container account existence; registered/PID target existence and ownership; private `requester_uids`/`target_uids` and signer rules; live thin-request refusal or capacity exhaustion | Never disclosed to unprivileged callers unless authorized (or explicitly refused on a validated `full_csr`). Detailed `PRIVATE_OUTCOME` reasons are recorded only in root-owned `audit.jsonl`. |

## Milestones

### 1. Public profile context, capability subset policy, and fast client preflight (Implemented)

Publish the complete profile catalog, `csr_allowed_executable_dirs`, and live
host `BindingBundle`s over `client.sock.context` (context schema `"3.1"`, 256 KiB
`ServerContext` ceiling), treat profile capabilities as an authority ceiling
rather than an exact-match checklist, and validate public constraints on the
client before connecting to `client.sock`.

Implemented behavior:

- **Discovery CLI:** `sigrun --list-profiles`, `sigrun --show-profile <ID>`, and
  `sigrun --show-context` (each supporting `--json`) inspect configured host and
  namespace profiles, capability ceilings, limits, and allowed executable roots
  without root access to `/etc/sigrund/config.toml`.
- **Capability ceiling & inheritance:** Configured `[[host_profiles]]` and
  `[[namespace_profiles]]` define the maximum capability set for a profile
  (preserving existing `profile_sha256` digests and `Workload::Root` ceiling
  validation). Omitting `--capability` inherits the selected profile's ceiling;
  passing one or more `--capability` flags narrows the request to that subset
  (`requested ⊆ profile.capabilities`); `--no-capabilities` requests `[]`. Both
  host and namespace launchers drop all capabilities outside the warrant's
  requested subset.
- **Fast local preflight:** Unknown profile IDs, host/namespace profile scope
  mismatches, out-of-ceiling `--capability` flags, executables outside
  `csr_allowed_executable_dirs`, invalid static namespace selector/cwd
  combinations, explicit `--ttl-secs` values above daemon ceilings, and
  control/BiDi characters in `argv`/`--env`/`--cwd` fail immediately on the
  client with exit status `64` and actionable messages.
- **Zero-flag host `full_csr` and quiet container fallback:** On the host,
  `sigrun --target host` automatically uses the matching `BindingBundle` from
  `PublicContext` to prepare a `full_csr` (so explicit operator refusals return
  immediate `REJECTED`), while container callers in a distinct mount/namespace
  domain submit `thin_csr` without emitting spurious fallback warnings.
  `--binding-bundle <PATH>` remains supported as an explicit override, and
  `--thin-only` forces thin intent submission.

### 2. Mandator / approver ergonomics

Reduce approval fragility, surface pre-approval drops to the operator on duty,
and streamline offline and repetitive authorization workflows:

- **Daemon-owned concurrent approval queue & recoverable sessions:** Complete
  Milestones 1–3 of the [User-Friendly Approval Process](USER_FRIENDLY_APPROVAL_PROCESS.md)
  epic so requests queue safely when an approver is busy or reconnecting instead
  of failing with `NO_APPROVER` or single-slot `RESOURCE_EXHAUSTED` timeouts.
- **Operator drop telemetry in `sigrund-approve-tui`:** Expose root-only
  pre-approval drop notifications (recent `PRIVATE_OUTCOME` counts and sanitized
  reason codes such as `POLICY_VIOLATION` or `RESOURCE_EXHAUSTED`) in the TUI
  status area. Operators waiting for a request immediately see why a peer's
  submission did not enter review, without leaking any oracle back to the
  unprivileged requester.
- **Single-command offline signing:** Add `sigrundctl sign-csr --csr <PATH>
  --identity <KEY> --signer-id <ID> --output <WARRANT>` to combine PAE
  extraction, OpenSSH signing, signature verification, and DSSE envelope
  packaging into one step (retaining `csr-pae` and `pack-warrant` as low-level
  primitives for air-gapped hardware workflows).
- **Bounded reusable grants (`time_range`):** Design and qualify opt-in
  `time_range` warrants for repetitive, narrowly scoped read-only diagnostics
  where both daemon and signer policies explicitly allow them, preserving exact
  argv/executable/environment binding and per-redemption audit records.

### 3. Administrator policy, provisioning, and audit ergonomics

Eliminate configuration ceremony and catch policy drift before runtime:

- **Optional remote collector settings in local-audit mode:** Make
  `collector_base_url`, `collector_server_name`, `collector_ca_file`,
  `collector_client_cert_file`, `collector_client_key_file`, `collector_key_id`,
  and `collector_public_key` optional when `require_remote_audit_ack = false`,
  removing the three placeholder PEM/key files currently required during
  host-only provisioning.
- **Policy drift & authorization diagnostics (`sigrundctl policy`):**
  - `sigrundctl policy lint`: cross-check `config.toml` and `signers.toml` for
    orphaned `profile_sha256` digests, profiles unreachable by any signer rule,
    capability ceilings that exceed every signer's `allowed_capabilities`, and
    UID/GID rule mismatches.
  - `sigrundctl policy sync` / profile-digest helpers: compute and update
    canonical `profile_sha256` entries across `config.toml` and `signers.toml`
    atomically without hand-copying 64-character hex digests.
  - `sigrundctl policy explain`: evaluate a candidate request or `CLIENT_HELLO`
    as root against `config.toml` and `signers.toml` offline and report the exact
    accepting or rejecting rule.
- **Human-friendly audit inspection (`sigrundctl audit`):**
  - `sigrundctl audit verify`: validate the local `audit.jsonl` SHA-256 chain,
    ratchet HMACs against an anchor file, and monotonic sequence numbers.
  - `sigrundctl audit tail` / `inspect`: format `AUTH_COMMIT`, `EXEC_EXIT`, and
    `PRIVATE_OUTCOME` records with decoded UUIDv7 timestamps (including for
    `PRIVATE_OUTCOME` entries that omit wall-clock fields), filtering by
    `--exec-id`, `--requester-uid`, or `--outcome`.

### 4. Requester and agent workflow polish

Smooth common CLI friction points while preserving exact argv execution:

- **Stdin-bound script guidance and helpers:** Document and optionally provide
  explicit CLI sugar for feeding multi-line shell or Python scripts through
  `--stdin sha256` (e.g. `/usr/bin/bash -s` with digest-bound stdin) so callers
  do not hit JCS control-character restrictions on multi-line `-c` strings,
  keeping the security trade-offs of [Privileged Interpreters](PRIVILEGED_INTERPRETERS.md)
  explicit at review time.
- **Shell completions and manpages:** Generate `bash`, `zsh`, and `fish`
  completions from `clap` definitions (including dynamic `--security-profile`
  and `--capability` completion via `sigrun --list-profiles --json`).
