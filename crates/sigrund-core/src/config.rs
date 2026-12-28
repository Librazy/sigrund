use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use ssh_key::PublicKey;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use crate::{CoreError, Result};

const MAX_SOCKETS_GLOBAL: u32 = 64;
const MAX_SOCKETS_UID: u32 = 4;
const MAX_WORKERS_GLOBAL: u32 = 16;
const MAX_WORKERS_UID: u32 = 2;
const MAX_REQUEST_DEADLINE_MS: u32 = 5_000;
const MAX_HOOK_TIMEOUT_MS: u32 = 25_000;
const MAX_COLLECTOR_TIMEOUT_MS: u32 = 3_000;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    pub version: String,
    pub host_profiles: Vec<crate::host::Constraints>,
    #[serde(default)]
    pub namespace_profiles: Vec<crate::namespace::Constraints>,
    #[serde(default)]
    pub namespace_rules: Vec<crate::namespace::ScopedRule>,
    pub host_rules: Vec<crate::host::ScopedRule>,
    #[serde(default)]
    pub host_limits: crate::host_budget::Limits,
    #[serde(default)]
    pub digest_direct: DigestDirectConfig,
    /// Derived from daemon-side startup inspection, never accepted from TOML.
    #[serde(skip)]
    pub admin_trusted_composefs_mounts: Vec<u64>,
    #[serde(default = "crate::executable::default_models")]
    pub executable_trust_models: Vec<crate::executable::TrustModel>,
    /// Presence opts into the roadmap's restricted first executable slice.
    #[serde(default)]
    pub mvp: Option<MvpProfile>,
    #[serde(default)]
    pub allow_same_uid_elevation: bool,
    #[serde(default)]
    pub require_remote_audit_ack: bool,
    pub csr_allowed_executable_dirs: Vec<PathBuf>,
    #[serde(default = "default_hook_uid")]
    pub sigrun_hook_uid: u32,
    #[serde(default = "default_hook_gid")]
    pub sigrun_hook_gid: u32,
    #[serde(default = "one")]
    pub max_active_hooks_per_uid: u32,
    #[serde(default = "eight")]
    pub max_active_hooks_global: u32,
    #[serde(default = "five")]
    pub hook_invocations_per_uid: u32,
    #[serde(default = "sixty")]
    pub hook_window_secs: u32,
    #[serde(default = "default_hook_timeout")]
    pub hook_timeout_ms: u32,
    #[serde(default = "sixty_four")]
    pub max_active_sockets_global: u32,
    #[serde(default = "four")]
    pub max_active_sockets_per_uid: u32,
    #[serde(default = "sixteen")]
    pub max_io_workers_global: u32,
    #[serde(default = "two")]
    pub max_io_workers_per_uid: u32,
    #[serde(default = "default_snapshot_global")]
    pub snapshot_ram_global_bytes: u64,
    #[serde(default = "default_snapshot_uid")]
    pub snapshot_ram_per_uid_bytes: u64,
    #[serde(default = "default_executable")]
    pub max_executable_bytes: u64,
    #[serde(default = "default_direct_digest_bytes")]
    pub max_direct_digest_bytes: u64,
    #[serde(default = "default_direct_digest_timeout")]
    pub direct_digest_timeout_ms: u32,
    #[serde(default = "default_stdin")]
    pub max_stdin_bytes: u64,
    #[serde(default = "default_authorization_timeout")]
    pub authorization_timeout_ms: u32,
    #[serde(default = "default_request_deadline")]
    pub request_deadline_ms: u32,
    #[serde(default = "default_admissions_global")]
    pub request_admissions_global: u32,
    #[serde(default = "sixteen")]
    pub request_admissions_per_uid: u32,
    #[serde(default = "sixty")]
    pub admission_window_secs: u32,
    #[serde(default = "default_pending_audits")]
    pub max_pending_audits_global: u32,
    #[serde(default = "eight")]
    pub max_pending_audits_per_uid: u32,
    #[serde(default = "default_shutdown_grace")]
    pub shutdown_grace_ms: u32,
    #[serde(default = "default_audit_high_water")]
    pub audit_log_high_water_bytes: u64,
    #[serde(default = "default_audit_free")]
    pub audit_min_free_bytes: u64,
    #[serde(default = "default_memory")]
    pub job_memory_max_bytes: u64,
    pub job_memory_swap_max_bytes: u64,
    #[serde(default = "default_pids")]
    pub job_pids_max: u64,
    pub collector_base_url: String,
    pub collector_server_name: String,
    pub collector_ca_file: PathBuf,
    pub collector_client_cert_file: PathBuf,
    pub collector_client_key_file: PathBuf,
    pub collector_key_id: String,
    pub collector_public_key: String,
    #[serde(default = "default_collector_timeout")]
    pub collector_rpc_timeout_ms: u32,
    #[serde(default = "audit_max")]
    pub audit_record_max_bytes: u64,
    #[serde(default = "default_onetime_window")]
    pub max_onetime_window_secs: u64,
    #[serde(default = "default_ttl")]
    pub max_ttl_secs: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DigestDirectConfig {
    pub allow_admin_trusted_composefs: bool,
}

impl Default for DigestDirectConfig {
    fn default() -> Self {
        Self {
            allow_admin_trusted_composefs: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct MvpProfile {
    pub tty_mode: String,
    pub hooks_enabled: bool,
    pub pty_enabled: bool,
    pub max_active_approval_requests: u32,
    /// Empty permits CSR-only diagnostics; execution
    /// requires an explicit configured signer identity.
    pub approval_signer_id: String,
}

impl Default for MvpProfile {
    fn default() -> Self {
        Self {
            tty_mode: "stdio".into(),
            hooks_enabled: false,
            pty_enabled: false,
            max_active_approval_requests: 1,
            approval_signer_id: String::new(),
        }
    }
}

impl MvpProfile {
    pub fn validate(&self) -> Result<()> {
        if self.tty_mode != "stdio"
            || self.hooks_enabled
            || self.pty_enabled
            || self.max_active_approval_requests != 1
            || self.approval_signer_id.len() > 128
            || !self.approval_signer_id.is_ascii()
            || self
                .approval_signer_id
                .bytes()
                .any(|b| b.is_ascii_control())
        {
            return Err(CoreError::Config(
                "MVP requires stdio, disabled hooks/PTY, and one active approval".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_hello(&self, hello: &crate::protocol::ClientHello) -> Result<()> {
        self.validate()?;
        hello.validate_request()?;
        let supported = |script: bool, stdin: &str, allowlist: &[String], mode: &str| {
            hello.tty_mode == "stdio"
                && !script
                && matches!(stdin, "null" | "sha256")
                && allowlist.is_empty()
                && hello.caller_env.is_empty()
                && mode == "one_time"
        };
        let valid = if let Some(command) = &hello.requested_command {
            supported(
                command.allow_interpreted_script,
                &command.stdin_policy,
                &hello
                    .requested_execution_context
                    .as_ref()
                    .expect("validated shape")
                    .caller_env_allowlist,
                &hello
                    .requested_policy
                    .as_ref()
                    .expect("validated shape")
                    .mode,
            )
        } else {
            let canonical = hello
                .dsse_envelope
                .as_ref()
                .expect("validated shape")
                .warrant()?;
            let warrant = canonical.warrant();
            supported(
                warrant.command.allow_interpreted_script,
                &warrant.command.stdin_policy,
                &warrant.execution_context.caller_env_allowlist,
                &warrant.policy.mode,
            )
        };
        if !valid {
            return Err(CoreError::Protocol(
                "POLICY_VIOLATION: unsupported MVP request".into(),
            ));
        }
        Ok(())
    }

    /// Call before metadata/snapshot work, using SO_PEERCRED rather than JSON.
    pub fn validate_for_peer(
        &self,
        hello: &crate::protocol::ClientHello,
        requester_uid: u32,
    ) -> Result<()> {
        self.validate_hello(hello)?;
        if !matches!(
            hello.original_intent()?.target,
            crate::host::Selector::Host {}
        ) {
            return if hello.mode == "thin_csr" {
                Ok(())
            } else {
                Err(CoreError::Protocol(
                    "cross-domain preparation requires thin intent".into(),
                ))
            };
        }
        if hello.mode == "thin_csr"
            && hello
                .original_intent
                .as_ref()
                .is_some_and(|i| matches!(i.account, crate::host::Account::Name { .. }))
        {
            // Named thin intent has no resolved UID yet. Preparation resolves
            // trusted account data once and applies the same-UID restriction
            // before source acquisition; its internal placeholder is not an ID.
            return Ok(());
        }
        let target = if let Some(context) = &hello.requested_execution_context {
            context.target_uid
        } else {
            hello
                .dsse_envelope
                .as_ref()
                .expect("validated shape")
                .warrant()?
                .warrant()
                .execution_context
                .target_uid
        };
        if target == requester_uid {
            return Err(CoreError::Protocol(
                "POLICY_VIOLATION: MVP forbids same-UID execution".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct PolicyGeneration {
    pub number: u64,
    pub config: Arc<DaemonConfig>,
}

pub struct PolicyStore {
    current: RwLock<Arc<PolicyGeneration>>,
}

impl PolicyStore {
    pub fn new(config: DaemonConfig) -> Self {
        Self {
            current: RwLock::new(Arc::new(PolicyGeneration {
                number: 1,
                config: Arc::new(config),
            })),
        }
    }

    pub fn current(&self) -> Arc<PolicyGeneration> {
        self.current.read().expect("policy lock poisoned").clone()
    }

    pub fn capture(&self) -> CapturedPolicy {
        self.current().capture()
    }

    /// Validates the complete replacement before publishing it. Existing
    /// callers retain their `Arc<PolicyGeneration>` snapshot.
    pub fn reload(&self, replacement: DaemonConfig) -> Result<Arc<PolicyGeneration>> {
        replacement.validate()?;
        let mut guard = self.current.write().expect("policy lock poisoned");
        if replacement.admission_window_secs != guard.config.admission_window_secs
            || replacement.shutdown_grace_ms != guard.config.shutdown_grace_ms
        {
            return Err(CoreError::Config(
                "admission window and shutdown grace require restart".into(),
            ));
        }
        let number = guard
            .number
            .checked_add(1)
            .ok_or_else(|| CoreError::Config("policy generation overflow".into()))?;
        let generation = Arc::new(PolicyGeneration {
            number,
            config: Arc::new(replacement),
        });
        *guard = generation.clone();
        Ok(generation)
    }
}

#[derive(Clone, Debug)]
pub struct CapturedPolicy {
    pub allow_admin_trusted_composefs: bool,
    pub executable_trust_models: Vec<crate::executable::TrustModel>,
    pub generation: u64,
    pub mvp: Option<MvpProfile>,
    pub max_active_hooks_per_uid: u32,
    pub max_active_hooks_global: u32,
    pub hook_invocations_per_uid: u32,
    pub hook_window_secs: u32,
    pub hook_timeout_ms: u32,
    pub max_active_sockets_global: u32,
    pub max_active_sockets_per_uid: u32,
    pub max_io_workers_global: u32,
    pub max_io_workers_per_uid: u32,
    pub snapshot_ram_global_bytes: u64,
    pub snapshot_ram_per_uid_bytes: u64,
    pub max_executable_bytes: u64,
    pub max_direct_digest_bytes: u64,
    pub direct_digest_timeout_ms: u32,
    pub max_stdin_bytes: u64,
    pub authorization_timeout_ms: u32,
    pub request_deadline_ms: u32,
    pub job_memory_max_bytes: u64,
    pub job_memory_swap_max_bytes: u64,
    pub job_pids_max: u64,
    pub collector_rpc_timeout_ms: u32,
}

impl PolicyGeneration {
    pub fn capture(&self) -> CapturedPolicy {
        let c = &self.config;
        CapturedPolicy {
            allow_admin_trusted_composefs: c.digest_direct.allow_admin_trusted_composefs,
            executable_trust_models: c.executable_trust_models.clone(),
            generation: self.number,
            mvp: c.mvp.clone(),
            max_active_hooks_per_uid: c.max_active_hooks_per_uid,
            max_active_hooks_global: c.max_active_hooks_global,
            hook_invocations_per_uid: c.hook_invocations_per_uid,
            hook_window_secs: c.hook_window_secs,
            hook_timeout_ms: c.hook_timeout_ms,
            max_active_sockets_global: c.max_active_sockets_global,
            max_active_sockets_per_uid: c.max_active_sockets_per_uid,
            max_io_workers_global: c.max_io_workers_global,
            max_io_workers_per_uid: c.max_io_workers_per_uid,
            snapshot_ram_global_bytes: c.snapshot_ram_global_bytes,
            snapshot_ram_per_uid_bytes: c.snapshot_ram_per_uid_bytes,
            max_executable_bytes: c.max_executable_bytes,
            max_direct_digest_bytes: c.max_direct_digest_bytes,
            direct_digest_timeout_ms: c.direct_digest_timeout_ms,
            max_stdin_bytes: c.max_stdin_bytes,
            authorization_timeout_ms: c.authorization_timeout_ms,
            request_deadline_ms: c.request_deadline_ms,
            job_memory_max_bytes: c.job_memory_max_bytes,
            job_memory_swap_max_bytes: c.job_memory_swap_max_bytes,
            job_pids_max: c.job_pids_max,
            collector_rpc_timeout_ms: c.collector_rpc_timeout_ms,
        }
    }
}

pub const MAX_PASSPHRASE_CACHE_TTL_SECS: u64 = 86_400;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerPolicyFile {
    pub signers: Vec<SignerConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerConfig {
    #[serde(default)]
    pub namespace_rules: Vec<crate::namespace::ScopedRule>,
    #[serde(default)]
    pub host_rules: Vec<crate::host::ScopedRule>,
    pub signer_id: String,
    #[serde(rename = "type")]
    pub signature_type: String,
    pub public_key: String,
    #[serde(default)]
    pub require_user_presence: bool,
    #[serde(default)]
    pub require_user_verification: bool,
    #[serde(default)]
    pub passphrase_cache_ttl_secs: u64,
    pub allowed_requester_uids: Vec<u32>,
    #[serde(default)]
    pub allowed_target_uids: Vec<u32>,
    #[serde(default)]
    pub allowed_target_gids: Vec<u32>,
    #[serde(default)]
    pub allowed_supplementary_gids: Vec<u32>,
    #[serde(default)]
    pub allow_same_uid_elevation: bool,
    pub allowed_capabilities: Vec<String>,
    pub allowed_modes: Vec<String>,
    pub max_ttl_secs: u64,
    #[serde(default)]
    pub allow_unrestricted_stdin: bool,
    #[serde(default)]
    pub allow_pty: bool,
    #[serde(default)]
    pub allow_interpreted_scripts: bool,
    pub allowed_executable_dirs: Vec<PathBuf>,
}

impl SignerPolicyFile {
    pub fn from_toml(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|e| CoreError::Config(e.to_string()))?;
        let policy: Self = toml::from_str(text).map_err(|e| CoreError::Config(e.to_string()))?;
        if policy.signers.is_empty() {
            return Err(CoreError::Config("at least one signer is required".into()));
        }
        Ok(policy)
    }

    pub fn validate_against(&self, daemon: &DaemonConfig) -> Result<()> {
        if let Some(profile) = &daemon.mvp
            && !profile.approval_signer_id.is_empty()
            && self
                .signers
                .iter()
                .filter(|s| s.signer_id == profile.approval_signer_id)
                .count()
                != 1
        {
            return Err(CoreError::Config(
                "approval_signer_id must select exactly one configured signer".into(),
            ));
        }
        #[derive(Ord, PartialOrd, Eq, PartialEq)]
        enum KeyIdentity<'a> {
            Ed25519([u8; 32]),
            OpenPgp(&'a str),
            Sigstore(&'a str),
        }

        let mut signer_ids = BTreeSet::new();
        let mut signer_keys = BTreeSet::new();
        for signer in &self.signers {
            validate_namespace_policy(&daemon.namespace_profiles, &signer.namespace_rules)?;

            use crate::host::Record;
            if (signer.host_rules.is_empty() && signer.namespace_rules.is_empty())
                || signer.host_rules.len() > 64
            {
                return Err(CoreError::Config(
                    "signer requires scoped host or namespace rules".into(),
                ));
            }
            for rule in &signer.host_rules {
                rule.validate()?;
                if !daemon
                    .host_profiles
                    .iter()
                    .any(|p| p.sha256().is_ok_and(|hash| hash == rule.profile_sha256))
                {
                    return Err(CoreError::Config(
                        "signer references unavailable profile".into(),
                    ));
                }
            }

            if daemon.mvp.is_some()
                && !matches!(
                    signer.signature_type.as_str(),
                    "ssh-ed25519" | "sk-ssh-ed25519"
                )
            {
                return Err(CoreError::Config(
                    "MVP supports SSH Ed25519 signers only".into(),
                ));
            }
            if !signer_ids.insert(&signer.signer_id) {
                return Err(CoreError::Config("duplicate signer_id".into()));
            }
            if signer.signer_id.is_empty()
                || signer.signer_id.len() > 128
                || !signer.signer_id.is_ascii()
                || signer.allowed_executable_dirs != daemon.csr_allowed_executable_dirs
            {
                return Err(CoreError::Config(format!(
                    "signer {} executable roots differ from daemon roots",
                    signer.signer_id
                )));
            }
            if signer
                .allowed_executable_dirs
                .iter()
                .any(|path| !safe_root_path(path))
                || signer
                    .allowed_executable_dirs
                    .windows(2)
                    .any(|w| w[0] >= w[1])
            {
                return Err(CoreError::Config(format!(
                    "signer {} has non-canonical executable roots",
                    signer.signer_id
                )));
            }
            if signer.allowed_requester_uids.contains(&u32::MAX)
                || signer.allowed_target_uids.contains(&u32::MAX)
                || signer.allowed_target_gids.contains(&u32::MAX)
                || signer.allowed_supplementary_gids.contains(&u32::MAX)
            {
                return Err(CoreError::Config(format!(
                    "signer {} contains overflow UID/GID",
                    signer.signer_id
                )));
            }
            if !matches!(
                signer.signature_type.as_str(),
                "raw-ed25519"
                    | "ssh-ed25519"
                    | "sk-ssh-ed25519"
                    | "openpgp-v4-ed25519"
                    | "sigstore-bundle-v0.3"
            ) {
                return Err(CoreError::Config(format!(
                    "signer {} uses unsupported signature type",
                    signer.signer_id
                )));
            }
            if (signer.require_user_presence || signer.require_user_verification)
                && signer.signature_type != "sk-ssh-ed25519"
            {
                return Err(CoreError::Config(format!(
                    "signer {} requests hardware flags for a non-SK signature",
                    signer.signer_id
                )));
            }
            if signer.passphrase_cache_ttl_secs > MAX_PASSPHRASE_CACHE_TTL_SECS {
                return Err(CoreError::Config(format!(
                    "signer {} passphrase_cache_ttl_secs exceeds {MAX_PASSPHRASE_CACHE_TTL_SECS}",
                    signer.signer_id
                )));
            }
            if signer.passphrase_cache_ttl_secs > 0
                && !matches!(
                    signer.signature_type.as_str(),
                    "ssh-ed25519" | "sk-ssh-ed25519"
                )
            {
                return Err(CoreError::Config(format!(
                    "signer {} enables passphrase caching for a non-SSH signature",
                    signer.signer_id
                )));
            }
            if signer.public_key.is_empty()
                || signer.public_key.len() > 65_536
                || !signer.public_key.is_ascii()
                || signer.public_key.chars().any(|c| c.is_control())
            {
                return Err(CoreError::Config(format!(
                    "signer {} has invalid public key text",
                    signer.signer_id
                )));
            }
            let key_identity =
                if signer.signature_type == "raw-ed25519" {
                    let key = STANDARD.decode(&signer.public_key).map_err(|_| {
                        CoreError::Config(format!(
                            "signer {} has invalid Ed25519 key Base64",
                            signer.signer_id
                        ))
                    })?;
                    if key.len() != 32 || STANDARD.encode(&key) != signer.public_key {
                        return Err(CoreError::Config(format!(
                            "signer {} has non-canonical Ed25519 key Base64",
                            signer.signer_id
                        )));
                    }
                    let mut raw = [0u8; 32];
                    raw.copy_from_slice(&key);
                    KeyIdentity::Ed25519(raw)
                } else {
                    let identity =
                        match signer.signature_type.as_str() {
                            "ssh-ed25519" => PublicKey::from_openssh(&signer.public_key)
                                .ok()
                                .and_then(|key| {
                                    key.key_data()
                                        .ed25519()
                                        .map(|ed| KeyIdentity::Ed25519(ed.0))
                                }),
                            "sk-ssh-ed25519" => PublicKey::from_openssh(&signer.public_key)
                                .ok()
                                .and_then(|key| {
                                    key.key_data()
                                        .sk_ed25519()
                                        .map(|sk| KeyIdentity::Ed25519(sk.public_key().0))
                                }),
                            "openpgp-v4-ed25519" => (matches!(signer.public_key.len(), 40 | 64)
                                && signer
                                    .public_key
                                    .bytes()
                                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
                            .then_some(KeyIdentity::OpenPgp(signer.public_key.as_str())),
                            // Sigstore trust is anchored in trusted_root.json; the
                            // configured value is a pinned printable identity/key.
                            "sigstore-bundle-v0.3" => (signer.public_key.len() >= 16)
                                .then_some(KeyIdentity::Sigstore(signer.public_key.as_str())),
                            _ => None,
                        };
                    identity.ok_or_else(|| {
                        CoreError::Config(format!(
                            "signer {} has malformed public key",
                            signer.signer_id
                        ))
                    })?
                };
            if !signer_keys.insert(key_identity) {
                return Err(CoreError::Config(format!(
                    "signer {} shares a public key with another configured signer",
                    signer.signer_id
                )));
            }
            if signer.max_ttl_secs == 0
                || signer.max_ttl_secs > daemon.max_ttl_secs
                || signer.allowed_modes.is_empty()
                || signer.allowed_modes.len() > 3
                || signer
                    .allowed_modes
                    .iter()
                    .any(|mode| !matches!(mode.as_str(), "one_time" | "time_range" | "permanent"))
                || signer
                    .allowed_modes
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
                || signer.allowed_capabilities.len() > 64
                || signer
                    .allowed_capabilities
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
                || signer
                    .allowed_capabilities
                    .iter()
                    .any(|cap| !valid_capability(cap))
                || signer.allowed_requester_uids.len() > 64
                || signer.allowed_target_uids.len() > 64
                || signer.allowed_target_gids.len() > 64
                || signer.allowed_supplementary_gids.len() > 64
                || !sorted_unique(&signer.allowed_requester_uids)
                || !sorted_unique(&signer.allowed_target_uids)
                || !sorted_unique(&signer.allowed_target_gids)
                || !sorted_unique(&signer.allowed_supplementary_gids)
            {
                return Err(CoreError::Config(format!(
                    "signer {} has invalid ceiling lists",
                    signer.signer_id
                )));
            }
        }
        Ok(())
    }
}

impl DaemonConfig {
    pub fn from_toml(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| CoreError::Config(format!("configuration is not UTF-8: {e}")))?;
        let config: Self = toml::from_str(text).map_err(|e| CoreError::Config(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        use crate::host::Record;
        if self.version != "3.0"
            || self.host_profiles.is_empty()
            || self.host_profiles.len() > 16
            || self.host_rules.is_empty()
            || self.host_rules.len() > 64
        {
            return Err(CoreError::Config(
                "v3 requires explicit host profiles and scoped rules".into(),
            ));
        }
        self.host_limits.validate()?;
        validate_namespace_policy(&self.namespace_profiles, &self.namespace_rules)?;
        for profile in &self.namespace_profiles {
            if profile.executes()
                && (profile.memory_max > self.job_memory_max_bytes
                    || profile.memory_swap_max > self.job_memory_swap_max_bytes
                    || u64::from(profile.pids_max) > self.job_pids_max)
            {
                return Err(CoreError::Config(
                    "namespace profile limits exceed daemon job ceilings".into(),
                ));
            }
        }

        let mut profiles = BTreeSet::new();
        for profile in &self.host_profiles {
            profile.validate()?;
            if !profiles.insert(&profile.profile_id)
                || !self
                    .executable_trust_models
                    .contains(&profile.executable_model)
                || profile.memory_max > self.job_memory_max_bytes
                || profile.memory_swap_max > self.job_memory_swap_max_bytes
                || u64::from(profile.pids_max) > self.job_pids_max
            {
                return Err(CoreError::Config(
                    "host profile differs from enforced job configuration".into(),
                ));
            }
        }
        for rule in &self.host_rules {
            rule.validate()?;
            if !self
                .host_profiles
                .iter()
                .any(|p| p.sha256().is_ok_and(|hash| hash == rule.profile_sha256))
            {
                return Err(CoreError::Config(
                    "host rule references unavailable immutable profile".into(),
                ));
            }
        }
        if self.executable_trust_models.is_empty()
            || self
                .executable_trust_models
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.executable_trust_models.len()
        {
            return Err(CoreError::Config(
                "empty or duplicate executable trust models".into(),
            ));
        }
        if let Some(profile) = &self.mvp {
            profile.validate()?;
            if self.require_remote_audit_ack {
                return Err(CoreError::Config(
                    "MVP requires local audit without remote ACK".into(),
                ));
            }
        }
        if self.csr_allowed_executable_dirs.is_empty()
            || self.csr_allowed_executable_dirs.len() > 64
            || self
                .csr_allowed_executable_dirs
                .iter()
                .any(|p| !safe_root_path(p) || p.as_os_str().len() > 4096)
            || self
                .csr_allowed_executable_dirs
                .windows(2)
                .any(|w| w[0] >= w[1])
            || self.sigrun_hook_uid == u32::MAX
            || self.sigrun_hook_gid == u32::MAX
        {
            return Err(CoreError::Config(
                "invalid executable roots or hook identity".into(),
            ));
        }
        if self.max_active_sockets_global == 0
            || self.max_active_sockets_global > MAX_SOCKETS_GLOBAL
            || self.max_active_sockets_per_uid == 0
            || self.max_active_sockets_per_uid > MAX_SOCKETS_UID
            || self.max_io_workers_global == 0
            || self.max_io_workers_global > MAX_WORKERS_GLOBAL
            || self.max_io_workers_per_uid == 0
            || self.max_io_workers_per_uid > MAX_WORKERS_UID
            || !(1_000..=300_000).contains(&self.authorization_timeout_ms)
            || self.request_deadline_ms == 0
            || self.request_deadline_ms > MAX_REQUEST_DEADLINE_MS
            || self.hook_timeout_ms == 0
            || self.hook_timeout_ms > MAX_HOOK_TIMEOUT_MS
            || self.collector_rpc_timeout_ms == 0
            || self.collector_rpc_timeout_ms > MAX_COLLECTOR_TIMEOUT_MS
        {
            return Err(CoreError::Config(
                "value exceeds immutable protocol ceiling".into(),
            ));
        }
        if !(1..=4096).contains(&self.request_admissions_global)
            || !(1..=self.request_admissions_global).contains(&self.request_admissions_per_uid)
            || !(1..=3600).contains(&self.admission_window_secs)
            || !(2..=128).contains(&self.max_pending_audits_global)
            || !(1..=8).contains(&self.max_pending_audits_per_uid)
            || self.max_pending_audits_per_uid >= self.max_pending_audits_global
            || !(1..=60000).contains(&self.shutdown_grace_ms)
            || self.audit_log_high_water_bytes < self.audit_record_max_bytes
            || self.audit_min_free_bytes < self.audit_record_max_bytes
        {
            return Err(CoreError::Config(
                "invalid admission, audit storage or shutdown bounds".into(),
            ));
        }
        if self.max_direct_digest_bytes == 0
            || self.max_direct_digest_bytes > 1_073_741_824
            || !(1..=30_000).contains(&self.direct_digest_timeout_ms)
            || self.max_executable_bytes == 0
            || self.max_executable_bytes > 67_108_864
            || self.max_stdin_bytes == 0
            || self.max_stdin_bytes > 16_777_216
            || self.snapshot_ram_global_bytes == 0
            || self.snapshot_ram_global_bytes > 536_870_912
            || self.snapshot_ram_per_uid_bytes == 0
            || self.snapshot_ram_per_uid_bytes > 134_217_728
            || self.job_memory_max_bytes == 0
            || self.job_pids_max == 0
            || self.audit_record_max_bytes != 65_536
            || self.collector_key_id.is_empty()
            || self.collector_key_id.len() > 128
            || !self.collector_key_id.is_ascii()
            || self
                .collector_key_id
                .bytes()
                .any(|byte| byte.is_ascii_control())
            || !valid_https_url(&self.collector_base_url)
            || !valid_dns_name(&self.collector_server_name)
            || !self.collector_ca_file.is_absolute()
            || !self.collector_client_cert_file.is_absolute()
            || !self.collector_client_key_file.is_absolute()
            || self.max_active_hooks_per_uid == 0
            || self.max_active_hooks_global == 0
            || self.hook_invocations_per_uid == 0
            || self.hook_window_secs == 0
            || self.max_onetime_window_secs == 0
            || self.max_ttl_secs == 0
        {
            return Err(CoreError::Config(
                "invalid quota or collector bounds".into(),
            ));
        }
        let collector_key = STANDARD
            .decode(&self.collector_public_key)
            .map_err(|_| CoreError::Config("collector_public_key is not Base64".into()))?;
        if collector_key.len() != 32 || STANDARD.encode(&collector_key) != self.collector_public_key
        {
            return Err(CoreError::Config(
                "collector_public_key must be canonical Base64 for 32 bytes".into(),
            ));
        }
        let mut unique = BTreeSet::new();
        if self
            .csr_allowed_executable_dirs
            .iter()
            .any(|p| !unique.insert(p))
        {
            return Err(CoreError::Config("duplicate executable root".into()));
        }
        self.validate_public_context_budget()?;
        Ok(())
    }

    pub fn public_context(
        &self,
        host_id: &str,
        host_bundles: Vec<crate::host::BindingBundle>,
        trace_available: bool,
    ) -> Result<crate::protocol::PublicContext> {
        use crate::{
            namespace::Contract,
            protocol::{ContextFeatures, ContextLimits, PublicContext, PublicNamespaceProfile},
        };
        let mut csr_allowed_executable_dirs = self
            .csr_allowed_executable_dirs
            .iter()
            .map(|path| {
                path.to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| CoreError::Config("non-UTF-8 executable root".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        // `DaemonConfig` validates `PathBuf`s in path-component order (where
        // `/opt/app/bin` precedes `/opt/app-v1`), whereas `PublicContext` and
        // `BTreeMap<String, _>` keys in `Acquisition::executable_roots` use
        // UTF-8 byte order.
        csr_allowed_executable_dirs.sort();
        let namespace_profiles = self
            .namespace_profiles
            .iter()
            .map(|constraints| {
                Ok(PublicNamespaceProfile {
                    constraints: constraints.clone(),
                    profile_sha256: constraints.sha256()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(PublicContext {
            version: "3.1".into(),
            host_id: host_id.to_owned(),
            policy_generation: 1,
            executable_trust_models: self.executable_trust_models.clone(),
            csr_allowed_executable_dirs,
            host_bundles,
            namespace_profiles,
            limits: ContextLimits {
                max_executable_bytes: self.max_executable_bytes,
                max_direct_digest_bytes: self.max_direct_digest_bytes,
                direct_digest_timeout_ms: self.direct_digest_timeout_ms,
                max_stdin_bytes: self.max_stdin_bytes,
                max_ttl_secs: self.max_ttl_secs,
                max_onetime_window_secs: self.max_onetime_window_secs,
                authorization_timeout_ms: self.authorization_timeout_ms,
            },
            features: ContextFeatures {
                direct_exec_checkpoint: trace_available,
                host_file_capabilities: trace_available,
                tty_modes: vec!["stdio".into()],
                stdin_policies: vec!["null".into(), "sha256".into()],
                grant_modes: vec!["one_time".into()],
            },
        })
    }

    fn validate_public_context_budget(&self) -> Result<()> {
        use crate::host::{
            Acquisition, BindingBundle, MapExtent, ObjectIdentity, Record, TargetBinding,
        };
        use std::collections::BTreeMap;

        const WORST_CASE_UUID: &str = "0192d8f4-0000-7000-8000-000000000001";
        let host_id = format!("sigrun-host:sha256:{}", "0".repeat(64));
        let max_id = ObjectIdentity {
            device: u64::MAX.to_string(),
            inode: u64::MAX.to_string(),
        };
        let mut executable_roots = BTreeMap::new();
        for path in &self.csr_allowed_executable_dirs {
            let text = path
                .to_str()
                .ok_or_else(|| CoreError::Config("non-UTF-8 executable root".into()))?;
            executable_roots.insert(text.to_owned(), max_id.clone());
        }
        let mut namespaces = BTreeMap::new();
        for name in ["cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts"] {
            namespaces.insert(name.to_owned(), max_id.clone());
        }
        let acquisition = Acquisition {
            schema: "sigrund.host-acquisition.v1".into(),
            daemon_epoch: WORST_CASE_UUID.into(),
            instance_id: WORST_CASE_UUID.into(),
            boot_id: WORST_CASE_UUID.into(),
            root: max_id,
            executable_roots,
            namespaces,
            uid_map: vec![MapExtent {
                inside: 0,
                outside: 0,
                length: u64::from(u32::MAX),
            }],
            gid_map: vec![MapExtent {
                inside: 0,
                outside: 0,
                length: u64::from(u32::MAX),
            }],
            setgroups: "allow".into(),
        };
        let context_sha256 = acquisition.sha256().map_err(|e| {
            CoreError::Config(format!("public context acquisition exceeds bounds: {e}"))
        })?;
        const MAX_JCS_U64: u64 = (1u64 << 53) - 1;
        let composefs_mounts = if self.digest_direct.allow_admin_trusted_composefs {
            vec![MAX_JCS_U64]
        } else {
            Vec::new()
        };
        let mut host_bundles = Vec::with_capacity(self.host_profiles.len());
        for profile in &self.host_profiles {
            let profile_sha256 = profile
                .sha256()
                .map_err(|e| CoreError::Config(format!("host profile exceeds bounds: {e}")))?;
            let bundle = BindingBundle {
                admin_trusted_composefs_mounts: composefs_mounts.clone(),
                schema: "sigrund.host-binding-bundle.v1".into(),
                host_id: host_id.clone(),
                target_binding: TargetBinding {
                    kind: "host".into(),
                    daemon_epoch: WORST_CASE_UUID.into(),
                    instance_id: WORST_CASE_UUID.into(),
                    description: "Host execution environment".into(),
                    context_sha256: context_sha256.clone(),
                },
                acquisition: acquisition.clone(),
                profile_sha256,
                constraints: profile.clone(),
            };
            bundle.canonical().map_err(|e| {
                CoreError::Config(format!("host binding bundle exceeds bounds: {e}"))
            })?;
            host_bundles.push(bundle);
        }
        // `false` serializes as 5 bytes ("false") vs 4 bytes ("true"), giving
        // the strict worst-case canonical byte length for `PublicContext`.
        let public = self.public_context(&host_id, host_bundles, false)?;
        public
            .canonical()
            .map_err(|e| CoreError::Config(format!("public context exceeds wire bounds: {e}")))?;
        Ok(())
    }
}

fn sorted_unique<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn valid_capability(capability: &str) -> bool {
    const CAPS: &[&str] = &[
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_DAC_READ_SEARCH",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETPCAP",
        "CAP_LINUX_IMMUTABLE",
        "CAP_NET_BIND_SERVICE",
        "CAP_NET_BROADCAST",
        "CAP_NET_ADMIN",
        "CAP_NET_RAW",
        "CAP_IPC_LOCK",
        "CAP_IPC_OWNER",
        "CAP_SYS_MODULE",
        "CAP_SYS_RAWIO",
        "CAP_SYS_CHROOT",
        "CAP_SYS_PTRACE",
        "CAP_SYS_PACCT",
        "CAP_SYS_ADMIN",
        "CAP_SYS_BOOT",
        "CAP_SYS_NICE",
        "CAP_SYS_RESOURCE",
        "CAP_SYS_TIME",
        "CAP_SYS_TTY_CONFIG",
        "CAP_MKNOD",
        "CAP_LEASE",
        "CAP_AUDIT_WRITE",
        "CAP_AUDIT_CONTROL",
        "CAP_SETFCAP",
        "CAP_MAC_OVERRIDE",
        "CAP_MAC_ADMIN",
        "CAP_SYSLOG",
        "CAP_WAKE_ALARM",
        "CAP_BLOCK_SUSPEND",
        "CAP_AUDIT_READ",
        "CAP_PERFMON",
        "CAP_BPF",
        "CAP_CHECKPOINT_RESTORE",
    ];
    CAPS.contains(&capability)
}

fn safe_root_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    // Inspect the original spelling: Path::components normalizes away `.`.
    let Some(relative) = raw.strip_prefix('/') else {
        return false;
    };
    relative
        .split('/')
        .all(|component| !matches!(component, "" | "." | ".."))
}

fn valid_https_url(value: &str) -> bool {
    let Some(authority_and_path) = value.strip_prefix("https://") else {
        return false;
    };
    if authority_and_path.is_empty()
        || authority_and_path.contains(['#', '@', ' ', '\t', '\r', '\n'])
    {
        return false;
    }
    let authority = authority_and_path
        .split(['/', '?'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            let Ok(port) = port.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
            host
        }
        Some((_, _)) if authority.matches(':').count() == 1 => return false,
        _ => authority,
    };
    valid_dns_name(host)
}

fn valid_dns_name(value: &str) -> bool {
    if value.is_empty() || value.len() > 255 || value.starts_with('.') || value.ends_with('.') {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn one() -> u32 {
    1
}
fn two() -> u32 {
    2
}
fn four() -> u32 {
    4
}
fn five() -> u32 {
    5
}
fn eight() -> u32 {
    8
}
fn sixteen() -> u32 {
    16
}
fn sixty() -> u32 {
    60
}
fn sixty_four() -> u32 {
    64
}
fn default_hook_uid() -> u32 {
    65_534
}
fn default_hook_gid() -> u32 {
    65_534
}
fn default_hook_timeout() -> u32 {
    25_000
}
fn default_snapshot_global() -> u64 {
    536_870_912
}
fn default_snapshot_uid() -> u64 {
    134_217_728
}
fn default_executable() -> u64 {
    67_108_864
}
fn default_stdin() -> u64 {
    16_777_216
}
fn default_request_deadline() -> u32 {
    5_000
}
fn default_memory() -> u64 {
    268_435_456
}
fn default_pids() -> u64 {
    128
}
fn default_collector_timeout() -> u32 {
    3_000
}
fn audit_max() -> u64 {
    65_536
}
fn default_onetime_window() -> u64 {
    3_600
}
fn default_ttl() -> u64 {
    31_536_000
}

fn default_admissions_global() -> u32 {
    256
}
fn default_pending_audits() -> u32 {
    128
}
fn default_shutdown_grace() -> u32 {
    10_000
}
fn default_audit_high_water() -> u64 {
    1_073_741_824
}
fn default_audit_free() -> u64 {
    67_108_864
}

fn default_direct_digest_bytes() -> u64 {
    268_435_456
}
fn default_direct_digest_timeout() -> u32 {
    5_000
}

fn default_authorization_timeout() -> u32 {
    120_000
}

fn validate_namespace_policy(
    profiles: &[crate::namespace::Constraints],
    rules: &[crate::namespace::ScopedRule],
) -> Result<()> {
    use crate::namespace::Contract;
    if profiles.len() > 16 || rules.len() > 64 {
        return Err(CoreError::Config("namespace policy exceeds bounds".into()));
    }
    let mut names = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for profile in profiles {
        profile.validate()?;
        if !names.insert(&profile.profile_id) {
            return Err(CoreError::Config("duplicate namespace profile".into()));
        }
        hashes.insert(profile.sha256()?);
    }
    for rule in rules {
        rule.validate()?;
        if (!rule.target_scope.starts_with("registered:") && rule.target_scope != "self")
            || !hashes.contains(&rule.profile_sha256)
        {
            return Err(CoreError::Config(
                "namespace rule requires a supported scope and configured profile".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn experimental_namespace_limits_must_fit_daemon_before_admission() {
        use crate::namespace::Contract;
        let mut config = valid();
        let profile = crate::namespace::Constraints::parse(include_bytes!(
            "../tests/fixtures/namespace/experimental-constraints.json"
        ))
        .unwrap();
        config.namespace_profiles = vec![profile];
        config.validate().unwrap();
        for field in ["memory", "swap", "pids"] {
            let mut changed = config.clone();
            let profile = &mut changed.namespace_profiles[0];
            match field {
                "memory" => profile.memory_max = changed.job_memory_max_bytes + 1,
                "swap" => profile.memory_swap_max = changed.job_memory_swap_max_bytes + 1,
                "pids" => changed.job_pids_max = u64::from(profile.pids_max) - 1,
                _ => unreachable!(),
            }
            assert!(
                changed
                    .validate()
                    .unwrap_err()
                    .to_string()
                    .contains("namespace profile limits"),
                "{field}"
            );
        }
    }

    #[test]
    fn namespace_policy_requires_exact_configured_profile_and_registered_scope() {
        use crate::namespace::Contract;
        let mut config = valid();
        let profile = crate::namespace::Constraints::parse(include_bytes!(
            "../tests/fixtures/namespace/constraints.json"
        ))
        .unwrap();
        let hash = profile.sha256().unwrap();
        config.namespace_profiles.push(profile.clone());
        config.namespace_rules.push(crate::namespace::ScopedRule {
            requester_uids: vec![1000],
            target_scope: "registered:B".into(),
            target_uids: vec![12001],
            target_gids: vec![12001],
            supplementary_gids: vec![],
            profile_sha256: hash,
            cross_owner: false,
        });
        config.validate().unwrap();
        config.namespace_rules[0].target_scope = "host".into();
        assert!(config.validate().is_err());
        config.namespace_rules[0].target_scope = "registered:B".into();
        config.namespace_rules[0].profile_sha256 = "00".repeat(32);
        assert!(config.validate().is_err());
        config.namespace_rules.clear();
        config.namespace_profiles.push(profile);
        assert!(config.validate().is_err());
    }

    #[test]
    fn namespace_only_signer_has_no_implicit_host_authority() {
        use crate::namespace::Contract;
        let mut config = valid();
        let profile = crate::namespace::Constraints::parse(include_bytes!(
            "../tests/fixtures/namespace/constraints.json"
        ))
        .unwrap();
        let rule = crate::namespace::ScopedRule {
            requester_uids: vec![1001],
            target_scope: "registered:B".into(),
            target_uids: vec![12001],
            target_gids: vec![12001],
            supplementary_gids: vec![],
            profile_sha256: profile.sha256().unwrap(),
            cross_owner: false,
        };
        config.namespace_profiles.push(profile);
        config.namespace_rules.push(rule.clone());
        let text = r#"
            [[signers]]
            signer_id = "namespace-only"
            type = "raw-ed25519"
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_requester_uids = [1001]
            allowed_capabilities = []
            allowed_modes = ["one_time"]
            max_ttl_secs = 120
            allowed_executable_dirs = ["/usr/bin", "/usr/sbin"]
        "#;
        let mut policy = SignerPolicyFile::from_toml(text.as_bytes()).unwrap();
        assert!(policy.validate_against(&config).is_err());
        policy.signers[0].namespace_rules.push(rule);
        policy.validate_against(&config).unwrap();
        assert!(policy.signers[0].host_rules.is_empty());
        assert!(policy.signers[0].allowed_target_uids.is_empty());
        assert!(policy.signers[0].allowed_target_gids.is_empty());
        assert!(policy.signers[0].allowed_supplementary_gids.is_empty());
        policy.signers[0].namespace_rules[0].target_scope = "host".into();
        assert!(policy.validate_against(&config).is_err());
    }

    fn valid() -> DaemonConfig {
        DaemonConfig {
            version: "3.0".into(),
            namespace_profiles: vec![],
            namespace_rules: vec![],
            host_limits: Default::default(),
            host_profiles: vec![{
                use crate::host::Record;
                crate::host::Constraints::parse(include_bytes!(
                    "../tests/fixtures/v3-host/constraints.json"
                ))
                .unwrap()
            }],
            host_rules: vec![crate::host::ScopedRule {
                requester_uids: vec![1001],
                target_scope: "host".into(),
                target_uids: vec![0, 33],
                target_gids: vec![0, 33],
                supplementary_gids: vec![33, 104],
                profile_sha256: "6135f3b7915f316b816bc26eed46aaa0d2028966850bc769cb69ab169981ffb5"
                    .into(),
                cross_owner: true,
            }],
            digest_direct: DigestDirectConfig::default(),
            admin_trusted_composefs_mounts: vec![],
            executable_trust_models: crate::executable::default_models(),
            mvp: None,
            allow_same_uid_elevation: false,
            require_remote_audit_ack: false,
            csr_allowed_executable_dirs: vec![
                PathBuf::from("/usr/bin"),
                PathBuf::from("/usr/sbin"),
            ],
            sigrun_hook_uid: 65534,
            sigrun_hook_gid: 65534,
            max_active_hooks_per_uid: 1,
            max_active_hooks_global: 8,
            hook_invocations_per_uid: 5,
            hook_window_secs: 60,
            hook_timeout_ms: 25_000,
            max_active_sockets_global: 64,
            max_active_sockets_per_uid: 4,
            max_io_workers_global: 16,
            max_io_workers_per_uid: 2,
            snapshot_ram_global_bytes: 536_870_912,
            snapshot_ram_per_uid_bytes: 134_217_728,
            max_executable_bytes: 67_108_864,
            max_direct_digest_bytes: default_direct_digest_bytes(),
            direct_digest_timeout_ms: default_direct_digest_timeout(),
            max_stdin_bytes: 16_777_216,
            authorization_timeout_ms: 120_000,
            request_deadline_ms: 5_000,
            request_admissions_global: 256,
            request_admissions_per_uid: 16,
            admission_window_secs: 60,
            max_pending_audits_global: 128,
            max_pending_audits_per_uid: 8,
            shutdown_grace_ms: 10_000,
            audit_log_high_water_bytes: 1_073_741_824,
            audit_min_free_bytes: 67_108_864,
            job_memory_max_bytes: 268_435_456,
            job_memory_swap_max_bytes: 0,
            job_pids_max: 128,
            collector_base_url: "https://collector.example.invalid".into(),
            collector_server_name: "collector.example.invalid".into(),
            collector_ca_file: "/etc/sigrund/collector-ca.pem".into(),
            collector_client_cert_file: "/etc/sigrund/collector-client.crt".into(),
            collector_client_key_file: "/etc/sigrund/collector-client.key".into(),
            collector_key_id: "collector-v1".into(),
            collector_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            collector_rpc_timeout_ms: 3_000,
            audit_record_max_bytes: 65_536,
            max_onetime_window_secs: 3_600,
            max_ttl_secs: 31_536_000,
        }
    }

    #[test]
    fn validates_executable_root_spelling_without_normalization() {
        for root in ["/usr/bin", "/usr/sbin", "/opt/bin"] {
            let mut cfg = valid();
            cfg.csr_allowed_executable_dirs = vec![PathBuf::from(root)];
            assert!(cfg.validate().is_ok(), "valid root: {root}");
        }
        for root in [
            "/usr/./bin",
            "/./usr/bin",
            "/usr/bin/.",
            "/usr/../bin",
            "/usr//bin",
            "//usr/bin",
            "/usr/bin/",
            "/",
            "usr/bin",
            "",
        ] {
            let mut cfg = valid();
            cfg.csr_allowed_executable_dirs = vec![PathBuf::from(root)];
            assert!(cfg.validate().is_err(), "invalid root: {root}");
        }
    }

    #[test]
    fn rejects_unsafe_roots_and_ceilings() {
        let mut cfg = valid();
        cfg.csr_allowed_executable_dirs = vec![PathBuf::from("/usr/../bin")];
        assert!(cfg.validate().is_err());
        let mut cfg = valid();
        cfg.max_io_workers_global = 17;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_malformed_collector_endpoint_and_server_name() {
        let mut cfg = valid();
        cfg.collector_base_url = "https://".into();
        assert!(cfg.validate().is_err());
        let mut cfg = valid();
        cfg.collector_server_name = "collector host".into();
        assert!(cfg.validate().is_err());
        let mut cfg = valid();
        cfg.collector_base_url = "https://collector.example.invalid:0".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn reload_publishes_new_generation_without_mutating_old_snapshot() {
        let store = PolicyStore::new(valid());
        let old = store.current();
        let mut replacement = valid();
        replacement.max_active_hooks_global = 2;
        let new = store.reload(replacement).unwrap();
        assert_eq!(old.number, 1);
        assert_eq!(old.config.max_active_hooks_global, 8);
        assert_eq!(new.number, 2);
        assert_eq!(new.config.max_active_hooks_global, 2);
    }

    #[test]
    fn rejects_configurations_whose_public_context_exceeds_wire_bounds() {
        use crate::host::Record;

        // 1. More than 64 executable roots is rejected upfront.
        let mut too_many_roots = valid();
        too_many_roots.csr_allowed_executable_dirs = (0..65)
            .map(|i| PathBuf::from(format!("/opt/root-{i:03}")))
            .collect();
        assert!(too_many_roots.validate().is_err());

        // 2. Multi-profile deployment within the 256 KiB public context cap passes.
        let mut within_bounds = valid();
        let base_profile = within_bounds.host_profiles[0].clone();
        within_bounds.host_profiles = (0..16)
            .map(|i| {
                let mut profile = base_profile.clone();
                profile.profile_id = format!("host-profile-{i:02}");
                profile
            })
            .collect();
        within_bounds.host_rules[0].profile_sha256 =
            within_bounds.host_profiles[0].sha256().unwrap();
        within_bounds.csr_allowed_executable_dirs = (0..16)
            .map(|i| PathBuf::from(format!("/opt/service-{i:02}/bin")))
            .collect();
        within_bounds.validate().unwrap();

        // 3. 16 host profiles * 64 ~280-byte roots keeps each individual bundle
        // under 64 KiB (~22 KiB), but the combined `PublicContext` (~360 KiB)
        // exceeds the 256 KiB wire ceiling and must fail `DaemonConfig::validate`.
        let mut oversized = within_bounds.clone();
        let prefix = "a".repeat(260);
        oversized.csr_allowed_executable_dirs = (0..64)
            .map(|i| PathBuf::from(format!("/opt/{prefix}/root-{i:02}")))
            .collect();
        let err = oversized.validate().unwrap_err().to_string();
        assert!(
            err.contains("public context exceeds wire bounds"),
            "unexpected error: {err}"
        );
    }
}
