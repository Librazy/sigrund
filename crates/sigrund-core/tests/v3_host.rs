use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sigrund_core::{
    host::{Acquisition, BindingBundle, Constraints, Record},
    v3::{self, Hello, Warrant},
};
use ssh_key::{SshSig, encoding::Encode};
const PAYLOAD: &[u8] = include_bytes!("fixtures/v3-host/warrant.json");
const BUNDLE: &[u8] = include_bytes!("fixtures/v3-host/bundle.json");
fn changed(pointer: &str, value: Value) -> Vec<u8> {
    let mut w: Value = serde_json::from_slice(PAYLOAD).unwrap();
    *w.pointer_mut(pointer).unwrap() = value;
    sigrund_core::json::canonical_bytes(&w).unwrap()
}
#[test]
fn independent_host_records_bind_original_intent_and_two_different_digests() {
    let hashes: Value =
        serde_json::from_slice(include_bytes!("fixtures/v3-host/sha256.json")).unwrap();
    let a = Acquisition::parse(include_bytes!("fixtures/v3-host/acquisition.json")).unwrap();
    let c = Constraints::parse(include_bytes!("fixtures/v3-host/constraints.json")).unwrap();
    let b = BindingBundle::parse(BUNDLE).unwrap();
    let w = Warrant::parse_canonical(PAYLOAD).unwrap();
    assert_eq!(a.sha256().unwrap(), hashes["acquisition"]);
    assert_eq!(c.sha256().unwrap(), hashes["constraints"]);
    assert_eq!(b.sha256().unwrap(), hashes["bundle"]);
    assert_eq!(w.sha256().unwrap(), hashes["warrant"]);
    assert_eq!(w.intent.sha256().unwrap(), hashes["intent"]);
    assert_eq!(
        w.execution_binding().unwrap().canonical().unwrap(),
        include_bytes!("fixtures/v3-host/execution-binding.json")
    );
    assert_eq!(
        w.execution_binding().unwrap().sha256().unwrap(),
        hashes["execution-binding"]
    );
    assert_ne!(
        w.sha256().unwrap(),
        w.execution_binding().unwrap().sha256().unwrap()
    );
    w.verify_bundle(&b).unwrap();
    let changed = Warrant::parse_canonical(&changed("/execution_context/target_uid", json!(99)));
    assert!(changed.is_err());
    assert!(sigrund_core::warrant::CanonicalWarrant::parse(PAYLOAD).is_ok());
}
#[test]
fn v3_openssh_signature_rejects_other_domains_and_signed_substitutions() {
    let sig = SshSig::from_pem(include_bytes!("fixtures/v3-host/warrant.sshsig")).unwrap();
    let key = include_str!("fixtures/v3-host/signer.pub");
    let encoded = STANDARD.encode(sig.encode_vec().unwrap());
    assert_eq!(
        sigrund_core::crypto::pae(sigrund_core::host::PAYLOAD_TYPE, PAYLOAD),
        include_bytes!("fixtures/v3-host/warrant.pae")
    );
    v3::verify_ssh_signature("ssh-ed25519", key, &encoded, PAYLOAD, false, false).unwrap();
    assert!(
        sigrund_core::crypto::verify_ssh_signature(
            "ssh-ed25519",
            key,
            &encoded,
            "application/vnd.sigrun.warrant.v2+json",
            PAYLOAD,
            false,
            false
        )
        .is_err()
    );
    for (path, value) in [
        (
            "/target_binding/instance_id",
            json!("0192d8f4-0000-7000-8000-000000000003"),
        ),
        (
            "/target_binding/daemon_epoch",
            json!("0192d8f4-0000-7000-8000-000000000003"),
        ),
        (
            "/security_constraints/profile_sha256",
            json!("f".repeat(64)),
        ),
        ("/requester_uid", json!(1002)),
        ("/command/executable_trust/sha256", json!("f".repeat(64))),
    ] {
        assert!(
            v3::verify_ssh_signature(
                "ssh-ed25519",
                key,
                &encoded,
                &changed(path, value),
                false,
                false
            )
            .is_err(),
            "{path}"
        );
    }
}
#[test]
fn strict_host_contracts_reject_version_shape_intent_and_numeric_overrides() {
    for (path, value) in [
        ("/version", json!("2.0")),
        ("/version", json!("4.0")),
        ("/intent/target/kind", json!("self")),
        (
            "/intent/target",
            json!({"kind":"process","pid":1,"pid_scope":"daemon"}),
        ),
        (
            "/intent/account",
            json!({"kind":"numeric","uid":1001,"gid":1001,"supplementary_gids":[],"name":"root"}),
        ),
        ("/execution_context/target_gid", json!(0)),
        ("/execution_context/env_exact", json!({"PATH":"/tmp"})),
        ("/execution_context/post_exec_capabilities", Value::Null),
        (
            "/approval_exec_id",
            json!("0192d8f4-0000-7000-8000-000000000003"),
        ),
        ("/intent_sha256", json!("f".repeat(64))),
        ("/policy/not_after", json!(1)),
    ] {
        assert!(
            Warrant::parse_canonical(&changed(path, value)).is_err(),
            "{path}"
        );
    }
    let mut w: Value = serde_json::from_slice(PAYLOAD).unwrap();
    w.as_object_mut().unwrap().remove("approval_exec_id");
    assert!(Warrant::parse(&serde_json::to_vec(&w).unwrap()).is_err());
    let duplicate =
        String::from_utf8(PAYLOAD.to_vec())
            .unwrap()
            .replacen('{', "{\"version\":\"3.0\",", 1);
    assert!(Warrant::parse(duplicate.as_bytes()).is_err());
    assert!(Warrant::parse_canonical(&[PAYLOAD, b"\n"].concat()).is_err());
}
#[test]
fn approval_bundle_rejects_stale_instance_profile_and_unavailable_enforcement() {
    let w = Warrant::parse_canonical(PAYLOAD).unwrap();
    let mut bundle = BindingBundle::parse(BUNDLE).unwrap();
    bundle.acquisition.instance_id = "0192d8f4-0000-7000-8000-000000000003".into();
    bundle.target_binding.instance_id = bundle.acquisition.instance_id.clone();
    bundle.target_binding.context_sha256 = bundle.acquisition.sha256().unwrap();
    bundle.validate().unwrap();
    assert!(w.verify_bundle(&bundle).is_err());
    for (key, value) in [
        ("securebits", json!(15)),
        ("capabilities", json!(["CAP_SYS_ADMIN"])),
        ("verify_exec_stop", json!(true)),
        ("lsm", json!("enforcing_selinux")),
        ("seccomp", json!("inherited")),
        ("join_namespaces", json!(["user"])),
    ] {
        let mut c: Value =
            serde_json::from_slice(include_bytes!("fixtures/v3-host/constraints.json")).unwrap();
        c[key] = value;
        assert!(Constraints::parse(&serde_json::to_vec(&c).unwrap()).is_err());
    }
}
#[test]
fn thin_wire_is_strict_and_cannot_carry_resolved_evidence_or_legacy_context() {
    let w = Warrant::parse_canonical(PAYLOAD).unwrap();
    let mut hello = json!({"version":"3.0","mode":"thin_csr","tty_mode":"stdio","caller_env":{},"intent":w.intent});
    Hello::parse(&serde_json::to_vec(&hello).unwrap()).unwrap();
    hello["intent"]["execution_context"]["target_uid"] = json!(0);
    assert!(Hello::parse(&serde_json::to_vec(&hello).unwrap()).is_err());
    hello["intent"]["execution_context"]
        .as_object_mut()
        .unwrap()
        .remove("target_uid");
    hello["version"] = json!("2.0");
    assert!(Hello::parse(&serde_json::to_vec(&hello).unwrap()).is_err());
}

#[test]
fn context_is_target_independent_and_approval_display_includes_complete_records() {
    use sigrund_core::v3::{ContextQuery, PublicContext};
    ContextQuery::parse(br#"{"version":"3.1"}"#).unwrap();
    for raw in [
        br#"{"version":"2.0"}"#.as_slice(),
        br#"{"version":"3.0"}"#,
        br#"{"version":"3.1","target":{"kind":"host"}}"#,
        br#"{"version":"3.1","path":"/usr/bin/id"}"#,
    ] {
        assert!(ContextQuery::parse(raw).is_err());
    }
    let bundle = BindingBundle::parse(BUNDLE).unwrap();
    let context = json!({
        "version":"3.1",
        "host_id":format!("sigrun-host:sha256:{}", "1".repeat(64)),
        "policy_generation":1,
        "executable_trust_models":["digest_memfd"],
        "csr_allowed_executable_dirs":["/usr/bin"],
        "host_bundles":[bundle],
        "namespace_profiles":[],
        "limits":{"max_executable_bytes":67108864,"max_direct_digest_bytes":268435456,"direct_digest_timeout_ms":5000,"max_stdin_bytes":16777216,"max_ttl_secs":3600,"max_onetime_window_secs":3600,"authorization_timeout_ms":120000},
        "features":{"direct_exec_checkpoint":false,"host_file_capabilities":false,"tty_modes":["stdio"],"stdin_policies":["null","sha256"],"grant_modes":["one_time"]}
    });
    PublicContext::parse(&serde_json::to_vec(&context).unwrap()).unwrap();
    let w = Warrant::parse_canonical(PAYLOAD).unwrap();
    let bundle = BindingBundle::parse(BUNDLE).unwrap();
    let display = v3::approval_evidence(&w, &bundle).unwrap();
    let shown: Value = serde_json::from_str(&display).unwrap();
    assert_eq!(
        shown["security_constraints"],
        serde_json::to_value(&bundle.constraints).unwrap()
    );
    assert_eq!(
        shown["acquisition"],
        serde_json::to_value(&bundle.acquisition).unwrap()
    );
    assert_eq!(
        shown["original_intent"],
        serde_json::to_value(&w.intent).unwrap()
    );
    assert_eq!(
        shown["resolved_execution_context"],
        serde_json::to_value(&w.execution_context).unwrap()
    );
    let mut changed = bundle.clone();
    changed.constraints.memory_max /= 2;
    assert!(v3::approval_evidence(&w, &changed).is_err());

    // Profile capabilities act as an authority ceiling: subset requests pass,
    // while capabilities outside the profile ceiling fail bundle verification.
    let mut cap_bundle = bundle.clone();
    cap_bundle.constraints.capabilities = vec!["CAP_CHOWN".into(), "CAP_NET_BIND_SERVICE".into()];
    cap_bundle.profile_sha256 = cap_bundle.constraints.sha256().unwrap();
    let mut subset_warrant = w.clone();
    subset_warrant.security_constraints.profile_sha256 = cap_bundle.profile_sha256.clone();
    subset_warrant.intent.execution_context.capabilities = vec!["CAP_CHOWN".into()];
    subset_warrant.execution_context.capabilities = vec!["CAP_CHOWN".into()];
    subset_warrant.execution_context.post_exec_capabilities =
        Some(sigrund_core::executable::CapabilitySets::ordinary(
            &subset_warrant.execution_context.capabilities,
        ));
    subset_warrant.intent_sha256 = subset_warrant.intent.sha256().unwrap();
    subset_warrant.verify_bundle(&cap_bundle).unwrap();

    let mut superset_warrant = subset_warrant.clone();
    superset_warrant.intent.execution_context.capabilities = vec!["CAP_DAC_OVERRIDE".into()];
    superset_warrant.execution_context.capabilities = vec!["CAP_DAC_OVERRIDE".into()];
    superset_warrant.execution_context.post_exec_capabilities =
        Some(sigrund_core::executable::CapabilitySets::ordinary(
            &superset_warrant.execution_context.capabilities,
        ));
    superset_warrant.intent_sha256 = superset_warrant.intent.sha256().unwrap();
    assert!(superset_warrant.verify_bundle(&cap_bundle).is_err());
}

#[test]
fn host_scope_and_cross_owner_permission_are_independent_of_numeric_ceilings() {
    use sigrund_core::host::{Account, ScopedRule};
    let mut rule = ScopedRule {
        requester_uids: vec![1000],
        target_scope: "host".into(),
        target_uids: vec![0],
        target_gids: vec![0],
        supplementary_gids: vec![],
        profile_sha256: "a".repeat(64),
        cross_owner: false,
    };
    assert!(!rule.permits(1000, 0, 0, &[], &"a".repeat(64)));
    rule.cross_owner = true;
    assert!(rule.permits(1000, 0, 0, &[], &"a".repeat(64)));
    assert!(!rule.permits(1000, 0, 0, &[1], &"a".repeat(64)));
    assert!(!rule.permits(1000, 0, 0, &[], &"b".repeat(64)));
    rule.target_scope = "registered:container".into();
    assert!(!rule.permits(1000, 0, 0, &[], &"a".repeat(64)));
    assert!(
        Account::Numeric {
            uid: 1,
            gid: 1,
            supplementary_gids: vec![2, 2]
        }
        .validate()
        .is_err()
    );
    assert!(
        Account::Name {
            name: "root\nforged approval".into()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn private_binding_retains_bounded_composefs_enrollment() {
    let mut bundle = BindingBundle::parse(BUNDLE).unwrap();
    bundle.admin_trusted_composefs_mounts = vec![1234];
    let parsed = BindingBundle::parse(&bundle.canonical().unwrap()).unwrap();
    assert_eq!(parsed.admin_trusted_composefs_mounts, vec![1234]);
    bundle.admin_trusted_composefs_mounts = vec![0];
    assert!(bundle.validate().is_err());
    bundle.admin_trusted_composefs_mounts = vec![1234, 5678];
    assert!(bundle.validate().is_err());
}

#[test]
fn production_hello_paths_share_wire_bytes_and_reject_the_same_substitutions() {
    use sigrund_core::protocol::ClientHello;
    let warrant = Warrant::parse_canonical(PAYLOAD).unwrap();
    let envelope = json!({
        "payloadType":sigrund_core::host::PAYLOAD_TYPE,
        "payload":STANDARD.encode(PAYLOAD),
        "signatures":[{"keyid":"root-test","sig":STANDARD.encode(b"signature")}]
    });
    for document in [
        json!({"version":"3.0","mode":"thin_csr","tty_mode":"stdio","caller_env":{},"intent":warrant.intent}),
        json!({"version":"3.0","mode":"full_csr","tty_mode":"stdio","caller_env":{},"csr_payload":std::str::from_utf8(PAYLOAD).unwrap()}),
        json!({"version":"3.0","mode":"signed","tty_mode":"stdio","caller_env":{},"dsse_envelope":envelope}),
    ] {
        let bytes = sigrund_core::json::canonical_bytes(&document).unwrap();
        let wire = Hello::parse(&bytes).unwrap();
        let normalized = ClientHello::parse_request(&bytes).unwrap();
        assert_eq!(
            normalized.original_intent().unwrap().sha256().unwrap(),
            warrant.intent_sha256
        );
        assert_eq!(sigrund_core::json::canonical_bytes(&wire).unwrap(), bytes);
        assert_eq!(
            sigrund_core::json::canonical_bytes(&normalized).unwrap(),
            bytes
        );
        for (field, value) in [
            ("version", json!("4.0")),
            ("tty_mode", json!("pty")),
            ("caller_env", json!({"X":"substituted"})),
            ("extra", json!(true)),
        ] {
            let mut changed = document.clone();
            changed[field] = value;
            let changed = serde_json::to_vec(&changed).unwrap();
            assert!(Hello::parse(&changed).is_err(), "{field}");
            assert!(ClientHello::parse_request(&changed).is_err(), "{field}");
        }
        let duplicate = [b"{\"version\":\"3.0\",".as_slice(), &bytes[1..]].concat();
        assert!(Hello::parse(&duplicate).is_err());
        assert!(ClientHello::parse_request(&duplicate).is_err());
    }
}

#[test]
fn public_context_uses_one_schema_and_validates_published_profiles() {
    use sigrund_core::{
        namespace::{Constraints as NamespaceConstraints, Contract},
        protocol::{PublicContext, parse_strict},
    };
    let bundle = BindingBundle::parse(BUNDLE).unwrap();
    let ns_constraints = NamespaceConstraints::parse(include_bytes!(
        "fixtures/namespace/experimental-constraints.json"
    ))
    .unwrap();
    let ns_sha = ns_constraints.sha256().unwrap();
    let context = json!({
        "version":"3.1",
        "host_id":format!("sigrun-host:sha256:{}", "1".repeat(64)),
        "policy_generation":1,
        "executable_trust_models":["digest_memfd"],
        "csr_allowed_executable_dirs":["/usr/bin"],
        "host_bundles":[bundle],
        "namespace_profiles":[{"constraints":ns_constraints,"profile_sha256":ns_sha}],
        "limits":{"max_executable_bytes":67108864,"max_direct_digest_bytes":268435456,"direct_digest_timeout_ms":5000,"max_stdin_bytes":16777216,"max_ttl_secs":3600,"max_onetime_window_secs":3600,"authorization_timeout_ms":120000},
        "features":{"direct_exec_checkpoint":false,"host_file_capabilities":false,"tty_modes":["stdio"],"stdin_policies":["null","sha256"],"grant_modes":["one_time"]}
    });
    let bytes = serde_json::to_vec(&context).unwrap();
    let production: PublicContext = parse_strict(&bytes).unwrap();
    production.validate().unwrap();
    let contract: v3::PublicContext = production;
    assert_eq!(serde_json::to_value(contract).unwrap(), context);
    // Models express policy eligibility. Runtime checkpoint availability is a
    // separate input to local preparation and must preserve thin fallback.
    let mut independent_ttl = context.clone();
    independent_ttl["limits"]["max_ttl_secs"] = json!(600);
    independent_ttl["limits"]["max_onetime_window_secs"] = json!(3600);
    PublicContext::parse(&serde_json::to_vec(&independent_ttl).unwrap()).unwrap();
    let mut unavailable_checkpoint = context.clone();
    unavailable_checkpoint["executable_trust_models"] = json!(["ctime", "digest_memfd"]);
    PublicContext::parse(&serde_json::to_vec(&unavailable_checkpoint).unwrap()).unwrap();
    let mut unknown_field = context.clone();
    unknown_field["features"]["unexpected_field"] = json!(true);
    assert!(parse_strict::<PublicContext>(&serde_json::to_vec(&unknown_field).unwrap()).is_err());
    for (pointer, value) in [
        ("/version", json!("3.0")),
        ("/csr_allowed_executable_dirs", json!(["/other"])),
        ("/host_bundles", json!([])),
        (
            "/namespace_profiles/0/profile_sha256",
            json!("0".repeat(64)),
        ),
        ("/limits/max_executable_bytes", json!(0)),
        ("/limits/authorization_timeout_ms", json!(999)),
        ("/features/tty_modes", json!(["pty"])),
    ] {
        let mut changed = context.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(
            PublicContext::parse(&serde_json::to_vec(&changed).unwrap()).is_err(),
            "{pointer}"
        );
    }
}
