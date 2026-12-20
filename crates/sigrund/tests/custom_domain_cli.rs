use sigrund_core::{host::Record, namespace::Contract};
use std::{fs, process::Command};
#[test]
fn export_resolves_a_candidate_before_its_digest_is_authorized() {
    let source: toml::Value = toml::from_str(include_str!(
        "../../../config/workload-profiles.toml.example"
    ))
    .unwrap();
    let mut profile: sigrund_core::host::Constraints =
        source["host_profiles"][0].clone().try_into().unwrap();
    let descriptor = include_str!("../../../config/selinux-domain.toml.example")
        .replace("REPLACE_WITH_CURRENT_POLICY_FINGERPRINT", &"a".repeat(64));
    profile.custom_domain = Some(sigrund::selinux_domains::parse(descriptor.as_bytes()).unwrap());
    profile.workload = None;
    profile.schema = "sigrund.host-custom-domain.v1".into();
    profile.verify_exec_stop = true;
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("candidate.toml");
    fs::write(
        &config,
        toml::to_string(&std::collections::BTreeMap::from([(
            "host_profiles",
            vec![&profile],
        )]))
        .unwrap(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sigrundctl"))
        .args(["profile", "export", &profile.profile_id, "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let exported: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        exported["profile"]["profile_sha256"],
        profile.sha256().unwrap()
    );
    assert_eq!(
        exported["profile"]["registration"]["registration_sha256"],
        profile.custom_domain.as_ref().unwrap().sha256().unwrap()
    );
    assert_eq!(exported["daemon_rules"], serde_json::json!([]));
    let output = Command::new(env!("CARGO_BIN_EXE_sigrundctl"))
        .args(["profile", "export", "missing", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn export_selects_the_target_scope_for_a_shared_profile_id() {
    let mut source: toml::Value = toml::from_str(include_str!(
        "../../../config/workload-profiles.toml.example"
    ))
    .unwrap();
    let id = "shared";
    source["host_profiles"][0]["profile_id"] = id.into();
    source["namespace_profiles"][0]["profile_id"] = id.into();
    let host: sigrund_core::host::Constraints =
        source["host_profiles"][0].clone().try_into().unwrap();
    let namespace: sigrund_core::namespace::Constraints =
        source["namespace_profiles"][0].clone().try_into().unwrap();
    let host_digest = host.sha256().unwrap();
    let namespace_digest = namespace.sha256().unwrap();
    source["host_rules"][0]["profile_sha256"] = host_digest.clone().into();
    source["namespace_rules"][0]["profile_sha256"] = namespace_digest.clone().into();
    let misplaced_host_rule = source["host_rules"][0].clone();
    let misplaced_namespace_rule = source["namespace_rules"][0].clone();
    source["host_rules"] = toml::Value::Array(vec![
        source["host_rules"][0].clone(),
        misplaced_namespace_rule,
    ]);
    source["namespace_rules"] = toml::Value::Array(vec![
        source["namespace_rules"][0].clone(),
        misplaced_host_rule,
    ]);
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("candidate.toml");
    fs::write(&config, toml::to_string(&source).unwrap()).unwrap();
    let export = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sigrundctl"));
        command
            .args(["profile", "export", id, "--config"])
            .arg(&config);
        command
    };
    let ambiguous = export().output().unwrap();
    assert!(!ambiguous.status.success());
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("specify --target"));
    for (target, digest, rule_scope) in [
        ("host", host_digest, "host"),
        ("namespace", namespace_digest, "self"),
    ] {
        let output = export().args(["--target", target]).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let exported: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(exported["profile"]["target"], target);
        assert_eq!(exported["profile"]["profile_sha256"], digest);
        let rules = exported["daemon_rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["target_scope"], rule_scope);
    }
    for (target, rules) in [("host", "host_rules"), ("namespace", "namespace_rules")] {
        let mut invalid = source.clone();
        invalid[rules][0]["target_uids"] = toml::Value::Array(vec![]);
        fs::write(&config, toml::to_string(&invalid).unwrap()).unwrap();
        let output = export().args(["--target", target]).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains(&format!("invalid matching {target} rule"))
        );
    }
    for (target, rules, bad_scope) in [
        ("host", "host_rules", "self"),
        ("namespace", "namespace_rules", "host"),
        ("namespace", "namespace_rules", "registered:bad/id"),
    ] {
        let mut invalid = source.clone();
        invalid[rules][0]["target_scope"] = bad_scope.into();
        fs::write(&config, toml::to_string(&invalid).unwrap()).unwrap();
        let output = export().args(["--target", target]).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains(&format!("invalid matching {target} rule"))
        );
    }
    let mut duplicate = source.clone();
    duplicate["namespace_profiles"] = toml::Value::Array(vec![]);
    let first_host = duplicate["host_profiles"][0].clone();
    duplicate["host_profiles"]
        .as_array_mut()
        .unwrap()
        .push(first_host);
    fs::write(&config, toml::to_string(&duplicate).unwrap()).unwrap();
    let output = export().output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ambiguous in the selected scope"),
        "{stderr}"
    );
    assert!(!stderr.contains("specify --target"), "{stderr}");
}

#[test]
fn descriptor_commands_reject_oversized_files_before_policy_checks() {
    let temporary = tempfile::tempdir().unwrap();
    let descriptor = temporary.path().join("oversized.toml");
    fs::File::create(&descriptor)
        .unwrap()
        .set_len(65537)
        .unwrap();
    for subcommand in ["check", "register"] {
        let output = Command::new(env!("CARGO_BIN_EXE_sigrundctl"))
            .args(["selinux-domain", subcommand])
            .arg(&descriptor)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("oversized domain descriptor"));
    }
}

#[test]
fn fingerprint_rejects_invalid_and_reserved_contexts_before_policy_checks() {
    for context in [
        "bad",
        "system_u:system_r:sigrund_daemon_t:s0",
        "system_u:system_r:sigrund_root_workload_t:s0",
        "system_u:system_r:acme_t:s0\n",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_sigrundctl"))
            .args(["selinux-domain", "fingerprint", context])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{context}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid registered SELinux domain"),
            "{context}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn profile_export_rejects_oversized_config_files() {
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("oversized.toml");
    fs::File::create(&config)
        .unwrap()
        .set_len(1_048_577)
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sigrundctl"))
        .args(["profile", "export", "any", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("input exceeds size bound"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
