// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::process::Command;

#[test]
fn configuration_inspection_preserves_state_and_redacts_errors() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("indexer.toml");
    let invoke = |operation: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oan-trust-indexer"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("OAN_INDEXER") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(directory.path())
            .args(["--config", path.to_str().unwrap(), operation])
            .output()
            .unwrap()
    };
    assert!(invoke("init-config").status.success());
    assert!(invoke("check-config").status.success());
    let printed = invoke("print-effective-config");
    assert!(printed.status.success());
    let view: serde_json::Value = serde_json::from_slice(&printed.stdout).unwrap();
    assert_eq!(view["config"]["chain"]["grpc_endpoint"], "<redacted>");
    assert!(view.get("sources").is_some());
    std::fs::write(&path, "[unknown]\nvalue='private-secret'").unwrap();
    let invalid = invoke("check-config");
    assert!(!invalid.status.success());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("private-secret"));
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}
