use std::process::Command;

use serde_json::Value;
use shunt_console_core::{ConsoleStore, ConsoleStoreConfig, InitialBootstrapInput};

#[tokio::test]
async fn shunt_console_audit_verify_cli_detects_sqlite_tampering_and_exits_nonzero() {
    let base_tmp = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&base_tmp).unwrap();
    let db_path = base_tmp.join(format!("cli-audit-tamper-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    let db_url = format!("sqlite://{}", db_path.display());

    let store = ConsoleStore::connect(ConsoleStoreConfig {
        database_url: db_url.clone(),
        master_key_encoded: None,
    })
    .await
    .unwrap();
    let _ = store
        .initial_bootstrap(InitialBootstrapInput {
            admin_email: "admin@acme.test".to_owned(),
            admin_name: "Admin".to_owned(),
            admin_password: "super-secret-password".to_owned(),
            org_slug: "acme".to_owned(),
            org_name: "Acme".to_owned(),
            cluster_slug: "prod".to_owned(),
            cluster_name: "Prod".to_owned(),
            environment: "production".to_owned(),
            import_toml: None,
            auto_publish: true,
        })
        .await
        .unwrap();
    drop(store);

    let bin = env!("CARGO_BIN_EXE_shunt-console");

    // 1. Clean DB -> exit 0, valid: true
    let ok_out = Command::new(bin)
        .args(["audit", "verify", "--db", &db_url])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "expected exit 0 on clean DB: stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["valid"], true);

    // 2. Tamper seq=2 directly in SQLite -> exit non-zero, valid: false, first_tampered_seq: 2
    let tamper_out = Command::new("sqlite3")
        .arg(&db_path)
        .arg("UPDATE admin_audit_log SET diff_json = '{\"tampered\":true}' WHERE seq = 2;")
        .output()
        .unwrap();
    assert!(
        tamper_out.status.success(),
        "sqlite3 tamper failed: {}",
        String::from_utf8_lossy(&tamper_out.stderr)
    );

    let bad_out = Command::new(bin)
        .args(["audit", "verify", "--db", &db_url])
        .output()
        .unwrap();
    assert!(
        !bad_out.status.success(),
        "expected non-zero exit on tampered DB"
    );
    let bad_json: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);
    assert_eq!(bad_json["first_tampered_seq"].as_u64(), Some(2));

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}
