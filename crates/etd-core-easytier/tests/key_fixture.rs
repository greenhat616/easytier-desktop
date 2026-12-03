//! Ephemeral key material for the isolated privileged proof, not a product API.
use std::path::PathBuf;

/// A private runner-only fixture, never a product or command-line key source.
#[test]
#[ignore = "generates ephemeral material in a private disposable CI directory"]
fn proof_generate_key_material() {
    use easytier_core::config::normalize_secure_mode_config;
    use easytier_proto::common::SecureModeConfig;
    use std::{env, fs::OpenOptions, io::Write};

    assert!(cfg!(all(windows, target_arch = "x86_64")));
    assert_eq!(
        env::var("GITHUB_REF_NAME").as_deref(),
        Ok("wbs/CA-windows-key-proof")
    );
    assert!(matches!(
        env::var("ETD_WINDOWS_KEY_ROW").as_deref(),
        Ok("own_keys" | "credential" | "managed_credentials")
    ));
    assert_eq!(env::var("ETD_G2_CI").as_deref(), Ok("1"));
    assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let root = PathBuf::from(env::var_os("RUNNER_TEMP").expect("runner temp"));
    let root = root.canonicalize().expect("runner temp");
    let workspace = PathBuf::from(env::var_os("GITHUB_WORKSPACE").expect("runner workspace"))
        .canonicalize()
        .expect("runner workspace");
    assert_eq!(root.file_name(), Some(std::ffi::OsStr::new("_temp")));
    assert!(workspace.starts_with(root.parent().expect("runner work directory")));
    let path = PathBuf::from(env::var_os("ETD_G2_KEY_FILE").expect("private fixture file"));
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some("key-material.json")
    );
    assert!(
        path.parent()
            .unwrap()
            .canonicalize()
            .unwrap()
            .starts_with(root)
    );
    let keys: Vec<_> = (0..3)
        .map(|_| {
            let key = normalize_secure_mode_config(SecureModeConfig {
                enabled: true,
                local_private_key: None,
                local_public_key: None,
            })
            .expect("ephemeral key generation");
            serde_json::json!({"private": key.local_private_key.expect("private"),
                           "public": key.local_public_key.expect("public")})
        })
        .collect();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).expect("private fixture file");
    file.write_all(&serde_json::to_vec(&keys).expect("serialize fixture"))
        .expect("write fixture");
}
