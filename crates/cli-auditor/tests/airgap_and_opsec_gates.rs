#![forbid(unsafe_code)]

//! Mandatory blocking security, air-gap, OPSEC, and Strate B signature verification gates.

use std::fs;
use std::path::{Path, PathBuf};

use cli_auditor::{
    PINNED_AUTHORITY_PUBLIC_KEY_HEX, load_and_verify_registry, pinned_authority_pubkey,
    verify_revocation_index,
};
use forensic_types::{PluginClass, StaticRevocationIndex};
use serde::Deserialize;

const NETWORK_CRATE_BLACKLIST: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "mio",
    "curl",
    "curl-sys",
    "ureq",
    "tokio-net",
    "socket2",
    "surf",
    "isahc",
    "attohttpc",
    "tungstenite",
    "quinn",
    "rustls",
    "native-tls",
    "openssl-sys",
    "h2",
    "tower-http",
    "actix-web",
    "axum",
    "warp",
    "tonic",
    "dns-lookup",
    "hickory-resolver",
    "trust-dns-resolver",
];

fn public_workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("veridaw-public root")
        .to_path_buf()
}

fn collect_scanned_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(name_str.as_ref(), "target" | ".git" | "node_modules") {
                continue;
            }
            collect_scanned_files(&path, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext,
                    "rs" | "toml" | "md" | "txt" | "json" | "html" | "js" | "css"
                )
            })
        {
            out.push(path);
        }
    }
}

#[test]
fn cargo_lock_contains_zero_network_transport_crates() {
    let lock_path = public_workspace_root().join("Cargo.lock");
    let lock_text = fs::read_to_string(&lock_path).expect("read public Cargo.lock");

    let mut violations = Vec::new();
    for line in lock_text.lines() {
        let trimmed = line.trim();
        if let Some(pkg) = trimmed
            .strip_prefix("name = \"")
            .and_then(|s| s.strip_suffix('"'))
            && NETWORK_CRATE_BLACKLIST.contains(&pkg)
        {
            violations.push(pkg.to_owned());
        }
    }
    assert!(
        violations.is_empty(),
        "Air-gap breach: blacklisted network crates found in Cargo.lock: {violations:?}"
    );
}

#[test]
fn public_workspace_contains_zero_std_net_or_opsec_leaks() {
    let root = public_workspace_root();
    let mut files = Vec::new();
    collect_scanned_files(&root, &mut files);
    assert!(!files.is_empty(), "expected files in veridaw-public");

    let forbidden_std_net = concat!("std", "::net");
    let forbidden_artist = concat!("dalla", "serra");
    let forbidden_win_path = concat!("C:\\", "Users", "\\");
    let forbidden_posix_users = concat!("C:/", "Users", "/");
    let forbidden_secret = concat!("secret_", "seed_hex");
    let forbidden_pq_secret = concat!("pq_secret_", "key_hex");

    let mut hits = Vec::new();
    for path in files {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let lower = content.to_ascii_lowercase();
        for needle in [
            forbidden_std_net,
            forbidden_artist,
            forbidden_secret,
            forbidden_pq_secret,
            &forbidden_win_path.to_ascii_lowercase(),
            &forbidden_posix_users.to_ascii_lowercase(),
        ] {
            if lower.contains(needle) {
                hits.push(format!("{} matched '{needle}'", path.display()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "OPSEC / air-gap source audit violations in veridaw-public: {hits:?}"
    );
}

/// Published binary assets (WebAssembly bundle) must never embed host filesystem paths.
/// rustc writes absolute dependency paths into panic location strings unless
/// `--remap-path-prefix` is applied (see `scripts/build_wasm.ps1`).
#[test]
fn published_wasm_bundle_contains_zero_local_filesystem_paths() {
    let pkg_dir = public_workspace_root().join("web-static").join("pkg");
    let Ok(entries) = fs::read_dir(&pkg_dir) else {
        return;
    };
    let needles: [String; 4] = [
        concat!(":\\", "users", "\\").to_owned(),
        concat!(":/", "users", "/").to_owned(),
        concat!("\\", ".cargo", "\\").to_owned(),
        concat!("\\", ".rustup", "\\").to_owned(),
    ];
    let mut hits = Vec::new();
    for path in entries.filter_map(Result::ok).map(|e| e.path()) {
        if !path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| matches!(ext, "wasm" | "js"))
        {
            continue;
        }
        let bytes = fs::read(&path).expect("read published bundle");
        let lower: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
        for needle in &needles {
            let count = lower
                .windows(needle.len())
                .filter(|w| *w == needle.as_bytes())
                .count();
            if count > 0 {
                hits.push(format!("{} embeds {count}x '{needle}'", path.display()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "OPSEC: published WASM bundle leaks local paths (rebuild with scripts/build_wasm.ps1): {hits:?}"
    );
}

#[derive(Deserialize)]
struct PubKeyDoc {
    authority_public_key: String,
    pq_algorithm: Option<String>,
    pq_authority_key_id: Option<String>,
    pq_authority_public_key: Option<String>,
}

#[test]
fn strate_b_signed_artifacts_verify_against_pinned_key() {
    let root = public_workspace_root();
    assert!(root.join("LICENSE").is_file(), "root LICENSE missing");
    assert!(
        root.join("DATABASE_LICENSE.txt").is_file(),
        "root DATABASE_LICENSE.txt missing"
    );
    let data_dir = root.join("data");
    assert!(
        data_dir.join("DATABASE_LICENSE.txt").is_file(),
        "data/DATABASE_LICENSE.txt missing"
    );

    let pk_doc: PubKeyDoc = serde_json::from_slice(
        &fs::read(data_dir.join("authority_public_key.json")).expect("read authority pubkey json"),
    )
    .expect("parse pubkey json");
    assert_eq!(pk_doc.authority_public_key, PINNED_AUTHORITY_PUBLIC_KEY_HEX);
    assert_eq!(
        pk_doc.pq_algorithm.as_deref(),
        Some(forensic_types::PQ_ALGORITHM_SLH_DSA_SHA2_128S)
    );
    assert_eq!(
        pk_doc.pq_authority_key_id.as_deref(),
        Some(cli_auditor::PINNED_PQ_AUTHORITY_KEY_ID)
    );
    assert_eq!(
        pk_doc.pq_authority_public_key.as_deref(),
        Some(cli_auditor::PINNED_PQ_AUTHORITY_PUBLIC_KEY_HEX)
    );

    let pinned = pinned_authority_pubkey().expect("parse pinned pk");
    let json_reg = load_and_verify_registry(&data_dir.join("plugins_registry.json"), Some(&pinned))
        .expect("verify json registry");
    let bin_reg = load_and_verify_registry(&data_dir.join("plugins_registry.bin"), Some(&pinned))
        .expect("verify bin registry");
    assert_eq!(json_reg, bin_reg);

    assert_eq!(
        bin_reg
            .payload
            .lookup_canonical_uid("ableton-native:Drift")
            .expect("lookup"),
        Some(PluginClass::ClassA)
    );
    assert_eq!(
        bin_reg
            .payload
            .lookup_canonical_uid("vst2:4d495842")
            .expect("lookup"),
        Some(PluginClass::ClassB)
    );
    assert_eq!(
        bin_reg
            .payload
            .lookup_canonical_uid("vst3:deadda11-00000001-00000002-00000003")
            .expect("lookup"),
        Some(PluginClass::ClassC)
    );

    let idx_bytes =
        fs::read(data_dir.join("status_index.signed.json")).expect("read status_index.signed.json");
    let index: StaticRevocationIndex = serde_json::from_slice(&idx_bytes).expect("parse index");
    verify_revocation_index(&index, Some(&pinned)).expect("verify signed status index");

    let mut downgraded_index = index;
    downgraded_index.pq_algorithm = None;
    downgraded_index.pq_authority_public_key = None;
    downgraded_index.pq_signature = None;
    let err = verify_revocation_index(&downgraded_index, Some(&pinned))
        .expect_err("pinned production status index must reject PQ downgrade");
    assert!(
        err.to_string().contains("downgrade"),
        "expected downgrade error, got: {err}"
    );
}
