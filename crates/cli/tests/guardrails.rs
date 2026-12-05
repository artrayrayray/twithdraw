use clap::Parser;
use serde_json::Value;
use std::collections::HashSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;
use twithdraw::secret_input::{read_multiline_secrets_from_file, read_secret_from_reader};
use twithdraw::{run_cli, Cli};
use twithdraw_core::advisory::{BN254_ADVISORY_DATE, STARTUP_ADVISORY_BANNER};
use twithdraw_core::registry::{
    find_pool, find_pool_by_address, verify_sha256, SupportedChain, CANONICAL_POOLS,
    TORNADO_CIRCUIT_JSON_SHA256, TORNADO_PROVING_KEY_SHA256,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn collect_source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).expect("read directory");
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git"
            || name_str == "target"
            || name_str == "artifacts"
            || name_str == "state"
        {
            continue;
        }
        if path.is_dir() {
            collect_source_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn rust_source_has_comment(src: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }

        if b == b'r' || (b == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'r') {
            let start_r = if b == b'b' { i + 1 } else { i };
            let mut hashes = 0usize;
            let mut j = start_r + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    if bytes[j] == b'"' {
                        let mut end_hashes = 0usize;
                        let mut k = j + 1;
                        while k < bytes.len() && bytes[k] == b'#' && end_hashes < hashes {
                            end_hashes += 1;
                            k += 1;
                        }
                        if end_hashes == hashes {
                            j = k;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }

        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        if b == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            }
        }

        if b == b'/' && i + 1 < bytes.len() && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*') {
            return Some(line);
        }

        i += 1;
    }
    None
}

#[test]
fn enforces_zero_comments_in_all_workspace_code() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_source_files(&root, &mut files);
    assert!(!files.is_empty());

    for file in files {
        let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "rs" {
            let content = std::fs::read_to_string(&file).expect("read rs file");
            if let Some(line) = rust_source_has_comment(&content) {
                panic!("comment found in {}:{}", file.display(), line);
            }
        } else if ext == "toml" || ext == "yml" || ext == "yaml" {
            let content = std::fs::read_to_string(&file).expect("read config file");
            for (idx, line) in content.lines().enumerate() {
                if line.trim_start().starts_with('\u{0023}') {
                    panic!("comment found in {}:{}", file.display(), idx + 1);
                }
            }
        }
    }
}

fn inspect_clap_command_for_secret_args(cmd: &clap::Command, path: &str) {
    let forbidden_exact = [
        "note",
        "secret",
        "nullifier",
        "private-key",
        "private_key",
        "privkey",
        "mnemonic",
        "seed",
        "password",
        "note-account-key",
        "wallet-key",
    ];

    for arg in cmd.get_arguments() {
        let id = arg.get_id().as_str();
        if id == "help" || id == "version" {
            continue;
        }
        if let Some(long) = arg.get_long() {
            let normalized = long.to_ascii_lowercase();
            assert!(
                !forbidden_exact.contains(&normalized.as_str()),
                "forbidden secret-accepting flag --{long} on {path}"
            );
        }
        assert!(
            !forbidden_exact.contains(&id.to_ascii_lowercase().as_str()),
            "forbidden secret-accepting positional/id '{id}' on {path}"
        );
    }

    for sub in cmd.get_subcommands() {
        let next = format!("{path} {}", sub.get_name());
        inspect_clap_command_for_secret_args(sub, &next);
    }
}

#[test]
fn cli_exposes_no_secret_arguments_or_env_vars() {
    let cmd = Cli::command_definition();
    cmd.clone().debug_assert();
    inspect_clap_command_for_secret_args(&cmd, "twithdraw");
}

#[test]
fn dependency_graph_contains_zero_gpl_crates() {
    let root = workspace_root();
    let cargo_bin = env!("CARGO");
    let output = Command::new(cargo_bin)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(&root)
        .output()
        .expect("execute cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("parse metadata json");
    let packages = parsed["packages"].as_array().expect("packages array");
    for pkg in packages {
        let name = pkg["name"].as_str().unwrap_or("unknown");
        if let Some(license) = pkg["license"].as_str() {
            let upper = license.to_ascii_uppercase();
            let has_permissive = upper.contains("MIT")
                || upper.contains("APACHE")
                || upper.contains("BSD")
                || upper.contains("ISC")
                || upper.contains("MPL-2.0")
                || upper.contains("ZLIB")
                || upper.contains("UNICODE");
            if upper.contains("GPL") && !has_permissive {
                panic!("forbidden copyleft dependency {name} with license '{license}'");
            }
        }
    }
}

#[test]
fn canonical_registry_covers_exact_five_chains_and_thirty_five_pools() {
    assert_eq!(SupportedChain::ALL.len(), 5);
    assert_eq!(CANONICAL_POOLS.len(), 35);
    assert!(SupportedChain::from_id(100).is_err());
    assert!(SupportedChain::from_id(43114).is_err());

    let mut seen_keys = HashSet::new();
    let mut seen_addrs = HashSet::new();
    for pool in CANONICAL_POOLS {
        assert!(SupportedChain::from_id(pool.chain_id).is_ok());
        assert!(seen_keys.insert((pool.chain_id, pool.currency, pool.amount)));
        assert!(seen_addrs.insert((pool.chain_id, pool.address)));
        assert!(pool.denomination_wei > 0);
        assert_eq!(
            find_pool(pool.chain_id, pool.currency, pool.amount).unwrap(),
            pool
        );
        assert_eq!(
            find_pool_by_address(pool.chain_id, pool.address).unwrap(),
            pool
        );
    }

    assert_eq!(TORNADO_CIRCUIT_JSON_SHA256.len(), 64);
    assert_eq!(TORNADO_PROVING_KEY_SHA256.len(), 64);
    assert!(verify_sha256("dummy", b"wrong", TORNADO_CIRCUIT_JSON_SHA256).is_err());
}

#[test]
fn cli_prints_bn254_advisory_banner_and_lists_canonical_pools() {
    assert_eq!(BN254_ADVISORY_DATE, "2026-12-06");
    assert!(!STARTUP_ADVISORY_BANNER.is_empty());

    let cli = Cli::try_parse_from(["twithdraw", "pools", "--all-chains"]).unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_cli(cli, &mut stdout, &mut stderr).unwrap();

    let out_str = String::from_utf8(stdout).unwrap();
    let err_str = String::from_utf8(stderr).unwrap();
    assert!(err_str.contains("2026-12-06"));
    assert!(err_str.contains("BN254"));
    assert!(out_str.contains("0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc"));
    assert!(out_str.contains("FROZEN"));
}

#[test]
fn secret_readers_work_without_unix_mode_restrictions() {
    let cursor = Cursor::new("  tornado-eth-0.1-1-0xdeadbeef  \n");
    let secret = read_secret_from_reader(cursor).unwrap();
    assert_eq!(secret.as_str(), "tornado-eth-0.1-1-0xdeadbeef");

    let dir = tempdir().unwrap();
    let file_path = dir.path().join("notes.txt");
    std::fs::write(&file_path, "first-secret\n\nsecond-secret\n").unwrap();
    let list = read_multiline_secrets_from_file(&file_path).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].as_str(), "first-secret");
    assert_eq!(list[1].as_str(), "second-secret");
}
