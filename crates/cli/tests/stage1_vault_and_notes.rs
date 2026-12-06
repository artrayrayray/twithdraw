use clap::Parser;
use tempfile::tempdir;
use twithdraw::{run_cli_with_kdf, Cli};
use twithdraw_core::note::{NoteSecrets, ParsedNote};
use twithdraw_core::vault::{open_vault_bytes, VaultKdfParams};

fn sample_note_str(currency: &str, amount: &str, chain_id: u64, fill: u8) -> String {
    let note = ParsedNote::from_parts(
        chain_id,
        currency,
        amount,
        NoteSecrets::from_halves([fill; 31], [fill.wrapping_add(1); 31]),
    )
    .unwrap();
    note.encode_secret_note_string().to_string()
}

#[test]
fn seamless_vault_import_list_reveal_to_terminal_and_file_and_passwd_rotation() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("appdata");
    let pw1_path = dir.path().join("pw1.txt");
    let pw2_path = dir.path().join("pw2.txt");
    let wrong_pw_path = dir.path().join("wrong.txt");
    let backup_path = dir.path().join("backup-tornado-eth-0.1-1.txt");
    let export_path = dir.path().join("exported.txt");

    std::fs::write(&pw1_path, "first-strong-passphrase\n").unwrap();
    std::fs::write(&pw2_path, "second-strong-passphrase\n").unwrap();
    std::fs::write(&wrong_pw_path, "wrong-passphrase\n").unwrap();

    let empty_list = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "list",
    ])
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_cli_with_kdf(
        empty_list,
        VaultKdfParams::fast_for_tests(),
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap().trim(),
        "No notes imported yet."
    );
    assert!(!data_dir.join("vault.enc").exists());

    let note1 = sample_note_str("eth", "0.1", 1, 0x11);
    let note2 = sample_note_str("usdc", "100", 1, 0x33);
    std::fs::write(
        &backup_path,
        format!("Tornado backup file\n{note1}\n{note2}\n{note1}\n"),
    )
    .unwrap();

    let import_cmd = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--password-file",
        pw1_path.to_str().unwrap(),
        "import",
        "--from-file",
        backup_path.to_str().unwrap(),
    ])
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_cli_with_kdf(
        import_cmd,
        VaultKdfParams::fast_for_tests(),
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap().trim(),
        "imported=2 duplicate=1 ids=n_01,n_02"
    );
    assert!(String::from_utf8(err)
        .unwrap()
        .contains("Circle token freezing"));
    assert!(data_dir.join("vault.enc").is_file());

    let wrong_list = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--password-file",
        wrong_pw_path.to_str().unwrap(),
        "list",
    ])
    .unwrap();
    assert!(run_cli_with_kdf(
        wrong_list,
        VaultKdfParams::fast_for_tests(),
        &mut Vec::new(),
        &mut Vec::new()
    )
    .is_err());

    let list_cmd = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--password-file",
        pw1_path.to_str().unwrap(),
        "list",
    ])
    .unwrap();
    let mut out = Vec::new();
    run_cli_with_kdf(
        list_cmd,
        VaultKdfParams::fast_for_tests(),
        &mut out,
        &mut Vec::new(),
    )
    .unwrap();
    let list_str = String::from_utf8(out).unwrap();
    assert!(list_str.contains("n_01"));
    assert!(list_str.contains("n_02"));
    assert!(!list_str.contains(&note1[25..]));

    let reveal_terminal = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--password-file",
        pw1_path.to_str().unwrap(),
        "reveal",
        "--id",
        "n_01",
    ])
    .unwrap();
    let mut out = Vec::new();
    run_cli_with_kdf(
        reveal_terminal,
        VaultKdfParams::fast_for_tests(),
        &mut out,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(String::from_utf8(out).unwrap().trim(), note1);

    let export_file = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--password-file",
        pw1_path.to_str().unwrap(),
        "export",
        "--all",
        "--include-raw-secrets",
        "--output",
        export_path.to_str().unwrap(),
    ])
    .unwrap();
    run_cli_with_kdf(
        export_file,
        VaultKdfParams::fast_for_tests(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .unwrap();
    let exported_text = std::fs::read_to_string(&export_path).unwrap();
    assert!(exported_text.contains(&note1));
    assert!(exported_text.contains(&note2));
    assert!(exported_text.contains("nullifier=0x"));
    assert!(exported_text.contains("secret=0x"));

    let vault_before = std::fs::read(data_dir.join("vault.enc")).unwrap();
    let passwd_cmd = Cli::try_parse_from([
        "twithdraw",
        "--quiet-banner",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--password-file",
        pw1_path.to_str().unwrap(),
        "passwd",
        "--new-password-file",
        pw2_path.to_str().unwrap(),
    ])
    .unwrap();
    run_cli_with_kdf(
        passwd_cmd,
        VaultKdfParams::fast_for_tests(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .unwrap();

    let vault_after = std::fs::read(data_dir.join("vault.enc")).unwrap();
    assert_ne!(&vault_before[21..37], &vault_after[21..37]);
    assert_ne!(&vault_before[37..61], &vault_after[37..61]);
    assert!(open_vault_bytes(&vault_after, "first-strong-passphrase").is_err());
    let (_, _, rotated_data) = open_vault_bytes(&vault_after, "second-strong-passphrase").unwrap();
    assert_eq!(rotated_data.notes.len(), 2);

    let stale_tmp = data_dir.join("interrupted-crash.vault.tmp");
    std::fs::write(&stale_tmp, b"partial-corrupted-write").unwrap();
    let (_, _, intact) = open_vault_bytes(
        &std::fs::read(data_dir.join("vault.enc")).unwrap(),
        "second-strong-passphrase",
    )
    .unwrap();
    assert_eq!(intact.notes.len(), 2);
}
