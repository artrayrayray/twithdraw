use std::path::{Path, PathBuf};
use twithdraw_core::error::CoreError;
use twithdraw_core::prover::VerifiedProverArtifacts;

pub fn candidate_artifact_dirs(extra_dir: Option<&Path>, data_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(custom) = extra_dir {
        dirs.push(custom.to_path_buf());
    }
    dirs.push(data_dir.join("artifacts"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.join("artifacts"));
        }
    }
    dirs.push(PathBuf::from("artifacts"));
    dirs.push(PathBuf::from("../artifacts"));
    dirs.push(PathBuf::from("../../artifacts"));
    if let Some(manifest_art) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("artifacts"))
    {
        dirs.push(manifest_art);
    }
    dirs
}

fn read_first_matching_file(dirs: &[PathBuf], names: &[&str]) -> Option<(PathBuf, Vec<u8>)> {
    for dir in dirs {
        for name in names {
            let p = dir.join(name);
            if p.is_file() {
                if let Ok(bytes) = std::fs::read(&p) {
                    return Some((p, bytes));
                }
            }
        }
    }
    None
}

pub fn load_verified_artifacts(
    extra_dir: Option<&Path>,
    data_dir: &Path,
) -> Result<(PathBuf, PathBuf, VerifiedProverArtifacts), CoreError> {
    let dirs = candidate_artifact_dirs(extra_dir, data_dir);
    let (circuit_path, circuit_bytes) =
        read_first_matching_file(&dirs, &["tornado.json.gz", "tornado.json"])
            .ok_or(CoreError::ArtifactDecompressFailed)?;
    let (pkey_path, pkey_bytes) = read_first_matching_file(
        &dirs,
        &["tornadoProvingKey.bin.gz", "tornadoProvingKey.bin"],
    )
    .ok_or(CoreError::ArtifactDecompressFailed)?;

    let verified =
        VerifiedProverArtifacts::from_possibly_compressed_bytes(&circuit_bytes, &pkey_bytes)?;
    Ok((circuit_path, pkey_path, verified))
}
