use directories::{BaseDirs, ProjectDirs};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PathError {
    #[error("unable to determine platform application data directory")]
    MissingPlatformDataDir,
    #[error("failed to create directory {path}: {source}")]
    CreateDir {
        path: String,
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub root_dir: PathBuf,
    pub vault_file: PathBuf,
    pub cache_dir: PathBuf,
    pub tor_dir: PathBuf,
}

impl AppPaths {
    pub fn resolve(override_dir: Option<&Path>) -> Result<Self, PathError> {
        let root_dir = match override_dir {
            Some(dir) => dir.to_path_buf(),
            None => {
                let proj = ProjectDirs::from("org", "twithdraw", "twithdraw")
                    .ok_or(PathError::MissingPlatformDataDir)?;
                proj.data_local_dir().to_path_buf()
            }
        };
        Ok(Self {
            vault_file: root_dir.join("vault.enc"),
            cache_dir: root_dir.join("cache"),
            tor_dir: root_dir.join("tor"),
            root_dir,
        })
    }

    pub fn ensure_dirs(&self) -> Result<(), PathError> {
        for dir in [&self.root_dir, &self.cache_dir, &self.tor_dir] {
            std::fs::create_dir_all(dir).map_err(|source| PathError::CreateDir {
                path: redact_user_path(dir),
                source,
            })?;
        }
        Ok(())
    }
}

pub fn redact_user_path(path: &Path) -> String {
    if let Some(base) = BaseDirs::new() {
        let home = base.home_dir();
        if let Ok(rel) = path.strip_prefix(home) {
            let rel_str = rel.display().to_string();
            if rel_str.is_empty() {
                return "~".to_string();
            }
            let sep = std::path::MAIN_SEPARATOR;
            return format!("~{sep}{rel_str}");
        }
    }
    path.display().to_string()
}
