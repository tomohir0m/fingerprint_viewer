use crate::crypto_fp::{compute_randomart, RandomartGrid};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedFileRecord {
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirSealBaseline {
    pub root_path: String,
    pub folder_name: String,
    pub root_sha256: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub sealed_at: DateTime<Local>,
    pub files: Vec<SealedFileRecord>,
}

#[derive(Debug, Clone)]
pub struct DirDiffReport {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
    pub unchanged: usize,
}

impl DirDiffReport {
    pub fn is_intact(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct DirSealResult {
    pub baseline: DirSealBaseline,
    pub randomart: RandomartGrid,
    pub diff: Option<DirDiffReport>,
    pub skipped_entries: usize,
}

pub fn scan_directory_seal(
    root: &Path,
    ignore_names: &[String],
    previous_baseline: Option<&DirSealBaseline>,
) -> Result<DirSealResult, String> {
    if !root.is_dir() {
        return Err("指定されたパスはディレクトリではありません".into());
    }

    let mut files: Vec<SealedFileRecord> = Vec::new();
    let mut skipped_entries = 0usize;
    let mut total_bytes = 0u64;

    walk_dir_recursive(root, root, ignore_names, &mut files, &mut skipped_entries)?;
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut root_hasher = Sha256::new();
    for f in &files {
        total_bytes = total_bytes.saturating_add(f.size_bytes);
        root_hasher.update(f.rel_path.as_bytes());
        root_hasher.update(b"\0");
        root_hasher.update(f.size_bytes.to_le_bytes());
        root_hasher.update(b"\0");
        root_hasher.update(f.sha256_hex.as_bytes());
        root_hasher.update(b"\n");
    }

    let raw = root_hasher.finalize();
    let mut digest_bytes = [0u8; 32];
    digest_bytes.copy_from_slice(&raw);
    let root_sha256 = hex::encode(digest_bytes);

    let folder_name = root
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| root.display().to_string());

    let baseline = DirSealBaseline {
        root_path: root.display().to_string(),
        folder_name,
        root_sha256,
        file_count: files.len(),
        total_bytes,
        sealed_at: Local::now(),
        files,
    };

    let diff = previous_baseline.map(|prev| compare_baselines(prev, &baseline));
    let randomart = compute_randomart(&digest_bytes, "DIR SEAL");

    Ok(DirSealResult {
        baseline,
        randomart,
        diff,
        skipped_entries,
    })
}

fn walk_dir_recursive(
    root: &Path,
    dir: &Path,
    ignore_names: &[String],
    out: &mut Vec<SealedFileRecord>,
    skipped: &mut usize,
) -> Result<(), String> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => {
            *skipped += 1;
            return Ok(());
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ignore_names.iter().any(|ig| ig.eq_ignore_ascii_case(&name)) {
            *skipped += 1;
            continue;
        }

        let Ok(meta) = entry.metadata() else {
            *skipped += 1;
            continue;
        };

        if meta.is_dir() {
            walk_dir_recursive(root, &path, ignore_names, out, skipped)?;
        } else if meta.is_file() {
            // Hard safety cap: skip huge >256MB individual blobs to keep scanning snappy
            if meta.len() > 256 * 1024 * 1024 {
                *skipped += 1;
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let digest = hex::encode(Sha256::digest(&bytes));
                out.push(SealedFileRecord {
                    rel_path: rel,
                    size_bytes: bytes.len() as u64,
                    sha256_hex: digest,
                });
            } else {
                *skipped += 1;
            }
        }
    }
    Ok(())
}

pub fn compare_baselines(old: &DirSealBaseline, new: &DirSealBaseline) -> DirDiffReport {
    let old_map: BTreeMap<&str, &str> = old
        .files
        .iter()
        .map(|f| (f.rel_path.as_str(), f.sha256_hex.as_str()))
        .collect();
    let new_map: BTreeMap<&str, &str> = new
        .files
        .iter()
        .map(|f| (f.rel_path.as_str(), f.sha256_hex.as_str()))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged = 0usize;

    for (&path, &new_hash) in &new_map {
        match old_map.get(path) {
            None => added.push(path.to_string()),
            Some(&old_hash) if old_hash != new_hash => modified.push(path.to_string()),
            Some(_) => unchanged += 1,
        }
    }
    for &path in old_map.keys() {
        if !new_map.contains_key(path) {
            removed.push(path.to_string());
        }
    }

    DirDiffReport {
        added,
        removed,
        modified,
        unchanged,
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.2} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.2} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}
