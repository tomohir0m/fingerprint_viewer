use crate::dir_seal::DirSealBaseline;
use crate::theme::{FontPreset, ThemeKind};
use crate::tls_watch::TlsWatchEntry;
use crate::visuals::ArtStyle;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub dark_mode: bool,
    pub font_index: usize,      // 0: Plex, 1: Space, 2: JetBrains
    pub art_style_index: usize, // 0: Ascii, 1: Matrix, 2: Topo, 3: Walk
    pub show_trail: bool,
    pub privacy_mask: bool,
    pub clipboard_watch: bool,
    pub clipboard_auto_inspect: bool,
    pub dir_ignore_csv: String,
    pub tls_warn_days: i64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            dark_mode: true,
            font_index: 0,
            art_style_index: 0,
            show_trail: true,
            privacy_mask: false,
            clipboard_watch: true,
            clipboard_auto_inspect: true,
            dir_ignore_csv: ".git, target, node_modules, .idea, .vscode, dist, __pycache__".into(),
            tls_warn_days: 30,
        }
    }
}

impl AppSettings {
    pub fn theme_kind(&self) -> ThemeKind {
        if self.dark_mode {
            ThemeKind::Noir
        } else {
            ThemeKind::Paper
        }
    }

    pub fn font_preset(&self) -> FontPreset {
        match self.font_index {
            1 => FontPreset::SpaceMono,
            2 => FontPreset::JetBrains,
            _ => FontPreset::IbmPlex,
        }
    }

    pub fn set_font_preset(&mut self, fp: FontPreset) {
        self.font_index = match fp {
            FontPreset::IbmPlex => 0,
            FontPreset::SpaceMono => 1,
            FontPreset::JetBrains => 2,
        };
    }

    pub fn art_style(&self) -> ArtStyle {
        match self.art_style_index {
            1 => ArtStyle::Cui,
            2 => ArtStyle::Ridge,
            3 => ArtStyle::Weave,
            4 => ArtStyle::Contour,
            5 => ArtStyle::Pcb,
            _ => ArtStyle::Ascii,
        }
    }

    pub fn set_art_style(&mut self, st: ArtStyle) {
        self.art_style_index = match st {
            ArtStyle::Ascii => 0,
            ArtStyle::Cui => 1,
            ArtStyle::Ridge => 2,
            ArtStyle::Weave => 3,
            ArtStyle::Contour => 4,
            ArtStyle::Pcb => 5,
        };
    }

    pub fn ignore_list(&self) -> Vec<String> {
        self.dir_ignore_csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub sha256_hex: String,
    pub openssh_fp: Option<String>,
    pub source_key: String,
    pub note: String,
    pub pinned_at: DateTime<Local>,
}

#[derive(Debug, Clone)]
pub enum TrustStatus {
    Trusted,
    Changed { expected: VaultEntry },
    Unpinned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedStore {
    pub settings: AppSettings,
    pub vault: Vec<VaultEntry>,
    pub tls_watchlist: Vec<TlsWatchEntry>,
    pub dir_baselines: Vec<DirSealBaseline>,
}

impl Default for PersistedStore {
    fn default() -> Self {
        Self {
            settings: AppSettings::default(),
            vault: Vec::new(),
            tls_watchlist: vec![
                TlsWatchEntry::new("github.com:443"),
                TlsWatchEntry::new("cloudflare.com:443"),
                TlsWatchEntry::new("rust-lang.org:443"),
            ],
            dir_baselines: Vec::new(),
        }
    }
}

impl PersistedStore {
    pub fn storage_path() -> PathBuf {
        let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
        base.join("fpscope").join("state.json")
    }

    pub fn load() -> Self {
        let path = Self::storage_path();
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<Self>(&text) {
                return parsed;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = Self::storage_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(&path, json);
        }
    }

    pub fn evaluate_trust(&self, sha256_hex: &str, source_key: &str) -> TrustStatus {
        let needle = sha256_hex.to_lowercase();
        if self.vault.iter().any(|v| v.sha256_hex.to_lowercase() == needle) {
            return TrustStatus::Trusted;
        }
        if !source_key.is_empty() {
            if let Some(entry) = self.vault.iter().find(|v| v.source_key == source_key) {
                return TrustStatus::Changed {
                    expected: entry.clone(),
                };
            }
        }
        TrustStatus::Unpinned
    }

    pub fn pin_to_vault(
        &mut self,
        label: String,
        kind: String,
        sha256_hex: String,
        openssh_fp: Option<String>,
        source_key: String,
        note: String,
    ) {
        // Update existing entry if same source_key or same hash
        if let Some(existing) = self.vault.iter_mut().find(|v| {
            v.sha256_hex.eq_ignore_ascii_case(&sha256_hex)
                || (!source_key.is_empty() && v.source_key == source_key)
        }) {
            existing.label = label;
            existing.kind = kind;
            existing.sha256_hex = sha256_hex.to_lowercase();
            existing.openssh_fp = openssh_fp;
            existing.note = note;
            existing.pinned_at = Local::now();
        } else {
            let id = format!("V-{:04}", self.vault.len() + 1);
            self.vault.insert(
                0,
                VaultEntry {
                    id,
                    label,
                    kind,
                    sha256_hex: sha256_hex.to_lowercase(),
                    openssh_fp,
                    source_key,
                    note,
                    pinned_at: Local::now(),
                },
            );
        }
        self.save();
    }

    pub fn remove_vault_entry(&mut self, index: usize) {
        if index < self.vault.len() {
            self.vault.remove(index);
            self.save();
        }
    }
}
