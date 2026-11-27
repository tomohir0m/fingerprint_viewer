use crate::clipboard_watch::{ClipboardEvent, ClipboardWatcher};
use crate::crypto_fp::{
    analyze_file, analyze_text_input, compute_randomart, fetch_remote_tls_certificate,
    scan_local_ssh_keys, CryptoArtifactKind, CryptoFingerprint, RandomartGrid,
};
use crate::dir_seal::{compare_baselines, format_bytes, scan_directory_seal, DirSealResult};
use crate::store::{PersistedStore, TrustStatus};
use crate::system_fp::{mask_sensitive, SystemFingerprint};
use crate::theme::{
    action_btn, apply_fonts, apply_theme, catalog_row, paint_dot_field, rule, stamp, typo_switch,
    with_alpha, FontPreset, Palette,
};
use crate::tls_watch::{normalize_host, probe_tls_entry, TlsWatchEntry};
use crate::visuals::{
    draw_entropy_strip, draw_specimen_plate, format_safety_blocks, generate_specimen_svg, ArtStyle,
    HoveredCell,
};
use egui::{
    Align, Align2, FontId, Key, Layout, Pos2, Rect, RichText, Rounding, ScrollArea, Sense, Stroke,
    TextEdit, Vec2, ViewportCommand,
};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveSection {
    System,
    Crypto,
    DirSeal,
    TlsWatch,
    Vault,
}

impl ActiveSection {
    fn label(&self) -> &'static str {
        match self {
            Self::System => "SYSTEM",
            Self::Crypto => "CRYPTO",
            Self::DirSeal => "DIR SEAL",
            Self::TlsWatch => "TLS WATCH",
            Self::Vault => "VAULT",
        }
    }

    fn all() -> &'static [ActiveSection] {
        &[
            Self::System,
            Self::Crypto,
            Self::DirSeal,
            Self::TlsWatch,
            Self::Vault,
        ]
    }
}

struct ActiveSpecimen {
    kicker: String,
    title: String,
    kind_label: String,
    header_tag: String,
    source_key: String,
    sha256_hex: String,
    openssh_fp: Option<String>,
    art_grid: RandomartGrid,
    entropy: Option<(f32, f32)>,
}

pub struct FingerPrintApp {
    store: PersistedStore,
    section: ActiveSection,
    settings_open: bool,
    inspect_drawer_open: bool,

    // Animation, clipboard watch & telemetry
    app_start: Instant,
    reveal_start: Instant,
    hovered_cell: Option<HoveredCell>,
    toast: Option<(String, Instant)>,
    clipboard_watcher: ClipboardWatcher,
    clipboard_banner: Option<(String, bool, Instant)>, // (message, is_match, timestamp)

    // System
    system_fp: SystemFingerprint,
    system_art: RandomartGrid,

    // Crypto / Key / TLS / File
    crypto_input: String,
    tls_host_input: String,
    verify_hash_input: String,
    crypto_items: Vec<CryptoFingerprint>,
    selected_crypto_idx: usize,
    tls_fetch_rx: Option<Receiver<Result<CryptoFingerprint, String>>>,
    tls_fetching: bool,

    // Directory Seal
    dir_results: Vec<DirSealResult>,
    selected_dir_idx: usize,
    dir_scan_rx: Option<Receiver<Result<DirSealResult, String>>>,
    dir_scanning: bool,

    // TLS Watchlist
    tls_add_input: String,
    selected_tls_idx: usize,
    tls_batch_rx: Option<Receiver<(usize, TlsWatchEntry)>>,
    tls_batch_remaining: usize,

    // Vault
    vault_filter: String,
    selected_vault_idx: usize,
}

impl FingerPrintApp {
    pub fn new(cc: &eframe::CreationContext<'_>, gpu_renderer: Option<String>) -> Self {
        let store = PersistedStore::load();
        apply_fonts(&cc.egui_ctx, store.settings.font_preset());
        apply_theme(&cc.egui_ctx, store.settings.theme_kind());

        let system_fp = SystemFingerprint::collect(gpu_renderer);
        let system_art = compute_randomart(&system_fp.digest_bytes, "SYSTEM");

        let mut crypto_items = scan_local_ssh_keys();
        if crypto_items.is_empty() {
            let sample = analyze_text_input(
                "FPSCOPE // Monochrome Rust FingerPrint Studio",
                "SPECIMEN 00",
            );
            crypto_items.push(sample);
        }

        // Hydrate persisted Directory Seal baselines into viewable DirSealResults
        let dir_results: Vec<DirSealResult> = store
            .dir_baselines
            .iter()
            .filter_map(|b| {
                let bytes = hex::decode(&b.root_sha256).ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                let randomart = compute_randomart(&arr, "DIR SEAL");
                Some(DirSealResult {
                    baseline: b.clone(),
                    randomart,
                    diff: None,
                    skipped_entries: 0,
                })
            })
            .collect();

        let now = Instant::now();
        Self {
            store,
            section: ActiveSection::System,
            settings_open: false,
            inspect_drawer_open: false,
            app_start: now,
            reveal_start: now,
            hovered_cell: None,
            toast: None,
            clipboard_watcher: ClipboardWatcher::new(),
            clipboard_banner: None,
            system_fp,
            system_art,
            crypto_input: String::new(),
            tls_host_input: "github.com:443".into(),
            verify_hash_input: String::new(),
            crypto_items,
            selected_crypto_idx: 0,
            tls_fetch_rx: None,
            tls_fetching: false,
            dir_results,
            selected_dir_idx: 0,
            dir_scan_rx: None,
            dir_scanning: false,
            tls_add_input: String::new(),
            selected_tls_idx: 0,
            tls_batch_rx: None,
            tls_batch_remaining: 0,
            vault_filter: String::new(),
            selected_vault_idx: 0,
        }
    }

    fn trigger_reveal(&mut self) {
        self.reveal_start = Instant::now();
    }

    fn notify(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn copy_with_toast(&mut self, ctx: &egui::Context, text: &str, label: &str) {
        self.clipboard_watcher.ignore_text(text);
        ctx.copy_text(text.to_string());
        self.notify(format!("COPIED  ·  {}", label));
    }

    fn start_directory_scan(&mut self, ctx: &egui::Context, path: PathBuf) {
        let ignore = self.store.settings.ignore_list();
        let path_str = path.display().to_string();
        let prev = self
            .store
            .dir_baselines
            .iter()
            .find(|b| b.root_path.eq_ignore_ascii_case(&path_str))
            .cloned();

        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        self.dir_scan_rx = Some(rx);
        self.dir_scanning = true;
        self.section = ActiveSection::DirSeal;

        thread::spawn(move || {
            let res = scan_directory_seal(&path, &ignore, prev.as_ref());
            let _ = tx.send(res);
            repaint.request_repaint();
        });
    }

    fn start_tls_check_all(&mut self, ctx: &egui::Context) {
        if self.store.tls_watchlist.is_empty() || self.tls_batch_remaining > 0 {
            return;
        }
        let entries: Vec<(usize, TlsWatchEntry)> = self
            .store
            .tls_watchlist
            .iter()
            .cloned()
            .enumerate()
            .collect();
        self.tls_batch_remaining = entries.len();
        let (tx, rx) = mpsc::channel();
        self.tls_batch_rx = Some(rx);

        for (idx, entry) in entries {
            let tx_c = tx.clone();
            let repaint = ctx.clone();
            thread::spawn(move || {
                let updated = probe_tls_entry(&entry);
                let _ = tx_c.send((idx, updated));
                repaint.request_repaint();
            });
        }
    }

    fn start_tls_check_single(&mut self, ctx: &egui::Context, idx: usize) {
        let Some(entry) = self.store.tls_watchlist.get(idx).cloned() else {
            return;
        };
        if self.tls_batch_remaining > 0 {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.tls_batch_rx = Some(rx);
        self.tls_batch_remaining = 1;
        let repaint = ctx.clone();
        thread::spawn(move || {
            let updated = probe_tls_entry(&entry);
            let _ = tx.send((idx, updated));
            repaint.request_repaint();
        });
    }

    fn poll_clipboard(&mut self) {
        if !self.store.settings.clipboard_watch {
            return;
        }
        let Some(event) = self.clipboard_watcher.poll() else {
            return;
        };

        match event {
            ClipboardEvent::HashDigest(digest) => {
                let d_low = digest.to_lowercase();
                let mut found: Option<String> = None;

                // 1. Check Trust Vault
                if let Some(v) = self.store.vault.iter().find(|v| {
                    v.sha256_hex.eq_ignore_ascii_case(&d_low)
                        || v.openssh_fp.as_deref() == Some(digest.as_str())
                }) {
                    found = Some(format!("VAULT [{}]", v.label));
                }
                // 2. Check Crypto items
                if found.is_none() {
                    if let Some((idx, c)) = self.crypto_items.iter().enumerate().find(|(_, c)| {
                        c.sha256_hex == d_low
                            || c.sha256_openssh == digest
                            || c.sha512_hex == d_low
                            || c.sha1_hex == d_low
                            || c.md5_hex == d_low
                            || c.md5_colon == d_low
                    }) {
                        self.selected_crypto_idx = idx;
                        found = Some(format!("CRYPTO [{}]", c.title));
                    }
                }
                // 3. Check System FP
                if found.is_none() && self.system_fp.fingerprint_sha256 == d_low {
                    found = Some("SYSTEM MACHINE ID".into());
                }
                // 4. Check Directory Seals
                if found.is_none() {
                    if let Some((idx, d)) = self
                        .dir_results
                        .iter()
                        .enumerate()
                        .find(|(_, d)| d.baseline.root_sha256 == d_low)
                    {
                        self.selected_dir_idx = idx;
                        found = Some(format!("DIR SEAL [{}]", d.baseline.folder_name));
                    }
                }
                // 5. Check TLS Watchlist
                if found.is_none() {
                    if let Some((idx, t)) = self.store.tls_watchlist.iter().enumerate().find(|(_, t)| {
                        t.last_sha256.as_deref() == Some(d_low.as_str())
                            || t.openssh_fp.as_deref() == Some(digest.as_str())
                    }) {
                        self.selected_tls_idx = idx;
                        found = Some(format!("TLS [{}]", t.host));
                    }
                }

                self.verify_hash_input = digest.clone();
                if let Some(target_name) = found {
                    let msg = format!("CLIPBOARD MATCH  ·  VERIFIED AGAINST {}", target_name);
                    self.clipboard_watcher.last_event_summary = Some(msg.clone());
                    self.clipboard_banner = Some((msg, true, Instant::now()));
                } else {
                    let short = if digest.len() > 20 { &digest[..20] } else { &digest };
                    let msg = format!("CLIPBOARD HASH ({}...)  ·  NO MATCH IN WORKSPACE", short);
                    self.clipboard_watcher.last_event_summary = Some(msg.clone());
                    self.clipboard_banner = Some((msg, false, Instant::now()));
                }
            }
            ClipboardEvent::SshKey(key_text) => {
                if self.store.settings.clipboard_auto_inspect {
                    let fp = analyze_text_input(&key_text, "CLIPBOARD SSH");
                    let title = fp.title.clone();
                    self.crypto_items.insert(0, fp);
                    self.selected_crypto_idx = 0;
                    self.section = ActiveSection::Crypto;
                    self.trigger_reveal();
                    let msg = format!("CLIPBOARD SSH KEY  ·  ANALYZED [{}]", title);
                    self.clipboard_watcher.last_event_summary = Some(msg.clone());
                    self.clipboard_banner = Some((msg, true, Instant::now()));
                }
            }
            ClipboardEvent::PemCert(pem_text) => {
                if self.store.settings.clipboard_auto_inspect {
                    let fp = analyze_text_input(&pem_text, "CLIPBOARD CERT");
                    let title = fp.title.clone();
                    self.crypto_items.insert(0, fp);
                    self.selected_crypto_idx = 0;
                    self.section = ActiveSection::Crypto;
                    self.trigger_reveal();
                    let msg = format!("CLIPBOARD X.509 CERT  ·  ANALYZED [{}]", title);
                    self.clipboard_watcher.last_event_summary = Some(msg.clone());
                    self.clipboard_banner = Some((msg, true, Instant::now()));
                }
            }
        }
    }

    fn poll_async_tasks(&mut self) {
        // Remote TLS fetch (Crypto tab)
        if let Some(rx) = &self.tls_fetch_rx {
            if let Ok(result) = rx.try_recv() {
                self.tls_fetching = false;
                self.tls_fetch_rx = None;
                match result {
                    Ok(fp) => {
                        let title = fp.title.clone();
                        self.crypto_items.insert(0, fp);
                        self.selected_crypto_idx = 0;
                        self.trigger_reveal();
                        self.notify(format!("TLS FETCHED  ·  {}", title));
                    }
                    Err(e) => self.notify(e),
                }
            }
        }

        // Directory Seal scan
        if let Some(rx) = &self.dir_scan_rx {
            if let Ok(result) = rx.try_recv() {
                self.dir_scanning = false;
                self.dir_scan_rx = None;
                match result {
                    Ok(seal_res) => {
                        let path_key = seal_res.baseline.root_path.clone();
                        let name = seal_res.baseline.folder_name.clone();
                        let is_first = seal_res.diff.is_none();

                        // If first time sealing this directory, persist baseline immediately
                        if is_first {
                            self.store
                                .dir_baselines
                                .retain(|b| !b.root_path.eq_ignore_ascii_case(&path_key));
                            self.store.dir_baselines.insert(0, seal_res.baseline.clone());
                            self.store.save();
                        }

                        if let Some(pos) = self
                            .dir_results
                            .iter()
                            .position(|d| d.baseline.root_path.eq_ignore_ascii_case(&path_key))
                        {
                            self.dir_results[pos] = seal_res;
                            self.selected_dir_idx = pos;
                        } else {
                            self.dir_results.insert(0, seal_res);
                            self.selected_dir_idx = 0;
                        }
                        self.trigger_reveal();
                        self.notify(format!("DIRECTORY SEALED  ·  {}", name));
                    }
                    Err(e) => self.notify(e),
                }
            }
        }

        // TLS Watchlist parallel batch checks
        if let Some(rx) = &self.tls_batch_rx {
            let mut received_any = false;
            while let Ok((idx, updated)) = rx.try_recv() {
                if idx < self.store.tls_watchlist.len() {
                    self.store.tls_watchlist[idx] = updated;
                    received_any = true;
                }
                self.tls_batch_remaining = self.tls_batch_remaining.saturating_sub(1);
            }
            if received_any {
                self.store.save();
                self.trigger_reveal();
            }
            if self.tls_batch_remaining == 0 {
                self.tls_batch_rx = None;
                self.notify("TLS WATCHLIST UPDATED");
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<_> = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            if let Some(path) = file.path {
                if path.is_dir() {
                    self.start_directory_scan(ctx, path);
                } else {
                    match analyze_file(&path) {
                        Ok(fp) => {
                            let title = fp.title.clone();
                            self.crypto_items.insert(0, fp);
                            self.selected_crypto_idx = 0;
                            self.section = ActiveSection::Crypto;
                            self.trigger_reveal();
                            self.notify(format!("ANALYZED  ·  {}", title));
                        }
                        Err(e) => self.notify(e),
                    }
                }
            }
        }
    }

    fn pick_and_analyze_file(&mut self) {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            match analyze_file(&path) {
                Ok(fp) => {
                    let title = fp.title.clone();
                    self.crypto_items.insert(0, fp);
                    self.selected_crypto_idx = 0;
                    self.section = ActiveSection::Crypto;
                    self.trigger_reveal();
                    self.notify(format!("ANALYZED  ·  {}", title));
                }
                Err(e) => self.notify(e),
            }
        }
    }

    fn save_svg_poster(&mut self, spec: &ActiveSpecimen) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("fingerprint-specimen.svg")
            .add_filter("SVG Vector Poster", &["svg"])
            .save_file()
        else {
            return;
        };
        let svg = generate_specimen_svg(
            &spec.art_grid,
            &spec.title,
            &spec.header_tag,
            &spec.sha256_hex,
            spec.openssh_fp.as_deref(),
            self.store.settings.art_style(),
            self.store.settings.show_trail,
            self.store.settings.dark_mode,
            self.store.settings.font_preset().svg_stack(),
        );
        match std::fs::write(&path, svg) {
            Ok(_) => self.notify(format!("SAVED SVG  ·  {}", path.display())),
            Err(e) => self.notify(format!("ERROR  ·  {}", e)),
        }
    }

    fn export_report_json(&mut self) {
        let report = serde_json::json!({
            "app": "FPSCOPE // Monochrome FingerPrint Studio",
            "exported_at": chrono::Local::now().to_rfc3339(),
            "system_fingerprint": self.system_fp,
            "crypto_fingerprints": self.crypto_items,
            "directory_seals": self.store.dir_baselines,
            "tls_watchlist": self.store.tls_watchlist,
            "trust_vault": self.store.vault,
        });

        let Some(path) = rfd::FileDialog::new()
            .set_file_name("fingerprint-report.json")
            .add_filter("JSON", &["json"])
            .save_file()
        else {
            return;
        };

        match serde_json::to_string_pretty(&report)
            .map_err(|e| e.to_string())
            .and_then(|s| std::fs::write(&path, s).map_err(|e| e.to_string()))
        {
            Ok(_) => self.notify(format!("EXPORTED JSON  ·  {}", path.display())),
            Err(e) => self.notify(format!("ERROR  ·  {}", e)),
        }
    }

    fn handle_borderless_resize(ctx: &egui::Context) {
        let screen = ctx.screen_rect();
        let edge = 6.0_f32;
        if let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) {
            let left = pos.x <= screen.min.x + edge;
            let right = pos.x >= screen.max.x - edge;
            let top = pos.y <= screen.min.y + edge;
            let bottom = pos.y >= screen.max.y - edge;

            let dir = match (left, right, top, bottom) {
                (true, _, true, _) => Some(egui::ResizeDirection::NorthWest),
                (_, true, true, _) => Some(egui::ResizeDirection::NorthEast),
                (true, _, _, true) => Some(egui::ResizeDirection::SouthWest),
                (_, true, _, true) => Some(egui::ResizeDirection::SouthEast),
                (true, _, _, _) => Some(egui::ResizeDirection::West),
                (_, true, _, _) => Some(egui::ResizeDirection::East),
                (_, _, true, _) => Some(egui::ResizeDirection::North),
                (_, _, _, true) => Some(egui::ResizeDirection::South),
                _ => None,
            };

            if let Some(d) = dir {
                let cursor = match d {
                    egui::ResizeDirection::North | egui::ResizeDirection::South => {
                        egui::CursorIcon::ResizeVertical
                    }
                    egui::ResizeDirection::East | egui::ResizeDirection::West => {
                        egui::CursorIcon::ResizeHorizontal
                    }
                    egui::ResizeDirection::NorthWest | egui::ResizeDirection::SouthEast => {
                        egui::CursorIcon::ResizeNwSe
                    }
                    egui::ResizeDirection::NorthEast | egui::ResizeDirection::SouthWest => {
                        egui::CursorIcon::ResizeNeSw
                    }
                };
                ctx.set_cursor_icon(cursor);
                if ctx.input(|i| i.pointer.primary_pressed()) {
                    ctx.send_viewport_cmd(ViewportCommand::BeginResize(d));
                }
            }
        }
    }

    fn active_specimen(&self) -> Option<ActiveSpecimen> {
        let masked = self.store.settings.privacy_mask;
        match self.section {
            ActiveSection::System => {
                let host = mask_sensitive(&self.system_fp.host_name, masked);
                Some(ActiveSpecimen {
                    kicker: "SYSTEM".into(),
                    title: host,
                    kind_label: "SYSTEM".into(),
                    header_tag: "SYSTEM".into(),
                    source_key: format!("system:{}", self.system_fp.host_name),
                    sha256_hex: self.system_fp.fingerprint_sha256.clone(),
                    openssh_fp: None,
                    art_grid: self.system_art.clone(),
                    entropy: Some((self.system_fp.entropy_bits, 84.0)),
                })
            }
            ActiveSection::Crypto => {
                let idx = self.selected_crypto_idx.min(self.crypto_items.len().saturating_sub(1));
                let it = self.crypto_items.get(idx)?;
                let (kind_label, header_tag) = match &it.kind {
                    CryptoArtifactKind::SshPublicKey(s) => (
                        "SSH".to_string(),
                        s.key_type.trim_start_matches("ssh-").to_uppercase(),
                    ),
                    CryptoArtifactKind::X509Certificate(_) => ("X.509".into(), "X.509 CERT".into()),
                    CryptoArtifactKind::FileData { .. } => ("FILE".into(), "FILE DIGEST".into()),
                    CryptoArtifactKind::RawText { .. } => ("TEXT".into(), "TEXT DIGEST".into()),
                };
                Some(ActiveSpecimen {
                    kicker: format!(
                        "SPECIMEN {:02} / {:02}  ·  CRYPTOGRAPHIC",
                        idx + 1,
                        self.crypto_items.len()
                    ),
                    title: it.title.clone(),
                    kind_label,
                    header_tag,
                    source_key: it.source_label.clone(),
                    sha256_hex: it.sha256_hex.clone(),
                    openssh_fp: Some(it.sha256_openssh.clone()),
                    art_grid: it.randomart.clone(),
                    entropy: None,
                })
            }
            ActiveSection::DirSeal => {
                let idx = self.selected_dir_idx.min(self.dir_results.len().saturating_sub(1));
                let res = self.dir_results.get(idx)?;
                Some(ActiveSpecimen {
                    kicker: format!("SEAL {:02} / {:02}", idx + 1, self.dir_results.len()),
                    title: res.baseline.folder_name.clone(),
                    kind_label: "DIR SEAL".into(),
                    header_tag: "DIR SEAL".into(),
                    source_key: res.baseline.root_path.clone(),
                    sha256_hex: res.baseline.root_sha256.clone(),
                    openssh_fp: None,
                    art_grid: res.randomart.clone(),
                    entropy: None,
                })
            }
            ActiveSection::TlsWatch => {
                let idx = self
                    .selected_tls_idx
                    .min(self.store.tls_watchlist.len().saturating_sub(1));
                let entry = self.store.tls_watchlist.get(idx)?;
                let digest = entry.digest_bytes()?;
                let sha = entry.last_sha256.clone()?;
                let art = compute_randomart(&digest, "TLS CERT");
                Some(ActiveSpecimen {
                    kicker: format!(
                        "WATCH {:02} / {:02}  ·  LIVE TLS ENDPOINT",
                        idx + 1,
                        self.store.tls_watchlist.len()
                    ),
                    title: entry.host.clone(),
                    kind_label: "TLS".into(),
                    header_tag: entry.host.to_uppercase(),
                    source_key: format!("tls:{}", entry.host),
                    sha256_hex: sha,
                    openssh_fp: entry.openssh_fp.clone(),
                    art_grid: art,
                    entropy: None,
                })
            }
            ActiveSection::Vault => {
                let filtered = self.filtered_vault_indices();
                let &real_idx = filtered
                    .get(self.selected_vault_idx.min(filtered.len().saturating_sub(1)))?;
                let v = self.store.vault.get(real_idx)?;
                let bytes = hex::decode(&v.sha256_hex).ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                let art = compute_randomart(&arr, &v.kind);
                Some(ActiveSpecimen {
                    kicker: format!("VAULT  ·  {}", v.id),
                    title: v.label.clone(),
                    kind_label: v.kind.clone(),
                    header_tag: v.kind.clone(),
                    source_key: v.source_key.clone(),
                    sha256_hex: v.sha256_hex.clone(),
                    openssh_fp: v.openssh_fp.clone(),
                    art_grid: art,
                    entropy: None,
                })
            }
        }
    }

    fn filtered_vault_indices(&self) -> Vec<usize> {
        let q = self.vault_filter.trim().to_lowercase();
        self.store
            .vault
            .iter()
            .enumerate()
            .filter(|(_, v)| {
                q.is_empty()
                    || v.label.to_lowercase().contains(&q)
                    || v.kind.to_lowercase().contains(&q)
                    || v.sha256_hex.contains(&q)
                    || v.note.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }
}

impl eframe::App for FingerPrintApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        Self::handle_borderless_resize(ctx);
        self.handle_dropped_files(ctx);
        self.poll_async_tasks();
        self.poll_clipboard();

        // Keyboard shortcuts: Ctrl+, opens settings, Esc closes modal
        if ctx.input(|i| i.modifiers.command && i.key_pressed(Key::Comma)) {
            self.settings_open = !self.settings_open;
        }
        if self.settings_open && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.settings_open = false;
        }

        let reveal_elapsed = self.reveal_start.elapsed().as_secs_f32();
        let reveal = (reveal_elapsed / 0.46).clamp(0.0, 1.0);
        if reveal < 1.0 {
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(Duration::from_millis(80));
        }

        if let Some((_, at)) = &self.toast {
            if at.elapsed() > Duration::from_secs(3) {
                self.toast = None;
            }
        }
        if let Some((_, _, at)) = &self.clipboard_banner {
            if at.elapsed() > Duration::from_secs(8) {
                self.clipboard_banner = None;
            }
        }

        let p = self.store.settings.theme_kind().palette();
        let pulse = self.app_start.elapsed().as_secs_f32();
        self.hovered_cell = None;

        // 1. Custom Borderless Architectural Titlebar & Nav (48px)
        egui::TopBottomPanel::top("custom_titlebar")
            .exact_height(48.0)
            .frame(
                egui::Frame::none()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.hairline))
                    .inner_margin(egui::Margin::symmetric(20.0, 0.0)),
            )
            .show(ctx, |ui| {
                self.render_titlebar(ui, ctx, &p);
            });

        // 2. Ultra-Slim Telemetry Footer Rail (28px)
        egui::TopBottomPanel::bottom("status_rail")
            .exact_height(28.0)
            .frame(
                egui::Frame::none()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.hairline))
                    .inner_margin(egui::Margin::symmetric(20.0, 0.0)),
            )
            .show(ctx, |ui| {
                self.render_status_rail(ui, &p);
            });

        // 3. Asymmetric 59 / 41 Exhibition Split Canvas
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(p.canvas))
            .show(ctx, |ui| {
                let full_rect = ui.available_rect_before_wrap();
                let split_x = (full_rect.min.x + full_rect.width() * 0.585).round();

                let stage_rect = Rect::from_min_max(full_rect.min, Pos2::new(split_x, full_rect.max.y));
                let inspector_rect = Rect::from_min_max(Pos2::new(split_x + 1.0, full_rect.min.y), full_rect.max);

                paint_dot_field(ui.painter(), stage_rect, 26.0, &p);
                ui.painter().rect_filled(inspector_rect, Rounding::ZERO, p.surface);
                ui.painter().line_segment(
                    [Pos2::new(split_x, full_rect.min.y), Pos2::new(split_x, full_rect.max.y)],
                    Stroke::new(1.0_f32, p.hairline),
                );

                // Left Exhibition Stage
                let mut stage_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(stage_rect.shrink2(Vec2::new(32.0, 22.0)))
                        .layout(Layout::top_down(Align::LEFT)),
                );
                self.render_exhibition_stage(&mut stage_ui, ctx, &p, reveal, pulse);

                // Right Editorial Inspector
                let mut insp_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(inspector_rect.shrink2(Vec2::new(24.0, 20.0)))
                        .layout(Layout::top_down(Align::LEFT)),
                );
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(&mut insp_ui, |ui| {
                        self.render_inspector(ui, ctx, &p);
                    });

                // Subtle 1px outer frame around borderless window
                let screen = ctx.screen_rect();
                ctx.layer_painter(egui::LayerId::new(
                    egui::Order::Foreground,
                    egui::Id::new("window_frame"),
                ))
                .rect_stroke(screen, Rounding::ZERO, Stroke::new(1.0_f32, p.hairline));
            });

        // 4. Settings Modal Overlay
        if self.settings_open {
            self.render_settings_modal(ctx, &p);
        }

        // 5. Minimal Floating Toast Pill
        if let Some((msg, _)) = &self.toast {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("toast_layer"),
            ));
            let font = FontId::monospace(10.5);
            let galley = painter.layout_no_wrap(msg.clone(), font.clone(), p.invert_fg);
            let box_rect = Rect::from_min_size(
                Pos2::new(24.0, screen.max.y - 68.0),
                Vec2::new(galley.size().x + 24.0, 28.0),
            );
            painter.rect_filled(box_rect, Rounding::same(2.0), p.invert_bg);
            painter.text(box_rect.center(), Align2::CENTER_CENTER, msg, font, p.invert_fg);
        }

        // 6. Monochrome Drag-and-Drop Overlay (Files & Folders!)
        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(screen, Rounding::ZERO, with_alpha(p.canvas, 232));
            painter.rect_stroke(screen.shrink(28.0), Rounding::ZERO, Stroke::new(1.2_f32, p.ink));
            painter.text(
                screen.center(),
                Align2::CENTER_CENTER,
                "[ DROP FILE · FOLDER (DIR SEAL) · SSH KEY · PEM CERT ]",
                FontId::monospace(14.0),
                p.ink,
            );
        }
    }
}

impl FingerPrintApp {
    fn render_titlebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let bar_rect = ui.max_rect();
        let drag_resp = ui.interact(bar_rect, ui.id().with("title_drag"), Sense::click_and_drag());
        if drag_resp.drag_started_by(egui::PointerButton::Primary) {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        if drag_resp.double_clicked() {
            let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
        }

        ui.horizontal_centered(|ui| {
            // 3x3 Brand Mark
            let (mr, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
            let mp = ui.painter_at(mr);
            mp.rect_stroke(mr, Rounding::ZERO, Stroke::new(1.0_f32, p.rule_strong));
            let bits = [1, 0, 1, 0, 1, 0, 1, 0, 1];
            for i in 0..9 {
                if bits[i] == 1 {
                    let gx = (i % 3) as f32;
                    let gy = (i / 3) as f32;
                    mp.rect_filled(
                        Rect::from_min_size(
                            Pos2::new(mr.min.x + 3.0 + gx * 4.0, mr.min.y + 3.0 + gy * 4.0),
                            Vec2::splat(2.5),
                        ),
                        Rounding::ZERO,
                        p.ink,
                    );
                }
            }
            ui.add_space(4.0);
            ui.label(RichText::new("F P S C O P E").monospace().size(12.0).strong().color(p.ink));

            ui.add_space(24.0);

            // 5 Clean Architectural Section Tabs
            for &sec in ActiveSection::all() {
                let active = self.section == sec;
                let count_suffix = match sec {
                    ActiveSection::Crypto => Some(self.crypto_items.len()),
                    ActiveSection::DirSeal if !self.dir_results.is_empty() => {
                        Some(self.dir_results.len())
                    }
                    ActiveSection::TlsWatch => Some(self.store.tls_watchlist.len()),
                    ActiveSection::Vault if !self.store.vault.is_empty() => {
                        Some(self.store.vault.len())
                    }
                    _ => None,
                };
                let text = match count_suffix {
                    Some(n) => format!("{} {:02}", sec.label(), n),
                    None => sec.label().to_string(),
                };
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(98.0, 46.0), Sense::click());
                if resp.hovered() {
                    ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                let tp = ui.painter_at(rect);
                tp.text(
                    rect.center(),
                    Align2::CENTER_CENTER,
                    text,
                    FontId::monospace(10.0),
                    if active {
                        p.ink
                    } else if resp.hovered() {
                        p.ink_mid
                    } else {
                        p.ink_dim
                    },
                );
                if active {
                    tp.line_segment(
                        [
                            Pos2::new(rect.min.x + 12.0, rect.max.y - 1.0),
                            Pos2::new(rect.max.x - 12.0, rect.max.y - 1.0),
                        ],
                        Stroke::new(2.0_f32, p.ink),
                    );
                }
                if resp.clicked() && self.section != sec {
                    self.section = sec;
                    self.trigger_reveal();
                }
            }

            // Right: CLIP WATCH + SETTINGS + Window Controls
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if window_ctrl_btn(ui, "×", true, p) {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                if window_ctrl_btn(ui, if is_max { "❐" } else { "□" }, false, p) {
                    ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                }
                if window_ctrl_btn(ui, "—", false, p) {
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                }

                ui.add_space(10.0);
                let (sep, _) = ui.allocate_exact_size(Vec2::new(1.0, 16.0), Sense::hover());
                ui.painter().line_segment(
                    [sep.center_top(), sep.center_bottom()],
                    Stroke::new(1.0_f32, p.hairline),
                );
                ui.add_space(10.0);

                if typo_switch(ui, "SETTINGS", self.settings_open, p) {
                    self.settings_open = !self.settings_open;
                }
                ui.add_space(8.0);
                let clip_on = self.store.settings.clipboard_watch;
                if typo_switch(ui, if clip_on { "CLIP ●" } else { "CLIP ○" }, clip_on, p) {
                    self.store.settings.clipboard_watch = !clip_on;
                    self.store.save();
                    self.notify(if self.store.settings.clipboard_watch {
                        "CLIPBOARD WATCH  ·  ENABLED"
                    } else {
                        "CLIPBOARD WATCH  ·  PAUSED"
                    });
                }
            });
        });
    }

    fn render_status_rail(&self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal_centered(|ui| {
            let clip_status = if self.store.settings.clipboard_watch {
                "CLIP WATCH: ON"
            } else {
                "CLIP WATCH: OFF"
            };
            ui.label(
                RichText::new(format!(
                    "{}  ·  VAULT {:02}  ·  {}",
                    clip_status,
                    self.store.vault.len(),
                    self.store.settings.font_preset().label()
                ))
                .monospace()
                .size(9.5)
                .color(p.ink_dim),
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(hc) = self.hovered_cell {
                    ui.label(
                        RichText::new(format!(
                            "CELL ({:02},{:02})  ·  VISITS {:02}  ·  GLYPH '{}'",
                            hc.x, hc.y, hc.visits, hc.glyph
                        ))
                        .monospace()
                        .size(9.5)
                        .color(p.ink),
                    );
                } else {
                    ui.label(
                        RichText::new("DROP FILE OR FOLDER ANYWHERE  ·  CTRL+, SETTINGS")
                            .monospace()
                            .size(9.5)
                            .color(p.ink_dim),
                    );
                }
            });
        });
    }

    fn render_exhibition_stage(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        p: &Palette,
        reveal: f32,
        pulse: f32,
    ) {
        // Live Clipboard Watch Match/Detection Banner
        if let Some((msg, matched, _)) = self.clipboard_banner.clone() {
            egui::Frame::none()
                .fill(if matched { p.invert_bg } else { p.surface })
                .stroke(Stroke::new(1.0_f32, if matched { p.invert_bg } else { p.rule_strong }))
                .rounding(Rounding::same(2.0))
                .inner_margin(egui::Margin::symmetric(12.0, 6.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&msg)
                                .monospace()
                                .size(10.0)
                                .strong()
                                .color(if matched { p.invert_fg } else { p.ink }),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let dismiss = ui.add(
                                egui::Label::new(
                                    RichText::new("×")
                                        .monospace()
                                        .size(11.0)
                                        .color(if matched { p.invert_fg } else { p.ink_mid }),
                                )
                                .sense(Sense::click()),
                            );
                            if dismiss.clicked() {
                                self.clipboard_banner = None;
                            }
                        });
                    });
                });
            ui.add_space(12.0);
        }

        let avail_w = ui.available_width();
        let avail_h = ui.available_height();

        let Some(spec) = self.active_specimen() else {
            ui.vertical_centered(|ui| {
                ui.add_space((avail_h * 0.34).max(60.0));
                let empty_title = match self.section {
                    ActiveSection::DirSeal => "NO DIRECTORY SEALED YET",
                    ActiveSection::TlsWatch => "SELECT OR CHECK A TLS HOST",
                    ActiveSection::Vault => "TRUST VAULT IS EMPTY",
                    _ => "NO SPECIMEN LOADED",
                };
                ui.label(RichText::new(empty_title).monospace().size(13.0).color(p.ink));
                ui.add_space(10.0);
                let hint = match self.section {
                    ActiveSection::DirSeal => "フォルダをドラッグ＆ドロップするか、右上の「+ SEAL FOLDER」から計測してください。",
                    ActiveSection::TlsWatch => "右の「CHECK ALL」を押すと登録ホストの証明書を一括取得して矩形アート表示します。",
                    ActiveSection::Vault => "各画面右上の「PIN TO VAULT」で信頼済みフィンガープリントを登録できます。",
                    _ => "ファイル・SSH鍵・証明書をドロップして解析します。",
                };
                ui.label(RichText::new(hint).size(12.0).color(p.ink_mid));
                ui.add_space(20.0);
                match self.section {
                    ActiveSection::DirSeal => {
                        if action_btn(ui, "+ SEAL FOLDER", true, p) {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                self.start_directory_scan(ctx, dir);
                            }
                        }
                    }
                    ActiveSection::TlsWatch => {
                        if action_btn(ui, "CHECK ALL HOSTS  →", true, p) {
                            self.start_tls_check_all(ctx);
                        }
                    }
                    _ => {}
                }
            });
            return;
        };

        let trust = self
            .store
            .evaluate_trust(&spec.sha256_hex, &spec.source_key);

        // Top Specimen Header + Vault Pin + Export Actions
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&spec.kicker).monospace().size(9.5).color(p.ink_dim));
                    ui.add_space(6.0);
                    match &trust {
                        TrustStatus::Trusted => stamp(ui, "TRUSTED ●", true, p),
                        TrustStatus::Changed { .. } => stamp(ui, "CHANGED !", true, p),
                        TrustStatus::Unpinned => stamp(ui, "UNPINNED", false, p),
                    }
                });
                ui.label(RichText::new(&spec.title).size(21.0).strong().color(p.ink));
            });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_btn(ui, "SVG", false, p) {
                    self.save_svg_poster(&spec);
                }
                if action_btn(ui, "ASCII", false, p) {
                    self.copy_with_toast(ctx, &spec.art_grid.ascii, "TUI RANDOMART");
                }
                let pin_label = match &trust {
                    TrustStatus::Trusted => "PINNED ●",
                    TrustStatus::Changed { .. } => "UPDATE PIN",
                    TrustStatus::Unpinned => "+ PIN VAULT",
                };
                if action_btn(ui, pin_label, !matches!(trust, TrustStatus::Trusted), p) {
                    self.store.pin_to_vault(
                        spec.title.clone(),
                        spec.kind_label.clone(),
                        spec.sha256_hex.clone(),
                        spec.openssh_fp.clone(),
                        spec.source_key.clone(),
                        String::new(),
                    );
                    self.notify(format!("PINNED TO VAULT  ·  {}", spec.title));
                }
            });
        });

        // Alert strip if Vault detects a hash change for the same source!
        if let TrustStatus::Changed { expected } = &trust {
            ui.add_space(8.0);
            egui::Frame::none()
                .fill(p.surface)
                .stroke(Stroke::new(1.2_f32, p.ink))
                .rounding(Rounding::same(2.0))
                .inner_margin(egui::Margin::symmetric(12.0, 5.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "! VAULT MISMATCH  ·  EXPECTED {}... (PINNED {})",
                            &expected.sha256_hex[..16],
                            expected.pinned_at.format("%Y-%m-%d")
                        ))
                        .monospace()
                        .size(10.0)
                        .color(p.ink),
                    );
                });
        }

        ui.add_space(16.0);

        let max_by_w = (avail_w - 112.0) / 17.0;
        let max_by_h = (avail_h - 305.0) / 9.0;
        let cell_px = max_by_w.min(max_by_h).clamp(17.5, 31.0);

        let art_style = self.store.settings.art_style();
        let show_trail = self.store.settings.show_trail;

        ui.vertical_centered(|ui| {
            let hc = draw_specimen_plate(
                ui,
                &spec.art_grid,
                &spec.sha256_hex,
                &spec.header_tag,
                art_style,
                show_trail,
                reveal,
                pulse,
                cell_px,
                p,
            );
            if hc.is_some() {
                self.hovered_cell = hc;
            }
        });

        ui.add_space(14.0);

        // Centered Pure Typographic Mode Switcher Strip (6 Modes + Trail/Replay)
        ui.vertical_centered(|ui| {
            ui.horizontal_wrapped(|ui| {
                let row_w = 570.0_f32.min(avail_w);
                ui.add_space(((avail_w - row_w) * 0.5).max(0.0));
                for &st in ArtStyle::all() {
                    if typo_switch(ui, st.label(), art_style == st, p) {
                        self.store.settings.set_art_style(st);
                        self.store.save();
                        self.trigger_reveal();
                    }
                    ui.add_space(4.0);
                }
                ui.label(RichText::new("│").monospace().size(11.0).color(p.hairline));
                ui.add_space(4.0);
                if typo_switch(
                    ui,
                    if show_trail { "TRAIL ●" } else { "TRAIL ○" },
                    show_trail,
                    p,
                ) {
                    self.store.settings.show_trail = !show_trail;
                    self.store.save();
                }
                ui.add_space(4.0);
                if typo_switch(ui, "REPLAY", false, p) {
                    self.trigger_reveal();
                }
            });
        });

        ui.add_space(18.0);
        rule(ui, p);
        ui.add_space(14.0);

        // Sculptural Safety-Number Monospace Digest Footer
        let (line1, line2) = format_safety_blocks(&spec.sha256_hex);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.label(
                    RichText::new("SHA-256")
                        .monospace()
                        .size(9.5)
                        .color(p.ink_dim),
                );
                let digest_resp = egui::Frame::none()
                    .inner_margin(egui::Margin::symmetric(0.0, 2.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new(&line1).monospace().size(13.0).color(p.ink));
                        ui.label(RichText::new(&line2).monospace().size(13.0).color(p.ink_mid));
                    })
                    .response
                    .interact(Sense::click());
                if digest_resp.hovered() {
                    ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if digest_resp.clicked() {
                    self.copy_with_toast(ctx, &spec.sha256_hex, "SHA-256 HEX");
                }
                if let Some(ssh_fp) = &spec.openssh_fp {
                    ui.add_space(3.0);
                    let ssh_resp = ui.add(
                        egui::Label::new(RichText::new(ssh_fp).monospace().size(10.5).color(p.ink_dim))
                            .sense(Sense::click()),
                    );
                    if ssh_resp.hovered() {
                        ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if ssh_resp.clicked() {
                        self.copy_with_toast(ctx, ssh_fp, "OPENSSH SHA256");
                    }
                }
            });

            if let Some((bits, max_bits)) = spec.entropy {
                ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.label(
                            RichText::new(format!("ENTROPY  {:.1} / {:.0} BITS", bits, max_bits))
                                .monospace()
                                .size(9.5)
                                .color(p.ink_mid),
                        );
                        draw_entropy_strip(ui, bits, max_bits, p);
                    });
                });
            }
        });
    }

    fn render_inspector(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        match self.section {
            ActiveSection::System => self.render_system_inspector(ui, ctx, p),
            ActiveSection::Crypto => self.render_crypto_inspector(ui, ctx, p),
            ActiveSection::DirSeal => self.render_dir_seal_inspector(ui, ctx, p),
            ActiveSection::TlsWatch => self.render_tls_watch_inspector(ui, ctx, p),
            ActiveSection::Vault => self.render_vault_inspector(ui, ctx, p),
        }
    }

    fn render_system_inspector(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let masked = self.store.settings.privacy_mask;
        ui.horizontal(|ui| {
            ui.label(RichText::new("01 / HARDWARE SPECIFICATION").monospace().size(10.0).color(p.ink_dim));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_btn(ui, "REFRESH", false, p) {
                    let gpu = Some(self.system_fp.gpu_renderer.clone());
                    self.system_fp = SystemFingerprint::collect(gpu);
                    self.system_art = compute_randomart(&self.system_fp.digest_bytes, "SYSTEM");
                    self.trigger_reveal();
                    self.notify("REFRESHED SYSTEM SPECIMEN");
                }
            });
        });

        ui.add_space(10.0);
        rule(ui, p);

        let host = mask_sensitive(&self.system_fp.host_name, masked);
        if catalog_row(ui, "HOSTNAME", &host, true, p) {
            self.copy_with_toast(ctx, &self.system_fp.host_name.clone(), "HOSTNAME");
        }
        catalog_row(ui, "OS", &self.system_fp.os_name, false, p);
        catalog_row(ui, "KERNEL", &self.system_fp.kernel_version, false, p);
        catalog_row(ui, "ARCH", &self.system_fp.cpu_arch.to_uppercase(), false, p);
        catalog_row(ui, "UPTIME", &self.system_fp.format_uptime(), false, p);
        catalog_row(ui, "PROCESSOR", &self.system_fp.cpu_brand, false, p);
        catalog_row(
            ui,
            "CORES / CLK",
            &format!(
                "{}P / {}L  ·  {} MHz",
                self.system_fp.physical_cores,
                self.system_fp.logical_cores,
                self.system_fp.cpu_freq_mhz
            ),
            false,
            p,
        );
        catalog_row(ui, "GPU", &self.system_fp.gpu_renderer, false, p);

        ui.add_space(20.0);
        ui.label(RichText::new("02 / MEMORY & STORAGE").monospace().size(10.0).color(p.ink_dim));
        ui.add_space(10.0);

        let ram_ratio = if self.system_fp.total_memory_gb > 0.0 {
            (self.system_fp.used_memory_gb / self.system_fp.total_memory_gb) as f32
        } else {
            0.0
        };
        minimal_bar(
            ui,
            "RAM",
            ram_ratio,
            &format!(
                "{:.1} / {:.1} GB",
                self.system_fp.used_memory_gb, self.system_fp.total_memory_gb
            ),
            p,
        );
        for disk in &self.system_fp.disks {
            let used = (disk.total_gb - disk.available_gb).max(0.0);
            let ratio = if disk.total_gb > 0.0 {
                (used / disk.total_gb) as f32
            } else {
                0.0
            };
            ui.add_space(8.0);
            minimal_bar(
                ui,
                &format!("{}  {}", disk.mount_point, disk.file_system),
                ratio,
                &format!("{:.0} / {:.0} GB", used, disk.total_gb),
                p,
            );
        }

        ui.add_space(22.0);
        ui.label(
            RichText::new(format!("03 / NETWORK ADAPTERS  ({:02})", self.system_fp.networks.len()))
                .monospace()
                .size(10.0)
                .color(p.ink_dim),
        );
        ui.add_space(8.0);
        rule(ui, p);

        for net in &self.system_fp.networks {
            let mac = mask_sensitive(&net.mac_address, masked);
            let val = if net.ips.is_empty() {
                mac
            } else {
                format!("{}  ·  {}", mac, mask_sensitive(&net.ips[0], masked))
            };
            catalog_row(ui, &net.name, &val, false, p);
        }
    }

    fn render_crypto_inspector(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        ui.horizontal_wrapped(|ui| {
            if action_btn(ui, "+ FILE", true, p) {
                self.pick_and_analyze_file();
            }
            if action_btn(
                ui,
                if self.inspect_drawer_open { "− INPUT / TLS" } else { "+ INPUT / TLS" },
                self.inspect_drawer_open,
                p,
            ) {
                self.inspect_drawer_open = !self.inspect_drawer_open;
            }
            if action_btn(ui, "SCAN ~/.SSH", false, p) {
                let keys = scan_local_ssh_keys();
                let count = keys.len();
                for k in keys.into_iter().rev() {
                    self.crypto_items.insert(0, k);
                }
                self.selected_crypto_idx = 0;
                self.trigger_reveal();
                self.notify(format!("SCANNED ~/.SSH  ·  {} KEYS", count));
            }
        });

        if self.inspect_drawer_open {
            ui.add_space(12.0);
            rule(ui, p);
            ui.add_space(10.0);

            ui.label(RichText::new("REMOTE TLS CERTIFICATE").monospace().size(9.5).color(p.ink_dim));
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.tls_host_input)
                        .font(FontId::monospace(11.5))
                        .desired_width(ui.available_width() - 96.0)
                        .hint_text("github.com:443"),
                );
                let lbl = if self.tls_fetching { "..." } else { "FETCH" };
                if !self.tls_fetching && action_btn(ui, lbl, true, p) {
                    let host = self.tls_host_input.clone();
                    let (tx, rx) = mpsc::channel();
                    let repaint = ctx.clone();
                    self.tls_fetch_rx = Some(rx);
                    self.tls_fetching = true;
                    thread::spawn(move || {
                        let res = fetch_remote_tls_certificate(&host);
                        let _ = tx.send(res);
                        repaint.request_repaint();
                    });
                }
            });

            ui.add_space(10.0);
            ui.label(RichText::new("PASTE SSH KEY / PEM / TEXT").monospace().size(9.5).color(p.ink_dim));
            ui.add(
                TextEdit::multiline(&mut self.crypto_input)
                    .font(FontId::monospace(11.0))
                    .desired_rows(3)
                    .desired_width(ui.available_width())
                    .hint_text("ssh-ed25519 ... or -----BEGIN CERTIFICATE-----"),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if action_btn(ui, "ANALYZE", true, p) && !self.crypto_input.trim().is_empty() {
                    let fp = analyze_text_input(&self.crypto_input, "PASTED");
                    self.crypto_items.insert(0, fp);
                    self.selected_crypto_idx = 0;
                    self.trigger_reveal();
                    self.notify("ANALYZED INPUT");
                }
                if action_btn(ui, "CLEAR", false, p) {
                    self.crypto_input.clear();
                }
            });

            ui.add_space(10.0);
            ui.label(RichText::new("VERIFY EXPECTED HASH").monospace().size(9.5).color(p.ink_dim));
            ui.add(
                TextEdit::singleline(&mut self.verify_hash_input)
                    .font(FontId::monospace(11.0))
                    .desired_width(ui.available_width())
                    .hint_text("SHA-256 / SHA256:... / SHA-1 / MD5"),
            );
        }

        ui.add_space(16.0);
        ui.label(
            RichText::new(format!("01 / SPECIMEN INDEX  ({:02})", self.crypto_items.len()))
                .monospace()
                .size(10.0)
                .color(p.ink_dim),
        );
        ui.add_space(6.0);
        rule(ui, p);

        for idx in 0..self.crypto_items.len() {
            let active = idx == self.selected_crypto_idx;
            let title = self.crypto_items[idx].title.clone();
            let sub = self.crypto_items[idx].source_label.clone();
            if index_row(ui, idx + 1, &title, &sub, active, p) && !active {
                self.selected_crypto_idx = idx;
                self.trigger_reveal();
            }
        }

        if self.crypto_items.is_empty() {
            return;
        }
        let item = self.crypto_items[self.selected_crypto_idx.min(self.crypto_items.len() - 1)].clone();

        if !self.verify_hash_input.trim().is_empty() {
            ui.add_space(10.0);
            let t = self.verify_hash_input.trim();
            let tl = t.to_lowercase();
            let matched = tl == item.sha256_hex
                || t == item.sha256_openssh
                || tl == item.sha512_hex
                || tl == item.sha1_hex
                || tl == item.md5_hex
                || tl == item.md5_colon;
            stamp(
                ui,
                if matched { "CHECKSUM VERIFIED · MATCH" } else { "CHECKSUM · MISMATCH" },
                matched,
                p,
            );
        }

        ui.add_space(18.0);
        ui.label(RichText::new("02 / DIGESTS  (CLICK TO COPY)").monospace().size(10.0).color(p.ink_dim));
        ui.add_space(6.0);
        rule(ui, p);

        if catalog_row(ui, "SSH SHA256", &item.sha256_openssh, true, p) {
            self.copy_with_toast(ctx, &item.sha256_openssh, "OPENSSH SHA256");
        }
        if catalog_row(ui, "MD5 COLON", &item.md5_colon, true, p) {
            self.copy_with_toast(ctx, &item.md5_colon, "MD5");
        }
        if catalog_row(ui, "SHA-1", &item.sha1_hex, true, p) {
            self.copy_with_toast(ctx, &item.sha1_hex, "SHA-1");
        }
        if catalog_row(ui, "SHA-512", &item.sha512_hex, true, p) {
            self.copy_with_toast(ctx, &item.sha512_hex, "SHA-512");
        }

        ui.add_space(18.0);
        ui.label(RichText::new("03 / METADATA").monospace().size(10.0).color(p.ink_dim));
        ui.add_space(6.0);
        rule(ui, p);

        match &item.kind {
            CryptoArtifactKind::SshPublicKey(ssh) => {
                catalog_row(ui, "TYPE", &ssh.key_type, false, p);
                catalog_row(ui, "COMMENT", &ssh.comment, false, p);
                catalog_row(
                    ui,
                    "STRENGTH",
                    &ssh.estimated_bits
                        .map(|b| format!("{} bits", b))
                        .unwrap_or_else(|| "-".into()),
                    false,
                    p,
                );
                catalog_row(ui, "BLOB", &format!("{} bytes", ssh.raw_bytes_len), false, p);
            }
            CryptoArtifactKind::X509Certificate(cert) => {
                ui.add_space(4.0);
                stamp(
                    ui,
                    if cert.is_valid_now { "CERTIFICATE · VALID" } else { "CERTIFICATE · EXPIRED" },
                    cert.is_valid_now,
                    p,
                );
                ui.add_space(4.0);
                catalog_row(ui, "SUBJECT", &cert.subject, false, p);
                catalog_row(ui, "ISSUER", &cert.issuer, false, p);
                catalog_row(ui, "SERIAL", &cert.serial_hex, false, p);
                catalog_row(ui, "NOT BEFORE", &cert.not_before, false, p);
                catalog_row(ui, "NOT AFTER", &cert.not_after, false, p);
                catalog_row(ui, "SIG OID", &cert.signature_algorithm, false, p);
                if !cert.san_dns.is_empty() {
                    catalog_row(ui, "SANS", &cert.san_dns.join(", "), false, p);
                }
            }
            CryptoArtifactKind::FileData { size_bytes } => {
                catalog_row(ui, "SIZE", &format_bytes(*size_bytes as u64), false, p);
            }
            CryptoArtifactKind::RawText { char_count } => {
                catalog_row(ui, "LENGTH", &format!("{} chars", char_count), false, p);
            }
        }
    }

    fn render_dir_seal_inspector(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        ui.horizontal_wrapped(|ui| {
            let lbl = if self.dir_scanning { "SCANNING..." } else { "+ SEAL FOLDER" };
            if !self.dir_scanning && action_btn(ui, lbl, true, p) {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    self.start_directory_scan(ctx, dir);
                }
            }
            if let Some(cur) = self.dir_results.get(self.selected_dir_idx).cloned() {
                if !self.dir_scanning && action_btn(ui, "VERIFY / RE-SCAN", false, p) {
                    self.start_directory_scan(ctx, PathBuf::from(&cur.baseline.root_path));
                }
                if cur.diff.as_ref().map(|d| !d.is_intact()).unwrap_or(false)
                    && action_btn(ui, "ACCEPT AS NEW BASELINE", false, p)
                {
                    let key = cur.baseline.root_path.clone();
                    self.store
                        .dir_baselines
                        .retain(|b| !b.root_path.eq_ignore_ascii_case(&key));
                    self.store.dir_baselines.insert(0, cur.baseline.clone());
                    self.store.save();
                    if let Some(item) = self.dir_results.get_mut(self.selected_dir_idx) {
                        item.diff = Some(compare_baselines(&cur.baseline, &cur.baseline));
                    }
                    self.notify("BASELINE UPDATED");
                }
            }
        });

        ui.add_space(16.0);
        ui.label(
            RichText::new(format!("01 / SEALED DIRECTORIES  ({:02})", self.dir_results.len()))
                .monospace()
                .size(10.0)
                .color(p.ink_dim),
        );
        ui.add_space(6.0);
        rule(ui, p);

        if self.dir_results.is_empty() {
            ui.add_space(14.0);
            ui.label(
                RichText::new("フォルダを選択またはドロップすると、全ファイルのMerkle指紋を作成して改ざん・変更を検知できます。")
                    .size(12.0)
                    .color(p.ink_mid),
            );
            return;
        }

        let mut remove_idx: Option<usize> = None;
        for idx in 0..self.dir_results.len() {
            let active = idx == self.selected_dir_idx;
            let name = self.dir_results[idx].baseline.folder_name.clone();
            let status = match &self.dir_results[idx].diff {
                Some(d) if d.is_intact() => "INTACT".to_string(),
                Some(d) => format!("+{} ~{} -{}", d.added.len(), d.modified.len(), d.removed.len()),
                None => format!("{} files", self.dir_results[idx].baseline.file_count),
            };
            if index_row(ui, idx + 1, &name, &status, active, p) && !active {
                self.selected_dir_idx = idx;
                self.trigger_reveal();
            }
        }

        let idx = self.selected_dir_idx.min(self.dir_results.len() - 1);
        let cur = self.dir_results[idx].clone();

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("02 / INTEGRITY REPORT").monospace().size(10.0).color(p.ink_dim));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if typo_switch(ui, "REMOVE", false, p) {
                    remove_idx = Some(idx);
                }
            });
        });
        ui.add_space(6.0);
        rule(ui, p);

        if let Some(diff) = &cur.diff {
            ui.add_space(6.0);
            if diff.is_intact() {
                stamp(
                    ui,
                    &format!("INTACT  ·  ALL {} FILES VERIFIED", diff.unchanged),
                    true,
                    p,
                );
            } else {
                stamp(
                    ui,
                    &format!(
                        "TAMPER / CHANGES  ·  +{} ADDED  ~{} MODIFIED  -{} REMOVED",
                        diff.added.len(),
                        diff.modified.len(),
                        diff.removed.len()
                    ),
                    true,
                    p,
                );
                ui.add_space(8.0);
                for f in diff.modified.iter().take(20) {
                    catalog_row(ui, "~ MODIFIED", f, false, p);
                }
                for f in diff.added.iter().take(20) {
                    catalog_row(ui, "+ ADDED", f, false, p);
                }
                for f in diff.removed.iter().take(20) {
                    catalog_row(ui, "- REMOVED", f, false, p);
                }
            }
            ui.add_space(8.0);
        }

        catalog_row(ui, "PATH", &cur.baseline.root_path, true, p);
        catalog_row(ui, "FILES", &format!("{} files", cur.baseline.file_count), false, p);
        catalog_row(ui, "SIZE", &format_bytes(cur.baseline.total_bytes), false, p);
        catalog_row(
            ui,
            "SEALED AT",
            &cur.baseline.sealed_at.format("%Y-%m-%d %H:%M:%S").to_string(),
            false,
            p,
        );
        if cur.skipped_entries > 0 {
            catalog_row(ui, "IGNORED", &format!("{} entries", cur.skipped_entries), false, p);
        }

        if let Some(ri) = remove_idx {
            let path_key = self.dir_results[ri].baseline.root_path.clone();
            self.dir_results.remove(ri);
            self.store
                .dir_baselines
                .retain(|b| !b.root_path.eq_ignore_ascii_case(&path_key));
            self.store.save();
            self.selected_dir_idx = 0;
            self.notify("REMOVED DIRECTORY SEAL");
        }
    }

    fn render_tls_watch_inspector(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        // Add host + Check All toolbar
        ui.horizontal(|ui| {
            let resp = ui.add(
                TextEdit::singleline(&mut self.tls_add_input)
                    .font(FontId::monospace(11.5))
                    .desired_width(ui.available_width() - 186.0)
                    .hint_text("domain.com or host:443"),
            );
            let submitted = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if (action_btn(ui, "+ ADD", false, p) || submitted) && !self.tls_add_input.trim().is_empty()
            {
                let host = normalize_host(&self.tls_add_input);
                if !host.is_empty()
                    && !self
                        .store
                        .tls_watchlist
                        .iter()
                        .any(|e| e.host.eq_ignore_ascii_case(&host))
                {
                    self.store.tls_watchlist.insert(0, TlsWatchEntry::new(&host));
                    self.store.save();
                    self.selected_tls_idx = 0;
                    self.tls_add_input.clear();
                    self.start_tls_check_single(ctx, 0);
                }
            }
            let chk_lbl = if self.tls_batch_remaining > 0 {
                "CHECKING..."
            } else {
                "CHECK ALL"
            };
            if self.tls_batch_remaining == 0 && action_btn(ui, chk_lbl, true, p) {
                self.start_tls_check_all(ctx);
            }
        });

        ui.add_space(16.0);
        ui.label(
            RichText::new(format!("01 / MONITORED HOSTS  ({:02})", self.store.tls_watchlist.len()))
                .monospace()
                .size(10.0)
                .color(p.ink_dim),
        );
        ui.add_space(6.0);
        rule(ui, p);

        let warn_days = self.store.settings.tls_warn_days;
        for idx in 0..self.store.tls_watchlist.len() {
            let active = idx == self.selected_tls_idx;
            let e = &self.store.tls_watchlist[idx];
            let host = e.host.clone();
            let tag = e.status_tag(warn_days);
            let sub = match e.days_remaining {
                Some(d) => format!("{}  ·  {}d", tag, d),
                None => tag.to_string(),
            };
            if index_row(ui, idx + 1, &host, &sub, active, p) && !active {
                self.selected_tls_idx = idx;
                self.trigger_reveal();
            }
        }

        if self.store.tls_watchlist.is_empty() {
            return;
        }
        let idx = self.selected_tls_idx.min(self.store.tls_watchlist.len() - 1);
        let cur = self.store.tls_watchlist[idx].clone();

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("02 / ENDPOINT DETAILS").monospace().size(10.0).color(p.ink_dim));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if typo_switch(ui, "REMOVE", false, p) {
                    self.store.tls_watchlist.remove(idx);
                    self.store.save();
                    self.selected_tls_idx = 0;
                    self.notify("REMOVED TLS HOST");
                    return;
                }
                ui.add_space(8.0);
                if self.tls_batch_remaining == 0 && typo_switch(ui, "RE-CHECK", false, p) {
                    self.start_tls_check_single(ctx, idx);
                }
            });
        });
        ui.add_space(6.0);
        rule(ui, p);

        let status = cur.status_tag(warn_days);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            stamp(ui, &format!("STATUS: {}", status), status != "PENDING", p);
            if let Some(d) = cur.days_remaining {
                stamp(ui, &format!("EXPIRES IN {} DAYS", d), d <= warn_days, p);
            }
        });
        ui.add_space(8.0);

        if let Some(err) = &cur.last_error {
            catalog_row(ui, "ERROR", err, false, p);
        }
        if let Some(subj) = &cur.subject {
            catalog_row(ui, "SUBJECT", subj, false, p);
        }
        if let Some(iss) = &cur.issuer {
            catalog_row(ui, "ISSUER", iss, false, p);
        }
        if let Some(na) = &cur.not_after {
            catalog_row(ui, "NOT AFTER", na, false, p);
        }
        if let Some(prev) = &cur.previous_sha256 {
            catalog_row(ui, "PREV SHA256", prev, true, p);
        }
        if let Some(at) = cur.last_checked {
            catalog_row(ui, "CHECKED", &at.format("%Y-%m-%d %H:%M:%S").to_string(), false, p);
        }
    }

    fn render_vault_inspector(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        ui.add(
            TextEdit::singleline(&mut self.vault_filter)
                .font(FontId::monospace(11.5))
                .desired_width(ui.available_width())
                .hint_text("FILTER TRUST VAULT (LABEL / KIND / HASH / NOTE)..."),
        );

        let indices = self.filtered_vault_indices();
        ui.add_space(14.0);
        ui.label(
            RichText::new(format!("01 / PINNED ENTRIES  ({:02})", indices.len()))
                .monospace()
                .size(10.0)
                .color(p.ink_dim),
        );
        ui.add_space(6.0);
        rule(ui, p);

        if indices.is_empty() {
            ui.add_space(14.0);
            ui.label(
                RichText::new("信頼済みの鍵・証明書・ファイル・フォルダ指紋を「+ PIN VAULT」で登録すると、次回から改ざんや差し替えを自動検知できます。")
                    .size(12.0)
                    .color(p.ink_mid),
            );
            return;
        }

        for (pos, &real_idx) in indices.iter().enumerate() {
            let active = pos == self.selected_vault_idx;
            let v = &self.store.vault[real_idx];
            if index_row(ui, pos + 1, &v.label, &v.kind, active, p) && !active {
                self.selected_vault_idx = pos;
                self.trigger_reveal();
            }
        }

        let pos = self.selected_vault_idx.min(indices.len() - 1);
        let real_idx = indices[pos];
        let v = self.store.vault[real_idx].clone();

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("02 / VAULT RECORD").monospace().size(10.0).color(p.ink_dim));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if typo_switch(ui, "UNPIN / DELETE", false, p) {
                    self.store.remove_vault_entry(real_idx);
                    self.selected_vault_idx = 0;
                    self.notify("REMOVED FROM VAULT");
                }
            });
        });
        ui.add_space(6.0);
        rule(ui, p);

        catalog_row(ui, "VAULT ID", &v.id, false, p);
        catalog_row(ui, "KIND", &v.kind, false, p);
        if catalog_row(ui, "SHA-256", &v.sha256_hex, true, p) {
            self.copy_with_toast(ctx, &v.sha256_hex, "VAULT SHA-256");
        }
        if let Some(ssh) = &v.openssh_fp {
            if catalog_row(ui, "SSH SHA256", ssh, true, p) {
                self.copy_with_toast(ctx, ssh, "VAULT SSH FP");
            }
        }
        catalog_row(ui, "SOURCE", &v.source_key, false, p);
        catalog_row(
            ui,
            "PINNED AT",
            &v.pinned_at.format("%Y-%m-%d %H:%M:%S").to_string(),
            false,
            p,
        );

        ui.add_space(12.0);
        ui.label(RichText::new("NOTE").monospace().size(9.5).color(p.ink_dim));
        if let Some(entry_mut) = self.store.vault.get_mut(real_idx) {
            let note_resp = ui.add(
                TextEdit::singleline(&mut entry_mut.note)
                    .font(FontId::monospace(11.0))
                    .desired_width(ui.available_width())
                    .hint_text("メモを追加（自動保存）"),
            );
            if note_resp.changed() {
                self.store.save();
            }
        }
    }

    /// Sleek Monochrome Architectural Settings Modal
    fn render_settings_modal(&mut self, ctx: &egui::Context, p: &Palette) {
        let screen = ctx.screen_rect();

        // Dimmed backdrop covering full viewport
        egui::Area::new(egui::Id::new("settings_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter()
                    .rect_filled(rect, Rounding::ZERO, with_alpha(p.canvas, 200));
                if resp.clicked() {
                    self.settings_open = false;
                }
            });

        // Centered Modal Dialog (560px wide)
        let modal_w = 560.0_f32.min(screen.width() - 48.0);
        egui::Area::new(egui::Id::new("settings_modal"))
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.2_f32, p.rule_strong))
                    .rounding(Rounding::same(3.0))
                    .inner_margin(egui::Margin::same(28.0))
                    .show(ui, |ui| {
                        ui.set_width(modal_w);

                        // Modal Header
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.label(
                                    RichText::new("FPSCOPE // PREFERENCES")
                                        .monospace()
                                        .size(9.5)
                                        .color(p.ink_dim),
                                );
                                ui.label(RichText::new("Settings").size(20.0).strong().color(p.ink));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if window_ctrl_btn(ui, "×", true, p) {
                                    self.settings_open = false;
                                }
                            });
                        });

                        ui.add_space(14.0);
                        rule(ui, p);
                        ui.add_space(16.0);

                        // 01 / APPEARANCE
                        ui.label(RichText::new("01 / APPEARANCE").monospace().size(10.0).color(p.ink_dim));
                        ui.add_space(10.0);

                        setting_row(ui, "THEME", p, |ui| {
                            if action_btn(ui, "NOIR", self.store.settings.dark_mode, p) {
                                self.store.settings.dark_mode = true;
                                apply_theme(ctx, self.store.settings.theme_kind());
                                self.store.save();
                            }
                            if action_btn(ui, "PAPER", !self.store.settings.dark_mode, p) {
                                self.store.settings.dark_mode = false;
                                apply_theme(ctx, self.store.settings.theme_kind());
                                self.store.save();
                            }
                        });

                        setting_row(ui, "TYPOGRAPHY", p, |ui| {
                            let cur_f = self.store.settings.font_preset();
                            for (lbl, fp) in [
                                ("IBM PLEX", FontPreset::IbmPlex),
                                ("SPACE MONO", FontPreset::SpaceMono),
                                ("JETBRAINS", FontPreset::JetBrains),
                            ] {
                                if action_btn(ui, lbl, cur_f == fp, p) {
                                    self.store.settings.set_font_preset(fp);
                                    apply_fonts(ctx, fp);
                                    self.store.save();
                                }
                            }
                        });

                        setting_row(ui, "ART MODE", p, |ui| {
                            let cur_a = self.store.settings.art_style();
                            for &st in ArtStyle::all() {
                                if action_btn(ui, st.label(), cur_a == st, p) {
                                    self.store.settings.set_art_style(st);
                                    self.store.save();
                                    self.trigger_reveal();
                                }
                            }
                        });

                        setting_row(ui, "TRAIL / MASK", p, |ui| {
                            if action_btn(
                                ui,
                                if self.store.settings.show_trail { "TRAIL: ON" } else { "TRAIL: OFF" },
                                self.store.settings.show_trail,
                                p,
                            ) {
                                self.store.settings.show_trail = !self.store.settings.show_trail;
                                self.store.save();
                            }
                            if action_btn(
                                ui,
                                if self.store.settings.privacy_mask { "PRIVACY MASK: ON" } else { "PRIVACY MASK: OFF" },
                                self.store.settings.privacy_mask,
                                p,
                            ) {
                                self.store.settings.privacy_mask = !self.store.settings.privacy_mask;
                                self.store.save();
                            }
                        });

                        ui.add_space(12.0);
                        rule(ui, p);
                        ui.add_space(14.0);

                        // 02 / CLIPBOARD WATCH
                        ui.label(RichText::new("02 / CLIPBOARD WATCH").monospace().size(10.0).color(p.ink_dim));
                        ui.add_space(10.0);

                        setting_row(ui, "MONITOR", p, |ui| {
                            if action_btn(
                                ui,
                                if self.store.settings.clipboard_watch { "ENABLED ●" } else { "DISABLED ○" },
                                self.store.settings.clipboard_watch,
                                p,
                            ) {
                                self.store.settings.clipboard_watch = !self.store.settings.clipboard_watch;
                                self.store.save();
                            }
                            if action_btn(
                                ui,
                                if self.store.settings.clipboard_auto_inspect {
                                    "AUTO-PARSE KEYS: ON"
                                } else {
                                    "AUTO-PARSE KEYS: OFF"
                                },
                                self.store.settings.clipboard_auto_inspect,
                                p,
                            ) {
                                self.store.settings.clipboard_auto_inspect =
                                    !self.store.settings.clipboard_auto_inspect;
                                self.store.save();
                            }
                        });

                        ui.add_space(12.0);
                        rule(ui, p);
                        ui.add_space(14.0);

                        // 03 / DIRECTORY SEAL & TLS WATCH
                        ui.label(
                            RichText::new("03 / DIRECTORY SEAL & TLS WATCH")
                                .monospace()
                                .size(10.0)
                                .color(p.ink_dim),
                        );
                        ui.add_space(10.0);

                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [116.0, 26.0],
                                egui::Label::new(
                                    RichText::new("IGNORE DIRS").monospace().size(10.0).color(p.ink_mid),
                                ),
                            );
                            let r = ui.add(
                                TextEdit::singleline(&mut self.store.settings.dir_ignore_csv)
                                    .font(FontId::monospace(10.5))
                                    .desired_width(ui.available_width()),
                            );
                            if r.changed() {
                                self.store.save();
                            }
                        });
                        ui.add_space(8.0);

                        setting_row(ui, "TLS WARN DAYS", p, |ui| {
                            for days in [7_i64, 14, 30, 60] {
                                if action_btn(
                                    ui,
                                    &format!("{}D", days),
                                    self.store.settings.tls_warn_days == days,
                                    p,
                                ) {
                                    self.store.settings.tls_warn_days = days;
                                    self.store.save();
                                }
                            }
                        });

                        ui.add_space(16.0);
                        rule(ui, p);
                        ui.add_space(14.0);

                        // Footer Actions
                        ui.horizontal(|ui| {
                            if action_btn(ui, "EXPORT JSON REPORT", false, p) {
                                self.export_report_json();
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if action_btn(ui, "DONE", true, p) {
                                    self.settings_open = false;
                                }
                            });
                        });
                    });
            });
    }
}

fn setting_row(
    ui: &mut egui::Ui,
    label: &str,
    p: &Palette,
    content: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [116.0, 28.0],
            egui::Label::new(RichText::new(label).monospace().size(10.0).color(p.ink_mid)),
        );
        ui.horizontal_wrapped(content);
    });
    ui.add_space(6.0);
}

fn window_ctrl_btn(ui: &mut egui::Ui, glyph: &str, is_close: bool, p: &Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(28.0, 26.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let painter = ui.painter_at(rect);
    let (fill, fg) = if resp.hovered() {
        if is_close {
            (p.invert_bg, p.invert_fg)
        } else {
            (p.hover, p.ink)
        }
    } else {
        (egui::Color32::TRANSPARENT, p.ink_mid)
    };
    painter.rect_filled(rect, Rounding::same(2.0), fill);
    painter.text(rect.center(), Align2::CENTER_CENTER, glyph, FontId::monospace(12.0), fg);
    resp.clicked()
}

fn index_row(
    ui: &mut egui::Ui,
    num: usize,
    title: &str,
    sub: &str,
    active: bool,
    p: &Palette,
) -> bool {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 34.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let painter = ui.painter_at(rect);
    if active {
        painter.rect_filled(rect, Rounding::same(2.0), p.invert_bg);
    } else if resp.hovered() {
        painter.rect_filled(rect, Rounding::same(2.0), p.hover);
    }

    let fg_main = if active { p.invert_fg } else { p.ink };
    let fg_sub = if active { with_alpha(p.invert_fg, 180) } else { p.ink_dim };

    let display_title: String = if title.chars().count() > 22 {
        format!("{}…", title.chars().take(21).collect::<String>())
    } else {
        title.to_string()
    };
    let display_sub: String = if active {
        "→".into()
    } else if sub.chars().count() > 18 {
        format!("{}…", sub.chars().take(17).collect::<String>())
    } else {
        sub.to_string()
    };

    painter.text(
        Pos2::new(rect.min.x + 10.0, rect.center().y),
        Align2::LEFT_CENTER,
        format!("{:02}", num),
        FontId::monospace(10.0),
        fg_sub,
    );
    painter.text(
        Pos2::new(rect.min.x + 36.0, rect.center().y),
        Align2::LEFT_CENTER,
        display_title,
        FontId::proportional(12.0),
        fg_main,
    );
    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.center().y),
        Align2::RIGHT_CENTER,
        display_sub,
        FontId::monospace(9.5),
        fg_sub,
    );

    rule(ui, p);
    resp.clicked()
}

fn minimal_bar(ui: &mut egui::Ui, label: &str, ratio: f32, detail: &str, p: &Palette) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).monospace().size(10.5).color(p.ink));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(detail).monospace().size(10.0).color(p.ink_mid));
        });
    });
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, Rounding::ZERO, p.hairline);
    let fw = rect.width() * ratio.clamp(0.0, 1.0);
    painter.rect_filled(
        Rect::from_min_size(rect.min, Vec2::new(fw, rect.height())),
        Rounding::ZERO,
        p.ink,
    );
}
