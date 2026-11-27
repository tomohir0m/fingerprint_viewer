use arboard::Clipboard;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum ClipboardEvent {
    HashDigest(String),
    SshKey(String),
    PemCert(String),
}

pub struct ClipboardWatcher {
    last_poll: Instant,
    last_hash: [u8; 32],
    initialized: bool,
    pub last_event_summary: Option<String>,
}

impl ClipboardWatcher {
    pub fn new() -> Self {
        Self {
            last_poll: Instant::now(),
            last_hash: [0u8; 32],
            initialized: false,
            last_event_summary: None,
        }
    }

    /// Suppresses triggering on text that our own app just copied.
    pub fn ignore_text(&mut self, text: &str) {
        self.last_hash = hash_str(text);
        self.initialized = true;
    }

    pub fn poll(&mut self) -> Option<ClipboardEvent> {
        if self.last_poll.elapsed() < Duration::from_millis(700) {
            return None;
        }
        self.last_poll = Instant::now();

        let Ok(mut cb) = Clipboard::new() else {
            return None;
        };
        let Ok(text) = cb.get_text() else {
            return None;
        };

        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.len() > 64 * 1024 {
            return None;
        }

        let digest = hash_str(trimmed);
        if !self.initialized {
            // Baseline current clipboard on startup so we don't fire immediately on stale text
            self.last_hash = digest;
            self.initialized = true;
            return None;
        }
        if digest == self.last_hash {
            return None;
        }
        self.last_hash = digest;

        classify_clipboard_text(trimmed)
    }
}

fn hash_str(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(s.as_bytes()));
    out
}

pub fn classify_clipboard_text(trimmed: &str) -> Option<ClipboardEvent> {
    if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        return Some(ClipboardEvent::PemCert(trimmed.to_string()));
    }

    let first_line = trimmed
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    if first_line.starts_with("ssh-ed25519 ")
        || first_line.starts_with("ssh-rsa ")
        || first_line.starts_with("ecdsa-sha2-")
        || first_line.starts_with("sk-ssh-")
        || first_line.starts_with("sk-ecdsa-")
    {
        return Some(ClipboardEvent::SshKey(trimmed.to_string()));
    }

    // OpenSSH SHA256:<base64>
    if trimmed.starts_with("SHA256:") && trimmed.len() >= 40 && trimmed.len() <= 60 && !trimmed.contains(char::is_whitespace) {
        return Some(ClipboardEvent::HashDigest(trimmed.to_string()));
    }

    // Colon-separated MD5 (16 hex pairs = 47 chars)
    if trimmed.len() == 47
        && trimmed
            .split(':')
            .all(|seg| seg.len() == 2 && seg.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Some(ClipboardEvent::HashDigest(trimmed.to_lowercase()));
    }

    // Pure hex digests: MD5 (32), SHA-1 (40), SHA-256 (64), SHA-512 (128)
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if matches!(compact.len(), 32 | 40 | 64 | 128)
        && compact.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Some(ClipboardEvent::HashDigest(compact.to_lowercase()));
    }

    None
}
