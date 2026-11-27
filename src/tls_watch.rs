use crate::crypto_fp::{fetch_remote_tls_certificate, CryptoArtifactKind};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsWatchEntry {
    pub host: String,
    pub last_sha256: Option<String>,
    pub previous_sha256: Option<String>,
    pub openssh_fp: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_after: Option<String>,
    pub days_remaining: Option<i64>,
    pub is_valid: Option<bool>,
    pub fingerprint_changed: bool,
    pub last_checked: Option<DateTime<Local>>,
    pub last_error: Option<String>,
}

impl TlsWatchEntry {
    pub fn new(host: impl Into<String>) -> Self {
        let cleaned = normalize_host(&host.into());
        Self {
            host: cleaned,
            last_sha256: None,
            previous_sha256: None,
            openssh_fp: None,
            subject: None,
            issuer: None,
            not_after: None,
            days_remaining: None,
            is_valid: None,
            fingerprint_changed: false,
            last_checked: None,
            last_error: None,
        }
    }

    pub fn digest_bytes(&self) -> Option<[u8; 32]> {
        let hex_str = self.last_sha256.as_ref()?;
        let bytes = hex::decode(hex_str).ok()?;
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Some(arr)
        } else {
            None
        }
    }

    pub fn status_tag(&self, warn_days: i64) -> &'static str {
        if self.last_error.is_some() {
            return "ERROR";
        }
        if self.last_sha256.is_none() {
            return "PENDING";
        }
        if self.fingerprint_changed {
            return "CHANGED";
        }
        if let Some(days) = self.days_remaining {
            if days < 0 {
                return "EXPIRED";
            }
            if days <= warn_days {
                return "EXPIRING";
            }
        }
        "OK"
    }
}

pub fn normalize_host(input: &str) -> String {
    let stripped = input
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();
    if stripped.is_empty() {
        return String::new();
    }
    if stripped.contains(':') {
        stripped.to_string()
    } else {
        format!("{}:443", stripped)
    }
}

pub fn probe_tls_entry(entry: &TlsWatchEntry) -> TlsWatchEntry {
    let mut updated = entry.clone();
    updated.last_checked = Some(Local::now());

    match fetch_remote_tls_certificate(&entry.host) {
        Ok(fp) => {
            let changed = match &entry.last_sha256 {
                Some(prev) if !prev.eq_ignore_ascii_case(&fp.sha256_hex) => {
                    updated.previous_sha256 = Some(prev.clone());
                    true
                }
                _ => false,
            };
            updated.fingerprint_changed = changed;
            updated.last_sha256 = Some(fp.sha256_hex);
            updated.openssh_fp = Some(fp.sha256_openssh);
            updated.last_error = None;

            if let CryptoArtifactKind::X509Certificate(cert) = fp.kind {
                updated.subject = Some(cert.subject);
                updated.issuer = Some(cert.issuer);
                updated.not_after = Some(cert.not_after);
                updated.is_valid = Some(cert.is_valid_now);
                let now_ts = Utc::now().timestamp();
                updated.days_remaining = Some((cert.not_after_ts - now_ts) / 86400);
            }
        }
        Err(err) => {
            updated.last_error = Some(err);
        }
    }

    updated
}
