use base64::{engine::general_purpose, Engine as _};
use md5::Md5;
use native_tls::TlsConnector;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize)]
pub struct RandomartGrid {
    pub width: usize,
    pub height: usize,
    pub cells: Vec<Vec<u8>>,
    pub start: (usize, usize),
    pub end: (usize, usize),
    pub walk_path: Vec<(usize, usize)>,
    pub ascii: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshKeyDetails {
    pub key_type: String,
    pub comment: String,
    pub raw_bytes_len: usize,
    pub estimated_bits: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct X509Details {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub not_after_ts: i64,
    pub is_valid_now: bool,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub san_dns: Vec<String>,
    pub version: u32,
}

#[derive(Debug, Clone, Serialize)]
pub enum CryptoArtifactKind {
    SshPublicKey(SshKeyDetails),
    X509Certificate(X509Details),
    FileData { size_bytes: usize },
    RawText { char_count: usize },
}

#[derive(Debug, Clone, Serialize)]
pub struct CryptoFingerprint {
    pub title: String,
    pub source_label: String,
    pub kind: CryptoArtifactKind,
    pub sha256_hex: String,
    pub sha256_openssh: String,
    pub sha512_hex: String,
    pub sha1_hex: String,
    pub md5_hex: String,
    pub md5_colon: String,
    pub digest_bytes: [u8; 32],
    pub randomart: RandomartGrid,
}

/// Authentic OpenSSH Drunken Bishop algorithm (17x9 field)
pub fn compute_randomart(digest: &[u8], title: &str) -> RandomartGrid {
    const W: usize = 17;
    const H: usize = 9;
    const SYMBOLS: &[char] = &[
        ' ', '.', 'o', '+', '=', '*', 'B', 'O', 'X', '@', '%', '&', '#', '/', '^',
    ];

    let mut field = vec![vec![0u8; W]; H];
    let mut x: usize = W / 2;
    let mut y: usize = H / 2;
    let start = (x, y);
    let mut walk_path = Vec::with_capacity(digest.len() * 4 + 1);
    walk_path.push((x, y));

    for &byte in digest {
        for shift in (0..8).step_by(2) {
            let bits = (byte >> shift) & 0b11;
            // bit 0: 0 = left, 1 = right
            // bit 1: 0 = up,   1 = down
            if (bits & 1) == 0 {
                x = x.saturating_sub(1);
            } else if x + 1 < W {
                x += 1;
            }
            if (bits & 2) == 0 {
                y = y.saturating_sub(1);
            } else if y + 1 < H {
                y += 1;
            }
            field[y][x] = field[y][x].saturating_add(1).min(14);
            walk_path.push((x, y));
        }
    }
    let end = (x, y);

    // Format classic OpenSSH ASCII box
    let short_title = if title.len() > 13 {
        &title[..13]
    } else {
        title
    };
    let header_inner = format!("[{}]", short_title);
    let pad_total = W.saturating_sub(header_inner.len());
    let pad_left = pad_total / 2;
    let pad_right = pad_total - pad_left;

    let mut ascii = String::new();
    ascii.push('+');
    ascii.push_str(&"-".repeat(pad_left));
    ascii.push_str(&header_inner);
    ascii.push_str(&"-".repeat(pad_right));
    ascii.push_str("+\n");

    for (ry, row) in field.iter().enumerate() {
        ascii.push('|');
        for (rx, &count) in row.iter().enumerate() {
            let ch = if (rx, ry) == start {
                'S'
            } else if (rx, ry) == end {
                'E'
            } else {
                SYMBOLS[(count as usize).min(SYMBOLS.len() - 1)]
            };
            ascii.push(ch);
        }
        ascii.push_str("|\n");
    }

    let footer_inner = "[SHA256]";
    let fpad_total = W.saturating_sub(footer_inner.len());
    let fpad_left = fpad_total / 2;
    let fpad_right = fpad_total - fpad_left;
    ascii.push('+');
    ascii.push_str(&"-".repeat(fpad_left));
    ascii.push_str(footer_inner);
    ascii.push_str(&"-".repeat(fpad_right));
    ascii.push('+');

    RandomartGrid {
        width: W,
        height: H,
        cells: field,
        start,
        end,
        walk_path,
        ascii,
    }
}

fn format_colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn build_from_bytes(
    title: String,
    source_label: String,
    kind: CryptoArtifactKind,
    data: &[u8],
    art_label: &str,
) -> CryptoFingerprint {
    let sha256_raw = Sha256::digest(data);
    let mut digest_bytes = [0u8; 32];
    digest_bytes.copy_from_slice(&sha256_raw);

    let sha256_hex = hex::encode(digest_bytes);
    let sha256_b64 = general_purpose::STANDARD_NO_PAD.encode(digest_bytes);
    let sha256_openssh = format!("SHA256:{}", sha256_b64);

    let sha512_hex = hex::encode(Sha512::digest(data));
    let sha1_hex = hex::encode(Sha1::digest(data));
    let md5_raw = Md5::digest(data);
    let md5_hex = hex::encode(md5_raw);
    let md5_colon = format_colon_hex(&md5_raw);

    let randomart = compute_randomart(&digest_bytes, art_label);

    CryptoFingerprint {
        title,
        source_label,
        kind,
        sha256_hex,
        sha256_openssh,
        sha512_hex,
        sha1_hex,
        md5_hex,
        md5_colon,
        digest_bytes,
        randomart,
    }
}

pub fn try_parse_ssh_pubkey(text: &str) -> Option<(SshKeyDetails, Vec<u8>)> {
    let trimmed = text.trim();
    let line = trimmed
        .lines()
        .find(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let key_type = parts[0];
    let valid_prefix = key_type.starts_with("ssh-")
        || key_type.starts_with("ecdsa-sha2-")
        || key_type.starts_with("sk-ssh-")
        || key_type.starts_with("sk-ecdsa-");
    if !valid_prefix {
        return None;
    }
    let decoded = general_purpose::STANDARD.decode(parts[1]).ok()?;
    let comment = if parts.len() >= 3 {
        parts[2..].join(" ")
    } else {
        "(no comment)".into()
    };
    let estimated_bits = match key_type {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => Some(256),
        "ecdsa-sha2-nistp256" => Some(256),
        "ecdsa-sha2-nistp384" => Some(384),
        "ecdsa-sha2-nistp521" => Some(521),
        "ssh-rsa" => {
            if decoded.len() > 500 {
                Some(4096)
            } else if decoded.len() > 350 {
                Some(3072)
            } else if decoded.len() > 240 {
                Some(2048)
            } else {
                Some(1024)
            }
        }
        _ => None,
    };

    Some((
        SshKeyDetails {
            key_type: key_type.to_string(),
            comment,
            raw_bytes_len: decoded.len(),
            estimated_bits,
        },
        decoded,
    ))
}

pub fn try_parse_x509_der(der: &[u8]) -> Option<X509Details> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let serial_hex = cert.raw_serial_as_string();
    let not_before = cert.validity().not_before.to_string();
    let not_after = cert.validity().not_after.to_string();
    let not_after_ts = cert.validity().not_after.timestamp();
    let is_valid_now = cert.validity().is_valid();
    let signature_algorithm = cert.signature_algorithm.algorithm.to_id_string();
    let public_key_algorithm = cert.public_key().algorithm.algorithm.to_id_string();

    let mut san_dns = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(d) => san_dns.push((*d).to_string()),
                GeneralName::IPAddress(ip) => {
                    if ip.len() == 4 {
                        san_dns.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                    }
                }
                _ => {}
            }
        }
    }

    Some(X509Details {
        subject,
        issuer,
        serial_hex,
        not_before,
        not_after,
        not_after_ts,
        is_valid_now,
        signature_algorithm,
        public_key_algorithm,
        san_dns,
        version: cert.version().0 + 1,
    })
}

pub fn analyze_text_input(text: &str, label: &str) -> CryptoFingerprint {
    let trimmed = text.trim();

    // 1. Check PEM X.509 certificate
    if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        if let Ok(parsed_pem) = ::pem::parse(trimmed) {
            let der = parsed_pem.contents();
            if let Some(details) = try_parse_x509_der(der) {
                return build_from_bytes(
                    format!("X.509 Cert: {}", label),
                    "PEM Certificate".into(),
                    CryptoArtifactKind::X509Certificate(details),
                    der,
                    "X.509",
                );
            }
        }
    }

    // 2. Check SSH Public Key
    if let Some((ssh_details, key_blob)) = try_parse_ssh_pubkey(trimmed) {
        let short_alg = ssh_details
            .key_type
            .trim_start_matches("ssh-")
            .to_uppercase();
        let art_label = if let Some(bits) = ssh_details.estimated_bits {
            format!("{} {}", short_alg, bits)
        } else {
            short_alg
        };
        let title = if ssh_details.comment != "(no comment)" {
            format!("SSH Key ({})", ssh_details.comment)
        } else {
            format!("SSH Key ({})", label)
        };
        return build_from_bytes(
            title,
            ssh_details.key_type.clone(),
            CryptoArtifactKind::SshPublicKey(ssh_details),
            &key_blob,
            &art_label,
        );
    }

    // 3. Fallback: Raw Text
    build_from_bytes(
        format!("Text: {}", label),
        "Raw UTF-8 Input".into(),
        CryptoArtifactKind::RawText {
            char_count: text.chars().count(),
        },
        text.as_bytes(),
        "TEXT",
    )
}

pub fn analyze_file(path: &Path) -> Result<CryptoFingerprint, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("読み込みエラー: {}", e))?;
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());

    // Try text-based SSH / PEM first if reasonably small
    if bytes.len() < 128 * 1024 {
        if let Ok(as_str) = std::str::from_utf8(&bytes) {
            if as_str.contains("-----BEGIN CERTIFICATE-----") {
                if let Ok(parsed_pem) = ::pem::parse(as_str) {
                    let der = parsed_pem.contents();
                    if let Some(details) = try_parse_x509_der(der) {
                        return Ok(build_from_bytes(
                            file_name,
                            path.display().to_string(),
                            CryptoArtifactKind::X509Certificate(details),
                            der,
                            "X.509",
                        ));
                    }
                }
            }
            if let Some((ssh_details, key_blob)) = try_parse_ssh_pubkey(as_str) {
                let short_alg = ssh_details
                    .key_type
                    .trim_start_matches("ssh-")
                    .to_uppercase();
                let art_label = if let Some(bits) = ssh_details.estimated_bits {
                    format!("{} {}", short_alg, bits)
                } else {
                    short_alg
                };
                return Ok(build_from_bytes(
                    file_name,
                    path.display().to_string(),
                    CryptoArtifactKind::SshPublicKey(ssh_details),
                    &key_blob,
                    &art_label,
                ));
            }
        }
    }

    // Try binary DER X.509
    if bytes.len() < 64 * 1024 {
        if let Some(details) = try_parse_x509_der(&bytes) {
            return Ok(build_from_bytes(
                file_name,
                path.display().to_string(),
                CryptoArtifactKind::X509Certificate(details),
                &bytes,
                "X.509 DER",
            ));
        }
    }

    // Generic file hash
    Ok(build_from_bytes(
        file_name,
        path.display().to_string(),
        CryptoArtifactKind::FileData {
            size_bytes: bytes.len(),
        },
        &bytes,
        "FILE",
    ))
}

pub fn scan_local_ssh_keys() -> Vec<CryptoFingerprint> {
    let mut results = Vec::new();
    let Some(home) = dirs::home_dir() else {
        return results;
    };
    let ssh_dir = home.join(".ssh");
    let Ok(entries) = std::fs::read_dir(&ssh_dir) else {
        return results;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("pub") {
            if let Ok(fp) = analyze_file(&path) {
                results.push(fp);
            }
        }
    }
    results.sort_by(|a, b| a.title.cmp(&b.title));
    results
}

pub fn fetch_remote_tls_certificate(host_input: &str) -> Result<CryptoFingerprint, String> {
    let cleaned = host_input
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();

    if cleaned.is_empty() {
        return Err("ホスト名を入力してください（例: github.com）".into());
    }

    let (host, port) = if let Some((h, p)) = cleaned.rsplit_once(':') {
        let port_num: u16 = p
            .parse()
            .map_err(|_| format!("ポート番号が不正です: {}", p))?;
        (h.to_string(), port_num)
    } else {
        (cleaned.to_string(), 443)
    };

    let addr = format!("{}:{}", host, port);
    let tcp = TcpStream::connect(&addr)
        .map_err(|e| format!("接続に失敗しました ({}): {}", addr, e))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(8)));

    let connector = TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| format!("TLS初期化エラー: {}", e))?;

    let tls_stream = connector
        .connect(&host, tcp)
        .map_err(|e| format!("TLSハンドシェイク失敗 ({}): {}", host, e))?;

    let cert = tls_stream
        .peer_certificate()
        .map_err(|e| format!("証明書取得エラー: {}", e))?
        .ok_or_else(|| "サーバーから証明書が返されませんでした".to_string())?;

    let der = cert
        .to_der()
        .map_err(|e| format!("DER変換エラー: {}", e))?;

    let details = try_parse_x509_der(&der)
        .ok_or_else(|| "X.509証明書の解析に失敗しました".to_string())?;

    Ok(build_from_bytes(
        format!("TLS: {}:{}", host, port),
        format!("Live TLS Handshake ({})", addr),
        CryptoArtifactKind::X509Certificate(details),
        &der,
        "TLS CERT",
    ))
}
