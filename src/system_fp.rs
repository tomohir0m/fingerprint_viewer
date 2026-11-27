use chrono::{DateTime, Local};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sysinfo::{Disks, Networks, System};

#[derive(Debug, Clone, Serialize)]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub mac_address: String,
    pub ips: Vec<String>,
    pub received_mb: f64,
    pub transmitted_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub total_gb: f64,
    pub available_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemFingerprint {
    pub collected_at: DateTime<Local>,
    pub fingerprint_sha256: String,
    pub digest_bytes: [u8; 32],
    pub entropy_bits: f32,

    pub host_name: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub cpu_arch: String,
    pub uptime_secs: u64,

    pub cpu_brand: String,
    pub cpu_vendor: String,
    pub physical_cores: usize,
    pub logical_cores: usize,
    pub cpu_freq_mhz: u64,

    pub total_memory_gb: f64,
    pub used_memory_gb: f64,
    pub total_swap_gb: f64,
    pub used_swap_gb: f64,

    pub gpu_renderer: String,
    pub networks: Vec<NetworkAdapterInfo>,
    pub disks: Vec<DiskInfo>,
}

impl SystemFingerprint {
    pub fn collect(gpu_renderer: Option<String>) -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();

        let host_name = System::host_name().unwrap_or_else(|| "Unknown".into());
        let os_name = System::long_os_version()
            .or_else(System::name)
            .unwrap_or_else(|| std::env::consts::OS.into());
        let os_version = System::os_version().unwrap_or_else(|| "-".into());
        let kernel_version = System::kernel_version().unwrap_or_else(|| "-".into());
        let cpu_arch = System::cpu_arch().unwrap_or_else(|| std::env::consts::ARCH.into());
        let uptime_secs = System::uptime();

        let cpus = sys.cpus();
        let cpu_brand = cpus
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unknown CPU".into());
        let cpu_vendor = cpus
            .first()
            .map(|c| c.vendor_id().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".into());
        let cpu_freq_mhz = cpus.first().map(|c| c.frequency()).unwrap_or(0);
        let physical_cores = sys.physical_core_count().unwrap_or(0);
        let logical_cores = cpus.len();

        let total_memory_gb = sys.total_memory() as f64 / 1_073_741_824.0;
        let used_memory_gb = sys.used_memory() as f64 / 1_073_741_824.0;
        let total_swap_gb = sys.total_swap() as f64 / 1_073_741_824.0;
        let used_swap_gb = sys.used_swap() as f64 / 1_073_741_824.0;

        let nets = Networks::new_with_refreshed_list();
        let mut networks: Vec<NetworkAdapterInfo> = nets
            .iter()
            .map(|(name, data)| {
                let ips = data
                    .ip_networks()
                    .iter()
                    .map(|ip| format!("{}/{}", ip.addr, ip.prefix))
                    .collect();
                NetworkAdapterInfo {
                    name: name.clone(),
                    mac_address: data.mac_address().to_string(),
                    ips,
                    received_mb: data.total_received() as f64 / 1_048_576.0,
                    transmitted_mb: data.total_transmitted() as f64 / 1_048_576.0,
                }
            })
            .collect();
        networks.sort_by(|a, b| a.name.cmp(&b.name));

        let disk_list = Disks::new_with_refreshed_list();
        let mut disks: Vec<DiskInfo> = disk_list
            .iter()
            .map(|d| DiskInfo {
                name: d.name().to_string_lossy().to_string(),
                mount_point: d.mount_point().to_string_lossy().to_string(),
                file_system: d.file_system().to_string_lossy().to_string(),
                total_gb: d.total_space() as f64 / 1_073_741_824.0,
                available_gb: d.available_space() as f64 / 1_073_741_824.0,
            })
            .collect();
        disks.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));

        let gpu_renderer = gpu_renderer.unwrap_or_else(|| "OpenGL / Native Desktop".into());

        // Stable composite machine fingerprint (excludes volatile uptime / free RAM)
        let mut hasher = Sha256::new();
        hasher.update(host_name.as_bytes());
        hasher.update(b"|");
        hasher.update(os_name.as_bytes());
        hasher.update(b"|");
        hasher.update(cpu_arch.as_bytes());
        hasher.update(b"|");
        hasher.update(cpu_brand.as_bytes());
        hasher.update(b"|");
        hasher.update(logical_cores.to_le_bytes());
        hasher.update(b"|");
        hasher.update(sys.total_memory().to_le_bytes());
        hasher.update(b"|");
        hasher.update(gpu_renderer.as_bytes());
        for net in &networks {
            if net.mac_address != "00:00:00:00:00:00" {
                hasher.update(b"|");
                hasher.update(net.mac_address.as_bytes());
            }
        }
        for disk in &disks {
            hasher.update(b"|");
            hasher.update(disk.mount_point.as_bytes());
            hasher.update(b":");
            hasher.update(((disk.total_gb * 10.0) as u64).to_le_bytes());
        }

        let result = hasher.finalize();
        let mut digest_bytes = [0u8; 32];
        digest_bytes.copy_from_slice(&result);
        let fingerprint_sha256 = hex::encode(digest_bytes);

        // Estimate uniqueness bits based on available hardware identifiers
        let mut bits: f32 = 18.0; // OS + arch + CPU + RAM
        let valid_macs = networks
            .iter()
            .filter(|n| n.mac_address != "00:00:00:00:00:00")
            .count();
        bits += (valid_macs.min(3) as f32) * 14.0;
        bits += (disks.len().min(4) as f32) * 3.5;
        if !host_name.is_empty() && host_name != "Unknown" {
            bits += 10.0;
        }
        let entropy_bits = bits.min(84.0);

        Self {
            collected_at: Local::now(),
            fingerprint_sha256,
            digest_bytes,
            entropy_bits,
            host_name,
            os_name,
            os_version,
            kernel_version,
            cpu_arch,
            uptime_secs,
            cpu_brand,
            cpu_vendor,
            physical_cores,
            logical_cores,
            cpu_freq_mhz,
            total_memory_gb,
            used_memory_gb,
            total_swap_gb,
            used_swap_gb,
            gpu_renderer,
            networks,
            disks,
        }
    }

    pub fn format_uptime(&self) -> String {
        let secs = self.uptime_secs;
        let days = secs / 86400;
        let hours = (secs % 86400) / 3600;
        let mins = (secs % 3600) / 60;
        if days > 0 {
            format!("{}d {}h {}m", days, hours, mins)
        } else {
            format!("{}h {}m", hours, mins)
        }
    }
}

pub fn mask_sensitive(value: &str, masked: bool) -> String {
    if !masked {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 4 {
        "••••".into()
    } else {
        let head: String = chars.iter().take(2).collect();
        let tail: String = chars.iter().skip(chars.len() - 2).collect();
        format!("{}••••{}", head, tail)
    }
}
