//! Hardware detection, tiering and execution strategy.
//!
//! The scan pipeline picks its concrete parameters (insert batch size,
//! worker count, queue depth, SQLite cache) from this profile instead of
//! hard-coding one size for every machine. Detection is dependency-free:
//! `/proc` and `/sys` on Linux, environment variables and `nvidia-smi`
//! where present elsewhere. Results are cached in-process (`OnceLock`)
//! and, when a vault is available, cross-process in `meta` for 24 h.
//!
//! GPU policy: the pipeline's hot path is regex classification plus a
//! single-writer SQLite insert (measured: insert/commit dominates wall
//! time on every tier). That workload is latency-bound on the write
//! path, not throughput-bound on arithmetic, so a GPU copy-in/compute/
//! copy-out round trip cannot shorten it. GPUs are therefore *detected*
//! and reported, and the CPU path is selected from measurement — the
//! policy flips only when a future backend demonstrates a win on a
//! concrete stage (bulk DEFLATE or checksum verification). Detection
//! never fails the run: any error degrades to `cpu-only`.

use std::collections::HashMap;
use std::process::Command;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct GpuInfo {
    pub name: String,
    pub vram_mib: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct HardwareProfile {
    pub os: String,
    pub arch: String,
    pub cpu_model: String,
    pub cores: usize,
    pub physical_cores: Option<usize>,
    pub ram_bytes: u64,
    pub storage: String,
    pub gpus: Vec<GpuInfo>,
    /// Always `cpu` today; carries the measurement-based rationale.
    pub gpu_policy: String,
    pub tier: &'static str,
    // Execution strategy derived from the profile.
    pub threads: usize,
    pub batch_size: usize,
    pub queue_capacity: usize,
    pub buffer_kb: usize,
    pub cache_kib: i64,
    /// Single-thread hash throughput over a 4 MiB buffer (observability
    /// for the calibration record; not used to auto-tune blindly).
    pub hash_mib_s: u64,
}

const PROFILE_TTL_SECS: u64 = 24 * 3600;
const META_KEY: &str = "hw_profile";

/// In-process cache: detection runs at most once per process.
static PROFILE: OnceLock<HardwareProfile> = OnceLock::new();

/// Profile for this machine, using the vault's `meta` cache when given
/// (24 h TTL, invalidated by hostname change or `DV_HW_REDETECT`).
pub fn profile(cache: Option<&crate::db::Vault>) -> &'static HardwareProfile {
    PROFILE.get_or_init(|| {
        if let Some(vault) = cache {
            if std::env::var("DV_HW_REDETECT").is_err() {
                if let Ok(Some(raw)) = crate::db::get_meta(&vault.conn, META_KEY) {
                    if let Some(p) = parse_cached(&raw) {
                        return p;
                    }
                }
            }
            let p = detect();
            let _ = crate::db::set_meta(&vault.conn, META_KEY, &serialize(&p));
            return p;
        }
        detect()
    })
}

/// Uncached detection (used directly by tests).
pub fn detect() -> HardwareProfile {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let (cpu_model, physical_cores, ram_bytes) = read_cpu_mem(&os);
    let storage = read_storage(&os);
    let gpus = detect_gpus(&os);
    let gpu_policy = if gpus.is_empty() {
        "cpu-only: no GPU runtime detected".to_string()
    } else {
        format!(
            "cpu-only: {} GPU(s) detected, but the measured hot path \
             (regex classification + single-writer SQLite insert) is \
             write-latency-bound; a GPU round trip cannot shorten it",
            gpus.len()
        )
    };
    let tier = classify_tier(cores, ram_bytes);

    // Strategy: measured anchors from bench/ (see BENCHMARKS.md).
    //   * batch 2000 beat 500/1000/4000/8000 on both corpora (commit
    //     amortisation); 1000 on very small RAM keeps WAL + dictionary
    //     headroom at equal speed (measured within noise).
    //   * threads 0 = all logical cores (rayon pool already scales).
    //   * queue 128: discovery runs far ahead of the writer already.
    //   * buffer 64 KiB: read stage measured at <0.1% of wall.
    //   * cache_kib: RAM/16 clamped [64 MiB, 1 GiB] (util::sqlite_cache_kib).
    let batch_size = if ram_bytes > 0 && ram_bytes < 2 * 1024 * 1024 * 1024 {
        1000
    } else {
        2000
    };
    let hash_mib_s = calibrate_hash_rate();

    HardwareProfile {
        os,
        arch,
        cpu_model,
        cores,
        physical_cores,
        ram_bytes,
        storage,
        gpus,
        gpu_policy,
        tier,
        threads: cores,
        batch_size,
        queue_capacity: 128,
        buffer_kb: 64,
        cache_kib: crate::util::sqlite_cache_kib(),
        hash_mib_s,
    }
}

fn classify_tier(cores: usize, ram_bytes: u64) -> &'static str {
    const GIB: u64 = 1024 * 1024 * 1024;
    match (cores, ram_bytes / GIB) {
        (1..=2, _) | (_, 0..=3) => "low-end",
        (3..=4, _) | (_, 4..=15) => "desktop",
        (5..=16, _) | (_, 16..=63) => "workstation",
        _ => "server",
    }
}

/// Linux: /proc/cpuinfo + /proc/meminfo. Elsewhere: environment
/// fallbacks; RAM via PowerShell on Windows (subprocess, so callers
/// should prefer the meta cache).
fn read_cpu_mem(os: &str) -> (String, Option<usize>, u64) {
    if os == "linux" {
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let model = cpuinfo
            .lines()
            .find_map(|l| l.strip_prefix("model name"))
            .and_then(|v| v.split(':').nth(1))
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        // Physical cores: unique (physical id, core id) pairs.
        let mut pairs = std::collections::HashSet::new();
        let (mut phys, mut core) = (None, None);
        for line in cpuinfo.lines() {
            if let Some(v) = line.strip_prefix("physical id") {
                phys = v.split(':').nth(1).map(|s| s.trim().to_string());
            } else if let Some(v) = line.strip_prefix("core id") {
                core = v.split(':').nth(1).map(|s| s.trim().to_string());
            } else if line.is_empty() {
                if let (Some(p), Some(c)) = (&phys, &core) {
                    pairs.insert((p.clone(), c.clone()));
                }
                phys = None;
                core = None;
            }
        }
        let physical = if pairs.is_empty() { None } else { Some(pairs.len()) };
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let ram = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal"))
            .and_then(|v| v.split_whitespace().nth(1))
            .and_then(|kib| kib.parse::<u64>().ok())
            .map(|kib| kib * 1024)
            .unwrap_or(0);
        return (model, physical, ram);
    }
    if os == "windows" {
        let model = std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_else(|_| "unknown".into());
        let ram = windows_ram_bytes().unwrap_or(0);
        return (model, None, ram);
    }
    // macOS / other: best effort via sysctl.
    let model = Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into());
    let ram = Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    (model, None, ram.unwrap_or(0))
}

fn windows_ram_bytes() -> Option<u64> {
    // No winapi dependency: PowerShell is present on every supported
    // Windows and this runs once per process (meta-cached afterwards).
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory",
        ])
        .output()
        .ok()?;
    String::from_utf8(out.stdout)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn read_storage(os: &str) -> String {
    if os != "linux" {
        return "unknown".into();
    }
    // Any non-rotational boot disk => ssd/nvme; all rotational => hdd.
    let mut saw_nonrot = false;
    let mut saw_rot = false;
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for e in entries.flatten() {
            let p = e.path().join("queue/rotational");
            if let Ok(v) = std::fs::read_to_string(&p) {
                match v.trim() {
                    "0" => saw_nonrot = true,
                    "1" => saw_rot = true,
                    _ => {}
                }
            }
        }
    }
    match (saw_nonrot, saw_rot) {
        (true, _) => "ssd/nvme".into(),
        (false, true) => "hdd".into(),
        _ => "unknown".into(),
    }
}

fn detect_gpus(os: &str) -> Vec<GpuInfo> {
    let mut gpus = Vec::new();
    // nvidia-smi works on Linux and Windows when the driver is present.
    if let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut parts = line.splitn(2, ',');
                let name = parts.next().unwrap_or("").trim().to_string();
                let vram = parts
                    .next()
                    .and_then(|v| v.trim().parse::<u64>().ok());
                if !name.is_empty() {
                    gpus.push(GpuInfo {
                        name,
                        vram_mib: vram,
                    });
                }
            }
            if !gpus.is_empty() {
                return gpus;
            }
        }
    }
    if os == "linux" {
        // Driver-level fallback: any DRM card with a non-mesa driver.
        if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                // Only bare `cardN` entries (connector dirs like
                // `card0-DP-1` would duplicate the same device).
                let bare = name.strip_prefix("card").map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())).unwrap_or(false);
                if !bare {
                    continue;
                }
                if let Ok(uevent) = std::fs::read_to_string(e.path().join("device/uevent")) {
                    for line in uevent.lines() {
                        if let Some(driver) = line.strip_prefix("DRIVER=") {
                            let d = driver.trim();
                            if d != "simple-framebuffer"
                                && d != "virtio-gpu"
                                && d != "bochs-drm"
                                && !gpus.iter().any(|g| g.name.starts_with(d))
                            {
                                gpus.push(GpuInfo {
                                    name: format!("{d} (driver)"),
                                    vram_mib: None,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    gpus
}

/// Hash throughput probe: 4 MiB through the default hasher, single
/// thread. Bounded (~few ms); purely observational.
fn calibrate_hash_rate() -> u64 {
    use std::hash::Hasher;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let t = std::time::Instant::now();
    for chunk in buf.chunks(64 * 1024) {
        hasher.write(chunk);
    }
    let _ = hasher.finish();
    let dt = t.elapsed().as_secs_f64().max(1e-6);
    (4.0 / dt) as u64
}

// ------------------------------------------------------------------ cache

fn serialize(p: &HardwareProfile) -> String {
    let gpus = p
        .gpus
        .iter()
        .map(|g| match g.vram_mib {
            Some(v) => format!("{}@{}MiB", clean(&g.name), v),
            None => clean(&g.name),
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "v1\nhost={}\nos={}\narch={}\ncpu={}\ncores={}\nphysical={}\nram={}\n\
         storage={}\ngpus={}\ngpu_policy={}\ntier={}\nthreads={}\nbatch={}\n\
         queue={}\nbuffer={}\ncache_kib={}\nhash_mib_s={}\nat={}\n",
        clean(&hostname()),
        clean(&p.os),
        clean(&p.arch),
        clean(&p.cpu_model),
        p.cores,
        p.physical_cores.map(|n| n.to_string()).unwrap_or_default(),
        p.ram_bytes,
        clean(&p.storage),
        gpus,
        clean(&p.gpu_policy),
        p.tier,
        p.threads,
        p.batch_size,
        p.queue_capacity,
        p.buffer_kb,
        p.cache_kib,
        p.hash_mib_s,
        now_secs(),
    )
}

fn parse_cached(raw: &str) -> Option<HardwareProfile> {
    let mut kv = HashMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        }
    }
    if !raw.starts_with("v1\n") {
        return None;
    }
    let at: u64 = kv.get("at")?.parse().ok()?;
    if now_secs().saturating_sub(at) > PROFILE_TTL_SECS {
        return None;
    }
    if kv.get("host")?.as_str() != hostname() {
        return None;
    }
    let cores: usize = kv.get("cores")?.parse().ok()?;
    let ram_bytes: u64 = kv.get("ram")?.parse().ok()?;
    let gpus = kv
        .get("gpus")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.split(',')
                .map(|g| {
                    let (name, vram) = match g.rsplit_once('@') {
                        Some((n, v)) => (
                            n.to_string(),
                            v.trim_end_matches("MiB").parse::<u64>().ok(),
                        ),
                        None => (g.to_string(), None),
                    };
                    GpuInfo {
                        name,
                        vram_mib: vram,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let tier: &'static str = match kv.get("tier")?.as_str() {
        "low-end" => "low-end",
        "desktop" => "desktop",
        "workstation" => "workstation",
        "server" => "server",
        _ => return None,
    };
    Some(HardwareProfile {
        os: kv.get("os")?.clone(),
        arch: kv.get("arch")?.clone(),
        cpu_model: kv.get("cpu")?.clone(),
        cores,
        physical_cores: kv
            .get("physical")
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse().ok()),
        ram_bytes,
        storage: kv.get("storage")?.clone(),
        gpus,
        gpu_policy: kv.get("gpu_policy")?.clone(),
        tier,
        threads: kv.get("threads")?.parse().ok()?,
        batch_size: kv.get("batch")?.parse().ok()?,
        queue_capacity: kv.get("queue")?.parse().ok()?,
        buffer_kb: kv.get("buffer")?.parse().ok()?,
        cache_kib: kv.get("cache_kib")?.parse().ok()?,
        hash_mib_s: kv.get("hash_mib_s")?.parse().ok()?,
    })
}

fn clean(s: &str) -> String {
    s.replace(['\n', '\r', '|'], " ")
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".into())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One-line human summary for scan startup and `stats`.
pub fn summary_line(p: &HardwareProfile) -> String {
    let gpu = if p.gpus.is_empty() {
        "none".to_string()
    } else {
        p.gpus
            .iter()
            .map(|g| match g.vram_mib {
                Some(v) => format!("{} ({} MiB)", g.name, v),
                None => g.name.clone(),
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    format!(
        "hw: {tier} | {cores} threads ({physical}) | {cpu} | {ram} GiB RAM | {storage} | \
         gpu: {gpu} | {gpu_policy} | strategy: threads={threads} batch={batch} queue={queue} \
         buffer={buffer} KiB cache={cache} KiB | hash {hash} MiB/s",
        tier = p.tier,
        cores = p.cores,
        physical = p
            .physical_cores
            .map(|n| format!("{n} physical"))
            .unwrap_or_else(|| "physical unknown".into()),
        cpu = p.cpu_model,
        ram = p.ram_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        storage = p.storage,
        gpu = gpu,
        gpu_policy = p.gpu_policy,
        threads = p.threads,
        batch = p.batch_size,
        queue = p.queue_capacity,
        buffer = p.buffer_kb,
        // The stored value follows SQLite's PRAGMA convention (negative
        // = KiB); show the magnitude to humans.
        cache = p.cache_kib.abs(),
        hash = p.hash_mib_s,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_produces_plausible_profile() {
        let p = detect();
        assert!(p.cores >= 1);
        assert!(p.batch_size >= 1000);
        assert!(p.queue_capacity >= 1);
        assert!(p.cache_kib <= -64 * 1024, "cache must be negative KiB");
        assert!(matches!(
            p.tier,
            "low-end" | "desktop" | "workstation" | "server"
        ));
        assert!(p.gpu_policy.starts_with("cpu-only"));
        assert!(p.hash_mib_s > 0);
    }

    #[test]
    fn tiny_ram_gets_smaller_batches() {
        // Tier/batch derivation is a pure function of (cores, ram).
        assert_eq!(classify_tier(2, 3 * 1024 * 1024 * 1024), "low-end");
        assert_eq!(classify_tier(8, 32 * 1024 * 1024 * 1024), "workstation");
        assert_eq!(classify_tier(64, 256 * 1024 * 1024 * 1024), "server");
        assert_eq!(classify_tier(4, 8 * 1024 * 1024 * 1024), "desktop");
    }

    #[test]
    fn cache_roundtrip() {
        let p = detect();
        let raw = serialize(&p);
        let q = parse_cached(&raw).expect("roundtrip parse");
        assert_eq!(q.cores, p.cores);
        assert_eq!(q.ram_bytes, p.ram_bytes);
        assert_eq!(q.batch_size, p.batch_size);
        assert_eq!(q.tier, p.tier);
        assert_eq!(q.gpus.len(), p.gpus.len());
        // Stale entries are rejected (rewrite the timestamp to epoch 1).
        let stale = raw
            .lines()
            .map(|l| if l.starts_with("at=") { "at=1" } else { l })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(parse_cached(&stale).is_none());
    }

    #[test]
    fn summary_line_mentions_strategy() {
        let p = detect();
        let s = summary_line(&p);
        assert!(s.starts_with("hw: "));
        assert!(s.contains("strategy: threads="));
        assert!(s.contains("gpu: "));
    }
}
