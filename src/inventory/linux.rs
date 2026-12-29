//! The inventory of Debian, Ubuntu and systems based on them: what the script `opensecmon-agent.sh` reads, plus
//! the Flatpaks installed for single users.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{Inventory, InventoryError, Os, flatpak, snap};

/// opensecmon takes at most 16 KB of os-release.
const OS_RELEASE_MAX: u64 = 16 * 1024;
/// opensecmon takes at most 8 MB per report; a package list is far below that.
const DPKG_MAX: u64 = 8 * 1024 * 1024;
/// A program of the system that takes longer is stopped.
const RUN_MAX: Duration = Duration::from_secs(60);
/// The format of the package lines, the same as in the inventory script of opensecmon.
const DPKG_FORMAT: &str =
    "${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\n";

pub fn collect() -> Result<Inventory, InventoryError> {
    let os_release = read_os_release(Path::new("/etc/os-release"))
        .or_else(|_| read_os_release(Path::new("/usr/lib/os-release")))?;
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|k| k.trim().to_owned())
        .filter(|k| is_kernel_release(k));
    let reboot_required = kernel.is_some() && Path::new("/var/run/reboot-required").exists();
    let dpkg = dpkg_packages()?;
    let mut unread = Vec::new();
    let mut items = snap::snaps(&mut unread);
    items.extend(flatpak::apps(&mut unread));
    let items = super::fit(items, &mut unread, super::ITEMS_MAX, super::ITEMS_MAX_BYTES);
    Ok(Inventory {
        hostname: super::hostname(),
        os: Os {
            family: "linux",
            os_release: Some(os_release),
            kernel,
            reboot_required: Some(reboot_required),
            ubuntu_pro: Some(has_ubuntu_pro(Path::new("/etc/apt/sources.list.d"))),
            arch: std::env::consts::ARCH.to_owned(),
            ..Os::default()
        },
        dpkg: Some(dpkg),
        items,
        unread,
    })
}

fn read_os_release(path: &Path) -> Result<String, InventoryError> {
    let err = |e: String| InventoryError::Read("/etc/os-release", e);
    let file = std::fs::File::open(path).map_err(|e| err(e.to_string()))?;
    let mut bytes = Vec::new();
    file.take(OS_RELEASE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| err(e.to_string()))?;
    if bytes.len() as u64 > OS_RELEASE_MAX {
        return Err(err("larger than 16 KB".into()));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Whether a text looks like a kernel release as `uname -r` gives it; opensecmon refuses anything else.
fn is_kernel_release(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_' | b'~'))
}

/// Ubuntu Pro: the sources of esm-infra or esm-apps are set up.
fn has_ubuntu_pro(sources: &Path) -> bool {
    std::fs::read_dir(sources).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("ubuntu-esm-infra.") || name.starts_with("ubuntu-esm-apps.")
        })
    })
}

/// The package list of dpkg.
fn dpkg_packages() -> Result<String, InventoryError> {
    match run("dpkg-query", &["-W", "-f", DPKG_FORMAT], DPKG_MAX) {
        Ok(Some(out)) => Ok(out),
        Ok(None) => Err(InventoryError::Read(
            "the package list",
            "dpkg-query is missing: only Debian, Ubuntu and systems based on them are supported"
                .into(),
        )),
        Err(e) => Err(InventoryError::Read("the package list (dpkg-query)", e)),
    }
}

/// Runs a program of the system with the C locale and reads at most `max` bytes of its output; `None` if the
/// program is not installed. Its output is data: it is only parsed, never run.
pub(super) fn run(program: &str, args: &[&str], max: u64) -> Result<Option<String>, String> {
    run_within(program, args, max, RUN_MAX)
}

fn run_within(
    program: &str,
    args: &[&str],
    max: u64,
    limit: Duration,
) -> Result<Option<String>, String> {
    let deadline = Instant::now() + limit;
    let mut child = match Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    // Read in a thread of its own: a program that hangs, or leaves its output open to another one, must not keep
    // the service from going on.
    let stdout = child.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = stdout.take(max + 1).read_to_end(&mut bytes);
        let _ = tx.send(read.map(|_| bytes));
    });
    let too_long = || format!("{program} did not end within {} s", limit.as_secs());
    let bytes = match rx.recv_timeout(limit) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            stop(&mut child);
            return Err(e.to_string());
        }
        Err(_) => {
            stop(&mut child);
            return Err(too_long());
        }
    };
    if bytes.len() as u64 > max {
        stop(&mut child);
    }
    let Some(status) = wait_until(&mut child, deadline).map_err(|e| e.to_string())? else {
        stop(&mut child);
        return Err(too_long());
    };
    if bytes.len() as u64 > max {
        return Err(format!(
            "the output of {program} is larger than {max} bytes"
        ));
    }
    if !status.success() {
        return Err(format!("{program} ended with {status}"));
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// Stops a program and waits a moment for its end (one stuck in the kernel is left behind).
fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = wait_until(child, Instant::now() + Duration::from_secs(2));
}

/// Waits for the end of a program; `None` if it still runs at `deadline`.
fn wait_until(child: &mut Child, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_that_hang_are_stopped() {
        let run =
            |script: &str, max| run_within("sh", &["-c", script], max, Duration::from_millis(500));
        assert_eq!(run("echo hello", 100), Ok(Some("hello\n".into())));
        assert!(run("exit 3", 100).unwrap_err().contains("exit status: 3"));
        assert!(run("echo hello", 3).unwrap_err().contains("larger than 3"));
        let missing = run_within("opensecagent-missing", &[], 1, Duration::from_secs(1));
        assert_eq!(missing, Ok(None));
        let start = Instant::now();
        for script in [
            "exec sleep 20",
            // closes its output, but does not end
            "exec sleep 20 >&-",
            // ends, but another program keeps the output open
            "sleep 20 & exit 0",
        ] {
            let e = run(script, 100).unwrap_err();
            assert!(e.contains("did not end"), "{script}: {e}");
        }
        // more output than wanted, without an end
        assert!(run("exec cat /dev/zero", 100).is_err());
        assert!(start.elapsed() < Duration::from_secs(8));
    }

    #[test]
    fn kernel_releases_are_checked_as_opensecmon_does() {
        assert!(is_kernel_release("6.8.0-40-generic"));
        assert!(is_kernel_release("6.18.60+rpt-rpi-v8"));
        assert!(!is_kernel_release(""));
        assert!(!is_kernel_release("6.8 $(reboot)"));
        assert!(!is_kernel_release(&"1".repeat(101)));
    }

    #[test]
    fn ubuntu_pro_is_seen_by_its_sources() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_ubuntu_pro(dir.path()));
        std::fs::write(dir.path().join("ubuntu-esm-apps.sources.disabled-x"), "").unwrap();
        assert!(has_ubuntu_pro(dir.path()));
        assert!(!has_ubuntu_pro(&dir.path().join("missing")));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ubuntu-esm-infra.list"), "").unwrap();
        assert!(has_ubuntu_pro(dir.path()));
    }

    #[test]
    fn os_release_is_limited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("os-release");
        std::fs::write(&path, "ID=debian\nVERSION_ID=\"13\"\n").unwrap();
        assert_eq!(
            read_os_release(&path).unwrap(),
            "ID=debian\nVERSION_ID=\"13\"\n"
        );
        std::fs::write(&path, vec![b'#'; 17 * 1024]).unwrap();
        assert!(read_os_release(&path).is_err());
        assert!(read_os_release(&dir.path().join("missing")).is_err());
    }

    /// On a Debian or Ubuntu machine (like the developer's), the real inventory.
    #[test]
    fn the_inventory_of_this_machine() {
        if !Path::new("/usr/bin/dpkg-query").exists() || !Path::new("/etc/os-release").exists() {
            return;
        }
        let inv = collect().unwrap();
        assert_eq!(inv.os.family, "linux");
        assert!(inv.os.os_release.unwrap().contains("ID="));
        for item in &inv.items {
            assert!(["snap", "flatpak"].contains(&item.kind), "{item:?}");
        }
        let dpkg = inv.dpkg.unwrap();
        let first = dpkg.lines().next().unwrap();
        assert_eq!(first.split('\t').count(), 5, "{first}");
        assert!(dpkg.lines().any(|l| l.contains("\tdpkg\t")));
    }
}
