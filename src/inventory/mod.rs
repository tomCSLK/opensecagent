//! What the computer has installed, in the form of the JSON report of the agent API.
//!
//! On Debian, Ubuntu and systems based on them: `/etc/os-release`, the running kernel, a pending reboot, Ubuntu
//! Pro, the package list of dpkg, the snaps and the Flatpak apps of the system and of every user. On Windows: the
//! version of Windows, the installed programs and the store apps (`windows.rs`).

use serde::Serialize;

#[cfg(target_os = "linux")]
mod flatpak;
#[cfg(any(windows, test))]
mod hive;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod snap;
#[cfg(windows)]
mod windows;

/// The system, as `os` of the report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Os {
    /// `linux` or `windows`.
    pub family: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_release: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reboot_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ubuntu_pro: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ubr: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installation_type: Option<String>,
    /// Machine architecture as the system names it (`x86_64`, `aarch64`, `x64`, `arm64`).
    pub arch: String,
}

/// Software outside dpkg (snaps, Flatpaks, Windows programs, store apps), as `items` of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub winget_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'static str>,
}

/// Everything a report carries about the computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub hostname: String,
    pub os: Os,
    /// Linux with dpkg: the package lines as `dpkg-query` writes them.
    pub dpkg: Option<String>,
    pub items: Vec<Item>,
    /// What could not be read, or was left out.
    pub unread: Vec<Unread>,
}

/// A list that could not be read completely. The rest is reported all the same: one broken source must not silence
/// the computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    /// The type of the entries it holds, as `type` of [`Item`].
    pub kind: &'static str,
    /// Which list, the same in every round (a folder, the SID of a user). Stays on the computer.
    pub source: String,
    /// What happened, for the log and `status`.
    pub why: String,
    pub keep: Keep,
}

/// What opensecmon should do with the entries it knows from a list that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// They stay until the list can be read again.
    Always,
    /// They stay for a day, so that a short trouble does not remove them; then they go. For what one user can break
    /// for good, or what may never work again (a damaged profile): otherwise removed programs would stay for ever.
    ForNow,
    /// They go: the list is left out on purpose.
    No,
}

/// Notes a list that could not be read, once per list.
fn unread(list: &mut Vec<Unread>, kind: &'static str, source: &str, why: String, keep: Keep) {
    if !list.iter().any(|u| u.kind == kind && u.source == source) {
        list.push(Unread {
            kind,
            source: source.to_owned(),
            why,
            keep,
        });
    }
}

/// At most this many entries of one user are reported, so that one user cannot fill the report of the computer.
const USER_ITEMS_MAX: usize = 1000;
/// Limits of a report as a whole, below those of opensecmon (50,000 entries, 8 MB with the package list).
const ITEMS_MAX: usize = 20_000;
const ITEMS_MAX_BYTES: usize = 5 * 1024 * 1024;

/// The items in their fixed order ([`sorted`]), as many as a report can carry: first those of the machine, so that
/// no user can push them out.
fn fit(items: Vec<Item>, list: &mut Vec<Unread>, max: usize, max_bytes: usize) -> Vec<Item> {
    let (mut user, mut kept): (Vec<Item>, Vec<Item>) = sorted(items)
        .into_iter()
        .partition(|i| i.scope == Some("user") && i.kind != "appx");
    kept.append(&mut user);
    let all = kept.len();
    let mut bytes = 0;
    let fits = kept
        .iter()
        .take(max)
        .take_while(|i| {
            bytes += serde_json::to_vec(i).map_or(0, |b| b.len() + 1);
            bytes <= max_bytes
        })
        .count();
    if fits < all {
        kept.truncate(fits);
        let why = format!(
            "more programs than a report can carry: {} are left out",
            all - fits
        );
        unread(list, "size", "size", why, Keep::No);
    }
    sorted(kept)
}

#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    #[error("this system is not supported yet: {0}")]
    #[cfg_attr(
        any(target_os = "linux", windows),
        allow(dead_code, reason = "other systems")
    )]
    Unsupported(&'static str),
    #[error("{0} could not be read: {1}")]
    Read(&'static str, String),
}

/// Reads the inventory of this computer.
pub fn collect() -> Result<Inventory, InventoryError> {
    #[cfg(target_os = "linux")]
    return linux::collect();
    #[cfg(windows)]
    return windows::collect();
    #[cfg(not(any(target_os = "linux", windows)))]
    return Err(InventoryError::Unsupported(
        "only Linux and Windows are supported",
    ));
}

/// The items in a fixed order without duplicates, so the same software always gives the same report (and hash).
pub fn sorted(mut items: Vec<Item>) -> Vec<Item> {
    items.sort_by(|a, b| {
        (a.kind, &a.id, &a.version, &a.name, a.scope)
            .cmp(&(b.kind, &b.id, &b.version, &b.name, b.scope))
    });
    items.dedup();
    items
}

/// Text from the system for a field of the report: no control characters, trimmed, at most `max` characters.
pub fn field(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max)
        .collect()
}

/// The host name for opensecmon: letters, digits, `.` and `-`, at most 253 characters (as the scripts send it).
pub fn clean_hostname(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .take(253)
        .collect()
}

/// The host name of this computer (empty if unknown; opensecmon then shows only the name the user gave).
pub fn hostname() -> String {
    #[cfg(target_os = "linux")]
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    #[cfg(not(target_os = "linux"))]
    let raw = std::env::var("COMPUTERNAME").unwrap_or_default();
    clean_hostname(raw.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names_are_cleaned() {
        assert_eq!(clean_hostname("laptop"), "laptop");
        assert_eq!(clean_hostname("PC-WOHNZIMMER"), "PC-WOHNZIMMER");
        assert_eq!(clean_hostname("a b\"c\n$(x)"), "abcx");
        assert_eq!(clean_hostname(&"a".repeat(300)).len(), 253);
    }

    #[test]
    fn a_full_report_keeps_the_programs_of_the_machine() {
        let item = |id: String, scope| Item {
            kind: "win",
            name: id.clone(),
            id,
            version: "1".into(),
            publisher: None,
            winget_id: None,
            scope: Some(scope),
        };
        let items: Vec<Item> = (0..50)
            .map(|n| item(format!("a{n}"), "user"))
            .chain((0..20).map(|n| item(format!("z{n}"), "machine")))
            .collect();
        let machine = |list: &[Item]| list.iter().filter(|i| i.scope == Some("machine")).count();
        let mut unread = Vec::new();
        let all = fit(items.clone(), &mut unread, 100, 1 << 20);
        assert_eq!((all.len(), unread.len()), (70, 0));
        assert_eq!(all, sorted(items.clone()));
        let some = fit(items.clone(), &mut unread, 30, 1 << 20);
        assert_eq!((some.len(), machine(&some)), (30, 20));
        assert_eq!(some, sorted(some.clone()));
        assert_eq!((unread.len(), unread[0].keep), (1, Keep::No));
        assert!(unread[0].why.contains("40 are left out"), "{unread:?}");
        let small = fit(items, &mut unread, 100, 2000);
        assert_eq!(machine(&small), 20);
        assert!(small.len() < 40);
    }

    #[test]
    fn the_os_is_written_as_the_api_describes_it() {
        let os = Os {
            family: "linux",
            os_release: Some("ID=debian\n".into()),
            kernel: Some("6.12.48+deb13-amd64".into()),
            reboot_required: Some(false),
            ubuntu_pro: Some(false),
            arch: "x86_64".into(),
            ..Os::default()
        };
        assert_eq!(
            serde_json::to_value(os).unwrap(),
            serde_json::json!({ "family": "linux", "os_release": "ID=debian\n",
                "kernel": "6.12.48+deb13-amd64", "reboot_required": false, "ubuntu_pro": false,
                "arch": "x86_64" })
        );
        let item = Item {
            kind: "flatpak",
            id: "org.mozilla.firefox".into(),
            name: "Firefox".into(),
            version: "144.0.2".into(),
            publisher: None,
            winget_id: None,
            scope: Some("user"),
        };
        assert_eq!(
            serde_json::to_value(item).unwrap(),
            serde_json::json!({ "type": "flatpak", "id": "org.mozilla.firefox", "name": "Firefox",
                "version": "144.0.2", "scope": "user" })
        );
    }
}
