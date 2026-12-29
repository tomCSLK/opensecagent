//! The inventory of Windows: what the script `opensecmon-agent.ps1` reads, plus the Pythons of the Python install
//! manager.
//!
//! - `os`: the version of Windows from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
//! - `win`: the Uninstall entries of the machine (64 and 32 bit) and of every user, without system components, parts
//!   of other entries and updates, as the script. Users signed in from their hives under `HKEY_USERS`, the others
//!   from their `NTUSER.DAT`, read as a file and never loaded (`hive.rs`, PLAN.md step 3b). The user is never named.
//! - `win` as well: Pythons registered under `Software\Python\PythonCore` (PEP 514) that have no Uninstall entry
//!   of their own, as the Python install manager installs them.
//! - `appx`: the store apps of all users, without frameworks and resource packages.
//!
//! What cannot be read is noted, and the report names the type as incomplete: opensecmon then keeps the entries it
//! knows, for what belongs to one user only for a day (`Keep`).
//!
//! Values of the registry and of the store apps are data: they are only cut to the limits of the API.

use std::collections::{BTreeMap, BTreeSet};

use super::hive::{self, Hive, Snapshot};
use super::{Inventory, InventoryError, Item, Keep, Os, USER_ITEMS_MAX, Unread, field, unread};

const CURRENT_VERSION: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const UNINSTALL: &str = r"Microsoft\Windows\CurrentVersion\Uninstall";
const PROFILE_LIST: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
/// What the inventory reads from the hive of a user (`programs`, `pythons`).
const USER_PLACES: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"Software\Python\PythonCore",
];

pub fn collect() -> Result<Inventory, InventoryError> {
    let mut list = Vec::new();
    let signed_in = signed_in(&SystemRegistry, &mut list);
    let offline = offline_users(&SystemRegistry, &signed_in, &read_hive_file, &mut list);
    let registry = WithOffline {
        live: &SystemRegistry,
        offline,
    };
    let os = os_info(
        &registry,
        &std::env::var("PROCESSOR_ARCHITECTURE").unwrap_or_default(),
    )?;
    let mut items = programs(&registry, &mut list);
    let pythons = pythons(&registry, &items, &mut list);
    items.extend(pythons);
    signed_out(&SystemRegistry, &signed_in, &mut list);
    items.extend(store_apps(&mut list));
    let items = super::fit(items, &mut list, super::ITEMS_MAX, super::ITEMS_MAX_BYTES);
    Ok(Inventory {
        hostname: super::hostname(),
        os,
        dpkg: None,
        items,
        unread: list,
    })
}

/// A value of the registry, as far as the inventory needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Text(String),
    Number(u64),
}

impl Value {
    fn text(&self) -> String {
        match self {
            Value::Text(s) => s.clone(),
            Value::Number(n) => n.to_string(),
        }
    }

    fn number(&self) -> Option<u64> {
        match self {
            Value::Text(s) => s.trim().parse().ok(),
            Value::Number(n) => Some(*n),
        }
    }
}

/// Where the inventory reads the registry: the real one or, in the tests, a stand-in. Paths start with `HKLM\` or
/// `HKU\`.
trait Registry {
    /// The names of the subkeys; `Ok(None)` if the key does not exist.
    fn subkeys(&self, path: &str) -> Result<Option<Vec<String>>, String>;
    /// A value of a key; `None` if the key or the value does not exist or has a type the inventory does not read.
    fn value(&self, path: &str, name: &str) -> Option<Value>;
}

fn text(registry: &dyn Registry, path: &str, name: &str, max: usize) -> String {
    registry
        .value(path, name)
        .map(|v| field(&v.text(), max))
        .unwrap_or_default()
}

/// The system, as `os` of the report. `CurrentBuildNumber` and `UBR` are required by opensecmon.
fn os_info(registry: &dyn Registry, processor: &str) -> Result<Os, InventoryError> {
    let err =
        |what: &str| InventoryError::Read("the version of Windows", format!("{what} is missing"));
    let number = |name: &str| {
        registry
            .value(CURRENT_VERSION, name)
            .and_then(|v| v.number())
            .and_then(|n| u32::try_from(n).ok())
    };
    let build = number("CurrentBuildNumber").ok_or_else(|| err("CurrentBuildNumber"))?;
    let ubr = number("UBR").ok_or_else(|| err("UBR"))?;
    let mut display = text(registry, CURRENT_VERSION, "DisplayVersion", 20);
    if display.is_empty() {
        display = text(registry, CURRENT_VERSION, "ReleaseId", 20);
    }
    let some = |s: String| (!s.is_empty()).then_some(s);
    Ok(Os {
        family: "windows",
        product_name: some(text(registry, CURRENT_VERSION, "ProductName", 200)),
        display_version: some(display),
        build: Some(build),
        ubr: Some(ubr),
        installation_type: some(text(registry, CURRENT_VERSION, "InstallationType", 40)),
        arch: arch(processor).to_owned(),
        ..Os::default()
    })
}

/// The architecture as the scripts name it, from `PROCESSOR_ARCHITECTURE`.
fn arch(processor: &str) -> &'static str {
    match processor.to_ascii_uppercase().as_str() {
        "AMD64" => "x64",
        "ARM64" => "arm64",
        "X86" => "x86",
        _ => "other",
    }
}

/// The hives of people signed in: `HKEY_USERS\S-1-5-21-…` (not the `_Classes` keys, not the service accounts).
fn user_hives(registry: &dyn Registry, list: &mut Vec<Unread>) -> Vec<String> {
    match registry.subkeys("HKU") {
        Ok(keys) => {
            let mut sids: Vec<String> = keys
                .unwrap_or_default()
                .into_iter()
                .filter(|k| is_user_sid(k))
                .collect();
            sids.sort();
            sids
        }
        Err(e) => {
            let why = format!("the users signed in could not be listed: {e}");
            unread(list, "win", "HKU", why, Keep::Always);
            Vec::new()
        }
    }
}

/// The SID of a person: a local account or one of a domain (`S-1-5-21-…`), or one of Entra ID (`S-1-12-1-…`).
fn is_user_sid(key: &str) -> bool {
    ["S-1-5-21-", "S-1-12-1-"].iter().any(|prefix| {
        key.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        })
    })
}

/// The people signed in, in the upper case of their SIDs.
fn signed_in(registry: &dyn Registry, list: &mut Vec<Unread>) -> BTreeSet<String> {
    user_hives(registry, list)
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect()
}

/// Notes who signed out while the registry was read: their hives were gone, so their programs may be missing.
fn signed_out(registry: &dyn Registry, before: &BTreeSet<String>, list: &mut Vec<Unread>) {
    let after = signed_in(registry, list);
    for sid in before.difference(&after) {
        let why = "a user signed out while the programs were read".to_owned();
        unread(list, "win", &of_user(sid), why, Keep::ForNow);
    }
}

/// The list of one user, as [`Unread::source`]; the reason never names the user.
fn of_user(sid: &str) -> String {
    format!("user {}", sid.to_ascii_uppercase())
}

/// Where programs are registered.
enum Place {
    Machine(String),
    User { sid: String, path: String },
}

impl Place {
    /// The places under `HKLM\SOFTWARE` (64 and 32 bit) and in the hive of every user.
    fn all(registry: &dyn Registry, below: &str, list: &mut Vec<Unread>) -> Vec<Self> {
        let mut places = vec![
            Self::Machine(format!(r"HKLM\SOFTWARE\{below}")),
            Self::Machine(format!(r"HKLM\SOFTWARE\WOW6432Node\{below}")),
        ];
        for sid in user_hives(registry, list) {
            let path = format!(r"HKU\{sid}\Software\{below}");
            places.push(Self::User { sid, path });
        }
        places
    }

    fn path(&self) -> &str {
        match self {
            Self::Machine(path) | Self::User { path, .. } => path,
        }
    }

    fn scope(&self) -> &'static str {
        match self {
            Self::Machine(_) => "machine",
            Self::User { .. } => "user",
        }
    }

    /// Notes that this place could not be read. The user is not named, not even by the SID.
    fn unread(&self, what: &str, e: &str, list: &mut Vec<Unread>) {
        match self {
            Self::Machine(path) => {
                let why = format!("the {what} of the machine could not be read: {e}");
                unread(list, "win", path, why, Keep::Always);
            }
            Self::User { sid, .. } => {
                let why = format!("the {what} of a user could not be read: {e}");
                unread(list, "win", &of_user(sid), why, Keep::ForNow);
            }
        }
    }

    /// Whether this place has given as many entries as one user may have; notes it.
    fn full(&self, entries: usize, list: &mut Vec<Unread>) -> bool {
        let Self::User { sid, .. } = self else {
            return false;
        };
        if entries < USER_ITEMS_MAX {
            return false;
        }
        let why = format!("{USER_ITEMS_MAX} programs of a user: any others are left out");
        unread(list, "win", &of_user(sid), why, Keep::No);
        true
    }
}

/// The Uninstall entries of the machine and of the users. The same key name with another version (another user, or
/// 64 and 32 bit) is another entry; with the same version it counts once, the machine first.
fn programs(registry: &dyn Registry, list: &mut Vec<Unread>) -> Vec<Item> {
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    for place in Place::all(registry, UNINSTALL, list) {
        let keys = match registry.subkeys(place.path()) {
            Ok(keys) => keys.unwrap_or_default(),
            Err(e) => {
                place.unread("programs", &e, list);
                continue;
            }
        };
        let mut entries = 0;
        for key in keys {
            if place.full(entries, list) {
                break;
            }
            let path = format!(r"{}\{key}", place.path());
            let Some(item) = program(registry, &path, &key, place.scope()) else {
                continue;
            };
            entries += 1;
            if seen.insert((item.id.clone(), item.version.clone())) {
                items.push(item);
            }
        }
    }
    items
}

/// One Uninstall entry, or `None` for what the script leaves out as well.
fn program(registry: &dyn Registry, path: &str, key: &str, scope: &'static str) -> Option<Item> {
    let name = text(registry, path, "DisplayName", 200);
    if name.is_empty() {
        return None;
    }
    if registry
        .value(path, "SystemComponent")
        .and_then(|v| v.number())
        == Some(1)
    {
        return None;
    }
    if !text(registry, path, "ParentKeyName", 200).is_empty() {
        return None;
    }
    let release_type = text(registry, path, "ReleaseType", 40);
    if ["Update", "Hotfix", "Security Update"].contains(&release_type.as_str()) {
        return None;
    }
    let id = field(key, 200);
    if id.is_empty() {
        return None;
    }
    let publisher = text(registry, path, "Publisher", 200);
    Some(Item {
        kind: "win",
        id,
        name,
        version: text(registry, path, "DisplayVersion", 100),
        publisher: (!publisher.is_empty()).then_some(publisher),
        winget_id: None,
        scope: Some(scope),
    })
}

/// Pythons registered by PEP 514 under `Software\Python\PythonCore\<tag>` that no Uninstall entry names, as the
/// Python install manager installs them (the installer of python.org writes an Uninstall entry as well, "Python
/// 3.14.10 (64-bit)"). Sent as `win` entries with the ID `Python\PythonCore\<tag>`, so opensecmon resolves them
/// like the entries of the installer.
fn pythons(registry: &dyn Registry, programs: &[Item], list: &mut Vec<Unread>) -> Vec<Item> {
    let installed: Vec<String> = programs.iter().map(|p| p.name.to_lowercase()).collect();
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    for place in Place::all(registry, r"Python\PythonCore", list) {
        let company = place.path();
        let tags = match registry.subkeys(company) {
            Ok(tags) => tags.unwrap_or_default(),
            Err(e) => {
                place.unread("Pythons", &e, list);
                continue;
            }
        };
        let publisher = text(registry, company, "DisplayName", 200);
        let mut entries = 0;
        for tag in tags {
            if place.full(entries, list) {
                break;
            }
            let path = format!(r"{company}\{tag}");
            // a key without a version is left over from an uninstalled Python
            let version = text(registry, &path, "Version", 100);
            if version.is_empty() {
                continue;
            }
            let prefix = format!("python {} ", version.to_lowercase());
            if installed
                .iter()
                .any(|n| n.starts_with(&prefix) || *n == prefix.trim_end())
            {
                continue;
            }
            let id = field(&format!(r"Python\PythonCore\{tag}"), 200);
            entries += 1;
            if !seen.insert((id.clone(), version.clone())) {
                continue;
            }
            let mut name = text(registry, &path, "DisplayName", 200);
            if name.is_empty() {
                name = field(&format!("Python {tag}"), 200);
            }
            items.push(Item {
                kind: "win",
                id,
                name,
                version,
                publisher: Some(if publisher.is_empty() {
                    "Python Software Foundation".to_owned()
                } else {
                    publisher.clone()
                }),
                winget_id: None,
                scope: Some(place.scope()),
            });
        }
    }
    items
}

/// The hives of users not signed in, from their `NTUSER.DAT` (profiles from `ProfileList`), keyed by SID. Only
/// [`USER_PLACES`] are kept; each file is read, copied out and dropped before the next. A file that cannot be read is
/// left out with a note that names no one (the profile folder carries the user's name, so neither the path nor the
/// SID is written); a profile without the file (folder deleted) is left out silently.
fn offline_users(
    live: &dyn Registry,
    signed_in: &BTreeSet<String>,
    read_file: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
    list: &mut Vec<Unread>,
) -> BTreeMap<String, Snapshot> {
    let profiles = match live.subkeys(PROFILE_LIST) {
        Ok(keys) => keys.unwrap_or_default(),
        Err(e) => {
            let why = format!("the user profiles could not be listed: {e}");
            unread(list, "win", "ProfileList", why, Keep::Always);
            return BTreeMap::new();
        }
    };
    let failed = |sid: &str, e: &dyn std::fmt::Display, list: &mut Vec<Unread>| {
        let why = format!("the programs of a user not signed in could not be read: {e}");
        unread(list, "win", &of_user(sid), why, Keep::ForNow);
    };
    let mut out = BTreeMap::new();
    for sid in profiles.into_iter().filter(|k| is_user_sid(k)) {
        if signed_in.contains(&sid.to_ascii_uppercase()) {
            continue;
        }
        let dir = live
            .value(&format!(r"{PROFILE_LIST}\{sid}"), "ProfileImagePath")
            .map(|v| v.text())
            .unwrap_or_default();
        if dir.trim().is_empty() {
            continue;
        }
        let dir = expand(dir.trim(), |name| std::env::var(name).ok());
        let file = format!(r"{}\NTUSER.DAT", dir.trim_end_matches('\\'));
        let bytes = match read_file(&file) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                failed(&sid, &e, list);
                continue;
            }
        };
        match Hive::parse(bytes).and_then(|h| Snapshot::take(&h, &USER_PLACES)) {
            Ok(snapshot) => {
                out.insert(sid, snapshot);
            }
            Err(e) => failed(&sid, &e, list),
        }
    }
    out
}

/// `%NAME%` replaced by the variable of the environment, as Windows expands `REG_EXPAND_SZ` (`ProfileImagePath` is
/// usually `C:\Users\…`, sometimes `%SystemDrive%\Users\…`). Unknown names stay as they are.
fn expand(text: &str, var: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = &after[..end];
        match (!name.is_empty()).then(|| var(name)).flatten() {
            Some(value) => out.push_str(&value),
            None => {
                out.push('%');
                out.push_str(name);
                out.push('%');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Reads a hive file of a user not signed in. The file is opened only for reading, with every share mode (Windows
/// and other programs may open it meanwhile) and only for as long as reading takes; a link at its place (the user
/// owns the folder) is not followed but refused, as is a file larger than [`hive::MAX_FILE`].
fn read_hive_file(path: &str) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    use ::windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN).0)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(std::io::Error::other("not a plain file"));
    }
    let too_large = || std::io::Error::other(hive::HiveError::TooLarge.to_string());
    if meta.len() > hive::MAX_FILE {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.by_ref()
        .take(hive::MAX_FILE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > hive::MAX_FILE {
        return Err(too_large());
    }
    Ok(bytes)
}

/// The registry of this computer with the users not signed in under `HKU\<SID>`, as if their hives were loaded.
struct WithOffline<'a> {
    live: &'a dyn Registry,
    offline: BTreeMap<String, Snapshot>,
}

impl WithOffline<'_> {
    /// The copied hive and the path inside it, for a path under `HKU\<SID>` of a user not signed in.
    fn offline<'p>(&self, path: &'p str) -> Option<(&Snapshot, &'p str)> {
        let rest = path.strip_prefix(r"HKU\")?;
        let (sid, rest) = rest.split_once('\\').unwrap_or((rest, ""));
        self.offline.get(sid).map(|s| (s, rest))
    }
}

impl Registry for WithOffline<'_> {
    fn subkeys(&self, path: &str) -> Result<Option<Vec<String>>, String> {
        if path == "HKU" {
            let mut keys = self.live.subkeys(path)?.unwrap_or_default();
            for sid in self.offline.keys() {
                if !keys.iter().any(|k| k.eq_ignore_ascii_case(sid)) {
                    keys.push(sid.clone());
                }
            }
            return Ok(Some(keys));
        }
        match self.offline(path) {
            Some((snapshot, rest)) => Ok(snapshot.subkeys(rest)),
            None => self.live.subkeys(path),
        }
    }

    fn value(&self, path: &str, name: &str) -> Option<Value> {
        match self.offline(path) {
            Some((snapshot, rest)) => match snapshot.value(rest, name)? {
                hive::Data::Text(s) => Some(Value::Text(s)),
                hive::Data::Number(n) => Some(Value::Number(n)),
            },
            None => self.live.value(path, name),
        }
    }
}

/// A store app as `appx` of the report; `None` without a package family name.
fn store_item(family: &str, name: &str, version: &str, publisher: &str) -> Option<Item> {
    let id = field(family, 200);
    if id.is_empty() {
        return None;
    }
    let publisher = field(&common_name(publisher), 200);
    Some(Item {
        kind: "appx",
        id,
        name: field(name, 200),
        version: field(version, 100),
        publisher: (!publisher.is_empty()).then_some(publisher),
        winget_id: None,
        // installed per user, as in the script
        scope: Some("user"),
    })
}

/// The name of the publisher from its distinguished name: "CN=Microsoft Corporation, O=…, C=US" → "Microsoft
/// Corporation", with a comma in quotes: `CN="Anthropic, PBC", O=…` → "Anthropic, PBC" (the script cut that to
/// `"Anthropic`). Anything else stays as it is.
fn common_name(dn: &str) -> String {
    let Some(rest) = dn.trim().strip_prefix("CN=") else {
        return dn.to_owned();
    };
    if let Some(quoted) = rest.strip_prefix('"') {
        // `""` stands for a quote inside the value
        let mut out = String::new();
        let mut chars = quoted.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    return out;
                }
            }
            out.push(c);
        }
        return out;
    }
    rest.split(',').next().unwrap_or_default().to_owned()
}

/// The store apps of all users, once per package family with the highest version (an older or a newer package may lie
/// beside the one in use, in any order). If they cannot be read, that is noted. Without administrator rights (trying the agent by hand)
/// only those of this user, with a note; the service runs as SYSTEM and sees all.
fn store_apps(list: &mut Vec<Unread>) -> Vec<Item> {
    let mut apps = BTreeMap::new();
    if let Err(e) = read_store_apps(&mut apps, list) {
        let why = format!("the store apps could not be read: {}", e.message());
        unread(list, "appx", "appx", why, Keep::Always);
    }
    apps.into_values().map(|(_, item)| item).collect()
}

/// The store apps by their package family, with the version as a number to compare.
type StoreApps = BTreeMap<String, ([u16; 4], Item)>;

/// Keeps the app if its family is new or its version is higher.
fn keep_highest(apps: &mut StoreApps, version: [u16; 4], item: Item) {
    if apps.get(&item.id).is_none_or(|(known, _)| *known < version) {
        apps.insert(item.id.clone(), (version, item));
    }
}

fn read_store_apps(apps: &mut StoreApps, list: &mut Vec<Unread>) -> ::windows::core::Result<()> {
    use ::windows::Management::Deployment::PackageManager;
    use ::windows::core::HSTRING;

    let manager = PackageManager::new()?;
    let packages = match manager.FindPackages() {
        Ok(packages) => packages,
        Err(e) if e.code().0 == ACCESS_DENIED => {
            let why = "without administrator rights only the store apps of this user are read";
            unread(list, "appx", "appx", why.into(), Keep::Always);
            manager.FindPackagesByUserSecurityId(&HSTRING::new())?
        }
        Err(e) => return Err(e),
    };
    let it = packages.First()?;
    while it.HasCurrent()? {
        if let Ok(package) = it.Current() {
            let wanted = !package.IsFramework().unwrap_or(true)
                && !package.IsResourcePackage().unwrap_or(true);
            if let (true, Ok(id)) = (wanted, package.Id()) {
                let family = id.FamilyName().map(|s| s.to_string()).unwrap_or_default();
                let v = id.Version().unwrap_or_default();
                let version = [v.Major, v.Minor, v.Build, v.Revision];
                let item = store_item(
                    &family,
                    &id.Name().map(|s| s.to_string()).unwrap_or_default(),
                    &version.map(|n| n.to_string()).join("."),
                    &id.Publisher().map(|s| s.to_string()).unwrap_or_default(),
                );
                if let Some(item) = item {
                    keep_highest(apps, version, item);
                }
            }
        }
        it.MoveNext()?;
    }
    Ok(())
}

/// The registry of this computer, read only (the 64-bit view, as the agent is a 64-bit program).
struct SystemRegistry;

impl SystemRegistry {
    fn open(path: &str) -> windows_registry::Result<windows_registry::Key> {
        let (root, rest) = path.split_once('\\').unwrap_or((path, ""));
        let root = match root {
            "HKLM" => windows_registry::LOCAL_MACHINE,
            _ => windows_registry::USERS,
        };
        root.options().read().open(rest)
    }
}

/// `ERROR_FILE_NOT_FOUND` as HRESULT: the key does not exist.
const NOT_FOUND: i32 = 0x8007_0002_u32 as i32;
/// `E_ACCESSDENIED`.
const ACCESS_DENIED: i32 = 0x8007_0005_u32 as i32;

impl Registry for SystemRegistry {
    fn subkeys(&self, path: &str) -> Result<Option<Vec<String>>, String> {
        let key = match Self::open(path) {
            Ok(key) => key,
            Err(e) if e.code().0 == NOT_FOUND => return Ok(None),
            Err(e) => return Err(e.message()),
        };
        let keys = key.keys().map_err(|e| e.message())?;
        Ok(Some(keys.collect()))
    }

    fn value(&self, path: &str, name: &str) -> Option<Value> {
        use windows_registry::Type;
        let value = Self::open(path).ok()?.get_value(name).ok()?;
        match value.ty() {
            Type::String | Type::ExpandString => String::try_from(value).ok().map(Value::Text),
            Type::U32 | Type::U64 => u64::try_from(value).ok().map(Value::Number),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A registry in memory: keys with their values; subkeys are taken from the paths.
    #[derive(Default)]
    struct FakeRegistry {
        keys: BTreeMap<String, BTreeMap<String, Value>>,
        denied: BTreeSet<String>,
    }

    impl FakeRegistry {
        fn key(&mut self, path: &str, values: &[(&str, Value)]) -> &mut Self {
            let entry = self.keys.entry(path.to_owned()).or_default();
            for (name, value) in values {
                entry.insert((*name).to_owned(), value.clone());
            }
            self
        }

        fn deny(&mut self, path: &str) -> &mut Self {
            self.denied.insert(path.to_owned());
            self
        }
    }

    impl Registry for FakeRegistry {
        fn subkeys(&self, path: &str) -> Result<Option<Vec<String>>, String> {
            if self.denied.contains(path) {
                return Err("Access is denied.".into());
            }
            let prefix = format!(r"{path}\");
            let mut found = false;
            let mut names = BTreeSet::new();
            for key in self.keys.keys() {
                if key == path {
                    found = true;
                } else if let Some(rest) = key.strip_prefix(&prefix) {
                    found = true;
                    names.insert(rest.split('\\').next().unwrap_or_default().to_owned());
                }
            }
            Ok(found.then(|| names.into_iter().collect()))
        }

        fn value(&self, path: &str, name: &str) -> Option<Value> {
            self.keys.get(path)?.get(name).cloned()
        }
    }

    fn t(s: &str) -> Value {
        Value::Text(s.to_owned())
    }

    const MACHINE: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const MACHINE32: &str = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
    const ALICE: &str = r"HKU\S-1-5-21-1111-2222-3333-1001";

    fn windows_11() -> FakeRegistry {
        let mut r = FakeRegistry::default();
        r.key(
            CURRENT_VERSION,
            &[
                ("ProductName", t("Windows 10 Pro")),
                ("DisplayVersion", t("25H2")),
                ("CurrentBuildNumber", t("26200")),
                ("UBR", Value::Number(7171)),
                ("InstallationType", t("Client")),
            ],
        );
        r
    }

    #[test]
    fn the_version_of_windows_is_read_as_the_script_reads_it() {
        let os = os_info(&windows_11(), "AMD64").unwrap();
        assert_eq!(
            serde_json::to_value(os).unwrap(),
            serde_json::json!({ "family": "windows", "product_name": "Windows 10 Pro",
                "display_version": "25H2", "build": 26200, "ubr": 7171, "installation_type": "Client",
                "arch": "x64" })
        );
        // Windows 10 before 20H2 has only ReleaseId
        let mut r = FakeRegistry::default();
        r.key(
            CURRENT_VERSION,
            &[
                ("ReleaseId", t("1809")),
                ("CurrentBuildNumber", t("17763")),
                ("UBR", Value::Number(1)),
            ],
        );
        let os = os_info(&r, "ARM64").unwrap();
        assert_eq!(os.display_version.as_deref(), Some("1809"));
        assert_eq!(os.product_name, None);
        assert_eq!(os.arch, "arm64");
    }

    #[test]
    fn build_and_ubr_are_required() {
        let mut r = FakeRegistry::default();
        r.key(CURRENT_VERSION, &[("CurrentBuildNumber", t("26200"))]);
        assert!(
            os_info(&r, "AMD64")
                .unwrap_err()
                .to_string()
                .contains("UBR")
        );
        let mut r = FakeRegistry::default();
        r.key(
            CURRENT_VERSION,
            &[("CurrentBuildNumber", t("x")), ("UBR", Value::Number(1))],
        );
        assert!(os_info(&r, "AMD64").is_err());
        assert!(os_info(&FakeRegistry::default(), "AMD64").is_err());
    }

    #[test]
    fn architectures_are_named_as_the_api_names_them() {
        assert_eq!(arch("AMD64"), "x64");
        assert_eq!(arch("arm64"), "arm64");
        assert_eq!(arch("x86"), "x86");
        assert_eq!(arch(""), "other");
    }

    #[test]
    fn only_people_count_as_users() {
        assert!(is_user_sid("S-1-5-21-1111-2222-3333-1001"));
        assert!(!is_user_sid("S-1-5-21-1111-2222-3333-1001_Classes"));
        assert!(!is_user_sid("S-1-5-18"));
        assert!(!is_user_sid(".DEFAULT"));
        assert!(!is_user_sid("S-1-5-21-"));
        // accounts of Entra ID
        assert!(is_user_sid("S-1-12-1-1111-2222-3333-4444"));
        assert!(!is_user_sid("S-1-12-1-1111-2222-3333-4444_Classes"));
        assert!(!is_user_sid("S-1-12-1-1111-2222-3333-4444.bak"));
        assert!(!is_user_sid("S-1-12-2-1111"));
    }

    #[test]
    fn programs_are_filtered_as_in_the_script() {
        let mut r = windows_11();
        r.key(
            &format!(r"{MACHINE}\{{1F1C2DFC}}"),
            &[
                ("DisplayName", t("Mozilla Firefox (x64 de)")),
                ("DisplayVersion", t("144.0.2")),
                ("Publisher", t("Mozilla")),
            ],
        )
        .key(
            &format!(r"{MACHINE}\NoName"),
            &[("DisplayVersion", t("1.0"))],
        )
        .key(
            &format!(r"{MACHINE}\Component"),
            &[
                ("DisplayName", t("Part")),
                ("SystemComponent", Value::Number(1)),
            ],
        )
        .key(
            &format!(r"{MACHINE}\Child"),
            &[("DisplayName", t("Child")), ("ParentKeyName", t("Office"))],
        )
        .key(
            &format!(r"{MACHINE}\KB123"),
            &[
                ("DisplayName", t("Update for X")),
                ("ReleaseType", t("Security Update")),
            ],
        )
        .key(
            &format!(r"{MACHINE32}\7-Zip"),
            &[
                ("DisplayName", t("7-Zip 24.09\n")),
                // some installers write the version as a number
                ("DisplayVersion", Value::Number(2409)),
            ],
        )
        // the same key name for the machine and a user: the same version counts once (for the machine), another
        // version is another entry
        .key(
            &format!(r"{MACHINE32}\Same"),
            &[("DisplayName", t("Same")), ("DisplayVersion", t("3"))],
        )
        .key(
            &format!(r"{ALICE}\Software\{UNINSTALL}\Same"),
            &[("DisplayName", t("Same")), ("DisplayVersion", t("3"))],
        )
        .key(
            &format!(r"{MACHINE32}\Shared"),
            &[("DisplayName", t("Shared")), ("DisplayVersion", t("2"))],
        )
        .key(
            &format!(r"{ALICE}\Software\{UNINSTALL}\Shared"),
            &[("DisplayName", t("Shared")), ("DisplayVersion", t("1"))],
        )
        .key(
            &format!(r"{ALICE}\Software\{UNINSTALL}\Zoom"),
            &[
                ("DisplayName", t("Zoom Workplace")),
                ("DisplayVersion", t("6.6.0")),
            ],
        )
        // not a person
        .key(
            &format!(r"HKU\S-1-5-18\Software\{UNINSTALL}\Service"),
            &[("DisplayName", t("Service"))],
        );
        let mut notes = Vec::new();
        let items = programs(&r, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let got: Vec<_> = items
            .iter()
            .map(|i| {
                (
                    i.id.as_str(),
                    i.name.as_str(),
                    i.version.as_str(),
                    i.publisher.as_deref(),
                    i.scope,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "{1F1C2DFC}",
                    "Mozilla Firefox (x64 de)",
                    "144.0.2",
                    Some("Mozilla"),
                    Some("machine")
                ),
                ("7-Zip", "7-Zip 24.09", "2409", None, Some("machine")),
                ("Same", "Same", "3", None, Some("machine")),
                ("Shared", "Shared", "2", None, Some("machine")),
                ("Shared", "Shared", "1", None, Some("user")),
                ("Zoom", "Zoom Workplace", "6.6.0", None, Some("user")),
            ]
        );
    }

    #[test]
    fn an_unreadable_hive_is_left_out_with_a_note_that_names_no_one() {
        let mut r = windows_11();
        r.key(&format!(r"{MACHINE}\App"), &[("DisplayName", t("App"))])
            .key(
                &format!(r"{ALICE}\Software\{UNINSTALL}\Other"),
                &[("DisplayName", t("Other"))],
            )
            .deny(&format!(r"{ALICE}\Software\{UNINSTALL}"));
        let mut notes = Vec::new();
        let items = programs(&r, &mut notes);
        assert_eq!(items.len(), 1);
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].why.contains("of a user") && !notes[0].why.contains("S-1-5"),
            "{notes:?}"
        );
        assert_eq!((notes[0].kind, notes[0].keep), ("win", Keep::ForNow));
        // the Pythons of the same user are the same list
        r.deny(&format!(r"{ALICE}\Software\Python\PythonCore"));
        pythons(&r, &items, &mut notes);
        assert_eq!(notes.len(), 1);
        // of the machine: opensecmon keeps what it knows for as long as it takes
        r.deny(MACHINE);
        let mut notes = Vec::new();
        assert!(programs(&r, &mut notes).is_empty());
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].keep, Keep::Always);
    }

    #[test]
    fn a_user_cannot_fill_the_report() {
        let mut r = windows_11();
        for n in 0..USER_ITEMS_MAX + 5 {
            for place in [MACHINE.to_owned(), format!(r"{ALICE}\Software\{UNINSTALL}")] {
                r.key(
                    &format!(r"{place}\App{n}"),
                    &[
                        ("DisplayName", t("App")),
                        ("DisplayVersion", t(&place[..4])),
                    ],
                );
            }
        }
        let mut notes = Vec::new();
        let items = programs(&r, &mut notes);
        assert_eq!(items.len(), 2 * USER_ITEMS_MAX + 5);
        assert_eq!((notes.len(), notes[0].keep), (1, Keep::No));
    }

    #[test]
    fn a_user_who_signs_out_meanwhile_is_noted() {
        let mut r = windows_11();
        r.key(&format!(r"{ALICE}\Software"), &[]);
        let mut notes = Vec::new();
        let before = signed_in(&r, &mut notes);
        assert_eq!(before.len(), 1);
        signed_out(&r, &before, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        signed_out(&windows_11(), &before, &mut notes);
        assert_eq!((notes.len(), notes[0].keep), (1, Keep::ForNow));
        assert!(!notes[0].why.contains("S-1-5"));
    }

    #[test]
    fn of_a_store_app_the_highest_version_counts() {
        let mut apps = StoreApps::new();
        for v in [[1, 9, 0, 0], [1, 10, 0, 0], [1, 2, 0, 0]] {
            let version = v.map(|n: u16| n.to_string()).join(".");
            keep_highest(&mut apps, v, store_item("A_1", "A", &version, "").unwrap());
        }
        assert_eq!(apps.len(), 1);
        assert_eq!(apps["A_1"].1.version, "1.10.0.0");
    }

    #[test]
    fn pythons_without_an_uninstall_entry_are_added() {
        let mut r = windows_11();
        r.key(
            r"HKLM\SOFTWARE\Python\PythonCore",
            &[("DisplayName", t("Python Software Foundation"))],
        )
        // installed by the installer of python.org: it has an Uninstall entry
        .key(
            r"HKLM\SOFTWARE\Python\PythonCore\3.12",
            &[
                ("DisplayName", t("Python 3.12 (64-bit)")),
                ("Version", t("3.12.10")),
            ],
        )
        // left over without values
        .key(r"HKLM\SOFTWARE\Python\PythonCore\3.11\InstallPath", &[])
        // by the Python install manager, for one user
        .key(
            &format!(r"{ALICE}\Software\Python\PythonCore\3.14"),
            &[
                ("DisplayName", t("Python 3.14.0")),
                ("Version", t("3.14.0")),
            ],
        )
        .key(
            &format!(r"{ALICE}\Software\Python\PythonCore\3.13-32"),
            &[("Version", t("3.13.9"))],
        )
        // another distribution is not CPython and has its own Uninstall entry
        .key(
            r"HKLM\SOFTWARE\Python\ContinuumAnalytics\Anaconda3",
            &[("Version", t("3.12.4"))],
        );
        let programs = [Item {
            kind: "win",
            id: "{GUID}".into(),
            name: "Python 3.12.10 (64-bit)".into(),
            version: "3.12.10150.0".into(),
            publisher: Some("Python Software Foundation".into()),
            winget_id: None,
            scope: Some("machine"),
        }];
        let mut notes = Vec::new();
        let items = pythons(&r, &programs, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let got: Vec<_> = items
            .iter()
            .map(|i| {
                (
                    i.id.as_str(),
                    i.name.as_str(),
                    i.version.as_str(),
                    i.publisher.as_deref(),
                    i.scope,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    r"Python\PythonCore\3.13-32",
                    "Python 3.13-32",
                    "3.13.9",
                    Some("Python Software Foundation"),
                    Some("user")
                ),
                (
                    r"Python\PythonCore\3.14",
                    "Python 3.14.0",
                    "3.14.0",
                    Some("Python Software Foundation"),
                    Some("user")
                ),
            ]
        );
    }

    #[test]
    fn store_apps_are_written_as_in_the_script() {
        let item = store_item(
            "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
            "Microsoft.WindowsTerminal",
            "1.23.12811.0",
            "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(item).unwrap(),
            serde_json::json!({ "type": "appx", "id": "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
                "name": "Microsoft.WindowsTerminal", "version": "1.23.12811.0",
                "publisher": "Microsoft Corporation", "scope": "user" })
        );
        assert_eq!(store_item("", "x", "1", "CN=x"), None);
        assert_eq!(
            common_name(r#"CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, C=US"#),
            "Anthropic, PBC"
        );
        assert_eq!(common_name(r#"CN="A ""B"" C", O=x"#), r#"A "B" C"#);
        assert_eq!(common_name(r#"CN="open"#), "open");
        assert_eq!(
            common_name("CN=24803D75-212C-471A-BC57-9EF86AB91435"),
            "24803D75-212C-471A-BC57-9EF86AB91435"
        );
        assert_eq!(common_name("O=Only"), "O=Only");
        let item = store_item("A_1", "A", "1.0.0.0", "").unwrap();
        assert_eq!(item.publisher, None);
        let item = store_item("A_1", "A\u{7}", "1.0.0.0", &"x".repeat(500)).unwrap();
        assert_eq!(
            (item.name.as_str(), item.publisher.unwrap().len()),
            ("A", 200)
        );
    }

    const BOB: &str = "S-1-5-21-1111-2222-3333-1002";

    #[test]
    fn users_not_signed_in_are_read_from_their_hive_file() {
        let mut r = windows_11();
        r.key(
            &format!(r"{ALICE}\Software\{UNINSTALL}\Zoom"),
            &[
                ("DisplayName", t("Zoom Workplace")),
                ("DisplayVersion", t("6.7.0")),
            ],
        );
        for (sid, dir) in [
            // signed in: read from HKU, the file is not touched
            ("S-1-5-21-1111-2222-3333-1001", r"C:\Users\alice"),
            (BOB, r"%SystemDrive%\Users\bob\"),
            // no file, no access, not a hive
            ("S-1-5-21-1111-2222-3333-1003", r"C:\Users\carol"),
            ("S-1-5-21-1111-2222-3333-1004", r"C:\Users\dave"),
            ("S-1-5-21-1111-2222-3333-1005", r"C:\Users\eve"),
            // not people, or a broken profile kept aside by Windows
            ("S-1-5-18", r"%systemroot%\system32\config\systemprofile"),
            ("S-1-5-21-1111-2222-3333-1006.bak", r"C:\Users\frank"),
        ] {
            r.key(
                &format!(r"{PROFILE_LIST}\{sid}"),
                &[("ProfileImagePath", t(dir))],
            );
        }
        let read = |path: &str| -> std::io::Result<Vec<u8>> {
            use std::io::{Error, ErrorKind};
            match path.rsplit('\\').nth(1).unwrap_or_default() {
                "bob" => {
                    assert!(path.ends_with(r"\Users\bob\NTUSER.DAT"), "{path}");
                    Ok(super::super::hive::build::sample())
                }
                "carol" => Err(Error::from(ErrorKind::NotFound)),
                "dave" => Err(Error::from(ErrorKind::PermissionDenied)),
                "eve" => Ok(b"not a hive".to_vec()),
                _ => panic!("read: {path}"),
            }
        };
        let mut notes = Vec::new();
        let signed_in = signed_in(&r, &mut notes);
        let offline = offline_users(&r, &signed_in, &read, &mut notes);
        assert_eq!(offline.keys().collect::<Vec<_>>(), [BOB]);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes.iter().all(|n| n.why.contains("a user not signed in")
                && !n.why.contains("S-1-5")
                && !n.why.contains("dave")
                && !n.why.contains("eve")
                && n.keep == Keep::ForNow),
            "{notes:?}"
        );
        let registry = WithOffline { live: &r, offline };
        let mut notes = Vec::new();
        let items = programs(&registry, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let got: Vec<_> = items
            .iter()
            .map(|i| (i.id.as_str(), i.name.as_str(), i.version.as_str(), i.scope))
            .collect();
        // the same key name of two users with different versions
        assert_eq!(
            got,
            [
                ("Zoom", "Zoom Workplace", "6.7.0", Some("user")),
                ("Zoom", "Zoom Workplace", "6.6.0", Some("user")),
                ("Notepad++", "Notepad++ (64-bit x64)", "8.9.9", Some("user")),
            ]
        );
        let pythons = pythons(&registry, &items, &mut notes);
        let got: Vec<_> = pythons
            .iter()
            .map(|i| (i.id.as_str(), i.version.as_str(), i.scope))
            .collect();
        assert_eq!(got, [(r"Python\PythonCore\3.14", "3.14.0", Some("user"))]);
        // the machine is still read from the registry
        assert_eq!(os_info(&registry, "AMD64").unwrap().build, Some(26200));
    }

    #[test]
    fn variables_in_profile_paths_are_expanded() {
        let var = |n: &str| {
            n.eq_ignore_ascii_case("SystemDrive")
                .then(|| "C:".to_owned())
        };
        assert_eq!(expand(r"%SystemDrive%\Users\bob", var), r"C:\Users\bob");
        assert_eq!(expand(r"%systemdrive%\a%Unknown%b", var), r"C:\a%Unknown%b");
        assert_eq!(expand("100% sure", var), "100% sure");
        assert_eq!(expand("%%x", var), "%%x");
        assert_eq!(expand(r"C:\Users\bob", var), r"C:\Users\bob");
    }

    /// The default profile of Windows (copied for every new user, never loaded): a real hive file.
    #[test]
    fn the_hive_of_the_default_profile_is_read() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let bytes = read_hive_file(&format!(r"{drive}\Users\Default\NTUSER.DAT")).unwrap();
        let hive = Hive::parse(bytes).unwrap();
        let software = hive.subkeys("Software").unwrap().unwrap();
        assert!(software.iter().any(|k| k == "Microsoft"), "{software:?}");
        assert!(
            hive.subkeys(r"Software\Microsoft\Windows\CurrentVersion")
                .unwrap()
                .is_some()
        );
        let desktop = ["WheelScrollLines", "CursorBlinkRate", "MenuShowDelay"]
            .map(|name| hive.value(r"Control Panel\Desktop", name).unwrap());
        assert!(
            desktop
                .iter()
                .any(|v| matches!(v, Some(hive::Data::Text(_)))),
            "{desktop:?}"
        );
        Snapshot::take(&hive, &USER_PLACES).unwrap();
    }

    #[test]
    fn only_plain_files_are_read_as_hives() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_hive_file(dir.path().to_str().unwrap()).is_err());
        let missing = dir.path().join("NTUSER.DAT");
        assert_eq!(
            read_hive_file(missing.to_str().unwrap())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        let target = dir.path().join("real.dat");
        std::fs::write(&target, b"regf").unwrap();
        assert_eq!(read_hive_file(target.to_str().unwrap()).unwrap(), b"regf");
        // a link at its place is refused (creating one needs the right to, as in the CI)
        let link = dir.path().join("link.dat");
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert_eq!(
                read_hive_file(link.to_str().unwrap())
                    .unwrap_err()
                    .to_string(),
                "not a plain file"
            );
        }
    }

    /// The real inventory of this computer (the developer's or the CI runner).
    #[test]
    fn the_inventory_of_this_machine() {
        let inv = collect().unwrap();
        assert_eq!(inv.os.family, "windows");
        assert!(inv.os.build.unwrap() >= 10240, "{:?}", inv.os);
        assert!(inv.dpkg.is_none());
        assert!(inv.items.iter().any(|i| i.kind == "win"), "no programs");
        let mut ids = BTreeSet::new();
        for item in &inv.items {
            assert!(["win", "appx"].contains(&item.kind), "{item:?}");
            let entry = (item.kind, item.id.clone(), item.version.clone());
            assert!(ids.insert(entry), "twice: {item:?}");
        }
    }
}
