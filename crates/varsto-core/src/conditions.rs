// SPDX-License-Identifier: AGPL-3.0-only
//! Device conditions: the network, the battery and the temperature of the
//! device, and what work they allow now (docs/battery-and-mobile-data.md).
//!
//! A phone posts its conditions (`POST /api/device/conditions`, Android's
//! `Conditions.kt`); a Linux computer reads its own ([`probe_linux`]). The
//! service and the engine ask [`Conditions::decide`] before work of a
//! [`WorkClass`]: records (ledger, manifests, membership) always go, the
//! blocks of a folder follow its [`FolderNetwork`] rule, and upkeep on a
//! phone waits for the charger and an unmetered network.
//!
//! Nothing posted, nothing probed: every class goes, as before this module
//! existed. A computer without a battery and without a metered network
//! behaves exactly as before too. A phone whose posted conditions are stale
//! (the app stopped posting) assumes the worst: mobile data, on battery.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// The kind of network the device's traffic goes through now (its default
/// network: a camera's own Wi-Fi without internet never counts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// No network at all.
    None,
    Wifi,
    Ethernet,
    /// Mobile data.
    Cellular,
    /// Not known (no provider, an unusual transport).
    #[default]
    Unknown,
}

/// Android's thermal status (PowerManager), worst last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Thermal {
    None,
    Light,
    Moderate,
    Severe,
    Critical,
    Emergency,
    Shutdown,
}

/// What a device reports about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceConditions {
    #[serde(default)]
    pub network: Network,
    /// The network charges by use (mobile data, a phone's hotspot, a Wi-Fi
    /// marked metered).
    #[serde(default)]
    pub metered: bool,
    /// The Wi-Fi network's name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// The handle of the Android network this device's service process is
    /// bound to (`Network.getNetworkHandle()`), when the phone pinned it to
    /// a Wi-Fi network: everything the service sends goes over it, never
    /// over mobile data. The conditions above then describe that network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_handle: Option<u64>,
    /// Mobile data while roaming.
    #[serde(default)]
    pub roaming: bool,
    /// The system's data saver is on.
    #[serde(default)]
    pub data_saver: bool,
    /// On external power (or no battery at all).
    #[serde(default)]
    pub charging: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_pct: Option<u8>,
    #[serde(default)]
    pub power_save: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal: Option<Thermal>,
    /// The phone is joined to a camera's own Wi-Fi (the GoPro import). A
    /// phone with one radio leaves its other network then, so everything
    /// that needs the internet or the home network waits until the link is
    /// let go ([`Reason::Camera`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub camera_link: bool,
    /// When the conditions were read (UTC seconds; set on arrival when 0).
    #[serde(default)]
    pub updated_utc: i64,
}

impl DeviceConditions {
    /// No limits: what a device without a provider is assumed to have (an
    /// unmetered network, on the charger), so that it works as before.
    pub fn unrestricted() -> Self {
        DeviceConditions {
            network: Network::Ethernet,
            charging: true,
            ..Default::default()
        }
    }

    /// The worst case of a phone whose conditions are not known now.
    pub fn worst() -> Self {
        DeviceConditions {
            network: Network::Cellular,
            metered: true,
            charging: false,
            ..Default::default()
        }
    }

    /// What the phone's conditions come to when the service could not be
    /// bound to the Wi-Fi they describe: the traffic may ride anything, so
    /// the worst is assumed (mobile data, no name, no handle) and a folder
    /// that must stay off mobile data waits.
    pub fn pin_failed(mut self) -> Self {
        self.network = Network::Cellular;
        self.metered = true;
        self.ssid = None;
        self.net_handle = None;
        self
    }

    /// Traffic costs mobile data. On a phone a network of unknown kind
    /// counts as mobile data; on a computer as not.
    pub fn on_mobile_data(&self, mobile: bool) -> bool {
        match self.network {
            Network::Cellular => true,
            _ if self.metered => true,
            Network::Unknown => mobile,
            Network::None | Network::Wifi | Network::Ethernet => false,
        }
    }

    fn hot(&self) -> bool {
        self.thermal.is_some_and(|t| t >= Thermal::Severe)
    }

    fn battery_below(&self, pct: u8) -> bool {
        !self.charging && self.battery_pct.is_some_and(|b| b < pct)
    }

    /// On battery power: not charging and a battery is there.
    fn on_battery(&self) -> bool {
        !self.charging
    }
}

/// The kinds of work [`decide`] tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkClass {
    /// Asked for by a person now ("Do it now", opening a file).
    Interactive,
    /// Records: ledger, manifests, membership (not thumbnails, not packs).
    Metadata,
    /// Blocks of this device's files to the storages.
    Upload,
    /// Blocks of other devices' files to this device.
    Download,
    /// Forwarding, drains, backups, restic, the mailbox, the trash, moves,
    /// imports: work in bulk that can wait for the charger.
    Upkeep,
    /// Verification, the bit-rot check and repair: upkeep that a folder
    /// short of its policy lets run on a well charged battery, and the only
    /// upkeep a laptop on battery defers.
    Check,
    /// Serving blocks to other devices.
    P2p,
}

/// Which Wi-Fi networks a folder's blocks may move on (by name).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WifiNames {
    /// Every Wi-Fi network.
    Any,
    /// Only these (an allow-list).
    Only(Vec<String>),
    /// Every network but these (a deny-list).
    Except(Vec<String>),
}

/// On which networks a folder's blocks move on this device (a local
/// setting, `FolderMount::network`). Two independent choices: whether
/// mobile data (and any metered network: a hotspot, a Wi-Fi marked
/// metered) may be used, and which Wi-Fi networks. Absent: `WifiOnly` on a
/// phone, `Any` elsewhere ([`FolderNetwork::default_for`]).
///
/// The names apply to Wi-Fi only. Where the device cannot tell the name of
/// its Wi-Fi (no permission, no provider) both an allow-list and a
/// deny-list wait: a rule that cannot be checked is not assumed met.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FolderNetwork {
    /// Mobile data and metered networks may be used.
    pub mobile: bool,
    pub wifi: WifiNames,
}

/// What a stored rule may look like: the current form, or the enum an
/// older version wrote (`"any"`, `"wifi-only"`, `{"ssids": [...]}`).
#[derive(Deserialize)]
#[serde(untagged)]
enum StoredRule {
    Current { mobile: bool, wifi: WifiNames },
    Old(OldRule),
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum OldRule {
    Any,
    WifiOnly,
    Ssids(Vec<String>),
}

impl<'de> Deserialize<'de> for FolderNetwork {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match StoredRule::deserialize(d)? {
            StoredRule::Current { mobile, wifi } => FolderNetwork { mobile, wifi },
            StoredRule::Old(OldRule::Any) => FolderNetwork::Any,
            StoredRule::Old(OldRule::WifiOnly) => FolderNetwork::WifiOnly,
            StoredRule::Old(OldRule::Ssids(n)) => FolderNetwork::only(false, n),
        })
    }
}

/// Split `a,b,c` where `\,` `\;` and `\\` are a comma, a semicolon and a
/// backslash inside a name.
fn split_names(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match c {
            ',' => out.push(String::new()),
            '\\' => match it.next() {
                Some(n) => out.last_mut().unwrap().push(n),
                None => out.last_mut().unwrap().push('\\'),
            },
            c => out.last_mut().unwrap().push(c),
        }
    }
    out.iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect()
}

fn join_names(names: &[String]) -> String {
    names
        .iter()
        .map(|n| {
            n.replace('\\', "\\\\")
                .replace(',', "\\,")
                .replace(';', "\\;")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// A list without empty names and repeats, in the order given.
fn clean_names(names: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in names {
        if !n.is_empty() && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

// The two rules every device knows by name keep the names they had as
// variants of an enum (`FolderNetwork::Any`).
#[allow(non_upper_case_globals)]
impl FolderNetwork {
    /// Any network, mobile data too.
    pub const Any: FolderNetwork = FolderNetwork {
        mobile: true,
        wifi: WifiNames::Any,
    };
    /// Not on mobile data, a metered Wi-Fi or a hotspot; any other Wi-Fi.
    pub const WifiOnly: FolderNetwork = FolderNetwork {
        mobile: false,
        wifi: WifiNames::Any,
    };
}

impl FolderNetwork {
    pub fn default_for(mobile: bool) -> Self {
        if mobile {
            FolderNetwork::WifiOnly
        } else {
            FolderNetwork::Any
        }
    }

    /// Only on these Wi-Fi networks (`mobile`: or on mobile data). An empty
    /// list is no restriction on the Wi-Fi.
    pub fn only(mobile: bool, names: Vec<String>) -> Self {
        let names = clean_names(names);
        FolderNetwork {
            mobile,
            wifi: if names.is_empty() {
                WifiNames::Any
            } else {
                WifiNames::Only(names)
            },
        }
    }

    /// Every Wi-Fi network but these.
    pub fn except(mobile: bool, names: Vec<String>) -> Self {
        let names = clean_names(names);
        FolderNetwork {
            mobile,
            wifi: if names.is_empty() {
                WifiNames::Any
            } else {
                WifiNames::Except(names)
            },
        }
    }

    /// The same names with mobile data on or off.
    pub fn with_mobile(mut self, mobile: bool) -> Self {
        self.mobile = mobile;
        self
    }

    /// From the parts the interface and the API carry: `mode` is `any`,
    /// `only` or `except`; the names of `any` are ignored, and `only`
    /// needs at least one.
    pub fn from_parts(mobile: bool, mode: &str, names: Vec<String>) -> anyhow::Result<Self> {
        let names = clean_names(names);
        match mode.trim().to_ascii_lowercase().as_str() {
            "any" | "" => Ok(FolderNetwork {
                mobile,
                wifi: WifiNames::Any,
            }),
            "only" if names.is_empty() => {
                anyhow::bail!("name at least one Wi-Fi network to sync on")
            }
            "only" => Ok(FolderNetwork::only(mobile, names)),
            "except" if names.is_empty() => {
                anyhow::bail!("name at least one Wi-Fi network to leave out")
            }
            "except" => Ok(FolderNetwork::except(mobile, names)),
            other => anyhow::bail!("the Wi-Fi mode must be any, only or except, not {other:?}"),
        }
    }

    /// The Wi-Fi mode and names, as `from_parts` takes them.
    pub fn parts(&self) -> (&'static str, &[String]) {
        match &self.wifi {
            WifiNames::Any => ("any", &[]),
            WifiNames::Only(n) => ("only", n),
            WifiNames::Except(n) => ("except", n),
        }
    }

    /// `any`, `wifi`, `ssid:<name>[,<name>...]` (not on mobile data, only
    /// these Wi-Fi networks), or a base (`any` or `wifi`: mobile data on or
    /// off) with a list: `any;only=<names>`, `wifi;except=<names>`. A comma,
    /// a semicolon or a backslash inside a name is written with a backslash
    /// before it.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        match s.to_ascii_lowercase().as_str() {
            "any" => return Ok(FolderNetwork::Any),
            "wifi" | "wi-fi" | "wifi-only" => return Ok(FolderNetwork::WifiOnly),
            _ => {}
        }
        if let Some(rest) = s.strip_prefix("ssid:") {
            let names = split_names(rest);
            if !names.is_empty() {
                return Ok(FolderNetwork::only(false, names));
            }
            anyhow::bail!("ssid: needs at least one Wi-Fi network name");
        }
        if let Some((base, list)) = s.split_once(';') {
            let mobile = match base.trim().to_ascii_lowercase().as_str() {
                "any" => true,
                "wifi" | "wi-fi" | "wifi-only" => false,
                _ => anyhow::bail!("{base:?} is not any or wifi"),
            };
            if let Some((mode, names)) = list.trim().split_once('=') {
                return Self::from_parts(mobile, mode, split_names(names));
            }
        }
        anyhow::bail!(
            "network rule must be any, wifi, ssid:<name>, any;only=<names>, wifi;only=<names>, any;except=<names> or wifi;except=<names>, not {s:?}"
        )
    }

    /// `parse` for a setting made by a person (command line, interface).
    pub fn parse_setting(s: &str) -> anyhow::Result<Self> {
        Self::parse(s)
    }

    /// The setting as `parse` takes it (one form for each rule).
    pub fn setting(&self) -> String {
        let base = if self.mobile { "any" } else { "wifi" };
        match &self.wifi {
            WifiNames::Any => base.into(),
            WifiNames::Only(n) if !self.mobile => format!("ssid:{}", join_names(n)),
            WifiNames::Only(n) => format!("{base};only={}", join_names(n)),
            WifiNames::Except(n) => format!("{base};except={}", join_names(n)),
        }
    }

    pub fn describe(&self) -> String {
        let list = |n: &[String]| n.join(", ");
        match (&self.wifi, self.mobile) {
            (WifiNames::Any, true) => "any network".into(),
            (WifiNames::Any, false) => "Wi-Fi only".into(),
            (WifiNames::Only(n), false) => format!("only on Wi-Fi {}", list(n)),
            (WifiNames::Only(n), true) => format!("mobile data, or Wi-Fi {}", list(n)),
            (WifiNames::Except(n), true) => format!("any network except Wi-Fi {}", list(n)),
            (WifiNames::Except(n), false) => format!("Wi-Fi only, except {}", list(n)),
        }
    }
}

/// A change of a folder's network rule as the command line and the API
/// carry it: a whole rule as text (`network`: `default` resets it), or
/// parts that replace those of the rule in force (`mobile`, the Wi-Fi mode
/// `wifi` with its `ssids`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleEdit {
    pub network: Option<String>,
    pub mobile: Option<bool>,
    pub wifi: Option<String>,
    pub ssids: Option<Vec<String>>,
}

impl RuleEdit {
    /// The rule the folder gets (`None`: none of its own, the device's
    /// default), `current` being the rule in force now.
    pub fn apply(&self, current: &FolderNetwork) -> anyhow::Result<Option<FolderNetwork>> {
        let parts = self.mobile.is_some() || self.wifi.is_some() || self.ssids.is_some();
        if let Some(text) = &self.network {
            if parts {
                anyhow::bail!(
                    "give the rule as one text or as parts (mobile, Wi-Fi mode, names), not both"
                );
            }
            return match text.trim() {
                "" | "default" => Ok(None),
                t => Ok(Some(FolderNetwork::parse_setting(t)?)),
            };
        }
        if !parts {
            anyhow::bail!("give a rule: any, wifi, default, ssid:<names>, or its parts");
        }
        let mobile = self.mobile.unwrap_or(current.mobile);
        let (mode, names) = match (&self.wifi, &self.ssids) {
            (Some(m), names) => (m.clone(), names.clone().unwrap_or_default()),
            (None, None) => {
                let (m, n) = current.parts();
                (m.to_string(), n.to_vec())
            }
            (None, Some(_)) => {
                anyhow::bail!("name the Wi-Fi mode (any, only or except) with the names")
            }
        };
        Ok(Some(FolderNetwork::from_parts(mobile, &mode, names)?))
    }
}

/// Why work waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    /// On mobile data (or roaming, or the data saver).
    Wifi,
    /// Not charging.
    Charger,
    /// Battery low or power saving on.
    Battery,
    /// The device is too hot.
    Hot,
    /// Not on a Wi-Fi network the folder allows (or its name is not known).
    Ssid,
    /// The phone is joined to a camera's Wi-Fi: no other network.
    Camera,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Wifi => "wifi",
            Reason::Charger => "charger",
            Reason::Battery => "battery",
            Reason::Hot => "hot",
            Reason::Ssid => "ssid",
            Reason::Camera => "camera",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Reason::Wifi => "waiting for Wi-Fi",
            Reason::Charger => "waiting for the charger",
            Reason::Battery => "waiting for more battery",
            Reason::Hot => "waiting for the device to cool down",
            Reason::Ssid => "waiting for a Wi-Fi network the folder allows",
            Reason::Camera => "paused while connected to the camera",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Go,
    Wait(Reason),
}

impl Decision {
    pub fn is_go(self) -> bool {
        self == Decision::Go
    }
    pub fn reason(self) -> Option<Reason> {
        match self {
            Decision::Go => None,
            Decision::Wait(r) => Some(r),
        }
    }
}

/// What [`decide`] needs besides the conditions.
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    /// A phone (or a tablet): the stricter rules apply.
    pub mobile: bool,
    /// How long this work has been held already (seconds), for the escape
    /// of uploads held a day.
    pub held_for: Option<i64>,
    /// A durability policy is not met or blocks are short of copies: the
    /// upkeep that checks and repairs may run on a well charged battery.
    pub at_risk: bool,
}

/// Uploads held this long go whatever the battery says (the folder's
/// network rule still applies).
pub const UPLOAD_ESCAPE_SECS: i64 = 24 * 3600;
/// Below this, on battery, a phone does only what a person asks for.
pub const BATTERY_FLOOR: u8 = 15;
/// Uploads on battery want at least this much.
pub const BATTERY_UPLOAD: u8 = 30;
/// Verify and repair of a folder at risk run on battery from this much.
pub const BATTERY_AT_RISK: u8 = 50;
/// Posted conditions older than this are stale.
pub const STALE_SECS: i64 = 20 * 60;
/// How often a phone syncs on battery (the charger: the service's interval).
pub const BATTERY_INTERVAL_SECS: u64 = 30 * 60;

/// What may run now. The order: a person's request always; then the hard
/// floors of a phone (too hot; roaming or the data saver on mobile data),
/// then records; then the battery floor (under 15 % or power saving) for
/// everything else except an upload held for a day; then the folder's
/// network rule for blocks, the battery for uploads, the charger for
/// upkeep. Records go under the battery floor, so the service keeps
/// syncing them and a held upload's day can pass and end.
pub fn decide(c: &DeviceConditions, class: WorkClass, rule: &FolderNetwork, f: &Facts) -> Decision {
    use Decision::{Go, Wait};
    if class == WorkClass::Interactive {
        return Go;
    }
    // Joined to a camera's Wi-Fi the phone reaches nothing else: not even
    // records (they would fail and mark storages down).
    if c.camera_link {
        return Wait(Reason::Camera);
    }
    let mobile_data = c.on_mobile_data(f.mobile);
    let escaped = class == WorkClass::Upload && f.held_for.is_some_and(|s| s >= UPLOAD_ESCAPE_SECS);
    if f.mobile {
        if c.hot() {
            return Wait(Reason::Hot);
        }
        if mobile_data && (c.roaming || c.data_saver) {
            return Wait(Reason::Wifi);
        }
        if class == WorkClass::Metadata {
            return Go;
        }
        if (c.battery_below(BATTERY_FLOOR) || c.power_save) && !escaped {
            return Wait(Reason::Battery);
        }
    }
    let network_rule = || -> Decision {
        if mobile_data && !rule.mobile {
            return Wait(Reason::Wifi);
        }
        let on_wifi = c.network == Network::Wifi;
        let name = c.ssid.as_deref();
        match &rule.wifi {
            WifiNames::Any => Go,
            WifiNames::Only(names) => {
                if on_wifi {
                    if name.is_some_and(|s| names.iter().any(|n| n == s)) {
                        Go
                    } else {
                        Wait(Reason::Ssid)
                    }
                } else if rule.mobile && mobile_data {
                    // The names are for Wi-Fi; mobile data was allowed.
                    Go
                } else {
                    Wait(Reason::Ssid)
                }
            }
            WifiNames::Except(names) => {
                // On a network left out, or one whose name is not known, it waits.
                if !on_wifi || name.is_some_and(|s| !names.iter().any(|n| n == s)) {
                    Go
                } else {
                    Wait(Reason::Ssid)
                }
            }
        }
    };
    match class {
        WorkClass::Interactive | WorkClass::Metadata => Go,
        WorkClass::Upload => {
            let d = network_rule();
            if !d.is_go() {
                return d;
            }
            if f.mobile && c.battery_below(BATTERY_UPLOAD) && !escaped {
                return Wait(Reason::Battery);
            }
            Go
        }
        WorkClass::Download => network_rule(),
        WorkClass::P2p => {
            if f.mobile && mobile_data {
                Wait(Reason::Wifi)
            } else {
                Go
            }
        }
        WorkClass::Upkeep | WorkClass::Check => {
            // Bulk work does not use a network that charges by use: mobile
            // data, a phone's hotspot, a Wi-Fi marked metered (also on a
            // computer, where only the battery used to matter).
            let costly = if f.mobile {
                mobile_data
            } else {
                c.network == Network::Cellular || c.metered
            };
            if costly {
                return Wait(Reason::Wifi);
            }
            if f.mobile {
                if c.on_battery() {
                    let well_charged = c.battery_pct.is_some_and(|b| b >= BATTERY_AT_RISK);
                    if class == WorkClass::Check && f.at_risk && well_charged {
                        return Go;
                    }
                    return Wait(Reason::Charger);
                }
                Go
            } else if class == WorkClass::Check && c.on_battery() {
                // A laptop on battery defers verification and repair only.
                Wait(Reason::Charger)
            } else {
                Go
            }
        }
    }
}

thread_local! {
    static CHECK_GATE: std::cell::RefCell<Option<Arc<Conditions>>> =
        const { std::cell::RefCell::new(None) };
}

/// While alive, the checks (verification, the bit-rot check, repair) run by
/// this thread stop at their next batch when the conditions stop allowing
/// work of class [`WorkClass::Check`] (the charger unplugged, the phone left
/// its Wi-Fi). The service puts one up around the checks of its upkeep: a
/// run a person asked for has none, and goes on whatever the battery says.
pub struct CheckGate(());

impl Drop for CheckGate {
    fn drop(&mut self) {
        CHECK_GATE.with(|g| *g.borrow_mut() = None);
    }
}

impl Conditions {
    /// Put up the gate of [`CheckGate`] for this thread.
    pub fn gate_checks(self: &Arc<Self>) -> CheckGate {
        CHECK_GATE.with(|g| *g.borrow_mut() = Some(self.clone()));
        CheckGate(())
    }
}

/// Why the checks of this thread must stop now (none: they may go on, or no
/// gate is up). Looked at between batches (`parverify`, the sweeps).
pub fn check_stop_reason() -> Option<Reason> {
    let c = CHECK_GATE.with(|g| g.borrow().clone())?;
    c.decide(WorkClass::Check, &FolderNetwork::Any, None)
        .reason()
}

/// What changed with a post: the service syncs at once when work that
/// waited may go now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Posted {
    pub freed: bool,
}

#[derive(Default)]
struct Inner {
    posted: Option<DeviceConditions>,
    /// Read from disk at start: stale until the first fresh post.
    from_disk: bool,
    mobile: bool,
    /// "Do it now": every class goes until this time (UTC seconds) or
    /// until the network changes.
    forced_until: i64,
    /// Since when uploads of a folder are held (UTC seconds), by folder id.
    held_since: BTreeMap<String, i64>,
    at_risk: bool,
    home: Option<PathBuf>,
}

/// What is saved in `<home>/state/device-conditions.json` (this device
/// only, never synced).
#[derive(Default, Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    posted: Option<DeviceConditions>,
    #[serde(default)]
    held_since: BTreeMap<String, i64>,
}

/// The conditions of this device, shared by the service and its engines.
#[derive(Default)]
pub struct Conditions {
    inner: Mutex<Inner>,
    round_due: std::sync::atomic::AtomicBool,
    /// Tests: seconds added to the wall clock (`advance_clock_for_tests`).
    clock_offset: std::sync::atomic::AtomicI64,
}

/// The conditions every engine of this process starts with.
pub fn process() -> Arc<Conditions> {
    static P: OnceLock<Arc<Conditions>> = OnceLock::new();
    P.get_or_init(|| Arc::new(Conditions::default())).clone()
}

/// What the interface shows (`/api/status`, `/api/device/conditions`).
#[derive(Clone, Debug, Default, Serialize)]
pub struct View {
    pub mobile: bool,
    /// The conditions in force (none: nothing was posted or probed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditions: Option<DeviceConditions>,
    /// The posted conditions are too old: the worst case is assumed.
    pub stale: bool,
    /// "Do it now" is in force until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forced_until_utc: Option<i64>,
}

fn saved_path(home: &Path) -> PathBuf {
    home.join("state").join("device-conditions.json")
}

impl Conditions {
    pub fn new(mobile: bool) -> Self {
        let c = Conditions::default();
        c.lock().mobile = mobile;
        c
    }

    /// The time the rules go by (UTC seconds).
    pub fn now(&self) -> i64 {
        crate::util::now_utc() + self.clock_offset.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Tests: move this device's clock forward (the day an upload is held,
    /// stale conditions) without waiting.
    pub fn advance_clock_for_tests(&self, secs: i64) {
        self.clock_offset
            .fetch_add(secs, std::sync::atomic::Ordering::SeqCst);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Set the kind of device and where the last conditions are kept; reads
    /// them (as stale, until a fresh post).
    pub fn attach(&self, home: &Path, mobile: bool) {
        let saved: Saved = std::fs::read(saved_path(home))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut g = self.lock();
        g.mobile = mobile;
        g.home = Some(home.to_path_buf());
        if g.posted.is_none() {
            g.from_disk = saved.posted.is_some();
            g.posted = saved.posted;
        }
        for (k, v) in saved.held_since {
            g.held_since.entry(k).or_insert(v);
        }
    }

    pub fn mobile(&self) -> bool {
        self.lock().mobile
    }

    fn save(g: &Inner) {
        let Some(home) = &g.home else {
            return;
        };
        let saved = Saved {
            posted: g.posted.clone(),
            held_since: g.held_since.clone(),
        };
        let _ = std::fs::create_dir_all(home.join("state"));
        if let Err(e) = crate::util::write_json(&saved_path(home), &saved) {
            log::debug!("device conditions not saved: {e:#}");
        }
    }

    /// The conditions as they count now (see the module comment).
    fn effective(g: &Inner, now: i64) -> DeviceConditions {
        match &g.posted {
            None => DeviceConditions::unrestricted(),
            Some(c) => {
                let stale = g.from_disk || now - c.updated_utc > STALE_SECS;
                if stale && g.mobile {
                    DeviceConditions::worst()
                } else if stale {
                    DeviceConditions::unrestricted()
                } else {
                    c.clone()
                }
            }
        }
    }

    fn decide_in(
        g: &Inner,
        now: i64,
        class: WorkClass,
        rule: &FolderNetwork,
        folder: Option<&str>,
    ) -> Decision {
        let c = Self::effective(g, now);
        if g.forced_until > now && !(c.camera_link && class != WorkClass::Interactive) {
            return Decision::Go;
        }
        let facts = Facts {
            mobile: g.mobile,
            held_for: folder
                .and_then(|f| g.held_since.get(f))
                .map(|since| now - since),
            at_risk: g.at_risk,
        };
        decide(&c, class, rule, &facts)
    }

    /// Whether work of `class` may run now; `folder` (its id) for uploads,
    /// with the folder's rule.
    pub fn decide(&self, class: WorkClass, rule: &FolderNetwork, folder: Option<&str>) -> Decision {
        let g = self.lock();
        Self::decide_in(&g, self.now(), class, rule, folder)
    }

    /// The rule of a folder whose mount sets none.
    pub fn default_rule(&self) -> FolderNetwork {
        FolderNetwork::default_for(self.mobile())
    }

    /// Whether fresh conditions say this device has no network at all
    /// (stale or unknown conditions never do): storage calls are not
    /// tried then (`engine::health`).
    pub fn no_network(&self) -> bool {
        let g = self.lock();
        let now = self.now();
        g.posted.as_ref().is_some_and(|c| {
            c.network == Network::None && !g.from_disk && now - c.updated_utc <= STALE_SECS
        })
    }

    /// Whether the phone is joined to a camera's Wi-Fi now (fresh posted
    /// conditions only: a stale post does not hold work back for ever).
    pub fn camera_link(&self) -> bool {
        let g = self.lock();
        Self::effective(&g, self.now()).camera_link
    }

    /// Whether this device has ever had conditions to go by (posted, read
    /// here or saved): without them no network rule is enforced.
    pub fn known(&self) -> bool {
        self.lock().posted.is_some()
    }

    /// New conditions from the device's provider.
    pub fn post(&self, mut c: DeviceConditions) -> Posted {
        let now = self.now();
        if c.updated_utc <= 0 || c.updated_utc > now + 60 {
            c.updated_utc = now;
        }
        let mut g = self.lock();
        let probes = [
            (WorkClass::Upload, FolderNetwork::WifiOnly),
            (WorkClass::Download, FolderNetwork::WifiOnly),
            (WorkClass::Upkeep, FolderNetwork::Any),
            (WorkClass::Check, FolderNetwork::Any),
            (WorkClass::P2p, FolderNetwork::Any),
            (WorkClass::Metadata, FolderNetwork::Any),
        ];
        let before: Vec<bool> = probes
            .iter()
            .map(|(k, r)| Self::decide_in(&g, now, *k, r, None).is_go())
            .collect();
        let changed_network = g.posted.as_ref().is_none_or(|p| {
            p.network != c.network
                || p.metered != c.metered
                || p.ssid != c.ssid
                || p.camera_link != c.camera_link
        });
        if changed_network {
            // "Do it now" was for the network it was asked on.
            g.forced_until = 0;
        }
        // Another Wi-Fi (or none, or a hotspot) may let a folder's blocks go
        // that the fixed probes below cannot see (a folder's own list of
        // names): look at once, whichever folder it is.
        let moved =
            g.posted.as_ref().is_some_and(|p| {
                p.network != c.network || p.metered != c.metered || p.ssid != c.ssid
            }) && c.network != Network::None
                && !c.camera_link;
        let worth_saving = g.from_disk
            || g.posted.as_ref().is_none_or(|p| {
                let mut a = p.clone();
                a.updated_utc = 0;
                let mut b = c.clone();
                b.updated_utc = 0;
                a != b || now - p.updated_utc > STALE_SECS / 2
            });
        g.posted = Some(c);
        g.from_disk = false;
        if worth_saving {
            Self::save(&g);
        }
        let freed = probes
            .iter()
            .zip(&before)
            .any(|((k, r), was)| !was && Self::decide_in(&g, now, *k, r, None).is_go());
        if freed || moved {
            self.round_due
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Posted { freed }
    }

    /// Forget the posted conditions (the provider was turned off).
    pub fn clear(&self) {
        let mut g = self.lock();
        g.posted = None;
        g.from_disk = false;
        Self::save(&g);
    }

    /// "Do it now": everything goes for `secs`, or until the network changes.
    pub fn force_for(&self, secs: i64) {
        let mut g = self.lock();
        g.forced_until = self.now() + secs;
        self.round_due
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether conditions changed so that waiting work may go (taken once).
    pub fn take_round_due(&self) -> bool {
        self.round_due
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether a durability policy is not met (the upkeep escape).
    pub fn set_at_risk(&self, at_risk: bool) {
        self.lock().at_risk = at_risk;
    }

    /// Uploads of `folder` were held (`true`) or went (`false`); the time
    /// held counts for the escape after a day.
    pub fn note_upload_held(&self, folder: &str, held: bool) {
        let mut g = self.lock();
        let changed = if held {
            if g.held_since.contains_key(folder) {
                false
            } else {
                g.held_since.insert(folder.to_string(), self.now());
                true
            }
        } else {
            g.held_since.remove(folder).is_some()
        };
        if changed {
            Self::save(&g);
        }
    }

    /// How long a sync waits between rounds: on a phone on battery at least
    /// [`BATTERY_INTERVAL_SECS`], otherwise `base`.
    pub fn sync_interval(&self, base: u64) -> u64 {
        let g = self.lock();
        let now = self.now();
        if !g.mobile || g.posted.is_none() || g.forced_until > now {
            return base;
        }
        if Self::effective(&g, now).charging {
            base
        } else {
            base.max(BATTERY_INTERVAL_SECS)
        }
    }

    pub fn view(&self) -> View {
        let g = self.lock();
        let now = self.now();
        let stale = g
            .posted
            .as_ref()
            .is_some_and(|c| g.from_disk || now - c.updated_utc > STALE_SECS);
        View {
            mobile: g.mobile,
            conditions: g.posted.clone(),
            stale,
            forced_until_utc: (g.forced_until > now).then_some(g.forced_until),
        }
    }
}

/// A typed error: blocks of a folder are not fetched now because of the
/// device's conditions. The pull keeps the file for later, exactly as for
/// a storage out of reach.
#[derive(Debug, Clone, Copy)]
pub struct Held(pub Reason);

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.describe())
    }
}

impl std::error::Error for Held {}

/// The reason, when `e` is (or wraps) a [`Held`].
pub fn held_reason(e: &anyhow::Error) -> Option<Reason> {
    e.chain()
        .find_map(|c| c.downcast_ref::<Held>())
        .map(|h| h.0)
}

/// The conditions of a Linux computer: the power supplies in
/// `/sys/class/power_supply` and NetworkManager's metered flag. `None` with
/// `VARSTO_CONDITIONS=off` or when nothing could be read.
#[cfg(target_os = "linux")]
pub fn probe_linux() -> Option<DeviceConditions> {
    if std::env::var("VARSTO_CONDITIONS").is_ok_and(|v| v == "off") {
        return None;
    }
    let (charging, battery_pct) = linux_power(Path::new("/sys/class/power_supply"));
    // NetworkManager is asked at most once a minute.
    static NET: Mutex<Option<(std::time::Instant, LinuxNet)>> = Mutex::new(None);
    let (network, metered, ssid) = {
        let mut cached = NET.lock().unwrap_or_else(|e| e.into_inner());
        match *cached {
            Some((at, ref v)) if at.elapsed() < std::time::Duration::from_secs(60) => v.clone(),
            _ => {
                let v = linux_network().unwrap_or((Network::Unknown, false, None));
                *cached = Some((std::time::Instant::now(), v.clone()));
                v
            }
        }
    };
    Some(DeviceConditions {
        network,
        metered,
        ssid,
        charging,
        battery_pct,
        updated_utc: crate::util::now_utc(),
        ..Default::default()
    })
}

/// Power from a `power_supply` directory: on mains (or no battery at all),
/// and the battery's charge.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_power(dir: &Path) -> (bool, Option<u8>) {
    let read = |p: PathBuf| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let mut mains_online = false;
    let mut batteries = Vec::new();
    let mut battery_charging = false;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            match read(p.join("type")).as_str() {
                "Mains" | "USB" => {
                    if read(p.join("online")) == "1" {
                        mains_online = true;
                    }
                }
                "Battery" => {
                    // A peripheral's battery (a mouse) is not the computer's.
                    if read(p.join("scope")) == "Device" {
                        continue;
                    }
                    if let Ok(n) = read(p.join("capacity")).parse::<u8>() {
                        batteries.push(n.min(100));
                    }
                    let status = read(p.join("status"));
                    if matches!(status.as_str(), "Charging" | "Full" | "Not charging") {
                        battery_charging = true;
                    }
                }
                _ => {}
            }
        }
    }
    if batteries.is_empty() {
        return (true, None);
    }
    let pct = batteries.iter().copied().min();
    (mains_online || battery_charging, pct)
}

/// `nmcli` with `args`, given at most three seconds: its standard output
/// when it succeeded.
#[cfg(target_os = "linux")]
fn nmcli(args: &[&str]) -> Option<String> {
    use std::io::Read;
    let mut child = std::process::Command::new("nmcli")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut out = String::new();
    child.stdout.take()?.read_to_string(&mut out).ok()?;
    status.success().then_some(out)
}

/// The kind of the connected network, whether it charges by use, and the
/// name of the connected Wi-Fi.
#[cfg(target_os = "linux")]
type LinuxNet = (Network, bool, Option<String>);

/// NetworkManager: the kind of the first connected device, whether it
/// is metered (`yes`, `yes (guessed)`) and the Wi-Fi's name.
#[cfg(target_os = "linux")]
fn linux_network() -> Option<LinuxNet> {
    let text = nmcli(&["-t", "-f", "DEVICE,TYPE,STATE", "device"])?;
    let (dev, kind) = text.lines().find_map(|l| {
        let mut p = l.split(':');
        let (d, t, s) = (p.next()?, p.next()?, p.next()?);
        (s == "connected" && matches!(t, "ethernet" | "wifi" | "gsm" | "cdma" | "bluetooth"))
            .then(|| (d.to_string(), t.to_string()))
    })?;
    let network = match kind.as_str() {
        "ethernet" => Network::Ethernet,
        "wifi" => Network::Wifi,
        "gsm" | "cdma" => Network::Cellular,
        _ => Network::Unknown,
    };
    let metered = nmcli(&["-t", "-g", "GENERAL.METERED", "device", "show", &dev])?
        .trim()
        .starts_with("yes");
    let ssid = (network == Network::Wifi)
        .then(|| {
            nmcli(&[
                "-t",
                "-f",
                "ACTIVE,SSID",
                "device",
                "wifi",
                "list",
                "ifname",
                &dev,
            ])
            .and_then(|t| active_ssid(&t))
        })
        .flatten();
    Some((network, metered, ssid))
}

/// The name of the network in use from `nmcli -t -f ACTIVE,SSID device wifi
/// list` (`yes:<name>`; a colon in a name is written `\:`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn active_ssid(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix("yes:")?;
        let mut name = String::new();
        let mut it = rest.chars();
        while let Some(c) = it.next() {
            match c {
                '\\' => name.push(it.next()?),
                c => name.push(c),
            }
        }
        (!name.is_empty()).then_some(name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::{Go, Wait};
    use WorkClass::*;

    fn phone(network: Network, metered: bool, charging: bool, pct: u8) -> DeviceConditions {
        DeviceConditions {
            network,
            metered,
            charging,
            battery_pct: Some(pct),
            ..Default::default()
        }
    }

    const PHONE: Facts = Facts {
        mobile: true,
        held_for: None,
        at_risk: false,
    };
    const DESK: Facts = Facts {
        mobile: false,
        held_for: None,
        at_risk: false,
    };

    #[test]
    fn the_decision_table() {
        let wifi = FolderNetwork::WifiOnly;
        let any = FolderNetwork::Any;
        let home = FolderNetwork::only(false, vec!["home".into()]);
        let cell = phone(Network::Cellular, true, false, 80);
        let wlan = phone(Network::Wifi, false, false, 80);
        let wlan_charging = phone(Network::Wifi, false, true, 80);
        let hotspot = phone(Network::Wifi, true, true, 80);
        let low = phone(Network::Wifi, false, false, 10);
        let mid = phone(Network::Wifi, false, false, 20);
        let mut saver = wlan.clone();
        saver.power_save = true;
        let mut hot = wlan_charging.clone();
        hot.thermal = Some(Thermal::Severe);
        let mut roaming = cell.clone();
        roaming.roaming = true;
        let mut home_wifi = wlan.clone();
        home_wifi.ssid = Some("home".into());
        let rows: Vec<(
            &str,
            &DeviceConditions,
            WorkClass,
            &FolderNetwork,
            Facts,
            Decision,
        )> = vec![
            ("interactive always", &hot, Interactive, &wifi, PHONE, Go),
            ("metadata on mobile data", &cell, Metadata, &wifi, PHONE, Go),
            (
                "upload wifi-only on mobile data",
                &cell,
                Upload,
                &wifi,
                PHONE,
                Wait(Reason::Wifi),
            ),
            (
                "download wifi-only on mobile data",
                &cell,
                Download,
                &wifi,
                PHONE,
                Wait(Reason::Wifi),
            ),
            ("upload any on mobile data", &cell, Upload, &any, PHONE, Go),
            (
                "upload wifi-only on wifi, battery",
                &wlan,
                Upload,
                &wifi,
                PHONE,
                Go,
            ),
            (
                "metered wifi is mobile data",
                &hotspot,
                Upload,
                &wifi,
                PHONE,
                Wait(Reason::Wifi),
            ),
            (
                "roaming: interactive only",
                &roaming,
                Metadata,
                &any,
                PHONE,
                Wait(Reason::Wifi),
            ),
            (
                "battery under 15",
                &low,
                Download,
                &any,
                PHONE,
                Wait(Reason::Battery),
            ),
            ("records under 15", &low, Metadata, &any, PHONE, Go),
            ("records in power save", &saver, Metadata, &any, PHONE, Go),
            (
                "power save",
                &saver,
                Download,
                &any,
                PHONE,
                Wait(Reason::Battery),
            ),
            ("too hot", &hot, Metadata, &any, PHONE, Wait(Reason::Hot)),
            (
                "upload under 30 on battery",
                &mid,
                Upload,
                &wifi,
                PHONE,
                Wait(Reason::Battery),
            ),
            (
                "download under 30 on battery",
                &mid,
                Download,
                &wifi,
                PHONE,
                Go,
            ),
            (
                "upkeep on battery",
                &wlan,
                Upkeep,
                &any,
                PHONE,
                Wait(Reason::Charger),
            ),
            (
                "upkeep on mobile data",
                &cell,
                Upkeep,
                &any,
                PHONE,
                Wait(Reason::Wifi),
            ),
            (
                "upkeep on a hotspot while charging",
                &hotspot,
                Upkeep,
                &any,
                PHONE,
                Wait(Reason::Wifi),
            ),
            (
                "upkeep charging on wifi",
                &wlan_charging,
                Upkeep,
                &any,
                PHONE,
                Go,
            ),
            (
                "p2p on mobile data",
                &cell,
                P2p,
                &any,
                PHONE,
                Wait(Reason::Wifi),
            ),
            ("p2p on wifi", &wlan, P2p, &any, PHONE, Go),
            (
                "ssid rule elsewhere",
                &wlan,
                Upload,
                &home,
                PHONE,
                Wait(Reason::Ssid),
            ),
            ("ssid rule at home", &home_wifi, Upload, &home, PHONE, Go),
            ("desktop on mobile data, any", &cell, Upload, &any, DESK, Go),
            ("desktop: no floors", &low, Download, &any, DESK, Go),
            (
                "laptop on battery: checks wait",
                &wlan,
                Check,
                &any,
                DESK,
                Wait(Reason::Charger),
            ),
            (
                "laptop on battery: backups go",
                &wlan,
                Upkeep,
                &any,
                DESK,
                Go,
            ),
            (
                "laptop on battery: uploads go",
                &wlan,
                Upload,
                &any,
                DESK,
                Go,
            ),
            ("laptop on battery: p2p goes", &cell, P2p, &any, DESK, Go),
        ];
        for (name, c, class, rule, facts, want) in rows {
            assert_eq!(decide(c, class, rule, &facts), want, "{name}");
        }
    }

    #[test]
    fn the_escapes() {
        let mid = phone(Network::Wifi, false, false, 20);
        let mut saver = phone(Network::Wifi, false, false, 90);
        saver.power_save = true;
        let cell = phone(Network::Cellular, true, false, 90);
        let day = Facts {
            held_for: Some(UPLOAD_ESCAPE_SECS),
            ..PHONE
        };
        let hour = Facts {
            held_for: Some(3600),
            ..PHONE
        };
        let w = FolderNetwork::WifiOnly;
        assert_eq!(decide(&mid, Upload, &w, &hour), Wait(Reason::Battery));
        assert_eq!(decide(&mid, Upload, &w, &day), Go);
        assert_eq!(decide(&saver, Upload, &w, &day), Go);
        // A day held never overrides the folder's network rule.
        assert_eq!(decide(&cell, Upload, &w, &day), Wait(Reason::Wifi));
        // Nor does it help downloads.
        assert_eq!(decide(&saver, Download, &w, &day), Wait(Reason::Battery));
        // Upkeep of a folder at risk on a well charged battery.
        let at_risk = Facts {
            at_risk: true,
            ..PHONE
        };
        let full = phone(Network::Wifi, false, false, 60);
        let half = phone(Network::Wifi, false, false, 40);
        let any = FolderNetwork::Any;
        assert_eq!(decide(&full, Check, &any, &at_risk), Go);
        assert_eq!(decide(&full, Upkeep, &any, &at_risk), Wait(Reason::Charger));
        assert_eq!(decide(&half, Check, &any, &at_risk), Wait(Reason::Charger));
        assert_eq!(decide(&cell, Check, &any, &at_risk), Wait(Reason::Wifi));
    }

    #[test]
    fn nothing_posted_is_as_before_and_stale_is_worst_on_a_phone() {
        let w = FolderNetwork::WifiOnly;
        // Nothing posted: every class goes, on a phone too (iOS has no
        // provider yet).
        for mobile in [false, true] {
            let c = Conditions::new(mobile);
            for class in [Metadata, Upload, Download, Upkeep, P2p] {
                assert_eq!(c.decide(class, &w, None), Go, "{class:?} mobile {mobile}");
            }
            assert_eq!(c.sync_interval(300), 300);
        }
        // Stale on a phone: mobile data, on battery.
        let c = Conditions::new(true);
        let mut old = phone(Network::Wifi, false, true, 90);
        old.updated_utc = crate::util::now_utc() - STALE_SECS - 10;
        c.post(old.clone());
        assert_eq!(c.decide(Upload, &w, None), Wait(Reason::Wifi));
        assert_eq!(c.decide(Metadata, &w, None), Go);
        assert!(c.view().stale);
        // Stale on a computer: as before.
        let d = Conditions::new(false);
        d.post(old);
        assert_eq!(d.decide(Upkeep, &w, None), Go);
    }

    #[test]
    fn a_post_that_frees_work_asks_for_a_round_and_do_it_now_goes() {
        let c = Conditions::new(true);
        let w = FolderNetwork::WifiOnly;
        c.post(phone(Network::Cellular, true, false, 80));
        let _ = c.take_round_due();
        assert_eq!(c.decide(Upload, &w, None), Wait(Reason::Wifi));
        assert_eq!(c.sync_interval(300), BATTERY_INTERVAL_SECS);
        c.force_for(3600);
        assert!(c.take_round_due());
        assert_eq!(c.decide(Upload, &w, None), Go);
        assert_eq!(c.decide(Upkeep, &w, None), Go);
        // Another network ends "Do it now".
        let posted = c.post(phone(Network::Wifi, false, true, 80));
        assert!(!posted.freed, "everything was forced already");
        c.post(phone(Network::Cellular, true, false, 80));
        assert_eq!(c.decide(Upload, &w, None), Wait(Reason::Wifi));
        let _ = c.take_round_due();
        let posted = c.post(phone(Network::Wifi, false, true, 80));
        assert!(posted.freed);
        assert!(c.take_round_due());
        assert_eq!(c.sync_interval(300), 300);
    }

    #[test]
    fn saved_conditions_count_as_stale_until_a_fresh_post() {
        let tmp = tempfile::tempdir().unwrap();
        let w = FolderNetwork::WifiOnly;
        let a = Conditions::new(true);
        a.attach(tmp.path(), true);
        a.post(phone(Network::Wifi, false, true, 90));
        a.note_upload_held("f1", true);
        let b = Conditions::default();
        b.attach(tmp.path(), true);
        assert!(b.view().stale);
        assert_eq!(b.decide(Download, &w, None), Wait(Reason::Wifi));
        assert!(b.lock().held_since.contains_key("f1"));
        b.post(phone(Network::Wifi, false, true, 90));
        assert_eq!(b.decide(Download, &w, None), Go);
    }

    #[test]
    fn folder_rules_parse_and_print() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for (s, want, canonical) in [
            ("any", FolderNetwork::Any, "any"),
            ("wifi", FolderNetwork::WifiOnly, "wifi"),
            (
                "ssid:HomeNet, Cabin",
                FolderNetwork::only(false, names(&["HomeNet", "Cabin"])),
                "ssid:HomeNet,Cabin",
            ),
            (
                "wifi;only=HomeNet",
                FolderNetwork::only(false, names(&["HomeNet"])),
                "ssid:HomeNet",
            ),
            (
                "any;only=HomeNet,Cabin",
                FolderNetwork::only(true, names(&["HomeNet", "Cabin"])),
                "any;only=HomeNet,Cabin",
            ),
            (
                "wifi;except=Hotel",
                FolderNetwork::except(false, names(&["Hotel"])),
                "wifi;except=Hotel",
            ),
            (
                "any;except=Hotel WiFi,Cafe",
                FolderNetwork::except(true, names(&["Hotel WiFi", "Cafe"])),
                "any;except=Hotel WiFi,Cafe",
            ),
            (
                "any;except=Net\\, the one,A\\;B",
                FolderNetwork::except(true, names(&["Net, the one", "A;B"])),
                "any;except=Net\\, the one,A\\;B",
            ),
        ] {
            let r = FolderNetwork::parse(s).unwrap();
            assert_eq!(r, want, "{s}");
            assert_eq!(r.setting(), canonical, "{s}");
            assert_eq!(FolderNetwork::parse(&r.setting()).unwrap(), want, "{s}");
            // The JSON a folder's mount keeps.
            let json = serde_json::to_string(&r).unwrap();
            assert_eq!(serde_json::from_str::<FolderNetwork>(&json).unwrap(), want);
        }
        assert!(FolderNetwork::parse("ssid:").is_err());
        assert!(FolderNetwork::parse("any;only=").is_err());
        assert!(FolderNetwork::parse("any;except= , ").is_err());
        assert!(FolderNetwork::parse("cellular").is_err());
        assert!(FolderNetwork::parse("mobile;only=x").is_err());
        assert!(FolderNetwork::parse("any;sometimes=x").is_err());
        assert_eq!(
            FolderNetwork::parse_setting("ssid:HomeNet").unwrap(),
            FolderNetwork::only(false, names(&["HomeNet"]))
        );
        // Repeats and empty names are dropped; an empty list is any Wi-Fi.
        assert_eq!(
            FolderNetwork::only(true, names(&["A", "", "A", "B"])).wifi,
            WifiNames::Only(names(&["A", "B"]))
        );
        assert_eq!(FolderNetwork::only(false, vec![]), FolderNetwork::WifiOnly);
        // Parts, as the API and the interface carry them.
        assert_eq!(
            FolderNetwork::from_parts(false, "except", names(&["Hotel"])).unwrap(),
            FolderNetwork::except(false, names(&["Hotel"]))
        );
        assert_eq!(
            FolderNetwork::from_parts(true, "any", names(&["ignored"])).unwrap(),
            FolderNetwork::Any
        );
        assert!(FolderNetwork::from_parts(true, "only", vec![]).is_err());
        assert!(FolderNetwork::from_parts(true, "except", vec![]).is_err());
        assert!(FolderNetwork::from_parts(true, "some", names(&["x"])).is_err());
        let r = FolderNetwork::only(true, names(&["HomeNet"]));
        assert_eq!(r.parts(), ("only", &names(&["HomeNet"])[..]));
        assert!(!r.clone().with_mobile(false).mobile);
        // What an older version stored still reads.
        for (json, want) in [
            ("\"any\"", FolderNetwork::Any),
            ("\"wifi-only\"", FolderNetwork::WifiOnly),
            (
                "{\"ssids\":[\"HomeNet\"]}",
                FolderNetwork::only(false, names(&["HomeNet"])),
            ),
        ] {
            assert_eq!(serde_json::from_str::<FolderNetwork>(json).unwrap(), want);
        }
        assert_eq!(
            FolderNetwork::except(true, names(&["Hotel"])).describe(),
            "any network except Wi-Fi Hotel"
        );
    }

    /// A phone with both radios up, whichever one it uses: the rule is
    /// judged by the transport reported (the one the service is bound to).
    #[test]
    fn mobile_toggle_and_wifi_names_across_the_matrix() {
        let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let on = |net: Network, metered: bool, ssid: Option<&str>| {
            let mut c = phone(net, metered, true, 80);
            c.ssid = ssid.map(|s| s.to_string());
            c
        };
        let cell = on(Network::Cellular, true, None);
        let home = on(Network::Wifi, false, Some("HomeNet"));
        let cafe = on(Network::Wifi, false, Some("Cafe"));
        let nameless = on(Network::Wifi, false, None);
        let hotspot = on(Network::Wifi, true, Some("HomeNet"));
        let eth = on(Network::Ethernet, false, None);
        let none = on(Network::None, false, None);
        let any_mobile = FolderNetwork::Any;
        let wifi_only = FolderNetwork::WifiOnly;
        let only_home = FolderNetwork::only(false, n(&["HomeNet"]));
        let only_home_or_mobile = FolderNetwork::only(true, n(&["HomeNet"]));
        let not_cafe = FolderNetwork::except(false, n(&["Cafe"]));
        let not_cafe_mobile = FolderNetwork::except(true, n(&["Cafe"]));
        let rows: Vec<(&str, &DeviceConditions, &FolderNetwork, Decision)> = vec![
            ("any on mobile data", &cell, &any_mobile, Go),
            (
                "wifi-only on mobile data",
                &cell,
                &wifi_only,
                Wait(Reason::Wifi),
            ),
            ("wifi-only on wifi", &cafe, &wifi_only, Go),
            ("any on metered wifi", &hotspot, &any_mobile, Go),
            (
                "wifi-only on metered wifi",
                &hotspot,
                &wifi_only,
                Wait(Reason::Wifi),
            ),
            ("allow-list on its network", &home, &only_home, Go),
            (
                "allow-list elsewhere",
                &cafe,
                &only_home,
                Wait(Reason::Ssid),
            ),
            (
                "allow-list, name unknown",
                &nameless,
                &only_home,
                Wait(Reason::Ssid),
            ),
            (
                "allow-list on mobile data, mobile off",
                &cell,
                &only_home,
                Wait(Reason::Wifi),
            ),
            (
                "allow-list on ethernet",
                &eth,
                &only_home,
                Wait(Reason::Ssid),
            ),
            (
                "allow-list on metered listed wifi, mobile off",
                &hotspot,
                &only_home,
                Wait(Reason::Wifi),
            ),
            (
                "allow-list or mobile: mobile",
                &cell,
                &only_home_or_mobile,
                Go,
            ),
            (
                "allow-list or mobile: listed wifi",
                &home,
                &only_home_or_mobile,
                Go,
            ),
            (
                "allow-list or mobile: other wifi",
                &cafe,
                &only_home_or_mobile,
                Wait(Reason::Ssid),
            ),
            (
                "allow-list or mobile: metered listed wifi",
                &hotspot,
                &only_home_or_mobile,
                Go,
            ),
            (
                "deny-list on a left-out network",
                &cafe,
                &not_cafe,
                Wait(Reason::Ssid),
            ),
            ("deny-list on another network", &home, &not_cafe, Go),
            (
                "deny-list, name unknown",
                &nameless,
                &not_cafe,
                Wait(Reason::Ssid),
            ),
            (
                "deny-list on mobile data, mobile off",
                &cell,
                &not_cafe,
                Wait(Reason::Wifi),
            ),
            (
                "deny-list on mobile data, mobile on",
                &cell,
                &not_cafe_mobile,
                Go,
            ),
            ("deny-list on ethernet", &eth, &not_cafe, Go),
            (
                "deny-list on a left-out network, mobile on",
                &cafe,
                &not_cafe_mobile,
                Wait(Reason::Ssid),
            ),
            (
                "deny-list on metered wifi, mobile off",
                &hotspot,
                &not_cafe,
                Wait(Reason::Wifi),
            ),
        ];
        for (what, c, rule, want) in rows {
            for class in [Upload, Download] {
                assert_eq!(decide(c, class, rule, &PHONE), want, "{what} ({class:?})");
            }
            // Records go on any network.
            assert_eq!(decide(c, Metadata, rule, &PHONE), Go, "{what}: records");
        }
        // No network at all: an allow-list waits, nothing else is to be had.
        assert_eq!(
            decide(&none, Upload, &only_home, &PHONE),
            Wait(Reason::Ssid)
        );
        // A computer follows the same rules.
        assert_eq!(
            decide(&cafe, Download, &not_cafe, &DESK),
            Wait(Reason::Ssid)
        );
        assert_eq!(decide(&home, Download, &only_home, &DESK), Go);
    }

    #[test]
    fn a_rule_edit_replaces_parts_of_the_rule_in_force() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let cur = FolderNetwork::except(false, names(&["Hotel"]));
        let edit =
            |network: Option<&str>, mobile, wifi: Option<&str>, ssids: Option<&[&str]>| RuleEdit {
                network: network.map(String::from),
                mobile,
                wifi: wifi.map(String::from),
                ssids: ssids.map(names),
            };
        // Text: the whole rule, or the default.
        assert_eq!(
            edit(Some("any"), None, None, None).apply(&cur).unwrap(),
            Some(FolderNetwork::Any)
        );
        assert_eq!(
            edit(Some("default"), None, None, None).apply(&cur).unwrap(),
            None
        );
        assert!(edit(Some("any"), Some(true), None, None)
            .apply(&cur)
            .is_err());
        assert!(edit(None, None, None, None).apply(&cur).is_err());
        // Parts: only what is given changes.
        assert_eq!(
            edit(None, Some(true), None, None).apply(&cur).unwrap(),
            Some(FolderNetwork::except(true, names(&["Hotel"])))
        );
        assert_eq!(
            edit(None, None, Some("only"), Some(&["HomeNet"]))
                .apply(&cur)
                .unwrap(),
            Some(FolderNetwork::only(false, names(&["HomeNet"])))
        );
        assert_eq!(
            edit(None, Some(true), Some("any"), None)
                .apply(&cur)
                .unwrap(),
            Some(FolderNetwork::Any)
        );
        assert!(edit(None, None, None, Some(&["HomeNet"]))
            .apply(&cur)
            .is_err());
        assert!(edit(None, None, Some("only"), None).apply(&cur).is_err());
    }

    #[test]
    fn checks_and_upkeep_wait_on_a_metered_network() {
        let mut metered_wifi = phone(Network::Wifi, true, true, 90);
        metered_wifi.ssid = Some("HomeNet".into());
        let wifi = phone(Network::Wifi, false, true, 90);
        let cell = phone(Network::Cellular, true, true, 90);
        let at_risk = Facts {
            at_risk: true,
            ..PHONE
        };
        let any = FolderNetwork::Any;
        for class in [Check, Upkeep] {
            // A hotspot or a metered Wi-Fi counts as mobile data: on a phone ...
            assert_eq!(
                decide(&metered_wifi, class, &any, &PHONE),
                Wait(Reason::Wifi),
                "{class:?}"
            );
            // ... and on a computer.
            assert_eq!(
                decide(&metered_wifi, class, &any, &DESK),
                Wait(Reason::Wifi),
                "{class:?}"
            );
            assert_eq!(
                decide(&cell, class, &any, &DESK),
                Wait(Reason::Wifi),
                "{class:?}"
            );
            assert_eq!(decide(&wifi, class, &any, &DESK), Go, "{class:?}");
            assert_eq!(decide(&wifi, class, &any, &PHONE), Go, "{class:?}");
        }
        // At risk on a well charged battery: checks still never use a metered network.
        let mut unplugged = metered_wifi.clone();
        unplugged.charging = false;
        assert_eq!(
            decide(&unplugged, Check, &any, &at_risk),
            Wait(Reason::Wifi)
        );
        // The existing escape: on unmetered Wi-Fi, at risk, battery >= 50 %.
        let mut battery = wifi.clone();
        battery.charging = false;
        assert_eq!(decide(&battery, Check, &any, &at_risk), Go);
        assert_eq!(decide(&battery, Check, &any, &PHONE), Wait(Reason::Charger));
        assert_eq!(
            decide(&battery, Upkeep, &any, &at_risk),
            Wait(Reason::Charger)
        );
        battery.battery_pct = Some(49);
        assert_eq!(
            decide(&battery, Check, &any, &at_risk),
            Wait(Reason::Charger)
        );
        // The laptop on battery: only checks wait for the charger.
        assert_eq!(decide(&battery, Upkeep, &any, &DESK), Go);
        assert_eq!(decide(&battery, Check, &any, &DESK), Wait(Reason::Charger));
        // Records and the person's own request still go.
        assert_eq!(decide(&metered_wifi, Metadata, &any, &DESK), Go);
        assert_eq!(decide(&metered_wifi, Interactive, &any, &DESK), Go);
    }

    #[test]
    fn a_change_of_wifi_asks_for_a_round_whatever_the_rules() {
        let c = Conditions::new(true);
        let at = |ssid: &str| {
            let mut x = phone(Network::Wifi, false, true, 90);
            x.ssid = Some(ssid.into());
            c.post(x)
        };
        let _ = at("Cafe"); // the first post
        let _ = c.take_round_due();
        // The same network again: nothing new.
        let _ = at("Cafe");
        assert!(!c.take_round_due());
        // Another network may be one a folder allows.
        let _ = at("HomeNet");
        assert!(c.take_round_due());
        // Leaving every network is not a reason to look.
        c.post(phone(Network::None, false, true, 90));
        assert!(!c.take_round_due());
    }

    #[test]
    fn a_gate_stops_checks_when_the_conditions_stop_allowing_them() {
        let c = Arc::new(Conditions::new(true));
        c.post(phone(Network::Wifi, false, true, 90));
        // No gate: never a stop.
        assert_eq!(check_stop_reason(), None);
        {
            let _gate = c.gate_checks();
            assert_eq!(check_stop_reason(), None, "on the charger and Wi-Fi");
            // The charger is unplugged.
            c.post(phone(Network::Wifi, false, false, 90));
            assert_eq!(check_stop_reason(), Some(Reason::Charger));
            // Plugged in again, but on a metered network.
            c.post(phone(Network::Wifi, true, true, 90));
            assert_eq!(check_stop_reason(), Some(Reason::Wifi));
            // Left Wi-Fi for mobile data.
            c.post(phone(Network::Cellular, true, true, 90));
            assert_eq!(check_stop_reason(), Some(Reason::Wifi));
            // Well charged and at risk: the existing escape keeps them going.
            c.set_at_risk(true);
            c.post(phone(Network::Wifi, false, false, 90));
            assert_eq!(check_stop_reason(), None);
            // "Do it now" lets them go too.
            c.set_at_risk(false);
            assert_eq!(check_stop_reason(), Some(Reason::Charger));
            c.force_for(600);
            assert_eq!(check_stop_reason(), None);
        }
        // The gate goes with its guard, and is this thread's own.
        c.post(phone(Network::Cellular, true, false, 90));
        assert_eq!(check_stop_reason(), None);
        let _gate = c.gate_checks();
        let other = std::thread::spawn(check_stop_reason).join().unwrap();
        assert_eq!(other, None);
    }

    /// What the phone posts when Wi-Fi and mobile data are both up and it
    /// pinned the service to the Wi-Fi: the conditions describe that
    /// network, not the one Android would route over, and carry its handle.
    #[test]
    fn a_pinned_wifi_is_what_the_conditions_say() {
        let body = r#"{"network":"wifi","metered":false,"ssid":"HomeNet","net_handle":123456789012,"charging":true}"#;
        let c: DeviceConditions = serde_json::from_str(body).unwrap();
        assert_eq!(c.net_handle, Some(123_456_789_012));
        assert_eq!(c.ssid.as_deref(), Some("HomeNet"));
        let back: DeviceConditions =
            serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        // Mobile data allowed or not, the folder is judged by the Wi-Fi.
        for rule in [FolderNetwork::Any, FolderNetwork::WifiOnly] {
            assert_eq!(decide(&c, Upload, &rule, &PHONE), Go);
        }
        // Not pinned (an older app, no validated Wi-Fi): no handle, and the
        // default network is what counts.
        let plain: DeviceConditions =
            serde_json::from_str(r#"{"network":"cellular","metered":true}"#).unwrap();
        assert_eq!(plain.net_handle, None);
        assert_eq!(
            decide(&plain, Upload, &FolderNetwork::WifiOnly, &PHONE),
            Wait(Reason::Wifi)
        );
        assert!(!serde_json::to_string(&plain)
            .unwrap()
            .contains("net_handle"));
    }

    #[test]
    fn the_connected_wifi_is_read_from_nmcli() {
        assert_eq!(
            active_ssid("no:Cafe\nyes:HomeNet\nno:Hotel").as_deref(),
            Some("HomeNet")
        );
        assert_eq!(active_ssid("yes:Net\\: 5G\n").as_deref(), Some("Net: 5G"));
        assert_eq!(active_ssid("no:Cafe\n"), None);
        assert_eq!(active_ssid("yes:\n"), None);
    }

    #[test]
    fn linux_power_supplies() {
        let tmp = tempfile::tempdir().unwrap();
        let mk = |name: &str, files: &[(&str, &str)]| {
            let d = tmp.path().join(name);
            std::fs::create_dir_all(&d).unwrap();
            for (f, v) in files {
                std::fs::write(d.join(f), format!("{v}\n")).unwrap();
            }
        };
        // No battery: a desktop on mains.
        assert_eq!(linux_power(tmp.path()), (true, None));
        mk(
            "BAT0",
            &[
                ("type", "Battery"),
                ("capacity", "57"),
                ("status", "Discharging"),
            ],
        );
        mk("AC", &[("type", "Mains"), ("online", "0")]);
        mk(
            "hid-mouse",
            &[("type", "Battery"), ("scope", "Device"), ("capacity", "5")],
        );
        assert_eq!(linux_power(tmp.path()), (false, Some(57)));
        mk("AC", &[("type", "Mains"), ("online", "1")]);
        assert_eq!(linux_power(tmp.path()), (true, Some(57)));
    }
}
