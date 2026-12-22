// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto tray`: the desktop app shell for Linux and Windows. It starts and
//! supervises the background service as a child process, shows a status icon
//! in the system tray with a menu (open, sync now, pause, update, quit), and
//! restarts the service after a self-update (exit code 75). On macOS the same
//! role is played by the native menu-bar app (see `apps/macos`).

use crate::service::{self, ServiceFile};
use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use varsto_core::service_lock;

/// Menu and status texts in the interface language the user picked in the
/// web UI (`<home>/ui-language`): English is the key; Finnish, Swedish,
/// Danish, German, Spanish and Russian are the entries. `{}` marks where [`fill`]
/// puts a value. French is not an interface language.
const TR: &[(&str, &[(&str, &str)])] = &[
    (
        "Not set up yet: open Varsto",
        &[
            ("fi", "Ei vielä otettu käyttöön: avaa Varsto"),
            ("sv", "Inte konfigurerat ännu: öppna Varsto"),
            ("da", "Ikke sat op endnu: åbn Varsto"),
            ("de", "Noch nicht eingerichtet: Varsto öffnen"),
            ("es", "Aún no está configurado: abre Varsto"),
            ("ru", "Ещё не настроено: откройте Varsto"),
        ],
    ),
    (
        "Older vault: this version cannot open it; open Varsto",
        &[
            (
                "fi",
                "Vanhempi holvi: tämä versio ei voi avata sitä; avaa Varsto",
            ),
            (
                "sv",
                "Äldre valv: den här versionen kan inte öppna det; öppna Varsto",
            ),
            (
                "da",
                "Ældre boks: denne version kan ikke åbne den; åbn Varsto",
            ),
            (
                "de",
                "Älterer Tresor: diese Version kann ihn nicht öffnen; Varsto öffnen",
            ),
            (
                "es",
                "Bóveda antigua: esta versión no puede abrirla; abre Varsto",
            ),
            (
                "ru",
                "Старый сейф: эта версия не может его открыть; откройте Varsto",
            ),
        ],
    ),
    (
        "Locked: open Varsto to unlock",
        &[
            ("fi", "Lukittu: avaa Varsto ja avaa lukitus"),
            ("sv", "Låst: öppna Varsto för att låsa upp"),
            ("da", "Låst: åbn Varsto for at låse op"),
            ("de", "Gesperrt: Varsto öffnen und entsperren"),
            ("es", "Bloqueado: abre Varsto para desbloquear"),
            ("ru", "Заблокировано: откройте Varsto, чтобы разблокировать"),
        ],
    ),
    (
        "{} s ago",
        &[
            ("fi", "{} s sitten"),
            ("sv", "för {} s sedan"),
            ("da", "for {} s siden"),
            ("de", "vor {} s"),
            ("es", "hace {} s"),
            ("ru", "{} с назад"),
        ],
    ),
    (
        "{} min ago",
        &[
            ("fi", "{} min sitten"),
            ("sv", "för {} min sedan"),
            ("da", "for {} min siden"),
            ("de", "vor {} min"),
            ("es", "hace {} min"),
            ("ru", "{} мин назад"),
        ],
    ),
    (
        "{} h ago",
        &[
            ("fi", "{} h sitten"),
            ("sv", "för {} h sedan"),
            ("da", "for {} t siden"),
            ("de", "vor {} h"),
            ("es", "hace {} h"),
            ("ru", "{} ч назад"),
        ],
    ),
    (
        "Paused",
        &[
            ("fi", "Keskeytetty"),
            ("sv", "Pausad"),
            ("da", "På pause"),
            ("de", "Pausiert"),
            ("es", "En pausa"),
            ("ru", "На паузе"),
        ],
    ),
    (
        "Up to date",
        &[
            ("fi", "Ajan tasalla"),
            ("sv", "Uppdaterad"),
            ("da", "Opdateret"),
            ("de", "Auf dem neuesten Stand"),
            ("es", "Al día"),
            ("ru", "Актуально"),
        ],
    ),
    (
        "Problem: {}",
        &[
            ("fi", "Ongelma: {}"),
            ("sv", "Problem: {}"),
            ("da", "Problem: {}"),
            ("de", "Problem: {}"),
            ("es", "Problema: {}"),
            ("ru", "Проблема: {}"),
        ],
    ),
    (
        "{} · last sync {}",
        &[
            ("fi", "{} · viimeisin synkronointi {}"),
            ("sv", "{} · senaste synkronisering {}"),
            ("da", "{} · seneste synkronisering {}"),
            ("de", "{} · letzte Synchronisierung {}"),
            ("es", "{} · última sincronización {}"),
            ("ru", "{} · последняя синхронизация {}"),
        ],
    ),
    (
        "{} · no sync yet",
        &[
            ("fi", "{} · ei vielä synkronoitu"),
            ("sv", "{} · ingen synkronisering ännu"),
            ("da", "{} · ingen synkronisering endnu"),
            ("de", "{} · noch nicht synchronisiert"),
            ("es", "{} · aún sin sincronizar"),
            ("ru", "{} · ещё не синхронизировано"),
        ],
    ),
    (
        "Service starting…",
        &[
            ("fi", "Palvelu käynnistyy…"),
            ("sv", "Tjänsten startar…"),
            ("da", "Tjenesten starter…"),
            ("de", "Dienst startet…"),
            ("es", "El servicio se está iniciando…"),
            ("ru", "Служба запускается…"),
        ],
    ),
    (
        "Starting…",
        &[
            ("fi", "Käynnistyy…"),
            ("sv", "Startar…"),
            ("da", "Starter…"),
            ("de", "Wird gestartet…"),
            ("es", "Iniciando…"),
            ("ru", "Запуск…"),
        ],
    ),
    (
        "Not responding (process {})",
        &[
            ("fi", "Ei vastaa (prosessi {})"),
            ("sv", "Svarar inte (process {})"),
            ("da", "Svarer ikke (proces {})"),
            ("de", "Reagiert nicht (Prozess {})"),
            ("es", "No responde (proceso {})"),
            ("ru", "Не отвечает (процесс {})"),
        ],
    ),
    (
        "Busy for {} min",
        &[
            ("fi", "Työn alla {} min"),
            ("sv", "Upptagen i {} min"),
            ("da", "Optaget i {} min"),
            ("de", "Seit {} min beschäftigt"),
            ("es", "Ocupado desde hace {} min"),
            ("ru", "Занято уже {} мин"),
        ],
    ),
    (
        "No sync for {} min",
        &[
            ("fi", "Ei synkronointia {} min"),
            ("sv", "Ingen synkronisering på {} min"),
            ("da", "Ingen synkronisering i {} min"),
            ("de", "Seit {} min nicht synchronisiert"),
            ("es", "Sin sincronizar desde hace {} min"),
            ("ru", "Нет синхронизации {} мин"),
        ],
    ),
    (
        "Updating to {}…",
        &[
            ("fi", "Päivitetään versioon {}…"),
            ("sv", "Uppdaterar till {}…"),
            ("da", "Opdaterer til {}…"),
            ("de", "Wird auf {} aktualisiert…"),
            ("es", "Actualizando a {}…"),
            ("ru", "Обновление до {}…"),
        ],
    ),
    (
        "Update failed: {}",
        &[
            ("fi", "Päivitys epäonnistui: {}"),
            ("sv", "Uppdateringen misslyckades: {}"),
            ("da", "Opdateringen mislykkedes: {}"),
            ("de", "Aktualisierung fehlgeschlagen: {}"),
            ("es", "La actualización falló: {}"),
            ("ru", "Обновление не удалось: {}"),
        ],
    ),
    (
        "Download {} from {}",
        &[
            ("fi", "Lataa {} osoitteesta {}"),
            ("sv", "Ladda ned {} från {}"),
            ("da", "Hent {} fra {}"),
            ("de", "{} von {} herunterladen"),
            ("es", "Descarga {} desde {}"),
            ("ru", "Скачайте {} с {}"),
        ],
    ),
    (
        "Open Varsto",
        &[
            ("fi", "Avaa Varsto"),
            ("sv", "Öppna Varsto"),
            ("da", "Åbn Varsto"),
            ("de", "Varsto öffnen"),
            ("es", "Abrir Varsto"),
            ("ru", "Открыть Varsto"),
        ],
    ),
    (
        "Pause syncing",
        &[
            ("fi", "Keskeytä synkronointi"),
            ("sv", "Pausa synkroniseringen"),
            ("da", "Sæt synkronisering på pause"),
            ("de", "Synchronisierung pausieren"),
            ("es", "Pausar la sincronización"),
            ("ru", "Приостановить синхронизацию"),
        ],
    ),
    (
        "Install update",
        &[
            ("fi", "Asenna päivitys"),
            ("sv", "Installera uppdatering"),
            ("da", "Installer opdatering"),
            ("de", "Aktualisierung installieren"),
            ("es", "Instalar la actualización"),
            ("ru", "Установить обновление"),
        ],
    ),
    (
        "Install Varsto {}",
        &[
            ("fi", "Asenna Varsto {}"),
            ("sv", "Installera Varsto {}"),
            ("da", "Installer Varsto {}"),
            ("de", "Varsto {} installieren"),
            ("es", "Instalar Varsto {}"),
            ("ru", "Установить Varsto {}"),
        ],
    ),
    (
        "Quit Varsto",
        &[
            ("fi", "Lopeta Varsto"),
            ("sv", "Avsluta Varsto"),
            ("da", "Afslut Varsto"),
            ("de", "Varsto beenden"),
            ("es", "Salir de Varsto"),
            ("ru", "Выйти из Varsto"),
        ],
    ),
];

/// English when `lang` is "en" or has no entry.
fn tr(lang: &str, en: &'static str) -> &'static str {
    TR.iter()
        .find(|t| t.0 == en)
        .and_then(|t| t.1.iter().find(|p| p.0 == lang).map(|p| p.1))
        .unwrap_or(en)
}

/// Put `args` in place of the `{}` marks of `text`, in order.
fn fill(text: &str, args: &[&str]) -> String {
    args.iter()
        .fold(text.to_string(), |s, a| s.replacen("{}", a, 1))
}

/// How long a service may leave the tray without an answer before the tray
/// says so: a start unlocks the vault before it serves.
const SILENT_FOR: Duration = Duration::from_secs(120);
/// How long the tray waits for the answers it shows.
const SHOW_WAIT: Duration = Duration::from_secs(10);
/// The shortest time without a finished round that the tray reports.
const STALE_SECS: i64 = 30 * 60;

/// Minutes without a finished round, once that is longer than three
/// intervals and [`STALE_SECS`].
fn stale_minutes(now: i64, last_sync: i64, interval_secs: i64) -> Option<i64> {
    let age = now - last_sync;
    (age > interval_secs.saturating_mul(3).max(STALE_SECS)).then_some(age / 60)
}

/// Linux: the child gets SIGTERM (a clean quit) when the tray dies, however
/// it dies, so that no orphan keeps the device directory. The kernel ties
/// this to the spawning thread: spawn only from one that lives as long as
/// the tray.
#[cfg(target_os = "linux")]
fn die_with_parent(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    // SAFETY: between fork and exec only prctl and getppid are called, both
    // async-signal-safe, and nothing is allocated.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM as libc::c_ulong) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The tray died before the line above: do not start.
            if libc::getppid() as u32 != parent {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Ok(())
        });
    }
}

/// What the last look at the service found.
#[derive(Default, Clone)]
struct Seen {
    /// The answer of `GET /api/state`, when there was one.
    state: Option<serde_json::Value>,
    paused: bool,
    /// The process (or "?") that holds the device directory and has not
    /// answered for [`SILENT_FOR`].
    silent: Option<String>,
}

/// Looks at the service from a thread of its own: a service that does not
/// answer then holds up neither the menu nor the supervisor.
struct Probe {
    home: PathBuf,
    /// Since when a service that holds the lock has not answered.
    silent_since: Option<Instant>,
    paused: bool,
}

impl Probe {
    fn look(&mut self) -> Seen {
        let state = service::read_service_file(&self.home).and_then(|f| {
            let url = format!("http://127.0.0.1:{}/api/state", f.port);
            let text = service::http_call_once("GET", &url, &f.token, None, SHOW_WAIT).ok()?;
            serde_json::from_str::<serde_json::Value>(&text).ok()
        });
        let mut silent = None;
        if let Some(st) = &state {
            self.silent_since = None;
            self.paused = st["service"]["paused"].as_bool().unwrap_or(false);
        } else {
            match service_lock::holder(&self.home) {
                Some(h) if service::status(&self.home).is_none() => {
                    let since = *self.silent_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= SILENT_FOR {
                        silent = Some(h.pid.map_or_else(|| "?".into(), |p| p.to_string()));
                    }
                }
                _ => self.silent_since = None,
            }
        }
        Seen {
            state,
            paused: self.paused,
            silent,
        }
    }

    fn start(home: PathBuf, seen: Arc<Mutex<Seen>>) {
        let mut probe = Probe {
            home,
            silent_since: None,
            paused: false,
        };
        std::thread::spawn(move || loop {
            let found = probe.look();
            // Soon again while the service is coming up.
            let pause = if found.state.is_some() { 5 } else { 1 };
            *seen.lock().unwrap() = found;
            std::thread::sleep(Duration::from_secs(pause));
        });
    }
}

/// Supervises the service child process.
pub struct Supervisor {
    home: PathBuf,
    interval: u64,
    child: Option<Child>,
    started: Option<Instant>,
    seen: Arc<Mutex<Seen>>,
}

impl Supervisor {
    pub fn new(home: PathBuf, interval: u64) -> Self {
        Supervisor {
            home,
            interval,
            child: None,
            started: None,
            seen: Arc::default(),
        }
    }

    /// Start the service unless one holds the device directory (answering
    /// or not) or answers. On Linux the user unit is preferred to a child.
    pub fn ensure_running(&mut self) -> Result<()> {
        if let Some(c) = self.child.as_mut() {
            match c.try_wait()? {
                None => return Ok(()),
                Some(status) => {
                    eprintln!("service exited with {status}; restarting");
                    self.child = None;
                    if let Some(t) = self.started {
                        if t.elapsed() < Duration::from_secs(5) {
                            std::thread::sleep(Duration::from_secs(3));
                        }
                    }
                }
            }
        }
        // Started by something else (systemd, launch agent, command line).
        // The lock also covers one that is stopped or hung; the question
        // over HTTP covers one of an older version, which takes no lock.
        if service_lock::holder(&self.home).is_some() || service::status(&self.home).is_some() {
            return Ok(());
        }
        // systemd runs one instance of the unit: no race with its own start.
        #[cfg(target_os = "linux")]
        if service::linux::start_unit_for(&self.home) {
            return Ok(());
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let log = opts.open(self.home.join("service.log")).ok();
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.arg("--home")
            .arg(&self.home)
            .args([
                "service",
                "run",
                "--port",
                "0",
                "--interval",
                &self.interval.to_string(),
            ])
            .stdin(Stdio::null());
        match log {
            Some(f) => {
                cmd.stdout(Stdio::from(f.try_clone()?))
                    .stderr(Stdio::from(f));
            }
            None => {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        std::fs::create_dir_all(&self.home)?;
        #[cfg(target_os = "linux")]
        die_with_parent(&mut cmd);
        self.child = Some(cmd.spawn()?);
        self.started = Some(Instant::now());
        Ok(())
    }

    pub fn file(&self) -> Option<ServiceFile> {
        service::read_service_file(&self.home)
    }

    pub fn call(&self, method: &str, path: &str, body: &str) -> Result<serde_json::Value> {
        // Nothing is asked of a silent service: the menu would hang with it.
        if self.seen.lock().unwrap().silent.is_some() {
            return Err(anyhow!("the service is not responding"));
        }
        let f = self.file().ok_or_else(|| anyhow!("service not running"))?;
        let url = format!("http://127.0.0.1:{}{}", f.port, path);
        // One try: the menu does not wait for a busy service.
        let body = (method != "GET").then_some(body);
        let method = if body.is_none() { "GET" } else { "POST" };
        // Only installing an update takes long.
        let wait = if path == "/api/update" {
            Duration::from_secs(600)
        } else {
            Duration::from_secs(30)
        };
        let text = service::http_call_once(method, &url, &f.token, body, wait)?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn open_ui(&self) {
        // Windows: Varsto's own window (varsto-window.exe beside this binary);
        // a second launch only brings the open window to the front.
        if open_window(&self.home) {
            return;
        }
        if let Some(f) = self.file() {
            if let Ok(url) = service::boot_url(&f) {
                crate::desktop::open_in_browser(&url);
            }
        }
    }

    /// The interface language, read again each time so that a change in the
    /// web UI reaches the menu at its next refresh.
    pub fn lang(&self) -> String {
        crate::desktop::ui_language(&self.home)
    }

    pub fn status_line(&self) -> String {
        let lang = self.lang();
        let lang = lang.as_str();
        let seen = self.seen.lock().unwrap().clone();
        if let Some(pid) = &seen.silent {
            return fill(tr(lang, "Not responding (process {})"), &[pid]);
        }
        match seen.state {
            Some(st) => {
                if !st["has_vault"].as_bool().unwrap_or(false) {
                    return tr(lang, "Not set up yet: open Varsto").into();
                }
                if st["old_format"].is_string() {
                    return tr(
                        lang,
                        "Older vault: this version cannot open it; open Varsto",
                    )
                    .into();
                }
                if !st["unlocked"].as_bool().unwrap_or(false) {
                    return tr(lang, "Locked: open Varsto to unlock").into();
                }
                let sv = &st["service"];
                let last = sv["last_sync_utc"].as_i64().map(|t| {
                    let ago = (varsto_core::util::now_utc() - t).max(0);
                    if ago < 60 {
                        fill(tr(lang, "{} s ago"), &[&ago.to_string()])
                    } else if ago < 3600 {
                        fill(tr(lang, "{} min ago"), &[&(ago / 60).to_string()])
                    } else {
                        fill(tr(lang, "{} h ago"), &[&(ago / 3600).to_string()])
                    }
                });
                let state = if sv["paused"].as_bool().unwrap_or(false) {
                    tr(lang, "Paused")
                } else {
                    tr(lang, "Up to date")
                };
                let busy = sv["busy_secs"].as_i64().filter(|s| *s >= 60);
                let stale = sv["last_sync_utc"].as_i64().and_then(|t| {
                    let interval = sv["interval_secs"].as_i64().unwrap_or(0);
                    stale_minutes(varsto_core::util::now_utc(), t, interval)
                });
                let paused = sv["paused"].as_bool().unwrap_or(false);
                match (last, sv["last_error"].as_str()) {
                    (_, Some(e)) if !e.is_empty() => fill(tr(lang, "Problem: {}"), &[e]),
                    _ if busy.is_some() => fill(
                        tr(lang, "Busy for {} min"),
                        &[&(busy.unwrap_or(0) / 60).to_string()],
                    ),
                    _ if !paused && stale.is_some() => fill(
                        tr(lang, "No sync for {} min"),
                        &[&stale.unwrap_or(0).to_string()],
                    ),
                    (Some(l), _) => fill(tr(lang, "{} · last sync {}"), &[state, &l]),
                    (None, _) => fill(tr(lang, "{} · no sync yet"), &[state]),
                }
            }
            None => tr(lang, "Service starting…").into(),
        }
    }

    /// Whether syncing was paused at the last look.
    fn paused(&self) -> bool {
        self.seen.lock().unwrap().paused
    }

    /// Pause or resume, and show it before the next look.
    fn set_paused(&mut self, paused: bool) {
        let body = format!("{{\"paused\": {paused}}}");
        if self.call("POST", "/api/service/pause", &body).is_ok() {
            self.seen.lock().unwrap().paused = paused;
        }
    }

    pub fn stop(&mut self) {
        let _ = self.call("POST", "/api/quit", "{}");
        if let Some(c) = self.child.as_mut() {
            for _ in 0..30 {
                if c.try_wait().ok().flatten().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = c.kill();
        }
    }
}

pub type Shared = Arc<Mutex<Supervisor>>;

/// The program that shows the interface in a window of its own, when it is
/// installed beside this binary (Windows).
fn window_program() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let p = std::env::current_exe()
        .ok()?
        .with_file_name("varsto-window.exe");
    p.is_file().then_some(p)
}

/// Start the window program; false when there is none (the browser opens then).
fn open_window(home: &Path) -> bool {
    let Some(program) = window_program() else {
        return false;
    };
    let mut cmd = Command::new(program);
    cmd.arg("--home")
        .arg(home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(DETACHED_PROCESS);
    }
    cmd.spawn().is_ok()
}

/// Windows: one tray per device directory and user session (the installer
/// starts it at login and `varsto install` leaves a starter of its own).
/// True when this process is the first.
#[cfg(windows)]
fn first_tray(home: &Path) -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let hash = home
        .to_string_lossy()
        .to_lowercase()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
    let name: Vec<u16> = format!("Local\\VarstoTray-{hash:016x}\0")
        .encode_utf16()
        .collect();
    // SAFETY: a named mutex with default security; the handle stays open for
    // the life of the process on purpose (the mutex is the lock).
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        h.is_null() || GetLastError() != ERROR_ALREADY_EXISTS
    }
}

pub fn run(home: PathBuf, interval: u64, open_at_start: bool) -> Result<()> {
    #[cfg(windows)]
    if !first_tray(&home) {
        if open_at_start {
            open_window(&home);
        }
        return Ok(());
    }
    let sup: Shared = Arc::new(Mutex::new(Supervisor::new(home.clone(), interval)));
    Probe::start(home.clone(), sup.lock().unwrap().seen.clone());
    sup.lock().unwrap().ensure_running()?;
    if open_at_start {
        std::thread::sleep(Duration::from_millis(800));
        sup.lock().unwrap().open_ui();
    }
    // Without an icon (no StatusNotifier host) the service is still looked
    // after: a child of this process ends when it does.
    if let Err(e) = platform::run(sup.clone(), &home) {
        eprintln!("no tray icon: {e:#}");
        supervise(&sup)?;
    }
    Ok(())
}

/// A newer version found by the automatic check (no menu item asks for it).
#[cfg(any(target_os = "linux", target_os = "windows"))]
#[derive(Clone)]
struct Newer {
    latest: String,
    /// The service can install it itself.
    available: bool,
    page: String,
}

/// How often the tray asks the service whether a newer version is out.
#[cfg(any(target_os = "linux", target_os = "windows"))]
const UPDATE_EVERY: Duration = Duration::from_secs(6 * 3600);

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn check_newer(s: &mut Supervisor) -> Option<Newer> {
    let c = s.call("GET", "/api/update/check", "").ok()?;
    c["newer"].as_bool().filter(|n| *n)?;
    Some(Newer {
        latest: c["latest"].as_str().unwrap_or("").to_string(),
        available: c["available"].as_bool().unwrap_or(false),
        page: c["download_page"].as_str().unwrap_or("").to_string(),
    })
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn install_newer(s: &mut Supervisor, n: &Newer) -> String {
    let lang = s.lang();
    if n.available {
        match s.call("POST", "/api/update", "{}") {
            Ok(_) => fill(tr(&lang, "Updating to {}…"), &[&n.latest]),
            Err(e) => fill(tr(&lang, "Update failed: {}"), &[&e.to_string()]),
        }
    } else {
        crate::desktop::open_in_browser(&n.page);
        fill(tr(&lang, "Download {} from {}"), &[&n.latest, &n.page])
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use ksni::blocking::TrayMethods;
    use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
    use ksni::{Icon, ToolTip, Tray};

    struct VarstoTray {
        sup: Shared,
        lang: String,
        status: String,
        paused: bool,
        update_note: String,
        newer: Option<Newer>,
        update_checked: Option<Instant>,
        quit: bool,
    }

    impl VarstoTray {
        fn refresh(&mut self) {
            let mut s = self.sup.lock().unwrap();
            let _ = s.ensure_running();
            self.lang = s.lang();
            self.status = s.status_line();
            self.paused = s.paused();
            if self
                .update_checked
                .is_none_or(|t| t.elapsed() >= UPDATE_EVERY)
            {
                self.update_checked = Some(Instant::now());
                self.newer = check_newer(&mut s);
            }
        }
    }

    impl Tray for VarstoTray {
        fn id(&self) -> String {
            "varsto".into()
        }
        fn title(&self) -> String {
            "Varsto".into()
        }
        fn icon_name(&self) -> String {
            "folder-sync".into()
        }
        fn icon_pixmap(&self) -> Vec<Icon> {
            [22u32, 32, 48]
                .iter()
                .map(|&s| Icon {
                    width: s as i32,
                    height: s as i32,
                    data: crate::icon::argb(s),
                })
                .collect()
        }
        fn tool_tip(&self) -> ToolTip {
            ToolTip {
                title: "Varsto".into(),
                description: self.status.clone(),
                ..Default::default()
            }
        }
        fn activate(&mut self, _x: i32, _y: i32) {
            self.sup.lock().unwrap().open_ui();
        }
        fn menu(&self) -> Vec<MenuItem<Self>> {
            let lang = self.lang.as_str();
            let mut items: Vec<MenuItem<Self>> = vec![
                StandardItem {
                    label: self.status.clone(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: tr(lang, "Open Varsto").into(),
                    activate: Box::new(|t: &mut Self| t.sup.lock().unwrap().open_ui()),
                    ..Default::default()
                }
                .into(),
                CheckmarkItem {
                    label: tr(lang, "Pause syncing").into(),
                    checked: self.paused,
                    activate: Box::new(|t: &mut Self| {
                        t.sup.lock().unwrap().set_paused(!t.paused);
                        t.refresh();
                    }),
                    ..Default::default()
                }
                .into(),
            ];
            if let Some(n) = &self.newer {
                let n = n.clone();
                items.push(
                    StandardItem {
                        label: fill(tr(lang, "Install Varsto {}"), &[&n.latest]),
                        activate: Box::new(move |t: &mut Self| {
                            let note = install_newer(&mut t.sup.lock().unwrap(), &n);
                            t.update_note = note;
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if !self.update_note.is_empty() {
                items.push(
                    StandardItem {
                        label: self.update_note.clone(),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(MenuItem::Separator);
            items.push(
                StandardItem {
                    label: tr(lang, "Quit Varsto").into(),
                    activate: Box::new(|t: &mut Self| {
                        t.quit = true;
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items
        }
    }

    pub fn run(sup: Shared, home: &Path) -> Result<()> {
        let lang = crate::desktop::ui_language(home);
        let mut tray = VarstoTray {
            sup: sup.clone(),
            status: tr(&lang, "Starting…").into(),
            lang,
            paused: false,
            update_note: String::new(),
            newer: None,
            update_checked: None,
            quit: false,
        };
        tray.refresh();
        let handle = tray.spawn().map_err(|e| {
            anyhow!("cannot register the tray icon (is a StatusNotifier host running?): {e}")
        })?;
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let mut quit = false;
            handle.update(|t| {
                t.refresh();
                quit = t.quit;
            });
            if quit || handle.is_closed() {
                break;
            }
        }
        sup.lock().unwrap().stop();
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use std::sync::mpsc;
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIconBuilder};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
    };

    pub fn run(sup: Shared, home: &Path) -> Result<()> {
        let mut lang = crate::desktop::ui_language(home);
        let l = lang.as_str();
        let status = MenuItem::with_id("status", tr(l, "Starting…"), false, None);
        let open = MenuItem::with_id("open", tr(l, "Open Varsto"), true, None);
        let pause = CheckMenuItem::with_id("pause", tr(l, "Pause syncing"), true, false, None);
        // Added to the menu only when the automatic check finds a newer version.
        let update = MenuItem::with_id("update", tr(l, "Install update"), true, None);
        let note = MenuItem::with_id("note", "", false, None);
        let quit = MenuItem::with_id("quit", tr(l, "Quit Varsto"), true, None);
        let menu = Menu::new();
        menu.append_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &open,
            &pause,
            &note,
            &PredefinedMenuItem::separator(),
            &quit,
        ])?;
        let icon = Icon::from_rgba(crate::icon::rgba(32), 32, 32)?;
        let _tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu.clone()))
            .with_tooltip("Varsto")
            .with_icon(icon)
            .with_menu_on_left_click(true)
            .build()?;
        let (tx, rx) = mpsc::channel::<String>();
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            let _ = tx.send(e.id().0.clone());
        }));
        let mut last_refresh = Instant::now() - Duration::from_secs(60);
        let mut update_checked: Option<Instant> = None;
        let mut newer: Option<Newer> = None;
        let mut update_shown = false;
        loop {
            unsafe {
                let mut msg: MSG = std::mem::zeroed();
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            while let Ok(id) = rx.try_recv() {
                let mut s = sup.lock().unwrap();
                match id.as_str() {
                    "open" => s.open_ui(),
                    "pause" => s.set_paused(pause.is_checked()),
                    "update" => {
                        if let Some(n) = &newer {
                            note.set_text(install_newer(&mut s, n));
                        }
                    }
                    "quit" => {
                        s.stop();
                        return Ok(());
                    }
                    _ => {}
                }
                last_refresh = Instant::now() - Duration::from_secs(60);
            }
            if last_refresh.elapsed() >= Duration::from_secs(5) {
                let mut s = sup.lock().unwrap();
                let _ = s.ensure_running();
                // A language picked in the web UI applies without a restart.
                let now = s.lang();
                if now != lang {
                    lang = now;
                    open.set_text(tr(&lang, "Open Varsto"));
                    pause.set_text(tr(&lang, "Pause syncing"));
                    quit.set_text(tr(&lang, "Quit Varsto"));
                    if let Some(n) = &newer {
                        update.set_text(fill(tr(&lang, "Install Varsto {}"), &[&n.latest]));
                    }
                }
                status.set_text(s.status_line());
                pause.set_checked(s.paused());
                if update_checked.is_none_or(|t| t.elapsed() >= UPDATE_EVERY) {
                    update_checked = Some(Instant::now());
                    newer = check_newer(&mut s);
                    match (&newer, update_shown) {
                        (Some(n), _) => {
                            update.set_text(fill(tr(&lang, "Install Varsto {}"), &[&n.latest]));
                            if !update_shown {
                                let _ = menu.insert(&update, 3);
                                update_shown = true;
                            }
                        }
                        (None, true) => {
                            let _ = menu.remove(&update);
                            update_shown = false;
                        }
                        (None, false) => {}
                    }
                }
                last_refresh = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod platform {
    use super::*;
    pub fn run(sup: Shared, _home: &Path) -> Result<()> {
        // macOS uses the native menu-bar app; keep the service alive here.
        supervise(&sup)
    }
}

/// Keep the service running, with no icon to serve.
fn supervise(sup: &Shared) -> Result<()> {
    loop {
        std::thread::sleep(Duration::from_secs(5));
        sup.lock().unwrap().ensure_running()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_service_is_spawned_while_one_holds_the_device_directory() {
        // The lock alone, with nothing answering: a stopped or hung service.
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let _held = service_lock::ServiceLock::acquire(&home, Duration::ZERO).unwrap();
        let mut s = Supervisor::new(home.clone(), 300);
        s.ensure_running().unwrap();
        assert!(s.child.is_none());
        assert!(!home.join("service.log").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_ends_with_what_spawned_it() {
        use std::os::unix::process::ExitStatusExt;
        // The kernel's signal follows the spawning thread, which stands in
        // for the tray here.
        let mut child = std::thread::spawn(|| {
            let mut cmd = Command::new("sleep");
            cmd.arg("60");
            die_with_parent(&mut cmd);
            cmd.spawn().unwrap()
        })
        .join()
        .unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn a_long_time_without_a_round_is_reported() {
        assert_eq!(stale_minutes(10_000, 9_000, 300), None);
        assert_eq!(stale_minutes(10_000, 8_200, 300), None);
        assert_eq!(stale_minutes(10_000, 8_000, 300), Some(33));
        // Three intervals where they are longer than half an hour.
        assert_eq!(stale_minutes(10_000, 7_000, 1_200), None);
        assert_eq!(stale_minutes(10_000, 6_000, 1_200), Some(66));
    }

    #[test]
    fn translations_keep_placeholders() {
        for (en, rows) in TR {
            let n = en.matches("{}").count();
            for (lang, text) in *rows {
                assert_eq!(text.matches("{}").count(), n, "{lang} {en}");
            }
        }
        assert_eq!(tr("fi", "Quit Varsto"), "Lopeta Varsto");
        assert_eq!(tr("sv", "Open Varsto"), "Öppna Varsto");
        assert_eq!(tr("en", "Paused"), "Paused");
        assert_eq!(tr("fi", "not in the table"), "not in the table");
        assert_eq!(
            fill(tr("en", "{} · last sync {}"), &["Up to date", "5 s ago"]),
            "Up to date · last sync 5 s ago"
        );
        assert_eq!(
            fill(
                tr("fi", "{} · last sync {}"),
                &["Ajan tasalla", "5 s sitten"]
            ),
            "Ajan tasalla · viimeisin synkronointi 5 s sitten"
        );
    }
}
