// SPDX-License-Identifier: AGPL-3.0-only
//! Pinning the service's traffic to one network (Android).
//!
//! A phone with Wi-Fi and mobile data up routes by Android's own idea of the
//! best network, which moves to mobile data when the Wi-Fi has no validated
//! internet or when the default network flips. The app (Kotlin) picks the
//! Wi-Fi it wants used and posts its handle with the device conditions
//! (`DeviceConditions::net_handle`); the service, which runs as a child
//! process of the app and so is not covered by `bindProcessToNetwork`, binds
//! itself here with the NDK's `android_setprocnetwork` (every socket made
//! after it, and the DNS lookups, go over that network) and
//! `android_setsocknetwork` (sockets that exist already, such as the
//! peer-to-peer QUIC socket, which follows through [`follow`]).
//!
//! No handle: the binding is let go and Android routes as it likes. A bound
//! network that goes away fails the service's connections instead of moving
//! them to mobile data; the phone then posts none within a second, and a
//! service that hears nothing from the phone lets go on its own
//! ([`release_if_unheard`]).
//!
//! Pinning must not fail open: the phone reports the Wi-Fi as the network in
//! use only because the service is bound to it. When the binding cannot be
//! made (no NDK calls, the network gone) [`apply`] says so and the caller
//! takes the pinned description back (`DeviceConditions::pin_failed`).
//!
//! Off Android nothing is bound: the handle is remembered, so that the tests
//! and the interface see it, and no socket is touched.

use std::sync::{Arc, Mutex};

/// A way to bind: the NDK's on Android, a fake in tests.
pub trait Binder: Send + Sync {
    /// Bind the process (`handle` 0: no network, route as Android likes).
    fn process(&self, handle: u64) -> std::io::Result<()>;
    /// Bind a socket that exists already.
    #[cfg(unix)]
    fn socket(&self, handle: u64, fd: std::os::fd::RawFd) -> std::io::Result<()>;
}

type Hook = Arc<dyn Fn(Option<u64>) -> bool + Send + Sync>;

struct State {
    handle: Option<u64>,
    binder: Option<Arc<dyn Binder>>,
    hooks: Vec<Hook>,
}

fn state() -> &'static Mutex<State> {
    static S: std::sync::OnceLock<Mutex<State>> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        Mutex::new(State {
            handle: None,
            binder: system_binder(),
            hooks: Vec::new(),
        })
    })
}

fn lock() -> std::sync::MutexGuard<'static, State> {
    state().lock().unwrap_or_else(|e| e.into_inner())
}

/// The network the process is bound to now.
pub fn current() -> Option<u64> {
    lock().handle
}

/// Bind the process to the network `handle` (none: let go). Sockets that
/// follow ([`follow`]) are bound again. Returns whether the binding changed.
pub fn apply(handle: Option<u64>) -> std::io::Result<bool> {
    let (binder, hooks) = {
        let g = lock();
        if g.handle == handle {
            return Ok(false);
        }
        (g.binder.clone(), g.hooks.clone())
    };
    match &binder {
        Some(b) => b.process(handle.unwrap_or(0))?,
        // On Android a binding that cannot be made is an error, never a
        // silent "bound": the conditions would claim a Wi-Fi the traffic
        // does not use.
        None if cfg!(target_os = "android") && handle.is_some() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "the network binding calls of Android are not available",
            ));
        }
        None => {}
    }
    lock().handle = handle;
    match handle {
        Some(h) => log::info!("service traffic is bound to network {h}"),
        None => log::info!("service traffic is no longer bound to a network"),
    }
    // Outside the lock: a hook binds a socket, which asks for the binder.
    let mut alive = Vec::new();
    for h in hooks {
        if h(handle) {
            alive.push(h);
        }
    }
    lock()
        .hooks
        .retain(|h| alive.iter().any(|a| Arc::ptr_eq(a, h)));
    Ok(true)
}

/// Let go of the binding when the phone has not been heard from (its
/// conditions are stale): a network that went away must not strand the
/// service.
pub fn release_if_unheard(stale: bool) {
    if stale && current().is_some() {
        if let Err(e) = apply(None) {
            log::warn!("could not release the network binding: {e}");
        }
    }
}

/// Keep a socket on the bound network: `bind` is called now with the
/// current binding and again at every change, until it returns false.
pub fn follow(bind: impl Fn(Option<u64>) -> bool + Send + Sync + 'static) {
    let hook: Hook = Arc::new(bind);
    let now = lock().handle;
    if hook(now) {
        lock().hooks.push(hook);
    }
}

/// Bind the socket `fd` to the network `handle`; none clears an earlier
/// binding of the socket (`NETWORK_UNSPECIFIED`), so that a socket does not
/// stay marked for a network that is gone.
#[cfg(unix)]
pub fn bind_socket(fd: std::os::fd::RawFd, handle: Option<u64>) {
    let Some(b) = lock().binder.clone() else {
        return;
    };
    let h = handle.unwrap_or(0);
    if let Err(e) = b.socket(h, fd) {
        log::warn!("could not bind a socket to network {h}: {e}");
    }
}

/// Tests: use `binder` instead of the system's, and forget any binding.
pub fn use_binder_for_tests(binder: Option<Arc<dyn Binder>>) {
    let mut g = lock();
    g.binder = binder;
    g.handle = None;
    g.hooks.clear();
}

#[cfg(target_os = "android")]
fn system_binder() -> Option<Arc<dyn Binder>> {
    android::Ndk::load().map(|n| Arc::new(n) as Arc<dyn Binder>)
}

#[cfg(not(target_os = "android"))]
fn system_binder() -> Option<Arc<dyn Binder>> {
    None
}

#[cfg(target_os = "android")]
mod android {
    use super::Binder;
    use std::ffi::{c_int, c_void};

    type SetProc = unsafe extern "C" fn(u64) -> c_int;
    type SetSock = unsafe extern "C" fn(u64, c_int) -> c_int;

    /// `android_setprocnetwork` and `android_setsocknetwork` of libandroid
    /// (API 23), looked up when needed: nothing links against them.
    pub struct Ndk {
        proc: SetProc,
        sock: SetSock,
    }

    impl Ndk {
        pub fn load() -> Option<Ndk> {
            // SAFETY: dlopen and dlsym with static names; the symbols have
            // the signatures of <android/multinetwork.h>.
            unsafe {
                let lib = libc::dlopen(c"libandroid.so".as_ptr(), libc::RTLD_NOW);
                if lib.is_null() {
                    log::warn!("libandroid.so not found: the service cannot bind to a network");
                    return None;
                }
                let sym =
                    |name: &std::ffi::CStr| -> *mut c_void { libc::dlsym(lib, name.as_ptr()) };
                let (p, s) = (
                    sym(c"android_setprocnetwork"),
                    sym(c"android_setsocknetwork"),
                );
                if p.is_null() || s.is_null() {
                    log::warn!("the network binding calls are missing: the service cannot bind to a network");
                    return None;
                }
                Some(Ndk {
                    proc: std::mem::transmute::<*mut c_void, SetProc>(p),
                    sock: std::mem::transmute::<*mut c_void, SetSock>(s),
                })
            }
        }
    }

    fn check(rc: c_int) -> std::io::Result<()> {
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    impl Binder for Ndk {
        fn process(&self, handle: u64) -> std::io::Result<()> {
            // SAFETY: a plain call with a handle; 0 lets go.
            check(unsafe { (self.proc)(handle) })
        }
        fn socket(&self, handle: u64, fd: std::os::fd::RawFd) -> std::io::Result<()> {
            // SAFETY: `fd` is a socket the caller owns for the call.
            check(unsafe { (self.sock)(handle, fd) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct Fake {
        proc: Mutex<Vec<u64>>,
        socks: Mutex<Vec<u64>>,
        fail: std::sync::atomic::AtomicBool,
    }

    impl Binder for Arc<Fake> {
        fn process(&self, handle: u64) -> std::io::Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(std::io::Error::other("network gone"));
            }
            self.proc.lock().unwrap().push(handle);
            Ok(())
        }
        #[cfg(unix)]
        fn socket(&self, handle: u64, _fd: std::os::fd::RawFd) -> std::io::Result<()> {
            self.socks.lock().unwrap().push(handle);
            Ok(())
        }
    }

    #[test]
    fn the_process_and_its_sockets_follow_the_phones_choice() {
        let fake = Arc::new(Fake::default());
        use_binder_for_tests(Some(Arc::new(fake.clone())));
        assert_eq!(current(), None);
        // The same (no) binding twice changes nothing.
        assert!(!apply(None).unwrap());
        assert!(fake.proc.lock().unwrap().is_empty());
        // A socket that follows is bound when the Wi-Fi is chosen, and again when another is.
        let seen = Arc::new(AtomicU64::new(0));
        let s = seen.clone();
        follow(move |h| {
            s.store(h.unwrap_or(0), Ordering::SeqCst);
            true
        });
        assert!(apply(Some(7)).unwrap());
        assert_eq!(current(), Some(7));
        assert_eq!(seen.load(Ordering::SeqCst), 7);
        assert!(!apply(Some(7)).unwrap(), "no change, no call");
        assert!(apply(Some(9)).unwrap());
        assert_eq!(seen.load(Ordering::SeqCst), 9);
        // A phone that is not heard from: let go (the process is bound to 0, "no network").
        release_if_unheard(false);
        assert_eq!(current(), Some(9));
        release_if_unheard(true);
        assert_eq!(current(), None);
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        assert_eq!(*fake.proc.lock().unwrap(), [7, 9, 0]);
        // A network that cannot be bound leaves the binding as it was.
        assert!(apply(Some(5)).unwrap());
        fake.fail.store(true, Ordering::SeqCst);
        assert!(apply(Some(6)).is_err());
        assert_eq!(current(), Some(5));
        assert!(apply(None).is_err());
        assert_eq!(current(), Some(5));
        // A socket that is gone stops following.
        fake.fail.store(false, Ordering::SeqCst);
        follow(|_| false);
        assert!(apply(None).unwrap());
        #[cfg(unix)]
        {
            bind_socket(3, Some(4));
            assert_eq!(*fake.socks.lock().unwrap(), [4]);
            // Let go: the socket is cleared (network 0), not left on the old one.
            bind_socket(3, None);
            assert_eq!(*fake.socks.lock().unwrap(), [4, 0]);
        }
        use_binder_for_tests(None);
    }
}
