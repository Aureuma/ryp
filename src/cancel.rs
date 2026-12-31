//! Ctrl-C while an output is being written: the first one stops the work, removes what is unfinished
//! and skips the rest. A second one ends the program at once.

use std::sync::atomic::{AtomicI32, Ordering};

/// The signal that asked to stop, or zero.
static REQUESTED: AtomicI32 = AtomicI32::new(0);

pub fn requested() -> bool {
    REQUESTED.load(Ordering::Relaxed) != 0
}

/// `Err` after a request, for loops that can take long.
pub fn check() -> anyhow::Result<()> {
    anyhow::ensure!(!requested(), "Interrupted");
    Ok(())
}

/// Ends the program by the signal that asked for it, if any, so that a shell also stops its loop.
pub fn exit_if_requested() {
    let signal = REQUESTED.load(Ordering::Relaxed);
    if signal != 0 {
        stop_listening();
        // Safety: the signal has its default effect again.
        #[cfg(unix)]
        unsafe {
            libc::raise(signal);
        }
    }
}

#[cfg(unix)]
pub fn listen() {
    extern "C" fn note(signal: libc::c_int) {
        REQUESTED.store(signal, Ordering::Relaxed);
    }
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // Safety: the handler only stores to an atomic. A signal that the parent process ignores stays
        // ignored. SA_RESETHAND gives the second signal its default effect.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(signal, std::ptr::null(), &mut action) == 0
                && action.sa_sigaction == libc::SIG_DFL
            {
                action.sa_sigaction = note as extern "C" fn(libc::c_int) as usize;
                action.sa_flags = libc::SA_RESETHAND | libc::SA_RESTART;
                libc::sigaction(signal, &action, std::ptr::null_mut());
            }
        }
    }
}

/// From now on, Ctrl-C ends the program. For questions after the last output is complete.
#[cfg(unix)]
pub fn stop_listening() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // Safety: as in `listen`. Ignored signals stay ignored.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(signal, std::ptr::null(), &mut action) == 0
                && action.sa_sigaction != libc::SIG_IGN
            {
                action.sa_sigaction = libc::SIG_DFL;
                libc::sigaction(signal, &action, std::ptr::null_mut());
            }
        }
    }
}

/// Windows keeps a list of handlers, so another call would add the same one again.
#[cfg(windows)]
static LISTENING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(windows)]
pub fn listen() {
    if !LISTENING.swap(true, Ordering::Relaxed) {
        // Safety: the handler only touches an atomic.
        unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(note), 1) };
    }
}

#[cfg(windows)]
pub fn stop_listening() {
    if LISTENING.swap(false, Ordering::Relaxed) {
        // Safety: as in `listen`.
        unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(note), 0) };
    }
}

#[cfg(windows)]
unsafe extern "system" fn note(_event: u32) -> windows_sys::core::BOOL {
    // Not handled the second time, so the default handler ends the program.
    i32::from(REQUESTED.swap(1, Ordering::Relaxed) == 0)
}
