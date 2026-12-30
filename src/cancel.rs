//! Ctrl-C while an output is being written: the first one stops the work, removes what is unfinished
//! and skips the rest. A second one ends the program at once.

use std::sync::atomic::{AtomicBool, Ordering};

static REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn requested() -> bool {
    REQUESTED.load(Ordering::Relaxed)
}

#[cfg(unix)]
pub fn listen() {
    extern "C" fn note(_signal: libc::c_int) {
        REQUESTED.store(true, Ordering::Relaxed);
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

#[cfg(windows)]
pub fn listen() {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    unsafe extern "system" fn note(_event: u32) -> windows_sys::core::BOOL {
        // Not handled the second time, so the default handler ends the program.
        i32::from(!REQUESTED.swap(true, Ordering::Relaxed))
    }
    // Safety: the handler only touches an atomic.
    unsafe { SetConsoleCtrlHandler(Some(note), 1) };
}
