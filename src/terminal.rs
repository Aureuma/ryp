// Terminal sequence to clear current line without moving cursor.
// Supported on all major terminals, including *nix, MacOS and Windows.
pub const TERMINAL_CLEAR_LINE: &str = "\x1B[2K";

#[cfg(unix)]
pub fn init_console() {
    // nothing to do
}

// In Windows we need to explicitly enable processing of terminal sequences.
#[cfg(windows)]
pub fn init_console() {
    use windows_sys::Win32::System::Console::{
        DISABLE_NEWLINE_AUTO_RETURN, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
        GetStdHandle, STD_ERROR_HANDLE, SetConsoleMode,
    };

    unsafe {
        let hstderr = GetStdHandle(STD_ERROR_HANDLE);
        let mut mode = 0u32;
        GetConsoleMode(hstderr, &mut mode);
        // NOTE: We intentionally ignore errors here.

        // NOTE: Looks like this only works for Windows 10 since Version 1511 (released in 2016).
        // We might need to change this logic to support earlier versions of windows.
        mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN;
        SetConsoleMode(hstderr, mode);
    }
}

#[cfg(unix)]
pub fn set_stdin_echo(enable: bool) {
    // NOTE: We can't use e.g. termion::input::TermRead::read_passwd because it doesn't work
    // when stdout is redirected to a file.
    use libc::{ECHO, STDIN_FILENO, TCSANOW, tcgetattr, tcsetattr};
    unsafe {
        let mut tty = std::mem::zeroed();
        tcgetattr(STDIN_FILENO, &mut tty);
        if enable {
            tty.c_lflag |= ECHO;
        } else {
            tty.c_lflag &= !ECHO;
        }
        tcsetattr(STDIN_FILENO, TCSANOW, &tty);
    }
}

#[cfg(windows)]
pub fn set_stdin_echo(enable: bool) {
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
    };

    unsafe {
        let hstdin = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0u32;
        GetConsoleMode(hstdin, &mut mode);

        if enable {
            mode |= ENABLE_ECHO_INPUT;
        } else {
            mode &= !ENABLE_ECHO_INPUT;
        }
        SetConsoleMode(hstdin, mode);
    }
}
