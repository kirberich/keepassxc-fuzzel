use crate::password_store::DbSettings;
use crate::password_store::PasswordStore;
use crate::picker::EntrySelection;
use crate::picker::select_entry;
use crate::ui;

use signal_hook::{
    consts::{SIGTERM, SIGUSR1, SIGUSR2},
    iterator::Signals,
};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn pid_file() -> PathBuf {
    match env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join("keepassxc-fuzzel.pid"),
        _ => PathBuf::from("/tmp/keepassxc-fuzzel.pid"),
    }
}

pub fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

pub fn is_pid_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).exists()
}

pub fn running_pid() -> Option<u32> {
    read_pid(&pid_file()).filter(|pid| is_pid_alive(*pid))
}

pub fn signal_pid(pid: u32, signal: i32) -> bool {
    unsafe { libc::kill(pid as libc::pid_t, signal) == 0 }
}

pub fn acquire_pid_file() -> bool {
    let path = pid_file();
    for _ in 0..2 {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                return true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if running_pid().is_some() {
                    return false;
                }
                let _ = fs::remove_file(&path);
            }
            Err(_) => return false,
        }
    }
    false
}

pub fn run(database_path: PathBuf, key_file_path: Option<PathBuf>) {
    if !acquire_pid_file() {
        return;
    }
    let locked_store = DbSettings {
        db_path: database_path,
        key_file_path,
    };
    let mut unlocked_store: Option<PasswordStore> = None;
    let mut previous_selection: Option<EntrySelection> = None;
    let mut signals = match Signals::new([SIGUSR1, SIGUSR2, SIGTERM]) {
        Ok(signals) => signals,
        Err(error) => {
            eprintln!("failed to install signal handlers: {error}");
            let _ = fs::remove_file(pid_file());
            return;
        }
    };

    for signal in signals.forever() {
        match signal {
            SIGUSR1 | SIGUSR2 => match select_entry(
                &mut unlocked_store,
                &locked_store,
                &previous_selection,
                signal == SIGUSR1,
            ) {
                Ok(selection) => previous_selection = selection,
                Err(error_message) => ui::notify(&error_message, Duration::from_secs(3)),
            },
            SIGTERM => break,
            _ => (),
        };
    }

    let _ = fs::remove_file(pid_file());
}

pub fn stop() {
    match running_pid() {
        Some(pid) if signal_pid(pid, SIGTERM) => {
            return;
        }
        _ => (),
    }
    let _ = fs::remove_file(pid_file());
}

/// Send a signal to the daemon to show the picker
pub fn trigger(include_private: bool) {
    let signal = if include_private { SIGUSR2 } else { SIGUSR1 };

    if let Some(pid) = running_pid() {
        signal_pid(pid, signal);
    } else {
        ui::notify(
            "keepassxc-fuzzel daemon is not running",
            Duration::from_secs(3),
        );
        std::process::exit(1);
    }
}
