use std::fmt::Display;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

pub fn notify(message: &str, timeout: Duration) {
    let _ = Command::new("notify-send")
        .args([
            "-t",
            &(timeout.as_millis()).to_string(),
            "-a",
            "keepassxc-fuzzel",
            message,
        ])
        .status();
}

/// Show fuzzel with the given items and return the selection.
pub fn fuzzel_select<'a, T: Display>(prompt: &'a str, items: &'a [&'a T]) -> Option<&'a T> {
    if items.is_empty() {
        return None;
    }

    let mut child = Command::new("fuzzel")
        .args(["--dmenu", "--only-match", "--minimal-lines"])
        .arg(format!("--prompt={}", prompt))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;

    let formatted_items: Vec<String> = items.iter().map(ToString::to_string).collect();

    {
        let mut fuzzel_stdin = child.stdin.take()?;
        if fuzzel_stdin
            .write_all(formatted_items.join("\n").as_bytes())
            .is_err()
        {
            let _ = child.kill();
            return None;
        }
    }

    let output = child.wait_with_output().ok()?;
    let selection = String::from_utf8_lossy(&output.stdout)
        .trim_end_matches('\n')
        .to_string();
    if !output.status.success() || selection.is_empty() {
        return None;
    }

    // Return the item corresponding to the string selected in fuzzel
    formatted_items
        .iter()
        .position(|formatted_item| formatted_item == &selection)
        .map(|index| items[index])
}

pub fn get_db_password() -> Option<String> {
    let output = Command::new("fuzzel")
        .args(["--dmenu", "--password"])
        .arg("--prompt-only=Password: ")
        .stdout(Stdio::piped())
        .output()
        .ok()?;

    let value = String::from_utf8_lossy(&output.stdout)
        .trim_end_matches('\n')
        .to_string();

    if !output.status.success() || value.is_empty() {
        return None;
    }

    Some(value)
}

pub fn type_text(value: &str) -> bool {
    let Ok(mut child) = Command::new("wtype")
        .args(["-"])
        .stdin(Stdio::piped())
        .spawn()
    else {
        return false;
    };

    let written = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(value.as_bytes()).is_ok())
        .unwrap_or(false);

    written && child.wait().map(|status| status.success()).unwrap_or(false)
}
