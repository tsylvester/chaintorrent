//! Finds the project root and reads the memory cap from `.agent/orchestrate/settings.json`.
//! Contract: ../interaction.spec.md, "settings".

use std::path::{Path, PathBuf};

/// The settings file, relative to the project root.
pub const SETTINGS_FILE: &str = ".agent/orchestrate/settings.json";

/// The nearest directory at or above `start` that holds the settings file.
pub fn find_root(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| dir.join(SETTINGS_FILE).is_file())
        .map(Path::to_path_buf)
}

/// The value of the first `"memoryCapMiB"` key in the settings text, when it is a whole number above zero.
pub fn memory_cap_mib(text: &str) -> Option<u64> {
    const KEY: &str = "\"memoryCapMiB\"";
    let after_key = &text[text.find(KEY)? + KEY.len()..];
    let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
    let digits_end = after_colon
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after_colon.len());
    if after_colon[digits_end..].starts_with(['.', 'e', 'E']) {
        return None;
    }
    let value: u64 = after_colon[..digits_end].parse().ok()?;
    (value > 0).then_some(value)
}
