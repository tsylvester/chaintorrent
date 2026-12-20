//! The receipt: one tab-separated line per test attempt, appended to `<target>/nextest/<profile>/measure.tsv`.
//! Contract: ../interaction.spec.md, "receipt".

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Whether the memory cap ended the test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capped {
    /// The operating system reported that the test reached the cap.
    Yes,
    /// The test did not reach the cap, or no cap was set.
    No,
    /// A cap was set and the test failed, but the operating system cannot say whether the cap caused it.
    Unknown,
}

impl Capped {
    fn as_str(self) -> &'static str {
        match self {
            Capped::Yes => "yes",
            Capped::No => "no",
            Capped::Unknown => "unknown",
        }
    }
}

/// One test attempt's measurements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub run_id: String,
    pub test_name: String,
    pub binary_id: String,
    pub attempt: String,
    pub elapsed_ms: u128,
    pub peak_bytes: u64,
    pub cap_bytes: u64,
    pub capped: Capped,
    pub exit: String,
    pub version: &'static str,
}

/// The record as one receipt line, its fields in the contract's column order, tabs and line breaks in a field made spaces.
pub fn line(record: &Record) -> String {
    let clean = |field: &str| field.replace(['\t', '\r', '\n'], " ");
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        clean(&record.run_id),
        clean(&record.test_name),
        clean(&record.binary_id),
        clean(&record.attempt),
        record.elapsed_ms,
        record.peak_bytes,
        record.cap_bytes,
        record.capped.as_str(),
        clean(&record.exit),
        record.version,
    )
}

/// The receipt file: beneath `target_dir` (resolved against `root` when relative), or `<root>/target` when none is set.
pub fn path(root: &Path, target_dir: Option<&OsStr>, profile: &str) -> PathBuf {
    let target = match target_dir {
        Some(dir) if !dir.is_empty() => root.join(dir),
        _ => root.join("target"),
    };
    target.join("nextest").join(profile).join("measure.tsv")
}

/// Appends `text` to the file at `path` in one write, creating the file and its folders as needed.
pub fn append(path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(text.as_bytes())
}

/// The test name in the test binary's arguments: the one after `--exact`, else the first that is not a flag, else empty.
pub fn name_from_args(args: &[OsString]) -> String {
    let exact = args
        .iter()
        .position(|arg| arg == "--exact")
        .and_then(|index| args.get(index + 1));
    let name = exact.or_else(|| {
        args.iter()
            .find(|arg| !arg.to_string_lossy().starts_with('-'))
    });
    name.map(|arg| arg.to_string_lossy().into_owned())
        .unwrap_or_default()
}
