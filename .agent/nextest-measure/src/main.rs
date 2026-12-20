//! nextest-measure: the run-phase wrapper script of the `measure` nextest profile.
//!
//! Nextest starts it as `nextest-measure <test-binary> <args...>` for each test. It runs the test under the memory cap
//! `.agent/orchestrate/settings.json` names, appends the test's peak memory and time to the receipt, and ends as the
//! test ended. Contract: ../interaction.spec.md. Rules it serves: docs/agents/standards/testing/tests/test-cost.md.

mod receipt;
mod settings;

#[cfg(windows)]
#[path = "os_windows.rs"]
mod os;

#[cfg(unix)]
#[path = "os_unix.rs"]
mod os;

#[cfg(test)]
mod test;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::time::Instant;

use receipt::{Capped, Record};

/// What running one test produced.
pub struct Outcome {
    pub status: ExitStatus,
    pub peak_bytes: u64,
    pub capped: Capped,
}

const MEBIBYTE: u64 = 1024 * 1024;
const USAGE_FAILURE: i32 = 2;
const RECEIPT_FAILURE: i32 = 3;

fn variable(name: &str) -> String {
    env::var(name).unwrap_or_default()
}

/// The exit as the receipt shows it: the code, or the signal that ended the test.
fn describe(status: ExitStatus) -> String {
    if let Some(code) = status.code() {
        return code.to_string();
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(number) = status.signal() {
            return format!("signal {number}");
        }
    }
    "unknown".to_owned()
}

fn main() {
    let mut arguments = env::args_os().skip(1);
    let Some(program) = arguments.next() else {
        eprintln!("nextest-measure: no test binary given; nextest starts this wrapper as `nextest-measure <test-binary> <args...>`");
        std::process::exit(USAGE_FAILURE);
    };
    let rest: Vec<OsString> = arguments.collect();
    let here = env::current_dir().unwrap_or_default();
    let Some(root) = settings::find_root(&here) else {
        eprintln!("nextest-measure: no {} at or above {}, so there is no cap and no receipt; the test was not run", settings::SETTINGS_FILE, here.display());
        std::process::exit(RECEIPT_FAILURE);
    };
    let cap = fs::read_to_string(root.join(settings::SETTINGS_FILE))
        .ok()
        .and_then(|text| settings::memory_cap_mib(&text))
        .map(|mebibytes| mebibytes.saturating_mul(MEBIBYTE));

    let mut command = Command::new(&program);
    command.args(&rest);
    let started = Instant::now();
    let outcome = match os::run(command, cap) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!(
                "nextest-measure: could not run {}: {error}",
                Path::new(&program).display()
            );
            std::process::exit(USAGE_FAILURE);
        }
    };
    let elapsed_ms = started.elapsed().as_millis();

    let test_name =
        env::var("NEXTEST_TEST_NAME").unwrap_or_else(|_| receipt::name_from_args(&rest));
    let record = Record {
        run_id: variable("NEXTEST_RUN_ID"),
        test_name,
        binary_id: variable("NEXTEST_BINARY_ID"),
        attempt: variable("NEXTEST_ATTEMPT"),
        elapsed_ms,
        peak_bytes: outcome.peak_bytes,
        cap_bytes: cap.unwrap_or(0),
        capped: outcome.capped,
        exit: describe(outcome.status),
        version: env!("CARGO_PKG_VERSION"),
    };
    let profile = env::var("NEXTEST_PROFILE").unwrap_or_else(|_| "default".to_owned());
    let target_dir = env::var_os("CARGO_TARGET_DIR");
    let path = receipt::path(&root, target_dir.as_deref(), &profile);
    if let Err(error) = receipt::append(&path, &receipt::line(&record)) {
        eprintln!(
            "nextest-measure: could not write the receipt {}: {error}",
            path.display()
        );
        if outcome.status.success() {
            std::process::exit(RECEIPT_FAILURE);
        }
    }
    os::exit_like(outcome.status)
}
