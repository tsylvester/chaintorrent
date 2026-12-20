//! Unit tests for nextest-measure. Contract: ../interaction.spec.md
//! Run: cargo test --manifest-path .agent/nextest-measure/Cargo.toml

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::receipt::{self, Capped, Record};
use crate::settings;

const MEBIBYTE: u64 = 1024 * 1024;
const CHILD_ALLOCATION: &str = "NEXTEST_MEASURE_TEST_ALLOCATE_MIB";

// --- settings::memory_cap_mib --------------------------------------------------

/// Contract: the first "memoryCapMiB" key's whole-number value above zero is the cap, whatever the spacing around its colon.
/// Arrange: settings texts with the key tight and spaced.
/// Act:     memory_cap_mib on each.
/// Assert:  the value from each.
#[test]
fn memory_cap_mib_reads_the_whole_number_value() {
    // Arrange
    let texts = [
        "{\"testBudgets\":{\"memoryCapMiB\":2048}}",
        "{ \"testBudgets\": { \"memoryCapMiB\" :  512 , \"seconds\": 30 } }",
    ];
    // Act
    let results: Vec<Option<u64>> = texts
        .iter()
        .map(|text| settings::memory_cap_mib(text))
        .collect();
    // Assert
    assert_eq!(results, vec![Some(2048), Some(512)]);
} // memory_cap_mib_reads_the_whole_number_value

/// Contract: no key, a value that is not a whole number, or zero is no cap.
/// Arrange: a text without the key, one with a string value, one with a fraction, one with an exponent, and one with zero.
/// Act:     memory_cap_mib on each.
/// Assert:  None for each.
#[test]
fn memory_cap_mib_is_none_without_a_whole_number_above_zero() {
    // Arrange
    let texts = [
        "{\"loopBound\":3}",
        "{\"memoryCapMiB\":\"2048\"}",
        "{\"memoryCapMiB\":12.5}",
        "{\"memoryCapMiB\":1e3}",
        "{\"memoryCapMiB\":0}",
    ];
    // Act
    let results: Vec<Option<u64>> = texts
        .iter()
        .map(|text| settings::memory_cap_mib(text))
        .collect();
    // Assert
    assert_eq!(results, vec![None, None, None, None, None]);
} // memory_cap_mib_is_none_without_a_whole_number_above_zero

// --- settings::find_root ---------------------------------------------------------

/// Contract: the root is the nearest directory at or above the start that holds .agent/orchestrate/settings.json.
/// Arrange: this crate's folder, two levels beneath the repo root that holds the settings file.
/// Act:     find_root from the crate's folder and from the repo root.
/// Assert:  the repo root both times.
#[test]
fn find_root_returns_the_nearest_folder_holding_the_settings() {
    // Arrange
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = crate_dir
        .parent()
        .and_then(Path::parent)
        .expect("the crate lies two levels beneath the repo root");
    // Act
    let from_crate = settings::find_root(crate_dir);
    let from_root = settings::find_root(repo_root);
    // Assert
    assert_eq!(from_crate, Some(repo_root.to_path_buf()));
    assert_eq!(from_root, Some(repo_root.to_path_buf()));
} // find_root_returns_the_nearest_folder_holding_the_settings

/// Contract: a start with no settings file at or above it has no root.
/// Arrange: the root of the crate folder's filesystem.
/// Act:     find_root from it.
/// Assert:  None.
#[test]
fn find_root_is_none_without_settings_above() {
    // Arrange
    let filesystem_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .last()
        .expect("a path has a last ancestor");
    // Act
    let result = settings::find_root(filesystem_root);
    // Assert
    assert_eq!(result, None);
} // find_root_is_none_without_settings_above

// --- receipt::line -------------------------------------------------------------

/// Contract: a record is one line of ten tab-separated fields in the contract's column order, ending in a line break.
/// Arrange: a record with every field set.
/// Act:     line on it.
/// Assert:  the whole line.
#[test]
fn line_writes_the_fields_in_column_order() {
    // Arrange
    let record = Record {
        run_id: "run-1".to_owned(),
        test_name: "folder::test::a_case".to_owned(),
        binary_id: "package::bin".to_owned(),
        attempt: "1".to_owned(),
        elapsed_ms: 42,
        peak_bytes: 7 * MEBIBYTE,
        cap_bytes: 2048 * MEBIBYTE,
        capped: Capped::No,
        exit: "0".to_owned(),
        version: "0.1.0",
    };
    // Act
    let result = receipt::line(&record);
    // Assert
    assert_eq!(
        result,
        "run-1\tfolder::test::a_case\tpackage::bin\t1\t42\t7340032\t2147483648\tno\t0\t0.1.0\n"
    );
} // line_writes_the_fields_in_column_order

/// Contract: a tab or line break inside a field becomes a space, so each record stays one line of ten fields.
/// Arrange: a record whose test name holds a tab, a carriage return, and a line feed, and which the cap ended.
/// Act:     line on it.
/// Assert:  the name with spaces in their place, and "yes" in the capped column.
#[test]
fn line_keeps_each_record_on_one_line() {
    // Arrange
    let record = Record {
        run_id: String::new(),
        test_name: "a\tb\r\nc".to_owned(),
        binary_id: String::new(),
        attempt: String::new(),
        elapsed_ms: 0,
        peak_bytes: 0,
        cap_bytes: 0,
        capped: Capped::Yes,
        exit: "signal 9".to_owned(),
        version: "0.1.0",
    };
    // Act
    let result = receipt::line(&record);
    // Assert
    assert_eq!(result, "\ta b  c\t\t\t0\t0\t0\tyes\tsignal 9\t0.1.0\n");
} // line_keeps_each_record_on_one_line

// --- receipt::path -------------------------------------------------------------

/// Contract: the receipt lies at <target>/nextest/<profile>/measure.tsv, the target being <root>/target when none is set or it is empty, a set relative one resolved against the root, and a set absolute one as given.
/// Arrange: a root, and target dirs of none, empty, relative, and absolute.
/// Act:     path for the measure profile with each.
/// Assert:  each receipt path.
#[test]
fn path_places_the_receipt_beneath_the_target_dir() {
    // Arrange
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let absolute = std::env::temp_dir().join("shared-target");
    let targets: [Option<&OsStr>; 4] = [
        None,
        Some(OsStr::new("")),
        Some(OsStr::new("build")),
        Some(absolute.as_os_str()),
    ];
    // Act
    let results: Vec<PathBuf> = targets
        .iter()
        .map(|target| receipt::path(root, *target, "measure"))
        .collect();
    // Assert
    let tail = Path::new("nextest").join("measure").join("measure.tsv");
    assert_eq!(
        results,
        vec![
            root.join("target").join(&tail),
            root.join("target").join(&tail),
            root.join("build").join(&tail),
            absolute.join(&tail)
        ],
    );
} // path_places_the_receipt_beneath_the_target_dir

// --- receipt::name_from_args -----------------------------------------------------

/// Contract: the test name is the argument after --exact, else the first argument that is not a flag, else empty.
/// Arrange: arguments with --exact, arguments with a bare name after a flag, and only flags.
/// Act:     name_from_args on each.
/// Assert:  the name, the name, and "".
#[test]
fn name_from_args_finds_the_test_name() {
    // Arrange
    let cases: [Vec<OsString>; 3] = [
        vec![
            "--exact".into(),
            "folder::test::a_case".into(),
            "--nocapture".into(),
        ],
        vec!["--nocapture".into(), "folder::test::b_case".into()],
        vec!["--list".into(), "--format".into()],
    ];
    // Act
    let results: Vec<String> = cases
        .iter()
        .map(|args| receipt::name_from_args(args))
        .collect();
    // Assert
    assert_eq!(
        results,
        vec![
            "folder::test::a_case".to_owned(),
            "folder::test::b_case".to_owned(),
            String::new()
        ]
    );
} // name_from_args_finds_the_test_name

// --- receipt::append -----------------------------------------------------------

/// Contract: append creates the file and its folders, and each call adds its text after what the file holds.
/// Arrange: a path beneath a fresh folder in this crate's target dir.
/// Act:     append two lines.
/// Assert:  the file holds both lines in order.
#[test]
fn append_creates_the_file_and_adds_each_line() {
    // Arrange
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("test-append")
        .join(std::process::id().to_string());
    let path = folder.join("nested").join("measure.tsv");
    // Act
    receipt::append(&path, "first\n").expect("the first append writes");
    receipt::append(&path, "second\n").expect("the second append writes");
    // Assert
    let written = std::fs::read_to_string(&path).expect("the receipt reads");
    std::fs::remove_dir_all(&folder).expect("the test folder is removed");
    assert_eq!(written, "first\nsecond\n");
} // append_creates_the_file_and_adds_each_line

// --- os::run ---------------------------------------------------------------------

const CHILD_EXIT_CODE: &str = "NEXTEST_MEASURE_TEST_EXIT_CODE";
const CHILD_TEST: &str = "test::child_does_what_its_parent_asks";

/// A child process for the os::run tests: this test binary, running only the child test, with the parent's request in its environment.
fn child(variable: &str, value: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("the test binary has a path"));
    command
        .args(["--exact", CHILD_TEST, "--test-threads", "1"])
        .env(variable, value);
    command
}

/// Contract: run as a child by the os::run tests, it allocates and writes the mebibytes it is asked for, or exits with the code it is asked for; run in the suite, asked nothing, it does nothing.
/// Arrange: the request in the environment, if any.
/// Act:     allocate, exit, or return.
/// Assert:  none; the parent test asserts on what the child did.
#[test]
fn child_does_what_its_parent_asks() {
    // Arrange
    let allocate = std::env::var(CHILD_ALLOCATION)
        .ok()
        .and_then(|value| value.parse::<usize>().ok());
    let exit_code = std::env::var(CHILD_EXIT_CODE)
        .ok()
        .and_then(|value| value.parse::<i32>().ok());
    // Act
    if let Some(mebibytes) = allocate {
        let block = vec![1_u8; mebibytes * MEBIBYTE as usize];
        std::hint::black_box(&block);
    }
    if let Some(code) = exit_code {
        std::process::exit(code);
    }
} // child_does_what_its_parent_asks

/// Contract: with no cap, the test runs to its end and its peak memory is at least what it allocated.
/// Arrange: a child that allocates 64 MiB.
/// Act:     run with no cap.
/// Assert:  the child succeeded, its peak is at least 64 MiB, and the cap did not end it.
#[test]
fn run_measures_the_peak_memory_of_the_test() {
    // Arrange
    let command = child(CHILD_ALLOCATION, "64");
    // Act
    let outcome = crate::os::run(command, None).expect("the child runs");
    // Assert
    assert!(
        outcome.status.success(),
        "the child succeeds: {:?}",
        outcome.status
    );
    assert!(
        outcome.peak_bytes >= 64 * MEBIBYTE,
        "peak {} is at least 64 MiB",
        outcome.peak_bytes
    );
    assert_eq!(outcome.capped, Capped::No);
} // run_measures_the_peak_memory_of_the_test

/// Contract: the test's exit status is returned unchanged.
/// Arrange: a child that exits with code 7.
/// Act:     run with no cap.
/// Assert:  the status carries code 7.
#[test]
fn run_returns_the_test_exit_status() {
    // Arrange
    let command = child(CHILD_EXIT_CODE, "7");
    // Act
    let outcome = crate::os::run(command, None).expect("the child runs");
    // Assert
    assert_eq!(outcome.status.code(), Some(7));
} // run_returns_the_test_exit_status

/// Contract: a test that reaches the cap fails; Windows reports that the cap ended it, Linux that it may have.
/// Arrange: a child that allocates 64 MiB, and a cap of 32 MiB.
/// Act:     run with the cap.
/// Assert:  the child failed, and the capped column is yes on Windows and unknown on Linux.
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn run_ends_a_test_that_reaches_the_cap() {
    // Arrange
    let command = child(CHILD_ALLOCATION, "64");
    // Act
    let outcome = crate::os::run(command, Some(32 * MEBIBYTE)).expect("the child runs");
    // Assert
    assert!(
        !outcome.status.success(),
        "the capped child fails: {:?}",
        outcome.status
    );
    let expected = if cfg!(windows) {
        Capped::Yes
    } else {
        Capped::Unknown
    };
    assert_eq!(outcome.capped, expected);
} // run_ends_a_test_that_reaches_the_cap
