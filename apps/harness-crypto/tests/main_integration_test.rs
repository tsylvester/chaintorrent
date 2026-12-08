#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Public-surface enumeration:
//   Own entries —
//     a_configuration_refusal_is_written_to_standard_error_and_the_process_fails
//     a_refused_run_is_written_as_every_cells_outcome_and_the_process_fails
//     a_refused_destination_write_is_written_to_standard_error_and_the_process_fails
//   Carried, `harness-crypto/config` —
//     an_unadmissible_value_is_refused_by_the_function_that_admits_it
//     a_value_this_function_admits_is_refused_with_its_own_variant
//     the_first_refusal_is_returned_in_the_stated_order
//     a_file_and_a_flag_each_replace_a_shipped_default
//   Carried, `harness-crypto/run` —
//     the_shipped_defaults_reach_no_deployed_verifier
//   Carried, `harness-crypto/output` —
//     a_run_refused_at_any_cell_is_written_with_every_cells_outcome
//   Carried, `harness-crypto/config/admit_output` —
//     every_declared_destination_kind_is_admitted_to_its_own_variant
//     a_destination_list_keeps_the_order_the_document_holds
//   End-to-end after `contracts/evm/deploy`, not proven by this element —
//     a_successful_run_exits_with_success_after_every_destination_is_written
//     a_deployment_record_layer_and_a_flag_each_replace_a_shipped_default
//   Proven at `harness-crypto/output`'s own tests, not carried here —
//     a_successful_runs_outcome_is_written_with_every_value_it_holds

use harness_crypto::{DESTINATION_KINDS, DestinationKind};
use serde_json::Value;
use std::env::temp_dir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Contract: entry `a_configuration_refusal_is_written_to_standard_error
///   _and_the_process_fails`; a refused command line fails the process,
///   writes the refusal to standard error, and calls nothing after it.
/// Arrange: the arguments `--no-such-flag`, and
///   `--set benchmark.iterations=0` beside the destination assignments,
///   the second differing from the first in the variant it refuses with;
///   the arranged directory holding no file.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; for the first variation standard error
///   begins `Layers(`, and for the second its text trimmed of the
///   trailing line feed equals `BenchmarkIterations`; standard output is
///   empty; no file exists beneath the arranged directory.
/// Boundary: the process call; the real chain is `layers` for the first
///   variation, `layers` and `config` for the second, then `main`.
/// Mocked:   none.
#[test]
fn a_configuration_refusal_is_written_to_standard_error_and_the_process_fails() {
    for (name, refusing, expected, whole) in [
        (
            "an unknown flag",
            vec!["--no-such-flag".to_string()],
            "Layers(",
            false,
        ),
        (
            "a zero count",
            vec!["--set".to_string(), "benchmark.iterations=0".to_string()],
            "BenchmarkIterations",
            true,
        ),
    ] {
        // Arrange
        let directory = {
            let directory = temp_dir().join(format!(
                "chaintorrent-main-{}-{}",
                std::process::id(),
                std::thread::current()
                    .name()
                    .expect("the test thread is named")
            ));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).expect("the work directory is created");
            directory
        };
        let run_harness = |arguments: &[String]| -> Output {
            Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .args(arguments)
                .output()
                .expect("the process runs")
        };
        let toml_destinations = |entries: &[(DestinationKind, PathBuf)]| {
            let rendered: Vec<String> = entries
                .iter()
                .map(|(kind, path)| match kind {
                    DestinationKind::StandardOutput => {
                        format!("{{ kind = \"{}\" }}", kind.name())
                    }
                    DestinationKind::File => format!(
                        "{{ kind = \"{}\", path = '{}' }}",
                        kind.name(),
                        path.display()
                    ),
                })
                .collect();
            format!("[{}]", rendered.join(", "))
        };
        let harness_arguments = |directory: &Path, destinations: String| {
            vec![
                "--set".to_string(),
                format!(
                    "generate.members.solidity.foundry_root='{}'",
                    directory.display()
                ),
                "--set".to_string(),
                format!(
                    "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                    DestinationKind::File.name(),
                    directory.join("report.json").display()
                ),
                "--set".to_string(),
                "benchmark.iterations=1".to_string(),
                "--set".to_string(),
                "measurement.iterations=1".to_string(),
                "--set".to_string(),
                format!("output.destinations={destinations}"),
            ]
        };
        let mut arguments = harness_arguments(
            &directory,
            toml_destinations(&[(DestinationKind::File, directory.join("outcome.json"))]),
        );
        arguments.extend(refusing);

        // Act
        let output = run_harness(&arguments);

        // Assert
        assert!(!output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr.clone()).expect("standard error is text");
        if whole {
            assert_eq!(stderr.trim_end(), expected, "{name}");
        } else {
            assert!(stderr.starts_with(expected), "{name}: {stderr}");
        }
        assert!(
            String::from_utf8(output.stdout.clone())
                .expect("standard output is text")
                .is_empty(),
            "{name}"
        );
        assert_eq!(
            std::fs::read_dir(&directory)
                .expect("the directory reads")
                .count(),
            0,
            "{name}"
        );
        // a_configuration_refusal_is_written_to_standard_error_and_the_process_fails
    }
}

/// Contract: entry `a_refused_run_is_written_as_every_cells_outcome_and_the_
///   process_fails`; a refused run is written to every configured
///   destination as every cell's outcome and fails the process.
/// Arrange: the shipped defaults with the assignments above and
///   `output.destinations` as standard output alone, a file alone, and
///   both, against the success entry, so a binary that writes only a
///   success fails.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; each destination parses with
///   `serde_json::from_str::<Value>` to a refused document whose cells match
///   the declared sets in iteration order, with canonical member names,
///   compatible cells refused and cross-curve cells incompatible; compatible
///   vector files exist, configured texts are equal, and standard error is
///   empty.
/// Boundary: the process call; the real chain is `layers`, the admission
///   functions, `config`, `run`, `consume_random_source`,
///   `lookup_chain_declaration`, `lookup_pairing_declaration`,
///   `admit_pairing_composition`, the benchmark, `PairingConsumer`, and the
///   consumers and factories beneath `PairingConsumer`, `render_outcome`,
///   `output`, then `main`.
/// Mocked:   none; the filesystem is a real directory and the operating
///   system's generator and monotonic clock are real, with no network endpoint
///   reached because `deployment_records` is empty.
#[test]
fn a_refused_run_is_written_as_every_cells_outcome_and_the_process_fails() {
    for (name, kinds) in [
        (
            "standard output alone",
            vec![DestinationKind::StandardOutput],
        ),
        ("a file alone", vec![DestinationKind::File]),
        (
            "standard output and a file",
            vec![DestinationKind::StandardOutput, DestinationKind::File],
        ),
    ] {
        // Arrange
        let directory = {
            let directory = temp_dir().join(format!(
                "chaintorrent-main-{}-{}",
                std::process::id(),
                std::thread::current()
                    .name()
                    .expect("the test thread is named")
            ));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).expect("the work directory is created");
            directory
        };
        let run_harness = |arguments: &[String]| -> Output {
            Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .args(arguments)
                .output()
                .expect("the process runs")
        };
        let toml_destinations = |entries: &[(DestinationKind, PathBuf)]| {
            let rendered: Vec<String> = entries
                .iter()
                .map(|(kind, path)| match kind {
                    DestinationKind::StandardOutput => {
                        format!("{{ kind = \"{}\" }}", kind.name())
                    }
                    DestinationKind::File => format!(
                        "{{ kind = \"{}\", path = '{}' }}",
                        kind.name(),
                        path.display()
                    ),
                })
                .collect();
            format!("[{}]", rendered.join(", "))
        };
        let harness_arguments = |directory: &Path, destinations: String| {
            vec![
                "--set".to_string(),
                format!(
                    "generate.members.solidity.foundry_root='{}'",
                    directory.display()
                ),
                "--set".to_string(),
                format!(
                    "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                    DestinationKind::File.name(),
                    directory.join("report.json").display()
                ),
                "--set".to_string(),
                "benchmark.iterations=1".to_string(),
                "--set".to_string(),
                "measurement.iterations=1".to_string(),
                "--set".to_string(),
                format!("output.destinations={destinations}"),
            ]
        };
        let outcome_file = directory.join("outcome.json");
        let entries: Vec<(DestinationKind, PathBuf)> = kinds
            .iter()
            .map(|kind| (*kind, outcome_file.clone()))
            .collect();
        let arguments = harness_arguments(&directory, toml_destinations(&entries));

        // Act
        let output = run_harness(&arguments);

        // Assert
        assert!(!output.status.success(), "{name}");
        let expected_cells: Vec<_> = pairing::PAIRING_CONCRETES
            .iter()
            .copied()
            .flat_map(|concrete| {
                let declaration = pairing::lookup_pairing_declaration(
                    &pairing::LookupPairingDeclarationDeps,
                    pairing::LookupPairingDeclarationParams { concrete },
                    pairing::LookupPairingDeclarationPayload,
                )
                .expect("a declared pairing has a declaration")
                .declaration;
                pairing::TARGET_GROUP_ENCODING_IDENTIFIERS
                    .iter()
                    .copied()
                    .flat_map(move |target_group_encoding| {
                        encoding::ENCODING_CONCRETES
                            .iter()
                            .copied()
                            .map(move |encoding_concrete| {
                                (
                                    concrete,
                                    target_group_encoding,
                                    encoding_concrete,
                                    declaration.target_group_encoding == target_group_encoding,
                                )
                            })
                    })
            })
            .collect();
        let stdout = String::from_utf8(output.stdout.clone()).expect("standard output is text");
        let mut texts = Vec::new();
        if kinds.contains(&DestinationKind::StandardOutput) {
            texts.push(stdout.clone());
        } else {
            assert!(stdout.is_empty(), "{name}");
        }
        if kinds.contains(&DestinationKind::File) {
            texts.push(std::fs::read_to_string(&outcome_file).expect("the destination file reads"));
        } else {
            assert!(!outcome_file.exists(), "{name}");
        }
        for text in &texts {
            let document: Value = serde_json::from_str(text).expect("the destination text parses");
            assert_eq!(document["outcome"], "refused", "{name}");
            let cells = document["cells"].as_array().expect("cells is an array");
            assert_eq!(cells.len(), expected_cells.len(), "{name}");
            for (cell, (concrete, target_group_encoding, encoding_concrete, compatible)) in
                cells.iter().zip(expected_cells.iter())
            {
                assert_eq!(cell["concrete"], concrete.name(), "{name}");
                assert_eq!(
                    cell["target_group_encoding"],
                    target_group_encoding.name(),
                    "{name}"
                );
                assert_eq!(cell["encoding"], encoding_concrete.name(), "{name}");
                let refusal = cell["refusal"].as_str().expect("the refusal is a string");
                if *compatible {
                    assert_eq!(cell["outcome"], "refused", "{name}");
                    assert!(refusal.starts_with("PairingConsumer("), "{name}");
                    let cell_directory = directory
                        .join("generated")
                        .join(concrete.name())
                        .join(encoding_concrete.name());
                    assert!(
                        std::fs::read_dir(&cell_directory)
                            .expect("the compatible cell directory reads")
                            .any(|entry| entry.expect("the cell entry reads").path().is_file()),
                        "{name}: a compatible cell's vector files exist"
                    );
                } else {
                    assert_eq!(cell["outcome"], "incompatible", "{name}");
                    assert!(refusal.starts_with("Composition("), "{name}");
                }
            }
        }
        if texts.len() > 1 {
            assert_eq!(texts[0], texts[1], "{name}");
        }
        assert!(
            String::from_utf8(output.stderr.clone())
                .expect("standard error is text")
                .is_empty(),
            "{name}"
        );
        // a_refused_run_is_written_as_every_cells_outcome_and_the_process_fails
    }
}

/// Contract: entry `a_refused_destination_write_is_written_to_standard_
///   error_and_the_process_fails`; a refused write fails the process, is
///   written to standard error, and stops the writes after it.
/// Arrange: `output.destinations` holding a file destination beneath a
///   directory that does not exist and a second file destination beneath
///   the arranged directory, in that order and in the reverse order.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; standard error begins
///   `File { path: `; in the first order the second file does not
///   exist, and in the reverse order the second file exists and holds a
///   document whose `outcome` equals `"refused"`; standard output is
///   empty.
/// Boundary: the process call; the real chain is as the refused-run
///   entry states, ending at `output` and `main`.
/// Mocked:   none.
#[test]
fn a_refused_destination_write_is_written_to_standard_error_and_the_process_fails() {
    for (name, refused_first) in [
        ("the refused destination first", true),
        ("the refused destination last", false),
    ] {
        // Arrange
        let directory = {
            let directory = temp_dir().join(format!(
                "chaintorrent-main-{}-{}",
                std::process::id(),
                std::thread::current()
                    .name()
                    .expect("the test thread is named")
            ));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).expect("the work directory is created");
            directory
        };
        let run_harness = |arguments: &[String]| -> Output {
            Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .args(arguments)
                .output()
                .expect("the process runs")
        };
        let toml_destinations = |entries: &[(DestinationKind, PathBuf)]| {
            let rendered: Vec<String> = entries
                .iter()
                .map(|(kind, path)| match kind {
                    DestinationKind::StandardOutput => {
                        format!("{{ kind = \"{}\" }}", kind.name())
                    }
                    DestinationKind::File => format!(
                        "{{ kind = \"{}\", path = '{}' }}",
                        kind.name(),
                        path.display()
                    ),
                })
                .collect();
            format!("[{}]", rendered.join(", "))
        };
        let harness_arguments = |directory: &Path, destinations: String| {
            vec![
                "--set".to_string(),
                format!(
                    "generate.members.solidity.foundry_root='{}'",
                    directory.display()
                ),
                "--set".to_string(),
                format!(
                    "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                    DestinationKind::File.name(),
                    directory.join("report.json").display()
                ),
                "--set".to_string(),
                "benchmark.iterations=1".to_string(),
                "--set".to_string(),
                "measurement.iterations=1".to_string(),
                "--set".to_string(),
                format!("output.destinations={destinations}"),
            ]
        };
        let refused = directory.join("missing").join("outcome.json");
        let written = directory.join("outcome.json");
        let entries = if refused_first {
            vec![
                (DestinationKind::File, refused.clone()),
                (DestinationKind::File, written.clone()),
            ]
        } else {
            vec![
                (DestinationKind::File, written.clone()),
                (DestinationKind::File, refused.clone()),
            ]
        };
        let arguments = harness_arguments(&directory, toml_destinations(&entries));

        // Act
        let output = run_harness(&arguments);

        // Assert
        assert!(!output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr.clone()).expect("standard error is text");
        assert!(stderr.starts_with("File { path: "), "{name}");
        if refused_first {
            assert!(!written.exists(), "{name}");
        } else {
            let text = std::fs::read_to_string(&written).expect("the destination file reads");
            let document: Value = serde_json::from_str(&text).expect("the destination text parses");
            assert_eq!(document["outcome"], "refused", "{name}");
        }
        assert!(
            String::from_utf8(output.stdout.clone())
                .expect("standard output is text")
                .is_empty(),
            "{name}"
        );
        // a_refused_destination_write_is_written_to_standard_error_and_the_process_fails
    }
}

/// Contract, carried: entry `an_unadmissible_value_is_refused_by_the_
///   function_that_admits_it` of `harness-crypto/config`; a refusal
///   reaches standard error whole inside the variant of the function
///   that returned it, and the process fails.
/// Arrange: an unknown flag, canonical `mock` in `selections.kem`, an
///   unknown `deployment_records.evm.bn254` kind, an unknown
///   `selections.generate`, and empty `output.destinations`, beside the
///   assignments above.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; standard error begins `Layers(`,
///   `Selections(`, `Statements(`, `Generate(`, and `Output(` in turn;
///   standard output is empty.
/// Boundary: the process call; the real chain is `layers` or the
///   admission function that refuses, then `config`, then `main`.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn an_unadmissible_value_is_refused_by_the_function_that_admits_it() {
    for (name, refusing, expected) in [
        (
            "an unknown flag",
            vec!["--no-such-flag".to_string()],
            "Layers(",
        ),
        (
            "a mock selection's canonical name",
            vec!["--set".to_string(), r#"selections.kem="mock""#.to_string()],
            "Selections(",
        ),
        (
            "an unknown deployment record kind",
            vec![
                "--set".to_string(),
                r#"deployment_records.evm.bn254={ kind = "unknown", value = "0x00" }"#.to_string(),
            ],
            "Statements(",
        ),
        (
            "an unknown generate selection",
            vec![
                "--set".to_string(),
                r#"selections.generate="unknown""#.to_string(),
            ],
            "Generate(",
        ),
        (
            "an empty destination list",
            vec!["--set".to_string(), "output.destinations=[]".to_string()],
            "Output(",
        ),
    ] {
        // Arrange
        let directory = temp_dir().join(format!(
            "chaintorrent-main-{}-{}-{name}",
            std::process::id(),
            std::thread::current()
                .name()
                .expect("the test thread is named")
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the work directory is created");
        let outcome_file = directory.join("outcome.json");
        let mut arguments = vec![
            "--set".to_string(),
            format!(
                "generate.members.solidity.foundry_root='{}'",
                directory.display()
            ),
            "--set".to_string(),
            format!(
                "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                directory.join("report.json").display()
            ),
            "--set".to_string(),
            "benchmark.iterations=1".to_string(),
            "--set".to_string(),
            "measurement.iterations=1".to_string(),
            "--set".to_string(),
            format!(
                "output.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                outcome_file.display()
            ),
        ];
        arguments.extend(refusing);

        // Act
        let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&arguments)
            .output()
            .expect("the process runs");

        // Assert
        assert!(!output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr.clone()).expect("standard error is text");
        assert!(stderr.starts_with(expected), "{name}: {stderr}");
        assert!(
            String::from_utf8(output.stdout.clone())
                .expect("standard output is text")
                .is_empty(),
            "{name}"
        );
        // an_unadmissible_value_is_refused_by_the_function_that_admits_it
    }
}

/// Contract, carried: entry `a_value_this_function_admits_is_refused_
///   with_its_own_variant` of `harness-crypto/config`; a refusal reaches
///   standard error whole inside the variant that names the document
///   path, and the process fails.
/// Arrange: `--set benchmark.iterations=0` and
///   `--set measurement.iterations=0`, each beside the standard
///   assignments.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; standard error trimmed of the trailing
///   line feed equals `BenchmarkIterations` and `MeasurementIterations`
///   in turn; standard output is empty.
/// Boundary: the process call; the real chain is `layers`, `config`,
///   then `main`.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn a_value_this_function_admits_is_refused_with_its_own_variant() {
    for (name, refusing, expected) in [
        (
            "the benchmark count",
            "benchmark.iterations=0",
            "BenchmarkIterations",
        ),
        (
            "the measurement count",
            "measurement.iterations=0",
            "MeasurementIterations",
        ),
    ] {
        // Arrange
        let directory = temp_dir().join(format!(
            "chaintorrent-main-{}-{}-{name}",
            std::process::id(),
            std::thread::current()
                .name()
                .expect("the test thread is named")
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the work directory is created");
        let outcome_file = directory.join("outcome.json");
        let arguments = vec![
            "--set".to_string(),
            format!(
                "generate.members.solidity.foundry_root='{}'",
                directory.display()
            ),
            "--set".to_string(),
            format!(
                "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                directory.join("report.json").display()
            ),
            "--set".to_string(),
            "benchmark.iterations=1".to_string(),
            "--set".to_string(),
            "measurement.iterations=1".to_string(),
            "--set".to_string(),
            format!(
                "output.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                outcome_file.display()
            ),
            "--set".to_string(),
            refusing.to_string(),
        ];

        // Act
        let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&arguments)
            .output()
            .expect("the process runs");

        // Assert
        assert!(!output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr.clone()).expect("standard error is text");
        assert_eq!(stderr.trim_end(), expected, "{name}");
        assert!(
            String::from_utf8(output.stdout.clone())
                .expect("standard output is text")
                .is_empty(),
            "{name}"
        );
        // a_value_this_function_admits_is_refused_with_its_own_variant
    }
}

/// Contract, carried: entry `the_first_refusal_is_returned_in_the_
///   stated_order` of `harness-crypto/config`; the earliest of two
///   refused values reaches standard error first, and the process fails.
/// Arrange: `benchmark.iterations=0` together with a `Selections` value,
///   and an unknown flag together with a `BenchmarkIterations` value.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; standard error begins `Selections(` for
///   the first variation and `Layers(` for the second; standard output
///   is empty.
/// Boundary: the process call; the real chain is `layers` or the
///   admission function that refuses, then `config`, then `main`.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn the_first_refusal_is_returned_in_the_stated_order() {
    for (name, refusing, expected) in [
        (
            "a selections value before a count",
            vec![
                "--set".to_string(),
                r#"selections.kem="mock""#.to_string(),
                "--set".to_string(),
                "benchmark.iterations=0".to_string(),
            ],
            "Selections(",
        ),
        (
            "an unknown flag before a count",
            vec![
                "--set".to_string(),
                "benchmark.iterations=0".to_string(),
                "--no-such-flag".to_string(),
            ],
            "Layers(",
        ),
    ] {
        // Arrange
        let directory = temp_dir().join(format!(
            "chaintorrent-main-{}-{}-{name}",
            std::process::id(),
            std::thread::current()
                .name()
                .expect("the test thread is named")
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the work directory is created");
        let outcome_file = directory.join("outcome.json");
        let mut arguments = vec![
            "--set".to_string(),
            format!(
                "generate.members.solidity.foundry_root='{}'",
                directory.display()
            ),
            "--set".to_string(),
            format!(
                "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                directory.join("report.json").display()
            ),
            "--set".to_string(),
            "benchmark.iterations=1".to_string(),
            "--set".to_string(),
            "measurement.iterations=1".to_string(),
            "--set".to_string(),
            format!(
                "output.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                outcome_file.display()
            ),
        ];
        arguments.extend(refusing);

        // Act
        let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&arguments)
            .output()
            .expect("the process runs");

        // Assert
        assert!(!output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr.clone()).expect("standard error is text");
        assert!(stderr.starts_with(expected), "{name}: {stderr}");
        assert!(
            String::from_utf8(output.stdout.clone())
                .expect("standard output is text")
                .is_empty(),
            "{name}"
        );
        // the_first_refusal_is_returned_in_the_stated_order
    }
}

/// Contract, carried: entry `a_file_and_a_flag_each_replace_a_shipped_
///   default` of `harness-crypto/config`; the destinations the last
///   layer that named `output.destinations` holds are the destinations
///   written, observed by which of standard output and a file holds the
///   outcome.
/// Arrange: a `--config` file assigning `output.destinations` to `"file"`
///   and a `--set` assignment assigning it to `"standard_output"`, in each
///   order.
/// Act:     the binary, once per order.
/// Assert:  `!status.success()`; the destination the later layer names
///   holds the refused document and the other holds none; standard error
///   is empty.
/// Boundary: the process call; the real chain is `layers`, the admission
///   functions, `config`, `run`, `output`, then `main`.
/// Mocked:   none; the filesystem, generator, and monotonic clock are real,
///   with no network endpoint reached.
#[test]
fn a_file_and_a_flag_each_replace_a_shipped_default() {
    for (name, flag_first) in [
        ("the flag before the file", true),
        ("the file before the flag", false),
    ] {
        // Arrange
        let directory = temp_dir().join(format!(
            "chaintorrent-main-{}-{}-{name}",
            std::process::id(),
            std::thread::current()
                .name()
                .expect("the test thread is named")
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the work directory is created");
        let outcome_file = directory.join("outcome.json");
        let layer = directory.join("layer.toml");
        std::fs::write(
            &layer,
            format!(
                "[output]\ndestinations = [{{ kind = \"{}\", path = '{}' }}]\n",
                DestinationKind::File.name(),
                outcome_file.display()
            ),
        )
        .expect("the layer file is written");
        let flag = vec![
            "--set".to_string(),
            format!(
                "output.destinations=[{{ kind = \"{}\" }}]",
                DestinationKind::StandardOutput.name()
            ),
        ];
        let file = vec!["--config".to_string(), layer.display().to_string()];
        let shadowed = directory.join("shadowed.json");
        let mut arguments = vec![
            "--set".to_string(),
            format!(
                "generate.members.solidity.foundry_root='{}'",
                directory.display()
            ),
            "--set".to_string(),
            format!(
                "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                directory.join("report.json").display()
            ),
            "--set".to_string(),
            "benchmark.iterations=1".to_string(),
            "--set".to_string(),
            "measurement.iterations=1".to_string(),
            "--set".to_string(),
            format!(
                "output.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                shadowed.display()
            ),
        ];
        if flag_first {
            arguments.extend(flag);
            arguments.extend(file);
        } else {
            arguments.extend(file);
            arguments.extend(flag);
        }

        // Act
        let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&arguments)
            .output()
            .expect("the process runs");

        // Assert
        assert!(!output.status.success(), "{name}");
        let stdout = String::from_utf8(output.stdout.clone()).expect("standard output is text");
        let text = if flag_first {
            assert!(stdout.is_empty(), "{name}");
            std::fs::read_to_string(&outcome_file).expect("the destination file reads")
        } else {
            assert!(!outcome_file.exists(), "{name}");
            stdout
        };
        let document: Value = serde_json::from_str(&text).expect("the destination text parses");
        assert_eq!(document["outcome"], "refused", "{name}");
        assert!(!shadowed.exists(), "{name}");
        assert!(
            String::from_utf8(output.stderr.clone())
                .expect("standard error is text")
                .is_empty(),
            "{name}"
        );
        // a_file_and_a_flag_each_replace_a_shipped_default
    }
}

/// Contract, carried: entry `the_shipped_defaults_reach_no_deployed_
///   verifier` of `harness-crypto/run`; a refused run fails the process and
///   writes every cell's outcome in declared iteration order, with compatible
///   vector files emitted and cross-curve cells incompatible.
/// Arrange: the shipped defaults with the assignments above and one file.
/// Act:     the binary, once.
/// Assert:  `!status.success()`; the file holds every cell with canonical
///   member names, compatible cells refused with vector files present and
///   cross-curve cells incompatible; standard error is empty.
/// Boundary: the process call; the real chain is `config`, `run`,
///   `output`, then `main`.
/// Mocked:   none; the filesystem, generator, and monotonic clock are real,
///   with no network endpoint reached because `deployment_records` is empty.
#[test]
fn the_shipped_defaults_reach_no_deployed_verifier() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-main-{}-{}",
        std::process::id(),
        std::thread::current()
            .name()
            .expect("the test thread is named")
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the work directory is created");
    let outcome_file = directory.join("outcome.json");
    let arguments = vec![
        "--set".to_string(),
        format!(
            "generate.members.solidity.foundry_root='{}'",
            directory.display()
        ),
        "--set".to_string(),
        format!(
            "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
            DestinationKind::File.name(),
            directory.join("report.json").display()
        ),
        "--set".to_string(),
        "benchmark.iterations=1".to_string(),
        "--set".to_string(),
        "measurement.iterations=1".to_string(),
        "--set".to_string(),
        format!(
            "output.destinations=[{{ kind = \"{}\", path = '{}' }}]",
            DestinationKind::File.name(),
            outcome_file.display()
        ),
    ];

    // Act
    let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(&arguments)
        .output()
        .expect("the process runs");

    // Assert
    assert!(!output.status.success());
    let expected_cells: Vec<_> = pairing::PAIRING_CONCRETES
        .iter()
        .copied()
        .flat_map(|concrete| {
            let declaration = pairing::lookup_pairing_declaration(
                &pairing::LookupPairingDeclarationDeps,
                pairing::LookupPairingDeclarationParams { concrete },
                pairing::LookupPairingDeclarationPayload,
            )
            .expect("a declared pairing has a declaration")
            .declaration;
            pairing::TARGET_GROUP_ENCODING_IDENTIFIERS
                .iter()
                .copied()
                .flat_map(move |target_group_encoding| {
                    encoding::ENCODING_CONCRETES
                        .iter()
                        .copied()
                        .map(move |encoding_concrete| {
                            (
                                concrete,
                                target_group_encoding,
                                encoding_concrete,
                                declaration.target_group_encoding == target_group_encoding,
                            )
                        })
                })
        })
        .collect();
    let text = std::fs::read_to_string(&outcome_file).expect("the destination file reads");
    let document: Value = serde_json::from_str(&text).expect("the destination text parses");
    assert_eq!(document["outcome"], "refused");
    let cells = document["cells"].as_array().expect("cells is an array");
    assert_eq!(cells.len(), expected_cells.len());
    for (cell, (concrete, target_group_encoding, encoding_concrete, compatible)) in
        cells.iter().zip(expected_cells.iter())
    {
        assert_eq!(cell["concrete"], concrete.name());
        assert_eq!(cell["target_group_encoding"], target_group_encoding.name());
        assert_eq!(cell["encoding"], encoding_concrete.name());
        let refusal = cell["refusal"].as_str().expect("the refusal is a string");
        if *compatible {
            assert_eq!(cell["outcome"], "refused");
            assert!(refusal.starts_with("PairingConsumer("));
            let cell_directory = directory
                .join("generated")
                .join(concrete.name())
                .join(encoding_concrete.name());
            assert!(
                std::fs::read_dir(&cell_directory)
                    .expect("the compatible cell directory reads")
                    .any(|entry| entry.expect("the cell entry reads").path().is_file()),
                "the compatible cell's vector files exist"
            );
        } else {
            assert_eq!(cell["outcome"], "incompatible");
            assert!(refusal.starts_with("Composition("));
        }
    }
    assert!(
        String::from_utf8(output.stderr.clone())
            .expect("standard error is text")
            .is_empty()
    );
    // the_shipped_defaults_reach_no_deployed_verifier
}

/// Contract, carried: entry
///   `a_run_refused_at_any_cell_is_written_with_every_cells_outcome` of
///   `harness-crypto/output`; every destination receives every cell's outcome.
/// Arrange: the shipped defaults with the assignments above and one file
///   destination and two.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; each file holds every declared cell in order
///   with canonical member names, compatible cells refused and cross-curve
///   cells incompatible; the texts equal and standard error is empty.
/// Boundary: the process call; the real chain is `run`, `render_outcome`,
///   `output`, then `main`.
/// Mocked:   none; the filesystem, generator, and monotonic clock are real,
///   with no network endpoint reached.
#[test]
fn a_run_refused_at_any_cell_is_written_with_every_cells_outcome() {
    for (name, count) in [("one destination", 1), ("two destinations", 2)] {
        // Arrange
        let directory = temp_dir().join(format!(
            "chaintorrent-main-{}-{}-{name}",
            std::process::id(),
            std::thread::current()
                .name()
                .expect("the test thread is named")
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the work directory is created");
        let files: Vec<PathBuf> = (0..count)
            .map(|index| directory.join(format!("outcome-{index}.json")))
            .collect();
        let destinations = format!(
            "[{}]",
            files
                .iter()
                .map(|file| format!(
                    "{{ kind = \"{}\", path = '{}' }}",
                    DestinationKind::File.name(),
                    file.display()
                ))
                .collect::<Vec<String>>()
                .join(", ")
        );
        let arguments = vec![
            "--set".to_string(),
            format!(
                "generate.members.solidity.foundry_root='{}'",
                directory.display()
            ),
            "--set".to_string(),
            format!(
                "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                directory.join("report.json").display()
            ),
            "--set".to_string(),
            "benchmark.iterations=1".to_string(),
            "--set".to_string(),
            "measurement.iterations=1".to_string(),
            "--set".to_string(),
            format!("output.destinations={destinations}"),
        ];

        // Act
        let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&arguments)
            .output()
            .expect("the process runs");

        // Assert
        assert!(!output.status.success(), "{name}");
        let expected_cells: Vec<_> = pairing::PAIRING_CONCRETES
            .iter()
            .copied()
            .flat_map(|concrete| {
                let declaration = pairing::lookup_pairing_declaration(
                    &pairing::LookupPairingDeclarationDeps,
                    pairing::LookupPairingDeclarationParams { concrete },
                    pairing::LookupPairingDeclarationPayload,
                )
                .expect("a declared pairing has a declaration")
                .declaration;
                pairing::TARGET_GROUP_ENCODING_IDENTIFIERS
                    .iter()
                    .copied()
                    .flat_map(move |target_group_encoding| {
                        encoding::ENCODING_CONCRETES
                            .iter()
                            .copied()
                            .map(move |encoding_concrete| {
                                (
                                    concrete,
                                    target_group_encoding,
                                    encoding_concrete,
                                    declaration.target_group_encoding == target_group_encoding,
                                )
                            })
                    })
            })
            .collect();
        let texts: Vec<String> = files
            .iter()
            .map(|file| std::fs::read_to_string(file).expect("the destination file reads"))
            .collect();
        for text in &texts {
            let document: Value = serde_json::from_str(text).expect("the destination text parses");
            assert_eq!(document["outcome"], "refused", "{name}");
            let cells = document["cells"].as_array().expect("cells is an array");
            assert_eq!(cells.len(), expected_cells.len(), "{name}");
            for (cell, (concrete, target_group_encoding, encoding_concrete, compatible)) in
                cells.iter().zip(expected_cells.iter())
            {
                assert_eq!(cell["concrete"], concrete.name(), "{name}");
                assert_eq!(
                    cell["target_group_encoding"],
                    target_group_encoding.name(),
                    "{name}"
                );
                assert_eq!(cell["encoding"], encoding_concrete.name(), "{name}");
                assert_eq!(
                    cell["outcome"],
                    if *compatible {
                        "refused"
                    } else {
                        "incompatible"
                    },
                    "{name}"
                );
            }
        }
        for pair in texts.windows(2) {
            assert_eq!(pair[0], pair[1], "{name}");
        }
        assert!(
            String::from_utf8(output.stderr.clone())
                .expect("standard error is text")
                .is_empty(),
            "{name}"
        );
        // a_run_refused_at_any_cell_is_written_with_every_cells_outcome
    }
}

/// Contract, carried: entry `every_declared_destination_kind_is_
///   admitted_to_its_own_variant` of `harness-crypto/config/admit_output`;
///   a standard output destination and a file destination each receive
///   the document.
/// Arrange: `output.destinations` of one entry named by `member.name()`, the
///   file entry's `path` beneath the arranged directory, over each member of
///   the public `DESTINATION_KINDS` named through `--set`.
/// Act:     the binary, once per member.
/// Assert:  `!status.success()`; the destination the member names holds
///   the refused document, standard output for `StandardOutput` and the
///   file for `File`; standard error is empty.
/// Boundary: the process call; the real chain is `layers`, `admit_output`,
///   `config`, `output`, then `main`.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn every_declared_destination_kind_is_admitted_to_its_own_variant() {
    for member in DESTINATION_KINDS {
        // Arrange
        let name = member.name();
        let directory = temp_dir().join(format!(
            "chaintorrent-main-{}-{}-{name}",
            std::process::id(),
            std::thread::current()
                .name()
                .expect("the test thread is named")
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the work directory is created");
        let outcome_file = directory.join("outcome.json");
        let destinations = match member {
            DestinationKind::StandardOutput => {
                format!("[{{ kind = \"{}\" }}]", member.name())
            }
            DestinationKind::File => format!(
                "[{{ kind = \"{}\", path = '{}' }}]",
                member.name(),
                outcome_file.display()
            ),
        };
        let arguments = vec![
            "--set".to_string(),
            format!(
                "generate.members.solidity.foundry_root='{}'",
                directory.display()
            ),
            "--set".to_string(),
            format!(
                "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                directory.join("report.json").display()
            ),
            "--set".to_string(),
            "benchmark.iterations=1".to_string(),
            "--set".to_string(),
            "measurement.iterations=1".to_string(),
            "--set".to_string(),
            format!("output.destinations={destinations}"),
        ];

        // Act
        let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&arguments)
            .output()
            .expect("the process runs");

        // Assert
        assert!(!output.status.success(), "{name}");
        let stdout = String::from_utf8(output.stdout.clone()).expect("standard output is text");
        let text = match member {
            DestinationKind::StandardOutput => {
                assert!(!outcome_file.exists(), "{name}");
                stdout
            }
            DestinationKind::File => {
                assert!(stdout.is_empty(), "{name}");
                std::fs::read_to_string(&outcome_file).expect("the destination file reads")
            }
        };
        let document: Value = serde_json::from_str(&text).expect("the destination text parses");
        assert_eq!(document["outcome"], "refused", "{name}");
        assert!(
            String::from_utf8(output.stderr.clone())
                .expect("standard error is text")
                .is_empty(),
            "{name}"
        );
        // every_declared_destination_kind_is_admitted_to_its_own_variant
    }
}

/// Contract, carried: entry `a_destination_list_keeps_the_order_the_
///   document_holds` of `harness-crypto/config/admit_output`; a
///   destination that is refused stops the writes after it and leaves
///   the writes before it, ending in a failure status and a line on
///   standard error.
/// Arrange: `output.destinations` of a list whose first destination is
///   the path of a directory and a list whose last destination is that
///   path.
/// Act:     the binary, once per variation.
/// Assert:  `!status.success()`; standard error begins
///   `File { path: `; the first order leaves the later file absent
///   and the reverse leaves the earlier file holding the refused
///   document; standard output is empty.
/// Boundary: the process call; the real chain is `layers`, `admit_output`,
///   `config`, `output`, then `main`.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn a_destination_list_keeps_the_order_the_document_holds() {
    for (name, refused_first) in [
        ("the path of a directory first", true),
        ("the path of a directory last", false),
    ] {
        // Arrange
        let directory = temp_dir().join(format!(
            "chaintorrent-main-{}-{}-{name}",
            std::process::id(),
            std::thread::current()
                .name()
                .expect("the test thread is named")
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the work directory is created");
        let refused = directory.join("a-directory");
        std::fs::create_dir(&refused).expect("the refused path is a directory");
        let written = directory.join("outcome.json");
        let refused_entry = format!(
            "{{ kind = \"{}\", path = '{}' }}",
            DestinationKind::File.name(),
            refused.display()
        );
        let written_entry = format!(
            "{{ kind = \"{}\", path = '{}' }}",
            DestinationKind::File.name(),
            written.display()
        );
        let destinations = if refused_first {
            format!("[{refused_entry}, {written_entry}]")
        } else {
            format!("[{written_entry}, {refused_entry}]")
        };
        let arguments = vec![
            "--set".to_string(),
            format!(
                "generate.members.solidity.foundry_root='{}'",
                directory.display()
            ),
            "--set".to_string(),
            format!(
                "report.destinations=[{{ kind = \"{}\", path = '{}' }}]",
                DestinationKind::File.name(),
                directory.join("report.json").display()
            ),
            "--set".to_string(),
            "benchmark.iterations=1".to_string(),
            "--set".to_string(),
            "measurement.iterations=1".to_string(),
            "--set".to_string(),
            format!("output.destinations={destinations}"),
        ];

        // Act
        let output = Command::new(env!("CARGO_BIN_EXE_harness-crypto"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(&arguments)
            .output()
            .expect("the process runs");

        // Assert
        assert!(!output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr.clone()).expect("standard error is text");
        assert!(stderr.starts_with("File { path: "), "{name}");
        if refused_first {
            assert!(!written.exists(), "{name}");
        } else {
            let text = std::fs::read_to_string(&written).expect("the destination file reads");
            let document: Value = serde_json::from_str(&text).expect("the destination text parses");
            assert_eq!(document["outcome"], "refused", "{name}");
        }
        assert!(
            String::from_utf8(output.stdout.clone())
                .expect("standard output is text")
                .is_empty(),
            "{name}"
        );
        // a_destination_list_keeps_the_order_the_document_holds
    }
}
