#![allow(clippy::expect_used)]

use std::env::temp_dir;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use clap::CommandFactory;

use super::interface::{ConfigArguments, ConfigDocument, LayersErrorReturn};
use super::layers;
use super::mock::{
    LayersParamsOverrides, LayersPayloadOverrides, build_layers_deps, build_layers_params,
    build_layers_payload,
};

/// Contract: Arguments refused → `Err(LayersErrorReturn::Arguments(error))`,
///   the error unchanged.
/// Arrange: a command line with the flag `--unknown`, with the expected
///   `clap::Error` independently obtained for that flag.
/// Act:     `layers`, once.
/// Assert:  the result matches `Err(LayersErrorReturn::Arguments(error))`
///   with the exact kind and rendered text of the independently obtained error.
#[test]
fn layers_returns_a_refused_flag_unchanged() {
    // Arrange
    let arguments = vec![
        OsString::from("harness-crypto"),
        OsString::from("--unknown"),
    ];
    let expected = ConfigArguments::command()
        .try_get_matches_from(arguments.clone())
        .expect_err("the flag is refused");
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(arguments),
    });
    let payload = build_layers_payload(Default::default());
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Arguments(error)) => {
            assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
            assert_eq!(error.to_string(), expected.to_string());
        }
        unexpected => panic!("expected refused arguments, got {unexpected:?}"),
    }
    // layers_returns_a_refused_flag_unchanged
}

/// Contract: Defaults refused → `Err(LayersErrorReturn::Defaults(error))`.
/// Arrange: a defaults text of `"= ="`, with the expected `toml::de::Error`
///   independently obtained by parsing that text.
/// Act:     `layers`, once.
/// Assert:  the independently obtained error equals the returned error.
#[test]
fn layers_returns_a_malformed_defaults_text_unchanged() {
    // Arrange
    let params = build_layers_params(Default::default());
    let malformed = "= =";
    let expected =
        toml::from_str::<toml::Table>(malformed).expect_err("the defaults text is malformed");
    let payload = build_layers_payload(LayersPayloadOverrides {
        defaults: Some(malformed.to_string()),
    });
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Defaults(error)) => assert_eq!(error, expected),
        unexpected => panic!("expected refused defaults, got {unexpected:?}"),
    }
    // layers_returns_a_malformed_defaults_text_unchanged
}

/// Contract: File layer → a refused read is
///   `Err(LayersErrorReturn::File { path, error })`, the error unchanged.
/// Arrange: `--config` naming a path beneath the block's directory that names
///   no file, with the expected I/O error independently obtained by reading it.
/// Act:     `layers`, once.
/// Assert:  the returned path and exact error kind and rendered text equal the
///   independently obtained values.
#[test]
fn layers_returns_an_unreadable_file_with_its_path() {
    // Arrange
    let directory: PathBuf = temp_dir().join(format!(
        "chaintorrent-layers-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let missing = directory.join("missing.toml");
    let expected = fs::read_to_string(&missing).expect_err("the file is missing");
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--config"),
            missing.clone().into_os_string(),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::File { path, error }) => {
            assert_eq!(path, missing);
            assert_eq!(error.kind(), expected.kind());
            assert_eq!(error.to_string(), expected.to_string());
        }
        unexpected => panic!("expected a refused file read, got {unexpected:?}"),
    }
    // layers_returns_an_unreadable_file_with_its_path
}

/// Contract: File text refused →
///   `Err(LayersErrorReturn::FileDocument { path, error })`.
/// Arrange: a file whose text is `"= ="`, named by `--config`, with the
///   expected TOML error independently obtained by parsing that text.
/// Act:     `layers`, once.
/// Assert:  the returned path equals the file's path and the returned error
///   equals the independently obtained error.
#[test]
fn layers_returns_a_malformed_file_with_its_path() {
    // Arrange
    let directory: PathBuf = temp_dir().join(format!(
        "chaintorrent-layers-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let file = directory.join("malformed.toml");
    fs::write(&file, "= =").expect("the file is written");
    let expected = toml::from_str::<toml::Table>("= =").expect_err("the file is malformed");
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--config"),
            file.clone().into_os_string(),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::FileDocument { path, error }) => {
            assert_eq!(path, file);
            assert_eq!(error, expected);
        }
        unexpected => panic!("expected a malformed file, got {unexpected:?}"),
    }
    // layers_returns_a_malformed_file_with_its_path
}

/// Contract: Assignment malformed →
///   `Err(LayersErrorReturn::MalformedAssignment { assignment })`.
/// Arrange: `--set` with `benchmark.iterations`.
/// Act:     `layers`, once.
/// Assert:  the result matches `Err(LayersErrorReturn::MalformedAssignment {
///   assignment })` with `assignment` equal to `"benchmark.iterations"`.
#[test]
fn layers_returns_an_assignment_without_an_equals_sign() {
    // Arrange
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--set"),
            OsString::from("benchmark.iterations"),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::MalformedAssignment { assignment }) => {
            assert_eq!(assignment, "benchmark.iterations");
        }
        unexpected => panic!("expected a malformed assignment, got {unexpected:?}"),
    }
    // layers_returns_an_assignment_without_an_equals_sign
}

/// Contract: Assignment malformed → a key that is empty once trimmed is
///   refused.
/// Arrange: `--set` with `  =3`.
/// Act:     `layers`, once.
/// Assert:  the result matches `Err(LayersErrorReturn::MalformedAssignment {
///   assignment })` with `assignment` equal to `"  =3"`.
#[test]
fn layers_returns_an_assignment_with_an_empty_key() {
    // Arrange
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--set"),
            OsString::from("  =3"),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::MalformedAssignment { assignment }) => {
            assert_eq!(assignment, "  =3");
        }
        unexpected => panic!("expected a malformed assignment, got {unexpected:?}"),
    }
    // layers_returns_an_assignment_with_an_empty_key
}

/// Contract: Assignment text refused →
///   `Err(LayersErrorReturn::Assignment { assignment, error })`.
/// Arrange: `--set` with `selections.kem=kem-b`, an unquoted string, with the
///   expected TOML error independently obtained by parsing that assignment.
/// Act:     `layers`, once.
/// Assert:  the assignment and error equal the independently obtained values.
#[test]
fn layers_returns_an_assignment_whose_value_is_not_toml() {
    // Arrange
    let malformed = "selections.kem=kem-b";
    let expected =
        toml::from_str::<toml::Table>(malformed).expect_err("the assignment value is not TOML");
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--set"),
            OsString::from(malformed),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Assignment { assignment, error }) => {
            assert_eq!(assignment, malformed);
            assert_eq!(error, expected);
        }
        unexpected => panic!("expected a refused assignment, got {unexpected:?}"),
    }
    // layers_returns_an_assignment_whose_value_is_not_toml
}

/// Contract: Document refused → an undeclared top-level key is
///   `Err(LayersErrorReturn::Document(error))`.
/// Arrange: `--set` with `undeclared=1`, with the expected TOML error obtained
///   by deserializing the independently merged document.
/// Act:     `layers`, once.
/// Assert:  the returned error equals the independently obtained error.
#[test]
fn layers_refuses_a_key_the_document_does_not_declare_at_its_top_level() {
    // Arrange
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--set"),
            OsString::from("undeclared=1"),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    let mut merged =
        toml::from_str::<toml::Table>(&payload.defaults).expect("the defaults text parses");
    merged.insert("undeclared".to_string(), toml::Value::Integer(1));
    let expected = toml::Value::Table(merged)
        .try_into::<ConfigDocument>()
        .expect_err("the document refuses the undeclared key");
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Document(error)) => assert_eq!(error, expected),
        unexpected => panic!("expected a refused document, got {unexpected:?}"),
    }
    // layers_refuses_a_key_the_document_does_not_declare_at_its_top_level
}

/// Contract: Document refused → an undeclared key in a table is refused.
/// Arrange: `--set` with `benchmark.undeclared=1`, with the expected TOML error
///   obtained by deserializing the independently merged document.
/// Act:     `layers`, once.
/// Assert:  the returned error equals the independently obtained error.
#[test]
fn layers_refuses_a_key_a_table_does_not_declare() {
    // Arrange
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--set"),
            OsString::from("benchmark.undeclared=1"),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    let mut merged =
        toml::from_str::<toml::Table>(&payload.defaults).expect("the defaults text parses");
    merged
        .get_mut("benchmark")
        .and_then(toml::Value::as_table_mut)
        .expect("the benchmark table exists")
        .insert("undeclared".to_string(), toml::Value::Integer(1));
    let expected = toml::Value::Table(merged)
        .try_into::<ConfigDocument>()
        .expect_err("the document refuses the undeclared key");
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Document(error)) => assert_eq!(error, expected),
        unexpected => panic!("expected a refused document, got {unexpected:?}"),
    }
    // layers_refuses_a_key_a_table_does_not_declare
}

/// Contract: Document refused → an undeclared key in a table nested in a
///   table is refused.
/// Arrange: `--set` with `statements.mint.undeclared="x"`, with the expected
///   TOML error obtained by deserializing the independently merged document.
/// Act:     `layers`, once.
/// Assert:  the returned error equals the independently obtained error.
#[test]
fn layers_refuses_a_key_in_a_nested_table_it_does_not_declare() {
    // Arrange
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--set"),
            OsString::from(r#"statements.mint.undeclared="x""#),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    let mut merged =
        toml::from_str::<toml::Table>(&payload.defaults).expect("the defaults text parses");
    merged
        .get_mut("statements")
        .and_then(toml::Value::as_table_mut)
        .and_then(|statements| statements.get_mut("mint"))
        .and_then(toml::Value::as_table_mut)
        .expect("the mint table exists")
        .insert(
            "undeclared".to_string(),
            toml::Value::String("x".to_string()),
        );
    let expected = toml::Value::Table(merged)
        .try_into::<ConfigDocument>()
        .expect_err("the document refuses the undeclared key");
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Document(error)) => assert_eq!(error, expected),
        unexpected => panic!("expected a refused document, got {unexpected:?}"),
    }
    // layers_refuses_a_key_in_a_nested_table_it_does_not_declare
}

/// Contract: Document refused → a defaults text that omits a required key is
///   refused.
/// Arrange: the default text obtained through `build_layers_payload` without
///   its `[benchmark]` table, supplied through `LayersPayloadOverrides`.
/// Act:     `layers`, once.
/// Assert:  the returned error equals the independently obtained error.
#[test]
fn layers_refuses_a_document_missing_a_required_key() {
    // Arrange
    let params = build_layers_params(Default::default());
    let defaults = build_layers_payload(Default::default()).defaults;
    let without_benchmark = defaults.replace("[benchmark]\niterations = 1\n", "");
    let expected = toml::Value::Table(
        toml::from_str::<toml::Table>(&without_benchmark).expect("the defaults text parses"),
    )
    .try_into::<ConfigDocument>()
    .expect_err("the document refuses the missing key");
    let payload = build_layers_payload(LayersPayloadOverrides {
        defaults: Some(without_benchmark),
    });
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Document(error)) => assert_eq!(error, expected),
        unexpected => panic!("expected a refused document, got {unexpected:?}"),
    }
    // layers_refuses_a_document_missing_a_required_key
}

/// Contract: Document refused → a value of a kind the key does not take is
///   refused.
/// Arrange: `--set` with `benchmark.iterations="three"`, with the expected
///   TOML error obtained by deserializing the independently merged document.
/// Act:     `layers`, once.
/// Assert:  the returned error equals the independently obtained error.
#[test]
fn layers_refuses_a_value_of_the_wrong_kind() {
    // Arrange
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--set"),
            OsString::from(r#"benchmark.iterations="three""#),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    let mut merged =
        toml::from_str::<toml::Table>(&payload.defaults).expect("the defaults text parses");
    merged
        .get_mut("benchmark")
        .and_then(toml::Value::as_table_mut)
        .expect("the benchmark table exists")
        .insert(
            "iterations".to_string(),
            toml::Value::String("three".to_string()),
        );
    let expected = toml::Value::Table(merged)
        .try_into::<ConfigDocument>()
        .expect_err("the document refuses the wrong kind");
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::Document(error)) => assert_eq!(error, expected),
        unexpected => panic!("expected a refused document, got {unexpected:?}"),
    }
    // layers_refuses_a_value_of_the_wrong_kind
}

/// Contract: Ordering → a layer's refusal returns before any later layer is
///   read.
/// Arrange: `--config` naming a path that names no file, then `--set` with
///   `benchmark.iterations`, with the expected I/O error independently obtained.
/// Act:     `layers`, once.
/// Assert:  the returned file error carries the missing path and exact error,
///   not the later malformed assignment.
#[test]
fn layers_stops_at_the_first_refused_layer() {
    // Arrange
    let directory: PathBuf = temp_dir().join(format!(
        "chaintorrent-layers-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let missing = directory.join("missing.toml");
    let expected = fs::read_to_string(&missing).expect_err("the file is missing");
    let params = build_layers_params(LayersParamsOverrides {
        arguments: Some(vec![
            OsString::from("harness-crypto"),
            OsString::from("--config"),
            missing.clone().into_os_string(),
            OsString::from("--set"),
            OsString::from("benchmark.iterations"),
        ]),
    });
    let payload = build_layers_payload(Default::default());
    // Act
    let result = layers(&build_layers_deps(Default::default()), params, payload);
    // Assert
    match result {
        Err(LayersErrorReturn::File { path, error }) => {
            assert_eq!(path, missing);
            assert_eq!(error.kind(), expected.kind());
            assert_eq!(error.to_string(), expected.to_string());
        }
        unexpected => panic!("expected the first refused layer, got {unexpected:?}"),
    }
    // layers_stops_at_the_first_refused_layer
}
