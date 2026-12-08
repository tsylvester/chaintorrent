#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::num::NonZeroU32;
use encoding::EncodingConcrete;
use pairing::{
    MockIPairingAdapterFailureMode, PairingConcrete, PairingCurve, TargetGroupEncodingIdentifier,
};
use serde_json::{Value, json};
use std::env::temp_dir;
use std::path::PathBuf;

use super::interface::{CellOutcome, PairOutcome};
use super::mock::{
    RunDepsOverrides, RunParamsOverrides, RunPayloadOverrides, build_run_deps, build_run_params,
    build_run_payload,
};
use super::run;
use crate::generate::provides::{EmittedFileOverrides, VectorKind, build_emitted_file};
use crate::report::provides::{
    ReportDefaultsOverrides, ReportDestination, ReportTextConstructorParamsOverrides,
    build_report_defaults, build_report_text,
};

/// Contract: Benchmark measured → each pair's benchmark runs with the
///   configured count and its measurement is the pair's outcome.
/// Arrange: the default payload with `benchmark_iterations` of `3`, a count
///   other than the builder's default.
/// Act:     `run`, once.
/// Assert:  the result is `Ok`; `benchmarks` holds one
///   `PairOutcome::Completed` per selected pair in iteration order, each
///   `concrete` and `target_group_encoding` equal to the pair's members and
///   each `measurement`'s `iterations.get()` equals `3`.
#[test]
fn run_returns_the_measurement_of_each_pair() {
    // Arrange
    let mut payload = build_run_payload(Default::default());
    payload.configuration.benchmark_iterations = NonZeroU32::new(3).unwrap();

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [PairOutcome::Completed(outcome)] = success.benchmarks.as_slice() else {
        panic!("one completed benchmark outcome is returned");
    };
    assert_eq!(
        outcome.concrete,
        PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
    );
    assert_eq!(
        outcome.target_group_encoding,
        TargetGroupEncodingIdentifier::Bn254V1
    );
    assert_eq!(outcome.measurement.iterations.get(), 3);
    // run_returns_the_measurement_of_each_pair
}

/// Contract: Cell outcome → each cell's outcome holds that cell's pairing
///   concrete, identifier, and encoding and the measurement its consumer
///   returned, in iteration order.
/// Arrange: the default payload with `measurement.iterations` of `5`.
/// Act:     `run`, once.
/// Assert:  `cells` holds one `CellOutcome::Completed` per cell the selected
///   lists produce, in iteration order, each outcome's `concrete`,
///   `target_group_encoding`, and `encoding` equal to the cell's members, and
///   each outcome's `measurement.iterations.get()` equals `5`.
#[test]
fn run_returns_each_cells_members_and_measurement_in_iteration_order() {
    // Arrange
    let mut payload = build_run_payload(Default::default());
    payload.configuration.measurement.iterations = NonZeroU32::new(5).unwrap();

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [CellOutcome::Completed(outcome)] = success.cells.as_slice() else {
        panic!("one completed cell outcome is returned");
    };
    assert_eq!(
        outcome.concrete,
        PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
    );
    assert_eq!(
        outcome.target_group_encoding,
        TargetGroupEncodingIdentifier::Bn254V1
    );
    assert_eq!(outcome.encoding.concrete, EncodingConcrete::Mock);
    assert_eq!(outcome.measurement.iterations.get(), 5);
    // run_returns_each_cells_members_and_measurement_in_iteration_order
}

/// Contract: Cell reported → the report is called with the configured
///   destinations, the cell's typed `PairingCurve`, `PairingConcrete`, and
///   `EncodingConcrete`, the configured conditions, and the configured
///   defaults, and its document is the cell's report.
/// Arrange: the default payload with `output` overridden so
///   `report_destinations` holds one file destination, `measurement`
///   conditions `"conditions-a"`, and `report` defaults built through
///   `build_report_defaults` with `piece_group_size:
///   NonZeroU32::new(16_384)` and `primary_curve:
///   Some(PairingCurve::Bn254)`.
/// Act:     `run`, once.
/// Assert:  the file read back equals the last cell's `report.document`, and
///   the document parsed with `serde_json::from_str::<Value>` holds the
///   cell's canonical names, configured conditions, and configured defaults.
#[test]
fn run_reports_each_completed_cell_to_the_configured_destination_with_its_names() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-run-reports-each-completed-cell-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the report directory is created");
    let report_path = directory.join("report.txt");
    let mut payload = build_run_payload(Default::default());
    payload.configuration.measurement.conditions =
        build_report_text(ReportTextConstructorParamsOverrides {
            text: Some("conditions-a".to_string()),
        });
    payload.configuration.output.report_destinations = vec![ReportDestination::File {
        path: report_path.clone(),
    }];
    payload.configuration.report.defaults = build_report_defaults(ReportDefaultsOverrides {
        piece_group_size: NonZeroU32::new(16_384),
        primary_curve: Some(PairingCurve::Bn254),
    });

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [CellOutcome::Completed(outcome)] = success.cells.as_slice() else {
        panic!("one completed cell outcome is returned");
    };
    let written = std::fs::read_to_string(&report_path).expect("the report file is written");
    assert_eq!(written, outcome.report.document);
    let document: Value = serde_json::from_str(&written).expect("the document is JSON");
    assert_eq!(document["curve"], Value::from("bn254"));
    assert_eq!(document["pairing_concrete"], Value::from("mock"));
    assert_eq!(document["encoding"], Value::from("mock"));
    assert_eq!(document["conditions"], Value::from("conditions-a"));
    assert_eq!(
        document["defaults_in_force"],
        json!({ "piece_group_size_bytes": 16384, "primary_curve": "bn254" })
    );
    // run_reports_each_completed_cell_to_the_configured_destination_with_its_names
}

/// Contract: Cell outcome → the files in a cell's outcome are the files the
///   consumer returned for that cell, in write order.
/// Arrange: the default payload, whose mock generate concrete returns all
///   five expected `EmittedFile` records built by `build_emitted_file` with
///   their kinds and canonical `VectorKind::name()` paths.
/// Act:     `run`, once.
/// Assert:  each completed cell's `files` equals the expected files in that
///   order by `assert_eq!`.
#[test]
fn run_returns_the_files_each_cells_consumer_returned() {
    // Arrange
    let payload = build_run_payload(RunPayloadOverrides::default());
    let expected_files = vec![
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("g1_addition")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1MultiScalarMultiplication)),
            path: Some(PathBuf::from("g1_multi_scalar_multiplication")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::HashToScalar)),
            path: Some(PathBuf::from("hash_to_scalar")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::DecodeRejection)),
            path: Some(PathBuf::from("decode_rejection")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::IdentityMapping)),
            path: Some(PathBuf::from("identity_mapping")),
            purposes: Some(Vec::new()),
        }),
    ];

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [CellOutcome::Completed(outcome)] = success.cells.as_slice() else {
        panic!("one completed cell outcome is returned");
    };
    assert_eq!(outcome.files, expected_files);
    // run_returns_the_files_each_cells_consumer_returned
}
