#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use encoding::{CanonicalFieldValue, EncodingConcrete};
use pairing::{
    AdmitPairingCompositionErrorReturn, CreatePairingErrorReturn, MockIPairingAdapterFailureMode,
    PAIRING_CONCRETES, PairingConcrete, PairingCurve, PairingDisagreement,
    SampleUniformScalarErrorReturn, TARGET_GROUP_ENCODING_IDENTIFIERS,
    TargetGroupEncodingIdentifier,
};
use proof::DeliveryRelation;
use random::{FillBytesErrorReturn, MockIRandomSourceAdapterFailureMode, RandomSourceKind};
use std::collections::BTreeMap;
use std::env::temp_dir;

use super::interface::{
    CellOutcome, PairOutcome, RunCellRefusal, RunErrorReturn, RunPairRefusal, RunSuccessReturn,
};
use super::mock::{
    RunDepsOverrides, RunParamsOverrides, build_run_deps, build_run_params, build_run_payload,
};
use super::run;
use crate::benchmark::provides::PairingBenchmarkErrorReturn;
use crate::config::provides::{AdmittedVerifierOverrides, build_admitted_verifier};
use crate::generate::provides::ContractSuiteIdentifier;
use crate::measure::provides::MeasureErrorReturn;
use crate::report::provides::{ReportDestination, ReportErrorReturn};
use crate::run::provides::{
    ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn, DeliveryProofConsumerErrorReturn,
    EncodingConsumerErrorReturn, KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
    PairingConsumerErrorReturn,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
};

/// Contract: Benchmark pairing refused, Cell pairing refused → the refusal
///   `create_pairing` returns at its admission is the pair's and each cell's
///   `Incompatible` outcome whole, and the run succeeds.
/// Arrange: the default payload with `selections.target_group_encodings`
///   overridden to `vec![TargetGroupEncodingIdentifier::Bls12381V1]`, which
///   the mock pairing concrete's `Bn254V1` declaration does not declare.
/// Act:     `run`, once.
/// Assert:  the result is `Ok`; every pair's and cell's admission refusal is
///   its `Incompatible` outcome whole.
#[test]
fn run_reports_each_pair_and_cell_whose_encoding_the_concrete_does_not_declare_as_incompatible() {
    // Arrange
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.target_group_encodings =
        vec![TargetGroupEncodingIdentifier::Bls12381V1];

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let expected_refusal =
        CreatePairingErrorReturn::Composition(AdmitPairingCompositionErrorReturn::Incompatible {
            identifier: PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds),
            disagreements: vec![PairingDisagreement::TargetGroupEncoding {
                declared: TargetGroupEncodingIdentifier::Bn254V1,
                required: TargetGroupEncodingIdentifier::Bls12381V1,
            }],
        });
    let Ok(RunSuccessReturn { benchmarks, cells }) = result else {
        panic!("incompatible pairs and cells do not refuse the run");
    };
    assert_eq!(benchmarks.len(), 1);
    let PairOutcome::Incompatible { refusal, .. } = &benchmarks[0] else {
        panic!("the pair is incompatible");
    };
    assert_eq!(refusal, &expected_refusal);
    assert_eq!(cells.len(), 1);
    for cell in cells {
        let CellOutcome::Incompatible { refusal, .. } = cell else {
            panic!("the cell is incompatible");
        };
        assert_eq!(refusal, expected_refusal);
    }
    // run_reports_each_pair_and_cell_whose_encoding_the_concrete_does_not_declare_as_incompatible
}

/// Contract: Benchmark refused → the refusal the benchmark returns is the
///   pair's `Refused` outcome whole, and the pair's cells still run.
/// Arrange: the default payload with `pairing_concretes` holding
///   `PairingConcrete::Mock(MockIPairingAdapterFailureMode::
///   SampleScalarWrongLength)`.
/// Act:     `run`, once.
/// Assert:  the result is `Err(RunErrorReturn::Cells)` whose benchmarks hold
///   the pair's sampling refusal whole and whose cells each ran.
#[test]
fn run_collects_the_benchmarks_sampling_refusal_as_the_pairs_outcome() {
    // Arrange
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.pairing_concretes = vec![PairingConcrete::Mock(
        MockIPairingAdapterFailureMode::SampleScalarWrongLength,
    )];

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, cells }) = result else {
        panic!("the refused benchmark is collected with every cell outcome");
    };
    assert_eq!(
        benchmarks,
        vec![PairOutcome::Refused {
            concrete: PairingConcrete::Mock(
                MockIPairingAdapterFailureMode::SampleScalarWrongLength
            ),
            target_group_encoding: TargetGroupEncodingIdentifier::Bn254V1,
            refusal: RunPairRefusal::Benchmark(PairingBenchmarkErrorReturn::SampleScalar(
                SampleUniformScalarErrorReturn::WrongLength {
                    expected: 64,
                    actual: 64,
                }
            )),
        }]
    );
    assert_eq!(cells.len(), 1);
    // run_collects_the_benchmarks_sampling_refusal_as_the_pairs_outcome
}

/// Contract: Benchmark refused → a refused draw is the pair's `Refused`
///   outcome whole.
/// Arrange: the default payload with `selections.random_source` overridden
///   to `RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::
///   FillBytesRefused)`.
/// Act:     `run`, once.
/// Assert:  the result matches `Err(RunErrorReturn::Benchmark(
///   PairingBenchmarkErrorReturn::FillBytes(
///   FillBytesErrorReturn::MockIRandomSourceAdapter)))`.
#[test]
fn run_collects_the_benchmarks_draw_refusal_as_the_pairs_outcome() {
    // Arrange
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.random_source =
        RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused);

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, .. }) = result else {
        panic!("the refused draw is the pair's outcome");
    };
    assert_eq!(
        benchmarks,
        vec![PairOutcome::Refused {
            concrete: PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds),
            target_group_encoding: TargetGroupEncodingIdentifier::Bn254V1,
            refusal: RunPairRefusal::Benchmark(PairingBenchmarkErrorReturn::FillBytes(
                FillBytesErrorReturn::MockIRandomSourceAdapter
            )),
        }]
    );
    // run_collects_the_benchmarks_draw_refusal_as_the_pairs_outcome
}

/// Contract: Cell consumer refused → the refusal the consumer returns for a
///   cell is that cell's outcome under `RunCellRefusal::PairingConsumer`, and
///   every cell of the selected lists still runs.
/// Arrange: the default payload with `verifier` overridden to
///   `build_admitted_verifier` of `VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused)` as `concrete` and
///   `VerifierConcreteKind::Mock` as `identifier`, and a file report
///   destination.
/// Act:     `run`, once.
/// Assert:  every cell is `CellOutcome::Refused` carrying the consumer's
///   verifier refusal under `RunCellRefusal::PairingConsumer`.
#[test]
fn run_collects_the_consumers_refusal_for_each_cell_whose_verifier_refuses() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-run-consumer-refusal-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the report directory is created");
    let report_path = directory.join("report.txt");
    let mut payload = build_run_payload(Default::default());
    payload.configuration.output.report_destinations =
        vec![ReportDestination::File { path: report_path }];
    payload.configuration.selections.verifier =
        build_admitted_verifier(AdmittedVerifierOverrides {
            concrete: Some(VerifierConcrete::Mock(
                MockIVerifierAdapterFailureMode::RpcRefused,
            )),
            identifier: Some(VerifierConcreteKind::Mock),
        });

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let Err(RunErrorReturn::Cells { cells, .. }) = result else {
        panic!("every refused cell is collected");
    };
    assert_eq!(cells.len(), 1);
    for cell in cells {
        let CellOutcome::Refused {
            concrete,
            target_group_encoding,
            encoding,
            refusal:
                RunCellRefusal::PairingConsumer(PairingConsumerErrorReturn::EncodingConsumer(
                    EncodingConsumerErrorReturn::ChainFormsConsumer(
                        ChainFormsConsumerErrorReturn::ChainConsumer(
                            ChainConsumerErrorReturn::KemConsumer(
                                KemConsumerErrorReturn::KeyAgreementConsumer(
                                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                        DeliveryProofConsumerErrorReturn::Measure(
                                            MeasureErrorReturn::Verifier {
                                                relation,
                                                error: VerifyOnChainErrorReturn::Mock(error),
                                            },
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                )),
        } = cell
        else {
            panic!("the cell carries its consumer's verifier refusal");
        };
        assert_eq!(
            concrete,
            PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
        );
        assert_eq!(
            target_group_encoding,
            TargetGroupEncodingIdentifier::Bn254V1
        );
        assert_eq!(encoding.concrete, EncodingConcrete::Mock);
        assert_eq!(relation, DeliveryRelation::Mint);
        assert_eq!(
            error,
            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
        );
    }
    // run_collects_the_consumers_refusal_for_each_cell_whose_verifier_refuses
}

/// Contract: Cell consumer refused → a refusal of the cells of the curve
///   whose typed `PairingCurve` key no deployment record holds is each of
///   their outcomes, and the cells of the recorded curve still run to
///   completion.
/// Arrange: the default payload with `pairing_concretes` holding the first
///   and last member of `PAIRING_CONCRETES`, every target-group encoding,
///   deployment records for `PairingCurve::Bls12381` alone, and a file
///   report destination.
/// Act:     `run`, once.
/// Assert:  the compatible unrecorded cell refuses at
///   `MissingDeploymentRecord { curve: PairingCurve::Bn254 }`, cross-curve
///   cells are incompatible, and the compatible recorded cell completes.
#[test]
fn run_collects_the_refusal_of_each_cell_of_the_unrecorded_curve_and_the_later_cells_still_run() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-run-unrecorded-curve-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the report directory is created");
    let report_path = directory.join("report.txt");
    let mut payload = build_run_payload(Default::default());
    payload.configuration.output.report_destinations = vec![ReportDestination::File {
        path: report_path.clone(),
    }];
    payload.configuration.selections.pairing_concretes = vec![
        PAIRING_CONCRETES[0],
        PAIRING_CONCRETES[PAIRING_CONCRETES.len() - 1],
    ];
    payload.configuration.selections.target_group_encodings =
        TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec();
    payload.configuration.deployment_records = BTreeMap::from([(
        ContractSuiteIdentifier::Evm,
        BTreeMap::from([(
            PairingCurve::Bls12381,
            CanonicalFieldValue::FixedBytes20([0x11; 20]),
        )]),
    )]);

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let Err(RunErrorReturn::Cells { cells, .. }) = result else {
        panic!("the unrecorded curve's refusal is collected with every cell");
    };
    assert_eq!(cells.len(), 4);
    match &cells[0] {
        CellOutcome::Refused {
            refusal:
                RunCellRefusal::PairingConsumer(PairingConsumerErrorReturn::EncodingConsumer(
                    EncodingConsumerErrorReturn::ChainFormsConsumer(
                        ChainFormsConsumerErrorReturn::ChainConsumer(
                            ChainConsumerErrorReturn::KemConsumer(
                                KemConsumerErrorReturn::KeyAgreementConsumer(
                                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                        DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
                                            curve,
                                        },
                                    ),
                                ),
                            ),
                        ),
                    ),
                )),
            ..
        } => assert_eq!(*curve, PairingCurve::Bn254),
        other => panic!("expected the unrecorded curve's refusal, got {other:?}"),
    }
    assert!(matches!(cells[1], CellOutcome::Incompatible { .. }));
    assert!(matches!(cells[2], CellOutcome::Incompatible { .. }));
    assert!(matches!(cells[3], CellOutcome::Completed(..)));
    assert!(report_path.is_file());
    // run_collects_the_refusal_of_each_cell_of_the_unrecorded_curve_and_the_later_cells_still_run
}

/// Contract: Cell pairing refused → the refusal `create_pairing` returns at
///   its admission for a cell is that cell's `Incompatible` outcome whole,
///   the next cell still runs, and the run succeeds.
/// Arrange: the default payload with `target_group_encodings` holding an
///   identifier the mock concrete does not declare and then the identifier
///   it declares, and a file report destination.
/// Act:     `run`, once.
/// Assert:  the incompatible pair and cell carry the admission refusal
///   whole, the declared pair and cell complete, and the report is written.
#[test]
fn run_reports_the_cell_whose_identifier_its_concrete_does_not_declare_as_incompatible() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-run-incompatible-cell-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the report directory is created");
    let report_path = directory.join("report.txt");
    let mut payload = build_run_payload(Default::default());
    payload.configuration.output.report_destinations = vec![ReportDestination::File {
        path: report_path.clone(),
    }];
    payload.configuration.selections.target_group_encodings = vec![
        TargetGroupEncodingIdentifier::Bls12381V1,
        TargetGroupEncodingIdentifier::Bn254V1,
    ];

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let expected_refusal =
        CreatePairingErrorReturn::Composition(AdmitPairingCompositionErrorReturn::Incompatible {
            identifier: PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds),
            disagreements: vec![PairingDisagreement::TargetGroupEncoding {
                declared: TargetGroupEncodingIdentifier::Bn254V1,
                required: TargetGroupEncodingIdentifier::Bls12381V1,
            }],
        });
    let Ok(RunSuccessReturn { benchmarks, cells }) = result else {
        panic!("an incompatible cell does not refuse the run");
    };
    assert_eq!(benchmarks.len(), 2);
    match &benchmarks[0] {
        PairOutcome::Incompatible {
            target_group_encoding,
            refusal,
            ..
        } => {
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bls12381V1
            );
            assert_eq!(refusal, &expected_refusal);
        }
        other => panic!("expected the incompatible pair, got {other:?}"),
    }
    assert!(matches!(benchmarks[1], PairOutcome::Completed(..)));
    assert_eq!(cells.len(), 2);
    match &cells[0] {
        CellOutcome::Incompatible {
            concrete,
            target_group_encoding,
            encoding,
            refusal,
        } => {
            assert_eq!(
                *concrete,
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
            );
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bls12381V1
            );
            assert_eq!(encoding.concrete, EncodingConcrete::Mock);
            assert_eq!(refusal, &expected_refusal);
        }
        other => panic!("expected the incompatible cell, got {other:?}"),
    }
    assert!(matches!(cells[1], CellOutcome::Completed(..)));
    assert!(report_path.is_file());
    // run_reports_the_cell_whose_identifier_its_concrete_does_not_declare_as_incompatible
}

/// Contract: Cell reported → the refusal `report` returns is that cell's
///   outcome under `RunCellRefusal::Report`, and every cell still runs.
/// Arrange: the default payload with `report_destinations` holding a file
///   destination whose path lies in a directory that does not exist.
/// Act:     `run`, once.
/// Assert:  every cell is `CellOutcome::Refused` carrying
///   `RunCellRefusal::Report(ReportErrorReturn::File { path, error })`,
///   with the path and independently retained write error compared.
#[test]
fn run_collects_the_reports_refusal_as_each_cells_outcome() {
    // Arrange
    let missing = temp_dir().join(format!(
        "chaintorrent-run-report-refusal-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&missing);
    let report_path = missing.join("report.txt");
    let mut payload = build_run_payload(Default::default());
    payload.configuration.output.report_destinations = vec![ReportDestination::File {
        path: report_path.clone(),
    }];
    let expected_error = std::fs::write(&report_path, "independent")
        .expect_err("the missing directory refuses the independent write");

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let Err(RunErrorReturn::Cells { cells, .. }) = result else {
        panic!("every report refusal is collected as its cell's outcome");
    };
    assert_eq!(cells.len(), 1);
    for cell in cells {
        let CellOutcome::Refused {
            refusal: RunCellRefusal::Report(ReportErrorReturn::File { path, error }),
            ..
        } = cell
        else {
            panic!("the cell carries its report refusal");
        };
        assert_eq!(path, report_path);
        assert_eq!(error.kind(), expected_error.kind());
        assert_eq!(error.to_string(), expected_error.to_string());
    }
    // run_collects_the_reports_refusal_as_each_cells_outcome
}

/// Contract: Ordering → a pair's refusal is its outcome and the cells of its
///   pair still run, every pair's and cell's outcome carried once in
///   iteration order.
/// Arrange: the default payload with `pairing_concretes` holding
///   `PairingConcrete::Mock(MockIPairingAdapterFailureMode::
///   SampleScalarWrongLength)` and `verifier` refusing on chain.
/// Act:     `run`, once.
/// Assert:  the result is `Err(RunErrorReturn::Cells)` holding each pair's
///   benchmark refusal and each cell's consumer refusal once in iteration
///   order.
#[test]
fn run_collects_the_pairs_refusal_and_each_cells_outcome_once_in_iteration_order() {
    // Arrange
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.pairing_concretes = vec![PairingConcrete::Mock(
        MockIPairingAdapterFailureMode::SampleScalarWrongLength,
    )];
    payload.configuration.selections.verifier =
        build_admitted_verifier(AdmittedVerifierOverrides {
            concrete: Some(VerifierConcrete::Mock(
                MockIVerifierAdapterFailureMode::RpcRefused,
            )),
            identifier: Some(VerifierConcreteKind::Mock),
        });

    // Act
    let result = run(
        &build_run_deps(RunDepsOverrides),
        build_run_params(RunParamsOverrides),
        payload,
    );

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, cells }) = result else {
        panic!("the pair and its cells each carry their own refusal");
    };
    assert_eq!(benchmarks.len(), 1);
    match &benchmarks[0] {
        PairOutcome::Refused {
            concrete,
            target_group_encoding,
            refusal: RunPairRefusal::Benchmark(..),
        } => {
            assert_eq!(
                *concrete,
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::SampleScalarWrongLength)
            );
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bn254V1
            );
        }
        other => panic!("expected the pair's benchmark refusal, got {other:?}"),
    }
    assert_eq!(cells.len(), 1);
    match &cells[0] {
        CellOutcome::Refused {
            concrete,
            target_group_encoding,
            encoding,
            refusal: RunCellRefusal::PairingConsumer(..),
        } => {
            assert_eq!(
                *concrete,
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::SampleScalarWrongLength)
            );
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bn254V1
            );
            assert_eq!(encoding.concrete, EncodingConcrete::Mock);
        }
        other => panic!("expected the cell's consumer refusal, got {other:?}"),
    }
    // run_collects_the_pairs_refusal_and_each_cells_outcome_once_in_iteration_order
}
