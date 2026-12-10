#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Private-surface enumeration:
//   `the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell`
//       proven by the block of the same name.
//   `each_cell_is_composed_with_the_deployment_record_its_curves_name_looks_up`
//       proven by the block of the same name; also proves
//       `the_deployment_record_is_read_beneath_the_verifier_members_contract_suite_and_the_curve`,
//       `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission`, and
//       `the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them`.
//   `an_incompatible_cell_is_its_outcome_and_the_next_cell_runs`
//       proven by the block of the same name.
//   `each_completed_cell_is_reported_under_its_names_with_the_configured_defaults`
//       proven by the block of the same name.
//   `a_pairs_refusal_of_a_stage_before_its_cells_is_its_outcome_whole`
//       proven by the block of the same name.
//   `every_refused_cell_is_its_outcome_once_in_iteration_order`
//       proven by the block of the same name.

use chain::{
    CreateChainAdapter, FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantityOverrides,
    LookupChainDeclarationAdapter, build_fee_description, build_fee_entry, build_fee_quantity,
};
use chain_forms::CreateChainFormsAdapter;
use core::num::NonZeroU32;
use encoding::{CanonicalFieldValue, CreateEncodingAdapter, ENCODING_CONCRETES};
use envelope::{CreateKeyAgreementAdapter, LookupEnvelopeDeclarationAdapter};
use hash_to_scalar::CreateHashToScalarAdapter;
use kem::CreateKemAdapter;
use pairing::{
    AdmitPairingCompositionErrorReturn, CreatePairingAdapter, CreatePairingErrorReturn,
    LookupPairingDeclarationAdapter, LookupPairingDeclarationDeps, LookupPairingDeclarationParams,
    LookupPairingDeclarationPayload, MockIPairingAdapterFailureMode, PAIRING_CONCRETES,
    PairingConcrete, PairingCurve, PairingDisagreement, SampleUniformScalarErrorReturn,
    TARGET_GROUP_ENCODING_IDENTIFIERS, TargetGroupEncodingIdentifier, lookup_pairing_declaration,
};
use proof::CreateDeliveryProofAdapter;
use random::{
    CreateRandomSourceAdapter, FillBytesErrorReturn, MockIRandomSourceAdapterFailureMode,
    RandomSourceKind,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::env::temp_dir;
use std::path::{Path, PathBuf};

use super::interface::{
    CellOutcome, PairOutcome, RunCellRefusal, RunDeps, RunErrorReturn, RunPairRefusal, RunParams,
    RunPayload, RunSuccessReturn,
};
use super::run;
use crate::benchmark::provides::PairingBenchmarkErrorReturn;
use crate::config::provides::{
    AdmittedDeploymentRecords, AdmittedEncoding, AdmittedGenerate, AdmittedGenerateOverrides,
    AdmittedOutputOverrides, AdmittedSelectionsOverrides, AdmittedVerifierOverrides,
    HarnessConfiguration, HarnessConfigurationOverrides, MeasurementSettings, ReportSettings,
    build_admitted_chain, build_admitted_generate, build_admitted_output,
    build_admitted_selections, build_admitted_verifier, build_harness_configuration,
};
use crate::delivery::provides::{MintAdapter, TransferAdapter};
use crate::generate::provides::{
    AdmitGenerateCompositionAdapter, ContractSuiteIdentifier, CreateGenerateAdapter,
    GENERATE_CONCRETES, LookupGenerateDeclarationAdapter, build_generate_concrete,
    build_generate_kind_configurations,
};
use crate::measure::provides::MeasureAdapter;
use crate::report::provides::{
    ReportAdapter, ReportAdjustmentOverrides, ReportDefaultsOverrides, ReportDestination,
    ReportTextConstructorParamsOverrides, build_report_adjustment, build_report_defaults,
    build_report_text,
};
use crate::run::provides::{
    AdmitContextsAdapter, ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn,
    DeliveryProofConsumerErrorReturn, EncodingConsumerErrorReturn, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn, PairingConsumerErrorReturn,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionAdapter, CreateVerifierAdapter, LookupVerifierDeclarationAdapter,
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind, VerifyCost,
    VerifyCostOverrides, build_verify_cost,
};

fn real_run_deps() -> RunDeps<
    'static,
    CreateRandomSourceAdapter,
    LookupChainDeclarationAdapter,
    LookupPairingDeclarationAdapter,
    CreatePairingAdapter,
    ReportAdapter,
    MintAdapter,
    TransferAdapter,
    MeasureAdapter,
    LookupGenerateDeclarationAdapter,
    AdmitVerifierCompositionAdapter,
    AdmitGenerateCompositionAdapter,
    CreateGenerateAdapter,
    CreateVerifierAdapter,
    LookupEnvelopeDeclarationAdapter,
    CreateDeliveryProofAdapter,
    CreateKeyAgreementAdapter,
    AdmitContextsAdapter,
    CreateKemAdapter,
    CreateChainAdapter,
    CreateChainFormsAdapter,
    CreateHashToScalarAdapter,
    LookupVerifierDeclarationAdapter,
    CreateEncodingAdapter,
> {
    RunDeps {
        create_random_source: &CreateRandomSourceAdapter,
        lookup_chain_declaration: &LookupChainDeclarationAdapter,
        lookup_pairing_declaration: &LookupPairingDeclarationAdapter,
        create_pairing: &CreatePairingAdapter,
        report: &ReportAdapter,
        mint_adapter: &MintAdapter,
        transfer_adapter: &TransferAdapter,
        measure: &MeasureAdapter,
        lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
        admit_verifier_composition: &AdmitVerifierCompositionAdapter,
        admit_generate_composition: &AdmitGenerateCompositionAdapter,
        create_generate: &CreateGenerateAdapter,
        create_verifier: &CreateVerifierAdapter,
        lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
        create_delivery_proof: &CreateDeliveryProofAdapter,
        create_key_agreement: &CreateKeyAgreementAdapter,
        admit_contexts: &AdmitContextsAdapter,
        create_kem: &CreateKemAdapter,
        create_chain: &CreateChainAdapter,
        create_chain_forms: &CreateChainFormsAdapter,
        create_hash_to_scalar: &CreateHashToScalarAdapter,
        lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
        create_encoding: &CreateEncodingAdapter,
    }
}

/// A fresh directory unique to one integration block and this process.
fn work_directory(name: &str) -> PathBuf {
    let directory = temp_dir().join(format!("chaintorrent-run-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the work directory is created");
    directory
}

fn declaration(concrete: PairingConcrete) -> pairing::PairingDeclaration {
    let Ok(lookup) = lookup_pairing_declaration(
        &LookupPairingDeclarationDeps,
        LookupPairingDeclarationParams { concrete },
        LookupPairingDeclarationPayload,
    );
    lookup.declaration
}

fn selections(
    pairing_concretes: Vec<PairingConcrete>,
    target_group_encodings: Vec<TargetGroupEncodingIdentifier>,
) -> crate::config::provides::AdmittedSelections {
    build_admitted_selections(AdmittedSelectionsOverrides {
        random_source: Some(RandomSourceKind::OperatingSystem),
        chain: Some(build_admitted_chain(Default::default())),
        verifier: Some(build_admitted_verifier(AdmittedVerifierOverrides {
            concrete: Some(VerifierConcrete::Mock(
                MockIVerifierAdapterFailureMode::NoFailure,
            )),
            identifier: Some(VerifierConcreteKind::Mock),
        })),
        pairing_concretes: Some(pairing_concretes),
        target_group_encodings: Some(target_group_encodings),
        encodings: Some(
            ENCODING_CONCRETES
                .iter()
                .map(|concrete| AdmittedEncoding {
                    concrete: *concrete,
                })
                .collect(),
        ),
        ..Default::default()
    })
}

fn default_generate() -> AdmittedGenerate {
    build_admitted_generate(AdmittedGenerateOverrides {
        concrete: Some(build_generate_concrete(
            GENERATE_CONCRETES[0],
            crate::generate::provides::GenerateConcreteOverrides,
        )),
        identifier: Some(GENERATE_CONCRETES[0]),
        kinds: Some(build_generate_kind_configurations(
            GENERATE_CONCRETES[0],
            crate::generate::provides::GenerateKindConfigurationsOverrides,
        )),
    })
}

fn deployment_records_for(concretes: &[PairingConcrete]) -> AdmittedDeploymentRecords {
    let records = concretes
        .iter()
        .map(|concrete| {
            (
                declaration(*concrete).curve,
                CanonicalFieldValue::FixedBytes20([0x11; 20]),
            )
        })
        .collect();
    BTreeMap::from([(ContractSuiteIdentifier::Evm, records)])
}

/// The real-family configuration shared by the private integration cases.
fn configuration(
    directory: &Path,
    overrides: HarnessConfigurationOverrides,
) -> HarnessConfiguration {
    let selections = overrides.selections.unwrap_or_else(|| {
        selections(
            PAIRING_CONCRETES.to_vec(),
            TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec(),
        )
    });
    let deployment_records = overrides
        .deployment_records
        .unwrap_or_else(|| deployment_records_for(&selections.pairing_concretes));
    let generate = overrides.generate.or_else(|| Some(default_generate()));
    let output = overrides.output.or_else(|| {
        Some(build_admitted_output(AdmittedOutputOverrides {
            report_destinations: Some(vec![ReportDestination::File {
                path: directory.join("report.txt"),
            }]),
            ..Default::default()
        }))
    });
    build_harness_configuration(HarnessConfigurationOverrides {
        selections: Some(selections),
        deployment_records: Some(deployment_records),
        generate,
        output,
        ..overrides
    })
}

fn expected_cost() -> VerifyCost {
    build_verify_cost(VerifyCostOverrides {
        description: Some(build_fee_description(FeeDescriptionOverrides {
            entries: Some(vec![
                build_fee_entry(FeeEntryOverrides {
                    name: Some("execution_gas"),
                    unit: Some("gas"),
                    quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(1) })),
                }),
                build_fee_entry(FeeEntryOverrides {
                    name: Some("l1_data_fee"),
                    unit: Some("wei"),
                    quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(2) })),
                }),
            ]),
        })),
    })
}

fn incompatible_refusal(
    concrete: PairingConcrete,
    required: TargetGroupEncodingIdentifier,
) -> CreatePairingErrorReturn {
    CreatePairingErrorReturn::Composition(AdmitPairingCompositionErrorReturn::Incompatible {
        identifier: concrete,
        disagreements: vec![PairingDisagreement::TargetGroupEncoding {
            declared: declaration(concrete).target_group_encoding,
            required,
        }],
    })
}

/// Contract: the run returns one benchmark outcome per pair and one outcome
///   per cell in iteration order, completed where the declaration's target
///   group matches and incompatible on cross-curve pairs and cells.
/// Arrange: the real pairing, target-group, and encoding lists in configured
///   order and reversed order, with benchmark iterations `3` and measurement
///   iterations `5`.
/// Act:     `run`, once per case.
/// Assert:  `Ok(RunSuccessReturn { benchmarks, cells })`; completed cells
///   carry independent `VerifyCost` values and incompatible outcomes carry
///   `CreatePairingErrorReturn::Composition` by `assert_eq!`.
/// Boundary: the private call `run` through the real composition route.
/// Mocked: the verifier family's mock concrete; the filesystem, OS generator,
///   and monotonic clock are real.
#[test]
fn the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell() {
    for (name, reversed) in [("configured order", false), ("reversed order", true)] {
        // Arrange
        let directory = work_directory("matrix");
        let mut concretes = PAIRING_CONCRETES.to_vec();
        let mut target_group_encodings = TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec();
        let mut encodings = ENCODING_CONCRETES.to_vec();
        if reversed {
            concretes.reverse();
            target_group_encodings.reverse();
            encodings.reverse();
        }
        let mut expected_pairs = Vec::new();
        let mut expected_cells = Vec::new();
        for concrete in &concretes {
            for target_group_encoding in &target_group_encodings {
                expected_pairs.push((*concrete, *target_group_encoding));
                for encoding in &encodings {
                    expected_cells.push((
                        *concrete,
                        *target_group_encoding,
                        AdmittedEncoding {
                            concrete: *encoding,
                        },
                    ));
                }
            }
        }
        let expected_cost = expected_cost();
        let mut admitted_selections = selections(concretes, target_group_encodings);
        admitted_selections.encodings = encodings
            .iter()
            .map(|concrete| AdmittedEncoding {
                concrete: *concrete,
            })
            .collect();
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(admitted_selections),
                    benchmark_iterations: NonZeroU32::new(3),
                    measurement: Some(MeasurementSettings {
                        iterations: NonZeroU32::new(5).unwrap(),
                        conditions: build_report_text(Default::default()),
                    }),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { benchmarks, cells }) = result else {
            panic!("{name}: incompatible outcomes do not refuse the run");
        };
        assert_eq!(benchmarks.len(), expected_pairs.len(), "{name}");
        for (outcome, (concrete, target_group_encoding)) in
            benchmarks.iter().zip(expected_pairs.iter())
        {
            if declaration(*concrete).target_group_encoding == *target_group_encoding {
                let PairOutcome::Completed(outcome) = outcome else {
                    panic!("{name}: the compatible pair completes");
                };
                assert_eq!(outcome.concrete, *concrete, "{name}");
                assert_eq!(
                    outcome.target_group_encoding, *target_group_encoding,
                    "{name}"
                );
                assert_eq!(outcome.measurement.iterations.get(), 3, "{name}");
            } else {
                assert_eq!(
                    outcome,
                    &PairOutcome::Incompatible {
                        concrete: *concrete,
                        target_group_encoding: *target_group_encoding,
                        refusal: incompatible_refusal(*concrete, *target_group_encoding),
                    },
                    "{name}"
                );
            }
        }
        assert_eq!(cells.len(), expected_cells.len(), "{name}");
        for (outcome, (concrete, target_group_encoding, encoding)) in
            cells.iter().zip(expected_cells.iter())
        {
            if declaration(*concrete).target_group_encoding == *target_group_encoding {
                let CellOutcome::Completed(outcome) = outcome else {
                    panic!("{name}: the compatible cell completes");
                };
                assert_eq!(outcome.concrete, *concrete, "{name}");
                assert_eq!(
                    outcome.target_group_encoding, *target_group_encoding,
                    "{name}"
                );
                assert_eq!(outcome.encoding, *encoding, "{name}");
                assert!(!outcome.files.is_empty(), "{name}");
                assert_eq!(outcome.measurement.iterations.get(), 5, "{name}");
                assert_eq!(outcome.measurement.costs.mint, expected_cost, "{name}");
                assert_eq!(outcome.measurement.costs.transfer, expected_cost, "{name}");
            } else {
                let CellOutcome::Incompatible {
                    concrete: actual_concrete,
                    target_group_encoding: actual_target,
                    encoding: actual_encoding,
                    refusal,
                } = outcome
                else {
                    panic!("{name}: the cross-curve cell is incompatible");
                };
                assert_eq!(actual_concrete, concrete, "{name}");
                assert_eq!(actual_target, target_group_encoding, "{name}");
                assert_eq!(actual_encoding, encoding, "{name}");
                assert_eq!(
                    refusal,
                    &incompatible_refusal(*concrete, *target_group_encoding),
                    "{name}"
                );
            }
        }
    }
    // the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell
}

/// Contract: each cell is composed with the deployment record beneath its
///   verifier member's contract suite and typed `PairingCurve`; compatible
///   recorded cells complete, compatible unrecorded cells refuse after
///   emission at `MissingDeploymentRecord`, and cross-curve cells are
///   incompatible.
/// Arrange: all real concretes and target-group identifiers, with the
///   deployment record swapped between the two declared curves.
/// Act:     `run`, once per case.
/// Assert:  `Err(RunErrorReturn::Cells)` carries every cell's outcome;
///   `MissingDeploymentRecord { curve }` is compared by `assert_eq!`, and
///   the recorded cells' report file is present.
/// Boundary: the private call `run` through the deployment-record route.
/// Mocked: the verifier family's mock concrete; the filesystem, OS generator,
///   and monotonic clock are real.
#[test]
fn each_cell_is_composed_with_the_deployment_record_its_curves_name_looks_up() {
    for (name, recorded_curve) in [
        ("bn254 recorded", PairingCurve::Bn254),
        ("bls12381 recorded", PairingCurve::Bls12381),
    ] {
        // Arrange
        let directory = work_directory("deployment-records");
        let report_path = directory.join("report.txt");
        let concretes = PAIRING_CONCRETES.to_vec();
        let target_group_encodings = TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec();
        let mut expected_cells = Vec::new();
        for concrete in &concretes {
            for target_group_encoding in &target_group_encodings {
                for encoding in ENCODING_CONCRETES {
                    expected_cells.push((
                        *concrete,
                        *target_group_encoding,
                        AdmittedEncoding {
                            concrete: *encoding,
                        },
                    ));
                }
            }
        }
        let deployment_records = BTreeMap::from([(
            ContractSuiteIdentifier::Evm,
            BTreeMap::from([(
                recorded_curve,
                CanonicalFieldValue::FixedBytes20([0x11; 20]),
            )]),
        )]);
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    deployment_records: Some(deployment_records),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Err(RunErrorReturn::Cells { cells, .. }) = result else {
            panic!("{name}: the unrecorded curve's cells refuse");
        };
        assert_eq!(cells.len(), expected_cells.len(), "{name}");
        for (outcome, (concrete, target_group_encoding, encoding)) in
            cells.iter().zip(expected_cells.iter())
        {
            let curve = declaration(*concrete).curve;
            if declaration(*concrete).target_group_encoding != *target_group_encoding {
                let CellOutcome::Incompatible { refusal, .. } = outcome else {
                    panic!("{name}: the cross-curve cell is incompatible");
                };
                assert_eq!(
                    refusal,
                    &incompatible_refusal(*concrete, *target_group_encoding),
                    "{name}"
                );
            } else if curve == recorded_curve {
                assert!(matches!(outcome, CellOutcome::Completed(..)), "{name}");
            } else {
                match outcome {
                    CellOutcome::Refused {
                        refusal: RunCellRefusal::PairingConsumer(
                            PairingConsumerErrorReturn::EncodingConsumer(
                                EncodingConsumerErrorReturn::ChainFormsConsumer(
                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                        ChainConsumerErrorReturn::KemConsumer(
                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                    DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
                                                        curve: missing_curve,
                                                    },
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                        ..
                    } => assert_eq!(*missing_curve, curve, "{name}"),
                    other => panic!("{name}: expected a missing-record refusal, got {other:?}"),
                }
            }
            assert_eq!(
                match outcome {
                    CellOutcome::Completed(outcome) => &outcome.encoding,
                    CellOutcome::Incompatible { encoding, .. }
                    | CellOutcome::Refused { encoding, .. } => encoding,
                },
                encoding,
                "{name}"
            );
        }
        assert!(report_path.is_file(), "{name}");
    }
    // each_cell_is_composed_with_the_deployment_record_its_curves_name_looks_up
}

/// Contract: an incompatible pair and each of its cells carry the pairing
///   admission's `TargetGroupEncoding` disagreement as their `Incompatible`
///   outcome, the next pair and cell still run, and the run succeeds.
/// Arrange: every real pairing concrete, with its mismatched target-group
///   identifier at the first list position and at the last.
/// Act:     `run`, once per concrete and list-position case.
/// Assert:  `Ok`; the mismatched pair and cells carry
///   `CreatePairingErrorReturn::Composition` by `assert_eq!`, and every
///   declared-target pair and cell completes with its report written.
/// Boundary: the private call `run` through pairing composition admission.
/// Mocked: the verifier family's mock concrete; the filesystem, OS generator,
///   and monotonic clock are real.
#[test]
fn an_incompatible_cell_is_its_outcome_and_the_next_cell_runs() {
    for concrete in PAIRING_CONCRETES {
        for mismatched_first in [true, false] {
            // Arrange
            let directory = work_directory("incompatible-cell");
            let report_path = directory.join("report.txt");
            let declared = declaration(*concrete).target_group_encoding;
            let mismatched = TARGET_GROUP_ENCODING_IDENTIFIERS
                .iter()
                .copied()
                .find(|identifier| *identifier != declared)
                .expect("a second target-group identifier is declared");
            let target_group_encodings = if mismatched_first {
                vec![mismatched, declared]
            } else {
                vec![declared, mismatched]
            };
            let expected_refusal = incompatible_refusal(*concrete, mismatched);
            let payload = RunPayload {
                configuration: configuration(
                    &directory,
                    HarnessConfigurationOverrides {
                        selections: Some(selections(
                            vec![*concrete],
                            target_group_encodings.clone(),
                        )),
                        ..Default::default()
                    },
                ),
            };

            // Act
            let result = run(&real_run_deps(), RunParams, payload);

            // Assert
            let Ok(RunSuccessReturn { benchmarks, cells }) = result else {
                panic!("incompatible outcomes do not refuse the run");
            };
            assert_eq!(benchmarks.len(), 2);
            for (outcome, target_group_encoding) in
                benchmarks.iter().zip(target_group_encodings.iter())
            {
                if *target_group_encoding == mismatched {
                    assert_eq!(
                        outcome,
                        &PairOutcome::Incompatible {
                            concrete: *concrete,
                            target_group_encoding: mismatched,
                            refusal: incompatible_refusal(*concrete, mismatched),
                        }
                    );
                } else {
                    assert!(matches!(outcome, PairOutcome::Completed(..)));
                }
            }
            assert_eq!(cells.len(), 2 * ENCODING_CONCRETES.len());
            for (index, outcome) in cells.iter().enumerate() {
                let target_group_encoding =
                    target_group_encodings[index / ENCODING_CONCRETES.len()];
                if target_group_encoding == mismatched {
                    let CellOutcome::Incompatible { refusal, .. } = outcome else {
                        panic!("the mismatched cell is incompatible");
                    };
                    assert_eq!(refusal, &expected_refusal);
                } else {
                    assert!(matches!(outcome, CellOutcome::Completed(..)));
                }
            }
            assert!(report_path.is_file());
        }
    }
    // an_incompatible_cell_is_its_outcome_and_the_next_cell_runs
}

/// Contract: each completed cell is reported under the canonical `name()`
///   spellings of its typed `PairingCurve`, `PairingConcrete`, and
///   `EncodingConcrete`, with the configured conditions, iteration count,
///   defaults, and adjustment.
/// Arrange: all real concretes and an absent adjustment, then an adjustment
///   holding a piece-group size alone.
/// Act:     `run`, once per adjustment case.
/// Assert:  `Ok`; each completed cell's parsed document carries its own
///   canonical names and the configured values, and the file equals the
///   final completed cell's report document.
/// Boundary: the private call `run` through the real report route.
/// Mocked: the verifier family's mock concrete; the filesystem, OS generator,
///   and monotonic clock are real.
#[test]
fn each_completed_cell_is_reported_under_its_names_with_the_configured_defaults() {
    for (name, adjustment, expected_adjustment) in [
        ("absent adjustment", None, Value::Null),
        (
            "adjustment of a piece-group size alone",
            Some(build_report_adjustment(ReportAdjustmentOverrides {
                piece_group_size: Some(NonZeroU32::new(32_768)),
                ..Default::default()
            })),
            json!({ "piece_group_size_bytes": 32768, "primary_curve": null }),
        ),
    ] {
        // Arrange
        let directory = work_directory("report-names");
        let report_path = directory.join("report.txt");
        let defaults = build_report_defaults(ReportDefaultsOverrides {
            piece_group_size: NonZeroU32::new(16_384),
            primary_curve: Some(PairingCurve::Bn254),
        });
        let expected_defaults = json!({
            "piece_group_size_bytes": 16384,
            "primary_curve": defaults.primary_curve.name(),
        });
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    measurement: Some(MeasurementSettings {
                        iterations: NonZeroU32::new(5).unwrap(),
                        conditions: build_report_text(ReportTextConstructorParamsOverrides {
                            text: Some("conditions-a".to_string()),
                        }),
                    }),
                    report: Some(ReportSettings {
                        defaults,
                        adjustment,
                    }),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{name}: incompatible outcomes do not refuse the run");
        };
        let mut final_document = None;
        for outcome in &cells {
            let CellOutcome::Completed(outcome) = outcome else {
                continue;
            };
            let document: Value = serde_json::from_str(&outcome.report.document)
                .unwrap_or_else(|_| panic!("{name}: the document is JSON"));
            assert_eq!(
                document["curve"],
                Value::from(declaration(outcome.concrete).curve.name()),
                "{name}"
            );
            assert_eq!(
                document["pairing_concrete"],
                Value::from(outcome.concrete.name()),
                "{name}"
            );
            assert_eq!(
                document["encoding"],
                Value::from(outcome.encoding.concrete.name()),
                "{name}"
            );
            assert_eq!(
                document["conditions"],
                Value::from("conditions-a"),
                "{name}"
            );
            assert_eq!(document["iterations"], Value::from(5), "{name}");
            assert_eq!(document["defaults_in_force"], expected_defaults, "{name}");
            assert_eq!(document["adjustment"], expected_adjustment, "{name}");
            final_document = Some(outcome.report.document.clone());
        }
        let written = std::fs::read_to_string(report_path)
            .unwrap_or_else(|_| panic!("{name}: the report file is written"));
        assert_eq!(
            written,
            final_document.expect("a compatible cell is reported"),
            "{name}"
        );
    }
    // each_completed_cell_is_reported_under_its_names_with_the_configured_defaults
}

/// Contract: a pair's refusal of a stage before its cells is its outcome
///   whole, and each of the pair's cells still runs to its own outcome.
/// Arrange: a mismatched target-group identifier for `Incompatible`, and
///   `SampleScalarWrongLength` plus `FillBytesRefused` for `Refused`.
/// Act:     `run`, once per pair-refusal case.
/// Assert:  each `PairOutcome` is compared by `assert_eq!`; incompatible
///   cells carry the same admission refusal and refused pairs' cells each
///   appear once with their own members.
/// Boundary: the private call `run` through the pair and cell stages.
/// Mocked: the pairing and randomness families' mock concretes and the
///   verifier mock; the filesystem, OS generator, and clock are real.
#[test]
fn a_pairs_refusal_of_a_stage_before_its_cells_is_its_outcome_whole() {
    #[derive(Clone, Copy)]
    enum PairCase {
        Incompatible,
        SampleScalar,
        Draw,
    }

    for (name, case) in [
        ("incompatible", PairCase::Incompatible),
        ("sample scalar refused", PairCase::SampleScalar),
        ("draw refused", PairCase::Draw),
    ] {
        // Arrange
        let directory = work_directory("pair-refusal");
        let (concrete, target_group_encoding, random_source) = match case {
            PairCase::Incompatible | PairCase::Draw => (
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds),
                TargetGroupEncodingIdentifier::Bn254V1,
                RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::Succeeds),
            ),
            PairCase::SampleScalar => (
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::SampleScalarWrongLength),
                TargetGroupEncodingIdentifier::Bn254V1,
                RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::Succeeds),
            ),
        };
        let target_group_encoding = if matches!(case, PairCase::Incompatible) {
            TargetGroupEncodingIdentifier::Bls12381V1
        } else {
            target_group_encoding
        };
        let random_source = if matches!(case, PairCase::Draw) {
            RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused)
        } else {
            random_source
        };
        let mut admitted_selections = selections(vec![concrete], vec![target_group_encoding]);
        admitted_selections.random_source = random_source;
        let expected_pair = match case {
            PairCase::Incompatible => PairOutcome::Incompatible {
                concrete,
                target_group_encoding,
                refusal: incompatible_refusal(concrete, target_group_encoding),
            },
            PairCase::SampleScalar => PairOutcome::Refused {
                concrete,
                target_group_encoding,
                refusal: RunPairRefusal::Benchmark(PairingBenchmarkErrorReturn::SampleScalar(
                    SampleUniformScalarErrorReturn::WrongLength {
                        expected: 64,
                        actual: 64,
                    },
                )),
            },
            PairCase::Draw => PairOutcome::Refused {
                concrete,
                target_group_encoding,
                refusal: RunPairRefusal::Benchmark(PairingBenchmarkErrorReturn::FillBytes(
                    FillBytesErrorReturn::MockIRandomSourceAdapter,
                )),
            },
        };
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(admitted_selections),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let (benchmarks, cells) = match (case, result) {
            (PairCase::Incompatible, Ok(RunSuccessReturn { benchmarks, cells })) => {
                (benchmarks, cells)
            }
            (_, Err(RunErrorReturn::Cells { benchmarks, cells })) => (benchmarks, cells),
            _ => panic!("{name}: the pair's refusal has the wrong top-level outcome"),
        };
        assert_eq!(benchmarks, vec![expected_pair], "{name}");
        assert_eq!(cells.len(), ENCODING_CONCRETES.len(), "{name}");
        for outcome in &cells {
            if matches!(case, PairCase::Incompatible) {
                let CellOutcome::Incompatible { refusal, .. } = outcome else {
                    panic!("{name}: the admission refusal recurs in each cell");
                };
                assert_eq!(
                    refusal,
                    &incompatible_refusal(concrete, target_group_encoding),
                    "{name}"
                );
            }
            let (actual_concrete, actual_target, actual_encoding) = match outcome {
                CellOutcome::Completed(outcome) => (
                    &outcome.concrete,
                    &outcome.target_group_encoding,
                    &outcome.encoding,
                ),
                CellOutcome::Incompatible {
                    concrete,
                    target_group_encoding,
                    encoding,
                    ..
                }
                | CellOutcome::Refused {
                    concrete,
                    target_group_encoding,
                    encoding,
                    ..
                } => (concrete, target_group_encoding, encoding),
            };
            assert_eq!(actual_concrete, &concrete, "{name}");
            assert_eq!(actual_target, &target_group_encoding, "{name}");
            assert_eq!(actual_encoding.concrete, ENCODING_CONCRETES[0], "{name}");
        }
    }
    // a_pairs_refusal_of_a_stage_before_its_cells_is_its_outcome_whole
}

/// Contract: every refused cell is its own outcome once in iteration order;
///   earlier compatible cells refuse in their consumer for an unrecorded
///   typed curve and later compatible cells refuse in `report`, while
///   cross-curve cells remain incompatible.
/// Arrange: the unrecorded curve and report-refusal steps transposed between
///   the two declared curves, with the report destination in no directory.
/// Act:     `run`, once per transposed case.
/// Assert:  `Err(RunErrorReturn::Cells)` holds one member-named outcome per
///   expected cell, with typed missing-record curves and report file paths,
///   no dropped or duplicated cell, and no report written.
/// Boundary: the private call `run` through consumer and report refusals.
/// Mocked: the verifier family's mock concrete; the filesystem, OS generator,
///   and monotonic clock are real.
#[test]
fn every_refused_cell_is_its_outcome_once_in_iteration_order() {
    for (name, unrecorded_curve) in [
        (
            "consumer refusal before report refusal",
            PairingCurve::Bn254,
        ),
        (
            "report refusal before consumer refusal",
            PairingCurve::Bls12381,
        ),
    ] {
        // Arrange
        let directory = work_directory("refused-cells");
        let missing = directory.join("missing");
        let _ = std::fs::remove_dir_all(&missing);
        let report_path = missing.join("report.txt");
        let concretes = PAIRING_CONCRETES.to_vec();
        let target_group_encodings = TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec();
        let mut expected_cells = Vec::new();
        for concrete in &concretes {
            for target_group_encoding in &target_group_encodings {
                for encoding in ENCODING_CONCRETES {
                    expected_cells.push((
                        *concrete,
                        *target_group_encoding,
                        AdmittedEncoding {
                            concrete: *encoding,
                        },
                    ));
                }
            }
        }
        let recorded_curve = if unrecorded_curve == PairingCurve::Bn254 {
            PairingCurve::Bls12381
        } else {
            PairingCurve::Bn254
        };
        let deployment_records = BTreeMap::from([(
            ContractSuiteIdentifier::Evm,
            BTreeMap::from([(
                recorded_curve,
                CanonicalFieldValue::FixedBytes20([0x11; 20]),
            )]),
        )]);
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    deployment_records: Some(deployment_records),
                    output: Some(build_admitted_output(AdmittedOutputOverrides {
                        report_destinations: Some(vec![ReportDestination::File {
                            path: report_path.clone(),
                        }]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Err(RunErrorReturn::Cells { cells, .. }) = result else {
            panic!("{name}: every compatible cell refuses at some stage");
        };
        assert_eq!(cells.len(), expected_cells.len(), "{name}");
        for (outcome, (concrete, target_group_encoding, encoding)) in
            cells.iter().zip(expected_cells.iter())
        {
            let curve = declaration(*concrete).curve;
            if declaration(*concrete).target_group_encoding != *target_group_encoding {
                let CellOutcome::Incompatible { refusal, .. } = outcome else {
                    panic!("{name}: the cross-curve cell is incompatible");
                };
                assert_eq!(
                    refusal,
                    &incompatible_refusal(*concrete, *target_group_encoding),
                    "{name}"
                );
            } else if curve == unrecorded_curve {
                match outcome {
                    CellOutcome::Refused {
                        refusal: RunCellRefusal::PairingConsumer(
                            PairingConsumerErrorReturn::EncodingConsumer(
                                EncodingConsumerErrorReturn::ChainFormsConsumer(
                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                        ChainConsumerErrorReturn::KemConsumer(
                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                    DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
                                                        curve: missing_curve,
                                                    },
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                        ..
                    } => assert_eq!(*missing_curve, curve, "{name}"),
                    other => panic!("{name}: expected a consumer refusal, got {other:?}"),
                }
            } else {
                match outcome {
                    CellOutcome::Refused {
                        refusal:
                            RunCellRefusal::Report(crate::report::provides::ReportErrorReturn::File {
                                path,
                                ..
                            }),
                        ..
                    } => assert_eq!(path, &report_path, "{name}"),
                    other => panic!("{name}: expected a report refusal, got {other:?}"),
                }
            }
            assert_eq!(
                match outcome {
                    CellOutcome::Completed(outcome) => &outcome.encoding,
                    CellOutcome::Incompatible { encoding, .. }
                    | CellOutcome::Refused { encoding, .. } => encoding,
                },
                encoding,
                "{name}"
            );
        }
        assert!(!report_path.exists(), "{name}");
    }
    // every_refused_cell_is_its_outcome_once_in_iteration_order
}
