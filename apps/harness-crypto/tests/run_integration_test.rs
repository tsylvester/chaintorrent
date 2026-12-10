#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Public-surface enumeration:
//   Own entries, each proven by the block of the same name —
//     the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell
//     each_cell_is_composed_with_the_deployment_record_its_curves_name_looks_up
//     an_incompatible_cell_is_its_outcome_and_the_next_cell_runs
//     each_completed_cell_is_reported_under_its_names_with_the_configured_defaults
//     a_pairs_refusal_of_a_stage_before_its_cells_is_its_outcome_whole
//     every_refused_cell_is_its_outcome_once_in_iteration_order
//     the_shipped_defaults_reach_no_deployed_verifier
//   End-to-end, with no block here, after `contracts/evm/deploy` executes —
//     a_deployment_record_layer_and_a_flag_each_replace_a_shipped_default
//   Carried, `harness-crypto/run/pairing_consumer`, each a same-named block —
//     the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole
//     the_files_are_encoded_under_the_encoding_selection_the_consumer_holds
//     the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
//     a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
//     a_hash_to_scalar_refusal_reaches_the_caller_whole
//     a_nonce_draw_refusal_reaches_the_caller_whole
//   Carried, `harness-crypto/benchmark`, each a same-named block —
//     the_consumer_receives_the_concrete_the_params_name
//     a_sampled_scalar_encodes_through_secret
//     a_sampling_refusal_reaches_the_caller_unchanged
//     every_operation_is_timed_on_every_concrete
//   Carried, `harness-crypto/report` —
//     the_document_records_every_value_a_measurement_holds
//         ← the_document_records_every_value_a_measurement_holds
//     every_operation_is_timed_on_every_concrete
//         ← report_every_operation_is_timed_on_every_concrete
//     the_measurement_carries_the_iteration_count_its_means_were_computed_from
//         ← the_measurement_carries_the_iteration_count_its_means_were_computed_from
//     every_object_is_sized_by_the_encodings_of_its_elements
//         ← every_object_is_sized_by_the_encodings_of_its_elements
//     every_accepted_delivery_reports_the_cost_the_verifier_returned
//         ← every_accepted_delivery_reports_the_cost_the_verifier_returned
//   Carried, deployment records and `harness-crypto/config` —
//     the_deployment_record_is_read_beneath_the_verifier_members_contract_suite_and_the_curve
//         ← each_cell_is_composed_with_the_deployment_record_its_curves_name_looks_up
//     the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them
//         ← each_cell_is_composed_with_the_deployment_record_its_curves_name_looks_up
//     a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
//         ← the_shipped_defaults_reach_no_deployed_verifier
//     the_shipped_defaults_configure_the_harness
//         ← the_shipped_defaults_reach_no_deployed_verifier
//     a_file_and_a_flag_each_replace_a_shipped_default
//         ← end-to-end, after `contracts/evm/deploy` executes

use chain::{
    CreateChainAdapter, FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantityOverrides,
    LookupChainDeclarationAdapter, build_fee_description, build_fee_entry, build_fee_quantity,
};
use chain_forms::CreateChainFormsAdapter;
use core::num::NonZeroU32;
use core::time::Duration;
use encoding::{CanonicalFieldValue, CreateEncodingAdapter, ENCODING_CONCRETES};
use envelope::{CreateKeyAgreementAdapter, LookupEnvelopeDeclarationAdapter};
use harness_crypto::{
    AdmitContextsAdapter, AdmitGenerateCompositionAdapter, AdmitVerifierCompositionAdapter,
    AdmittedEncoding, AdmittedGenerate, AdmittedGenerateOverrides, AdmittedOutputOverrides,
    AdmittedSelections, AdmittedSelectionsOverrides, AdmittedVerifierOverrides, CellOutcome,
    ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn, ConfigDeps, ConfigPayload,
    ContractSuiteIdentifier, CreateGenerateAdapter, CreateVerifierAdapter,
    DeliveryProofConsumerErrorReturn, EncodingConsumerErrorReturn, GENERATE_CONCRETES,
    HarnessConfiguration, HarnessConfigurationOverrides, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn, LookupGenerateDeclarationAdapter,
    LookupVerifierDeclarationAdapter, MeasureAdapter, MeasurementSettings, MintAdapter,
    MockIVerifierAdapterFailureMode, PairOutcome, PairingConsumerErrorReturn, ReportAdapter,
    ReportAdjustmentOverrides, ReportDefaultsOverrides, ReportDestination, ReportSettings,
    ReportTextConstructorParamsOverrides, RunCellRefusal, RunDeps, RunErrorReturn, RunPairRefusal,
    RunParams, RunPayload, RunSuccessReturn, SHIPPED_DEFAULTS, TransferAdapter, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, VerifyCostOverrides, admit_generate, admit_output,
    admit_selections, admit_statements, build_admitted_chain, build_admitted_generate,
    build_admitted_output, build_admitted_selections, build_admitted_verifier,
    build_generate_concrete, build_generate_kind_configurations, build_harness_configuration,
    build_report_adjustment, build_report_defaults, build_report_text, build_verify_cost, config,
    layers, run,
};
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
use std::ffi::OsString;
use std::path::{Path, PathBuf};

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

/// A fresh directory unique to one public integration block and process.
fn work_directory(name: &str) -> PathBuf {
    let directory = temp_dir().join(format!(
        "chaintorrent-public-run-{name}-{}",
        std::process::id()
    ));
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
) -> AdmittedSelections {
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
            harness_crypto::GenerateConcreteOverrides,
        )),
        identifier: Some(GENERATE_CONCRETES[0]),
        kinds: Some(build_generate_kind_configurations(
            GENERATE_CONCRETES[0],
            harness_crypto::GenerateKindConfigurationsOverrides,
        )),
    })
}

fn deployment_records_for(
    concretes: &[PairingConcrete],
) -> harness_crypto::AdmittedDeploymentRecords {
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

/// The real-family configuration shared by the public integration cases.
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
/// Act:     `run` through the crate root, once per case.
/// Assert:  `Ok(RunSuccessReturn { benchmarks, cells })`; completed cells
///   carry independent `VerifyCost` values and incompatible outcomes carry
///   `CreatePairingErrorReturn::Composition` by `assert_eq!`.
/// Boundary: the public call `run` and the real composition route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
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
/// Act:     `run` through the crate root, once per case.
/// Assert:  `Err(RunErrorReturn::Cells)` carries every cell's outcome;
///   `MissingDeploymentRecord { curve }` is compared by `assert_eq!`, and
///   the recorded cells' report file is present.
/// Boundary: the public call `run` and the deployment-record route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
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
/// Act:     `run` through the crate root, once per concrete and position.
/// Assert:  `Ok`; the mismatched pair and cells carry
///   `CreatePairingErrorReturn::Composition` by `assert_eq!`, and every
///   declared-target pair and cell completes with its report written.
/// Boundary: the public call `run` and pairing composition admission.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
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
/// Act:     `run` through the crate root, once per adjustment case.
/// Assert:  `Ok`; each completed cell's parsed document carries its own
///   canonical names and the configured values, and the file equals the
///   final completed cell's report document.
/// Boundary: the public call `run` and the real report route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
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
/// Act:     `run` through the crate root, once per pair-refusal case.
/// Assert:  each `PairOutcome` is compared by `assert_eq!`; incompatible
///   cells carry the same admission refusal and refused pairs' cells each
///   appear once with their own members.
/// Boundary: the public call `run` and the pair and cell stages.
/// Mocked:   the pairing and randomness mock concretes, the verifier mock,
///   and the real filesystem.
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
                refusal: RunPairRefusal::Benchmark(
                    harness_crypto::PairingBenchmarkErrorReturn::SampleScalar(
                        SampleUniformScalarErrorReturn::WrongLength {
                            expected: 64,
                            actual: 64,
                        },
                    ),
                ),
            },
            PairCase::Draw => PairOutcome::Refused {
                concrete,
                target_group_encoding,
                refusal: RunPairRefusal::Benchmark(
                    harness_crypto::PairingBenchmarkErrorReturn::FillBytes(
                        FillBytesErrorReturn::MockIRandomSourceAdapter,
                    ),
                ),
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
/// Act:     `run` through the crate root, once per transposed case.
/// Assert:  `Err(RunErrorReturn::Cells)` holds one member-named outcome per
///   expected cell, with typed missing-record curves and report file paths,
///   no dropped or duplicated cell, and no report written.
/// Boundary: the public call `run` and consumer and report refusals.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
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
                            RunCellRefusal::Report(harness_crypto::ReportErrorReturn::File {
                                path, ..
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

/// Contract: `config` over `SHIPPED_DEFAULTS` with
///   `generate.members.solidity.foundry_root` and `report.destinations`
///   (`kind = "file"`) set by `--set` assignments reaches no deployed
///   verifier: compatible cells refuse at `MissingDeploymentRecord` after
///   vector emission and cross-curve cells are incompatible.
/// Arrange: `config` through the crate root with its real admission
///   collaborators over the shipped defaults and the two assignments.
/// Act:     `run` through the crate root over the configuration returned.
/// Assert:  `Err(RunErrorReturn::Cells { benchmarks, cells })` carries each
///   compatible cell's typed missing-record curve by `assert_eq!`, every
///   cross-curve cell's `Incompatible` outcome, and emitted vector files.
/// Boundary: the public calls `config` and `run` and their real route.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn the_shipped_defaults_reach_no_deployed_verifier() {
    // Arrange
    let directory = work_directory("shipped-defaults");
    let root = directory.join("foundry");
    std::fs::create_dir_all(&root).expect("the foundry root is created");
    let destination = directory.join("report.txt");
    let created = config(
        &ConfigDeps {
            layers,
            admit_selections,
            admit_statements,
            admit_generate,
            admit_output,
        },
        harness_crypto::ConfigParams {
            arguments: vec![
                OsString::from("harness-crypto"),
                OsString::from("--set"),
                OsString::from(format!(
                    "generate.members.solidity.foundry_root='{}'",
                    root.display()
                )),
                OsString::from("--set"),
                OsString::from(format!(
                    "report.destinations=[{{ kind = \"file\", path = '{}' }}]",
                    destination.display()
                )),
            ],
        },
        ConfigPayload {
            defaults: SHIPPED_DEFAULTS.to_string(),
        },
    )
    .expect("the shipped defaults are admitted");

    // Act
    let result = run(
        &real_run_deps(),
        RunParams,
        RunPayload {
            configuration: created.configuration,
        },
    );

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, cells }) = result else {
        panic!("the shipped defaults reach no deployed verifier");
    };
    assert!(!benchmarks.is_empty());
    assert!(!cells.is_empty());
    for outcome in &cells {
        let (concrete, target_group_encoding) = match outcome {
            CellOutcome::Completed(outcome) => {
                panic!("an unrecorded compatible cell completed: {outcome:?}")
            }
            CellOutcome::Incompatible {
                concrete,
                target_group_encoding,
                ..
            }
            | CellOutcome::Refused {
                concrete,
                target_group_encoding,
                ..
            } => (concrete, target_group_encoding),
        };
        if declaration(*concrete).target_group_encoding != *target_group_encoding {
            assert!(matches!(outcome, CellOutcome::Incompatible { .. }));
            continue;
        }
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
                                                curve,
                                            },
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
                ..
            } => assert_eq!(*curve, declaration(*concrete).curve),
            other => panic!("expected a missing-record refusal, got {other:?}"),
        }
    }
    assert!(
        std::fs::read_dir(&root)
            .map(|entries| entries.count() > 0)
            .unwrap_or(false),
        "the generate step wrote vector files beneath the foundry root"
    );
    assert!(!destination.exists());
    // the_shipped_defaults_reach_no_deployed_verifier
}

struct DecodedLines {
    successes: usize,
    failures: usize,
    purposes: Vec<u16>,
}

struct DecoderCase<'a> {
    description: &'a harness_crypto::ChallengeVectorDescription,
    lines: &'a [String],
}

impl encoding::IEncodingConsumer for DecoderCase<'_> {
    type Output = DecodedLines;

    fn consume_encoding<E: encoding::IEncoderAdapter + encoding::IDecoderAdapter>(
        &self,
        _params: encoding::ConsumeEncodingParams,
        payload: encoding::ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let mut decoded = DecodedLines {
            successes: 0,
            failures: 0,
            purposes: Vec::new(),
        };
        for line in self.lines {
            let hex = line.strip_prefix("0x").expect("each vector line is hex");
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|index| {
                    u8::from_str_radix(&hex[index..index + 2], 16)
                        .expect("every written byte is hexadecimal")
                })
                .collect();
            match payload.adapter.decode(
                encoding::DecodeParams {
                    description: self.description,
                },
                &bytes,
            ) {
                Ok(success) => {
                    decoded.successes += 1;
                    decoded.purposes.push(success.described.purpose);
                }
                Err(_) => decoded.failures += 1,
            }
        }
        decoded
    }
}

fn decode_lines(selection: encoding::EncodingConcrete, lines: &[String]) -> DecodedLines {
    let Ok(description) = harness_crypto::ChallengeVectorDescription::try_new(
        harness_crypto::ChallengeVectorDescriptionConstructorParams,
    );
    let consumer = DecoderCase {
        description: &description,
        lines,
    };
    let created = encoding::create_encoding(
        &encoding::CreateEncodingDeps {
            consumer,
            lookup: encoding::lookup_encoding_declaration,
        },
        encoding::CreateEncodingParams { selection },
        encoding::CreateEncodingPayload,
    )
    .expect("the encoding factory constructs the selected real encoding concrete");
    created.output
}

/// Contract, carried: the files and measurement the consumer returns for a
///   cell are that cell's `RunCellOutcome` values, no path twice, in write
///   order.
/// Arrange: each real pairing concrete with its declared target group.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  each completed cell holds non-empty, uniquely pathed files and
///   the measurement its consumer returned.
/// Boundary: the public call `run` and the real consumer route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("files-and-measurement");
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell completes");
        };
        let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
            panic!("{concrete:?}: one completed cell is returned");
        };
        assert!(!outcome.files.is_empty(), "{concrete:?}");
        for (index, file) in outcome.files.iter().enumerate() {
            assert!(
                !outcome.files[..index]
                    .iter()
                    .any(|earlier| earlier.path == file.path),
                "{concrete:?}: no path appears twice"
            );
        }
        assert_eq!(outcome.measurement.iterations.get(), 1, "{concrete:?}");
    }
    // the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole
}

/// Contract, carried: the lines of the file tagged
///   `Some(VectorKind::Challenge)` in a cell's files decode through
///   `create_encoding`'s consumer with `DecodeParams` under the cell's
///   encoding selection and are refused by the other selection's decoder.
/// Arrange: every real encoding concrete and the encoding family's mock,
///   over every real pairing concrete with its declared target group.
/// Act:     `run` through the crate root, then each decoder through
///   `create_encoding`, once per selection and concrete.
/// Assert:  the selected decoder accepts every line and the other decoder
///   accepts none.
/// Boundary: the public call `run`, `create_encoding`, and `decode`.
/// Mocked:   the encoding and verifier mock concretes; the filesystem is real.
#[test]
fn the_files_are_encoded_under_the_encoding_selection_the_consumer_holds() {
    for selection in ENCODING_CONCRETES
        .iter()
        .copied()
        .chain([encoding::EncodingConcrete::Mock])
    {
        for concrete in PAIRING_CONCRETES {
            // Arrange
            let directory = work_directory("encoding-selection");
            let mut admitted_selections = selections(
                vec![*concrete],
                vec![declaration(*concrete).target_group_encoding],
            );
            admitted_selections.encodings = vec![AdmittedEncoding {
                concrete: selection,
            }];
            let other = if selection == encoding::EncodingConcrete::Mock {
                encoding::EncodingConcrete::Abi
            } else {
                encoding::EncodingConcrete::Mock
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
            let Ok(RunSuccessReturn { cells, .. }) = result else {
                panic!("{selection:?}: the compatible cell completes");
            };
            let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
                panic!("{selection:?}: one completed cell is returned");
            };
            let challenge = outcome
                .files
                .iter()
                .find(|file| file.kind == Some(harness_crypto::VectorKind::Challenge))
                .expect("the consumer emits the challenge vectors");
            let lines: Vec<String> = std::fs::read_to_string(&challenge.path)
                .expect("the challenge file reads")
                .lines()
                .map(str::to_string)
                .collect();
            assert!(!lines.is_empty());
            let selected = decode_lines(selection, &lines);
            assert_eq!(selected.successes, lines.len(), "{selection:?}");
            assert_eq!(selected.failures, 0, "{selection:?}");
            let refused = decode_lines(other, &lines);
            assert_eq!(refused.successes, 0, "{other:?}");
            assert_eq!(refused.failures, lines.len(), "{other:?}");
        }
    }
    // the_files_are_encoded_under_the_encoding_selection_the_consumer_holds
}

/// Contract, carried: the configuration's statements and identities reach
///   the delivery-proof consumer as the records the emitted files hold.
/// Arrange: identity-mapping counts one and three, `MintPurpose::Replacement`
///   and `TransferPurpose::Grant`, over every real pairing concrete.
/// Act:     `run` through the crate root, once per count and concrete.
/// Assert:  each identity-mapping file holds the configured count and the
///   decoded challenge purposes are replacements `4` as often as grants `3`,
///   never the default purposes `1` or `2`.
/// Boundary: the public call `run`, the context/identity route, and `decode`.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold()
 {
    for count in [1usize, 3usize] {
        for concrete in PAIRING_CONCRETES {
            // Arrange
            let directory = work_directory("contexts-and-identities");
            let statements = harness_crypto::build_admitted_statements(
                harness_crypto::AdmittedStatementsOverrides {
                    mint_purpose: Some(proof::MintPurpose::Replacement),
                    transfer_purpose: Some(proof::TransferPurpose::Grant),
                    ..Default::default()
                },
            );
            let identities = harness_crypto::build_admitted_identities(
                harness_crypto::AdmittedIdentitiesOverrides {
                    mapping: Some(
                        (0..count)
                            .map(|index| harness_crypto::AdmittedIdentity::Entitlement {
                                canonical: if index % 2 == 0 {
                                    vec![0xbb, 0x02]
                                } else {
                                    vec![0xcc, 0x03]
                                },
                            })
                            .collect(),
                    ),
                    ..Default::default()
                },
            );
            let payload = RunPayload {
                configuration: configuration(
                    &directory,
                    HarnessConfigurationOverrides {
                        selections: Some(selections(
                            vec![*concrete],
                            vec![declaration(*concrete).target_group_encoding],
                        )),
                        statements: Some(statements.clone()),
                        identities: Some(identities),
                        ..Default::default()
                    },
                ),
            };

            // Act
            let result = run(&real_run_deps(), RunParams, payload);

            // Assert
            let Ok(RunSuccessReturn { cells, .. }) = result else {
                panic!("{concrete:?}: the compatible cell completes");
            };
            let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
                panic!("{concrete:?}: one completed cell is returned");
            };
            let mapping = outcome
                .files
                .iter()
                .find(|file| file.kind == Some(harness_crypto::VectorKind::IdentityMapping))
                .expect("the identity-mapping file is emitted");
            assert_eq!(
                std::fs::read_to_string(&mapping.path)
                    .expect("the identity-mapping file reads")
                    .lines()
                    .count(),
                count,
                "{concrete:?}"
            );
            let challenge = outcome
                .files
                .iter()
                .find(|file| file.kind == Some(harness_crypto::VectorKind::Challenge))
                .expect("the challenge file is emitted");
            let lines: Vec<String> = std::fs::read_to_string(&challenge.path)
                .expect("the challenge file reads")
                .lines()
                .map(str::to_string)
                .collect();
            let decoded = decode_lines(outcome.encoding.concrete, &lines);
            assert_eq!(decoded.failures, 0, "{concrete:?}");
            let replacements = decoded
                .purposes
                .iter()
                .filter(|purpose| **purpose == 4)
                .count();
            let grants = decoded
                .purposes
                .iter()
                .filter(|purpose| **purpose == 3)
                .count();
            assert_eq!(replacements, grants, "{concrete:?}");
            assert!(replacements > 0, "{concrete:?}");
            assert!(
                decoded
                    .purposes
                    .iter()
                    .all(|purpose| *purpose != 1 && *purpose != 2),
                "{concrete:?}"
            );
        }
    }
    // the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
}

/// Contract, carried: a kind's configured count reaches the generate
///   concrete as the records its file holds.
/// Arrange: reversed generate kind configurations with the possession count
///   overridden to `3`, over every real pairing concrete.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  each completed cell's `Some(VectorKind::Possession)` file holds
///   exactly three lines.
/// Boundary: the public call `run` and the generate emission route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("kind-count");
        let expected = 3;
        let mut generate = default_generate();
        generate.kinds.reverse();
        for configuration in &mut generate.kinds {
            if configuration.kind == harness_crypto::VectorKind::Possession {
                *configuration = harness_crypto::build_vector_kind_configuration(
                    harness_crypto::VectorKindConfigurationOverrides {
                        kind: Some(harness_crypto::VectorKind::Possession),
                        quantities: Some(harness_crypto::build_vector_kind_quantities(
                            harness_crypto::VectorKindQuantitiesOverrides {
                                count: Some(Some(harness_crypto::build_vector_count(
                                    harness_crypto::VectorCountConstructorParamsOverrides {
                                        count: Some(expected),
                                    },
                                ))),
                                terms: Some(configuration.quantities.terms),
                                message_length: Some(configuration.quantities.message_length),
                            },
                        )),
                    },
                );
            }
        }
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    generate: Some(generate),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell completes");
        };
        let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
            panic!("{concrete:?}: one completed cell is returned");
        };
        let possession = outcome
            .files
            .iter()
            .find(|file| file.kind == Some(harness_crypto::VectorKind::Possession))
            .expect("the possession file is emitted");
        assert_eq!(
            std::fs::read_to_string(&possession.path)
                .expect("the possession file reads")
                .lines()
                .count(),
            usize::try_from(expected).unwrap(),
            "{concrete:?}"
        );
    }
    // a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
}

/// Contract, carried: a hash-to-scalar sampling refusal reaches the caller
///   whole inside the cell's `RunCellRefusal::PairingConsumer`.
/// Arrange: `HashToScalarConcrete::Mock(SamplingRefused)` over every real
///   pairing concrete with its declared target group.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  the nested mint derivation error equals
///   `HashToScalarErrorReturn::Sampling(WrongLength { expected: 64,
///   actual: 0 })` by `assert_eq!`, and no report is written.
/// Boundary: the public call `run` and the measurement route.
/// Mocked:   the hash-to-scalar and verifier mock concretes and the real
///   filesystem.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("hash-to-scalar-refusal");
        let report_path = directory.join("report.txt");
        let mut admitted_selections = selections(
            vec![*concrete],
            vec![declaration(*concrete).target_group_encoding],
        );
        admitted_selections.hash_to_scalar = harness_crypto::AdmittedHashToScalar {
            concrete: hash_to_scalar::HashToScalarConcrete::Mock(
                hash_to_scalar::MockIHashToScalarAdapterFailureMode::SamplingRefused,
            ),
        };
        let expected = hash_to_scalar::HashToScalarErrorReturn::Sampling(
            SampleUniformScalarErrorReturn::WrongLength {
                expected: 64,
                actual: 0,
            },
        );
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
        let Err(RunErrorReturn::Cells { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell refuses");
        };
        let [CellOutcome::Refused {
            refusal: RunCellRefusal::PairingConsumer(
                PairingConsumerErrorReturn::EncodingConsumer(
                    EncodingConsumerErrorReturn::ChainFormsConsumer(
                        ChainFormsConsumerErrorReturn::ChainConsumer(
                            ChainConsumerErrorReturn::KemConsumer(
                                KemConsumerErrorReturn::KeyAgreementConsumer(
                                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                        DeliveryProofConsumerErrorReturn::Measure(
                                            harness_crypto::MeasureErrorReturn::Mint(
                                                harness_crypto::MintErrorReturn::KemDerivation(
                                                    kem::DeriveIdentityErrorReturn::HashToScalar(error),
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
            ..
        }] = cells.as_slice()
        else {
            panic!("{concrete:?}: expected the hash-to-scalar refusal");
        };
        assert_eq!(error, &expected, "{concrete:?}");
        assert!(!report_path.exists(), "{concrete:?}");
    }
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract, carried: a delivery-proof nonce-draw refusal reaches the
///   caller whole inside the cell's `RunCellRefusal::PairingConsumer`.
/// Arrange: `DeliveryProofConcrete::Mock(NonceDrawRefused)` over every real
///   pairing concrete with its declared target group.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  the nested mint delivery-proof error equals
///   `ProveMintErrorReturn::Mock(NonceDrawRefused)` by `assert_eq!`, and no
///   report is written.
/// Boundary: the public call `run` and the measurement route.
/// Mocked:   the delivery-proof and verifier mock concretes and the real
///   filesystem.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("nonce-draw-refusal");
        let report_path = directory.join("report.txt");
        let mut admitted_selections = selections(
            vec![*concrete],
            vec![declaration(*concrete).target_group_encoding],
        );
        admitted_selections.delivery_proof.concrete = proof::DeliveryProofConcrete::Mock(
            proof::MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
        );
        let expected = proof::ProveMintErrorReturn::Mock(
            proof::MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused,
        );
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
        let Err(RunErrorReturn::Cells { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell refuses");
        };
        let [
            CellOutcome::Refused {
                refusal:
                    RunCellRefusal::PairingConsumer(PairingConsumerErrorReturn::EncodingConsumer(
                        EncodingConsumerErrorReturn::ChainFormsConsumer(
                            ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::KemConsumer(
                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::Measure(
                                                harness_crypto::MeasureErrorReturn::Mint(
                                                    harness_crypto::MintErrorReturn::DeliveryProof(
                                                        error,
                                                    ),
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    )),
                ..
            },
        ] = cells.as_slice()
        else {
            panic!("{concrete:?}: expected the nonce-draw refusal");
        };
        assert_eq!(error, &expected, "{concrete:?}");
        assert!(!report_path.exists(), "{concrete:?}");
    }
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

/// Contract, carried: the benchmark consumer receives the concrete each
///   pair's params name, and the pair outcome names that concrete and its
///   target-group encoding.
/// Arrange: every member of `PAIRING_CONCRETES` and every target-group
///   identifier in declared order.
/// Act:     `run` through the crate root.
/// Assert:  `Ok`; each pair outcome names its configured members in
///   iteration order, with compatible pairs completed.
/// Boundary: the public call `run` and the pairing factory route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn the_consumer_receives_the_concrete_the_params_name() {
    // Arrange
    let directory = work_directory("benchmark-concretes");
    let mut expected = Vec::new();
    for concrete in PAIRING_CONCRETES {
        for target_group_encoding in TARGET_GROUP_ENCODING_IDENTIFIERS {
            expected.push((*concrete, *target_group_encoding));
        }
    }
    let payload = RunPayload {
        configuration: configuration(&directory, HarnessConfigurationOverrides::default()),
    };

    // Act
    let result = run(&real_run_deps(), RunParams, payload);

    // Assert
    let Ok(RunSuccessReturn { benchmarks, .. }) = result else {
        panic!("incompatible pairs do not refuse the run");
    };
    assert_eq!(benchmarks.len(), expected.len());
    for (outcome, (concrete, target_group_encoding)) in benchmarks.iter().zip(expected) {
        if declaration(concrete).target_group_encoding == target_group_encoding {
            let PairOutcome::Completed(outcome) = outcome else {
                panic!("the compatible pair completes");
            };
            assert_eq!(outcome.concrete, concrete);
            assert_eq!(outcome.target_group_encoding, target_group_encoding);
        } else {
            assert!(matches!(outcome, PairOutcome::Incompatible { .. }));
        }
    }
    // the_consumer_receives_the_concrete_the_params_name
}

/// Contract, carried: a scalar sampled through the operating-system source
///   encodes through `secret`, so every real pairing concrete's benchmark
///   completes.
/// Arrange: each member of `PAIRING_CONCRETES` with its declared target
///   group and the operating-system random source.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  each pair is `PairOutcome::Completed` and its measurement names
///   the selected concrete.
/// Boundary: the public call `run` and the benchmark sampling route.
/// Mocked:   the verifier family's mock concrete; the OS generator is real.
#[test]
fn a_sampled_scalar_encodes_through_secret() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("sampled-scalar");
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { benchmarks, .. }) = result else {
            panic!("{concrete:?}: the sampled scalar encodes through secret");
        };
        let [PairOutcome::Completed(outcome)] = benchmarks.as_slice() else {
            panic!("{concrete:?}: the benchmark completes");
        };
        assert_eq!(outcome.concrete, *concrete, "{concrete:?}");
    }
    // a_sampled_scalar_encodes_through_secret
}

/// Contract, carried: a sampling refusal reaches the caller unchanged as
///   the pair's `PairOutcome::Refused` inside `RunErrorReturn::Cells`.
/// Arrange: `PairingConcrete::Mock(SampleScalarWrongLength)` with the mock
///   declaration's target group.
/// Act:     `run` through the crate root.
/// Assert:  `benchmarks` equals the one refused pair carrying
///   `SampleScalar(WrongLength { expected: 64, actual: 64 })`, and every
///   cell still has its own outcome.
/// Boundary: the public call `run` and the benchmark sampling route.
/// Mocked:   the pairing and verifier families' mock concretes and the real
///   filesystem.
#[test]
fn a_sampling_refusal_reaches_the_caller_unchanged() {
    // Arrange
    let directory = work_directory("sampling-refusal");
    let concrete = PairingConcrete::Mock(MockIPairingAdapterFailureMode::SampleScalarWrongLength);
    let payload = RunPayload {
        configuration: configuration(
            &directory,
            HarnessConfigurationOverrides {
                selections: Some(selections(
                    vec![concrete],
                    vec![TargetGroupEncodingIdentifier::Bn254V1],
                )),
                ..Default::default()
            },
        ),
    };

    // Act
    let result = run(&real_run_deps(), RunParams, payload);

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, cells }) = result else {
        panic!("the sampling refusal is collected with every cell outcome");
    };
    assert_eq!(
        benchmarks,
        vec![PairOutcome::Refused {
            concrete,
            target_group_encoding: TargetGroupEncodingIdentifier::Bn254V1,
            refusal: RunPairRefusal::Benchmark(
                harness_crypto::PairingBenchmarkErrorReturn::SampleScalar(
                    SampleUniformScalarErrorReturn::WrongLength {
                        expected: 64,
                        actual: 64,
                    },
                ),
            ),
        }]
    );
    assert_eq!(cells.len(), ENCODING_CONCRETES.len());
    // a_sampling_refusal_reaches_the_caller_unchanged
}

/// Contract, carried: every benchmark operation is timed on every real
///   pairing concrete, with all five durations greater than `Duration::ZERO`.
/// Arrange: each member of `PAIRING_CONCRETES` with its declared target
///   group.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  each completed measurement's `mul_g1`, `mul_g2`, `msm_g1`,
///   `msm_g2`, and `pairing_product` exceed zero.
/// Boundary: the public call `run` and the benchmark group-operation route.
/// Mocked:   the verifier family's mock concrete; the monotonic clock is real.
#[test]
fn every_operation_is_timed_on_every_concrete() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("benchmark-timings");
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { benchmarks, .. }) = result else {
            panic!("{concrete:?}: the benchmark completes");
        };
        let [PairOutcome::Completed(outcome)] = benchmarks.as_slice() else {
            panic!("{concrete:?}: one benchmark outcome is returned");
        };
        assert!(
            outcome.measurement.timings.mul_g1 > Duration::ZERO,
            "{concrete:?}"
        );
        assert!(
            outcome.measurement.timings.mul_g2 > Duration::ZERO,
            "{concrete:?}"
        );
        assert!(
            outcome.measurement.timings.msm_g1 > Duration::ZERO,
            "{concrete:?}"
        );
        assert!(
            outcome.measurement.timings.msm_g2 > Duration::ZERO,
            "{concrete:?}"
        );
        assert!(
            outcome.measurement.timings.pairing_product > Duration::ZERO,
            "{concrete:?}"
        );
    }
    // every_operation_is_timed_on_every_concrete
}

/// Contract, carried: the report document records every value a cell's
///   measurement holds, under the canonical names of its typed identifiers.
/// Arrange: each real pairing concrete with its declared target group,
///   configured conditions and iterations, and a file report destination.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  the cell's parsed report and the file record its timings,
///   iterations, sizes, costs, defaults, adjustment, and canonical names.
/// Boundary: the public call `run` and the real report route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn the_document_records_every_value_a_measurement_holds() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("report-document");
        let report_path = directory.join("report.txt");
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    measurement: Some(MeasurementSettings {
                        iterations: NonZeroU32::new(5).unwrap(),
                        conditions: build_report_text(ReportTextConstructorParamsOverrides {
                            text: Some("conditions-a".to_string()),
                        }),
                    }),
                    report: Some(ReportSettings {
                        defaults: build_report_defaults(ReportDefaultsOverrides {
                            piece_group_size: NonZeroU32::new(16_384),
                            primary_curve: Some(PairingCurve::Bn254),
                        }),
                        adjustment: None,
                    }),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell completes");
        };
        let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
            panic!("{concrete:?}: one completed cell is returned");
        };
        let measurement = &outcome.measurement;
        let timings = &measurement.timings;
        let expected = json!({
            "curve": declaration(*concrete).curve.name(),
            "pairing_concrete": concrete.name(),
            "encoding": outcome.encoding.concrete.name(),
            "conditions": "conditions-a",
            "iterations": 5,
            "timings": {
                "prove_mint": {
                    "seconds": timings.prove_mint.as_secs(),
                    "subsec_nanos": timings.prove_mint.subsec_nanos(),
                },
                "prove_transfer": {
                    "seconds": timings.prove_transfer.as_secs(),
                    "subsec_nanos": timings.prove_transfer.subsec_nanos(),
                },
                "verify_mint": {
                    "seconds": timings.verify_mint.as_secs(),
                    "subsec_nanos": timings.verify_mint.subsec_nanos(),
                },
                "verify_transfer": {
                    "seconds": timings.verify_transfer.as_secs(),
                    "subsec_nanos": timings.verify_transfer.subsec_nanos(),
                },
                "decapsulate": {
                    "seconds": timings.decapsulate.as_secs(),
                    "subsec_nanos": timings.decapsulate.subsec_nanos(),
                },
            },
            "sizes_bytes": {
                "capsule": measurement.sizes.capsule,
                "envelope": measurement.sizes.envelope,
                "mint_proof": measurement.sizes.mint_proof,
                "transfer_proof": measurement.sizes.transfer_proof,
            },
            "costs": {
                "mint": { "description": { "entries": [
                    { "name": "execution_gas", "unit": "gas", "quantity": "1" },
                    { "name": "l1_data_fee", "unit": "wei", "quantity": "2" },
                ] } },
                "transfer": { "description": { "entries": [
                    { "name": "execution_gas", "unit": "gas", "quantity": "1" },
                    { "name": "l1_data_fee", "unit": "wei", "quantity": "2" },
                ] } },
            },
            "defaults_in_force": {
                "piece_group_size_bytes": 16384,
                "primary_curve": "bn254",
            },
            "adjustment": null,
        });
        let document: Value = serde_json::from_str(&outcome.report.document)
            .expect("the cell's report document is JSON");
        assert_eq!(document, expected, "{concrete:?}");
        let written = std::fs::read_to_string(report_path).expect("the report file is written");
        assert_eq!(written, outcome.report.document, "{concrete:?}");
    }
    // the_document_records_every_value_a_measurement_holds
}

/// Contract, carried: every measured operation is timed on every real
///   pairing concrete and recorded in the cell's report document.
/// Arrange: each real pairing concrete with its declared target group and a
///   file report destination.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  all five measurement timings exceed zero and each JSON timing
///   object records the same seconds and nanoseconds in the cell and file.
/// Boundary: the public call `run` and the real report route.
/// Mocked:   the verifier family's mock concrete; the monotonic clock and
///   filesystem are real.
#[test]
fn report_every_operation_is_timed_on_every_concrete() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("report-timings");
        let report_path = directory.join("report.txt");
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell completes");
        };
        let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
            panic!("{concrete:?}: one completed cell is returned");
        };
        let document: Value = serde_json::from_str(&outcome.report.document)
            .expect("the cell's report document is JSON");
        let written: Value = std::fs::read_to_string(report_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .expect("the file's report document is JSON");
        assert_eq!(written, document, "{concrete:?}");
        let timings = &outcome.measurement.timings;
        for (name, duration) in [
            ("prove_mint", timings.prove_mint),
            ("prove_transfer", timings.prove_transfer),
            ("verify_mint", timings.verify_mint),
            ("verify_transfer", timings.verify_transfer),
            ("decapsulate", timings.decapsulate),
        ] {
            assert!(duration > Duration::ZERO, "{concrete:?}: {name}");
            assert_eq!(
                document["timings"][name],
                json!({
                    "seconds": duration.as_secs(),
                    "subsec_nanos": duration.subsec_nanos(),
                }),
                "{concrete:?}: {name}"
            );
        }
    }
    // report_every_operation_is_timed_on_every_concrete
}

/// Contract, carried: the measurement and its report carry the iteration
///   count their means were computed from.
/// Arrange: `measurement.iterations` of `5` for every real pairing concrete
///   with its declared target group and a file report destination.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  each completed cell's measurement, report document, and written
///   document all carry iterations `5`.
/// Boundary: the public call `run` and the real measurement/report route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn the_measurement_carries_the_iteration_count_its_means_were_computed_from() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("report-iterations");
        let report_path = directory.join("report.txt");
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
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
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell completes");
        };
        let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
            panic!("{concrete:?}: one completed cell is returned");
        };
        assert_eq!(outcome.measurement.iterations.get(), 5, "{concrete:?}");
        let document: Value = serde_json::from_str(&outcome.report.document)
            .expect("the cell's report document is JSON");
        assert_eq!(document["iterations"], Value::from(5), "{concrete:?}");
        let written: Value = std::fs::read_to_string(report_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .expect("the file's report document is JSON");
        assert_eq!(written["iterations"], Value::from(5), "{concrete:?}");
    }
    // the_measurement_carries_the_iteration_count_its_means_were_computed_from
}

/// Contract, carried: every delivered object is sized by the encodings of
///   its elements, and those byte sizes reach the report document.
/// Arrange: each real pairing concrete with its declared target group and a
///   file report destination.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  capsule, envelope, mint-proof, and transfer-proof sizes are
///   positive and equal in the measurement, cell report, and written file.
/// Boundary: the public call `run` and the real measurement/report route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn every_object_is_sized_by_the_encodings_of_its_elements() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("report-sizes");
        let report_path = directory.join("report.txt");
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell completes");
        };
        let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
            panic!("{concrete:?}: one completed cell is returned");
        };
        let sizes = &outcome.measurement.sizes;
        assert!(sizes.capsule > 0, "{concrete:?}");
        assert!(sizes.envelope > 0, "{concrete:?}");
        assert!(sizes.mint_proof > 0, "{concrete:?}");
        assert!(sizes.transfer_proof > 0, "{concrete:?}");
        let expected = json!({
            "capsule": sizes.capsule,
            "envelope": sizes.envelope,
            "mint_proof": sizes.mint_proof,
            "transfer_proof": sizes.transfer_proof,
        });
        let document: Value = serde_json::from_str(&outcome.report.document)
            .expect("the cell's report document is JSON");
        assert_eq!(document["sizes_bytes"], expected, "{concrete:?}");
        let written: Value = std::fs::read_to_string(report_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .expect("the file's report document is JSON");
        assert_eq!(written["sizes_bytes"], expected, "{concrete:?}");
    }
    // every_object_is_sized_by_the_encodings_of_its_elements
}

/// Contract, carried: every accepted delivery reports the cost the verifier
///   returned, with independent execution-gas `1` and L1-data-fee `2`
///   entries in the cell's report and written document.
/// Arrange: each real pairing concrete with its declared target group and a
///   file report destination.
/// Act:     `run` through the crate root, once per concrete.
/// Assert:  mint and transfer measurements equal the independent
///   `VerifyCost`, and both JSON cost descriptions carry its two entries.
/// Boundary: the public call `run` and the verifier/measurement/report route.
/// Mocked:   the verifier family's mock concrete and the real filesystem.
#[test]
fn every_accepted_delivery_reports_the_cost_the_verifier_returned() {
    for concrete in PAIRING_CONCRETES {
        // Arrange
        let directory = work_directory("report-costs");
        let report_path = directory.join("report.txt");
        let expected_cost = expected_cost();
        let expected_document = json!({
            "mint": { "description": { "entries": [
                { "name": "execution_gas", "unit": "gas", "quantity": "1" },
                { "name": "l1_data_fee", "unit": "wei", "quantity": "2" },
            ] } },
            "transfer": { "description": { "entries": [
                { "name": "execution_gas", "unit": "gas", "quantity": "1" },
                { "name": "l1_data_fee", "unit": "wei", "quantity": "2" },
            ] } },
        });
        let payload = RunPayload {
            configuration: configuration(
                &directory,
                HarnessConfigurationOverrides {
                    selections: Some(selections(
                        vec![*concrete],
                        vec![declaration(*concrete).target_group_encoding],
                    )),
                    ..Default::default()
                },
            ),
        };

        // Act
        let result = run(&real_run_deps(), RunParams, payload);

        // Assert
        let Ok(RunSuccessReturn { cells, .. }) = result else {
            panic!("{concrete:?}: the compatible cell completes");
        };
        let [CellOutcome::Completed(outcome)] = cells.as_slice() else {
            panic!("{concrete:?}: one completed cell is returned");
        };
        assert_eq!(
            outcome.measurement.costs.mint, expected_cost,
            "{concrete:?}"
        );
        assert_eq!(
            outcome.measurement.costs.transfer, expected_cost,
            "{concrete:?}"
        );
        let document: Value = serde_json::from_str(&outcome.report.document)
            .expect("the cell's report document is JSON");
        assert_eq!(document["costs"], expected_document, "{concrete:?}");
        let written: Value = std::fs::read_to_string(report_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .expect("the file's report document is JSON");
        assert_eq!(written["costs"], expected_document, "{concrete:?}");
    }
    // every_accepted_delivery_reports_the_cost_the_verifier_returned
}
