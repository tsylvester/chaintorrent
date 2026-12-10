#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Public-surface enumeration:
//   Own entries, each proven by the block of the same name —
//     a_successful_runs_outcome_is_written_with_every_value_it_holds
//     a_run_refused_at_any_cell_is_written_with_every_cells_outcome
//   Carried, `harness-crypto/run`, each proven by the block of the same name —
//     the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell
//     each_completed_cell_is_reported_under_its_names_with_the_configured_defaults
//     every_refused_cell_is_its_outcome_once_in_iteration_order
//   Carried, `harness-crypto/config/admit_output`, each proven by the block of the same name —
//     every_declared_destination_kind_is_admitted_to_its_own_variant
//     a_destination_list_keeps_the_order_the_document_holds

use chain::{CreateChainAdapter, LookupChainDeclarationAdapter};
use chain_forms::CreateChainFormsAdapter;
use core::num::NonZeroU32;
use core::time::Duration;
use encoding::{CanonicalFieldValue, CreateEncodingAdapter, ENCODING_CONCRETES};
use envelope::{CreateKeyAgreementAdapter, LookupEnvelopeDeclarationAdapter};
use harness_crypto::{
    AdmitContextsAdapter, AdmitGenerateCompositionAdapter, AdmitOutputPayloadOverrides,
    AdmitVerifierCompositionAdapter, AdmittedEncoding, AdmittedGenerate, AdmittedGenerateOverrides,
    AdmittedOutputOverrides, AdmittedSelections, AdmittedSelectionsOverrides,
    AdmittedVerifierOverrides, CellOutcome, ContractSuiteIdentifier, CreateGenerateAdapter,
    CreateVerifierAdapter, DESTINATION_KINDS, DeliveryMeasurement, DestinationKind,
    DestinationTableOverrides, GENERATE_CONCRETES, HarnessConfiguration,
    HarnessConfigurationOverrides, LookupGenerateDeclarationAdapter,
    LookupVerifierDeclarationAdapter, LookupVerifierDeclarationDeps,
    LookupVerifierDeclarationParams, LookupVerifierDeclarationPayload, MeasureAdapter,
    MeasurementSettings, MintAdapter, MockIVerifierAdapterFailureMode, OutputDestination,
    OutputErrorReturn, OutputParamsOverrides, OutputPayloadOverrides, OutputTableOverrides,
    PairOutcome, ReportAdapter, ReportAdjustmentOverrides, ReportDefaultsOverrides,
    ReportDestination, ReportSettings, ReportTextConstructorParamsOverrides, RunDeps,
    RunErrorReturn, RunParams, RunPayload, RunSuccessReturn, TransferAdapter, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, admit_output, build_admit_output_deps,
    build_admit_output_params, build_admit_output_payload, build_admitted_chain,
    build_admitted_generate, build_admitted_output, build_admitted_selections,
    build_admitted_verifier, build_destination_table, build_generate_concrete,
    build_generate_kind_configurations, build_harness_configuration, build_output_deps,
    build_output_params, build_output_payload, build_output_table, build_report_adjustment,
    build_report_defaults, build_report_text, lookup_verifier_declaration, output, run,
};
use hash_to_scalar::CreateHashToScalarAdapter;
use kem::CreateKemAdapter;
use pairing::{
    CreatePairingAdapter, LookupPairingDeclarationAdapter, LookupPairingDeclarationDeps,
    LookupPairingDeclarationParams, LookupPairingDeclarationPayload, PAIRING_CONCRETES,
    PairingConcrete, PairingCurve, TARGET_GROUP_ENCODING_IDENTIFIERS,
    TargetGroupEncodingIdentifier, lookup_pairing_declaration,
};
use proof::CreateDeliveryProofAdapter;
use random::{CreateRandomSourceAdapter, RandomSourceKind};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env::temp_dir;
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

fn work_directory(name: &str) -> PathBuf {
    let directory = temp_dir().join(format!(
        "chaintorrent-public-output-{name}-{}",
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

fn verifier_contract_suite() -> ContractSuiteIdentifier {
    let Ok(lookup) = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Mock,
        },
        LookupVerifierDeclarationPayload,
    );
    lookup.declaration.contract_suite
}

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

fn admit_output_entries(entries: &[(DestinationKind, Option<PathBuf>)]) -> Vec<OutputDestination> {
    admit_output(
        &build_admit_output_deps(Default::default()),
        build_admit_output_params(Default::default()),
        build_admit_output_payload(AdmitOutputPayloadOverrides {
            output: Some(build_output_table(OutputTableOverrides {
                destinations: Some(
                    entries
                        .iter()
                        .map(|(kind, path)| {
                            build_destination_table(DestinationTableOverrides {
                                kind: Some(kind.name().to_string()),
                                path: Some(path.clone()),
                            })
                        })
                        .collect(),
                ),
            })),
            ..Default::default()
        }),
    )
    .expect("the destinations admit")
    .admitted
    .destinations
}

fn file_destinations(directory: &Path, count: usize) -> (Vec<OutputDestination>, Vec<PathBuf>) {
    let paths: Vec<PathBuf> = (0..count)
        .map(|index| directory.join(format!("outcome-{index}.json")))
        .collect();
    let destinations = admit_output_entries(
        &paths
            .iter()
            .map(|path| (DestinationKind::File, Some(path.clone())))
            .collect::<Vec<_>>(),
    );
    (destinations, paths)
}

fn duration_json(value: Duration) -> Value {
    json!({ "seconds": value.as_secs(), "subsec_nanos": value.subsec_nanos() })
}

fn cost_json(cost: &VerifyCost) -> Value {
    json!({
        "description": {
            "entries": cost
                .description
                .entries
                .iter()
                .map(|entry| {
                    json!({
                        "name": entry.name,
                        "unit": entry.unit,
                        "quantity": entry.quantity.value.to_string()
                    })
                })
                .collect::<Vec<Value>>()
        }
    })
}

fn measurement_json(measurement: &DeliveryMeasurement) -> Value {
    let timings = &measurement.timings;
    let sizes = &measurement.sizes;
    json!({
        "iterations": measurement.iterations.get(),
        "timings": {
            "prove_mint": duration_json(timings.prove_mint),
            "prove_transfer": duration_json(timings.prove_transfer),
            "verify_mint": duration_json(timings.verify_mint),
            "verify_transfer": duration_json(timings.verify_transfer),
            "decapsulate": duration_json(timings.decapsulate)
        },
        "sizes_bytes": {
            "capsule": sizes.capsule,
            "envelope": sizes.envelope,
            "mint_proof": sizes.mint_proof,
            "transfer_proof": sizes.transfer_proof
        },
        "costs": {
            "mint": cost_json(&measurement.costs.mint),
            "transfer": cost_json(&measurement.costs.transfer)
        }
    })
}

fn pair_json(pair: &PairOutcome) -> Value {
    match pair {
        PairOutcome::Completed(entry) => {
            let timings = &entry.measurement.timings;
            json!({
                "concrete": entry.concrete.name(),
                "target_group_encoding": entry.target_group_encoding.name(),
                "outcome": "completed",
                "iterations": entry.measurement.iterations.get(),
                "timings": {
                    "mul_g1": duration_json(timings.mul_g1),
                    "mul_g2": duration_json(timings.mul_g2),
                    "msm_g1": duration_json(timings.msm_g1),
                    "msm_g2": duration_json(timings.msm_g2),
                    "pairing_product": duration_json(timings.pairing_product)
                }
            })
        }
        PairOutcome::Incompatible {
            concrete,
            target_group_encoding,
            refusal,
        } => json!({
            "concrete": concrete.name(),
            "target_group_encoding": target_group_encoding.name(),
            "outcome": "incompatible",
            "refusal": format!("{:?}", refusal)
        }),
        PairOutcome::Refused {
            concrete,
            target_group_encoding,
            refusal,
        } => json!({
            "concrete": concrete.name(),
            "target_group_encoding": target_group_encoding.name(),
            "outcome": "refused",
            "refusal": format!("{:?}", refusal)
        }),
    }
}

fn cell_json(cell: &CellOutcome) -> Value {
    match cell {
        CellOutcome::Completed(entry) => json!({
            "concrete": entry.concrete.name(),
            "target_group_encoding": entry.target_group_encoding.name(),
            "encoding": entry.encoding.concrete.name(),
            "outcome": "completed",
            "files": entry
                .files
                .iter()
                .map(|file| {
                    json!({
                        "kind": match file.kind {
                            Some(kind) => Value::from(kind.name()),
                            None => Value::Null,
                        },
                        "path": file.path.to_string_lossy().into_owned()
                    })
                })
                .collect::<Vec<Value>>(),
            "measurement": measurement_json(&entry.measurement),
            "report": entry.report.document.as_str()
        }),
        CellOutcome::Incompatible {
            concrete,
            target_group_encoding,
            encoding,
            refusal,
        } => json!({
            "concrete": concrete.name(),
            "target_group_encoding": target_group_encoding.name(),
            "encoding": encoding.concrete.name(),
            "outcome": "incompatible",
            "refusal": format!("{:?}", refusal)
        }),
        CellOutcome::Refused {
            concrete,
            target_group_encoding,
            encoding,
            refusal,
        } => json!({
            "concrete": concrete.name(),
            "target_group_encoding": target_group_encoding.name(),
            "encoding": encoding.concrete.name(),
            "outcome": "refused",
            "refusal": format!("{:?}", refusal)
        }),
    }
}

fn expected_document(success: &RunSuccessReturn) -> Value {
    json!({
        "outcome": "succeeded",
        "benchmarks": success.benchmarks.iter().map(pair_json).collect::<Vec<Value>>(),
        "cells": success.cells.iter().map(cell_json).collect::<Vec<Value>>()
    })
}

/// Contract: a successful run's outcome is written with every value it
///   holds — every pair and cell appears once in iteration order with
///   canonical member names, compatible outcomes completed and cross-curve
///   outcomes incompatible, and every destination receives the same text.
/// Arrange: the three declared lists in configured and reverse order, with
///   one and two admitted file destinations.
/// Act:     `run`, then `output`, through the crate root, once per case.
/// Assert:  `Ok`, the `text` parsed equals the `json!` literal built in
///   Arrange field by field from the outcome's values, and each file read
///   back equals the returned text.
/// Boundary: the public call `output` over the `RunReturn` the public call
///   `run` returned and the destinations the public call `admit_output`
///   admitted.
/// Mocked:   the verifier family's mock concrete and the filesystem, a
///   real directory.
#[test]
fn a_successful_runs_outcome_is_written_with_every_value_it_holds() {
    for (reversed, destination_count) in [(false, 1), (false, 2), (true, 1), (true, 2)] {
        // Arrange
        let name = if reversed { "reverse" } else { "configured" };
        let directory = work_directory(&format!("own-success-{name}-{destination_count}"));
        let mut concretes = PAIRING_CONCRETES.to_vec();
        let mut target_group_encodings = TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec();
        let mut encodings = ENCODING_CONCRETES.to_vec();
        if reversed {
            concretes.reverse();
            target_group_encodings.reverse();
            encodings.reverse();
        }
        let mut admitted_selections = selections(concretes, target_group_encodings);
        admitted_selections.encodings = encodings
            .iter()
            .map(|concrete| AdmittedEncoding {
                concrete: *concrete,
            })
            .collect();
        let outcome = run(
            &real_run_deps(),
            RunParams,
            RunPayload {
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
            },
        );
        let success = outcome
            .as_ref()
            .unwrap_or_else(|_| panic!("{name}: the run over real concretes succeeds"));
        let expected = expected_document(success);
        let (destinations, paths) = file_destinations(&directory, destination_count);

        // Act
        let returned = output(
            &build_output_deps(Default::default()),
            build_output_params(OutputParamsOverrides {
                destinations: Some(destinations),
            }),
            build_output_payload(OutputPayloadOverrides {
                outcome: Some(outcome),
            }),
        )
        .unwrap_or_else(|_| panic!("{name}: the writes succeed"));

        // Assert
        let parsed: Value = serde_json::from_str(&returned.text)
            .unwrap_or_else(|_| panic!("{name}: the text parses"));
        assert_eq!(parsed, expected, "{name}");
        for path in &paths {
            assert_eq!(
                std::fs::read_to_string(path)
                    .unwrap_or_else(|_| { panic!("{name}: the file {} reads", path.display()) }),
                returned.text,
                "{name}"
            );
        }
        // a_successful_runs_outcome_is_written_with_every_value_it_holds
    }
}

/// Contract: a run refused at any cell is written with every cell's outcome
///   — every pair and cell appears once in iteration order with canonical
///   member names, completed recorded cells, refused unrecorded cells, and
///   incompatible cross-curve outcomes, and every destination receives the
///   same text.
/// Arrange: each distinct typed `PairingCurve` the selected concretes'
///   declarations supply as the sole deployment-record curve, with one and
///   two admitted file destinations.
/// Act:     `run`, then `output`, through the crate root, once per case.
/// Assert:  `Ok`, the `text` parsed equals the `json!` literal built in
///   Arrange with each refusal's `Debug` text taken before the outcome is
///   handed, and each file read back equals the returned text.
/// Boundary: the public call `output` over the `RunReturn` the public call
///   `run` returned and the destinations the public call `admit_output`
///   admitted.
/// Mocked:   the verifier family's mock concrete and the filesystem, a
///   real directory.
#[test]
fn a_run_refused_at_any_cell_is_written_with_every_cells_outcome() {
    let recorded_curves = PAIRING_CONCRETES
        .iter()
        .map(|concrete| declaration(*concrete).curve)
        .collect::<BTreeSet<_>>();
    for (case_index, recorded_curve) in recorded_curves.into_iter().enumerate() {
        for destination_count in [1, 2] {
            // Arrange
            let directory =
                work_directory(&format!("own-refusal-{case_index}-{destination_count}"));
            let deployment_records = BTreeMap::from([(
                verifier_contract_suite(),
                BTreeMap::from([(
                    recorded_curve,
                    CanonicalFieldValue::FixedBytes20([0x11; 20]),
                )]),
            )]);
            let outcome = run(
                &real_run_deps(),
                RunParams,
                RunPayload {
                    configuration: configuration(
                        &directory,
                        HarnessConfigurationOverrides {
                            deployment_records: Some(deployment_records),
                            ..Default::default()
                        },
                    ),
                },
            );
            let expected = match &outcome {
                Err(RunErrorReturn::Cells { benchmarks, cells }) => json!({
                    "outcome": "refused",
                    "benchmarks": benchmarks.iter().map(pair_json).collect::<Vec<Value>>(),
                    "cells": cells.iter().map(cell_json).collect::<Vec<Value>>()
                }),
                _ => panic!("case {case_index}: the unrecorded curve's cells refuse"),
            };
            let (destinations, paths) = file_destinations(&directory, destination_count);

            // Act
            let returned = output(
                &build_output_deps(Default::default()),
                build_output_params(OutputParamsOverrides {
                    destinations: Some(destinations),
                }),
                build_output_payload(OutputPayloadOverrides {
                    outcome: Some(outcome),
                }),
            )
            .unwrap_or_else(|_| panic!("case {case_index}: the writes succeed"));

            // Assert
            let parsed: Value = serde_json::from_str(&returned.text)
                .unwrap_or_else(|_| panic!("case {case_index}: the text parses"));
            assert_eq!(parsed, expected, "case {case_index}");
            for path in &paths {
                assert_eq!(
                    std::fs::read_to_string(path).unwrap_or_else(|_| {
                        panic!("case {case_index}: the file {} reads", path.display())
                    }),
                    returned.text,
                    "case {case_index}"
                );
            }
            // a_run_refused_at_any_cell_is_written_with_every_cells_outcome
        }
    }
}

/// Contract, carried: the document's `benchmarks` array holds one object
///   per pair in iteration order and its `cells` array one per cell, each
///   naming its members by canonical `name()` spellings and its outcome —
///   completed values on compatible entries and refusals on cross-curve
///   entries.
/// Arrange: the three declared lists in configured and reverse order and
///   one admitted file destination.
/// Act:     `run`, then `output`, through the crate root, once per case.
/// Assert:  `Ok`, the parsed arrays equal the objects built from the
///   outcome's pairs and cells in their held order.
/// Boundary: the public calls `run` and `output`.
/// Mocked:   the verifier family's mock concrete and the filesystem, a
///   real directory.
#[test]
fn the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell() {
    for reversed in [false, true] {
        // Arrange
        let name = if reversed { "reverse" } else { "configured" };
        let directory = work_directory(&format!("carried-matrix-{name}"));
        let mut concretes = PAIRING_CONCRETES.to_vec();
        let mut target_group_encodings = TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec();
        let mut encodings = ENCODING_CONCRETES.to_vec();
        if reversed {
            concretes.reverse();
            target_group_encodings.reverse();
            encodings.reverse();
        }
        let mut admitted_selections = selections(concretes, target_group_encodings);
        admitted_selections.encodings = encodings
            .iter()
            .map(|concrete| AdmittedEncoding {
                concrete: *concrete,
            })
            .collect();
        let outcome = run(
            &real_run_deps(),
            RunParams,
            RunPayload {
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
            },
        );
        let success = outcome
            .as_ref()
            .unwrap_or_else(|_| panic!("{name}: the run over real concretes succeeds"));
        let expected = expected_document(success);
        let (destinations, paths) = file_destinations(&directory, 1);

        // Act
        let returned = output(
            &build_output_deps(Default::default()),
            build_output_params(OutputParamsOverrides {
                destinations: Some(destinations),
            }),
            build_output_payload(OutputPayloadOverrides {
                outcome: Some(outcome),
            }),
        )
        .unwrap_or_else(|_| panic!("{name}: the writes succeed"));

        // Assert
        let parsed: Value = serde_json::from_str(&returned.text)
            .unwrap_or_else(|_| panic!("{name}: the text parses"));
        assert_eq!(parsed["benchmarks"], expected["benchmarks"], "{name}");
        assert_eq!(parsed["cells"], expected["cells"], "{name}");
        assert_eq!(
            std::fs::read_to_string(&paths[0]).expect("the output file reads"),
            returned.text,
            "{name}"
        );
        // the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell
    }
}

/// Contract, carried: the `report` member of each completed cell's object
///   holds that cell's report document verbatim as one string, the document
///   the configured report destination holds.
/// Arrange: all real concretes and an absent adjustment, then an adjustment
///   holding a piece-group size alone, and one admitted file destination.
/// Act:     `run`, then `output`, through the crate root, once per case.
/// Assert:  `Ok`, each completed cell's `report` member equals that cell's
///   `report.document`, and the report file equals the final completed
///   cell's document.
/// Boundary: the public calls `run` and `output`.
/// Mocked:   the verifier family's mock concrete and the filesystem, a
///   real directory.
#[test]
fn each_completed_cell_is_reported_under_its_names_with_the_configured_defaults() {
    for (name, adjustment) in [
        ("absent adjustment", None),
        (
            "adjustment of a piece-group size alone",
            Some(build_report_adjustment(ReportAdjustmentOverrides {
                piece_group_size: Some(NonZeroU32::new(32_768)),
                ..Default::default()
            })),
        ),
    ] {
        // Arrange
        let directory = work_directory(&format!("carried-report-{name}"));
        let defaults = build_report_defaults(ReportDefaultsOverrides {
            piece_group_size: NonZeroU32::new(16_384),
            primary_curve: Some(PairingCurve::Bn254),
        });
        let outcome = run(
            &real_run_deps(),
            RunParams,
            RunPayload {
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
            },
        );
        let success = outcome
            .as_ref()
            .unwrap_or_else(|_| panic!("{name}: the run over real concretes succeeds"));
        let expected_documents: Vec<Option<String>> = success
            .cells
            .iter()
            .map(|cell| match cell {
                CellOutcome::Completed(entry) => Some(entry.report.document.clone()),
                _ => None,
            })
            .collect();
        let final_document = expected_documents
            .iter()
            .flatten()
            .last()
            .expect("a compatible cell is reported")
            .clone();
        let (destinations, paths) = file_destinations(&directory, 1);

        // Act
        let returned = output(
            &build_output_deps(Default::default()),
            build_output_params(OutputParamsOverrides {
                destinations: Some(destinations),
            }),
            build_output_payload(OutputPayloadOverrides {
                outcome: Some(outcome),
            }),
        )
        .unwrap_or_else(|_| panic!("{name}: the writes succeed"));

        // Assert
        let parsed: Value = serde_json::from_str(&returned.text)
            .unwrap_or_else(|_| panic!("{name}: the text parses"));
        let cells = parsed["cells"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: `cells` is an array"));
        assert_eq!(cells.len(), expected_documents.len(), "{name}");
        for (cell, document) in cells.iter().zip(&expected_documents) {
            if let Some(document) = document {
                assert_eq!(cell["report"], json!(document), "{name}");
            }
        }
        assert_eq!(
            std::fs::read_to_string(directory.join("report.txt"))
                .unwrap_or_else(|_| panic!("{name}: the report file reads")),
            final_document,
            "{name}: the configured report destination holds the final document"
        );
        assert_eq!(
            std::fs::read_to_string(&paths[0]).expect("the output file reads"),
            returned.text,
            "{name}"
        );
        // each_completed_cell_is_reported_under_its_names_with_the_configured_defaults
    }
}

/// Contract, carried: the document's `cells` array holds one object per
///   cell in iteration order, each naming its members by canonical `name()`
///   spellings and its outcome, refused and incompatible cells carrying
///   their refusal's diagnostic `Debug` text, and `outcome` is `refused`.
/// Arrange: each distinct typed deployment-record curve the selected
///   concretes supply and one admitted file destination.
/// Act:     `run`, then `output`, through the crate root, once per case.
/// Assert:  `Ok`, the parsed `cells` equals the objects built from every
///   cell in held order, and the file holds the same text.
/// Boundary: the public calls `run` and `output`.
/// Mocked:   the verifier family's mock concrete and the filesystem, a
///   real directory.
#[test]
fn every_refused_cell_is_its_outcome_once_in_iteration_order() {
    let recorded_curves = PAIRING_CONCRETES
        .iter()
        .map(|concrete| declaration(*concrete).curve)
        .collect::<BTreeSet<_>>();
    for (case_index, recorded_curve) in recorded_curves.into_iter().enumerate() {
        // Arrange
        let directory = work_directory(&format!("carried-refusal-{case_index}"));
        let deployment_records = BTreeMap::from([(
            verifier_contract_suite(),
            BTreeMap::from([(
                recorded_curve,
                CanonicalFieldValue::FixedBytes20([0x11; 20]),
            )]),
        )]);
        let outcome = run(
            &real_run_deps(),
            RunParams,
            RunPayload {
                configuration: configuration(
                    &directory,
                    HarnessConfigurationOverrides {
                        deployment_records: Some(deployment_records),
                        ..Default::default()
                    },
                ),
            },
        );
        let expected = match &outcome {
            Err(RunErrorReturn::Cells { cells, .. }) => {
                json!(cells.iter().map(cell_json).collect::<Vec<Value>>())
            }
            _ => panic!("case {case_index}: the unrecorded curve's cells refuse"),
        };
        let (destinations, paths) = file_destinations(&directory, 1);

        // Act
        let returned = output(
            &build_output_deps(Default::default()),
            build_output_params(OutputParamsOverrides {
                destinations: Some(destinations),
            }),
            build_output_payload(OutputPayloadOverrides {
                outcome: Some(outcome),
            }),
        )
        .unwrap_or_else(|_| panic!("case {case_index}: the writes succeed"));

        // Assert
        let parsed: Value = serde_json::from_str(&returned.text)
            .unwrap_or_else(|_| panic!("case {case_index}: the text parses"));
        assert_eq!(parsed["outcome"], json!("refused"), "case {case_index}");
        assert_eq!(parsed["cells"], expected, "case {case_index}");
        assert_eq!(
            std::fs::read_to_string(&paths[0]).expect("the output file reads"),
            returned.text,
            "case {case_index}"
        );
        // every_refused_cell_is_its_outcome_once_in_iteration_order
    }
}

/// Contract, carried: a destination admitted for each member of
///   `DESTINATION_KINDS` is a destination the text reaches — a file
///   holding the path its entry carried and standard output the process's
///   standard output.
/// Arrange: one declared entry per member of `DESTINATION_KINDS`, the
///   destination chosen by an exhaustive `match` on the member — a file
///   path beneath the work directory for the file member — and the
///   default successful outcome.
/// Act:     `admit_output`, then `output`, through the crate root, once
///   per member.
/// Assert:  the admitted destination is the member's variant; a file read
///   back equal to the returned text and standard output returning `Ok`
///   with the same text.
/// Boundary: the public calls `admit_output` and `output`.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn every_declared_destination_kind_is_admitted_to_its_own_variant() {
    for (index, member) in DESTINATION_KINDS.iter().enumerate() {
        // Arrange
        let directory = work_directory(&format!("destination-kind-{index}"));
        let file_path = directory.join("outcome.json");
        let entry = match member {
            DestinationKind::StandardOutput => (*member, None),
            DestinationKind::File => (*member, Some(file_path.clone())),
        };
        let destinations = admit_output_entries(&[entry]);
        let payload = build_output_payload(Default::default());
        let success = payload
            .outcome
            .as_ref()
            .expect("the default outcome succeeds");
        let expected = expected_document(success);

        // Act
        let returned = output(
            &build_output_deps(Default::default()),
            build_output_params(OutputParamsOverrides {
                destinations: Some(destinations.clone()),
            }),
            payload,
        )
        .expect("the writes succeed");

        // Assert
        let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
        assert_eq!(parsed, expected, "the text reaches the destination");
        match (member, &destinations[0]) {
            (DestinationKind::StandardOutput, OutputDestination::StandardOutput) => {}
            (DestinationKind::File, OutputDestination::File { path }) => {
                assert_eq!(path, &file_path);
                assert_eq!(
                    std::fs::read_to_string(path).expect("the file reads"),
                    returned.text,
                    "the file holds the text"
                );
            }
            _ => panic!("the admitted destination is the member's variant"),
        }
        // every_declared_destination_kind_is_admitted_to_its_own_variant
    }
}

/// Contract, carried: the destinations are written in the order the
///   admitted list holds them — a refused destination stopping the writes
///   after it and leaving the writes before it.
/// Arrange: an admitted list whose first destination is the path of a
///   directory and a list whose last destination is that path, and the
///   default successful outcome.
/// Act:     `admit_output`, then `output`, through the crate root, once
///   per case.
/// Assert:  `Err(OutputErrorReturn::File { path, error })` with the
///   independently obtained path, kind, and text; the first case leaving
///   the later file unwritten and the second leaving the earlier file
///   holding the returned text.
/// Boundary: the public calls `admit_output` and `output`.
/// Mocked:   none; the filesystem is a real directory.
#[test]
fn a_destination_list_keeps_the_order_the_document_holds() {
    for (name, refuse_first) in [("refusal-first", true), ("refusal-last", false)] {
        // Arrange
        let directory = work_directory(&format!("destination-order-{name}"));
        let file = directory.join("outcome.json");
        let expected_error = std::fs::write(&directory, b"expected")
            .expect_err("writing a directory independently refuses");
        let mut entries = vec![
            (DestinationKind::File, Some(file.clone())),
            (DestinationKind::File, Some(directory.clone())),
        ];
        if refuse_first {
            entries.reverse();
        }
        let destinations = admit_output_entries(&entries);
        let payload = build_output_payload(Default::default());
        let success = payload
            .outcome
            .as_ref()
            .expect("the default outcome succeeds");
        let expected = expected_document(success);

        // Act
        let result = output(
            &build_output_deps(Default::default()),
            build_output_params(OutputParamsOverrides {
                destinations: Some(destinations),
            }),
            payload,
        );

        // Assert
        let Err(OutputErrorReturn::File { path, error }) = result else {
            panic!("{name}: the refused write is returned");
        };
        assert_eq!(path, directory, "{name}");
        assert_eq!(error.kind(), expected_error.kind(), "{name}");
        assert_eq!(error.to_string(), expected_error.to_string(), "{name}");
        if refuse_first {
            assert!(!file.exists(), "{name}: the later file is unwritten");
        } else {
            assert_eq!(
                std::fs::read_to_string(&file).expect("the file reads"),
                format!("{expected:#}"),
                "{name}: the earlier file holds the text the outcome renders to"
            );
        }
        // a_destination_list_keeps_the_order_the_document_holds
    }
}
