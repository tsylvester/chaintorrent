#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Private-surface enumeration:
//   `a_successful_runs_outcome_is_written_with_every_value_it_holds`
//       proven by the block of the same name.
//   `a_run_refused_at_any_cell_is_written_with_every_cells_outcome`
//       proven by the block of the same name.

use chain::{CreateChainAdapter, LookupChainDeclarationAdapter};
use chain_forms::CreateChainFormsAdapter;
use core::num::NonZeroU32;
use core::time::Duration;
use encoding::{CanonicalFieldValue, CreateEncodingAdapter, ENCODING_CONCRETES};
use envelope::{CreateKeyAgreementAdapter, LookupEnvelopeDeclarationAdapter};
use hash_to_scalar::CreateHashToScalarAdapter;
use kem::CreateKemAdapter;
use pairing::{
    CreatePairingAdapter, LookupPairingDeclarationAdapter, LookupPairingDeclarationDeps,
    LookupPairingDeclarationParams, LookupPairingDeclarationPayload, PAIRING_CONCRETES,
    PairingConcrete, TARGET_GROUP_ENCODING_IDENTIFIERS, TargetGroupEncodingIdentifier,
    lookup_pairing_declaration,
};
use proof::CreateDeliveryProofAdapter;
use random::{CreateRandomSourceAdapter, RandomSourceKind};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env::temp_dir;
use std::path::{Path, PathBuf};

use super::mock::{
    OutputParamsOverrides, OutputPayloadOverrides, build_output_deps, build_output_params,
    build_output_payload,
};
use super::output;
use crate::config::provides::{
    AdmitOutputPayloadOverrides, AdmittedDeploymentRecords, AdmittedEncoding, AdmittedGenerate,
    AdmittedGenerateOverrides, AdmittedOutputOverrides, AdmittedSelectionsOverrides,
    AdmittedVerifierOverrides, DestinationKind, DestinationTableOverrides, HarnessConfiguration,
    HarnessConfigurationOverrides, MeasurementSettings, OutputDestination, OutputTableOverrides,
    admit_output, build_admit_output_deps, build_admit_output_params, build_admit_output_payload,
    build_admitted_chain, build_admitted_generate, build_admitted_output,
    build_admitted_selections, build_admitted_verifier, build_destination_table,
    build_harness_configuration, build_output_table,
};
use crate::delivery::provides::{MintAdapter, TransferAdapter};
use crate::generate::provides::{
    AdmitGenerateCompositionAdapter, ContractSuiteIdentifier, CreateGenerateAdapter,
    GENERATE_CONCRETES, LookupGenerateDeclarationAdapter, build_generate_concrete,
    build_generate_kind_configurations,
};
use crate::measure::provides::{DeliveryMeasurement, MeasureAdapter};
use crate::report::provides::{ReportAdapter, ReportDestination, build_report_text};
use crate::run::provides::{
    AdmitContextsAdapter, CellOutcome, PairOutcome, RunDeps, RunErrorReturn, RunParams, RunPayload,
    run,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionAdapter, CreateVerifierAdapter, LookupVerifierDeclarationAdapter,
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, MockIVerifierAdapterFailureMode, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, lookup_verifier_declaration,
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

fn work_directory(name: &str) -> PathBuf {
    let directory = temp_dir().join(format!("chaintorrent-output-{name}-{}", std::process::id()));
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

fn admitted_destinations(directory: &Path, count: usize) -> Vec<OutputDestination> {
    admit_output(
        &build_admit_output_deps(Default::default()),
        build_admit_output_params(Default::default()),
        build_admit_output_payload(AdmitOutputPayloadOverrides {
            output: Some(build_output_table(OutputTableOverrides {
                destinations: Some(
                    (0..count)
                        .map(|index| {
                            build_destination_table(DestinationTableOverrides {
                                kind: Some(DestinationKind::File.name().to_string()),
                                path: Some(Some(directory.join(format!("outcome-{index}.json")))),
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

/// Contract: a successful run's outcome is written with every value it
///   holds — every pair and cell appears once in iteration order with its
///   members by canonical `name()` spelling, compatible outcomes completed
///   and cross-curve outcomes incompatible, and every destination receives
///   the same text.
/// Arrange: the three declared lists in configured and reverse order, with
///   one and two admitted file destinations.
/// Act:     `run` through the crate's functions, then `output`, once per
///   case.
/// Assert:  the result is `Ok`, its `text` parsed equals the `json!`
///   literal built in Arrange from the outcome's values field by field,
///   and each file read back equals the returned text.
/// Boundary: the real `admit_output`, `consume_random_source`,
///   `lookup_chain_declaration`, `lookup_pairing_declaration`,
///   `admit_pairing_composition`, `run`, `render_outcome`, and `output`.
/// Mocked:  the verifier family's mock concrete under `NoFailure`.
#[test]
fn a_successful_runs_outcome_is_written_with_every_value_it_holds() {
    for (reversed, destination_count) in [(false, 1), (false, 2), (true, 1), (true, 2)] {
        // Arrange
        let name = if reversed { "reverse" } else { "configured" };
        let directory = work_directory(&format!("success-{name}-{destination_count}"));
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
        let expected = match &outcome {
            Ok(success) => json!({
                "outcome": "succeeded",
                "benchmarks": success.benchmarks.iter().map(pair_json).collect::<Vec<Value>>(),
                "cells": success.cells.iter().map(cell_json).collect::<Vec<Value>>()
            }),
            Err(error) => panic!("{name}: the run succeeds, not {error:?}"),
        };
        let destinations = admitted_destinations(&directory, destination_count);

        // Act
        let returned = output(
            &build_output_deps(Default::default()),
            build_output_params(OutputParamsOverrides {
                destinations: Some(destinations.clone()),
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
        for destination in &destinations {
            match destination {
                OutputDestination::File { path } => {
                    assert_eq!(
                        std::fs::read_to_string(path).unwrap_or_else(|_| {
                            panic!("{name}: the file {} reads", path.display())
                        }),
                        returned.text,
                        "{name}"
                    );
                }
                OutputDestination::StandardOutput => {
                    panic!("{name}: a file destination was expected")
                }
            }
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
/// Act:     `run` through the crate's functions, then `output`, once per
///   case.
/// Assert:  the result is `Ok`, its `text` parsed equals the `json!`
///   literal built in Arrange with each refusal's `Debug` text taken before
///   the outcome is handed, and each file read back equals the returned
///   text.
/// Boundary: the real `admit_output`, `run`, `render_outcome`, and
///   `output`.
/// Mocked:  the verifier family's mock concrete.
#[test]
fn a_run_refused_at_any_cell_is_written_with_every_cells_outcome() {
    let recorded_curves = PAIRING_CONCRETES
        .iter()
        .map(|concrete| declaration(*concrete).curve)
        .collect::<BTreeSet<_>>();
    for (case_index, recorded_curve) in recorded_curves.into_iter().enumerate() {
        for destination_count in [1, 2] {
            // Arrange
            let directory = work_directory(&format!("refusal-{case_index}-{destination_count}"));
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
            let destinations = admitted_destinations(&directory, destination_count);

            // Act
            let returned = output(
                &build_output_deps(Default::default()),
                build_output_params(OutputParamsOverrides {
                    destinations: Some(destinations.clone()),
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
            for destination in &destinations {
                match destination {
                    OutputDestination::File { path } => {
                        assert_eq!(
                            std::fs::read_to_string(path).unwrap_or_else(|_| {
                                panic!("case {case_index}: the file {} reads", path.display())
                            }),
                            returned.text,
                            "case {case_index}"
                        );
                    }
                    OutputDestination::StandardOutput => {
                        panic!("case {case_index}: a file destination was expected")
                    }
                }
            }
            // a_run_refused_at_any_cell_is_written_with_every_cells_outcome
        }
    }
}
