#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{
    FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantityOverrides, build_fee_description,
    build_fee_entry, build_fee_quantity,
};
use core::num::NonZeroU32;
use core::time::Duration;
use encoding::EncodingConcrete;
use pairing::{
    AdmitPairingCompositionErrorReturn, CreatePairingErrorReturn, MockIPairingAdapterFailureMode,
    PAIRING_CONCRETES, PairingConcrete, PairingDisagreement, SampleUniformScalarErrorReturn,
    TARGET_GROUP_ENCODING_IDENTIFIERS, TargetGroupEncodingIdentifier,
};
use serde_json::{Value, json};
use std::env::temp_dir;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::id;

use super::mock::{
    OutputParamsOverrides, OutputPayloadOverrides, build_output_deps, build_output_params,
    build_output_payload,
};
use super::output;
use crate::benchmark::provides::{
    PairingBenchmarkErrorReturn, PairingBenchmarkSuccessReturnOverrides,
    PairingOperationTimingsOverrides, build_pairing_benchmark_success_return,
    build_pairing_operation_timings,
};
use crate::config::provides::{AdmittedEncoding, OutputDestination, build_admitted_encoding};
use crate::generate::provides::{EmittedFileOverrides, VectorKind, build_emitted_file};
use crate::measure::provides::{
    DeliveryCostsOverrides, DeliveryMeasurementOverrides, DeliveryOperationTimingsOverrides,
    DeliverySizesOverrides, build_delivery_costs, build_delivery_measurement,
    build_delivery_operation_timings, build_delivery_sizes,
};
use crate::report::provides::{
    ReportErrorReturn, ReportSuccessReturnOverrides, build_report_success_return,
};
use crate::run::provides::{
    CellOutcome, PairOutcome, RunCellOutcomeOverrides, RunCellRefusal, RunErrorReturn,
    RunPairOutcomeOverrides, RunPairRefusal, RunSuccessReturnOverrides, build_run_cell_outcome,
    build_run_pair_outcome, build_run_success_return,
};
use crate::verifier::provides::{VerifyCostOverrides, build_verify_cost};

/// Contract: Render success, pair, cell, and measurement → the text is one
///   JSON document holding the outcome, the pair's members and measurement,
///   and the cell's members, files, measurement, and report document.
/// Arrange: the defaults of this element.
/// Act:     `output`, once.
/// Assert:  the result is `Ok` and its `text` parsed equals the expected
///   default document.
#[test]
fn output_renders_a_successful_outcome_as_one_json_document() {
    // Arrange
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(build_pairing_benchmark_success_return(
            PairingBenchmarkSuccessReturnOverrides {
                concrete: Some(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )),
                iterations: Some(NonZeroU32::MIN.saturating_add(2)),
                timings: Some(build_pairing_operation_timings(
                    PairingOperationTimingsOverrides {
                        mul_g1: Some(Duration::from_secs(1)),
                        mul_g2: Some(Duration::from_millis(2)),
                        msm_g1: Some(Duration::from_nanos(3)),
                        msm_g2: Some(Duration::from_secs(4)),
                        pairing_product: Some(Duration::from_millis(5)),
                    },
                )),
            },
        )),
    }));
    let mint_description = build_fee_description(FeeDescriptionOverrides {
        entries: Some(vec![
            build_fee_entry(FeeEntryOverrides {
                quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                    value: Some(100),
                })),
                ..Default::default()
            }),
            build_fee_entry(FeeEntryOverrides {
                name: Some("l1_data_fee"),
                unit: Some("wei"),
                quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(7) })),
            }),
        ]),
    });
    let transfer_description = build_fee_description(FeeDescriptionOverrides {
        entries: Some(vec![
            build_fee_entry(FeeEntryOverrides {
                quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                    value: Some(200),
                })),
                ..Default::default()
            }),
            build_fee_entry(FeeEntryOverrides {
                name: Some("l1_data_fee"),
                unit: Some("wei"),
                quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(8) })),
            }),
        ]),
    });
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(2)),
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::new(1, 1)),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        sizes: Some(build_delivery_sizes(DeliverySizesOverrides {
            capsule: Some(11),
            envelope: Some(22),
            mint_proof: Some(33),
            transfer_proof: Some(44),
        })),
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(mint_description),
            })),
            transfer: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(transfer_description),
            })),
        })),
    });
    let encoding: AdmittedEncoding = build_admitted_encoding(Default::default());
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        encoding: Some(encoding),
        files: Some(vec![build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("g1_add.vectors")),
            ..Default::default()
        })]),
        measurement: Some(measurement),
        report: Some(build_report_success_return(ReportSuccessReturnOverrides {
            document: Some("report".to_string()),
        })),
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    let expected = json!({
        "outcome": "succeeded",
        "benchmarks": [
            {
                "concrete": "mock",
                "target_group_encoding": "bn254_v1",
                "outcome": "completed",
                "iterations": 3,
                "timings": {
                    "mul_g1": { "seconds": 1, "subsec_nanos": 0 },
                    "mul_g2": { "seconds": 0, "subsec_nanos": 2000000 },
                    "msm_g1": { "seconds": 0, "subsec_nanos": 3 },
                    "msm_g2": { "seconds": 4, "subsec_nanos": 0 },
                    "pairing_product": { "seconds": 0, "subsec_nanos": 5000000 }
                }
            }
        ],
        "cells": [
            {
                "concrete": "mock",
                "target_group_encoding": "bn254_v1",
                "encoding": "abi",
                "outcome": "completed",
                "files": [ { "kind": "G1Addition", "path": "g1_add.vectors" } ],
                "measurement": {
                    "iterations": 3,
                    "timings": {
                        "prove_mint": { "seconds": 1, "subsec_nanos": 1 },
                        "prove_transfer": { "seconds": 2, "subsec_nanos": 2 },
                        "verify_mint": { "seconds": 3, "subsec_nanos": 3 },
                        "verify_transfer": { "seconds": 4, "subsec_nanos": 4 },
                        "decapsulate": { "seconds": 5, "subsec_nanos": 5 }
                    },
                    "sizes_bytes": {
                        "capsule": 11,
                        "envelope": 22,
                        "mint_proof": 33,
                        "transfer_proof": 44
                    },
                    "costs": {
                        "mint": { "description": { "entries": [
                            { "name": "execution_gas", "unit": "gas", "quantity": "100" },
                            { "name": "l1_data_fee", "unit": "wei", "quantity": "7" }
                        ] } },
                        "transfer": { "description": { "entries": [
                            { "name": "execution_gas", "unit": "gas", "quantity": "200" },
                            { "name": "l1_data_fee", "unit": "wei", "quantity": "8" }
                        ] } }
                    }
                },
                "report": "report"
            }
        ]
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed, expected);
    // output_renders_a_successful_outcome_as_one_json_document
}

/// Contract: Render pair → one object per entry in the order held, each
///   holding its own members, outcome, and, where completed, iterations and
///   timings.
/// Arrange: two pairs, the default and a second `Completed` over
///   `build_run_pair_outcome` with `concrete` the first member of
///   `PAIRING_CONCRETES`, `target_group_encoding` the first member of
///   `TARGET_GROUP_ENCODING_IDENTIFIERS`, a measurement of iterations
///   `NonZeroU32::MIN`, and timings distinct from the first's, in that order,
///   and no cell.
/// Act:     `output`, once.
/// Assert:  the parsed document's `benchmarks` equals the array of the two
///   objects in that order and its `cells` is the empty array.
#[test]
fn output_renders_the_benchmarks_in_the_order_the_outcome_holds_them() {
    // Arrange
    let first = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(build_pairing_benchmark_success_return(
            PairingBenchmarkSuccessReturnOverrides {
                concrete: Some(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )),
                iterations: Some(NonZeroU32::MIN.saturating_add(2)),
                timings: Some(build_pairing_operation_timings(
                    PairingOperationTimingsOverrides {
                        mul_g1: Some(Duration::from_secs(1)),
                        mul_g2: Some(Duration::from_millis(2)),
                        msm_g1: Some(Duration::from_nanos(3)),
                        msm_g2: Some(Duration::from_secs(4)),
                        pairing_product: Some(Duration::from_millis(5)),
                    },
                )),
            },
        )),
    }));
    let second = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PAIRING_CONCRETES[0]),
        target_group_encoding: Some(TARGET_GROUP_ENCODING_IDENTIFIERS[0]),
        measurement: Some(build_pairing_benchmark_success_return(
            PairingBenchmarkSuccessReturnOverrides {
                concrete: Some(PAIRING_CONCRETES[0]),
                iterations: Some(NonZeroU32::MIN),
                timings: Some(build_pairing_operation_timings(
                    PairingOperationTimingsOverrides {
                        mul_g1: Some(Duration::from_secs(6)),
                        mul_g2: Some(Duration::from_millis(7)),
                        msm_g1: Some(Duration::from_nanos(8)),
                        msm_g2: Some(Duration::from_secs(9)),
                        pairing_product: Some(Duration::from_millis(10)),
                    },
                )),
            },
        )),
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![first, second]),
            cells: Some(vec![]),
        }))),
    });
    let expected = json!([
        {
            "concrete": "mock",
            "target_group_encoding": "bn254_v1",
            "outcome": "completed",
            "iterations": 3,
            "timings": {
                "mul_g1": { "seconds": 1, "subsec_nanos": 0 },
                "mul_g2": { "seconds": 0, "subsec_nanos": 2000000 },
                "msm_g1": { "seconds": 0, "subsec_nanos": 3 },
                "msm_g2": { "seconds": 4, "subsec_nanos": 0 },
                "pairing_product": { "seconds": 0, "subsec_nanos": 5000000 }
            }
        },
        {
            "concrete": "bn254_arkworks",
            "target_group_encoding": "bn254_v1",
            "outcome": "completed",
            "iterations": 1,
            "timings": {
                "mul_g1": { "seconds": 6, "subsec_nanos": 0 },
                "mul_g2": { "seconds": 0, "subsec_nanos": 7000000 },
                "msm_g1": { "seconds": 0, "subsec_nanos": 8 },
                "msm_g2": { "seconds": 9, "subsec_nanos": 0 },
                "pairing_product": { "seconds": 0, "subsec_nanos": 10000000 }
            }
        }
    ]);
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed["benchmarks"], expected);
    assert_eq!(parsed["cells"], json!([]));
    // output_renders_the_benchmarks_in_the_order_the_outcome_holds_them
}

/// Contract: Render duration → a duration is its `as_secs` and
///   `subsec_nanos`.
/// Arrange: the defaults of this element, whose benchmark and measurement
///   timings each hold distinct seconds and nanoseconds.
/// Act:     `output`, once.
/// Assert:  the parsed document's `benchmarks[0].timings` and
///   `cells[0].measurement.timings` equal the expected default document's.
#[test]
fn output_renders_each_duration_as_whole_seconds_and_subsecond_nanoseconds() {
    // Arrange
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(build_pairing_benchmark_success_return(
            PairingBenchmarkSuccessReturnOverrides {
                concrete: Some(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )),
                iterations: Some(NonZeroU32::MIN.saturating_add(2)),
                timings: Some(build_pairing_operation_timings(
                    PairingOperationTimingsOverrides {
                        mul_g1: Some(Duration::from_secs(1)),
                        mul_g2: Some(Duration::from_millis(2)),
                        msm_g1: Some(Duration::from_nanos(3)),
                        msm_g2: Some(Duration::from_secs(4)),
                        pairing_product: Some(Duration::from_millis(5)),
                    },
                )),
            },
        )),
    }));
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(2)),
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::new(1, 1)),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        ..Default::default()
    });
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(measurement),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    let expected = json!({
        "benchmarks": [ {
            "timings": {
                "mul_g1": { "seconds": 1, "subsec_nanos": 0 },
                "mul_g2": { "seconds": 0, "subsec_nanos": 2000000 },
                "msm_g1": { "seconds": 0, "subsec_nanos": 3 },
                "msm_g2": { "seconds": 4, "subsec_nanos": 0 },
                "pairing_product": { "seconds": 0, "subsec_nanos": 5000000 }
            }
        } ],
        "cells": [ {
            "measurement": {
                "timings": {
                    "prove_mint": { "seconds": 1, "subsec_nanos": 1 },
                    "prove_transfer": { "seconds": 2, "subsec_nanos": 2 },
                    "verify_mint": { "seconds": 3, "subsec_nanos": 3 },
                    "verify_transfer": { "seconds": 4, "subsec_nanos": 4 },
                    "decapsulate": { "seconds": 5, "subsec_nanos": 5 }
                }
            }
        } ]
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(
        parsed["benchmarks"][0]["timings"],
        expected["benchmarks"][0]["timings"]
    );
    assert_eq!(
        parsed["cells"][0]["measurement"]["timings"],
        expected["cells"][0]["measurement"]["timings"]
    );
    // output_renders_each_duration_as_whole_seconds_and_subsecond_nanoseconds
}

/// Contract: Render cell → one object per entry in the order held, each
///   holding its own members, outcome, and, where completed, files,
///   measurement, and report document.
/// Arrange: two cells, the default and a second `Completed` over
///   `build_run_cell_outcome` with `concrete` the first member of
///   `PAIRING_CONCRETES`, `target_group_encoding` the first member of
///   `TARGET_GROUP_ENCODING_IDENTIFIERS`, two files of distinct paths, a
///   measurement of iterations `NonZeroU32::MIN`, and the report document
///   `"second"`, in that order, and no pair.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells` equals the array of the first
///   cell's object and the second cell's object in that order, the second
///   cell's `files` in the order held, and its `benchmarks` is the empty
///   array.
#[test]
fn output_renders_the_cells_in_the_order_the_outcome_holds_them_each_with_its_own_values() {
    // Arrange
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(2)),
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::new(1, 1)),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        sizes: Some(build_delivery_sizes(DeliverySizesOverrides {
            capsule: Some(11),
            envelope: Some(22),
            mint_proof: Some(33),
            transfer_proof: Some(44),
        })),
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(100),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(7),
                            })),
                        }),
                    ]),
                })),
            })),
            transfer: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(200),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(8),
                            })),
                        }),
                    ]),
                })),
            })),
        })),
    });
    let first = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        files: Some(vec![build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("g1_add.vectors")),
            ..Default::default()
        })]),
        measurement: Some(measurement.clone()),
        report: Some(build_report_success_return(ReportSuccessReturnOverrides {
            document: Some("report".to_string()),
        })),
        ..Default::default()
    }));
    let mut second_measurement = measurement;
    second_measurement.iterations = NonZeroU32::MIN;
    let second = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PAIRING_CONCRETES[0]),
        target_group_encoding: Some(TARGET_GROUP_ENCODING_IDENTIFIERS[0]),
        files: Some(vec![
            build_emitted_file(EmittedFileOverrides {
                kind: Some(Some(VectorKind::G1Addition)),
                path: Some(PathBuf::from("b_one.vectors")),
                ..Default::default()
            }),
            build_emitted_file(EmittedFileOverrides {
                kind: Some(Some(VectorKind::G1Addition)),
                path: Some(PathBuf::from("b_two.vectors")),
                ..Default::default()
            }),
        ]),
        measurement: Some(second_measurement),
        report: Some(build_report_success_return(ReportSuccessReturnOverrides {
            document: Some("second".to_string()),
        })),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![]),
            cells: Some(vec![first, second]),
        }))),
    });
    let expected = json!([
        {
            "concrete": "mock",
            "target_group_encoding": "bn254_v1",
            "encoding": "abi",
            "outcome": "completed",
            "files": [ { "kind": "G1Addition", "path": "g1_add.vectors" } ],
            "measurement": {
                "iterations": 3,
                "timings": {
                    "prove_mint": { "seconds": 1, "subsec_nanos": 1 },
                    "prove_transfer": { "seconds": 2, "subsec_nanos": 2 },
                    "verify_mint": { "seconds": 3, "subsec_nanos": 3 },
                    "verify_transfer": { "seconds": 4, "subsec_nanos": 4 },
                    "decapsulate": { "seconds": 5, "subsec_nanos": 5 }
                },
                "sizes_bytes": {
                    "capsule": 11,
                    "envelope": 22,
                    "mint_proof": 33,
                    "transfer_proof": 44
                },
                "costs": {
                    "mint": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "100" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "7" }
                    ] } },
                    "transfer": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "200" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "8" }
                    ] } }
                }
            },
            "report": "report"
        },
        {
            "concrete": "bn254_arkworks",
            "target_group_encoding": "bn254_v1",
            "encoding": "abi",
            "outcome": "completed",
            "files": [
                { "kind": "G1Addition", "path": "b_one.vectors" },
                { "kind": "G1Addition", "path": "b_two.vectors" }
            ],
            "measurement": {
                "iterations": 1,
                "timings": {
                    "prove_mint": { "seconds": 1, "subsec_nanos": 1 },
                    "prove_transfer": { "seconds": 2, "subsec_nanos": 2 },
                    "verify_mint": { "seconds": 3, "subsec_nanos": 3 },
                    "verify_transfer": { "seconds": 4, "subsec_nanos": 4 },
                    "decapsulate": { "seconds": 5, "subsec_nanos": 5 }
                },
                "sizes_bytes": {
                    "capsule": 11,
                    "envelope": 22,
                    "mint_proof": 33,
                    "transfer_proof": 44
                },
                "costs": {
                    "mint": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "100" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "7" }
                    ] } },
                    "transfer": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "200" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "8" }
                    ] } }
                }
            },
            "report": "second"
        }
    ]);
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed["cells"], expected);
    assert_eq!(parsed["benchmarks"], json!([]));
    // output_renders_the_cells_in_the_order_the_outcome_holds_them_each_with_its_own_values
}

/// Contract: Render file → `kind` is the canonical `VectorKind::name()`
///   spelling of a `Some` kind and the JSON `null` for `None`, and `path` is
///   the path's text.
/// Arrange: the default cell over two files, one over `build_emitted_file`
///   with the kind `None` and the path `"library.sol"` and one over the
///   kind `Some(VectorKind::G1Addition)`.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells[0].files` equals
///   `json!([ { "kind": null, "path": "library.sol" },
///   { "kind": "G1Addition", "path": "g1_add.vectors" } ])`.
#[test]
fn output_renders_a_file_with_no_kind_as_null_and_a_file_with_a_kind_as_its_canonical_name() {
    // Arrange
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        files: Some(vec![
            build_emitted_file(EmittedFileOverrides {
                kind: Some(None),
                path: Some(PathBuf::from("library.sol")),
                ..Default::default()
            }),
            build_emitted_file(EmittedFileOverrides {
                kind: Some(Some(VectorKind::G1Addition)),
                path: Some(PathBuf::from("g1_add.vectors")),
                ..Default::default()
            }),
        ]),
        ..Default::default()
    }));
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(
        parsed["cells"][0]["files"],
        json!([
            { "kind": null, "path": "library.sol" },
            { "kind": "G1Addition", "path": "g1_add.vectors" }
        ])
    );
    // output_renders_a_file_with_no_kind_as_null_and_a_file_with_a_kind_as_its_canonical_name
}

/// Contract: Render file → a cell with no file has an empty `files` array.
/// Arrange: the default cell over no file.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells[0].files` equals `json!([])`.
#[test]
fn output_renders_a_cell_that_wrote_no_file_with_an_empty_files_array() {
    // Arrange
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        files: Some(vec![]),
        ..Default::default()
    }));
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed["cells"][0]["files"], json!([]));
    // output_renders_a_cell_that_wrote_no_file_with_an_empty_files_array
}

/// Contract: Render cell → `report` is the document as handed, line feeds
///   included, as one JSON string.
/// Arrange: the default cell with the document `"a\nb\n"`.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells[0].report` equals `json!("a\nb\n")`.
#[test]
fn output_renders_the_report_document_as_one_string_verbatim() {
    // Arrange
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        report: Some(build_report_success_return(ReportSuccessReturnOverrides {
            document: Some("a\nb\n".to_string()),
        })),
        ..Default::default()
    }));
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed["cells"][0]["report"], json!("a\nb\n"));
    // output_renders_the_report_document_as_one_string_verbatim
}

/// Contract: Render measurement and cost entries → each size under its own
///   key and each delivery's cost as the entries its description carries,
///   each entry's name, unit, and quantity, the quantity as decimal text.
/// Arrange: the defaults of this element.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells[0].measurement.sizes_bytes` and
///   `cells[0].measurement.costs` equal the expected default document's.
#[test]
fn output_renders_the_sizes_and_the_costs_of_a_measurement() {
    // Arrange
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(2)),
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::new(1, 1)),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        sizes: Some(build_delivery_sizes(DeliverySizesOverrides {
            capsule: Some(11),
            envelope: Some(22),
            mint_proof: Some(33),
            transfer_proof: Some(44),
        })),
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(100),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(7),
                            })),
                        }),
                    ]),
                })),
            })),
            transfer: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(200),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(8),
                            })),
                        }),
                    ]),
                })),
            })),
        })),
    });
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(measurement),
        ..Default::default()
    }));
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    let expected = json!({
        "sizes_bytes": {
            "capsule": 11,
            "envelope": 22,
            "mint_proof": 33,
            "transfer_proof": 44
        },
        "costs": {
            "mint": { "description": { "entries": [
                { "name": "execution_gas", "unit": "gas", "quantity": "100" },
                { "name": "l1_data_fee", "unit": "wei", "quantity": "7" }
            ] } },
            "transfer": { "description": { "entries": [
                { "name": "execution_gas", "unit": "gas", "quantity": "200" },
                { "name": "l1_data_fee", "unit": "wei", "quantity": "8" }
            ] } }
        }
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(
        parsed["cells"][0]["measurement"]["sizes_bytes"],
        expected["sizes_bytes"]
    );
    assert_eq!(
        parsed["cells"][0]["measurement"]["costs"],
        expected["costs"]
    );
    // output_renders_the_sizes_and_the_costs_of_a_measurement
}

/// Contract: Render cost entries → a description holding no entries renders
///   `{ "entries": [] }`, no entry dropped and none invented.
/// Arrange: the default cell whose mint cost's description holds no entries.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells[0].measurement.costs.mint` equals
///   `json!({ "description": { "entries": [] } })`.
#[test]
fn output_renders_a_cost_whose_description_holds_no_entries_as_an_empty_entries_array() {
    // Arrange
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![]),
                })),
            })),
            ..Default::default()
        })),
        ..Default::default()
    });
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(measurement),
        ..Default::default()
    }));
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(
        parsed["cells"][0]["measurement"]["costs"]["mint"],
        json!({ "description": { "entries": [] } })
    );
    // output_renders_a_cost_whose_description_holds_no_entries_as_an_empty_entries_array
}

/// Contract: Render → no value is compared with a bound, clamped, or
///   refused.
/// Arrange: a measurement of the timing `Duration::MAX` for `prove_mint`,
///   the size `usize::MAX` for `capsule`, and a mint cost whose description's
///   entries each hold a quantity of `u128::MAX`, and a benchmark iteration
///   count of `NonZeroU32::MAX`.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells[0].measurement.timings.prove_mint`
///   equals `json!({ "seconds": u64::MAX, "subsec_nanos": 999999999 })`,
///   `sizes_bytes.capsule` equals `usize::MAX` as a JSON number,
///   `costs.mint.description.entries` holds both quantities as the decimal
///   text of `u128::MAX`, and `benchmarks[0].iterations` equals `u32::MAX` as
///   a JSON number.
#[test]
fn output_renders_every_value_verbatim_whatever_its_magnitude() {
    // Arrange
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(build_pairing_benchmark_success_return(
            PairingBenchmarkSuccessReturnOverrides {
                concrete: Some(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )),
                iterations: Some(NonZeroU32::MAX),
                ..Default::default()
            },
        )),
    }));
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::MAX),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        sizes: Some(build_delivery_sizes(DeliverySizesOverrides {
            capsule: Some(usize::MAX),
            envelope: Some(22),
            mint_proof: Some(33),
            transfer_proof: Some(44),
        })),
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(u128::MAX),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(u128::MAX),
                            })),
                        }),
                    ]),
                })),
            })),
            ..Default::default()
        })),
        ..Default::default()
    });
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(measurement),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(
        parsed["cells"][0]["measurement"]["timings"]["prove_mint"],
        json!({ "seconds": u64::MAX, "subsec_nanos": 999_999_999 })
    );
    assert_eq!(
        parsed["cells"][0]["measurement"]["sizes_bytes"]["capsule"],
        json!(usize::MAX)
    );
    assert_eq!(
        parsed["cells"][0]["measurement"]["costs"]["mint"]["description"]["entries"],
        json!([
            {
                "name": "execution_gas",
                "unit": "gas",
                "quantity": "340282366920938463463374607431768211455"
            },
            {
                "name": "l1_data_fee",
                "unit": "wei",
                "quantity": "340282366920938463463374607431768211455"
            }
        ])
    );
    assert_eq!(parsed["benchmarks"][0]["iterations"], json!(u32::MAX));
    // output_renders_every_value_verbatim_whatever_its_magnitude
}

/// Contract: Render success → an outcome with no entry is the outcome with
///   empty arrays.
/// Arrange: `Ok(build_run_success_return)` over no pair and no cell.
/// Act:     `output`, once.
/// Assert:  the parsed document equals
///   `json!({ "outcome": "succeeded", "benchmarks": [], "cells": [] })`.
#[test]
fn output_renders_a_successful_outcome_that_holds_no_pair_and_no_cell() {
    // Arrange
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![]),
            cells: Some(vec![]),
        }))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(
        parsed,
        json!({ "outcome": "succeeded", "benchmarks": [], "cells": [] })
    );
    // output_renders_a_successful_outcome_that_holds_no_pair_and_no_cell
}

/// Contract: Render pair → an `Incompatible` pair renders its members,
///   `"outcome": "incompatible"`, and its refusal's `Debug` text.
/// Arrange: `Ok(build_run_success_return)` over one incompatible pair naming
///   the first declared members and the default cell, and a second refusal
///   value constructed the same way for the expected `Debug` text.
/// Act:     `output`, once.
/// Assert:  the parsed document's `benchmarks` equals the incompatible
///   pair's object with canonical member names.
#[test]
fn output_renders_an_incompatible_pair_as_its_members_and_its_refusal() {
    // Arrange
    let refusal = || {
        CreatePairingErrorReturn::Composition(AdmitPairingCompositionErrorReturn::Incompatible {
            identifier: PAIRING_CONCRETES[0],
            disagreements: vec![PairingDisagreement::TargetGroupEncoding {
                declared: TargetGroupEncodingIdentifier::Bn254V1,
                required: TargetGroupEncodingIdentifier::Bls12381V1,
            }],
        })
    };
    let expected_refusal = format!("{:?}", refusal());
    let pair = PairOutcome::Incompatible {
        concrete: PAIRING_CONCRETES[0],
        target_group_encoding: TARGET_GROUP_ENCODING_IDENTIFIERS[0],
        refusal: refusal(),
    };
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    let expected = json!([ {
        "concrete": "bn254_arkworks",
        "target_group_encoding": "bn254_v1",
        "outcome": "incompatible",
        "refusal": expected_refusal
    } ]);
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed["benchmarks"], expected);
    // output_renders_an_incompatible_pair_as_its_members_and_its_refusal
}

/// Contract: Render cell → an `Incompatible` cell renders its members,
///   `"outcome": "incompatible"`, and its refusal's `Debug` text.
/// Arrange: `Ok(build_run_success_return)` over the default pair and one
///   incompatible cell naming the first declared members and the default
///   admitted encoding, and a second refusal value constructed the same way
///   for the expected `Debug` text.
/// Act:     `output`, once.
/// Assert:  the parsed document's `cells` equals the incompatible cell's
///   object with canonical member names.
#[test]
fn output_renders_an_incompatible_cell_as_its_members_and_its_refusal() {
    // Arrange
    let refusal = || {
        CreatePairingErrorReturn::Composition(AdmitPairingCompositionErrorReturn::Incompatible {
            identifier: PAIRING_CONCRETES[0],
            disagreements: vec![PairingDisagreement::TargetGroupEncoding {
                declared: TargetGroupEncodingIdentifier::Bn254V1,
                required: TargetGroupEncodingIdentifier::Bls12381V1,
            }],
        })
    };
    let expected_refusal = format!("{:?}", refusal());
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        ..Default::default()
    }));
    let cell = CellOutcome::Incompatible {
        concrete: PAIRING_CONCRETES[0],
        target_group_encoding: TARGET_GROUP_ENCODING_IDENTIFIERS[0],
        encoding: build_admitted_encoding(Default::default()),
        refusal: refusal(),
    };
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    let expected = json!([ {
        "concrete": "bn254_arkworks",
        "target_group_encoding": "bn254_v1",
        "encoding": "abi",
        "outcome": "incompatible",
        "refusal": expected_refusal
    } ]);
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed["cells"], expected);
    // output_renders_an_incompatible_cell_as_its_members_and_its_refusal
}

/// Contract: Render cells refused → `outcome` is `"refused"`, and a
///   `Refused` pair renders its members, `"outcome": "refused"`, and its
///   refusal's `Debug` text.
/// Arrange: the outcome `Err(RunErrorReturn::Cells { benchmarks, cells })`
///   over one pair refused by `SampleScalar` and the default cell, and a
///   second refusal value constructed the same way for the expected text.
/// Act:     `output`, once.
/// Assert:  the parsed document equals the refused outcome with every pair's
///   and cell's outcome and canonical member names.
#[test]
fn output_renders_a_run_refused_at_a_pair_with_every_pairs_and_cells_outcome() {
    // Arrange
    let refusal = || {
        RunPairRefusal::Benchmark(PairingBenchmarkErrorReturn::SampleScalar(
            SampleUniformScalarErrorReturn::WrongLength {
                expected: 48,
                actual: 0,
            },
        ))
    };
    let expected_refusal = format!("{:?}", refusal());
    let pair = PairOutcome::Refused {
        concrete: PAIRING_CONCRETES[0],
        target_group_encoding: TARGET_GROUP_ENCODING_IDENTIFIERS[0],
        refusal: refusal(),
    };
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(2)),
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::new(1, 1)),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        sizes: Some(build_delivery_sizes(DeliverySizesOverrides {
            capsule: Some(11),
            envelope: Some(22),
            mint_proof: Some(33),
            transfer_proof: Some(44),
        })),
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(100),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(7),
                            })),
                        }),
                    ]),
                })),
            })),
            transfer: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(200),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(8),
                            })),
                        }),
                    ]),
                })),
            })),
        })),
    });
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        files: Some(vec![build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("g1_add.vectors")),
            ..Default::default()
        })]),
        measurement: Some(measurement),
        report: Some(build_report_success_return(ReportSuccessReturnOverrides {
            document: Some("report".to_string()),
        })),
        ..Default::default()
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Err(RunErrorReturn::Cells {
            benchmarks: vec![pair],
            cells: vec![cell],
        })),
    });
    let expected = json!({
        "outcome": "refused",
        "benchmarks": [ {
            "concrete": "bn254_arkworks",
            "target_group_encoding": "bn254_v1",
            "outcome": "refused",
            "refusal": expected_refusal
        } ],
        "cells": [ {
            "concrete": "mock",
            "target_group_encoding": "bn254_v1",
            "encoding": "abi",
            "outcome": "completed",
            "files": [ { "kind": "G1Addition", "path": "g1_add.vectors" } ],
            "measurement": {
                "iterations": 3,
                "timings": {
                    "prove_mint": { "seconds": 1, "subsec_nanos": 1 },
                    "prove_transfer": { "seconds": 2, "subsec_nanos": 2 },
                    "verify_mint": { "seconds": 3, "subsec_nanos": 3 },
                    "verify_transfer": { "seconds": 4, "subsec_nanos": 4 },
                    "decapsulate": { "seconds": 5, "subsec_nanos": 5 }
                },
                "sizes_bytes": {
                    "capsule": 11,
                    "envelope": 22,
                    "mint_proof": 33,
                    "transfer_proof": 44
                },
                "costs": {
                    "mint": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "100" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "7" }
                    ] } },
                    "transfer": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "200" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "8" }
                    ] } }
                }
            },
            "report": "report"
        } ]
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed, expected);
    // output_renders_a_run_refused_at_a_pair_with_every_pairs_and_cells_outcome
}

/// Contract: Render cells refused → `outcome` is `"refused"`, `benchmarks`
///   renders as the success renders it, and `cells` holds one object per cell
///   in the order held, a refused cell carrying its members,
///   `"outcome": "refused"`, and its refusal's `Debug` text.
/// Arrange: the outcome `Err(RunErrorReturn::Cells { benchmarks, cells })`
///   over the default pair, the default cell, and a cell refused by a report
///   write to standard output, and a second refusal value constructed the
///   same way for the expected text.
/// Act:     `output`, once.
/// Assert:  the result is `Ok` and its `text` parsed equals the refused
///   outcome with every pair's and cell's outcome and canonical member names.
#[test]
fn output_renders_a_run_refused_at_a_cell_with_every_cells_outcome() {
    // Arrange
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(build_pairing_benchmark_success_return(
            PairingBenchmarkSuccessReturnOverrides {
                concrete: Some(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )),
                iterations: Some(NonZeroU32::MIN.saturating_add(2)),
                timings: Some(build_pairing_operation_timings(
                    PairingOperationTimingsOverrides {
                        mul_g1: Some(Duration::from_secs(1)),
                        mul_g2: Some(Duration::from_millis(2)),
                        msm_g1: Some(Duration::from_nanos(3)),
                        msm_g2: Some(Duration::from_secs(4)),
                        pairing_product: Some(Duration::from_millis(5)),
                    },
                )),
            },
        )),
    }));
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(2)),
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::new(1, 1)),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        sizes: Some(build_delivery_sizes(DeliverySizesOverrides {
            capsule: Some(11),
            envelope: Some(22),
            mint_proof: Some(33),
            transfer_proof: Some(44),
        })),
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(100),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(7),
                            })),
                        }),
                    ]),
                })),
            })),
            transfer: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(200),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(8),
                            })),
                        }),
                    ]),
                })),
            })),
        })),
    });
    let completed = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        files: Some(vec![build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("g1_add.vectors")),
            ..Default::default()
        })]),
        measurement: Some(measurement),
        report: Some(build_report_success_return(ReportSuccessReturnOverrides {
            document: Some("report".to_string()),
        })),
        ..Default::default()
    }));
    let refusal = || {
        RunCellRefusal::Report(ReportErrorReturn::StandardOutput(std::io::Error::other(
            "refused",
        )))
    };
    let expected_refusal = format!("{:?}", refusal());
    let refused = CellOutcome::Refused {
        concrete: PAIRING_CONCRETES[0],
        target_group_encoding: TARGET_GROUP_ENCODING_IDENTIFIERS[0],
        encoding: build_admitted_encoding(Default::default()),
        refusal: refusal(),
    };
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Err(RunErrorReturn::Cells {
            benchmarks: vec![pair],
            cells: vec![completed, refused],
        })),
    });
    let expected = json!({
        "outcome": "refused",
        "benchmarks": [ {
            "concrete": "mock",
            "target_group_encoding": "bn254_v1",
            "outcome": "completed",
            "iterations": 3,
            "timings": {
                "mul_g1": { "seconds": 1, "subsec_nanos": 0 },
                "mul_g2": { "seconds": 0, "subsec_nanos": 2000000 },
                "msm_g1": { "seconds": 0, "subsec_nanos": 3 },
                "msm_g2": { "seconds": 4, "subsec_nanos": 0 },
                "pairing_product": { "seconds": 0, "subsec_nanos": 5000000 }
            }
        } ],
        "cells": [
            {
                "concrete": "mock",
                "target_group_encoding": "bn254_v1",
                "encoding": "abi",
                "outcome": "completed",
                "files": [ { "kind": "G1Addition", "path": "g1_add.vectors" } ],
                "measurement": {
                    "iterations": 3,
                    "timings": {
                        "prove_mint": { "seconds": 1, "subsec_nanos": 1 },
                        "prove_transfer": { "seconds": 2, "subsec_nanos": 2 },
                        "verify_mint": { "seconds": 3, "subsec_nanos": 3 },
                        "verify_transfer": { "seconds": 4, "subsec_nanos": 4 },
                        "decapsulate": { "seconds": 5, "subsec_nanos": 5 }
                    },
                    "sizes_bytes": {
                        "capsule": 11,
                        "envelope": 22,
                        "mint_proof": 33,
                        "transfer_proof": 44
                    },
                    "costs": {
                        "mint": { "description": { "entries": [
                            { "name": "execution_gas", "unit": "gas", "quantity": "100" },
                            { "name": "l1_data_fee", "unit": "wei", "quantity": "7" }
                        ] } },
                        "transfer": { "description": { "entries": [
                            { "name": "execution_gas", "unit": "gas", "quantity": "200" },
                            { "name": "l1_data_fee", "unit": "wei", "quantity": "8" }
                        ] } }
                    }
                },
                "report": "report"
            },
            {
                "concrete": "bn254_arkworks",
                "target_group_encoding": "bn254_v1",
                "encoding": "abi",
                "outcome": "refused",
                "refusal": expected_refusal
            }
        ]
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed, expected);
    // output_renders_a_run_refused_at_a_cell_with_every_cells_outcome
}

/// Contract: No destination → the text is returned and nothing is written.
/// Arrange: the block's directory created and no destination.
/// Act:     `output`, once.
/// Assert:  the result is `Ok` with a non-empty text, and the directory
///   holds no entry.
#[test]
fn output_with_no_destination_writes_nothing_and_returns_the_text() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-output-{}-output_with_no_destination_writes_nothing_and_returns_the_text",
        id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(Default::default()))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(Default::default()),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    assert!(!returned.text.is_empty());
    assert!(
        fs::read_dir(&directory)
            .expect("the directory reads")
            .next()
            .is_none()
    );
    // output_with_no_destination_writes_nothing_and_returns_the_text
}

/// Contract: Destination file → the file at the path holds the returned
///   text.
/// Arrange: the block's directory and one `OutputDestination::File`
///   beneath it.
/// Act:     `output`, once.
/// Assert:  `std::fs::read_to_string` of the path equals the returned text,
///   and that text parses as JSON.
#[test]
fn output_writes_the_text_to_a_file_destination() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-output-{}-output_writes_the_text_to_a_file_destination",
        id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let file = directory.join("outcome.json");
    let path: &Path = file.as_path();
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(Default::default()))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(OutputParamsOverrides {
            destinations: Some(vec![OutputDestination::File {
                path: path.to_path_buf(),
            }]),
        }),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    assert_eq!(
        fs::read_to_string(path).expect("the file reads"),
        returned.text
    );
    let _: Value = serde_json::from_str(&returned.text).expect("the text parses");
    // output_writes_the_text_to_a_file_destination
}

/// Contract: Destination file → every destination receives the same text.
/// Arrange: two `OutputDestination::File` destinations of distinct paths
///   beneath the block's directory.
/// Act:     `output`, once.
/// Assert:  both files read back equal the returned text.
#[test]
fn output_writes_the_same_text_to_each_destination() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-output-{}-output_writes_the_same_text_to_each_destination",
        id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let first_file = directory.join("first.json");
    let first: &Path = first_file.as_path();
    let second_file = directory.join("second.json");
    let second: &Path = second_file.as_path();
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(Default::default()))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(OutputParamsOverrides {
            destinations: Some(vec![
                OutputDestination::File {
                    path: first.to_path_buf(),
                },
                OutputDestination::File {
                    path: second.to_path_buf(),
                },
            ]),
        }),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    assert_eq!(
        fs::read_to_string(first).expect("the first file reads"),
        returned.text
    );
    assert_eq!(
        fs::read_to_string(second).expect("the second file reads"),
        returned.text
    );
    // output_writes_the_same_text_to_each_destination
}

/// Contract: Destination file → a file already holding text holds the
///   returned text alone afterward.
/// Arrange: the block's directory, a file beneath it written with the text
///   `"previous"`, and that path as the destination.
/// Act:     `output`, once.
/// Assert:  the file read back equals the returned text.
#[test]
fn output_replaces_the_content_of_an_existing_file() {
    // Arrange
    let directory = temp_dir().join(format!(
        "chaintorrent-output-{}-output_replaces_the_content_of_an_existing_file",
        id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let file = directory.join("outcome.json");
    let path: &Path = file.as_path();
    fs::write(path, "previous").expect("the prior content writes");
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(Default::default()))),
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(OutputParamsOverrides {
            destinations: Some(vec![OutputDestination::File {
                path: path.to_path_buf(),
            }]),
        }),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    assert_eq!(
        fs::read_to_string(path).expect("the file reads"),
        returned.text
    );
    // output_replaces_the_content_of_an_existing_file
}

/// Contract: Destination standard output → the write succeeds and the text
///   is returned.
/// Arrange: one `OutputDestination::StandardOutput`.
/// Act:     `output`, once.
/// Assert:  the result is `Ok` and its `text` parsed equals the expected
///   default document.
#[test]
fn output_returns_the_text_when_it_writes_to_standard_output() {
    // Arrange
    let pair = PairOutcome::Completed(build_run_pair_outcome(RunPairOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        measurement: Some(build_pairing_benchmark_success_return(
            PairingBenchmarkSuccessReturnOverrides {
                concrete: Some(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )),
                iterations: Some(NonZeroU32::MIN.saturating_add(2)),
                timings: Some(build_pairing_operation_timings(
                    PairingOperationTimingsOverrides {
                        mul_g1: Some(Duration::from_secs(1)),
                        mul_g2: Some(Duration::from_millis(2)),
                        msm_g1: Some(Duration::from_nanos(3)),
                        msm_g2: Some(Duration::from_secs(4)),
                        pairing_product: Some(Duration::from_millis(5)),
                    },
                )),
            },
        )),
    }));
    let measurement = build_delivery_measurement(DeliveryMeasurementOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(2)),
        timings: Some(build_delivery_operation_timings(
            DeliveryOperationTimingsOverrides {
                prove_mint: Some(Duration::new(1, 1)),
                prove_transfer: Some(Duration::new(2, 2)),
                verify_mint: Some(Duration::new(3, 3)),
                verify_transfer: Some(Duration::new(4, 4)),
                decapsulate: Some(Duration::new(5, 5)),
            },
        )),
        sizes: Some(build_delivery_sizes(DeliverySizesOverrides {
            capsule: Some(11),
            envelope: Some(22),
            mint_proof: Some(33),
            transfer_proof: Some(44),
        })),
        costs: Some(build_delivery_costs(DeliveryCostsOverrides {
            mint: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(100),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(7),
                            })),
                        }),
                    ]),
                })),
            })),
            transfer: Some(build_verify_cost(VerifyCostOverrides {
                description: Some(build_fee_description(FeeDescriptionOverrides {
                    entries: Some(vec![
                        build_fee_entry(FeeEntryOverrides {
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(200),
                            })),
                            ..Default::default()
                        }),
                        build_fee_entry(FeeEntryOverrides {
                            name: Some("l1_data_fee"),
                            unit: Some("wei"),
                            quantity: Some(build_fee_quantity(FeeQuantityOverrides {
                                value: Some(8),
                            })),
                        }),
                    ]),
                })),
            })),
        })),
    });
    let encoding: AdmittedEncoding = build_admitted_encoding(Default::default());
    let _: EncodingConcrete = encoding.concrete;
    let cell = CellOutcome::Completed(build_run_cell_outcome(RunCellOutcomeOverrides {
        concrete: Some(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        target_group_encoding: Some(TargetGroupEncodingIdentifier::Bn254V1),
        encoding: Some(encoding),
        files: Some(vec![build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("g1_add.vectors")),
            ..Default::default()
        })]),
        measurement: Some(measurement),
        report: Some(build_report_success_return(ReportSuccessReturnOverrides {
            document: Some("report".to_string()),
        })),
    }));
    let payload = build_output_payload(OutputPayloadOverrides {
        outcome: Some(Ok(build_run_success_return(RunSuccessReturnOverrides {
            benchmarks: Some(vec![pair]),
            cells: Some(vec![cell]),
        }))),
    });
    let expected = json!({
        "outcome": "succeeded",
        "benchmarks": [ {
            "concrete": "mock",
            "target_group_encoding": "bn254_v1",
            "outcome": "completed",
            "iterations": 3,
            "timings": {
                "mul_g1": { "seconds": 1, "subsec_nanos": 0 },
                "mul_g2": { "seconds": 0, "subsec_nanos": 2000000 },
                "msm_g1": { "seconds": 0, "subsec_nanos": 3 },
                "msm_g2": { "seconds": 4, "subsec_nanos": 0 },
                "pairing_product": { "seconds": 0, "subsec_nanos": 5000000 }
            }
        } ],
        "cells": [ {
            "concrete": "mock",
            "target_group_encoding": "bn254_v1",
            "encoding": "abi",
            "outcome": "completed",
            "files": [ { "kind": "G1Addition", "path": "g1_add.vectors" } ],
            "measurement": {
                "iterations": 3,
                "timings": {
                    "prove_mint": { "seconds": 1, "subsec_nanos": 1 },
                    "prove_transfer": { "seconds": 2, "subsec_nanos": 2 },
                    "verify_mint": { "seconds": 3, "subsec_nanos": 3 },
                    "verify_transfer": { "seconds": 4, "subsec_nanos": 4 },
                    "decapsulate": { "seconds": 5, "subsec_nanos": 5 }
                },
                "sizes_bytes": {
                    "capsule": 11,
                    "envelope": 22,
                    "mint_proof": 33,
                    "transfer_proof": 44
                },
                "costs": {
                    "mint": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "100" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "7" }
                    ] } },
                    "transfer": { "description": { "entries": [
                        { "name": "execution_gas", "unit": "gas", "quantity": "200" },
                        { "name": "l1_data_fee", "unit": "wei", "quantity": "8" }
                    ] } }
                }
            },
            "report": "report"
        } ]
    });
    // Act
    let returned = output(
        &build_output_deps(Default::default()),
        build_output_params(OutputParamsOverrides {
            destinations: Some(vec![OutputDestination::StandardOutput]),
        }),
        payload,
    )
    .expect("the subject's call succeeds");
    // Assert
    let parsed: Value = serde_json::from_str(&returned.text).expect("the text parses");
    assert_eq!(parsed, expected);
    // output_returns_the_text_when_it_writes_to_standard_output
}
