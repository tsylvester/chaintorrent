#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;

use core::time::Duration;
use interface::{
    OutputDeps, OutputErrorReturn, OutputFn, OutputParams, OutputPayload, OutputReturn,
    OutputSuccessReturn,
};
use serde_json::{Value, json};
use std::io::Write;

use crate::config::provides::OutputDestination;
use crate::measure::provides::DeliveryMeasurement;
use crate::run::provides::{CellOutcome, PairOutcome, RunErrorReturn, RunReturn};
use crate::verifier::provides::VerifyCost;

pub fn output(_deps: &OutputDeps, params: OutputParams, payload: OutputPayload) -> OutputReturn {
    let _: OutputFn = output;
    let text = render_outcome(&payload.outcome);
    for destination in params.destinations {
        match destination {
            OutputDestination::File { path } => {
                if let Err(error) = std::fs::write(&path, text.as_bytes()) {
                    return Err(OutputErrorReturn::File { path, error });
                }
            }
            OutputDestination::StandardOutput => {
                if let Err(error) = std::io::stdout().write_all(text.as_bytes()) {
                    return Err(OutputErrorReturn::StandardOutput(error));
                }
            }
        }
    }
    Ok(OutputSuccessReturn { text })
}

fn render_outcome(outcome: &RunReturn) -> String {
    let duration = |value: Duration| -> Value {
        json!({ "seconds": value.as_secs(), "subsec_nanos": value.subsec_nanos() })
    };
    let cost = |cost: &VerifyCost| -> Value {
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
    };
    let measurement = |measurement: &DeliveryMeasurement| -> Value {
        let timings = &measurement.timings;
        let sizes = &measurement.sizes;
        json!({
            "iterations": measurement.iterations.get(),
            "timings": {
                "prove_mint": duration(timings.prove_mint),
                "prove_transfer": duration(timings.prove_transfer),
                "verify_mint": duration(timings.verify_mint),
                "verify_transfer": duration(timings.verify_transfer),
                "decapsulate": duration(timings.decapsulate)
            },
            "sizes_bytes": {
                "capsule": sizes.capsule,
                "envelope": sizes.envelope,
                "mint_proof": sizes.mint_proof,
                "transfer_proof": sizes.transfer_proof
            },
            "costs": {
                "mint": cost(&measurement.costs.mint),
                "transfer": cost(&measurement.costs.transfer)
            }
        })
    };
    let pair = |pair: &PairOutcome| -> Value {
        match pair {
            PairOutcome::Completed(entry) => {
                let timings = &entry.measurement.timings;
                json!({
                    "concrete": entry.concrete.name(),
                    "target_group_encoding": entry.target_group_encoding.name(),
                    "outcome": "completed",
                    "iterations": entry.measurement.iterations.get(),
                    "timings": {
                        "mul_g1": duration(timings.mul_g1),
                        "mul_g2": duration(timings.mul_g2),
                        "msm_g1": duration(timings.msm_g1),
                        "msm_g2": duration(timings.msm_g2),
                        "pairing_product": duration(timings.pairing_product)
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
    };
    let cell = |cell: &CellOutcome| -> Value {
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
                "measurement": measurement(&entry.measurement),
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
    };
    let document = match outcome {
        Ok(success) => json!({
            "outcome": "succeeded",
            "benchmarks": success.benchmarks.iter().map(pair).collect::<Vec<Value>>(),
            "cells": success.cells.iter().map(cell).collect::<Vec<Value>>()
        }),
        Err(RunErrorReturn::Cells { benchmarks, cells }) => json!({
            "outcome": "refused",
            "benchmarks": benchmarks.iter().map(pair).collect::<Vec<Value>>(),
            "cells": cells.iter().map(cell).collect::<Vec<Value>>()
        }),
        Err(RunErrorReturn::RandomSource(error)) => json!({
            "outcome": "refused",
            "refusal": format!("{:?}", error)
        }),
    };
    format!("{document:#}")
}
