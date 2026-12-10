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

use interface::{
    IReportAdapter, ReportAdapter, ReportDeps, ReportDestination, ReportErrorReturn, ReportFn,
    ReportParams, ReportPayload, ReportReturn, ReportSuccessReturn, ReportText,
    ReportTextConstructorParams, ReportTextTryNewErrorReturn, ReportTextTryNewReturn,
};
use serde_json::{Value, json};
use std::io::Write;

impl ReportText {
    pub fn try_new(params: ReportTextConstructorParams) -> ReportTextTryNewReturn {
        if params.text.trim().is_empty() {
            return Err(ReportTextTryNewErrorReturn::Empty);
        }
        Ok(ReportText { text: params.text })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

pub fn report(_deps: &ReportDeps, params: ReportParams, payload: ReportPayload) -> ReportReturn {
    let _: ReportFn = report;
    let measurement = &payload.measurement;
    let timings = &measurement.timings;
    let sizes = &measurement.sizes;
    let costs = &measurement.costs;
    let entries = |cost: &crate::verifier::provides::VerifyCost| -> Vec<Value> {
        cost.description
            .entries
            .iter()
            .map(|entry| {
                json!({
                    "name": entry.name,
                    "unit": entry.unit,
                    "quantity": entry.quantity.value.to_string()
                })
            })
            .collect()
    };
    let adjustment = match &payload.adjustment {
        Some(adjustment) => json!({
            "piece_group_size_bytes": adjustment.piece_group_size.map(|size| size.get()),
            "primary_curve": adjustment.primary_curve.map(|curve| curve.name()),
        }),
        None => Value::Null,
    };
    let document = json!({
        "curve": payload.curve.name(),
        "pairing_concrete": payload.pairing_concrete.name(),
        "encoding": payload.encoding.name(),
        "conditions": payload.conditions.as_str(),
        "iterations": measurement.iterations.get(),
        "timings": {
            "prove_mint": {
                "seconds": timings.prove_mint.as_secs(),
                "subsec_nanos": timings.prove_mint.subsec_nanos()
            },
            "prove_transfer": {
                "seconds": timings.prove_transfer.as_secs(),
                "subsec_nanos": timings.prove_transfer.subsec_nanos()
            },
            "verify_mint": {
                "seconds": timings.verify_mint.as_secs(),
                "subsec_nanos": timings.verify_mint.subsec_nanos()
            },
            "verify_transfer": {
                "seconds": timings.verify_transfer.as_secs(),
                "subsec_nanos": timings.verify_transfer.subsec_nanos()
            },
            "decapsulate": {
                "seconds": timings.decapsulate.as_secs(),
                "subsec_nanos": timings.decapsulate.subsec_nanos()
            }
        },
        "sizes_bytes": {
            "capsule": sizes.capsule,
            "envelope": sizes.envelope,
            "mint_proof": sizes.mint_proof,
            "transfer_proof": sizes.transfer_proof
        },
        "costs": {
            "mint": {
                "description": {
                    "entries": entries(&costs.mint)
                }
            },
            "transfer": {
                "description": {
                    "entries": entries(&costs.transfer)
                }
            }
        },
        "defaults_in_force": {
            "piece_group_size_bytes": payload.defaults.piece_group_size.get(),
            "primary_curve": payload.defaults.primary_curve.name()
        },
        "adjustment": adjustment
    });
    let document = format!("{document:#}");
    for destination in params.destinations {
        match destination {
            ReportDestination::File { path } => {
                if let Err(error) = std::fs::write(&path, document.as_bytes()) {
                    return Err(ReportErrorReturn::File { path, error });
                }
            }
            ReportDestination::StandardOutput => {
                if let Err(error) = std::io::stdout().write_all(document.as_bytes()) {
                    return Err(ReportErrorReturn::StandardOutput(error));
                }
            }
        }
    }
    Ok(ReportSuccessReturn { document })
}

impl IReportAdapter for ReportAdapter {
    fn report_cell(&self, params: ReportParams, payload: ReportPayload) -> ReportReturn {
        report(&ReportDeps, params, payload)
    }
}
