mod admit_generate;
mod admit_output;
mod admit_selections;
mod admit_statements;
#[cfg(test)]
mod integration_test;
mod interface;
mod layers;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test_basic;

use core::num::NonZeroU32;

use crate::report::provides::{
    ReportAdjustment, ReportDefaults, ReportText, ReportTextConstructorParams,
};
use pairing::{PAIRING_CURVES, PairingCurve};

use admit_generate::provides::{ADMIT_GENERATE_DEPS, AdmitGenerateParams, AdmitGeneratePayload};
use admit_output::provides::{AdmitOutputDeps, AdmitOutputParams, AdmitOutputPayload};
use admit_selections::provides::{
    AdmitSelectionsDeps, AdmitSelectionsParams, AdmitSelectionsPayload,
};
use admit_statements::provides::{
    AdmitStatementsDeps, AdmitStatementsParams, AdmitStatementsPayload,
    AdmitStatementsSuccessReturn,
};
use interface::{
    ConfigDeps, ConfigErrorReturn, ConfigFn, ConfigParams, ConfigPayload, ConfigReturn,
    ConfigSuccessReturn, HarnessConfiguration, MeasurementSettings, ReportSettings,
};
use layers::provides::{LayersDeps, LayersParams, LayersPayload};

pub fn config(deps: &ConfigDeps, params: ConfigParams, payload: ConfigPayload) -> ConfigReturn {
    let _: ConfigFn = config;

    let document = match (deps.layers)(
        &LayersDeps,
        LayersParams {
            arguments: params.arguments,
        },
        LayersPayload {
            defaults: payload.defaults,
        },
    ) {
        Ok(success) => success.document,
        Err(error) => return Err(ConfigErrorReturn::Layers(error)),
    };

    let admitted = match (deps.admit_selections)(
        &AdmitSelectionsDeps,
        AdmitSelectionsParams,
        AdmitSelectionsPayload {
            selections: document.selections.clone(),
            chain: document.chain.clone(),
        },
    ) {
        Ok(success) => success.admitted,
        Err(error) => return Err(ConfigErrorReturn::Selections(error)),
    };

    let AdmitStatementsSuccessReturn {
        deployment_records,
        statements,
        identities,
    } = match (deps.admit_statements)(
        &AdmitStatementsDeps,
        AdmitStatementsParams,
        AdmitStatementsPayload {
            deployment_records: document.deployment_records.clone(),
            statements: document.statements.clone(),
            identities: document.identities.clone(),
            scope: admitted.kem.scope,
        },
    ) {
        Ok(success) => success,
        Err(error) => return Err(ConfigErrorReturn::Statements(error)),
    };

    let generate = match (deps.admit_generate)(
        &ADMIT_GENERATE_DEPS,
        AdmitGenerateParams,
        AdmitGeneratePayload {
            selection: document.selections.generate.clone(),
            generate: document.generate.clone(),
        },
    ) {
        Ok(success) => success.admitted,
        Err(error) => return Err(ConfigErrorReturn::Generate(error)),
    };

    let output = match (deps.admit_output)(
        &AdmitOutputDeps,
        AdmitOutputParams,
        AdmitOutputPayload {
            output: document.output.clone(),
            report: document.report.clone(),
        },
    ) {
        Ok(success) => success.admitted,
        Err(error) => return Err(ConfigErrorReturn::Output(error)),
    };

    let benchmark_iterations = match NonZeroU32::new(document.benchmark.iterations) {
        Some(count) => count,
        None => return Err(ConfigErrorReturn::BenchmarkIterations),
    };

    let measurement_iterations = match NonZeroU32::new(document.measurement.iterations) {
        Some(count) => count,
        None => return Err(ConfigErrorReturn::MeasurementIterations),
    };
    let conditions = match ReportText::try_new(ReportTextConstructorParams {
        text: document.measurement.conditions.clone(),
    }) {
        Ok(text) => text,
        Err(error) => return Err(ConfigErrorReturn::MeasurementConditions(error)),
    };
    let measurement = MeasurementSettings {
        iterations: measurement_iterations,
        conditions,
    };

    let piece_group_size = match NonZeroU32::new(document.report.piece_group_size) {
        Some(size) => size,
        None => return Err(ConfigErrorReturn::ReportPieceGroupSize),
    };
    let primary_curve = match curve_named(&document.report.primary_curve) {
        Some(curve) => curve,
        None => {
            return Err(ConfigErrorReturn::ReportPrimaryCurve {
                text: document.report.primary_curve.clone(),
            });
        }
    };
    let defaults = ReportDefaults {
        piece_group_size,
        primary_curve,
    };

    let adjustment = match &document.report.adjustment {
        None => None,
        Some(adjustment) => {
            let piece_group_size = match adjustment.piece_group_size {
                Some(size) => match NonZeroU32::new(size) {
                    Some(size) => Some(size),
                    None => return Err(ConfigErrorReturn::AdjustmentPieceGroupSize),
                },
                None => None,
            };
            let primary_curve = match &adjustment.primary_curve {
                Some(text) => match curve_named(text) {
                    Some(curve) => Some(curve),
                    None => {
                        return Err(ConfigErrorReturn::AdjustmentPrimaryCurve {
                            text: text.clone(),
                        });
                    }
                },
                None => None,
            };
            Some(ReportAdjustment {
                piece_group_size,
                primary_curve,
            })
        }
    };
    let report = ReportSettings {
        defaults,
        adjustment,
    };

    Ok(ConfigSuccessReturn {
        configuration: HarnessConfiguration {
            selections: admitted,
            deployment_records,
            statements,
            identities,
            generate,
            output,
            benchmark_iterations,
            measurement,
            report,
        },
    })
}

fn curve_named(text: &str) -> Option<PairingCurve> {
    PAIRING_CURVES
        .iter()
        .copied()
        .find(|member| member.name() == text)
}
