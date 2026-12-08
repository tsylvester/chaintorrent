#![allow(dead_code, clippy::too_many_arguments)]

use encoding::{CanonicalFieldValue, EncodingConcrete};
use pairing::{
    MockIPairingAdapterFailureMode, PAIRING_CONCRETES, PairingConcrete, PairingCurve,
    TARGET_GROUP_ENCODING_IDENTIFIERS, TargetGroupEncodingIdentifier,
};
use random::{MockIRandomSourceAdapterFailureMode, RandomSourceKind};

use super::interface::{
    CellOutcome, PairOutcome, RunCellOutcome, RunCurveOutcome, RunDeps, RunFn, RunPairOutcome,
    RunParams, RunPayload, RunReturn, RunSuccessReturn,
};
use crate::benchmark::provides::{
    PairingBenchmarkSuccessReturn, build_pairing_benchmark_success_return,
};
use crate::config::provides::{
    AdmittedEncoding, AdmittedGenerateOverrides, AdmittedSelectionsOverrides,
    AdmittedVerifierOverrides, HarnessConfiguration, HarnessConfigurationOverrides,
    build_admitted_chain, build_admitted_chain_forms, build_admitted_delivery_proof,
    build_admitted_encoding, build_admitted_generate, build_admitted_hash_to_scalar,
    build_admitted_identities, build_admitted_kem, build_admitted_key_agreement,
    build_admitted_output, build_admitted_selections, build_admitted_statements,
    build_admitted_verifier, build_harness_configuration, build_measurement_settings,
    build_report_settings,
};
use crate::generate::provides::{
    ContractSuiteIdentifier, EmittedFile, GenerateConcrete, build_create_generate_params,
    build_emitted_file,
};
use crate::measure::provides::{DeliveryMeasurement, build_delivery_measurement};
use crate::report::provides::{
    ReportSuccessReturn, ReportText, build_report_success_return, build_report_text,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
};
use core::num::NonZeroU32;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct RunDepsOverrides;

pub fn build_run_deps(_overrides: RunDepsOverrides) -> RunDeps {
    RunDeps
}

#[derive(Default)]
pub struct RunParamsOverrides;

pub fn build_run_params(_overrides: RunParamsOverrides) -> RunParams {
    RunParams
}

#[derive(Default)]
pub struct RunPayloadOverrides {
    pub configuration: Option<HarnessConfiguration>,
}

pub fn build_run_payload(overrides: RunPayloadOverrides) -> RunPayload {
    RunPayload {
        configuration: overrides.configuration.unwrap_or_else(|| {
            let generate = build_create_generate_params(Default::default());
            build_harness_configuration(HarnessConfigurationOverrides {
                selections: Some(build_admitted_selections(AdmittedSelectionsOverrides {
                    random_source: Some(RandomSourceKind::Mock(
                        MockIRandomSourceAdapterFailureMode::Succeeds,
                    )),
                    hash_to_scalar: Some(build_admitted_hash_to_scalar(Default::default())),
                    chain_forms: Some(build_admitted_chain_forms(Default::default())),
                    kem: Some(build_admitted_kem(Default::default())),
                    key_agreement: Some(build_admitted_key_agreement(Default::default())),
                    delivery_proof: Some(build_admitted_delivery_proof(Default::default())),
                    pairing_concretes: Some(vec![PairingConcrete::Mock(
                        MockIPairingAdapterFailureMode::Succeeds,
                    )]),
                    target_group_encodings: Some(vec![TargetGroupEncodingIdentifier::Bn254V1]),
                    encodings: Some(vec![AdmittedEncoding {
                        concrete: EncodingConcrete::Mock,
                    }]),
                    chain: Some(build_admitted_chain(Default::default())),
                    verifier: Some(build_admitted_verifier(AdmittedVerifierOverrides {
                        concrete: Some(VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::NoFailure,
                        )),
                        identifier: Some(VerifierConcreteKind::Mock),
                    })),
                })),
                deployment_records: Some(BTreeMap::from([(
                    ContractSuiteIdentifier::Evm,
                    BTreeMap::from([(
                        PairingCurve::Bn254,
                        CanonicalFieldValue::FixedBytes20([0x11; 20]),
                    )]),
                )])),
                identities: Some(build_admitted_identities(Default::default())),
                statements: Some(build_admitted_statements(Default::default())),
                generate: Some(build_admitted_generate(AdmittedGenerateOverrides {
                    concrete: Some(generate.concrete),
                    identifier: Some(GenerateConcrete::Mock),
                    kinds: Some(generate.kinds),
                })),
                output: Some(build_admitted_output(Default::default())),
                benchmark_iterations: Some(NonZeroU32::MIN),
                measurement: Some(build_measurement_settings(Default::default())),
                report: Some(build_report_settings(Default::default())),
            })
        }),
    }
}

#[derive(Default)]
pub struct RunPairOutcomeOverrides {
    pub concrete: Option<PairingConcrete>,
    pub target_group_encoding: Option<TargetGroupEncodingIdentifier>,
    pub measurement: Option<PairingBenchmarkSuccessReturn>,
}

pub fn build_run_pair_outcome(overrides: RunPairOutcomeOverrides) -> RunPairOutcome {
    RunPairOutcome {
        concrete: overrides.concrete.unwrap_or(PAIRING_CONCRETES[0]),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or(TARGET_GROUP_ENCODING_IDENTIFIERS[0]),
        measurement: overrides
            .measurement
            .unwrap_or_else(|| build_pairing_benchmark_success_return(Default::default())),
    }
}

#[derive(Default)]
pub struct RunCellOutcomeOverrides {
    pub concrete: Option<PairingConcrete>,
    pub target_group_encoding: Option<TargetGroupEncodingIdentifier>,
    pub encoding: Option<AdmittedEncoding>,
    pub files: Option<Vec<EmittedFile>>,
    pub measurement: Option<DeliveryMeasurement>,
    pub report: Option<ReportSuccessReturn>,
}

pub fn build_run_cell_outcome(overrides: RunCellOutcomeOverrides) -> RunCellOutcome {
    RunCellOutcome {
        concrete: overrides.concrete.unwrap_or(PAIRING_CONCRETES[0]),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or(TARGET_GROUP_ENCODING_IDENTIFIERS[0]),
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_admitted_encoding(Default::default())),
        files: overrides
            .files
            .unwrap_or_else(|| vec![build_emitted_file(Default::default())]),
        measurement: overrides
            .measurement
            .unwrap_or_else(|| build_delivery_measurement(Default::default())),
        report: overrides
            .report
            .unwrap_or_else(|| build_report_success_return(Default::default())),
    }
}

#[derive(Default)]
pub struct RunCurveOutcomeOverrides {
    pub label: Option<ReportText>,
    pub files: Option<Vec<EmittedFile>>,
    pub measurement: Option<DeliveryMeasurement>,
    pub report: Option<ReportSuccessReturn>,
}

pub fn build_run_curve_outcome(overrides: RunCurveOutcomeOverrides) -> RunCurveOutcome {
    RunCurveOutcome {
        label: overrides
            .label
            .unwrap_or_else(|| build_report_text(Default::default())),
        files: overrides
            .files
            .unwrap_or_else(|| vec![build_emitted_file(Default::default())]),
        measurement: overrides
            .measurement
            .unwrap_or_else(|| build_delivery_measurement(Default::default())),
        report: overrides
            .report
            .unwrap_or_else(|| build_report_success_return(Default::default())),
    }
}

#[derive(Default)]
pub struct RunSuccessReturnOverrides {
    pub benchmarks: Option<Vec<PairOutcome>>,
    pub cells: Option<Vec<CellOutcome>>,
}

pub fn build_run_success_return(overrides: RunSuccessReturnOverrides) -> RunSuccessReturn {
    RunSuccessReturn {
        benchmarks: overrides.benchmarks.unwrap_or_else(|| {
            vec![PairOutcome::Completed(build_run_pair_outcome(
                Default::default(),
            ))]
        }),
        cells: overrides.cells.unwrap_or_else(|| {
            vec![CellOutcome::Completed(build_run_cell_outcome(
                Default::default(),
            ))]
        }),
    }
}

pub fn mock_run(_deps: &RunDeps, _params: RunParams, _payload: RunPayload) -> RunReturn {
    let _: RunFn = mock_run;
    Ok(build_run_success_return(Default::default()))
}
