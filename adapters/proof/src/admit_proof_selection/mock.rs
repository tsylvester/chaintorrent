#![allow(dead_code)]

use super::interface::{
    AdmitProofSelectionDeps, AdmitProofSelectionFn, AdmitProofSelectionParams,
    AdmitProofSelectionPayload, AdmitProofSelectionReturn, AdmitProofSelectionSuccessReturn,
};
use crate::factory::provides::{
    DeliveryProofConcrete, MockIDeliveryProofAdapterFailureMode, build_delivery_proof_concrete,
};
use serde_json::Value;

#[derive(Default)]
pub struct AdmitProofSelectionDepsOverrides;

pub fn build_admit_proof_selection_deps(
    _overrides: AdmitProofSelectionDepsOverrides,
) -> AdmitProofSelectionDeps {
    AdmitProofSelectionDeps
}

#[derive(Default)]
pub struct AdmitProofSelectionParamsOverrides {
    pub identifier: Option<DeliveryProofConcrete>,
}

pub fn build_admit_proof_selection_params(
    overrides: AdmitProofSelectionParamsOverrides,
) -> AdmitProofSelectionParams {
    AdmitProofSelectionParams {
        identifier: overrides.identifier.unwrap_or_else(|| {
            build_delivery_proof_concrete(
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
                Default::default(),
            )
        }),
    }
}

#[derive(Default)]
pub struct AdmitProofSelectionPayloadOverrides;

pub fn build_admit_proof_selection_payload(
    _overrides: AdmitProofSelectionPayloadOverrides,
) -> AdmitProofSelectionPayload {
    AdmitProofSelectionPayload
}

#[derive(Default)]
pub struct AdmitProofSelectionSuccessReturnOverrides {
    pub selection: Option<DeliveryProofConcrete>,
}

pub fn build_admit_proof_selection_success_return(
    overrides: AdmitProofSelectionSuccessReturnOverrides,
) -> AdmitProofSelectionSuccessReturn {
    AdmitProofSelectionSuccessReturn {
        selection: overrides.selection.unwrap_or_else(|| {
            build_delivery_proof_concrete(
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
                Default::default(),
            )
        }),
    }
}

pub fn mock_admit_proof_selection(
    _deps: &AdmitProofSelectionDeps,
    _params: AdmitProofSelectionParams,
    _payload: Value,
) -> AdmitProofSelectionReturn {
    Ok(build_admit_proof_selection_success_return(
        Default::default(),
    ))
}

const _: AdmitProofSelectionFn = mock_admit_proof_selection;
