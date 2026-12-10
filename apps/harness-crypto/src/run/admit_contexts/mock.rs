#![allow(dead_code, clippy::too_many_arguments)]

use core::sync::atomic::{AtomicUsize, Ordering};

use chain_forms::IChainForms;
use encoding::{CanonicalFieldKind, CanonicalFieldValue, FromFieldErrorReturn};
use proof::{DeliveryContext, build_delivery_context};

use super::delivery_context_field::provides::DeliveryContextField;
use super::interface::{
    AdmitContextsDeps, AdmitContextsErrorReturn, AdmitContextsFn, AdmitContextsParams,
    AdmitContextsPayload, AdmitContextsReturn, AdmitContextsSuccessReturn, IAdmitContextsAdapter,
    MockIAdmitContextsAdapterFailureMode,
};
use crate::config::provides::CanonicalDeliveryContext;

#[derive(Default)]
pub struct AdmitContextsDepsOverrides;

pub fn build_admit_contexts_deps(_overrides: AdmitContextsDepsOverrides) -> AdmitContextsDeps {
    AdmitContextsDeps
}

#[derive(Default)]
pub struct AdmitContextsParamsOverrides {
    pub chain_identifier: Option<CanonicalFieldValue>,
    pub entitlement_contract: Option<CanonicalFieldValue>,
}

pub fn build_admit_contexts_params(overrides: AdmitContextsParamsOverrides) -> AdmitContextsParams {
    let chain_identifier = match overrides.chain_identifier {
        Some(value) => value,
        None => CanonicalFieldValue::Unsigned256([0x21; 32]),
    };
    let entitlement_contract = match overrides.entitlement_contract {
        Some(value) => value,
        None => CanonicalFieldValue::FixedBytes20([0x31; 20]),
    };
    AdmitContextsParams {
        chain_identifier,
        entitlement_contract,
    }
}

#[derive(Default)]
pub struct AdmitContextsPayloadOverrides;

pub fn build_admit_contexts_payload<'a, Purpose>(
    context: &'a CanonicalDeliveryContext,
    purpose: Purpose,
    _overrides: AdmitContextsPayloadOverrides,
) -> AdmitContextsPayload<'a, Purpose> {
    AdmitContextsPayload { context, purpose }
}

#[derive(Default)]
pub struct AdmitContextsSuccessReturnOverrides;

pub fn build_admit_contexts_success_return<F: IChainForms, Purpose>(
    context: DeliveryContext<F, Purpose>,
    _overrides: AdmitContextsSuccessReturnOverrides,
) -> AdmitContextsSuccessReturn<F, Purpose> {
    AdmitContextsSuccessReturn { context }
}

pub fn mock_admit_contexts<F: IChainForms, Purpose>(
    _deps: &AdmitContextsDeps,
    _params: AdmitContextsParams,
    payload: AdmitContextsPayload<'_, Purpose>,
) -> AdmitContextsReturn<F, Purpose> {
    let _: AdmitContextsFn<F, Purpose> = mock_admit_contexts;
    Ok(build_admit_contexts_success_return(
        build_delivery_context::<F, Purpose>(payload.purpose, Default::default()),
        Default::default(),
    ))
}

pub struct MockIAdmitContextsAdapter {
    failure_mode: MockIAdmitContextsAdapterFailureMode,
    calls: AtomicUsize,
}

#[derive(Default)]
pub struct MockIAdmitContextsAdapterOverrides {
    pub failure_mode: Option<MockIAdmitContextsAdapterFailureMode>,
}

pub fn build_mock_i_admit_contexts_adapter(
    overrides: MockIAdmitContextsAdapterOverrides,
) -> MockIAdmitContextsAdapter {
    MockIAdmitContextsAdapter {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(MockIAdmitContextsAdapterFailureMode::NoFailure),
        calls: AtomicUsize::new(0),
    }
}

impl IAdmitContextsAdapter for MockIAdmitContextsAdapter {
    fn admit_contexts<F: IChainForms, Purpose>(
        &self,
        params: AdmitContextsParams,
        payload: AdmitContextsPayload<'_, Purpose>,
    ) -> AdmitContextsReturn<F, Purpose> {
        let call_index = self.calls.fetch_add(1, Ordering::SeqCst);
        match self.failure_mode {
            MockIAdmitContextsAdapterFailureMode::NoFailure => {
                mock_admit_contexts(&AdmitContextsDeps, params, payload)
            }
            MockIAdmitContextsAdapterFailureMode::MintRefused => {
                Err(AdmitContextsErrorReturn::Field {
                    field: DeliveryContextField::SourceEntitlement,
                    error: FromFieldErrorReturn::WrongKind {
                        expected: CanonicalFieldKind::Unsigned256,
                    },
                })
            }
            MockIAdmitContextsAdapterFailureMode::TransferRefused => {
                if call_index == 0 {
                    mock_admit_contexts(&AdmitContextsDeps, params, payload)
                } else {
                    Err(AdmitContextsErrorReturn::Field {
                        field: DeliveryContextField::OldInterval,
                        error: FromFieldErrorReturn::WrongKind {
                            expected: CanonicalFieldKind::Unsigned64,
                        },
                    })
                }
            }
        }
    }
}
