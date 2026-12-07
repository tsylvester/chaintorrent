use chain_forms::IChainForms;
use encoding::{CanonicalFieldValue, FromFieldErrorReturn};
use proof::DeliveryContext;

use super::delivery_context_field::provides::DeliveryContextField;
use crate::config::provides::CanonicalDeliveryContext;

#[derive(Clone, Copy, Debug)]
pub struct AdmitContextsDeps;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitContextsParams {
    pub chain_identifier: CanonicalFieldValue,
    pub entitlement_contract: CanonicalFieldValue,
}

pub struct AdmitContextsPayload<'a, Purpose> {
    pub context: &'a CanonicalDeliveryContext,
    pub purpose: Purpose,
}

pub struct AdmitContextsSuccessReturn<F: IChainForms, Purpose> {
    pub context: DeliveryContext<F, Purpose>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitContextsErrorReturn {
    ChainIdentifier(FromFieldErrorReturn),
    Field {
        field: DeliveryContextField,
        error: FromFieldErrorReturn,
    },
}

pub type AdmitContextsReturn<F: IChainForms, Purpose> =
    Result<AdmitContextsSuccessReturn<F, Purpose>, AdmitContextsErrorReturn>;

pub type AdmitContextsFn<F: IChainForms, Purpose> = for<'a> fn(
    &AdmitContextsDeps,
    AdmitContextsParams,
    AdmitContextsPayload<'a, Purpose>,
) -> AdmitContextsReturn<F, Purpose>;
