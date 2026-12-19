//! Reusable `test-support` owned-object `Overrides` structs, `build_signature_call_*` builders, and standalone `mock_call_signature` function mock for [`super`] (`CR-03`).

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::future;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};

use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, SignatureIdentifier, SignatureOperationKind,
    SignatureStagePlanParams, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationConstructorParamsOverrides, build_digital_signature_product,
    build_signature_stage_plan_params, build_signature_verification_product,
};
use crate::port::{ISignaturePort, SignatureSignInputOverrides, build_signature_sign_input};

use super::interface::{
    SignatureCallDeps, SignatureCallFuture, SignatureCallInput, SignatureCallOutput,
    SignatureCallParams, SignatureCallPayload,
};

/// Optional field overrides for [`build_signature_call_deps`].
#[derive(Clone, Default)]
pub struct SignatureCallDepsOverrides {
    /// Optional replacement registered [`ISignaturePort`] member table (defaults to an empty [`BTreeMap`]).
    pub members: Option<BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>>>,
}

impl Debug for SignatureCallDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureCallDepsOverrides")
            .field("members", &self.members.as_ref().map(BTreeMap::keys))
            .finish()
    }
}

/// Builds a valid [`SignatureCallDeps`], defaulting `members` to an empty [`BTreeMap`].
#[must_use]
pub fn build_signature_call_deps(overrides: SignatureCallDepsOverrides) -> SignatureCallDeps {
    SignatureCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_signature_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureCallParamsOverrides {
    /// Optional replacement [`SignatureIdentifier`] (defaults to [`SignatureIdentifier::MlDsa87`]).
    pub identifier: Option<SignatureIdentifier>,
    /// Optional replacement [`SignatureStagePlanParams`] (defaults to `Sign` on `HandshakeAndContent` with `RequiredNonEmpty`).
    pub plan_params: Option<SignatureStagePlanParams>,
}

/// Builds valid [`SignatureCallParams`], defaulting `identifier` to [`SignatureIdentifier::MlDsa87`] and `plan_params` via [`build_signature_stage_plan_params`] with `SignatureOperationKind::Sign`.
#[must_use]
pub fn build_signature_call_params(overrides: SignatureCallParamsOverrides) -> SignatureCallParams {
    SignatureCallParams {
        identifier: overrides.identifier.unwrap_or(SignatureIdentifier::MlDsa87),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Sign),
                ..SignatureStagePlanParamsInputOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_signature_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SignatureCallPayloadOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only [`SignatureCallInput`].
    pub input: Option<SignatureCallInput>,
}

/// Builds a valid [`SignatureCallPayload`], defaulting `idempotency_key` via [`build_execution_stage_idempotency_key`] and `input` to `SignatureCallInput::Sign(build_signature_sign_input(Default::default()))`.
#[must_use]
pub fn build_signature_call_payload(
    overrides: SignatureCallPayloadOverrides,
) -> SignatureCallPayload {
    SignatureCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            SignatureCallInput::Sign(build_signature_sign_input(
                SignatureSignInputOverrides::default(),
            ))
        }),
    }
}

/// Standalone function mock matching [`super::CallSignatureFn`] with zero extra parameters.
pub fn mock_call_signature<'a>(
    _deps: &'a SignatureCallDeps,
    params: SignatureCallParams,
    _payload: SignatureCallPayload,
) -> SignatureCallFuture<'a> {
    let output = match params.plan_params.operation() {
        SignatureOperationKind::Sign => SignatureCallOutput::DigitalSignature(
            build_digital_signature_product(DigitalSignatureConstructorParamsOverrides::default()),
        ),
        SignatureOperationKind::Verify => {
            SignatureCallOutput::VerificationReceipt(build_signature_verification_product(
                SignatureVerificationConstructorParamsOverrides::default(),
            ))
        }
    };
    Box::pin(future::ready(Ok(output)))
}
