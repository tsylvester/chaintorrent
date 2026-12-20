//! Production methods, secret-free `Debug`/`Display`, test-config constant-time `PartialEq`/`Eq`, exhaustive refusal-slot mapping, output-form verification, and [`call_sidecar_stage`] dispatch for [`super`].

use std::fmt::{self, Debug, Display, Formatter};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKeyNarrowing;
use tracing::Instrument;

use crate::acceptance::{
    SidecarGeometryPlanPolicy, SidecarParameterSetLivenessPolicy, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParams, SidecarStageAcceptancePayload, accept_sidecar_stage_forms,
};
use crate::declaration::{
    SidecarInputSlot, SidecarStageInputForm, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarUnconsumedSingleUseItem,
};
use crate::error::{
    PreEffectRefusalErrorParams, PreEffectSidecarDisposition, PreEffectSidecarRefusalDetail,
    SidecarStageError,
};
use crate::port::{
    BuildHeaderSidecarParams, BuildHeaderSidecarPayload, ReceiptFormRefusalParams,
    SidecarStageInput, SidecarStageOutput, UnwrapPieceGroupKeyParams, UnwrapPieceGroupKeyPayload,
    ValidateManifestAndSidecarParams, ValidateManifestAndSidecarPayload, WrapPieceGroupKeyParams,
    WrapPieceGroupKeyPayload,
};

use super::call_refusal_map::{build_output_form_mismatch_error, map_acceptance_refusal_to_slot};
use super::call_telemetry::{SidecarCallTelemetryContext, TelemetryTimer};
use super::interface::{
    SidecarStageCallDeps, SidecarStageCallFuture, SidecarStageCallParams, SidecarStageCallPayload,
    SidecarStageInvocationEnvelope, SidecarStageRegisteredMember,
};

impl Debug for SidecarStageRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageRegisteredMember")
            .field("declaration", &self.declaration)
            .field("port", &"SharedSidecarStagePort")
            .finish()
    }
}

impl SidecarStageCallParams {
    /// Projects the closed [`SidecarStageOperationKind`] targeted by this call.
    #[must_use]
    pub const fn operation_kind(&self) -> SidecarStageOperationKind {
        self.plan_params.operation_kind()
    }
}

impl SidecarStageInvocationEnvelope {
    /// Projects `Some(SidecarStageOperationKind)` on `Fresh(input)` without consuming single-use custody, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<SidecarStageOperationKind> {
        match self {
            Self::Fresh(input) => Some(input.operation_kind()),
            Self::ResumeByKey => None,
        }
    }

    /// Projects `Some(SidecarStageInputForm)` on `Fresh(input)` without consuming custody or reading secret bytes, or `None` on `ResumeByKey`.
    #[must_use]
    pub fn received_input_form(&self) -> Option<SidecarStageInputForm> {
        match self {
            Self::Fresh(input) => Some(input.received_input_form()),
            Self::ResumeByKey => None,
        }
    }

    /// Consumes this envelope by move, returning all unconsumed single-use inputs in caller slot-submission order (`Vec::new()` on `ResumeByKey`).
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::Fresh(input) => (*input).into_unconsumed_single_use_items(),
            Self::ResumeByKey => Vec::new(),
        }
    }
}

impl Debug for SidecarStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(input) => f
                .debug_tuple("SidecarStageInvocationEnvelope::Fresh")
                .field(input)
                .finish(),
            Self::ResumeByKey => f.write_str("SidecarStageInvocationEnvelope::ResumeByKey"),
        }
    }
}

impl Display for SidecarStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(input) => write!(f, "Fresh({input})"),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SidecarStageInvocationEnvelope {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left.ct_eq(right),
            (Self::ResumeByKey, Self::ResumeByKey) => subtle::Choice::from(1_u8),
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => {
                subtle::Choice::from(0_u8)
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarStageInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarStageInvocationEnvelope {}

impl SidecarStageCallPayload {
    /// Projects `Some(SidecarStageOperationKind)` on `Fresh(input)`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<SidecarStageOperationKind> {
        self.envelope.operation_kind()
    }

    /// Projects `Some(SidecarStageInputForm)` on `Fresh(input)`, or `None` on `ResumeByKey`.
    #[must_use]
    pub fn received_input_form(&self) -> Option<SidecarStageInputForm> {
        self.envelope.received_input_form()
    }

    /// Consumes this payload by move, returning all unconsumed single-use inputs in caller slot-submission order.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        self.envelope.into_unconsumed_single_use_items()
    }
}

impl Debug for SidecarStageCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageCallPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for SidecarStageCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarStageCallPayload(scope={}, issued_at_unix_millis={}, envelope={})",
            self.idempotency_key.scope_kind().name(),
            self.idempotency_key.issued_at_unix_millis(),
            self.envelope,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SidecarStageCallPayload {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        subtle::Choice::from(u8::from(self.idempotency_key == other.idempotency_key))
            & self.envelope.ct_eq(&other.envelope)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarStageCallPayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarStageCallPayload {}

async fn execute_call_sidecar_stage(
    registered: Option<&SidecarStageRegisteredMember>,
    params: SidecarStageCallParams,
    payload: SidecarStageCallPayload,
) -> Result<SidecarStageOutput, Box<SidecarStageError>> {
    let operation = params.plan_params.operation_kind();
    let Some(registered) = registered else {
        let unconsumed_single_use_inputs = payload.into_unconsumed_single_use_items();
        return Err(Box::new(SidecarStageError::from_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectSidecarDisposition::ValueRefusal,
                operation: Some(operation),
                member_identifier: Some(params.identifier),
                detail: PreEffectSidecarRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                unconsumed_single_use_inputs,
            },
        )));
    };
    if registered.declaration.identifier() != params.identifier {
        let unconsumed_single_use_inputs = payload.into_unconsumed_single_use_items();
        return Err(Box::new(SidecarStageError::from_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectSidecarDisposition::ValueRefusal,
                operation: Some(operation),
                member_identifier: Some(params.identifier),
                detail: PreEffectSidecarRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                unconsumed_single_use_inputs,
            },
        )));
    }

    let execution_key = match payload.idempotency_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            let unconsumed_single_use_inputs = payload.envelope.into_unconsumed_single_use_items();
            return Err(Box::new(SidecarStageError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PreEffectSidecarDisposition::ValueRefusal,
                    operation: Some(operation),
                    member_identifier: Some(params.identifier),
                    detail: PreEffectSidecarRefusalDetail::KeyPayloadMismatch,
                    unconsumed_single_use_inputs,
                },
            )));
        }
        StageIdempotencyKeyNarrowing::Execution(key) => key,
    };

    let input = match payload.envelope {
        SidecarStageInvocationEnvelope::ResumeByKey => {
            let _non_irreversible = !registered.declaration.performs_irreversible_effect();
            return Err(Box::new(SidecarStageError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PreEffectSidecarDisposition::ValueRefusal,
                    operation: Some(operation),
                    member_identifier: Some(params.identifier),
                    detail: PreEffectSidecarRefusalDetail::KeyPayloadMismatch,
                    unconsumed_single_use_inputs: Vec::new(),
                },
            )));
        }
        SidecarStageInvocationEnvelope::Fresh(input) => *input,
    };

    if input.operation_kind() != operation {
        return Err(Box::new(input.into_receipt_form_refusal_error(
            ReceiptFormRefusalParams {
                member_identifier: Some(params.identifier),
                expected_slot: SidecarInputSlot::PlanParameters,
            },
        )));
    }

    let input_form = match input.validate_slot_forms() {
        Ok(form) => form,
        Err(expected_slot) => {
            return Err(Box::new(input.into_receipt_form_refusal_error(
                ReceiptFormRefusalParams {
                    member_identifier: Some(params.identifier),
                    expected_slot,
                },
            )));
        }
    };

    let accepted_forms = match accept_sidecar_stage_forms(
        &SidecarStageAcceptanceDeps,
        SidecarStageAcceptanceParams {
            stage_plan_params: params.plan_params,
            liveness_policy: SidecarParameterSetLivenessPolicy::SingleTargetActiveSet,
            geometry_policy: SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly,
        },
        SidecarStageAcceptancePayload {
            declaration: &registered.declaration,
            input_form,
        },
    ) {
        Ok(forms) => forms,
        Err(refusal) => {
            let expected_slot = map_acceptance_refusal_to_slot(operation, &refusal);
            return Err(Box::new(input.into_receipt_form_refusal_error(
                ReceiptFormRefusalParams {
                    member_identifier: Some(params.identifier),
                    expected_slot,
                },
            )));
        }
    };

    let port = Arc::clone(&registered.port);
    let idempotency_key = execution_key.into_stage_idempotency_key();
    let expected_output_form = accepted_forms.output_form;
    let identifier = params.identifier;

    let stage_output = match (params.plan_params, input) {
        (
            SidecarStagePlanParams::WrapPieceGroupKey(plan_params),
            SidecarStageInput::WrapPieceGroupKey(op_input),
        ) => port
            .wrap_piece_group_key(
                WrapPieceGroupKeyParams { plan_params },
                WrapPieceGroupKeyPayload {
                    idempotency_key,
                    input: op_input,
                },
            )
            .await
            .map(SidecarStageOutput::WrapPieceGroupKey)?,
        (
            SidecarStagePlanParams::UnwrapPieceGroupKey(plan_params),
            SidecarStageInput::UnwrapPieceGroupKey(op_input),
        ) => port
            .unwrap_piece_group_key(
                UnwrapPieceGroupKeyParams { plan_params },
                UnwrapPieceGroupKeyPayload {
                    idempotency_key,
                    input: op_input,
                },
            )
            .await
            .map(SidecarStageOutput::UnwrapPieceGroupKey)?,
        (
            SidecarStagePlanParams::BuildHeaderSidecar(plan_params),
            SidecarStageInput::BuildHeaderSidecar(op_input),
        ) => port
            .build_header_sidecar(
                BuildHeaderSidecarParams { plan_params },
                BuildHeaderSidecarPayload {
                    idempotency_key,
                    input: op_input,
                },
            )
            .await
            .map(SidecarStageOutput::BuildHeaderSidecar)?,
        (
            SidecarStagePlanParams::ValidateManifestAndSidecar(plan_params),
            SidecarStageInput::ValidateManifestAndSidecar(op_input),
        ) => port
            .validate_manifest_and_sidecar(
                ValidateManifestAndSidecarParams { plan_params },
                ValidateManifestAndSidecarPayload {
                    idempotency_key,
                    input: op_input,
                },
            )
            .await
            .map(SidecarStageOutput::ValidateManifestAndSidecar)?,
        (
            SidecarStagePlanParams::WrapPieceGroupKey(_),
            other @ (SidecarStageInput::UnwrapPieceGroupKey(_)
            | SidecarStageInput::BuildHeaderSidecar(_)
            | SidecarStageInput::ValidateManifestAndSidecar(_)),
        )
        | (
            SidecarStagePlanParams::UnwrapPieceGroupKey(_),
            other @ (SidecarStageInput::WrapPieceGroupKey(_)
            | SidecarStageInput::BuildHeaderSidecar(_)
            | SidecarStageInput::ValidateManifestAndSidecar(_)),
        )
        | (
            SidecarStagePlanParams::BuildHeaderSidecar(_),
            other @ (SidecarStageInput::WrapPieceGroupKey(_)
            | SidecarStageInput::UnwrapPieceGroupKey(_)
            | SidecarStageInput::ValidateManifestAndSidecar(_)),
        )
        | (
            SidecarStagePlanParams::ValidateManifestAndSidecar(_),
            other @ (SidecarStageInput::WrapPieceGroupKey(_)
            | SidecarStageInput::UnwrapPieceGroupKey(_)
            | SidecarStageInput::BuildHeaderSidecar(_)),
        ) => {
            return Err(Box::new(other.into_receipt_form_refusal_error(
                ReceiptFormRefusalParams {
                    member_identifier: Some(identifier),
                    expected_slot: SidecarInputSlot::PlanParameters,
                },
            )));
        }
    };

    let actual_output_form = stage_output.emitted_output_form();
    if actual_output_form != expected_output_form {
        return Err(Box::new(build_output_form_mismatch_error(
            identifier,
            expected_output_form,
            actual_output_form,
        )));
    }

    Ok(stage_output)
}

/// Sole `sidecar-stage-port` family call entrypoint dispatching constructed `ISidecarStagePort` members keyed by [`crate::declaration::SidecarStageIdentifier`] without exposing concretes (`CR-06`, `CR-11`).
///
/// Executes inside a direct workspace `tracing` `"sidecar_stage_port.call"` span carrying `run_key`, `stage_id`, and `member_id` and emits structured secret-free outcome events with monotonic `duration_micros`, `disposition`, and `refusal_detail`.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, BRANCH-CALL-UNSELECTED-OR-MISMATCHED-MEMBER
/// // Contract: call_sidecar_stage refuses an unregistered SidecarStageIdentifier with ValueRefusal and UnselectedIdentifier before invoking any port.
/// // Arrange: an empty SidecarStageCallDeps map, default WrapPieceGroupKey call parameters, and a ResumeByKey payload.
/// // Act: poll call_sidecar_stage with a pure-std Waker::noop() context.
/// // Assert: resolves immediately to Err(SidecarStageError) carrying SidecarStageDisposition::ValueRefusal and UnselectedIdentifier { SidecarStage }.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
/// use protocol_products::piece_geometry::CounterLayout;
/// use sidecar_stage_port::call::{
///     SidecarStageCallDeps, SidecarStageCallParams, SidecarStageCallPayload,
///     SidecarStageInvocationEnvelope, call_sidecar_stage,
/// };
/// use sidecar_stage_port::declaration::{
///     KeyCustodyLifecycleMode, SidecarStageIdentifier, SidecarStagePlanParams,
///     SidecarWrapPlanParams,
/// };
/// use sidecar_stage_port::error::{SidecarStageDisposition, SidecarStageRefusalDetail};
///
/// // Arrange
/// let deps = SidecarStageCallDeps { members: BTreeMap::new() };
/// let params = SidecarStageCallParams {
///     identifier: SidecarStageIdentifier::SidecarStage,
///     plan_params: SidecarStagePlanParams::WrapPieceGroupKey(SidecarWrapPlanParams {
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         credential_form: CredentialForm::C12MpCat5Asset,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         encapsulated_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///         piece_group_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///     }),
/// };
/// let key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; 32],
///         stage_identity_digest: [0x22_u8; 64],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?
/// .into_stage_idempotency_key();
/// let payload = SidecarStageCallPayload {
///     idempotency_key: key,
///     envelope: SidecarStageInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let mut fut = call_sidecar_stage(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) else {
///     unreachable!("pre-dispatch refusal resolves immediately");
/// };
/// let err = match outcome {
///     Err(err) => err,
///     Ok(_) => unreachable!("unregistered member must fail"),
/// };
///
/// // Assert
/// assert_eq!(err.disposition(), SidecarStageDisposition::ValueRefusal);
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&SidecarStageRefusalDetail::UnselectedIdentifier {
///         identifier: SidecarStageIdentifier::SidecarStage,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_sidecar_stage<'a>(
    deps: &'a SidecarStageCallDeps,
    params: SidecarStageCallParams,
    payload: SidecarStageCallPayload,
) -> SidecarStageCallFuture<'a> {
    let telemetry_ctx = SidecarCallTelemetryContext::from_call(&params, &payload);
    let span = telemetry_ctx.build_span();
    let registered = deps.members.get(&params.identifier);

    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let outcome = execute_call_sidecar_stage(registered, params, payload)
                .await
                .map_err(|err| *err);
            telemetry_ctx.emit_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
