//! `KemCallDeps` identifier-only `Debug`, `KemInvocationEnvelope` operation/slot projections and single-use move extraction, refusal-slot classification, `tracing` boundary span and secret-free outcome-event helpers, member-dispatch routing, and `test-support` equality implementations for [`super`].

use std::fmt::Write;

use protocol_products::delivery_statements::DeliveryPurpose;

use crate::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, KemCompositionRefusal,
    accept_kem_forms,
};
use crate::declaration::{
    KemIdentifier, KemIdentityBindingForm, KemInputSlot, KemInputSlotForms, KemOperation,
    KemStagePlanParams,
};
use crate::error::{KemError, KemRefusalDetail, KemUnconsumedInput};
use crate::port::{
    KemDecapsulateParams, KemDecapsulatePayload, KemEncapsulateParams, KemEncapsulatePayload,
    KemIdentityBinding, KemIssueParams, KemIssuePayload, KemPortCallFuture, KemPortInput,
    KemPortOutput, KemPortReturn, KemReissueParams, KemReissuePayload, KemSetupParams,
    KemSetupPayload,
};

use super::interface::{
    KemCallDeps, KemCallParams, KemCallPayload, KemInvocationEnvelope, KemPortMember,
};

impl std::fmt::Debug for KemCallDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let registered: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(KemIdentifier::name)
            .collect();
        f.debug_struct("KemCallDeps")
            .field("members", &registered)
            .finish()
    }
}

fn project_identity_binding_form(binding: &KemIdentityBinding) -> KemIdentityBindingForm {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => KemIdentityBindingForm::AssetDeployment {
            deployment_id_form: asset.deployment_id.form_descriptor(),
        },
        KemIdentityBinding::EntitlementToken(entitlement) => {
            KemIdentityBindingForm::EntitlementToken {
                deployment_id_form: entitlement.deployment_id.form_descriptor(),
                entitlement_id_form: entitlement.entitlement_id.form_descriptor(),
            }
        }
    }
}

impl KemInvocationEnvelope {
    /// Projects the cohesive [`KemOperation`] selected by this invocation envelope without consuming it.
    #[must_use]
    pub const fn operation(&self) -> KemOperation {
        match self {
            Self::Fresh(KemPortInput::Setup(_)) => KemOperation::Setup,
            Self::Fresh(KemPortInput::Issue(_)) => KemOperation::Issue,
            Self::Fresh(KemPortInput::Reissue(_)) => KemOperation::Reissue,
            Self::Fresh(KemPortInput::Encapsulate(_)) => KemOperation::Encapsulate,
            Self::Fresh(KemPortInput::Decapsulate(_)) => KemOperation::Decapsulate,
        }
    }

    /// Projects received [`KemInputSlotForms`] descriptors from `&KemPortInput` without decoding or consuming any wrapper.
    #[must_use]
    pub fn input_slot_forms(&self) -> KemInputSlotForms {
        match self {
            Self::Fresh(KemPortInput::Setup(_)) => KemInputSlotForms::Setup,
            Self::Fresh(KemPortInput::Issue(input)) => KemInputSlotForms::Issue {
                parameter_set_form: input.parameter_set.form_descriptor(),
                issuance_secret_form: input.issuance_secret.form_descriptor(),
                identity_binding: project_identity_binding_form(&input.identity_binding),
            },
            Self::Fresh(KemPortInput::Reissue(input)) => {
                let source_credential_form = input.source_credential.form_descriptor();
                KemInputSlotForms::Reissue {
                    parameter_set_form: input.parameter_set.form_descriptor(),
                    source_credential_form,
                    source_single_use_scope: source_credential_form
                        .identity_scope()
                        .to_single_use_scope(),
                    identity_binding: project_identity_binding_form(&input.identity_binding),
                }
            }
            Self::Fresh(KemPortInput::Encapsulate(input)) => KemInputSlotForms::Encapsulate {
                parameter_set_form: input.parameter_set.form_descriptor(),
                deployment_id_form: input.deployment_id.form_descriptor(),
            },
            Self::Fresh(KemPortInput::Decapsulate(input)) => KemInputSlotForms::Decapsulate {
                parameter_set_form: input.parameter_set.form_descriptor(),
                credential_form: input.credential.form_descriptor(),
                capsule_form: input.capsule.form_descriptor(),
                identity_binding: project_identity_binding_form(&input.identity_binding),
            },
        }
    }

    /// Consumes this envelope and extracts any move-only single-use input (`Issue` or `Reissue`) intact by move.
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<KemUnconsumedInput> {
        match self {
            Self::Fresh(KemPortInput::Issue(input)) => {
                Some(KemUnconsumedInput::IssuanceSecret(input.issuance_secret))
            }
            Self::Fresh(KemPortInput::Reissue(input)) => {
                Some(KemUnconsumedInput::Credential(input.source_credential))
            }
            Self::Fresh(
                KemPortInput::Setup(_)
                | KemPortInput::Encapsulate(_)
                | KemPortInput::Decapsulate(_),
            ) => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KemInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left == right,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KemInvocationEnvelope {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KemCallPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KemCallPayload {}

const fn classify_refusal_expected_slot(refusal: &KemCompositionRefusal) -> Option<KemInputSlot> {
    match refusal {
        KemCompositionRefusal::InvalidOperationDeliveryPurpose { .. }
        | KemCompositionRefusal::OperationInputSlotsDisagreement { .. }
        | KemCompositionRefusal::Declaration(_)
        | KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope { .. }
        | KemCompositionRefusal::SuiteKemConstructionMismatch { .. }
        | KemCompositionRefusal::CompatibilityStatementFormMismatch { .. }
        | KemCompositionRefusal::CollaboratorSetMismatch { .. }
        | KemCompositionRefusal::CollaboratorProfileMismatch { .. }
        | KemCompositionRefusal::UnsupportedSuiteKdf { .. }
        | KemCompositionRefusal::UnsupportedSidecarWrapSuite { .. }
        | KemCompositionRefusal::UnsupportedChainForms { .. }
        | KemCompositionRefusal::UnsupportedVerifierForm { .. }
        | KemCompositionRefusal::UnexpectedSingleUseInputForOperation { .. } => None,
        KemCompositionRefusal::ParameterSetSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::IssuanceSecretSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CredentialSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CapsuleSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::SourceSingleUseScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingCapabilityMismatch { slot, .. }
        | KemCompositionRefusal::EntitlementIdChainFormsMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputPayloadKindMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputScopeMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputSecretMaterialMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds { slot, .. } => Some(*slot),
    }
}

const KEM_CALL_SPAN_NAME: &str = "kem_port.call";

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(super) struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl TelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

pub(super) struct KemCallTelemetryContext {
    identifier: &'static str,
    operation: &'static str,
    envelope_operation: &'static str,
    identity_scope: &'static str,
    delivery_purpose: Option<&'static str>,
    run_key: String,
    idempotency_scope: &'static str,
    stage_id: String,
    issued_at_unix_millis: u64,
}

const fn refusal_expected_slot_name(error: &KemError) -> Option<&'static str> {
    match error.refusal_detail() {
        Some(KemRefusalDetail::ReceiptFormRefusal {
            expected_slot: Some(slot),
            ..
        }) => Some(slot.name()),
        Some(
            KemRefusalDetail::ReceiptFormRefusal {
                expected_slot: None,
                ..
            }
            | KemRefusalDetail::UnselectedIdentifier { .. }
            | KemRefusalDetail::ReplayedFailure { .. }
            | KemRefusalDetail::LiveLeaseConflict
            | KemRefusalDetail::KeyPayloadMismatch
            | KemRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => None,
    }
}

impl KemCallTelemetryContext {
    pub(super) fn from_call(params: &KemCallParams, payload: &KemCallPayload) -> Self {
        Self {
            identifier: params.identifier.name(),
            operation: params.plan_params.operation.name(),
            envelope_operation: payload.envelope.operation().name(),
            identity_scope: params.plan_params.identity_scope.name(),
            delivery_purpose: params
                .plan_params
                .delivery_purpose
                .map(DeliveryPurpose::name),
            run_key: encode_lowercase_hex(payload.idempotency_key.correlation_id()),
            idempotency_scope: payload.idempotency_key.scope_kind().name(),
            stage_id: encode_lowercase_hex(payload.idempotency_key.stage_identity_digest()),
            issued_at_unix_millis: payload.idempotency_key.issued_at_unix_millis(),
        }
    }

    pub(super) fn build_span(&self) -> tracing::Span {
        tracing::info_span!(
            KEM_CALL_SPAN_NAME,
            identifier = self.identifier,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            identity_scope = self.identity_scope,
            delivery_purpose = self.delivery_purpose,
            run_key = self.run_key.as_str(),
            idempotency_scope = self.idempotency_scope,
            stage_id = self.stage_id.as_str(),
            issued_at_unix_millis = self.issued_at_unix_millis,
        )
    }

    fn emit_ok_event(&self, duration_micros: u64, output: &KemPortOutput) {
        match output {
            KemPortOutput::Setup(out) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    identifier = self.identifier,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    identity_scope = self.identity_scope,
                    delivery_purpose = self.delivery_purpose,
                    run_key = self.run_key.as_str(),
                    idempotency_scope = self.idempotency_scope,
                    stage_id = self.stage_id.as_str(),
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    parameter_set_form = out.parameter_set.form_descriptor().name(),
                    issuance_secret_form = out.issuance_secret.form_descriptor().name(),
                    parameter_set_digest_form = out.parameter_set_digest.form_descriptor().name(),
                );
            }
            KemPortOutput::Issue(out) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    identifier = self.identifier,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    identity_scope = self.identity_scope,
                    delivery_purpose = self.delivery_purpose,
                    run_key = self.run_key.as_str(),
                    idempotency_scope = self.idempotency_scope,
                    stage_id = self.stage_id.as_str(),
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    retained_issuance_secret_form =
                        out.retained_issuance_secret.form_descriptor().name(),
                    issued_credential_form = out.issued_credential.form_descriptor().name(),
                    reissue_witness_form = out.reissue_witness.form_descriptor().name(),
                );
            }
            KemPortOutput::Reissue(out) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    identifier = self.identifier,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    identity_scope = self.identity_scope,
                    delivery_purpose = self.delivery_purpose,
                    run_key = self.run_key.as_str(),
                    idempotency_scope = self.idempotency_scope,
                    stage_id = self.stage_id.as_str(),
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    reissued_credential_form = out.reissued_credential.form_descriptor().name(),
                    reissue_witness_form = out.reissue_witness.form_descriptor().name(),
                );
            }
            KemPortOutput::Encapsulate(out) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    identifier = self.identifier,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    identity_scope = self.identity_scope,
                    delivery_purpose = self.delivery_purpose,
                    run_key = self.run_key.as_str(),
                    idempotency_scope = self.idempotency_scope,
                    stage_id = self.stage_id.as_str(),
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    capsule_form = out.capsule.form_descriptor().name(),
                    encapsulated_key_form = out.encapsulated_key.form_descriptor().name(),
                );
            }
            KemPortOutput::Decapsulate(out) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    identifier = self.identifier,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    identity_scope = self.identity_scope,
                    delivery_purpose = self.delivery_purpose,
                    run_key = self.run_key.as_str(),
                    idempotency_scope = self.idempotency_scope,
                    stage_id = self.stage_id.as_str(),
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    encapsulated_key_form = out.encapsulated_key.form_descriptor().name(),
                );
            }
        }
    }

    fn emit_err_event(&self, duration_micros: u64, error: &KemError) {
        let refusal_kind = error.refusal_detail().map(|detail| detail.kind().name());
        let expected_slot = refusal_expected_slot_name(error);
        let unconsumed_kind = error.unconsumed_single_use().map(|item| item.kind().name());
        tracing::warn!(
            outcome = "err",
            duration_micros = duration_micros,
            identifier = self.identifier,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            identity_scope = self.identity_scope,
            delivery_purpose = self.delivery_purpose,
            run_key = self.run_key.as_str(),
            idempotency_scope = self.idempotency_scope,
            stage_id = self.stage_id.as_str(),
            issued_at_unix_millis = self.issued_at_unix_millis,
            disposition = error.disposition().name(),
            cause_kind = error.cause_kind().name(),
            refusal_kind = refusal_kind,
            expected_slot = expected_slot,
            has_unconsumed_single_use = error.has_unconsumed_single_use(),
            unconsumed_single_use_kind = unconsumed_kind,
        );
    }

    pub(super) fn emit_outcome_event(&self, duration_micros: u64, outcome: &KemPortReturn) {
        match outcome {
            Ok(output) => self.emit_ok_event(duration_micros, output),
            Err(error) => self.emit_err_event(duration_micros, error),
        }
    }
}

fn dispatch_accepted_kem_operation<'a>(
    member: &'a KemPortMember,
    plan_params: KemStagePlanParams,
    payload: KemCallPayload,
) -> KemPortCallFuture<'a> {
    let KemCallPayload {
        idempotency_key,
        envelope,
    } = payload;
    match envelope {
        KemInvocationEnvelope::Fresh(KemPortInput::Setup(input)) => Box::pin(async move {
            member
                .setup(
                    KemSetupParams { plan_params },
                    KemSetupPayload {
                        idempotency_key,
                        input,
                    },
                )
                .await
                .map(KemPortOutput::Setup)
        }),
        KemInvocationEnvelope::Fresh(KemPortInput::Issue(input)) => Box::pin(async move {
            member
                .issue(
                    KemIssueParams { plan_params },
                    KemIssuePayload {
                        idempotency_key,
                        input,
                    },
                )
                .await
                .map(KemPortOutput::Issue)
        }),
        KemInvocationEnvelope::Fresh(KemPortInput::Reissue(input)) => Box::pin(async move {
            member
                .reissue(
                    KemReissueParams { plan_params },
                    KemReissuePayload {
                        idempotency_key,
                        input,
                    },
                )
                .await
                .map(KemPortOutput::Reissue)
        }),
        KemInvocationEnvelope::Fresh(KemPortInput::Encapsulate(input)) => Box::pin(async move {
            member
                .encapsulate(
                    KemEncapsulateParams { plan_params },
                    KemEncapsulatePayload {
                        idempotency_key,
                        input,
                    },
                )
                .await
                .map(KemPortOutput::Encapsulate)
        }),
        KemInvocationEnvelope::Fresh(KemPortInput::Decapsulate(input)) => Box::pin(async move {
            member
                .decapsulate(
                    KemDecapsulateParams { plan_params },
                    KemDecapsulatePayload {
                        idempotency_key,
                        input,
                    },
                )
                .await
                .map(KemPortOutput::Decapsulate)
        }),
    }
}

pub(super) fn execute_call_kem_inner<'a>(
    selected_member: Option<&'a KemPortMember>,
    params: KemCallParams,
    payload: KemCallPayload,
) -> KemPortCallFuture<'a> {
    let Some(member) = selected_member else {
        let unconsumed = payload.envelope.into_unconsumed_single_use();
        return Box::pin(std::future::ready(Err(
            KemError::from_unselected_identifier(params.identifier, unconsumed),
        )));
    };

    let declaration = match params.identifier.canonical_declaration() {
        Ok(decl) => decl,
        Err(_) => {
            let unconsumed = payload.envelope.into_unconsumed_single_use();
            return Box::pin(std::future::ready(Err(
                KemError::from_receipt_form_refusal(params.plan_params.operation, None, unconsumed),
            )));
        }
    };

    if let Err(refusal) = accept_kem_forms(
        &KemAcceptanceDeps {},
        KemAcceptanceParams {
            declaration,
            plan_params: params.plan_params,
            suite_expectations: None,
        },
        KemAcceptancePayload {
            input_forms: payload.envelope.input_slot_forms(),
            single_use_input_form: None,
        },
    ) {
        let expected_slot = classify_refusal_expected_slot(&refusal);
        let unconsumed = payload.envelope.into_unconsumed_single_use();
        return Box::pin(std::future::ready(Err(
            KemError::from_receipt_form_refusal(
                params.plan_params.operation,
                expected_slot,
                unconsumed,
            ),
        )));
    }

    dispatch_accepted_kem_operation(member, params.plan_params, payload)
}
