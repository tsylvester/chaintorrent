//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed `mock_accept_operator_escalation` function mock for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    EscalatedDurableJobState, EscalationCrashRepetition, EscalationOutputFieldInheritance,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationFinalityMode,
    OperatorEscalationMemberDeclaration, OperatorEscalationMemberDeclarationParamsOverrides,
    OperatorEscalationPlanParams, OperatorEscalationPlanParamsOverrides,
    OperatorEscalationReceiptFormDescriptor, build_operator_escalation_member_declaration,
    build_operator_escalation_plan_params,
};

use super::interface::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    EscalationUpstreamDescriptorBindings, OperatorEscalationAcceptanceDeps,
    OperatorEscalationAcceptanceParams, OperatorEscalationAcceptancePayload,
    OperatorEscalationAcceptanceReturn, OperatorEscalationAcceptedForms,
};

/// Unit overrides struct for [`build_operator_escalation_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptanceDepsOverrides;

/// Builds a valid [`OperatorEscalationAcceptanceDeps`].
#[must_use]
pub fn build_operator_escalation_acceptance_deps(
    _overrides: OperatorEscalationAcceptanceDepsOverrides,
) -> OperatorEscalationAcceptanceDeps {
    OperatorEscalationAcceptanceDeps
}

/// Optional field overrides for [`build_operator_escalation_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptanceParamsOverrides {
    /// Optional replacement [`OperatorEscalationMemberDeclaration`].
    pub declaration: Option<OperatorEscalationMemberDeclaration>,
    /// Optional replacement [`OperatorEscalationPlanParams`].
    pub plan_params: Option<OperatorEscalationPlanParams>,
    /// Optional replacement `stage_expected_finality` (`Resumable` by default).
    pub stage_expected_finality: Option<OperatorEscalationFinalityMode>,
    /// Optional replacement [`EscalationFinalityOrderContext`] (`StrictlyDownstream` by default).
    pub finality_order_context: Option<EscalationFinalityOrderContext>,
    /// Optional replacement [`EscalationStageRepetitionPolicy`] (`KeyDeduplicatedOnly` by default).
    pub repetition_policy: Option<EscalationStageRepetitionPolicy>,
}

/// Builds valid [`OperatorEscalationAcceptanceParams`] defaulting to canonical `Ipc` `Resumable` declaration, `(UnresolvableLease, HostOnly)` plan params, `StrictlyDownstream` ordering, and `KeyDeduplicatedOnly` repetition policy.
#[must_use]
pub fn build_operator_escalation_acceptance_params(
    overrides: OperatorEscalationAcceptanceParamsOverrides,
) -> OperatorEscalationAcceptanceParams {
    OperatorEscalationAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_operator_escalation_member_declaration(
                OperatorEscalationMemberDeclarationParamsOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides::default())
        }),
        stage_expected_finality: overrides
            .stage_expected_finality
            .unwrap_or(OperatorEscalationFinalityMode::Resumable),
        finality_order_context: overrides
            .finality_order_context
            .unwrap_or(EscalationFinalityOrderContext::StrictlyDownstream),
        repetition_policy: overrides
            .repetition_policy
            .unwrap_or(EscalationStageRepetitionPolicy::KeyDeduplicatedOnly),
    }
}

/// Optional field overrides for [`build_escalation_upstream_descriptor_bindings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationUpstreamDescriptorBindingsOverrides {
    /// Optional replacement `key_scope_kind` (`Some(StageExecution)` by default).
    pub key_scope_kind: Option<Option<IdempotencyScopeKind>>,
    /// Optional replacement `durable_job_state` (`Some(LapsedInFlightUnresolvable)` by default).
    pub durable_job_state: Option<Option<EscalatedDurableJobState>>,
    /// Optional replacement `custodied_secret_form` (`Some(WrappingKey { declared_byte_length: 32 })` by default).
    pub custodied_secret_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `custodied_single_use_form` (`Some(PublicUnscoped { SignedIntent, 128 })` by default).
    pub custodied_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `content_commitment_root_form` (`Some(PlaintextPublic { FieldFrame })` by default).
    pub content_commitment_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement `caip2_namespace` (`None` by default for `HostOnly` compatibility).
    pub caip2_namespace: Option<Option<Caip2ChainNamespace>>,
    /// Optional replacement `principal_form` (`None` by default for `HostOnly` compatibility).
    pub principal_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement `entitlement_form` (`None` by default for `HostOnly` compatibility).
    pub entitlement_form: Option<Option<EntitlementIdFormDescriptor>>,
    /// Optional replacement `handshake_key_commitment_form` (`None` by default for `HostOnly` compatibility).
    pub handshake_key_commitment_form: Option<Option<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement `credential_form` (`None` by default for `HostOnly` compatibility).
    pub credential_form: Option<Option<CredentialForm>>,
    /// Optional replacement `signed_intent_form` (`None` by default for `HostOnly` compatibility).
    pub signed_intent_form: Option<Option<SignedIntentFormDescriptor>>,
    /// Optional replacement `claim_voucher_form` (`None` by default for `HostOnly` compatibility).
    pub claim_voucher_form: Option<Option<ClaimVoucherFormDescriptor>>,
}

/// Builds valid [`EscalationUpstreamDescriptorBindings`] defaulting to `UnresolvableLease` diagnostic and custody descriptors with `HostOnly`-compatible `None` protocol anchors.
#[must_use]
pub fn build_escalation_upstream_descriptor_bindings(
    overrides: EscalationUpstreamDescriptorBindingsOverrides,
) -> EscalationUpstreamDescriptorBindings {
    EscalationUpstreamDescriptorBindings {
        key_scope_kind: overrides
            .key_scope_kind
            .unwrap_or(Some(IdempotencyScopeKind::StageExecution)),
        durable_job_state: overrides
            .durable_job_state
            .unwrap_or(Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)),
        custodied_secret_form: overrides.custodied_secret_form.unwrap_or(Some(
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        )),
        custodied_single_use_form: overrides.custodied_single_use_form.unwrap_or(Some(
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 128,
            },
        )),
        content_commitment_root_form: overrides.content_commitment_root_form.unwrap_or(Some(
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        )),
        caip2_namespace: overrides.caip2_namespace.unwrap_or(None),
        principal_form: overrides.principal_form.unwrap_or(None),
        entitlement_form: overrides.entitlement_form.unwrap_or(None),
        handshake_key_commitment_form: overrides.handshake_key_commitment_form.unwrap_or(None),
        credential_form: overrides.credential_form.unwrap_or(None),
        signed_intent_form: overrides.signed_intent_form.unwrap_or(None),
        claim_voucher_form: overrides.claim_voucher_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_operator_escalation_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptancePayloadOverrides {
    /// Optional replacement `incident_alert_form` (`HostProcessUnresolvableLease` by default).
    pub incident_alert_form: Option<OperatorEscalationAlertFormDescriptor>,
    /// Optional replacement `upstream_descriptors` (`Some(build_escalation_upstream_descriptor_bindings)` by default).
    pub upstream_descriptors: Option<Option<EscalationUpstreamDescriptorBindings>>,
}

/// Builds a valid [`OperatorEscalationAcceptancePayload`] defaulting to `HostProcessUnresolvableLease` and valid upstream descriptor bindings.
#[must_use]
pub fn build_operator_escalation_acceptance_payload(
    overrides: OperatorEscalationAcceptancePayloadOverrides,
) -> OperatorEscalationAcceptancePayload {
    OperatorEscalationAcceptancePayload {
        incident_alert_form: overrides
            .incident_alert_form
            .unwrap_or(OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease),
        upstream_descriptors: overrides.upstream_descriptors.unwrap_or_else(|| {
            Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_operator_escalation_accepted_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptedFormsOverrides {
    /// Optional replacement `accepted_alert_form` (`HostProcessUnresolvableLease` by default).
    pub accepted_alert_form: Option<OperatorEscalationAlertFormDescriptor>,
    /// Optional replacement `emitted_receipt_form` (`from_alert_form(accepted_alert_form)` by default).
    pub emitted_receipt_form: Option<OperatorEscalationReceiptFormDescriptor>,
    /// Optional replacement `finality_mode` (`Resumable` by default).
    pub finality_mode: Option<OperatorEscalationFinalityMode>,
    /// Optional replacement `crash_repetition` (`KeyDeduplicated` by default).
    pub crash_repetition: Option<EscalationCrashRepetition>,
    /// Optional replacement `inherited_output_fields` (`emitted_receipt_form.inherited_field_bindings()` by default).
    pub inherited_output_fields: Option<&'static [EscalationOutputFieldInheritance]>,
}

/// Builds valid [`OperatorEscalationAcceptedForms`] consistent with `accepted_alert_form` (`HostProcessUnresolvableLease` by default).
#[must_use]
pub fn build_operator_escalation_accepted_forms(
    overrides: OperatorEscalationAcceptedFormsOverrides,
) -> OperatorEscalationAcceptedForms {
    let accepted_alert_form = overrides
        .accepted_alert_form
        .unwrap_or(OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease);
    let emitted_receipt_form = overrides.emitted_receipt_form.unwrap_or_else(|| {
        OperatorEscalationReceiptFormDescriptor::from_alert_form(accepted_alert_form)
    });
    OperatorEscalationAcceptedForms {
        accepted_alert_form,
        emitted_receipt_form,
        finality_mode: overrides
            .finality_mode
            .unwrap_or(OperatorEscalationFinalityMode::Resumable),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(EscalationCrashRepetition::KeyDeduplicated),
        inherited_output_fields: overrides
            .inherited_output_fields
            .unwrap_or_else(|| emitted_receipt_form.inherited_field_bindings()),
    }
}

/// Production-typed function mock matching [`super::OperatorEscalationAcceptanceFn`] and returning built [`OperatorEscalationAcceptedForms`] defaults.
pub fn mock_accept_operator_escalation(
    _deps: &OperatorEscalationAcceptanceDeps,
    _params: OperatorEscalationAcceptanceParams,
    _payload: OperatorEscalationAcceptancePayload,
) -> OperatorEscalationAcceptanceReturn {
    Ok(build_operator_escalation_accepted_forms(
        OperatorEscalationAcceptedFormsOverrides::default(),
    ))
}
