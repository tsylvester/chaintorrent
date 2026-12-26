//! `KemCallDeps` identifier-only `Debug`, `KemInvocationEnvelope` operation/slot projections and single-use move extraction, refusal-slot classification, member-dispatch routing, and `test-support` equality implementations for [`super`].

use crate::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, KemCompositionRefusal,
    accept_kem_forms,
};
use crate::declaration::{
    KemIdentifier, KemIdentityBindingForm, KemInputSlot, KemInputSlotForms, KemOperation,
    KemStagePlanParams,
};
use crate::error::{KemError, KemUnconsumedInput};
use crate::port::{
    KemDecapsulateParams, KemDecapsulatePayload, KemEncapsulateParams, KemEncapsulatePayload,
    KemIdentityBinding, KemIssueParams, KemIssuePayload, KemPortCallFuture, KemPortInput,
    KemPortOutput, KemReissueParams, KemReissuePayload, KemSetupParams, KemSetupPayload,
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
