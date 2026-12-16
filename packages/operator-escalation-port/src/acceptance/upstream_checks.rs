//! Upstream DAG descriptor compatibility checks (idempotency scope, durable job state, secret-free custody bounds, concrete Merkle roots, and protocol-profile anchor / replay-witness checks) for [`super::accept_operator_escalation`].

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{MerkleRootForm, PlaintextRootDisclosureMode};

use crate::declaration::{EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor};

use super::interface::{
    EscalationUpstreamDescriptorBindings, InternalAcceptanceCheckReturn,
    OperatorEscalationCompositionRefusal,
};

const fn has_any_protocol_anchor(bindings: &EscalationUpstreamDescriptorBindings) -> bool {
    bindings.caip2_namespace.is_some()
        || bindings.principal_form.is_some()
        || bindings.entitlement_form.is_some()
        || bindings.handshake_key_commitment_form.is_some()
        || bindings.credential_form.is_some()
        || bindings.signed_intent_form.is_some()
        || bindings.claim_voucher_form.is_some()
}

fn validate_protocol_profile_bindings(
    profile: EscalationProtocolProfile,
    alert_form: OperatorEscalationAlertFormDescriptor,
    bindings: &EscalationUpstreamDescriptorBindings,
) -> InternalAcceptanceCheckReturn {
    let expected_namespace = match profile.expected_caip2_namespace() {
        Some(namespace) => namespace,
        None => {
            return Err(
                OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile {
                    alert_form,
                },
            );
        }
    };
    let expected_principal_form = match profile.expected_principal_form() {
        Some(principal_form) => principal_form,
        None => {
            return Err(
                OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile {
                    alert_form,
                },
            );
        }
    };
    let expected_entitlement_form = match profile.expected_entitlement_form() {
        Some(entitlement_form) => entitlement_form,
        None => {
            return Err(
                OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile {
                    alert_form,
                },
            );
        }
    };

    if let Some(actual_namespace) = bindings.caip2_namespace
        && actual_namespace != expected_namespace
    {
        return Err(
            OperatorEscalationCompositionRefusal::ChainNamespaceProfileMismatch {
                profile,
                expected_namespace,
                actual_namespace,
            },
        );
    }
    if let Some(actual_form) = bindings.principal_form
        && actual_form != expected_principal_form
    {
        return Err(
            OperatorEscalationCompositionRefusal::PrincipalFormProfileMismatch {
                profile,
                expected_form: expected_principal_form,
                actual_form,
            },
        );
    }
    if let Some(actual_form) = bindings.entitlement_form
        && actual_form != expected_entitlement_form
    {
        return Err(
            OperatorEscalationCompositionRefusal::EntitlementFormProfileMismatch {
                profile,
                expected_form: expected_entitlement_form,
                actual_form,
            },
        );
    }
    if let Some(handshake_form) = bindings.handshake_key_commitment_form {
        match handshake_form {
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            | HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => {}
        }
    }
    if let Some(credential_form) = bindings.credential_form {
        match credential_form {
            CredentialForm::C12MpCat5Asset
            | CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBls12_381Entitlement
            | CredentialForm::BonehBoyenBn254Asset
            | CredentialForm::BonehBoyenBn254Entitlement
            | CredentialForm::AlternativeDDualEntitlement
            | CredentialForm::C12MpCat3Asset => {}
        }
    }

    match (bindings.signed_intent_form, bindings.claim_voucher_form) {
        (Some(intent_form), Some(voucher_form)) => Err(
            OperatorEscalationCompositionRefusal::ConflictingReplayWitnessForms {
                intent_form,
                voucher_form,
            },
        ),
        (Some(intent_form), None) => {
            if intent_form.caip2_namespace() != expected_namespace {
                return Err(
                    OperatorEscalationCompositionRefusal::SignedIntentFormProfileMismatch {
                        profile,
                        expected_namespace,
                        intent_form,
                    },
                );
            }
            Ok(())
        }
        (None, Some(voucher_form)) => {
            if voucher_form.principal_form() != expected_principal_form {
                return Err(
                    OperatorEscalationCompositionRefusal::ClaimVoucherFormProfileMismatch {
                        profile,
                        expected_principal_form,
                        voucher_form,
                    },
                );
            }
            Ok(())
        }
        (None, None) => Ok(()),
    }
}

pub(super) fn validate_upstream_descriptors(
    alert_form: OperatorEscalationAlertFormDescriptor,
    bindings: EscalationUpstreamDescriptorBindings,
) -> InternalAcceptanceCheckReturn {
    let incident_kind = alert_form.incident_kind();
    if let Some(scope_kind) = bindings.key_scope_kind
        && !incident_kind.admits_idempotency_scope(scope_kind)
    {
        return Err(
            OperatorEscalationCompositionRefusal::IncompatibleIdempotencyScope {
                incident_kind,
                scope_kind,
            },
        );
    }
    if let Some(durable_job_state) = bindings.durable_job_state
        && !durable_job_state.is_admitted_for_incident(incident_kind)
    {
        return Err(
            OperatorEscalationCompositionRefusal::IncompatibleDurableJobState {
                incident_kind,
                durable_job_state,
            },
        );
    }
    if let Some(secret_form) = bindings.custodied_secret_form {
        match secret_form.custody_class() {
            SecretCustodyClass::MemoryOnly => {
                return Err(
                    OperatorEscalationCompositionRefusal::MemoryOnlyCustodySecretForbidden {
                        material_kind: secret_form.material_kind(),
                    },
                );
            }
            SecretCustodyClass::CustodyProtected => {
                let declared_byte_length = secret_form.declared_byte_length();
                if !(MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH)
                    .contains(&declared_byte_length)
                {
                    return Err(
                        OperatorEscalationCompositionRefusal::CustodiedSecretLengthOutOfBounds {
                            declared_byte_length,
                            min_bytes: MIN_SECRET_BYTE_LENGTH,
                            max_bytes: MAX_SECRET_BYTE_LENGTH,
                        },
                    );
                }
            }
        }
    }
    if let Some(single_use_form) = bindings.custodied_single_use_form {
        match single_use_form.custody_class() {
            Some(SecretCustodyClass::MemoryOnly) => {
                return Err(
                    OperatorEscalationCompositionRefusal::MemoryOnlySingleUseCustodyForbidden {
                        single_use_form,
                    },
                );
            }
            Some(SecretCustodyClass::CustodyProtected) | None => {
                let declared_byte_length = single_use_form.declared_byte_length();
                if !(MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH)
                    .contains(&declared_byte_length)
                {
                    return Err(
                        OperatorEscalationCompositionRefusal::CustodiedSingleUseLengthOutOfBounds {
                            declared_byte_length,
                            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                        },
                    );
                }
            }
        }
    }
    if let Some(root_form) = bindings.content_commitment_root_form {
        match root_form {
            MerkleRootForm::PlaintextAbsent { .. } => {
                return Err(
                    OperatorEscalationCompositionRefusal::AbsentPlaintextMerkleRootUnsupported {
                        root_form,
                    },
                );
            }
            MerkleRootForm::PlaintextPublic { .. }
            | MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. } => match root_form.disclosure_mode() {
                Some(PlaintextRootDisclosureMode::Absent) => {
                    return Err(
                        OperatorEscalationCompositionRefusal::AbsentPlaintextMerkleRootUnsupported {
                            root_form,
                        },
                    );
                }
                Some(PlaintextRootDisclosureMode::Public)
                | Some(PlaintextRootDisclosureMode::Keyed)
                | None => {}
            },
        }
    }

    let profile = alert_form.protocol_profile();
    match profile {
        EscalationProtocolProfile::HostOnly => {
            if has_any_protocol_anchor(&bindings) {
                return Err(
                    OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile {
                        alert_form,
                    },
                );
            }
            Ok(())
        }
        EscalationProtocolProfile::BaseEvm | EscalationProtocolProfile::ChainPq => {
            validate_protocol_profile_bindings(profile, alert_form, &bindings)
        }
    }
}
