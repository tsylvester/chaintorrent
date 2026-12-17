//! Private slot-form, companion protocol-binding, and DAG key-provenance validation helpers for [`super::accept_signature_forms`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
    signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    MAX_DECLARED_COMPONENT_EXCLUSIONS, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMemberDeclaration, SignatureOperationKind, SignatureStagePlanParams,
};

use super::interface::{
    InternalAcceptanceCheckReturn, InternalAcceptedSlotMessageReturn, SignatureCompositionRefusal,
    SignatureKeyProvenance, SignatureProtocolFormBinding, SignatureSignInputForms,
    SignatureSigningCustodyForm, SignatureVerifyInputForms,
};

pub(super) fn validate_sign_slot_forms(
    declaration: &SignatureMemberDeclaration,
    layer_role: SignatureLayerRole,
    sign_forms: SignatureSignInputForms,
) -> InternalAcceptedSlotMessageReturn {
    let expected_scheme = declaration.scheme_id();
    let expected_isolation = declaration.key_usage_isolation();
    let actual_scheme = sign_forms.signing_key_form.scheme_id();
    let actual_isolation = sign_forms.signing_key_form.usage_isolation();
    if actual_scheme != expected_scheme || actual_isolation != expected_isolation {
        return Err(
            SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch {
                expected_scheme,
                actual_scheme,
                expected_isolation,
                actual_isolation,
            },
        );
    }

    let expected_kind = layer_role.required_secret_material_kind();
    let actual_kind = sign_forms.signing_key_form.material_kind();
    if actual_kind != expected_kind {
        return Err(
            SignatureCompositionRefusal::SigningKeyMaterialKindMismatch {
                layer_role,
                expected_kind,
                actual_kind,
            },
        );
    }

    if !declaration
        .accepted_signing_key_forms()
        .contains(&sign_forms.signing_key_form)
    {
        return Err(SignatureCompositionRefusal::UnacceptedSigningKeyForm {
            member_identifier: declaration.member_identifier(),
            form_descriptor: sign_forms.signing_key_form,
        });
    }

    match sign_forms.signing_custody_form {
        SignatureSigningCustodyForm::SingleUse { single_use_form } => {
            if single_use_form.scope() != SingleUseScope::Unscoped {
                return Err(SignatureCompositionRefusal::InvalidSingleUseSigningScope {
                    actual_scope: single_use_form.scope(),
                });
            }
            if single_use_form.payload_kind() != SingleUsePayloadKind::Secret {
                return Err(
                    SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind {
                        actual_kind: single_use_form.payload_kind(),
                    },
                );
            }
        }
        SignatureSigningCustodyForm::Persistent { .. } => {}
    }

    if let Some(secret_form) = sign_forms.signing_custody_form.secret_form()
        && secret_form.custody_class() == SecretCustodyClass::MemoryOnly
    {
        return Err(
            SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden {
                custody_class: SecretCustodyClass::MemoryOnly,
            },
        );
    }

    let expected_custody = match sign_forms.signing_custody_form {
        SignatureSigningCustodyForm::Persistent { .. } => {
            SignatureSigningCustodyForm::for_persistent_key(sign_forms.signing_key_form)
        }
        SignatureSigningCustodyForm::SingleUse { .. } => {
            SignatureSigningCustodyForm::for_single_use_key(sign_forms.signing_key_form)
        }
    };
    if sign_forms.signing_custody_form != expected_custody {
        return Err(
            SignatureCompositionRefusal::SigningCustodyDescriptorMismatch {
                signing_key_form: sign_forms.signing_key_form,
                actual_custody_form: sign_forms.signing_custody_form,
            },
        );
    }

    Ok(sign_forms.message_form)
}

pub(super) fn validate_verify_slot_forms(
    declaration: &SignatureMemberDeclaration,
    verify_forms: SignatureVerifyInputForms,
) -> InternalAcceptedSlotMessageReturn {
    let expected_scheme = declaration.scheme_id();
    let expected_isolation = declaration.key_usage_isolation();
    if !declaration
        .accepted_verifying_key_forms()
        .contains(&verify_forms.verifying_key_form)
        || verify_forms.verifying_key_form.scheme_id() != expected_scheme
        || verify_forms.verifying_key_form.usage_isolation() != expected_isolation
    {
        return Err(SignatureCompositionRefusal::UnacceptedVerifyingKeyForm {
            member_identifier: declaration.member_identifier(),
            expected_scheme,
            form_descriptor: verify_forms.verifying_key_form,
        });
    }

    let form_bounds = verify_forms.signature_form.signature_byte_bounds();
    let expected_bounds = signature_byte_bounds_for_scheme(expected_scheme);
    let bounds_match = form_bounds.min_bytes() == expected_bounds.min_bytes
        && form_bounds.max_bytes() == expected_bounds.max_bytes;
    if !declaration
        .accepted_signature_forms()
        .contains(&verify_forms.signature_form)
        || verify_forms.signature_form.scheme_id() != verify_forms.verifying_key_form.scheme_id()
        || verify_forms.signature_form.usage_isolation()
            != verify_forms.verifying_key_form.usage_isolation()
        || !bounds_match
    {
        return Err(
            SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
                member_identifier: declaration.member_identifier(),
                expected_scheme,
                expected_isolation,
                form_descriptor: verify_forms.signature_form,
            },
        );
    }

    Ok(verify_forms.message_form)
}

pub(super) fn is_protocol_binding_compatible(
    layer_role: SignatureLayerRole,
    scheme_id: SignatureSchemeId,
    binding: SignatureProtocolFormBinding,
) -> bool {
    match binding {
        SignatureProtocolFormBinding::HandshakeCommitment(form) => match form {
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => {
                layer_role == SignatureLayerRole::HandshakeAndContent
                    && form.admits_scheme(scheme_id)
            }
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => {
                let layer_ok = match layer_role {
                    SignatureLayerRole::ClaimVoucherAttestation
                    | SignatureLayerRole::BaseChainAccountAndIntent
                    | SignatureLayerRole::ChainPqContractSigner
                    | SignatureLayerRole::UpstreamIngestAttestation => true,
                    SignatureLayerRole::HandshakeAndContent
                    | SignatureLayerRole::DidRfc9964Profile
                    | SignatureLayerRole::ChainPqNativeIntent
                    | SignatureLayerRole::PqAnchorRotationAndMigration => false,
                };
                layer_ok && form.admits_scheme(scheme_id)
            }
        },
        SignatureProtocolFormBinding::PqAnchorCommitment(form) => match form {
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
            | PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
                layer_role == SignatureLayerRole::PqAnchorRotationAndMigration
                    && scheme_id.has_pq_rotation_and_migration_authority()
            }
        },
        SignatureProtocolFormBinding::DidAnchor(form) => {
            let scheme_ok = match scheme_id {
                SignatureSchemeId::MlDsa87 | SignatureSchemeId::MlDsa65 => true,
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            };
            layer_role == SignatureLayerRole::DidRfc9964Profile
                && form.verification_method_encoding().is_some()
                && scheme_ok
        }
        SignatureProtocolFormBinding::SignedIntent(form) => match form {
            SignedIntentFormDescriptor::EvmEip712 => {
                layer_role == SignatureLayerRole::BaseChainAccountAndIntent
                    && form.caip2_namespace() == Caip2ChainNamespace::Eip155
                    && form.principal_form() == PrincipalIdFormDescriptor::EvmBytes20
            }
            SignedIntentFormDescriptor::PqNativeMlDsa87 => {
                layer_role == SignatureLayerRole::ChainPqNativeIntent
                    && form.caip2_namespace() == Caip2ChainNamespace::ChainPq
                    && form.principal_form() == PrincipalIdFormDescriptor::ProtocolBytes64
                    && scheme_id.has_pq_rotation_and_migration_authority()
            }
        },
        SignatureProtocolFormBinding::ClaimVoucher(form) => {
            if layer_role != SignatureLayerRole::ClaimVoucherAttestation {
                return false;
            }
            match form {
                ClaimVoucherFormDescriptor::BaseDualSigned => {
                    form.principal_form() == PrincipalIdFormDescriptor::EvmBytes20
                }
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                    form.principal_form() == PrincipalIdFormDescriptor::ProtocolBytes64
                        && scheme_id.has_pq_rotation_and_migration_authority()
                }
            }
        }
        SignatureProtocolFormBinding::PrincipalWidth(principal_form) => match principal_form {
            PrincipalIdFormDescriptor::EvmBytes20 => match layer_role {
                SignatureLayerRole::BaseChainAccountAndIntent
                | SignatureLayerRole::ClaimVoucherAttestation => true,
                SignatureLayerRole::HandshakeAndContent
                | SignatureLayerRole::DidRfc9964Profile
                | SignatureLayerRole::ChainPqNativeIntent
                | SignatureLayerRole::ChainPqContractSigner
                | SignatureLayerRole::PqAnchorRotationAndMigration
                | SignatureLayerRole::UpstreamIngestAttestation => false,
            },
            PrincipalIdFormDescriptor::ProtocolBytes64 => match layer_role {
                SignatureLayerRole::BaseChainAccountAndIntent => false,
                SignatureLayerRole::HandshakeAndContent
                | SignatureLayerRole::DidRfc9964Profile
                | SignatureLayerRole::ClaimVoucherAttestation
                | SignatureLayerRole::ChainPqNativeIntent
                | SignatureLayerRole::ChainPqContractSigner
                | SignatureLayerRole::PqAnchorRotationAndMigration
                | SignatureLayerRole::UpstreamIngestAttestation => true,
            },
        },
    }
}

pub(super) fn validate_key_provenance(
    declaration: &SignatureMemberDeclaration,
    plan_params: &SignatureStagePlanParams,
    provenance: &SignatureKeyProvenance,
) -> InternalAcceptanceCheckReturn {
    const ZERO_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] = [0_u8; BYTES64_IDENTIFIER_BYTES];

    let has_zero_composite = match provenance.composite_components {
        Some(components) => {
            components.mldsa_component_commitment == ZERO_COMMITMENT
                || components.p384_component_commitment == ZERO_COMMITMENT
        }
        None => false,
    };
    if provenance.active_key_commitment == ZERO_COMMITMENT
        || provenance.signature_signer_commitment == Some(ZERO_COMMITMENT)
        || has_zero_composite
        || provenance
            .peer_standalone_key_commitments
            .contains(&ZERO_COMMITMENT)
        || provenance
            .peer_composite_component_commitments
            .contains(&ZERO_COMMITMENT)
    {
        return Err(SignatureCompositionRefusal::ZeroProvenanceCommitment);
    }

    if provenance.peer_standalone_key_commitments.len() > MAX_DECLARED_COMPONENT_EXCLUSIONS {
        return Err(SignatureCompositionRefusal::TooManyProvenanceCommitments {
            actual_count: provenance.peer_standalone_key_commitments.len(),
            max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
        });
    }
    if provenance.peer_composite_component_commitments.len() > MAX_DECLARED_COMPONENT_EXCLUSIONS {
        return Err(SignatureCompositionRefusal::TooManyProvenanceCommitments {
            actual_count: provenance.peer_composite_component_commitments.len(),
            max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
        });
    }

    let operation = plan_params.operation();
    let signer_mismatch = match operation {
        SignatureOperationKind::Sign => provenance.signature_signer_commitment.is_some(),
        SignatureOperationKind::Verify => match provenance.signature_signer_commitment {
            Some(signer_commitment) => signer_commitment != provenance.active_key_commitment,
            None => false,
        },
    };
    if signer_mismatch {
        return Err(SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { operation });
    }

    let scheme_id = declaration.scheme_id();
    let isolation = declaration.key_usage_isolation();
    match isolation {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => {
            if provenance.composite_components.is_some() {
                return Err(
                    SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance {
                        scheme_id,
                    },
                );
            }
            if plan_params
                .contains_disallowed_component_commitment(&provenance.active_key_commitment)
                || provenance
                    .peer_composite_component_commitments
                    .contains(&provenance.active_key_commitment)
            {
                return Err(
                    SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                        scheme_id,
                        isolation,
                    },
                );
            }
        }
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
            let Some(components) = provenance.composite_components else {
                return Err(
                    SignatureCompositionRefusal::MissingCompositeComponentProvenance { scheme_id },
                );
            };
            if components.mldsa_component_commitment == components.p384_component_commitment
                || components.mldsa_component_commitment == provenance.active_key_commitment
                || components.p384_component_commitment == provenance.active_key_commitment
            {
                return Err(
                    SignatureCompositionRefusal::DuplicateCompositeComponentProvenance {
                        scheme_id,
                    },
                );
            }
            let candidates = [
                provenance.active_key_commitment,
                components.mldsa_component_commitment,
                components.p384_component_commitment,
            ];
            let disallowed = plan_params.disallowed_component_commitments();
            if candidates.iter().any(|commitment| {
                disallowed.contains(commitment)
                    || provenance
                        .peer_standalone_key_commitments
                        .contains(commitment)
                    || provenance
                        .peer_composite_component_commitments
                        .contains(commitment)
            }) {
                return Err(
                    SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                        scheme_id,
                        isolation,
                    },
                );
            }
        }
    }

    Ok(())
}
