//! Stage plan-parameter, input-slot form-descriptor, and output-projection evaluation helpers for [`super::accept_envelope`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_TAG_BYTES, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, PopStatementFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeInputSlot, EnvelopeMemberDeclaration, EnvelopeOperation,
    PairwiseHpkeKemId,
};

use super::interface::{EnvelopeCompositionRefusal, InternalAcceptanceCheckReturn};

pub(super) const fn pairwise_envelope_form(
    hpke_kem_id: PairwiseHpkeKemId,
) -> EnvelopeProductFormDescriptor {
    match hpke_kem_id {
        PairwiseHpkeKemId::PureMlKem1024 => {
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        }
        PairwiseHpkeKemId::HybridMlKem1024P384 => {
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
        }
    }
}

pub(super) fn validate_recipient_chain_and_signer(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    chain_forms: SuiteChainFormsIdentifier,
    signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !declaration.admitted_chain_forms().contains(&chain_forms) {
        return Err(EnvelopeCompositionRefusal::DisallowedChainForms {
            member: declaration.identifier(),
            operation,
            attempted_chain_forms: chain_forms,
        });
    }
    match chain_forms {
        SuiteChainFormsIdentifier::Evm => Ok(()),
        SuiteChainFormsIdentifier::ChainPq => match signer_commitment_form {
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake => Ok(()),
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            | HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => Err(
                EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain {
                    member: declaration.identifier(),
                    operation,
                    relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                    chain_forms,
                    attempted_signer_form: signer_commitment_form,
                },
            ),
        },
    }
}

pub(super) fn validate_pairwise_kem_id(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    hpke_kem_id: PairwiseHpkeKemId,
) -> InternalAcceptanceCheckReturn {
    if declaration.pairwise_hpke_kem_id() != Some(hpke_kem_id) {
        return Err(
            EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
                member: declaration.identifier(),
                operation,
                declared_kem_id: declaration.pairwise_hpke_kem_id(),
                attempted_kem_id: hpke_kem_id,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_recipient_credential_algebra(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    credential_form: CredentialForm,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .accepted_credential_forms()
        .contains(&credential_form)
        || !declaration
            .envelope_algebra()
            .admits_credential_form(credential_form)
    {
        return Err(EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
            member: declaration.identifier(),
            operation,
            relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
            member_algebra: declaration.envelope_algebra(),
            attempted_credential_form: credential_form,
        });
    }
    Ok(())
}

pub(super) fn validate_wrap_commit_mode(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    wrap_coins_scope: SingleUseScope,
    commit_mode: SingleUseCommitMode,
) -> InternalAcceptanceCheckReturn {
    let scope_disallows_grant = match commit_mode {
        SingleUseCommitMode::HolderAssistedGrantEmission => {
            !wrap_coins_scope.admits_holder_assisted_grant()
        }
        SingleUseCommitMode::DurableStoreCustody | SingleUseCommitMode::OutputEmission => false,
    };
    if !declaration
        .accepted_wrap_commit_modes()
        .contains(&commit_mode)
        || scope_disallows_grant
    {
        return Err(EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
            member: declaration.identifier(),
            operation,
            relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
            wrap_coins_scope,
            attempted_commit_mode: commit_mode,
        });
    }
    Ok(())
}

pub(super) fn validate_key_generation_seed(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    seed_form: SecretFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let attempted_material_kind = seed_form.material_kind();
    if !declaration
        .accepted_seed_material_kinds()
        .contains(&attempted_material_kind)
    {
        return Err(EnvelopeCompositionRefusal::DisallowedSeedMaterialKind {
            member: declaration.identifier(),
            operation,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            attempted_material_kind,
        });
    }
    let attempted_bytes = seed_form.declared_byte_length();
    let min_bytes = declaration.min_seed_bytes();
    let max_bytes = declaration.max_seed_bytes();
    if attempted_bytes < min_bytes || attempted_bytes > max_bytes {
        return Err(EnvelopeCompositionRefusal::SeedByteLengthOutOfBounds {
            member: declaration.identifier(),
            operation,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            min_bytes,
            max_bytes,
            attempted_bytes,
        });
    }
    Ok(())
}

pub(super) fn validate_secret_key_form(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    actual_form: EnvelopeSecretKeyFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let expected_form = declaration.secret_key_form();
    if actual_form != expected_form {
        return Err(EnvelopeCompositionRefusal::SecretKeyFormDisagreement {
            member: declaration.identifier(),
            operation,
            slot: EnvelopeInputSlot::RecipientSecretKey,
            relation: EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

pub(super) fn validate_public_key_form(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    actual_form: EnvelopePublicKeyFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let expected_form = declaration.public_key_form();
    if actual_form != expected_form {
        return Err(EnvelopeCompositionRefusal::PublicKeyFormDisagreement {
            member: declaration.identifier(),
            operation,
            slot: EnvelopeInputSlot::RecipientPublicKey,
            relation: EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

pub(super) fn validate_pop_statement_form(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    actual_form: PopStatementFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let expected_form = declaration.pop_statement_form();
    if actual_form != expected_form {
        return Err(EnvelopeCompositionRefusal::PopStatementFormDisagreement {
            member: declaration.identifier(),
            operation,
            slot: EnvelopeInputSlot::PopStatement,
            relation: EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

pub(super) fn validate_principal_form(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    chain_forms: SuiteChainFormsIdentifier,
    actual_form: PrincipalIdFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let expected_form = chain_forms.principal_form();
    if actual_form != expected_form {
        return Err(EnvelopeCompositionRefusal::PrincipalFormDisagreement {
            member: declaration.identifier(),
            operation,
            slot: EnvelopeInputSlot::RecipientPrincipal,
            relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
            chain_forms,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

pub(super) fn validate_signer_commitment_form(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    expected_form: HandshakeKeyCommitmentFormDescriptor,
    actual_form: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if actual_form != expected_form {
        return Err(
            EnvelopeCompositionRefusal::SignerKeyCommitmentFormDisagreement {
                member: declaration.identifier(),
                operation,
                slot: EnvelopeInputSlot::SignerKeyCommitment,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                expected_form,
                actual_form,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_pairwise_pq_anchor(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    slot: EnvelopeInputSlot,
    anchor_form: PqKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    match anchor_form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => Ok(()),
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            Err(EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor {
                member: declaration.identifier(),
                operation,
                slot,
                relation: EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
                actual_form: anchor_form,
            })
        }
    }
}

pub(super) fn validate_pairwise_secrets_payload(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    pairwise_secrets_form: SecretFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let attempted_material_kind = pairwise_secrets_form.material_kind();
    if Some(attempted_material_kind) != declaration.pairwise_synced_secret_material_kind() {
        return Err(
            EnvelopeCompositionRefusal::DisallowedPairwiseSecretsMaterialKind {
                member: declaration.identifier(),
                operation,
                slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                relation:
                    EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
                expected_material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                attempted_material_kind,
            },
        );
    }
    let attempted_bytes = pairwise_secrets_form.declared_byte_length();
    let min_bytes = declaration.min_pairwise_plaintext_secrets_bytes();
    let max_bytes = declaration.max_pairwise_plaintext_secrets_bytes();
    let wrapped_bytes_in_bounds = match attempted_bytes.checked_add(AES_256_GCM_TAG_BYTES) {
        Some(wrapped_bytes) => (MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
            ..=MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES)
            .contains(&wrapped_bytes),
        None => false,
    };
    if attempted_bytes < min_bytes || attempted_bytes > max_bytes || !wrapped_bytes_in_bounds {
        return Err(
            EnvelopeCompositionRefusal::PairwiseSecretsByteLengthOutOfBounds {
                member: declaration.identifier(),
                operation,
                slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                relation:
                    EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
                min_bytes,
                max_bytes,
                attempted_bytes,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_wrap_coins_form(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    expected_envelope_form: EnvelopeProductFormDescriptor,
    actual_form: WrapCoinsFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let expected_form = WrapCoinsFormDescriptor::from_envelope_form(expected_envelope_form);
    if actual_form != expected_form
        || !declaration
            .accepted_wrap_coins_forms()
            .contains(&actual_form)
    {
        return Err(EnvelopeCompositionRefusal::WrapCoinsFormDisagreement {
            member: declaration.identifier(),
            operation,
            slot: EnvelopeInputSlot::WrapCoins,
            relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

pub(super) fn validate_wrapped_envelope_form(
    declaration: &EnvelopeMemberDeclaration,
    operation: EnvelopeOperation,
    expected_form: EnvelopeProductFormDescriptor,
    actual_form: EnvelopeProductFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if actual_form != expected_form || !declaration.accepted_envelope_forms().contains(&actual_form)
    {
        return Err(
            EnvelopeCompositionRefusal::WrappedEnvelopeFormDisagreement {
                member: declaration.identifier(),
                operation,
                slot: EnvelopeInputSlot::WrappedEnvelope,
                relation: EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm,
                expected_form,
                actual_form,
            },
        );
    }
    Ok(())
}
