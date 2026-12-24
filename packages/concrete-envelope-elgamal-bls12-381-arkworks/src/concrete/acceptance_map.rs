//! Exhaustive pre-decode `EnvelopeCompositionRefusal` mapping, inner `hashing-port` declaration compatibility verification, and `EnvelopeError` assembly helpers for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use envelope_port::acceptance::EnvelopeCompositionRefusal;
use envelope_port::declaration::{
    EnvelopeInputForms, EnvelopeInputSlot, EnvelopeOperation, MAX_KEY_GENERATION_SEED_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES,
};
use envelope_port::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeSlotFormMismatch, EnvelopeUnconsumedSingleUseInputs,
    EnvelopeWrapCoinsSlotForm,
};
use hashing_port::declaration::HashingMemberDeclaration;

use crate::declaration::{
    ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES, ElgamalBls12_381HashingSelection,
};
use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::interface::{
    ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG, ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES,
    ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES,
};

pub(super) fn is_hashing_member_compatible(
    expected: &ElgamalBls12_381HashingSelection,
    actual: &HashingMemberDeclaration,
) -> bool {
    actual.identifier() == expected.identifier()
        && actual.security_tier() == expected.security_tier()
        && actual
            .accepted_customization_modes()
            .contains(&expected.customization_mode())
        && actual
            .accepted_byte_input_roles()
            .contains(&expected.byte_input_role())
        && actual.max_public_input_bytes() >= ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES
        && actual.max_secret_input_bytes() >= ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES
        && actual.max_domain_tag_bytes() >= ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG.len()
        && actual.max_secret_xof_output_bytes() >= ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES
}

const fn secret_form_from_kind_and_len(
    kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

const fn seed_form_from_input_forms(
    input_forms: EnvelopeInputForms,
    fallback_kind: SecretMaterialKind,
    fallback_len: usize,
) -> SecretFormDescriptor {
    match input_forms {
        EnvelopeInputForms::RecipientGenerateKeys(forms) => forms.key_generation_seed_form,
        EnvelopeInputForms::PairwiseGenerateKeys(forms) => forms.key_generation_seed_form,
        EnvelopeInputForms::RecipientVerifyPop(_)
        | EnvelopeInputForms::PairwiseVerifyPop(_)
        | EnvelopeInputForms::RecipientWrap(_)
        | EnvelopeInputForms::PairwiseWrap(_)
        | EnvelopeInputForms::RecipientUnwrap(_)
        | EnvelopeInputForms::PairwiseUnwrap(_) => {
            secret_form_from_kind_and_len(fallback_kind, fallback_len)
        }
    }
}

const fn pairwise_secrets_form_from_input_forms(
    input_forms: EnvelopeInputForms,
    fallback_kind: SecretMaterialKind,
    fallback_len: usize,
) -> SecretFormDescriptor {
    match input_forms {
        EnvelopeInputForms::PairwiseWrap(forms) => forms.pairwise_secrets_form,
        EnvelopeInputForms::RecipientGenerateKeys(_)
        | EnvelopeInputForms::PairwiseGenerateKeys(_)
        | EnvelopeInputForms::RecipientVerifyPop(_)
        | EnvelopeInputForms::PairwiseVerifyPop(_)
        | EnvelopeInputForms::RecipientWrap(_)
        | EnvelopeInputForms::RecipientUnwrap(_)
        | EnvelopeInputForms::PairwiseUnwrap(_) => {
            secret_form_from_kind_and_len(fallback_kind, fallback_len)
        }
    }
}

pub(super) const fn map_composition_refusal(
    refusal: EnvelopeCompositionRefusal,
    input_forms: EnvelopeInputForms,
) -> EnvelopeReceiptRefusalReason {
    match refusal {
        EnvelopeCompositionRefusal::ChannelRoleMismatch {
            member,
            declared_role,
            attempted_role,
        } => EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
            member,
            expected_role: declared_role,
            received_role: attempted_role,
        },
        EnvelopeCompositionRefusal::StageBundleDisagreement {
            member,
            plan_role,
            plan_operation,
            input_role,
            input_operation,
        } => {
            if plan_operation.wire_code() != input_operation.wire_code() {
                EnvelopeReceiptRefusalReason::OperationMismatch {
                    expected_operation: plan_operation,
                    received_operation: input_operation,
                }
            } else {
                EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                    member,
                    expected_role: plan_role,
                    received_role: input_role,
                }
            }
        }
        EnvelopeCompositionRefusal::DisallowedChainForms {
            member,
            operation: _,
            attempted_chain_forms,
        } => EnvelopeReceiptRefusalReason::DisallowedChainForms {
            member,
            chain_forms: attempted_chain_forms,
        },
        EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain {
            member,
            operation: _,
            relation: _,
            chain_forms,
            attempted_signer_form,
        } => EnvelopeReceiptRefusalReason::ClassicalSignerCommitmentOnPostQuantumChain {
            member,
            chain_forms,
            signer_commitment_form: attempted_signer_form,
        },
        EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement {
            member,
            operation: _,
            declared_kem_id: _,
            attempted_kem_id,
        } => EnvelopeReceiptRefusalReason::DisallowedPairwiseKemId {
            member,
            hpke_kem_id: attempted_kem_id,
        },
        EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
            member,
            operation: _,
            relation: _,
            member_algebra: _,
            attempted_credential_form,
        } => EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
            member,
            credential_form: attempted_credential_form,
        },
        EnvelopeCompositionRefusal::DisallowedWrapCommitMode {
            member,
            operation: _,
            relation: _,
            wrap_coins_scope,
            attempted_commit_mode,
        } => EnvelopeReceiptRefusalReason::DisallowedWrapCommitMode {
            member,
            commit_mode: attempted_commit_mode,
            wrap_coins_scope,
        },
        EnvelopeCompositionRefusal::DisallowedSeedMaterialKind {
            member: _,
            operation: _,
            slot: _,
            attempted_material_kind,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::KeyGenerationSeed(seed_form_from_input_forms(
                input_forms,
                attempted_material_kind,
                MIN_KEY_GENERATION_SEED_BYTES,
            )),
            violated_relation: None,
        },
        EnvelopeCompositionRefusal::SeedByteLengthOutOfBounds {
            member: _,
            operation: _,
            slot: _,
            min_bytes: _,
            max_bytes: _,
            attempted_bytes,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::KeyGenerationSeed(seed_form_from_input_forms(
                input_forms,
                SecretMaterialKind::DerivedKeyMaterial,
                attempted_bytes,
            )),
            violated_relation: None,
        },
        EnvelopeCompositionRefusal::PrincipalFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            chain_forms: _,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::RecipientPrincipal(actual_form),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::SignerKeyCommitmentFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::SignerKeyCommitment(actual_form),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::SecretKeyFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::RecipientSecretKey(actual_form),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::PublicKeyFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::RecipientPublicKey(actual_form),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::PopStatementFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::PopStatement(actual_form),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor {
            member: _,
            operation: _,
            slot,
            relation,
            actual_form,
        } => {
            let mismatch = match slot {
                EnvelopeInputSlot::RootPqAnchor => {
                    EnvelopeSlotFormMismatch::RootPqAnchor(actual_form)
                }
                EnvelopeInputSlot::ReaderPqAnchor
                | EnvelopeInputSlot::KeyGenerationSeed
                | EnvelopeInputSlot::CompatibilitySuite
                | EnvelopeInputSlot::RecipientPrincipal
                | EnvelopeInputSlot::SignerKeyCommitment
                | EnvelopeInputSlot::RecipientPublicKey
                | EnvelopeInputSlot::RecipientSecretKey
                | EnvelopeInputSlot::PopStatement
                | EnvelopeInputSlot::ParameterSetDigest
                | EnvelopeInputSlot::CredentialPayload
                | EnvelopeInputSlot::PairwiseSecretsPayload
                | EnvelopeInputSlot::WrapCoins
                | EnvelopeInputSlot::WrappedEnvelope => {
                    EnvelopeSlotFormMismatch::ReaderPqAnchor(actual_form)
                }
            };
            EnvelopeReceiptRefusalReason::SlotFormMismatch {
                mismatch,
                violated_relation: Some(relation),
            }
        }
        EnvelopeCompositionRefusal::CredentialPayloadFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::CredentialPayload(actual_form),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::DisallowedPairwiseSecretsMaterialKind {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_material_kind: _,
            attempted_material_kind,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::PairwiseSecretsPayload(
                pairwise_secrets_form_from_input_forms(
                    input_forms,
                    attempted_material_kind,
                    MAX_KEY_GENERATION_SEED_BYTES,
                ),
            ),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::PairwiseSecretsByteLengthOutOfBounds {
            member: _,
            operation: _,
            slot: _,
            relation,
            min_bytes: _,
            max_bytes: _,
            attempted_bytes,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::PairwiseSecretsPayload(
                pairwise_secrets_form_from_input_forms(
                    input_forms,
                    SecretMaterialKind::RecipientEnvelopeSecret,
                    attempted_bytes,
                ),
            ),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::WrapCoinsFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::WrapCoins(EnvelopeWrapCoinsSlotForm::WrapCoins(
                actual_form,
            )),
            violated_relation: Some(relation),
        },
        EnvelopeCompositionRefusal::WrappedEnvelopeFormDisagreement {
            member: _,
            operation: _,
            slot: _,
            relation,
            expected_form: _,
            actual_form,
        } => EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::WrappedEnvelope(actual_form),
            violated_relation: Some(relation),
        },
    }
}

pub(super) fn receipt_form_refusal_error(
    reason: EnvelopeReceiptRefusalReason,
    unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
) -> Box<EnvelopeError> {
    Box::new(EnvelopeError::new(
        EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason },
            unconsumed_single_use_inputs,
        },
    ))
}

pub(super) fn member_cause_error(
    operation: EnvelopeOperation,
    cause: ElgamalBls12_381ArkworksErrorCause,
    unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
) -> Box<EnvelopeError> {
    Box::new(
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation,
            cause,
            unconsumed_single_use_inputs,
        })
        .into_envelope_error(),
    )
}

pub(super) fn member_refusal_error(
    operation: EnvelopeOperation,
    detail: ElgamalBls12_381RefusalDetail,
    unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
) -> Box<EnvelopeError> {
    member_cause_error(
        operation,
        ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(detail),
        unconsumed_single_use_inputs,
    )
}
