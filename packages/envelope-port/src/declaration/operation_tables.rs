//! Static four-operation slot, cross-slot relation, and output-inheritance tables for recipient bearer delivery and `Q17g` pairwise device pairing.

use super::interface::{
    EnvelopeCrossSlotRelation, EnvelopeInputSlot, EnvelopeOperation,
    EnvelopeOperationSlotDeclaration, EnvelopeOutputSlot, EnvelopeOutputSlotInheritance,
};

const RECIPIENT_GENERATE_KEYS_INHERITANCES: [EnvelopeOutputSlotInheritance; 3] = [
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::GeneratedPublicKey,
        inherited_from_inputs: &[EnvelopeInputSlot::CompatibilitySuite],
    },
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::GeneratedSecretKey,
        inherited_from_inputs: &[EnvelopeInputSlot::CompatibilitySuite],
    },
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::RegistrationPop,
        inherited_from_inputs: &[
            EnvelopeInputSlot::CompatibilitySuite,
            EnvelopeInputSlot::RecipientPrincipal,
            EnvelopeInputSlot::SignerKeyCommitment,
        ],
    },
];

const RECIPIENT_VERIFY_POP_INHERITANCES: [EnvelopeOutputSlotInheritance; 1] =
    [EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::VerifiedPopBinding,
        inherited_from_inputs: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::RecipientPrincipal,
            EnvelopeInputSlot::SignerKeyCommitment,
        ],
    }];

const RECIPIENT_WRAP_INHERITANCES: [EnvelopeOutputSlotInheritance; 2] = [
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::WrappedEnvelope,
        inherited_from_inputs: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::ParameterSetDigest,
            EnvelopeInputSlot::CredentialPayload,
        ],
    },
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::WrapCoinsCommitScope,
        inherited_from_inputs: &[EnvelopeInputSlot::WrapCoins],
    },
];

const RECIPIENT_UNWRAP_INHERITANCES: [EnvelopeOutputSlotInheritance; 1] =
    [EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::DecryptedCredential,
        inherited_from_inputs: &[EnvelopeInputSlot::WrappedEnvelope],
    }];

pub(super) const RECIPIENT_OPERATION_DECLARATIONS: [EnvelopeOperationSlotDeclaration; 4] = [
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::GenerateKeys,
        input_slots: &[
            EnvelopeInputSlot::KeyGenerationSeed,
            EnvelopeInputSlot::CompatibilitySuite,
            EnvelopeInputSlot::RecipientPrincipal,
            EnvelopeInputSlot::SignerKeyCommitment,
        ],
        single_use_input_slots: &[],
        output_slots: &[
            EnvelopeOutputSlot::GeneratedPublicKey,
            EnvelopeOutputSlot::GeneratedSecretKey,
            EnvelopeOutputSlot::RegistrationPop,
        ],
        cross_slot_relations: &[EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake],
        output_inheritances: &RECIPIENT_GENERATE_KEYS_INHERITANCES,
    },
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::VerifyPop,
        input_slots: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::PopStatement,
            EnvelopeInputSlot::CompatibilitySuite,
            EnvelopeInputSlot::RecipientPrincipal,
            EnvelopeInputSlot::SignerKeyCommitment,
        ],
        single_use_input_slots: &[],
        output_slots: &[EnvelopeOutputSlot::VerifiedPopBinding],
        cross_slot_relations: &[
            EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments,
            EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
        ],
        output_inheritances: &RECIPIENT_VERIFY_POP_INHERITANCES,
    },
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::Wrap,
        input_slots: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::ParameterSetDigest,
            EnvelopeInputSlot::CredentialPayload,
            EnvelopeInputSlot::WrapCoins,
        ],
        single_use_input_slots: &[EnvelopeInputSlot::WrapCoins],
        output_slots: &[
            EnvelopeOutputSlot::WrappedEnvelope,
            EnvelopeOutputSlot::WrapCoinsCommitScope,
        ],
        cross_slot_relations: &[
            EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
            EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
        ],
        output_inheritances: &RECIPIENT_WRAP_INHERITANCES,
    },
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::Unwrap,
        input_slots: &[
            EnvelopeInputSlot::RecipientSecretKey,
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::ParameterSetDigest,
            EnvelopeInputSlot::WrappedEnvelope,
        ],
        single_use_input_slots: &[],
        output_slots: &[EnvelopeOutputSlot::DecryptedCredential],
        cross_slot_relations: &[
            EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm,
        ],
        output_inheritances: &RECIPIENT_UNWRAP_INHERITANCES,
    },
];

const PAIRWISE_GENERATE_KEYS_INHERITANCES: [EnvelopeOutputSlotInheritance; 2] = [
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::GeneratedPublicKey,
        inherited_from_inputs: &[EnvelopeInputSlot::ReaderPqAnchor],
    },
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::GeneratedSecretKey,
        inherited_from_inputs: &[EnvelopeInputSlot::ReaderPqAnchor],
    },
];

const PAIRWISE_VERIFY_POP_INHERITANCES: [EnvelopeOutputSlotInheritance; 1] =
    [EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::VerifiedPopBinding,
        inherited_from_inputs: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::ReaderPqAnchor,
        ],
    }];

const PAIRWISE_WRAP_INHERITANCES: [EnvelopeOutputSlotInheritance; 2] = [
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::WrappedEnvelope,
        inherited_from_inputs: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::RootPqAnchor,
            EnvelopeInputSlot::ReaderPqAnchor,
        ],
    },
    EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::WrapCoinsCommitScope,
        inherited_from_inputs: &[EnvelopeInputSlot::WrapCoins],
    },
];

const PAIRWISE_UNWRAP_INHERITANCES: [EnvelopeOutputSlotInheritance; 1] =
    [EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::SyncedEnvelopeSecrets,
        inherited_from_inputs: &[EnvelopeInputSlot::WrappedEnvelope],
    }];

pub(super) const PAIRWISE_OPERATION_DECLARATIONS: [EnvelopeOperationSlotDeclaration; 4] = [
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::GenerateKeys,
        input_slots: &[
            EnvelopeInputSlot::KeyGenerationSeed,
            EnvelopeInputSlot::ReaderPqAnchor,
        ],
        single_use_input_slots: &[],
        output_slots: &[
            EnvelopeOutputSlot::GeneratedPublicKey,
            EnvelopeOutputSlot::GeneratedSecretKey,
        ],
        cross_slot_relations: &[EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87],
        output_inheritances: &PAIRWISE_GENERATE_KEYS_INHERITANCES,
    },
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::VerifyPop,
        input_slots: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::PopStatement,
            EnvelopeInputSlot::ReaderPqAnchor,
        ],
        single_use_input_slots: &[],
        output_slots: &[EnvelopeOutputSlot::VerifiedPopBinding],
        cross_slot_relations: &[
            EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments,
            EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
        ],
        output_inheritances: &PAIRWISE_VERIFY_POP_INHERITANCES,
    },
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::Wrap,
        input_slots: &[
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::RootPqAnchor,
            EnvelopeInputSlot::ReaderPqAnchor,
            EnvelopeInputSlot::PairwiseSecretsPayload,
            EnvelopeInputSlot::WrapCoins,
        ],
        single_use_input_slots: &[EnvelopeInputSlot::WrapCoins],
        output_slots: &[
            EnvelopeOutputSlot::WrappedEnvelope,
            EnvelopeOutputSlot::WrapCoinsCommitScope,
        ],
        cross_slot_relations: &[
            EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
            EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial,
            EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode,
        ],
        output_inheritances: &PAIRWISE_WRAP_INHERITANCES,
    },
    EnvelopeOperationSlotDeclaration {
        operation: EnvelopeOperation::Unwrap,
        input_slots: &[
            EnvelopeInputSlot::RecipientSecretKey,
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeInputSlot::RootPqAnchor,
            EnvelopeInputSlot::ReaderPqAnchor,
            EnvelopeInputSlot::WrappedEnvelope,
        ],
        single_use_input_slots: &[],
        output_slots: &[EnvelopeOutputSlot::SyncedEnvelopeSecrets],
        cross_slot_relations: &[
            EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
            EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
            EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm,
        ],
        output_inheritances: &PAIRWISE_UNWRAP_INHERITANCES,
    },
];
