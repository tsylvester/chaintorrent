//! Reusable `test-support` builders for [`super`] operation slot-inheritance, slot-declaration, and validated [`EnvelopeMemberDeclaration`] types.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::interface::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeCrossSlotRelation,
    EnvelopeDeclaredEffect, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeMemberDeclaration,
    EnvelopeMemberDeclarationConstructorParams, EnvelopeOperation,
    EnvelopeOperationSlotDeclaration, EnvelopeOutputSlot, EnvelopeOutputSlotInheritance,
    PairwiseHpkeKemId,
};

const DEFAULT_INHERITED_INPUT_SLOTS: &[EnvelopeInputSlot] = &[EnvelopeInputSlot::WrappedEnvelope];
const DEFAULT_UNWRAP_INPUT_SLOTS: &[EnvelopeInputSlot] = &[
    EnvelopeInputSlot::RecipientSecretKey,
    EnvelopeInputSlot::RecipientPublicKey,
    EnvelopeInputSlot::ParameterSetDigest,
    EnvelopeInputSlot::WrappedEnvelope,
];
const DEFAULT_EMPTY_INPUT_SLOTS: &[EnvelopeInputSlot] = &[];
const DEFAULT_UNWRAP_OUTPUT_SLOTS: &[EnvelopeOutputSlot] =
    &[EnvelopeOutputSlot::DecryptedCredential];
const DEFAULT_UNWRAP_RELATIONS: &[EnvelopeCrossSlotRelation] = &[
    EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra,
    EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra,
    EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm,
];
const DEFAULT_UNWRAP_INHERITANCES: &[EnvelopeOutputSlotInheritance] =
    &[EnvelopeOutputSlotInheritance {
        output_slot: EnvelopeOutputSlot::DecryptedCredential,
        inherited_from_inputs: DEFAULT_INHERITED_INPUT_SLOTS,
    }];

/// Optional field overrides for [`build_envelope_output_slot_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeOutputSlotInheritanceOverrides {
    /// Optional replacement [`EnvelopeOutputSlot`].
    pub output_slot: Option<EnvelopeOutputSlot>,
    /// Optional replacement static [`EnvelopeInputSlot`] provenance slice.
    pub inherited_from_inputs: Option<&'static [EnvelopeInputSlot]>,
}

/// Builds a valid [`EnvelopeOutputSlotInheritance`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_envelope_output_slot_inheritance(
    overrides: EnvelopeOutputSlotInheritanceOverrides,
) -> EnvelopeOutputSlotInheritance {
    EnvelopeOutputSlotInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(EnvelopeOutputSlot::DecryptedCredential),
        inherited_from_inputs: overrides
            .inherited_from_inputs
            .unwrap_or(DEFAULT_INHERITED_INPUT_SLOTS),
    }
}

/// Optional field overrides for [`build_envelope_operation_slot_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeOperationSlotDeclarationOverrides {
    /// Optional replacement [`EnvelopeOperation`].
    pub operation: Option<EnvelopeOperation>,
    /// Optional replacement input-slot slice.
    pub input_slots: Option<&'static [EnvelopeInputSlot]>,
    /// Optional replacement single-use input-slot slice.
    pub single_use_input_slots: Option<&'static [EnvelopeInputSlot]>,
    /// Optional replacement output-slot slice.
    pub output_slots: Option<&'static [EnvelopeOutputSlot]>,
    /// Optional replacement cross-slot relation slice.
    pub cross_slot_relations: Option<&'static [EnvelopeCrossSlotRelation]>,
    /// Optional replacement output-inheritance slice.
    pub output_inheritances: Option<&'static [EnvelopeOutputSlotInheritance]>,
}

/// Builds a valid [`EnvelopeOperationSlotDeclaration`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_envelope_operation_slot_declaration(
    overrides: EnvelopeOperationSlotDeclarationOverrides,
) -> EnvelopeOperationSlotDeclaration {
    EnvelopeOperationSlotDeclaration {
        operation: overrides.operation.unwrap_or(EnvelopeOperation::Unwrap),
        input_slots: overrides.input_slots.unwrap_or(DEFAULT_UNWRAP_INPUT_SLOTS),
        single_use_input_slots: overrides
            .single_use_input_slots
            .unwrap_or(DEFAULT_EMPTY_INPUT_SLOTS),
        output_slots: overrides
            .output_slots
            .unwrap_or(DEFAULT_UNWRAP_OUTPUT_SLOTS),
        cross_slot_relations: overrides
            .cross_slot_relations
            .unwrap_or(DEFAULT_UNWRAP_RELATIONS),
        output_inheritances: overrides
            .output_inheritances
            .unwrap_or(DEFAULT_UNWRAP_INHERITANCES),
    }
}

/// Optional field overrides for [`build_envelope_member_declaration_constructor_params`] and [`build_envelope_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`EnvelopeIdentifier`] (defaults to [`EnvelopeIdentifier::MlweCat5`]).
    pub identifier: Option<EnvelopeIdentifier>,
    /// Optional replacement [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement [`EnvelopeChannelRole`].
    pub channel_role: Option<EnvelopeChannelRole>,
    /// Optional replacement `Option<AlgebraicCapabilityChoice>`.
    pub capability_choice: Option<Option<AlgebraicCapabilityChoice>>,
    /// Optional replacement `Option<SuiteEnvelopeConstructionIdentifier>`.
    pub suite_envelope_construction: Option<Option<SuiteEnvelopeConstructionIdentifier>>,
    /// Optional replacement `Option<CompatibilityStatementFormDescriptor>`.
    pub compatibility_statement_form: Option<Option<CompatibilityStatementFormDescriptor>>,
    /// Optional replacement `Option<PairwiseHpkeKemId>`.
    pub pairwise_hpke_kem_id: Option<Option<PairwiseHpkeKemId>>,
    /// Optional replacement `Option<DidKeyAgreementSuiteIdentifier>`.
    pub did_key_agreement_suite: Option<Option<DidKeyAgreementSuiteIdentifier>>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`EnvelopeSecretKeyFormDescriptor`].
    pub secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement [`SecretMaterialKind`].
    pub secret_key_material_kind: Option<SecretMaterialKind>,
    /// Optional replacement [`SecretCustodyClass`].
    pub secret_key_custody_class: Option<SecretCustodyClass>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement key-generation seed [`SecretMaterialKind`] set.
    pub accepted_seed_material_kinds: Option<BTreeSet<SecretMaterialKind>>,
    /// Optional replacement `min_seed_bytes`.
    pub min_seed_bytes: Option<usize>,
    /// Optional replacement `max_seed_bytes`.
    pub max_seed_bytes: Option<usize>,
    /// Optional replacement accepted [`CredentialForm`] set.
    pub accepted_credential_forms: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement accepted [`EnvelopeProductFormDescriptor`] set.
    pub accepted_envelope_forms: Option<BTreeSet<EnvelopeProductFormDescriptor>>,
    /// Optional replacement accepted [`WrapCoinsFormDescriptor`] set.
    pub accepted_wrap_coins_forms: Option<BTreeSet<WrapCoinsFormDescriptor>>,
    /// Optional replacement accepted [`SingleUseCommitMode`] set.
    pub accepted_wrap_commit_modes: Option<BTreeSet<SingleUseCommitMode>>,
    /// Optional replacement `Option<SecretMaterialKind>` for pairwise synced secrets.
    pub pairwise_synced_secret_material_kind: Option<Option<SecretMaterialKind>>,
    /// Optional replacement `min_pairwise_plaintext_secrets_bytes`.
    pub min_pairwise_plaintext_secrets_bytes: Option<usize>,
    /// Optional replacement `max_pairwise_plaintext_secrets_bytes`.
    pub max_pairwise_plaintext_secrets_bytes: Option<usize>,
    /// Optional replacement admitted [`SuiteChainFormsIdentifier`] set.
    pub admitted_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement admitted [`SuiteKdfIdentifier`] set.
    pub admitted_suite_kdfs: Option<BTreeSet<SuiteKdfIdentifier>>,
    /// Optional replacement admitted [`SuiteHashToScalarIdentifier`] set.
    pub admitted_hash_to_scalars: Option<BTreeSet<SuiteHashToScalarIdentifier>>,
    /// Optional replacement [`EnvelopeOperationSlotDeclaration`] vector.
    pub operation_declarations: Option<Vec<EnvelopeOperationSlotDeclaration>>,
    /// Optional replacement [`EnvelopeDeclaredEffect`].
    pub declared_effect: Option<EnvelopeDeclaredEffect>,
    /// Optional replacement [`EnvelopeCrashRepetitionPolicy`].
    pub crash_repetition_policy: Option<EnvelopeCrashRepetitionPolicy>,
    /// Optional replacement `can_raise_post_admission_refusal`.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds a valid [`EnvelopeMemberDeclarationConstructorParams`] instance aligned to `overrides.identifier` (defaulting to [`EnvelopeIdentifier::MlweCat5`]).
#[must_use]
pub fn build_envelope_member_declaration_constructor_params(
    overrides: EnvelopeMemberDeclarationConstructorParamsOverrides,
) -> EnvelopeMemberDeclarationConstructorParams {
    let identifier = overrides.identifier.unwrap_or(EnvelopeIdentifier::MlweCat5);
    let base = identifier.declaration_params();
    EnvelopeMemberDeclarationConstructorParams {
        identifier,
        envelope_algebra: overrides.envelope_algebra.unwrap_or(base.envelope_algebra),
        channel_role: overrides.channel_role.unwrap_or(base.channel_role),
        capability_choice: overrides
            .capability_choice
            .unwrap_or(base.capability_choice),
        suite_envelope_construction: overrides
            .suite_envelope_construction
            .unwrap_or(base.suite_envelope_construction),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(base.compatibility_statement_form),
        pairwise_hpke_kem_id: overrides
            .pairwise_hpke_kem_id
            .unwrap_or(base.pairwise_hpke_kem_id),
        did_key_agreement_suite: overrides
            .did_key_agreement_suite
            .unwrap_or(base.did_key_agreement_suite),
        public_key_form: overrides.public_key_form.unwrap_or(base.public_key_form),
        secret_key_form: overrides.secret_key_form.unwrap_or(base.secret_key_form),
        secret_key_material_kind: overrides
            .secret_key_material_kind
            .unwrap_or(base.secret_key_material_kind),
        secret_key_custody_class: overrides
            .secret_key_custody_class
            .unwrap_or(base.secret_key_custody_class),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(base.pop_statement_form),
        accepted_seed_material_kinds: overrides
            .accepted_seed_material_kinds
            .unwrap_or(base.accepted_seed_material_kinds),
        min_seed_bytes: overrides.min_seed_bytes.unwrap_or(base.min_seed_bytes),
        max_seed_bytes: overrides.max_seed_bytes.unwrap_or(base.max_seed_bytes),
        accepted_credential_forms: overrides
            .accepted_credential_forms
            .unwrap_or(base.accepted_credential_forms),
        accepted_envelope_forms: overrides
            .accepted_envelope_forms
            .unwrap_or(base.accepted_envelope_forms),
        accepted_wrap_coins_forms: overrides
            .accepted_wrap_coins_forms
            .unwrap_or(base.accepted_wrap_coins_forms),
        accepted_wrap_commit_modes: overrides
            .accepted_wrap_commit_modes
            .unwrap_or(base.accepted_wrap_commit_modes),
        pairwise_synced_secret_material_kind: overrides
            .pairwise_synced_secret_material_kind
            .unwrap_or(base.pairwise_synced_secret_material_kind),
        min_pairwise_plaintext_secrets_bytes: overrides
            .min_pairwise_plaintext_secrets_bytes
            .unwrap_or(base.min_pairwise_plaintext_secrets_bytes),
        max_pairwise_plaintext_secrets_bytes: overrides
            .max_pairwise_plaintext_secrets_bytes
            .unwrap_or(base.max_pairwise_plaintext_secrets_bytes),
        admitted_chain_forms: overrides
            .admitted_chain_forms
            .unwrap_or(base.admitted_chain_forms),
        admitted_suite_kdfs: overrides
            .admitted_suite_kdfs
            .unwrap_or(base.admitted_suite_kdfs),
        admitted_hash_to_scalars: overrides
            .admitted_hash_to_scalars
            .unwrap_or(base.admitted_hash_to_scalars),
        operation_declarations: overrides
            .operation_declarations
            .unwrap_or(base.operation_declarations),
        declared_effect: overrides.declared_effect.unwrap_or(base.declared_effect),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(base.crash_repetition_policy),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(base.can_raise_post_admission_refusal),
    }
}

/// Builds a validated [`EnvelopeMemberDeclaration`] instance from [`build_envelope_member_declaration_constructor_params`].
#[must_use]
pub fn build_envelope_member_declaration(
    overrides: EnvelopeMemberDeclarationConstructorParamsOverrides,
) -> EnvelopeMemberDeclaration {
    EnvelopeMemberDeclaration::try_new(build_envelope_member_declaration_constructor_params(
        overrides,
    ))
    .expect(
        "built EnvelopeMemberDeclarationConstructorParams satisfy member declaration invariants",
    )
}
