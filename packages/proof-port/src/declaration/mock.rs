//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super`] soundness profile, slot expectation, constraint, stage plan, and input-form types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, EnvelopeSecretKeyFormDescriptor,
    MAX_MLWE_WRAP_COINS_ENCODED_BYTES, WrapCoinsFormDescriptor,
};

use super::interface::{
    CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS, DeliveryProofCollaboratorRole,
    DeliveryProofCrossSlotRelation, DeliveryProofInheritedProperty, DeliveryProofInputSlot,
    DeliveryProofOperationKind, Lnp22QromSoundnessProfile, Lnp22QromSoundnessProfileParams,
};
use super::interface_declarations::{
    DeliveryProofAuthorSecretSlotExpectation, DeliveryProofCollaboratorExpectation,
    DeliveryProofCrossSlotConstraint, DeliveryProofInputFormSet, DeliveryProofIntervalSlotForms,
    DeliveryProofOutputInheritance, DeliveryProofStagePlanParams,
    DeliveryProofWitnessSlotExpectation, DeliveryProofWrapCoinsSlotExpectation,
};

/// Optional field overrides for [`build_lnp22_qrom_soundness_profile_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lnp22QromSoundnessProfileParamsOverrides {
    /// Optional replacement `c_bar` norm-relaxation constant.
    pub norm_relaxation_c_bar: Option<u8>,
    /// Optional replacement `alpha` binary-decomposition slack constant.
    pub norm_slack_alpha: Option<u8>,
    /// Optional replacement QROM Fiat-Shamir round count.
    pub fiat_shamir_rounds: Option<u8>,
    /// Optional replacement QROM challenge digest bit width.
    pub challenge_digest_bits: Option<u16>,
    /// Optional replacement outer parallel repetition count.
    pub outer_parallel_repetitions: Option<u8>,
}

/// Builds a [`Lnp22QromSoundnessProfileParams`] defaulting to [`CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS`].
#[must_use]
pub fn build_lnp22_qrom_soundness_profile_params(
    overrides: Lnp22QromSoundnessProfileParamsOverrides,
) -> Lnp22QromSoundnessProfileParams {
    let base = CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS;
    Lnp22QromSoundnessProfileParams {
        norm_relaxation_c_bar: overrides
            .norm_relaxation_c_bar
            .unwrap_or(base.norm_relaxation_c_bar),
        norm_slack_alpha: overrides.norm_slack_alpha.unwrap_or(base.norm_slack_alpha),
        fiat_shamir_rounds: overrides
            .fiat_shamir_rounds
            .unwrap_or(base.fiat_shamir_rounds),
        challenge_digest_bits: overrides
            .challenge_digest_bits
            .unwrap_or(base.challenge_digest_bits),
        outer_parallel_repetitions: overrides
            .outer_parallel_repetitions
            .unwrap_or(base.outer_parallel_repetitions),
    }
}

/// Optional field overrides for [`build_lnp22_qrom_soundness_profile`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lnp22QromSoundnessProfileOverrides {
    /// Optional replacement `c_bar` norm-relaxation field.
    pub norm_relaxation_c_bar: Option<u8>,
    /// Optional replacement `alpha` norm-slack field.
    pub norm_slack_alpha: Option<u8>,
    /// Optional replacement Fiat-Shamir round count field.
    pub fiat_shamir_rounds: Option<u8>,
    /// Optional replacement challenge digest bit width field.
    pub challenge_digest_bits: Option<u16>,
    /// Optional replacement outer parallel repetition count field.
    pub outer_parallel_repetitions: Option<u8>,
}

/// Builds a [`Lnp22QromSoundnessProfile`] defaulting to the validated canonical profile.
#[must_use]
pub fn build_lnp22_qrom_soundness_profile(
    overrides: Lnp22QromSoundnessProfileOverrides,
) -> Lnp22QromSoundnessProfile {
    let canonical =
        Lnp22QromSoundnessProfile::try_new(CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS)
            .expect("canonical Lnp22QromSoundnessProfileParams construct a valid profile");
    Lnp22QromSoundnessProfile {
        norm_relaxation_c_bar: overrides
            .norm_relaxation_c_bar
            .unwrap_or(canonical.norm_relaxation_c_bar),
        norm_slack_alpha: overrides
            .norm_slack_alpha
            .unwrap_or(canonical.norm_slack_alpha),
        fiat_shamir_rounds: overrides
            .fiat_shamir_rounds
            .unwrap_or(canonical.fiat_shamir_rounds),
        challenge_digest_bits: overrides
            .challenge_digest_bits
            .unwrap_or(canonical.challenge_digest_bits),
        outer_parallel_repetitions: overrides
            .outer_parallel_repetitions
            .unwrap_or(canonical.outer_parallel_repetitions),
    }
}

/// Optional field overrides for [`build_delivery_proof_interval_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofIntervalSlotFormsOverrides {
    /// Optional replacement `old_interval_form`.
    pub old_interval_form: Option<IntervalIndexFormDescriptor>,
    /// Optional replacement `new_interval_form`.
    pub new_interval_form: Option<IntervalIndexFormDescriptor>,
}

/// Builds a [`DeliveryProofIntervalSlotForms`] defaulting to primary `Mint` `(GenesisZero, GenesisZero)`.
#[must_use]
pub fn build_delivery_proof_interval_slot_forms(
    overrides: DeliveryProofIntervalSlotFormsOverrides,
) -> DeliveryProofIntervalSlotForms {
    DeliveryProofIntervalSlotForms {
        old_interval_form: overrides
            .old_interval_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
        new_interval_form: overrides
            .new_interval_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
    }
}

/// Optional field overrides for [`build_delivery_proof_witness_slot_expectation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofWitnessSlotExpectationOverrides {
    /// Optional replacement `witness_form`.
    pub witness_form: Option<ReissueWitnessFormDescriptor>,
    /// Optional replacement `single_use_scope`.
    pub single_use_scope: Option<SingleUseScope>,
    /// Optional replacement `payload_kind`.
    pub payload_kind: Option<SingleUsePayloadKind>,
    /// Optional replacement `material_kind`.
    pub material_kind: Option<SecretMaterialKind>,
    /// Optional replacement `custody_class`.
    pub custody_class: Option<SecretCustodyClass>,
    /// Optional replacement `commit_mode`.
    pub commit_mode: Option<SingleUseCommitMode>,
    /// Optional replacement `max_encoded_bytes`.
    pub max_encoded_bytes: Option<usize>,
}

/// Builds a [`DeliveryProofWitnessSlotExpectation`] defaulting to `C12MpCat5AssetMint` custody expectations.
#[must_use]
pub fn build_delivery_proof_witness_slot_expectation(
    overrides: DeliveryProofWitnessSlotExpectationOverrides,
) -> DeliveryProofWitnessSlotExpectation {
    let witness_form = overrides
        .witness_form
        .unwrap_or(ReissueWitnessFormDescriptor::C12MpCat5AssetMint);
    DeliveryProofWitnessSlotExpectation {
        witness_form,
        single_use_scope: overrides
            .single_use_scope
            .unwrap_or_else(|| witness_form.identity_scope().to_single_use_scope()),
        payload_kind: overrides
            .payload_kind
            .unwrap_or(SingleUsePayloadKind::Secret),
        material_kind: overrides
            .material_kind
            .unwrap_or(SecretMaterialKind::ProtocolWitness),
        custody_class: overrides
            .custody_class
            .unwrap_or(SecretCustodyClass::MemoryOnly),
        commit_mode: overrides
            .commit_mode
            .unwrap_or(SingleUseCommitMode::OutputEmission),
        max_encoded_bytes: overrides
            .max_encoded_bytes
            .unwrap_or(MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES),
    }
}

/// Optional field overrides for [`build_delivery_proof_wrap_coins_slot_expectation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofWrapCoinsSlotExpectationOverrides {
    /// Optional replacement `wrap_coins_form`.
    pub wrap_coins_form: Option<WrapCoinsFormDescriptor>,
    /// Optional replacement `single_use_scope`.
    pub single_use_scope: Option<SingleUseScope>,
    /// Optional replacement `payload_kind`.
    pub payload_kind: Option<SingleUsePayloadKind>,
    /// Optional replacement `material_kind`.
    pub material_kind: Option<SecretMaterialKind>,
    /// Optional replacement `custody_class`.
    pub custody_class: Option<SecretCustodyClass>,
    /// Optional replacement `commit_mode`.
    pub commit_mode: Option<SingleUseCommitMode>,
    /// Optional replacement `max_encoded_bytes`.
    pub max_encoded_bytes: Option<usize>,
}

/// Builds a [`DeliveryProofWrapCoinsSlotExpectation`] defaulting to `C12MpCat5AssetMlwe` custody expectations.
#[must_use]
pub fn build_delivery_proof_wrap_coins_slot_expectation(
    overrides: DeliveryProofWrapCoinsSlotExpectationOverrides,
) -> DeliveryProofWrapCoinsSlotExpectation {
    let wrap_coins_form = overrides
        .wrap_coins_form
        .unwrap_or(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe);
    DeliveryProofWrapCoinsSlotExpectation {
        wrap_coins_form,
        single_use_scope: overrides
            .single_use_scope
            .unwrap_or_else(|| wrap_coins_form.single_use_scope()),
        payload_kind: overrides
            .payload_kind
            .unwrap_or(SingleUsePayloadKind::Secret),
        material_kind: overrides
            .material_kind
            .unwrap_or(SecretMaterialKind::ProtocolWitness),
        custody_class: overrides
            .custody_class
            .unwrap_or(SecretCustodyClass::MemoryOnly),
        commit_mode: overrides
            .commit_mode
            .unwrap_or(SingleUseCommitMode::OutputEmission),
        max_encoded_bytes: overrides
            .max_encoded_bytes
            .unwrap_or(MAX_MLWE_WRAP_COINS_ENCODED_BYTES),
    }
}

/// Optional field overrides for [`build_delivery_proof_author_secret_slot_expectation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAuthorSecretSlotExpectationOverrides {
    /// Optional replacement `secret_key_form`.
    pub secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement `material_kind`.
    pub material_kind: Option<SecretMaterialKind>,
    /// Optional replacement `custody_class`.
    pub custody_class: Option<SecretCustodyClass>,
    /// Optional replacement `max_encoded_bytes`.
    pub max_encoded_bytes: Option<usize>,
}

/// Builds a [`DeliveryProofAuthorSecretSlotExpectation`] defaulting to `ElGamalBls12_381Recipient` custody expectations.
#[must_use]
pub fn build_delivery_proof_author_secret_slot_expectation(
    overrides: DeliveryProofAuthorSecretSlotExpectationOverrides,
) -> DeliveryProofAuthorSecretSlotExpectation {
    DeliveryProofAuthorSecretSlotExpectation {
        secret_key_form: overrides
            .secret_key_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
        material_kind: overrides
            .material_kind
            .unwrap_or(SecretMaterialKind::RecipientEnvelopeSecret),
        custody_class: overrides
            .custody_class
            .unwrap_or(SecretCustodyClass::CustodyProtected),
        max_encoded_bytes: overrides
            .max_encoded_bytes
            .unwrap_or(ELGAMAL_SECRET_KEY_ENCODED_BYTES),
    }
}

/// Optional field overrides for [`build_delivery_proof_cross_slot_constraint`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCrossSlotConstraintOverrides {
    /// Optional replacement `relation`.
    pub relation: Option<DeliveryProofCrossSlotRelation>,
    /// Optional replacement `primary_slot`.
    pub primary_slot: Option<DeliveryProofInputSlot>,
    /// Optional replacement `secondary_slot`.
    pub secondary_slot: Option<DeliveryProofInputSlot>,
}

/// Builds a [`DeliveryProofCrossSlotConstraint`] defaulting to `(ParameterSetDigestEquality, ParameterSet, DeliveryStatement)`.
#[must_use]
pub fn build_delivery_proof_cross_slot_constraint(
    overrides: DeliveryProofCrossSlotConstraintOverrides,
) -> DeliveryProofCrossSlotConstraint {
    DeliveryProofCrossSlotConstraint {
        relation: overrides
            .relation
            .unwrap_or(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
        primary_slot: overrides
            .primary_slot
            .unwrap_or(DeliveryProofInputSlot::ParameterSet),
        secondary_slot: overrides
            .secondary_slot
            .unwrap_or(DeliveryProofInputSlot::DeliveryStatement),
    }
}

/// Optional field overrides for [`build_delivery_proof_collaborator_expectation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCollaboratorExpectationOverrides {
    /// Optional replacement `role`.
    pub role: Option<DeliveryProofCollaboratorRole>,
    /// Optional replacement `required_for_operation`.
    pub required_for_operation: Option<bool>,
}

/// Builds a [`DeliveryProofCollaboratorExpectation`] defaulting to `(ProverMaskingEntropy, true)`.
#[must_use]
pub fn build_delivery_proof_collaborator_expectation(
    overrides: DeliveryProofCollaboratorExpectationOverrides,
) -> DeliveryProofCollaboratorExpectation {
    DeliveryProofCollaboratorExpectation {
        role: overrides
            .role
            .unwrap_or(DeliveryProofCollaboratorRole::ProverMaskingEntropy),
        required_for_operation: overrides.required_for_operation.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_delivery_proof_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofStagePlanParamsOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<DeliveryProofOperationKind>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `chain_forms`.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
}

/// Builds a [`DeliveryProofStagePlanParams`] defaulting to `ProveMint` / `Mint` / `Lnp22VeCat5RegimeB` / `C12MpCat5Asset` / `ChainPq`.
#[must_use]
pub fn build_delivery_proof_stage_plan_params(
    overrides: DeliveryProofStagePlanParamsOverrides,
) -> DeliveryProofStagePlanParams {
    DeliveryProofStagePlanParams {
        operation: overrides
            .operation
            .unwrap_or(DeliveryProofOperationKind::ProveMint),
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        verifier_form: overrides
            .verifier_form
            .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
    }
}

/// Optional field overrides for [`build_delivery_proof_input_form_set`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofInputFormSetOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement `statement_form`.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement `principal_form`.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `entitlement_form`.
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement `interval_forms`.
    pub interval_forms: Option<DeliveryProofIntervalSlotForms>,
    /// Optional replacement `single_use_witness_form`.
    pub single_use_witness_form: Option<Option<ReissueWitnessFormDescriptor>>,
    /// Optional replacement `witness_single_use_descriptor`.
    pub witness_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `single_use_wrap_coins_form`.
    pub single_use_wrap_coins_form: Option<Option<WrapCoinsFormDescriptor>>,
    /// Optional replacement `wrap_coins_single_use_descriptor`.
    pub wrap_coins_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `author_envelope_secret_key_form`.
    pub author_envelope_secret_key_form: Option<Option<EnvelopeSecretKeyFormDescriptor>>,
    /// Optional replacement `author_secret_descriptor`.
    pub author_secret_descriptor: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `delivery_proof_form`.
    pub delivery_proof_form: Option<Option<DeliveryProofFormDescriptor>>,
}

/// Builds a [`DeliveryProofInputFormSet`] defaulting to a `Lnp22VeCat5` `ProveMint` stage on `ChainPq`.
#[must_use]
pub fn build_delivery_proof_input_form_set(
    overrides: DeliveryProofInputFormSetOverrides,
) -> DeliveryProofInputFormSet {
    let default_witness_descriptor = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
        },
    };
    let default_wrap_coins_descriptor = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
        },
    };
    DeliveryProofInputFormSet {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        statement_form: overrides
            .statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or(EntitlementIdFormDescriptor::ProtocolBytes64),
        interval_forms: overrides.interval_forms.unwrap_or_else(|| {
            build_delivery_proof_interval_slot_forms(
                DeliveryProofIntervalSlotFormsOverrides::default(),
            )
        }),
        single_use_witness_form: overrides
            .single_use_witness_form
            .unwrap_or(Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint)),
        witness_single_use_descriptor: overrides
            .witness_single_use_descriptor
            .unwrap_or(Some(default_witness_descriptor)),
        single_use_wrap_coins_form: overrides
            .single_use_wrap_coins_form
            .unwrap_or(Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe)),
        wrap_coins_single_use_descriptor: overrides
            .wrap_coins_single_use_descriptor
            .unwrap_or(Some(default_wrap_coins_descriptor)),
        author_envelope_secret_key_form: overrides.author_envelope_secret_key_form.unwrap_or(None),
        author_secret_descriptor: overrides.author_secret_descriptor.unwrap_or(None),
        delivery_proof_form: overrides.delivery_proof_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_delivery_proof_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofOutputInheritanceOverrides {
    /// Optional replacement `property`.
    pub property: Option<DeliveryProofInheritedProperty>,
    /// Optional replacement `source_slot`.
    pub source_slot: Option<DeliveryProofInputSlot>,
}

/// Builds a [`DeliveryProofOutputInheritance`] defaulting to `(StatementVersion, DeliveryStatement)`.
#[must_use]
pub fn build_delivery_proof_output_inheritance(
    overrides: DeliveryProofOutputInheritanceOverrides,
) -> DeliveryProofOutputInheritance {
    DeliveryProofOutputInheritance {
        property: overrides
            .property
            .unwrap_or(DeliveryProofInheritedProperty::StatementVersion),
        source_slot: overrides
            .source_slot
            .unwrap_or(DeliveryProofInputSlot::DeliveryStatement),
    }
}
