//! Reusable `test-support` builders for [`DeliveryProofSlotProfile`], [`DeliveryProofMemberDeclarationParams`], and [`DeliveryProofMemberDeclaration`], plus seeded `proptest` strategies.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use super::interface::{
    DeliveryProofChainingMode, DeliveryProofCrashRepetitionPolicy, DeliveryProofIdentifier,
    DeliveryProofOperationKind, DeliveryProofSoundnessMode, Lnp22QromSoundnessProfile,
};
use super::interface_declarations::{
    DeliveryProofAuthorSecretSlotExpectation, DeliveryProofCollaboratorExpectation,
    DeliveryProofCrossSlotConstraint, DeliveryProofIdentifierStrategy,
    DeliveryProofIntervalSlotForms, DeliveryProofMemberDeclaration,
    DeliveryProofMemberDeclarationParams, DeliveryProofOutputForm, DeliveryProofOutputInheritance,
    DeliveryProofSlotProfile, DeliveryProofStagePlanParams, DeliveryProofStagePlanParamsStrategy,
    DeliveryProofWitnessSlotExpectation, DeliveryProofWrapCoinsSlotExpectation,
};
use super::mock::{DeliveryProofStagePlanParamsOverrides, build_delivery_proof_stage_plan_params};

/// Optional field overrides for [`build_delivery_proof_slot_profile`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofSlotProfileOverrides {
    /// Optional replacement `member_identifier`.
    pub member_identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement `plan_params`.
    pub plan_params: Option<DeliveryProofStagePlanParams>,
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement `statement_form`.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement `recipient_public_key_form`.
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement `envelope_form`.
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement `principal_form`.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `entitlement_form`.
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement `interval_forms`.
    pub interval_forms: Option<DeliveryProofIntervalSlotForms>,
    /// Optional replacement `chains_previous_envelope`.
    pub chains_previous_envelope: Option<bool>,
    /// Optional replacement `carries_shared_t3_context_digest`.
    pub carries_shared_t3_context_digest: Option<bool>,
    /// Optional replacement `witness_slot`.
    pub witness_slot: Option<Option<DeliveryProofWitnessSlotExpectation>>,
    /// Optional replacement `wrap_coins_slot`.
    pub wrap_coins_slot: Option<Option<DeliveryProofWrapCoinsSlotExpectation>>,
    /// Optional replacement `author_secret_key_slot`.
    pub author_secret_key_slot: Option<Option<DeliveryProofAuthorSecretSlotExpectation>>,
    /// Optional replacement `delivery_proof_input_form`.
    pub delivery_proof_input_form: Option<Option<DeliveryProofFormDescriptor>>,
    /// Optional replacement `cross_slot_constraints`.
    pub cross_slot_constraints: Option<BTreeSet<DeliveryProofCrossSlotConstraint>>,
    /// Optional replacement `collaborator_expectations`.
    pub collaborator_expectations: Option<BTreeSet<DeliveryProofCollaboratorExpectation>>,
    /// Optional replacement `crash_repetition_policy`.
    pub crash_repetition_policy: Option<DeliveryProofCrashRepetitionPolicy>,
    /// Optional replacement `output_form`.
    pub output_form: Option<DeliveryProofOutputForm>,
    /// Optional replacement `output_inheritance`.
    pub output_inheritance: Option<BTreeSet<DeliveryProofOutputInheritance>>,
}

/// Builds a [`DeliveryProofSlotProfile`] defaulting to the resolved `Lnp22VeCat5` `ProveMint` profile.
#[must_use]
pub fn build_delivery_proof_slot_profile(
    overrides: DeliveryProofSlotProfileOverrides,
) -> DeliveryProofSlotProfile {
    let default_member = DeliveryProofIdentifier::Lnp22VeCat5;
    let default_declaration = DeliveryProofMemberDeclaration::try_new(
        default_member
            .declaration_params()
            .expect("canonical Lnp22VeCat5 declaration_params succeed"),
    )
    .expect("canonical Lnp22VeCat5 declaration succeeds");
    let base = default_declaration
        .resolve_slot_profile(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides::default(),
        ))
        .expect("default Lnp22VeCat5 ProveMint stage plan resolves cleanly");
    DeliveryProofSlotProfile {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(base.member_identifier),
        plan_params: overrides.plan_params.unwrap_or(base.plan_params),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(base.parameter_set_form),
        statement_form: overrides.statement_form.unwrap_or(base.statement_form),
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(base.recipient_public_key_form),
        envelope_form: overrides.envelope_form.unwrap_or(base.envelope_form),
        principal_form: overrides.principal_form.unwrap_or(base.principal_form),
        entitlement_form: overrides.entitlement_form.unwrap_or(base.entitlement_form),
        interval_forms: overrides.interval_forms.unwrap_or(base.interval_forms),
        chains_previous_envelope: overrides
            .chains_previous_envelope
            .unwrap_or(base.chains_previous_envelope),
        carries_shared_t3_context_digest: overrides
            .carries_shared_t3_context_digest
            .unwrap_or(base.carries_shared_t3_context_digest),
        witness_slot: overrides.witness_slot.unwrap_or(base.witness_slot),
        wrap_coins_slot: overrides.wrap_coins_slot.unwrap_or(base.wrap_coins_slot),
        author_secret_key_slot: overrides
            .author_secret_key_slot
            .unwrap_or(base.author_secret_key_slot),
        delivery_proof_input_form: overrides
            .delivery_proof_input_form
            .unwrap_or(base.delivery_proof_input_form),
        cross_slot_constraints: overrides
            .cross_slot_constraints
            .unwrap_or(base.cross_slot_constraints),
        collaborator_expectations: overrides
            .collaborator_expectations
            .unwrap_or(base.collaborator_expectations),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(base.crash_repetition_policy),
        output_form: overrides.output_form.unwrap_or(base.output_form),
        output_inheritance: overrides
            .output_inheritance
            .unwrap_or(base.output_inheritance),
    }
}

/// Optional field overrides for [`build_delivery_proof_member_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofMemberDeclarationParamsOverrides {
    /// Optional target [`DeliveryProofIdentifier`] seeding the base canonical parameters before field overrides.
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement `capability_choice`.
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `statement_version`.
    pub statement_version: Option<DeliveryStatementVersion>,
    /// Optional replacement `kem_construction`.
    pub kem_construction: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement `envelope_construction`.
    pub envelope_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    /// Optional replacement `proof_construction`.
    pub proof_construction: Option<SuiteProofConstructionIdentifier>,
    /// Optional replacement `compatibility_statement_form`.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement `chaining_mode`.
    pub chaining_mode: Option<DeliveryProofChainingMode>,
    /// Optional replacement `soundness_mode`.
    pub soundness_mode: Option<DeliveryProofSoundnessMode>,
    /// Optional replacement `lnp22_soundness_profile`.
    pub lnp22_soundness_profile: Option<Option<Lnp22QromSoundnessProfile>>,
    /// Optional replacement `hash_to_scalar`.
    pub hash_to_scalar: Option<Option<SuiteHashToScalarIdentifier>>,
    /// Optional replacement `target_group_encoding`.
    pub target_group_encoding: Option<Option<SuiteTargetGroupEncodingIdentifier>>,
    /// Optional replacement `admitted_verifier_forms`.
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    /// Optional replacement `admitted_credential_forms`.
    pub admitted_credential_forms: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement `admitted_statement_forms`.
    pub admitted_statement_forms: Option<BTreeSet<DeliveryStatementFormDescriptor>>,
    /// Optional replacement `admitted_proof_forms`.
    pub admitted_proof_forms: Option<BTreeSet<DeliveryProofFormDescriptor>>,
    /// Optional replacement `admitted_mint_witness_forms`.
    pub admitted_mint_witness_forms: Option<BTreeSet<ReissueWitnessFormDescriptor>>,
    /// Optional replacement `admitted_transfer_witness_forms`.
    pub admitted_transfer_witness_forms: Option<BTreeSet<ReissueWitnessFormDescriptor>>,
    /// Optional replacement `admitted_wrap_coins_forms`.
    pub admitted_wrap_coins_forms: Option<BTreeSet<WrapCoinsFormDescriptor>>,
    /// Optional replacement `author_secret_key_form_on_transfer`.
    pub author_secret_key_form_on_transfer: Option<Option<EnvelopeSecretKeyFormDescriptor>>,
    /// Optional replacement `admitted_chain_forms`.
    pub admitted_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
}

/// Builds [`DeliveryProofMemberDeclarationParams`] seeded from `overrides.identifier` (defaulting to `Lnp22VeCat5`).
#[must_use]
pub fn build_delivery_proof_member_declaration_params(
    overrides: DeliveryProofMemberDeclarationParamsOverrides,
) -> DeliveryProofMemberDeclarationParams {
    let target_identifier = overrides
        .identifier
        .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5);
    let base = target_identifier
        .declaration_params()
        .expect("canonical declaration_params succeed for every DeliveryProofIdentifier");
    DeliveryProofMemberDeclarationParams {
        identifier: target_identifier,
        capability_choice: overrides
            .capability_choice
            .unwrap_or(base.capability_choice),
        envelope_algebra: overrides.envelope_algebra.unwrap_or(base.envelope_algebra),
        statement_version: overrides
            .statement_version
            .unwrap_or(base.statement_version),
        kem_construction: overrides.kem_construction.unwrap_or(base.kem_construction),
        envelope_construction: overrides
            .envelope_construction
            .unwrap_or(base.envelope_construction),
        proof_construction: overrides
            .proof_construction
            .unwrap_or(base.proof_construction),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(base.compatibility_statement_form),
        chaining_mode: overrides.chaining_mode.unwrap_or(base.chaining_mode),
        soundness_mode: overrides.soundness_mode.unwrap_or(base.soundness_mode),
        lnp22_soundness_profile: overrides
            .lnp22_soundness_profile
            .unwrap_or(base.lnp22_soundness_profile),
        hash_to_scalar: overrides.hash_to_scalar.unwrap_or(base.hash_to_scalar),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or(base.target_group_encoding),
        admitted_verifier_forms: overrides
            .admitted_verifier_forms
            .unwrap_or(base.admitted_verifier_forms),
        admitted_credential_forms: overrides
            .admitted_credential_forms
            .unwrap_or(base.admitted_credential_forms),
        admitted_statement_forms: overrides
            .admitted_statement_forms
            .unwrap_or(base.admitted_statement_forms),
        admitted_proof_forms: overrides
            .admitted_proof_forms
            .unwrap_or(base.admitted_proof_forms),
        admitted_mint_witness_forms: overrides
            .admitted_mint_witness_forms
            .unwrap_or(base.admitted_mint_witness_forms),
        admitted_transfer_witness_forms: overrides
            .admitted_transfer_witness_forms
            .unwrap_or(base.admitted_transfer_witness_forms),
        admitted_wrap_coins_forms: overrides
            .admitted_wrap_coins_forms
            .unwrap_or(base.admitted_wrap_coins_forms),
        author_secret_key_form_on_transfer: overrides
            .author_secret_key_form_on_transfer
            .unwrap_or(base.author_secret_key_form_on_transfer),
        admitted_chain_forms: overrides
            .admitted_chain_forms
            .unwrap_or(base.admitted_chain_forms),
    }
}

/// Optional field overrides for [`build_delivery_proof_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofMemberDeclarationOverrides {
    /// Optional target [`DeliveryProofIdentifier`] seeding the base canonical declaration before field overrides.
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement `capability_choice`.
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `statement_version`.
    pub statement_version: Option<DeliveryStatementVersion>,
    /// Optional replacement `kem_construction`.
    pub kem_construction: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement `envelope_construction`.
    pub envelope_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    /// Optional replacement `proof_construction`.
    pub proof_construction: Option<SuiteProofConstructionIdentifier>,
    /// Optional replacement `compatibility_statement_form`.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement `chaining_mode`.
    pub chaining_mode: Option<DeliveryProofChainingMode>,
    /// Optional replacement `soundness_mode`.
    pub soundness_mode: Option<DeliveryProofSoundnessMode>,
    /// Optional replacement `lnp22_soundness_profile`.
    pub lnp22_soundness_profile: Option<Option<Lnp22QromSoundnessProfile>>,
    /// Optional replacement `hash_to_scalar`.
    pub hash_to_scalar: Option<Option<SuiteHashToScalarIdentifier>>,
    /// Optional replacement `target_group_encoding`.
    pub target_group_encoding: Option<Option<SuiteTargetGroupEncodingIdentifier>>,
    /// Optional replacement `admitted_verifier_forms`.
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    /// Optional replacement `admitted_credential_forms`.
    pub admitted_credential_forms: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement `admitted_parameter_set_forms`.
    pub admitted_parameter_set_forms: Option<BTreeSet<ParameterSetFormDescriptor>>,
    /// Optional replacement `admitted_statement_forms`.
    pub admitted_statement_forms: Option<BTreeSet<DeliveryStatementFormDescriptor>>,
    /// Optional replacement `admitted_proof_forms`.
    pub admitted_proof_forms: Option<BTreeSet<DeliveryProofFormDescriptor>>,
    /// Optional replacement `admitted_mint_witness_forms`.
    pub admitted_mint_witness_forms: Option<BTreeSet<ReissueWitnessFormDescriptor>>,
    /// Optional replacement `admitted_transfer_witness_forms`.
    pub admitted_transfer_witness_forms: Option<BTreeSet<ReissueWitnessFormDescriptor>>,
    /// Optional replacement `admitted_wrap_coins_forms`.
    pub admitted_wrap_coins_forms: Option<BTreeSet<WrapCoinsFormDescriptor>>,
    /// Optional replacement `author_secret_key_form_on_transfer`.
    pub author_secret_key_form_on_transfer: Option<Option<EnvelopeSecretKeyFormDescriptor>>,
    /// Optional replacement `admitted_chain_forms`.
    pub admitted_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement `admitted_principal_forms`.
    pub admitted_principal_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement `admitted_entitlement_forms`.
    pub admitted_entitlement_forms: Option<BTreeSet<EntitlementIdFormDescriptor>>,
}

/// Builds a [`DeliveryProofMemberDeclaration`] seeded from `overrides.identifier` (defaulting to `Lnp22VeCat5`) via [`DeliveryProofMemberDeclaration::try_new`].
#[must_use]
pub fn build_delivery_proof_member_declaration(
    overrides: DeliveryProofMemberDeclarationOverrides,
) -> DeliveryProofMemberDeclaration {
    let target_identifier = overrides
        .identifier
        .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5);
    let canonical = DeliveryProofMemberDeclaration::try_new(
        target_identifier
            .declaration_params()
            .expect("canonical declaration_params succeed for every DeliveryProofIdentifier"),
    )
    .expect("canonical DeliveryProofMemberDeclaration::try_new succeeds for every member");
    DeliveryProofMemberDeclaration {
        identifier: target_identifier,
        capability_choice: overrides
            .capability_choice
            .unwrap_or(canonical.capability_choice),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(canonical.envelope_algebra),
        statement_version: overrides
            .statement_version
            .unwrap_or(canonical.statement_version),
        kem_construction: overrides
            .kem_construction
            .unwrap_or(canonical.kem_construction),
        envelope_construction: overrides
            .envelope_construction
            .unwrap_or(canonical.envelope_construction),
        proof_construction: overrides
            .proof_construction
            .unwrap_or(canonical.proof_construction),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(canonical.compatibility_statement_form),
        chaining_mode: overrides.chaining_mode.unwrap_or(canonical.chaining_mode),
        soundness_mode: overrides.soundness_mode.unwrap_or(canonical.soundness_mode),
        lnp22_soundness_profile: overrides
            .lnp22_soundness_profile
            .unwrap_or(canonical.lnp22_soundness_profile),
        hash_to_scalar: overrides.hash_to_scalar.unwrap_or(canonical.hash_to_scalar),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or(canonical.target_group_encoding),
        admitted_verifier_forms: overrides
            .admitted_verifier_forms
            .unwrap_or(canonical.admitted_verifier_forms),
        admitted_credential_forms: overrides
            .admitted_credential_forms
            .unwrap_or(canonical.admitted_credential_forms),
        admitted_parameter_set_forms: overrides
            .admitted_parameter_set_forms
            .unwrap_or(canonical.admitted_parameter_set_forms),
        admitted_statement_forms: overrides
            .admitted_statement_forms
            .unwrap_or(canonical.admitted_statement_forms),
        admitted_proof_forms: overrides
            .admitted_proof_forms
            .unwrap_or(canonical.admitted_proof_forms),
        admitted_mint_witness_forms: overrides
            .admitted_mint_witness_forms
            .unwrap_or(canonical.admitted_mint_witness_forms),
        admitted_transfer_witness_forms: overrides
            .admitted_transfer_witness_forms
            .unwrap_or(canonical.admitted_transfer_witness_forms),
        admitted_wrap_coins_forms: overrides
            .admitted_wrap_coins_forms
            .unwrap_or(canonical.admitted_wrap_coins_forms),
        author_secret_key_form_on_transfer: overrides
            .author_secret_key_form_on_transfer
            .unwrap_or(canonical.author_secret_key_form_on_transfer),
        admitted_chain_forms: overrides
            .admitted_chain_forms
            .unwrap_or(canonical.admitted_chain_forms),
        admitted_principal_forms: overrides
            .admitted_principal_forms
            .unwrap_or(canonical.admitted_principal_forms),
        admitted_entitlement_forms: overrides
            .admitted_entitlement_forms
            .unwrap_or(canonical.admitted_entitlement_forms),
    }
}

/// Seeded `proptest` strategy sampling uniformly across all seven [`DeliveryProofIdentifier`] members.
pub fn arb_delivery_proof_identifier() -> DeliveryProofIdentifierStrategy {
    Union::new(
        DeliveryProofIdentifier::ALL
            .into_iter()
            .map(|member| Just(member).boxed()),
    )
    .boxed()
}

/// Seeded `proptest` strategy covering every admitted `(operation, purpose, verifier_form, credential_form, chain_forms)` tuple for `identifier`.
pub fn arb_delivery_proof_stage_plan_params_for_member(
    identifier: DeliveryProofIdentifier,
) -> DeliveryProofStagePlanParamsStrategy {
    let declaration = DeliveryProofMemberDeclaration::try_new(
        identifier
            .declaration_params()
            .expect("canonical declaration_params succeed for every DeliveryProofIdentifier"),
    )
    .expect("canonical DeliveryProofMemberDeclaration::try_new succeeds for every member");
    let mut admitted_plans = Vec::new();
    for operation in DeliveryProofOperationKind::ALL {
        for purpose in DeliveryPurpose::ALL {
            for &verifier_form in declaration.admitted_verifier_forms() {
                for &credential_form in declaration.admitted_credential_forms() {
                    if !verifier_form.admits_credential_form(credential_form) {
                        continue;
                    }
                    if !operation.admits_purpose(purpose, credential_form.identity_scope()) {
                        continue;
                    }
                    for &chain_forms in declaration.admitted_chain_forms() {
                        admitted_plans.push(DeliveryProofStagePlanParams {
                            operation,
                            purpose,
                            verifier_form,
                            credential_form,
                            chain_forms,
                        });
                    }
                }
            }
        }
    }
    Union::new(admitted_plans.into_iter().map(|plan| Just(plan).boxed())).boxed()
}

/// Seeded `proptest` strategy covering every admitted [`DeliveryProofStagePlanParams`] across all seven [`DeliveryProofIdentifier`] members.
pub fn arb_delivery_proof_stage_plan_params() -> DeliveryProofStagePlanParamsStrategy {
    arb_delivery_proof_identifier()
        .prop_flat_map(arb_delivery_proof_stage_plan_params_for_member)
        .boxed()
}
