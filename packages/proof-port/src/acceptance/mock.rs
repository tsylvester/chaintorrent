//! Reusable `test-support` `Overrides` structs, `build_*` builders, standalone function mock, and multi-sample seeded `proptest` strategies for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{MIN_SINGLE_USE_BYTE_LENGTH, SingleUseFormDescriptor};
use proptest::bool::ANY;
use proptest::prelude::{Just, Strategy, prop_oneof};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};

use crate::declaration::{
    DeliveryProofAuthorSecretSlotExpectation, DeliveryProofChainingMode,
    DeliveryProofFinalityPosture, DeliveryProofIdentifier, DeliveryProofInputFormSet,
    DeliveryProofInputFormSetOverrides, DeliveryProofMemberDeclaration,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofSlotProfile,
    DeliveryProofSlotProfileOverrides, DeliveryProofSoundnessMode, DeliveryProofStagePlanParams,
    DeliveryProofStagePlanParamsOverrides, DeliveryProofWitnessSlotExpectation,
    DeliveryProofWrapCoinsSlotExpectation, Lnp22QromSoundnessProfile,
    arb_delivery_proof_identifier, arb_delivery_proof_stage_plan_params_for_member,
    build_delivery_proof_input_form_set, build_delivery_proof_member_declaration,
    build_delivery_proof_slot_profile, build_delivery_proof_stage_plan_params,
};

use super::interface::{
    DeliveryProofAcceptanceCase, DeliveryProofAcceptanceCaseStrategy, DeliveryProofAcceptanceDeps,
    DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload, DeliveryProofAcceptanceReturn,
    DeliveryProofAcceptedForms, DeliveryProofCompanionForms, OptionalSecretDescriptorStrategy,
    OptionalSingleUseDescriptorStrategy,
};

/// Fieldless overrides struct for [`build_delivery_proof_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptanceDepsOverrides;

/// Builds [`DeliveryProofAcceptanceDeps`].
#[must_use]
pub fn build_delivery_proof_acceptance_deps(
    _overrides: DeliveryProofAcceptanceDepsOverrides,
) -> DeliveryProofAcceptanceDeps {
    DeliveryProofAcceptanceDeps
}

/// Optional field overrides for [`build_delivery_proof_companion_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCompanionFormsOverrides {
    /// Optional replacement `compatibility_statement_form`.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement `kem_construction`.
    pub kem_construction: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement `kem_credential_form`.
    pub kem_credential_form: Option<CredentialForm>,
    /// Optional replacement `kem_identity_scope`.
    pub kem_identity_scope: Option<IdentityScope>,
    /// Optional replacement `kem_capability_choice`.
    pub kem_capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement `envelope_construction`.
    pub envelope_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `recipient_public_key_form`.
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement `envelope_form`.
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement `proof_construction`.
    pub proof_construction: Option<SuiteProofConstructionIdentifier>,
    /// Optional replacement `chain_forms`.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement `chain_principal_form`.
    pub chain_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `chain_entitlement_form`.
    pub chain_entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement `ledger_statement_version`.
    pub ledger_statement_version: Option<DeliveryStatementVersion>,
    /// Optional replacement `ledger_verifier_form`.
    pub ledger_verifier_form: Option<VerifierForm>,
    /// Optional replacement `hash_to_scalar`.
    pub hash_to_scalar: Option<Option<SuiteHashToScalarIdentifier>>,
    /// Optional replacement `target_group_encoding`.
    pub target_group_encoding: Option<Option<SuiteTargetGroupEncodingIdentifier>>,
}

/// Builds a [`DeliveryProofCompanionForms`] defaulting to a coherent `Lnp22VeCat5` `ProveMint` / `Lnp22VeCat5RegimeB` / `C12MpCat5Asset` / `ChainPq` companion bundle.
#[must_use]
pub fn build_delivery_proof_companion_forms(
    overrides: DeliveryProofCompanionFormsOverrides,
) -> DeliveryProofCompanionForms {
    DeliveryProofCompanionForms {
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        kem_construction: overrides
            .kem_construction
            .unwrap_or(SuiteKemConstructionIdentifier::C12Mp),
        kem_credential_form: overrides
            .kem_credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        kem_identity_scope: overrides.kem_identity_scope.unwrap_or(IdentityScope::Asset),
        kem_capability_choice: overrides
            .kem_capability_choice
            .unwrap_or(AlgebraicCapabilityChoice::ModuleLweCat5),
        envelope_construction: overrides
            .envelope_construction
            .unwrap_or(SuiteEnvelopeConstructionIdentifier::MlweEnvelope),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        envelope_form: overrides
            .envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        proof_construction: overrides
            .proof_construction
            .unwrap_or(SuiteProofConstructionIdentifier::Lnp22Ve),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        chain_principal_form: overrides
            .chain_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        chain_entitlement_form: overrides
            .chain_entitlement_form
            .unwrap_or(EntitlementIdFormDescriptor::ProtocolBytes64),
        ledger_statement_version: overrides
            .ledger_statement_version
            .unwrap_or(DeliveryStatementVersion::UnchainedLnp22),
        ledger_verifier_form: overrides
            .ledger_verifier_form
            .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB),
        hash_to_scalar: overrides.hash_to_scalar.unwrap_or(None),
        target_group_encoding: overrides.target_group_encoding.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_delivery_proof_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptanceParamsOverrides {
    /// Optional replacement `declaration`.
    pub declaration: Option<DeliveryProofMemberDeclaration>,
    /// Optional replacement `plan_params`.
    pub plan_params: Option<DeliveryProofStagePlanParams>,
}

/// Builds a [`DeliveryProofAcceptanceParams`] defaulting to `Lnp22VeCat5` `ProveMint` / `Mint` / `Lnp22VeCat5RegimeB` / `C12MpCat5Asset` / `ChainPq`.
#[must_use]
pub fn build_delivery_proof_acceptance_params(
    overrides: DeliveryProofAcceptanceParamsOverrides,
) -> DeliveryProofAcceptanceParams {
    DeliveryProofAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_delivery_proof_member_declaration(
                DeliveryProofMemberDeclarationOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_delivery_proof_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptancePayloadOverrides {
    /// Optional replacement `input_forms`.
    pub input_forms: Option<DeliveryProofInputFormSet>,
    /// Optional replacement `companion_forms`.
    pub companion_forms: Option<Option<DeliveryProofCompanionForms>>,
}

/// Builds a [`DeliveryProofAcceptancePayload`] defaulting to a coherent `Lnp22VeCat5` `ProveMint` input and companion bundle on `ChainPq`.
#[must_use]
pub fn build_delivery_proof_acceptance_payload(
    overrides: DeliveryProofAcceptancePayloadOverrides,
) -> DeliveryProofAcceptancePayload {
    DeliveryProofAcceptancePayload {
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_delivery_proof_input_form_set(DeliveryProofInputFormSetOverrides::default())
        }),
        companion_forms: overrides.companion_forms.unwrap_or_else(|| {
            Some(build_delivery_proof_companion_forms(
                DeliveryProofCompanionFormsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_delivery_proof_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptedFormsOverrides {
    /// Optional replacement `slot_profile`.
    pub slot_profile: Option<DeliveryProofSlotProfile>,
    /// Optional replacement `compatibility_statement_form`.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement `kem_construction`.
    pub kem_construction: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement `envelope_construction`.
    pub envelope_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    /// Optional replacement `proof_construction`.
    pub proof_construction: Option<SuiteProofConstructionIdentifier>,
    /// Optional replacement `capability_choice`.
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `statement_version`.
    pub statement_version: Option<DeliveryStatementVersion>,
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
    /// Optional replacement `accepted_witness_single_use_descriptor`.
    pub accepted_witness_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `accepted_wrap_coins_single_use_descriptor`.
    pub accepted_wrap_coins_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `accepted_author_secret_descriptor`.
    pub accepted_author_secret_descriptor: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `finality_posture`.
    pub finality_posture: Option<DeliveryProofFinalityPosture>,
    /// Optional replacement `requires_prover_entropy`.
    pub requires_prover_entropy: Option<bool>,
}

/// Builds a [`DeliveryProofAcceptedForms`] defaulting to the admitted `Lnp22VeCat5` `ProveMint` stage record on `ChainPq`.
#[must_use]
pub fn build_delivery_proof_accepted_forms(
    overrides: DeliveryProofAcceptedFormsOverrides,
) -> DeliveryProofAcceptedForms {
    let default_declaration =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides::default());
    let slot_profile = overrides.slot_profile.unwrap_or_else(|| {
        build_delivery_proof_slot_profile(DeliveryProofSlotProfileOverrides::default())
    });
    let default_witness_descriptor = slot_profile
        .witness_slot
        .map(|slot| slot.expected_single_use_form(slot.max_encoded_bytes));
    let default_wrap_coins_descriptor = slot_profile
        .wrap_coins_slot
        .map(|slot| slot.expected_single_use_form(slot.max_encoded_bytes));
    let default_author_secret_descriptor = slot_profile
        .author_secret_key_slot
        .map(|slot| slot.expected_secret_form(slot.max_encoded_bytes));

    DeliveryProofAcceptedForms {
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or_else(|| default_declaration.compatibility_statement_form()),
        kem_construction: overrides
            .kem_construction
            .unwrap_or_else(|| default_declaration.kem_construction()),
        envelope_construction: overrides
            .envelope_construction
            .unwrap_or_else(|| default_declaration.envelope_construction()),
        proof_construction: overrides
            .proof_construction
            .unwrap_or_else(|| default_declaration.proof_construction()),
        capability_choice: overrides
            .capability_choice
            .unwrap_or_else(|| default_declaration.capability_choice()),
        identity_scope: overrides
            .identity_scope
            .unwrap_or_else(|| slot_profile.plan_params.credential_form.identity_scope()),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or_else(|| default_declaration.envelope_algebra()),
        statement_version: overrides
            .statement_version
            .unwrap_or_else(|| default_declaration.statement_version()),
        chaining_mode: overrides
            .chaining_mode
            .unwrap_or_else(|| default_declaration.chaining_mode()),
        soundness_mode: overrides
            .soundness_mode
            .unwrap_or_else(|| default_declaration.soundness_mode()),
        lnp22_soundness_profile: overrides
            .lnp22_soundness_profile
            .unwrap_or_else(|| default_declaration.lnp22_soundness_profile()),
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| default_declaration.hash_to_scalar()),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or_else(|| default_declaration.target_group_encoding()),
        accepted_witness_single_use_descriptor: overrides
            .accepted_witness_single_use_descriptor
            .unwrap_or(default_witness_descriptor),
        accepted_wrap_coins_single_use_descriptor: overrides
            .accepted_wrap_coins_single_use_descriptor
            .unwrap_or(default_wrap_coins_descriptor),
        accepted_author_secret_descriptor: overrides
            .accepted_author_secret_descriptor
            .unwrap_or(default_author_secret_descriptor),
        finality_posture: overrides
            .finality_posture
            .unwrap_or_else(|| default_declaration.finality_posture()),
        requires_prover_entropy: overrides.requires_prover_entropy.unwrap_or_else(|| {
            default_declaration.requires_entropy_for_operation(slot_profile.plan_params.operation)
        }),
        slot_profile,
    }
}

fn companion_forms_for_profile(
    declaration: &DeliveryProofMemberDeclaration,
    profile: &DeliveryProofSlotProfile,
) -> DeliveryProofCompanionForms {
    DeliveryProofCompanionForms {
        compatibility_statement_form: declaration.compatibility_statement_form(),
        kem_construction: declaration.kem_construction(),
        kem_credential_form: profile.plan_params.credential_form,
        kem_identity_scope: profile.plan_params.credential_form.identity_scope(),
        kem_capability_choice: declaration.capability_choice(),
        envelope_construction: declaration.envelope_construction(),
        envelope_algebra: declaration.envelope_algebra(),
        recipient_public_key_form: profile.recipient_public_key_form,
        envelope_form: profile.envelope_form,
        proof_construction: declaration.proof_construction(),
        chain_forms: profile.plan_params.chain_forms,
        chain_principal_form: profile.principal_form,
        chain_entitlement_form: profile.entitlement_form,
        ledger_statement_version: declaration.statement_version(),
        ledger_verifier_form: profile.plan_params.verifier_form,
        hash_to_scalar: declaration.hash_to_scalar(),
        target_group_encoding: declaration.target_group_encoding(),
    }
}

fn input_forms_for_profile(
    profile: &DeliveryProofSlotProfile,
    witness_single_use_descriptor: Option<SingleUseFormDescriptor>,
    wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor>,
    author_secret_descriptor: Option<SecretFormDescriptor>,
) -> DeliveryProofInputFormSet {
    DeliveryProofInputFormSet {
        parameter_set_form: profile.parameter_set_form,
        statement_form: profile.statement_form,
        principal_form: profile.principal_form,
        entitlement_form: profile.entitlement_form,
        interval_forms: profile.interval_forms,
        single_use_witness_form: profile.witness_slot.map(|slot| slot.witness_form),
        witness_single_use_descriptor,
        single_use_wrap_coins_form: profile.wrap_coins_slot.map(|slot| slot.wrap_coins_form),
        wrap_coins_single_use_descriptor,
        author_envelope_secret_key_form: profile
            .author_secret_key_slot
            .map(|slot| slot.secret_key_form),
        author_secret_descriptor,
        delivery_proof_form: profile.delivery_proof_input_form,
    }
}

/// Optional field overrides for [`build_delivery_proof_acceptance_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptanceCaseOverrides {
    /// Optional replacement `params`.
    pub params: Option<DeliveryProofAcceptanceParams>,
    /// Optional replacement `payload`.
    pub payload: Option<DeliveryProofAcceptancePayload>,
}

/// Builds a coherent [`DeliveryProofAcceptanceCase`] defaulting to `Lnp22VeCat5` `ProveMint` on `ChainPq`.
#[must_use]
pub fn build_delivery_proof_acceptance_case(
    overrides: DeliveryProofAcceptanceCaseOverrides,
) -> DeliveryProofAcceptanceCase {
    let params = overrides.params.unwrap_or_else(|| {
        build_delivery_proof_acceptance_params(DeliveryProofAcceptanceParamsOverrides::default())
    });
    let payload = overrides.payload.unwrap_or_else(|| {
        match params.declaration.resolve_slot_profile(params.plan_params) {
            Ok(profile) => {
                let witness_descriptor = profile
                    .witness_slot
                    .map(|slot| slot.expected_single_use_form(slot.max_encoded_bytes));
                let wrap_coins_descriptor = profile
                    .wrap_coins_slot
                    .map(|slot| slot.expected_single_use_form(slot.max_encoded_bytes));
                let author_secret_descriptor = profile
                    .author_secret_key_slot
                    .map(|slot| slot.expected_secret_form(slot.max_encoded_bytes));
                DeliveryProofAcceptancePayload {
                    input_forms: input_forms_for_profile(
                        &profile,
                        witness_descriptor,
                        wrap_coins_descriptor,
                        author_secret_descriptor,
                    ),
                    companion_forms: Some(companion_forms_for_profile(
                        &params.declaration,
                        &profile,
                    )),
                }
            }
            Err(_) => build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides::default(),
            ),
        }
    });
    DeliveryProofAcceptanceCase { params, payload }
}

/// Standalone function mock matching [`super::DeliveryProofAcceptanceFn`] and returning [`build_delivery_proof_accepted_forms`] defaults.
pub fn mock_accept_delivery_proof_forms(
    _deps: &DeliveryProofAcceptanceDeps,
    _params: DeliveryProofAcceptanceParams,
    _payload: DeliveryProofAcceptancePayload,
) -> DeliveryProofAcceptanceReturn {
    Ok(build_delivery_proof_accepted_forms(
        DeliveryProofAcceptedFormsOverrides::default(),
    ))
}

fn arb_optional_witness_descriptor(
    witness_slot: Option<DeliveryProofWitnessSlotExpectation>,
) -> OptionalSingleUseDescriptorStrategy {
    match witness_slot {
        None => Just(None).boxed(),
        Some(expectation) => prop_oneof![
            Just(None),
            Just(Some(
                expectation.expected_single_use_form(MIN_SINGLE_USE_BYTE_LENGTH)
            )),
            Just(Some(
                expectation.expected_single_use_form(expectation.max_encoded_bytes)
            )),
            (MIN_SINGLE_USE_BYTE_LENGTH..=expectation.max_encoded_bytes)
                .prop_map(move |bytes| Some(expectation.expected_single_use_form(bytes))),
        ]
        .boxed(),
    }
}

fn arb_optional_wrap_coins_descriptor(
    wrap_coins_slot: Option<DeliveryProofWrapCoinsSlotExpectation>,
) -> OptionalSingleUseDescriptorStrategy {
    match wrap_coins_slot {
        None => Just(None).boxed(),
        Some(expectation) => prop_oneof![
            Just(None),
            Just(Some(
                expectation.expected_single_use_form(MIN_SINGLE_USE_BYTE_LENGTH)
            )),
            Just(Some(
                expectation.expected_single_use_form(expectation.max_encoded_bytes)
            )),
            (MIN_SINGLE_USE_BYTE_LENGTH..=expectation.max_encoded_bytes)
                .prop_map(move |bytes| Some(expectation.expected_single_use_form(bytes))),
        ]
        .boxed(),
    }
}

fn arb_optional_author_secret_descriptor(
    author_secret_slot: Option<DeliveryProofAuthorSecretSlotExpectation>,
) -> OptionalSecretDescriptorStrategy {
    match author_secret_slot {
        None => Just(None).boxed(),
        Some(expectation) => prop_oneof![
            Just(None),
            Just(Some(
                expectation.expected_secret_form(MIN_SECRET_BYTE_LENGTH)
            )),
            Just(Some(
                expectation.expected_secret_form(expectation.max_encoded_bytes)
            )),
            (MIN_SECRET_BYTE_LENGTH..=expectation.max_encoded_bytes)
                .prop_map(move |bytes| Some(expectation.expected_secret_form(bytes))),
        ]
        .boxed(),
    }
}

/// Seeded `proptest` strategy generating admitted [`DeliveryProofAcceptanceCase`] records for `identifier` across every admitted stage combination, optional [`DeliveryProofCompanionForms`], and optional wrapper-custody descriptors.
pub fn arb_admitted_delivery_proof_acceptance_case_for_member(
    identifier: DeliveryProofIdentifier,
) -> DeliveryProofAcceptanceCaseStrategy {
    let declaration = DeliveryProofMemberDeclaration::try_new(
        identifier
            .declaration_params()
            .expect("canonical declaration_params succeed for every DeliveryProofIdentifier"),
    )
    .expect("canonical DeliveryProofMemberDeclaration::try_new succeeds for every member");

    arb_delivery_proof_stage_plan_params_for_member(identifier)
        .prop_flat_map(move |plan_params| {
            let member_decl = declaration.clone();
            let profile = member_decl
                .resolve_slot_profile(plan_params)
                .expect("arb_delivery_proof_stage_plan_params_for_member generates admitted plans");
            let companion = companion_forms_for_profile(&member_decl, &profile);
            let witness_strategy = arb_optional_witness_descriptor(profile.witness_slot);
            let wrap_coins_strategy = arb_optional_wrap_coins_descriptor(profile.wrap_coins_slot);
            let author_secret_strategy =
                arb_optional_author_secret_descriptor(profile.author_secret_key_slot);

            (
                ANY,
                witness_strategy,
                wrap_coins_strategy,
                author_secret_strategy,
            )
                .prop_map(
                    move |(include_companion, witness_desc, wrap_coins_desc, author_desc)| {
                        let input_forms = input_forms_for_profile(
                            &profile,
                            witness_desc,
                            wrap_coins_desc,
                            author_desc,
                        );
                        let companion_forms = if include_companion {
                            Some(companion)
                        } else {
                            None
                        };
                        DeliveryProofAcceptanceCase {
                            params: DeliveryProofAcceptanceParams {
                                declaration: member_decl.clone(),
                                plan_params,
                            },
                            payload: DeliveryProofAcceptancePayload {
                                input_forms,
                                companion_forms,
                            },
                        }
                    },
                )
        })
        .boxed()
}

/// Seeded `proptest` strategy generating admitted [`DeliveryProofAcceptanceCase`] records across all seven [`DeliveryProofIdentifier`] members.
pub fn arb_admitted_delivery_proof_acceptance_case() -> DeliveryProofAcceptanceCaseStrategy {
    arb_delivery_proof_identifier()
        .prop_flat_map(arb_admitted_delivery_proof_acceptance_case_for_member)
        .boxed()
}
