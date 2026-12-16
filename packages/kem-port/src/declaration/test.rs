//! Unit tests covering closed declaration identifier spellings, wire codes, known boundary admissions, and unknown-spelling / unknown-wire-code refusals across all fourteen declaration identifier enums.

use std::collections::BTreeSet;

use super::interface::{
    KemCapsuleGeometry, KemCollaboratorSet, KemCrashRepetition, KemCrossSlotRelation,
    KemDeclarationDomain, KemDeclarationError, KemEffectPosture, KemIdentifier,
    KemInheritedProperty, KemInputSlot, KemOperation, KemOutputSlot, KemReissueHopBound,
    KemRuntimeFailurePosture, KemSupportedScopes,
};

fn assert_distinct_spellings_and_contiguous_codes<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    expected_names: &[&str],
) {
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let spelling = name_of(variant);
        let code = code_of(variant);
        let next_index = idx
            .checked_add(1)
            .expect("closed variant index does not overflow");
        let expected_code = u8::try_from(next_index).expect("closed variant count fits in u8");
        assert_eq!(spelling, expected_names[idx]);
        assert!(!spelling.is_empty());
        assert_ne!(code, 0_u8);
        assert_eq!(code, expected_code);
        assert!(seen_names.insert(spelling));
        assert!(seen_codes.insert(code));
    }
}

/// Covers: CR-08, R01, R09, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE
/// Contract: every closed variant across all fourteen declaration identifier enums maps to its distinct canonical snake-case spelling and distinct nonzero u8 wire code starting at 1_u8.
/// Arrange: ALL slices and expected canonical spelling tables for all fourteen declaration identifier enums.
/// Act: query name(self) and wire_code(self) across every variant of every closed declaration identifier enum.
/// Assert: every spelling matches its canonical literal, spellings are pairwise distinct within each enum, and wire codes form contiguous nonzero 1_u8..=N ranges with 0_u8 unused.
#[test]
fn closed_identifiers_have_distinct_spellings_and_nonzero_wire_codes() {
    // Arrange
    let expected_domains = [
        "domain",
        "kem_identifier",
        "kem_operation",
        "kem_capsule_geometry",
        "kem_reissue_hop_bound",
        "kem_supported_scopes",
        "kem_collaborator_set",
        "kem_effect_posture",
        "kem_crash_repetition",
        "kem_runtime_failure_posture",
        "kem_cross_slot_relation",
        "kem_input_slot",
        "kem_output_slot",
        "kem_inherited_property",
    ];
    let expected_members = [
        "c12_mp_cat5",
        "c12_mp_cat3",
        "dual_c12_bls12_381",
        "bb1_bls12_381_arkworks",
        "bb1_bls12_381_halo2curves",
        "bb1_bn254_arkworks",
        "bb1_bn254_halo2curves",
    ];
    let expected_operations = ["setup", "issue", "reissue", "encapsulate", "decapsulate"];

    // Act
    let domain_count = KemDeclarationDomain::ALL.len();
    let member_count = KemIdentifier::ALL.len();

    // Assert
    assert_eq!(domain_count, 14);
    assert_eq!(member_count, 7);
    assert_distinct_spellings_and_contiguous_codes(
        &KemDeclarationDomain::ALL,
        KemDeclarationDomain::name,
        KemDeclarationDomain::wire_code,
        &expected_domains,
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemIdentifier::ALL,
        KemIdentifier::name,
        KemIdentifier::wire_code,
        &expected_members,
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemOperation::ALL,
        KemOperation::name,
        KemOperation::wire_code,
        &expected_operations,
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemCapsuleGeometry::ALL,
        KemCapsuleGeometry::name,
        KemCapsuleGeometry::wire_code,
        &["o1_supply_independent_capsule"],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemReissueHopBound::ALL,
        KemReissueHopBound::name,
        KemReissueHopBound::wire_code,
        &["unbounded_reissue_hops"],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemSupportedScopes::ALL,
        KemSupportedScopes::name,
        KemSupportedScopes::wire_code,
        &["asset_only", "entitlement_only", "asset_and_entitlement"],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemCollaboratorSet::ALL,
        KemCollaboratorSet::name,
        KemCollaboratorSet::wire_code,
        &[
            "lattice_xof",
            "pairing_and_hash_to_scalar",
            "dual_lattice_and_pairing",
        ],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemEffectPosture::ALL,
        KemEffectPosture::name,
        KemEffectPosture::wire_code,
        &["pure_in_process_zero_irreversible_effects"],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemCrashRepetition::ALL,
        KemCrashRepetition::name,
        KemCrashRepetition::wire_code,
        &["stateless_safe_rerun"],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemRuntimeFailurePosture::ALL,
        KemRuntimeFailurePosture::name,
        KemRuntimeFailurePosture::wire_code,
        &["pre_output_refusal_with_single_use_move_recovery"],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemCrossSlotRelation::ALL,
        KemCrossSlotRelation::name,
        KemCrossSlotRelation::wire_code,
        &[
            "none_required",
            "credential_form_and_deployment_binding",
            "matching_parameter_set_digest_and_identity_scope",
        ],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemInputSlot::ALL,
        KemInputSlot::name,
        KemInputSlot::wire_code,
        &[
            "parameter_set",
            "issuance_secret",
            "source_credential",
            "credential",
            "capsule",
            "deployment_id",
            "identity_binding",
        ],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemOutputSlot::ALL,
        KemOutputSlot::name,
        KemOutputSlot::wire_code,
        &[
            "parameter_set",
            "issuance_secret",
            "parameter_set_digest",
            "retained_issuance_secret",
            "issued_credential",
            "reissued_credential",
            "reissue_witness",
            "capsule",
            "encapsulated_key",
        ],
    );
    assert_distinct_spellings_and_contiguous_codes(
        &KemInheritedProperty::ALL,
        KemInheritedProperty::name,
        KemInheritedProperty::wire_code,
        &[
            "credential_form",
            "identity_scope",
            "parameter_set_digest",
            "deployment_binding",
            "entitlement_binding",
        ],
    );
} // closed_identifiers_have_distinct_spellings_and_nonzero_wire_codes

macro_rules! assert_closed_identifier_known_admissions {
    ($ty:ty) => {
        for variant in <$ty>::ALL {
            let name = variant.name();
            let code = variant.wire_code();
            assert_eq!(<$ty>::try_from_name(name), Ok(variant));
            assert_eq!(<$ty>::try_from(name), Ok(variant));
            assert_eq!(<$ty>::try_from_wire_code(code), Ok(variant));
            assert_eq!(<$ty>::try_from(code), Ok(variant));
        }
    };
}

macro_rules! assert_closed_identifier_unknown_refusals {
    ($ty:ty, $domain:expr, $out_of_range_code:expr) => {
        for bad_name in ["", "unknown_variant", "SETUP", "c12_mp_cat5 "] {
            let expected = Err(KemDeclarationError::UnknownIdentifierName {
                domain: $domain,
                unrecognized_name: bad_name.to_owned(),
            });
            assert_eq!(<$ty>::try_from_name(bad_name), expected);
            assert_eq!(<$ty>::try_from(bad_name), expected);
        }
        for bad_code in [0_u8, $out_of_range_code, u8::MAX] {
            let expected = Err(KemDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: bad_code,
            });
            assert_eq!(<$ty>::try_from_wire_code(bad_code), expected);
            assert_eq!(<$ty>::try_from(bad_code), expected);
        }
    };
}

/// Covers: CR-08, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared variant across all fourteen closed declaration identifier enums.
/// Arrange: ALL slices of all fourteen closed declaration identifier enums.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on each variant's canonical spelling and wire code.
/// Assert: every call returns Ok(variant) matching the originating closed identifier variant.
#[test]
fn closed_identifiers_admit_every_known_name_and_wire_code() {
    // Arrange
    let first_member = KemIdentifier::C12MpCat5;

    // Act
    let round_trip_member = KemIdentifier::try_from_name(first_member.name());

    // Assert
    assert_eq!(round_trip_member, Ok(KemIdentifier::C12MpCat5));
    assert_closed_identifier_known_admissions!(KemDeclarationDomain);
    assert_closed_identifier_known_admissions!(KemIdentifier);
    assert_closed_identifier_known_admissions!(KemOperation);
    assert_closed_identifier_known_admissions!(KemCapsuleGeometry);
    assert_closed_identifier_known_admissions!(KemReissueHopBound);
    assert_closed_identifier_known_admissions!(KemSupportedScopes);
    assert_closed_identifier_known_admissions!(KemCollaboratorSet);
    assert_closed_identifier_known_admissions!(KemEffectPosture);
    assert_closed_identifier_known_admissions!(KemCrashRepetition);
    assert_closed_identifier_known_admissions!(KemRuntimeFailurePosture);
    assert_closed_identifier_known_admissions!(KemCrossSlotRelation);
    assert_closed_identifier_known_admissions!(KemInputSlot);
    assert_closed_identifier_known_admissions!(KemOutputSlot);
    assert_closed_identifier_known_admissions!(KemInheritedProperty);
} // closed_identifiers_admit_every_known_name_and_wire_code

/// Covers: CR-08, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: boundary text and u8 wire-code admissions fail closed with UnknownIdentifierName and UnknownWireCode carrying the target enum's KemDeclarationDomain when given unrecognized spellings, 0_u8, or out-of-range wire codes.
/// Arrange: empty, unknown, uppercase, and whitespace-padded strings plus 0_u8, N + 1, and u8::MAX wire codes across all fourteen closed declaration identifier enums.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on each invalid boundary input.
/// Assert: every unrecognized spelling returns Err(UnknownIdentifierName { domain, unrecognized_name }) and every invalid wire code returns Err(UnknownWireCode { domain, wire_code }).
#[test]
fn closed_identifiers_refuse_unknown_names_and_wire_codes_with_typed_domain() {
    // Arrange
    let zero_wire = 0_u8;

    // Act
    let zero_member_refusal = KemIdentifier::try_from_wire_code(zero_wire);

    // Assert
    assert_eq!(
        zero_member_refusal,
        Err(KemDeclarationError::UnknownWireCode {
            domain: KemDeclarationDomain::MemberIdentifier,
            wire_code: 0_u8,
        })
    );
    assert_closed_identifier_unknown_refusals!(
        KemDeclarationDomain,
        KemDeclarationDomain::Domain,
        15_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemIdentifier,
        KemDeclarationDomain::MemberIdentifier,
        8_u8
    );
    assert_closed_identifier_unknown_refusals!(KemOperation, KemDeclarationDomain::Operation, 6_u8);
    assert_closed_identifier_unknown_refusals!(
        KemCapsuleGeometry,
        KemDeclarationDomain::CapsuleGeometry,
        2_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemReissueHopBound,
        KemDeclarationDomain::ReissueHopBound,
        2_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemSupportedScopes,
        KemDeclarationDomain::SupportedScopes,
        4_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemCollaboratorSet,
        KemDeclarationDomain::CollaboratorSet,
        4_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemEffectPosture,
        KemDeclarationDomain::EffectPosture,
        2_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemCrashRepetition,
        KemDeclarationDomain::CrashRepetition,
        2_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemRuntimeFailurePosture,
        KemDeclarationDomain::RuntimeFailurePosture,
        2_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemCrossSlotRelation,
        KemDeclarationDomain::CrossSlotRelation,
        4_u8
    );
    assert_closed_identifier_unknown_refusals!(KemInputSlot, KemDeclarationDomain::InputSlot, 8_u8);
    assert_closed_identifier_unknown_refusals!(
        KemOutputSlot,
        KemDeclarationDomain::OutputSlot,
        10_u8
    );
    assert_closed_identifier_unknown_refusals!(
        KemInheritedProperty,
        KemDeclarationDomain::InheritedProperty,
        6_u8
    );
} // closed_identifiers_refuse_unknown_names_and_wire_codes_with_typed_domain

/// Covers: CD-08, CR-08, R01, R09, S32, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, collaborator profile, identity-binding form, stage plan-parameter struct, slot-form descriptor, and slot-inheritance rule in kem-port/declaration derives total Ord matching ALL and ascending wire_code order.
/// Arrange: ALL slices of all fourteen parameterless closed sets plus parameterized KemCollaboratorProfile, KemIdentityBindingForm, KemStagePlanParams, KemInputSlotForms, KemSlotInheritanceRule, and KemOutputSlotForms samples.
/// Act: check adjacent Ord and wire_code windows and collect reversed samples into BTreeSet.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code, and every BTreeSet reproduces the ascending samples.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use protocol_products::compatibility_suite::{
        SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
    };
    use protocol_products::credential_forms::{
        CredentialForm, IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    };
    use protocol_products::deployment_identity::{
        DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    };

    use super::interface::{
        KemCollaboratorProfile, KemIdentityBindingForm, KemInputSlotForms, KemOutputSlotForms,
    };
    use super::mock::{
        KemSlotInheritanceRuleOverrides, KemStagePlanParamsOverrides,
        build_kem_slot_inheritance_rule, build_kem_stage_plan_params,
    };

    fn assert_ord_and_code<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u8) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_ord_and_code(&KemDeclarationDomain::ALL, KemDeclarationDomain::wire_code);
    assert_ord_and_code(&KemIdentifier::ALL, KemIdentifier::wire_code);
    assert_ord_and_code(&KemOperation::ALL, KemOperation::wire_code);
    assert_ord_and_code(&KemCapsuleGeometry::ALL, KemCapsuleGeometry::wire_code);
    assert_ord_and_code(&KemReissueHopBound::ALL, KemReissueHopBound::wire_code);
    assert_ord_and_code(&KemSupportedScopes::ALL, KemSupportedScopes::wire_code);
    assert_ord_and_code(&KemCollaboratorSet::ALL, KemCollaboratorSet::wire_code);
    assert_ord_and_code(&KemEffectPosture::ALL, KemEffectPosture::wire_code);
    assert_ord_and_code(&KemCrashRepetition::ALL, KemCrashRepetition::wire_code);
    assert_ord_and_code(
        &KemRuntimeFailurePosture::ALL,
        KemRuntimeFailurePosture::wire_code,
    );
    assert_ord_and_code(&KemCrossSlotRelation::ALL, KemCrossSlotRelation::wire_code);
    assert_ord_and_code(&KemInputSlot::ALL, KemInputSlot::wire_code);
    assert_ord_and_code(&KemOutputSlot::ALL, KemOutputSlot::wire_code);
    assert_ord_and_code(&KemInheritedProperty::ALL, KemInheritedProperty::wire_code);

    let profiles = [
        KemCollaboratorProfile::LatticeXofOnly,
        KemCollaboratorProfile::ClassicalPairing {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
        },
        KemCollaboratorProfile::DualCombiner {
            hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
    ];
    assert!(profiles.windows(2).all(|w| w[0] < w[1]));

    let bindings = [
        KemIdentityBindingForm::AssetDeployment {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        KemIdentityBindingForm::EntitlementToken {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
        },
    ];
    assert!(bindings[0] < bindings[1]);

    let plans = [
        build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Asset),
            ..Default::default()
        }),
        build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Asset),
            ..Default::default()
        }),
    ];
    assert!(plans[0] < plans[1]);

    let inputs = [
        KemInputSlotForms::Setup,
        KemInputSlotForms::Issue {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            identity_binding: bindings[0],
        },
    ];
    assert!(inputs[0] < inputs[1]);

    let rules = [
        build_kem_slot_inheritance_rule(KemSlotInheritanceRuleOverrides {
            output_slot: Some(KemOutputSlot::ParameterSet),
            ..Default::default()
        }),
        build_kem_slot_inheritance_rule(KemSlotInheritanceRuleOverrides {
            output_slot: Some(KemOutputSlot::EncapsulatedKey),
            ..Default::default()
        }),
    ];
    assert!(rules[0] < rules[1]);

    let outputs = [
        KemOutputSlotForms::resolve_for_operation(
            KemOperation::Setup,
            CredentialForm::C12MpCat5Asset,
        ),
        KemOutputSlotForms::resolve_for_operation(
            KemOperation::Decapsulate,
            CredentialForm::C12MpCat5Asset,
        ),
    ];
    assert!(outputs[0] < outputs[1]);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
