//! Unit tests for static classical `BLAKE3` KDF member declaration assembly, read-only accessors,
//! classical confinement predicates, closed-set ordering, and `test-support` builders/mocks.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use crate::settings::{Blake3KeyedSettingsOverrides, build_blake3_keyed_settings};
use kdf_port::declaration::{
    ALL_KEY_INPUT_KINDS, BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS,
    BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES, BLAKE3_KEYED_ACCEPTED_OPERATION_MODES,
    BLAKE3_KEYED_CROSS_SLOT_RELATIONS, KdfContextKind, KdfCrashRepetition, KdfDeclarationError,
    KdfDomainProfile, KdfFinalityDeclaration, KdfIdentifier, KdfOperationMode,
    MAX_KDF_CONTEXT_BYTES, MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES, MAX_KDF_OUTPUT_BYTES,
    MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};

use super::{
    BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES, BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS,
    BLAKE3_KEYED_KDF_IDENTIFIER, BLAKE3_KEYED_SIDECAR_WRAP_SUITE, BLAKE3_KEYED_SUITE_KDF,
    Blake3KeyedInnerSelections, Blake3KeyedKdfDeclaration, Blake3KeyedKdfDeclarationOverrides,
    DeclareMemberDepsOverrides, DeclareMemberErrorReturn, DeclareMemberFn,
    DeclareMemberParamsOverrides, DeclareMemberPayload, DeclareMemberPayloadOverrides,
    DeclareMemberSuccessReturn, DeclareMemberSuccessReturnOverrides,
    build_blake3_keyed_kdf_declaration, build_declare_member_deps, build_declare_member_params,
    build_declare_member_payload, build_declare_member_success_return, declare_member,
    mock_declare_member,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn stable_hash<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Covers: CR-05@v2, CR-11, BRANCH-INNER-SELECTIONS-NONE
/// Contract: Blake3KeyedInnerSelections::ALL holds solely None, name() maps None to "none", and inner_family_count() returns 0.
/// Arrange: Blake3KeyedInnerSelections::ALL and Blake3KeyedInnerSelections::None.
/// Act: evaluate name() and inner_family_count() on None and inspect ALL.
/// Assert: ALL equals [None], name() equals "none", and inner_family_count() equals 0.
#[test]
fn inner_selections_none_maps_spelling_and_zero_inner_family_count() {
    // Arrange
    let all = Blake3KeyedInnerSelections::ALL;
    let selection = Blake3KeyedInnerSelections::None;

    // Act
    let name = selection.name();
    let count = selection.inner_family_count();

    // Assert
    assert_eq!(all, [Blake3KeyedInnerSelections::None]);
    assert_eq!(name, "none");
    assert_eq!(count, 0_usize);
} // inner_selections_none_maps_spelling_and_zero_inner_family_count

/// Covers: CR-05@v2, CR-11, BRANCH-DECLARE-MEMBER-STATIC-CLASSICAL
/// Contract: declare_member binds admitted Blake3KeyedSettings to the canonical classical KdfMemberDeclaration and Blake3KeyedInnerSelections::None while conforming to DeclareMemberFn with Send + Sync + 'static DeclareMemberErrorReturn.
/// Arrange: built fieldless deps/params, payload carrying admitted Blake3KeyedSettings, DeclareMemberFn pointers for production and mock_declare_member, and canonical KdfIdentifier::Blake3Keyed declaration.
/// Act: invoke declare_member and mock_declare_member through DeclareMemberFn and inspect every capability set, byte bound, finality, crash-repetition, and refusal flag on port_declaration().
/// Assert: production, mock, and builder calls return identical Ok(DeclareMemberSuccessReturn) whose port_declaration() equals canonical Blake3Keyed declaration with canonical capability sets, empty secondary key kinds, canonical byte bounds, NoIrreversibleEffect, StatelessDeterministic, can_raise_post_admission_refusal == true, post_effect_refusal_possible == false, and Send + Sync + 'static error alias matching KdfDeclarationError.
#[test]
fn declare_member_assembles_canonical_classical_blake3_declaration() {
    // Arrange
    assert_send_sync_static::<DeclareMemberErrorReturn>();
    assert_send_sync_static::<Blake3KeyedKdfDeclaration>();
    let deps = build_declare_member_deps(DeclareMemberDepsOverrides::default());
    let params = build_declare_member_params(DeclareMemberParamsOverrides::default());
    let settings = build_blake3_keyed_settings(Blake3KeyedSettingsOverrides::default());
    let payload = build_declare_member_payload(DeclareMemberPayloadOverrides {
        settings: Some(settings),
    });
    let prod_fn: DeclareMemberFn = declare_member;
    let mock_fn: DeclareMemberFn = mock_declare_member;
    let canonical_port_decl = KdfIdentifier::Blake3Keyed
        .canonical_declaration()
        .expect("canonical Blake3Keyed port declaration must succeed");

    // Act
    let prod_result = prod_fn(&deps, params, payload);
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    let prod_success = prod_result.expect("declare_member must succeed for admitted settings");
    let mock_success = mock_result.expect("mock_declare_member must succeed");
    assert_eq!(prod_success, mock_success);
    assert_eq!(
        prod_success,
        build_declare_member_success_return(DeclareMemberSuccessReturnOverrides {
            declaration: Some(build_blake3_keyed_kdf_declaration(
                Blake3KeyedKdfDeclarationOverrides {
                    settings: Some(settings),
                }
            )),
        })
    );
    let port_decl = prod_success.declaration.port_declaration();
    assert_eq!(port_decl, &canonical_port_decl);
    assert_eq!(port_decl.member(), KdfIdentifier::Blake3Keyed);
    assert_eq!(
        port_decl.accepted_operation_modes(),
        &BLAKE3_KEYED_ACCEPTED_OPERATION_MODES
            .iter()
            .copied()
            .collect()
    );
    assert_eq!(
        port_decl.accepted_domain_profiles(),
        &BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES
            .iter()
            .copied()
            .collect()
    );
    assert_eq!(
        port_decl.accepted_primary_key_kinds(),
        &ALL_KEY_INPUT_KINDS.iter().copied().collect()
    );
    assert!(port_decl.accepted_secondary_key_kinds().is_empty());
    assert_eq!(
        port_decl.accepted_context_kinds(),
        &BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS
            .iter()
            .copied()
            .collect()
    );
    assert_eq!(
        port_decl.required_cross_slot_relations(),
        &BLAKE3_KEYED_CROSS_SLOT_RELATIONS.iter().copied().collect()
    );
    assert_eq!(port_decl.min_key_bytes(), MIN_KDF_KEY_BYTES);
    assert_eq!(port_decl.max_key_bytes(), MAX_KDF_KEY_BYTES);
    assert_eq!(
        port_decl.min_customization_bytes(),
        MIN_KDF_CUSTOMIZATION_BYTES
    );
    assert_eq!(
        port_decl.max_customization_bytes(),
        MAX_KDF_CUSTOMIZATION_BYTES
    );
    assert_eq!(port_decl.max_context_bytes(), MAX_KDF_CONTEXT_BYTES);
    assert_eq!(port_decl.min_output_bytes(), MIN_KDF_OUTPUT_BYTES);
    assert_eq!(port_decl.max_output_bytes(), MAX_KDF_OUTPUT_BYTES);
    assert_eq!(
        port_decl.finality(),
        KdfFinalityDeclaration::NoIrreversibleEffect
    );
    assert_eq!(
        port_decl.crash_repetition(),
        KdfCrashRepetition::StatelessDeterministic
    );
    assert!(port_decl.can_raise_post_admission_refusal());
    assert!(!port_decl.post_effect_refusal_possible());
    let sample_err: DeclareMemberErrorReturn = KdfDeclarationError::EmptyCustomDomainLabel;
    assert_eq!(sample_err, KdfDeclarationError::EmptyCustomDomainLabel);
} // declare_member_assembles_canonical_classical_blake3_declaration

/// Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-ACCESSORS
/// Contract: Blake3KeyedKdfDeclaration accessors project settings, Blake3Keyed member identity, classical suite_kdf and sidecar_wrap_suite, None inner_selections, borrowed port_declaration, and owned into_port_declaration consistent with static classical constants.
/// Arrange: admitted Blake3KeyedSettings and validated Blake3KeyedKdfDeclaration built from it.
/// Act: read settings(), member(), suite_kdf(), sidecar_wrap_suite(), inner_selections(), port_declaration(), and consume into_port_declaration().
/// Assert: every accessor matches its expected classical constant and projection, suite_kdf is non-PQ, static capability/credential slices match ascending Ord/wire_code order, and into_port_declaration() equals the borrowed port_declaration().
#[test]
fn declaration_accessors_project_bound_classical_fields_and_owned_port_declaration() {
    // Arrange
    let settings = build_blake3_keyed_settings(Blake3KeyedSettingsOverrides::default());
    let declaration = build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides {
        settings: Some(settings),
    });

    // Act
    let projected_settings = declaration.settings();
    let member = declaration.member();
    let suite_kdf = declaration.suite_kdf();
    let sidecar_wrap_suite = declaration.sidecar_wrap_suite();
    let inner_selections = declaration.inner_selections();
    let borrowed_port_decl = declaration.port_declaration().clone();
    let owned_port_decl = declaration.into_port_declaration();

    // Assert
    assert_eq!(projected_settings, settings);
    assert_eq!(member, BLAKE3_KEYED_KDF_IDENTIFIER);
    assert_eq!(member, KdfIdentifier::Blake3Keyed);
    assert_eq!(suite_kdf, BLAKE3_KEYED_SUITE_KDF);
    assert_eq!(suite_kdf, SuiteKdfIdentifier::Blake3Keyed);
    assert!(!suite_kdf.is_option_h1_post_quantum_capable());
    assert_eq!(sidecar_wrap_suite, BLAKE3_KEYED_SIDECAR_WRAP_SUITE);
    assert_eq!(
        sidecar_wrap_suite,
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical
    );
    assert_eq!(inner_selections, Blake3KeyedInnerSelections::None);
    assert_eq!(owned_port_decl, borrowed_port_decl);
    assert_eq!(
        BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES,
        [
            AlgebraicCapabilityChoice::Bls12_381,
            AlgebraicCapabilityChoice::Bn254,
        ]
    );
    assert!(
        BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code())
    );
    assert_eq!(
        BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS,
        [
            CredentialForm::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement,
            CredentialForm::BonehBoyenBn254Asset,
            CredentialForm::BonehBoyenBn254Entitlement,
        ]
    );
    assert!(
        BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code())
    );
} // declaration_accessors_project_bound_classical_fields_and_owned_port_declaration

/// Covers: CR-05@v2, CR-11, BRANCH-ADMIT-OPERATION-MODE-DOMAIN-SEPARATED, BRANCH-REFUSE-OPERATION-MODE-DUAL-PRF
/// Contract: admits_operation_mode admits DomainSeparatedDerivation and refuses DualPrfCombine across all closed KdfOperationMode variants.
/// Arrange: a validated Blake3KeyedKdfDeclaration and KdfOperationMode::ALL.
/// Act: evaluate admits_operation_mode for every variant in KdfOperationMode::ALL.
/// Assert: DomainSeparatedDerivation returns true, DualPrfCombine returns false, admitted modes equal BLAKE3_KEYED_ACCEPTED_OPERATION_MODES, and refused modes equal [DualPrfCombine].
#[test]
fn admits_operation_mode_accepts_domain_separated_and_refuses_dual_prf() {
    // Arrange
    let declaration =
        build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());

    // Act
    let admitted: Vec<KdfOperationMode> = KdfOperationMode::ALL
        .into_iter()
        .filter(|&mode| declaration.admits_operation_mode(mode))
        .collect();
    let refused: Vec<KdfOperationMode> = KdfOperationMode::ALL
        .into_iter()
        .filter(|&mode| !declaration.admits_operation_mode(mode))
        .collect();

    // Assert
    assert!(declaration.admits_operation_mode(KdfOperationMode::DomainSeparatedDerivation));
    assert!(!declaration.admits_operation_mode(KdfOperationMode::DualPrfCombine));
    assert_eq!(admitted, BLAKE3_KEYED_ACCEPTED_OPERATION_MODES);
    assert_eq!(refused, [KdfOperationMode::DualPrfCombine]);
} // admits_operation_mode_accepts_domain_separated_and_refuses_dual_prf

/// Covers: CR-05@v2, CR-11, BRANCH-ADMIT-CLASSICAL-DOMAIN-PROFILE, BRANCH-REFUSE-POST-QUANTUM-OR-DUAL-PRF-DOMAIN-PROFILE
/// Contract: admits_domain_profile admits the nine classical-eligible single-key profiles in BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES and refuses all eight post-quantum or dual-PRF profiles.
/// Arrange: a validated Blake3KeyedKdfDeclaration and KdfDomainProfile::ALL.
/// Act: partition KdfDomainProfile::ALL via admits_domain_profile.
/// Assert: admitted profiles equal BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES (9 profiles) and refused profiles equal the exact 8 post-quantum/dual-PRF profiles.
#[test]
fn admits_domain_profile_accepts_nine_classical_profiles_and_refuses_pq_and_dual_prf() {
    // Arrange
    let declaration =
        build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());
    let expected_refused = [
        KdfDomainProfile::KemEncapsulatedKey,
        KdfDomainProfile::AlternativeDDualKem,
        KdfDomainProfile::HolderCustodySubkey,
        KdfDomainProfile::PairingKemHedgeSeed,
        KdfDomainProfile::Q17gHybridKem,
        KdfDomainProfile::Q17gEnvelopeWrapKey,
        KdfDomainProfile::EnvelopeStreamMask,
        KdfDomainProfile::CustomDualPrfLabel,
    ];

    // Act
    let admitted: Vec<KdfDomainProfile> = KdfDomainProfile::ALL
        .into_iter()
        .filter(|&profile| declaration.admits_domain_profile(profile))
        .collect();
    let refused: Vec<KdfDomainProfile> = KdfDomainProfile::ALL
        .into_iter()
        .filter(|&profile| !declaration.admits_domain_profile(profile))
        .collect();

    // Assert
    assert_eq!(admitted, BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES);
    assert_eq!(admitted.len(), 9_usize);
    assert_eq!(refused, expected_refused);
    assert_eq!(refused.len(), 8_usize);
} // admits_domain_profile_accepts_nine_classical_profiles_and_refuses_pq_and_dual_prf

/// Covers: CR-05@v2, CR-11, BRANCH-ADMIT-CLASSICAL-CAPABILITY-CHOICE, BRANCH-REFUSE-POST-QUANTUM-OR-HYBRID-CAPABILITY-CHOICE
/// Contract: admits_capability_choice admits Bls12_381 and Bn254 and refuses ModuleLweCat5, DualModuleLweBls12_381, and ModuleLweCat3.
/// Arrange: a validated Blake3KeyedKdfDeclaration and AlgebraicCapabilityChoice::ALL.
/// Act: partition AlgebraicCapabilityChoice::ALL via admits_capability_choice.
/// Assert: admitted choices equal BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES and refused choices equal [ModuleLweCat5, DualModuleLweBls12_381, ModuleLweCat3].
#[test]
fn admits_capability_choice_accepts_classical_pairings_and_refuses_pq_and_hybrid() {
    // Arrange
    let declaration =
        build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());
    let expected_refused = [
        AlgebraicCapabilityChoice::ModuleLweCat5,
        AlgebraicCapabilityChoice::DualModuleLweBls12_381,
        AlgebraicCapabilityChoice::ModuleLweCat3,
    ];

    // Act
    let admitted: Vec<AlgebraicCapabilityChoice> = AlgebraicCapabilityChoice::ALL
        .into_iter()
        .filter(|&choice| declaration.admits_capability_choice(choice))
        .collect();
    let refused: Vec<AlgebraicCapabilityChoice> = AlgebraicCapabilityChoice::ALL
        .into_iter()
        .filter(|&choice| !declaration.admits_capability_choice(choice))
        .collect();

    // Assert
    assert_eq!(admitted, BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES);
    assert_eq!(refused, expected_refused);
} // admits_capability_choice_accepts_classical_pairings_and_refuses_pq_and_hybrid

/// Covers: CR-05@v2, CR-11, BRANCH-ADMIT-CLASSICAL-CREDENTIAL-FORM, BRANCH-REFUSE-POST-QUANTUM-OR-HYBRID-CREDENTIAL-FORM
/// Contract: admits_credential_form admits all four classical BonehBoyen forms and refuses C12MpCat5Asset, AlternativeDDualEntitlement, and C12MpCat3Asset.
/// Arrange: a validated Blake3KeyedKdfDeclaration and CredentialForm::ALL.
/// Act: partition CredentialForm::ALL via admits_credential_form.
/// Assert: admitted forms equal BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS and refused forms equal [C12MpCat5Asset, AlternativeDDualEntitlement, C12MpCat3Asset].
#[test]
fn admits_credential_form_accepts_classical_boneh_boyen_and_refuses_pq_and_hybrid() {
    // Arrange
    let declaration =
        build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());
    let expected_refused = [
        CredentialForm::C12MpCat5Asset,
        CredentialForm::AlternativeDDualEntitlement,
        CredentialForm::C12MpCat3Asset,
    ];

    // Act
    let admitted: Vec<CredentialForm> = CredentialForm::ALL
        .into_iter()
        .filter(|&form| declaration.admits_credential_form(form))
        .collect();
    let refused: Vec<CredentialForm> = CredentialForm::ALL
        .into_iter()
        .filter(|&form| !declaration.admits_credential_form(form))
        .collect();

    // Assert
    assert_eq!(admitted, BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS);
    assert_eq!(refused, expected_refused);
} // admits_credential_form_accepts_classical_boneh_boyen_and_refuses_pq_and_hybrid

/// Covers: CR-05@v2, CR-11, BRANCH-ADMIT-CLASSICAL-CONTEXT-KIND, BRANCH-REFUSE-NON-CLASSICAL-CONTEXT-KIND
/// Contract: admits_context_kind admits BoundedPublicTranscript, DeploymentPieceGroup, and SidecarParameterSetGroup and refuses DualKemCapsuleTranscript and PairwiseSessionTranscript.
/// Arrange: a validated Blake3KeyedKdfDeclaration and KdfContextKind::ALL.
/// Act: partition KdfContextKind::ALL via admits_context_kind.
/// Assert: admitted context kinds equal BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS and refused kinds equal [DualKemCapsuleTranscript, PairwiseSessionTranscript].
#[test]
fn admits_context_kind_accepts_classical_contexts_and_refuses_non_classical_transcripts() {
    // Arrange
    let declaration =
        build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());
    let expected_refused = [
        KdfContextKind::DualKemCapsuleTranscript,
        KdfContextKind::PairwiseSessionTranscript,
    ];

    // Act
    let admitted: Vec<KdfContextKind> = KdfContextKind::ALL
        .into_iter()
        .filter(|&kind| declaration.admits_context_kind(kind))
        .collect();
    let refused: Vec<KdfContextKind> = KdfContextKind::ALL
        .into_iter()
        .filter(|&kind| !declaration.admits_context_kind(kind))
        .collect();

    // Assert
    assert_eq!(admitted, BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS);
    assert_eq!(refused, expected_refused);
} // admits_context_kind_accepts_classical_contexts_and_refuses_non_classical_transcripts

/// Covers: CR-05@v2, CR-11, BRANCH-ADMIT-SIDECAR-WRAP-SUITE-CLASSICAL, BRANCH-REFUSE-SIDECAR-WRAP-SUITE-KMAC256
/// Contract: admits_sidecar_wrap_suite admits Blake3KeyedClassical and refuses Kmac256OptionH1 across SidecarWrapSuiteIdentifier::ALL.
/// Arrange: a validated Blake3KeyedKdfDeclaration and SidecarWrapSuiteIdentifier::ALL.
/// Act: partition SidecarWrapSuiteIdentifier::ALL via admits_sidecar_wrap_suite.
/// Assert: Blake3KeyedClassical returns true, Kmac256OptionH1 returns false, admitted equals [Blake3KeyedClassical], and refused equals [Kmac256OptionH1].
#[test]
fn admits_sidecar_wrap_suite_accepts_classical_blake3_and_refuses_kmac256_option_h1() {
    // Arrange
    let declaration =
        build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());

    // Act
    let admitted: Vec<SidecarWrapSuiteIdentifier> = SidecarWrapSuiteIdentifier::ALL
        .into_iter()
        .filter(|&suite| declaration.admits_sidecar_wrap_suite(suite))
        .collect();
    let refused: Vec<SidecarWrapSuiteIdentifier> = SidecarWrapSuiteIdentifier::ALL
        .into_iter()
        .filter(|&suite| !declaration.admits_sidecar_wrap_suite(suite))
        .collect();

    // Assert
    assert!(
        declaration.admits_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Blake3KeyedClassical)
    );
    assert!(!declaration.admits_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Kmac256OptionH1));
    assert_eq!(admitted, [SidecarWrapSuiteIdentifier::Blake3KeyedClassical]);
    assert_eq!(refused, [SidecarWrapSuiteIdentifier::Kmac256OptionH1]);
} // admits_sidecar_wrap_suite_accepts_classical_blake3_and_refuses_kmac256_option_h1

/// Covers: CR-05@v2, CR-11, BRANCH-CLOSED-SET-ORDER
/// Contract: derived PartialOrd/Ord, Hash, and BTreeSet ordering across Blake3KeyedInnerSelections, DeclareMemberPayload, Blake3KeyedKdfDeclaration, and DeclareMemberSuccessReturn are deterministic and match Blake3KeyedInnerSelections::ALL.
/// Arrange: built instances of Blake3KeyedInnerSelections, DeclareMemberPayload, Blake3KeyedKdfDeclaration, and DeclareMemberSuccessReturn along with clones.
/// Act: evaluate cmp(), partial_cmp(), stable_hash(), and BTreeSet insertion/iteration across all four value types.
/// Assert: each equal pair compares Ordering::Equal with matching hashes, and BTreeSet iteration yields canonical deterministic singleton order matching ALL.
#[test]
fn closed_set_ordering_is_deterministic_across_declaration_value_objects() {
    // Arrange
    let inner_a = Blake3KeyedInnerSelections::None;
    let inner_b = Blake3KeyedInnerSelections::None;
    let payload_a = build_declare_member_payload(DeclareMemberPayloadOverrides::default());
    let payload_b = build_declare_member_payload(DeclareMemberPayloadOverrides::default());
    let decl_a = build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());
    let decl_b = build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default());
    let success_a =
        build_declare_member_success_return(DeclareMemberSuccessReturnOverrides::default());
    let success_b =
        build_declare_member_success_return(DeclareMemberSuccessReturnOverrides::default());

    // Act
    let inner_set: Vec<Blake3KeyedInnerSelections> =
        BTreeSet::from([inner_a, inner_b]).into_iter().collect();
    let payload_set: Vec<DeclareMemberPayload> =
        BTreeSet::from([payload_a, payload_b]).into_iter().collect();
    let decl_set: Vec<Blake3KeyedKdfDeclaration> = BTreeSet::from([decl_a.clone(), decl_b.clone()])
        .into_iter()
        .collect();
    let success_set: Vec<DeclareMemberSuccessReturn> =
        BTreeSet::from([success_a.clone(), success_b.clone()])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(inner_a.cmp(&inner_b), Ordering::Equal);
    assert_eq!(inner_a.partial_cmp(&inner_b), Some(Ordering::Equal));
    assert_eq!(stable_hash(&inner_a), stable_hash(&inner_b));
    assert_eq!(inner_set, Blake3KeyedInnerSelections::ALL.to_vec());

    assert_eq!(payload_a.cmp(&payload_b), Ordering::Equal);
    assert_eq!(payload_a.partial_cmp(&payload_b), Some(Ordering::Equal));
    assert_eq!(stable_hash(&payload_a), stable_hash(&payload_b));
    assert_eq!(payload_set, vec![payload_a]);

    assert_eq!(decl_a.cmp(&decl_b), Ordering::Equal);
    assert_eq!(decl_a.partial_cmp(&decl_b), Some(Ordering::Equal));
    assert_eq!(stable_hash(&decl_a), stable_hash(&decl_b));
    assert_eq!(decl_set, vec![decl_a]);

    assert_eq!(success_a.cmp(&success_b), Ordering::Equal);
    assert_eq!(success_a.partial_cmp(&success_b), Some(Ordering::Equal));
    assert_eq!(stable_hash(&success_a), stable_hash(&success_b));
    assert_eq!(success_set, vec![success_a]);
} // closed_set_ordering_is_deterministic_across_declaration_value_objects
