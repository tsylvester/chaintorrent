//! Unit tests for closed unit-variant identifiers, `KdfIdentifier` suite/wrap/capability projections, `KdfOperationMode`, and `KdfDomainProfile` projections.

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};

use super::{
    ASSET_SEED_CUSTOMIZATION, CAPSULE_COINS_CUSTOMIZATION, DUAL_KEM_COMBINER_CUSTOMIZATION,
    ENVELOPE_STREAM_MASK_CUSTOMIZATION, HOLDER_CUSTODY_CUSTOMIZATION, KDF_OUTPUT_256_BYTES,
    KDF_OUTPUT_512_BYTES, KEM_ENCAPS_CUSTOMIZATION, KdfContextKind, KdfCrashRepetition,
    KdfCrossSlotRelation, KdfDeclarationDomain, KdfDeclarationError, KdfDomainProfile,
    KdfFinalityDeclaration, KdfIdentifier, KdfInheritedSlotProperty, KdfInputSlot, KdfKeyInputKind,
    KdfOperationMode, KdfOutputKind, KdfOutputWidthKind, PAIRING_KEM_HEDGE_CUSTOMIZATION,
    PARAMETER_SET_ISSUANCE_CUSTOMIZATION, PARAMETER_SET_PUBLIC_CUSTOMIZATION,
    PIECE_GROUP_KEY_CUSTOMIZATION, PLAINTEXT_ROOT_KEY_CUSTOMIZATION, PUBLISHER_ROOT_CUSTOMIZATION,
    Q17G_ENVELOPE_WRAP_CUSTOMIZATION, Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION,
    SIDECAR_WRAP_CUSTOMIZATION,
};

fn assert_identifier_set<T>(
    domain: KdfDeclarationDomain,
    all: &[T],
    expected_names: &[&str],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, KdfDeclarationError>,
    from_code: fn(u8) -> Result<T, KdfDeclarationError>,
) where
    T: Copy
        + std::fmt::Debug
        + PartialEq
        + Eq
        + for<'a> TryFrom<&'a str, Error = KdfDeclarationError>
        + TryFrom<u8, Error = KdfDeclarationError>,
{
    assert_eq!(all.len(), expected_names.len(), "ALL length for {domain:?}");
    for (idx, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).expect("closed set index fits u8");
        assert_eq!(name_of(variant), expected_name, "spelling for {domain:?}");
        assert_eq!(code_of(variant), expected_code, "wire_code for {domain:?}");
        assert_eq!(
            from_name(expected_name),
            Ok(variant),
            "try_from_name for {domain:?}"
        );
        assert_eq!(
            T::try_from(expected_name),
            Ok(variant),
            "TryFrom<&str> for {domain:?}"
        );
        assert_eq!(
            from_code(expected_code),
            Ok(variant),
            "try_from_wire_code for {domain:?}"
        );
        assert_eq!(
            T::try_from(expected_code),
            Ok(variant),
            "TryFrom<u8> for {domain:?}"
        );
    }

    let unknown = "unrecognized_identifier_name";
    let expected_name_err = Err(KdfDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: unknown.to_owned(),
    });
    assert_eq!(
        from_name(unknown),
        expected_name_err,
        "unknown name for {domain:?}"
    );
    assert_eq!(
        T::try_from(unknown),
        expected_name_err,
        "TryFrom unknown name for {domain:?}"
    );

    let out_of_range = u8::try_from(all.len().saturating_add(1)).expect("ceiling+1 fits u8");
    for bad_code in [0_u8, out_of_range, u8::MAX] {
        let expected_code_err = Err(KdfDeclarationError::UnknownWireCode {
            domain,
            wire_code: bad_code,
        });
        assert_eq!(
            from_code(bad_code),
            expected_code_err,
            "bad code {bad_code} for {domain:?}"
        );
        assert_eq!(
            T::try_from(bad_code),
            expected_code_err,
            "TryFrom bad code {bad_code} for {domain:?}"
        );
    }
}

macro_rules! check_identifier_set {
    ($domain:expr, $ty:ty, $names:expr) => {
        assert_identifier_set(
            $domain,
            &<$ty>::ALL,
            $names,
            <$ty>::name,
            <$ty>::wire_code,
            <$ty>::try_from_name,
            <$ty>::try_from_wire_code,
        );
    };
}

/// Covers: CR-05, CR-11, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all thirteen closed unit-variant identifier sets expose distinct snake-case spellings, nonzero 1..=N wire codes, round-trip boundary admissions, and typed unknown-name and unknown-wire-code refusals.
/// Arrange: canonical ALL slices and expected snake-case spelling tables across all thirteen closed identifier enums.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> over valid members, unknown names, 0_u8, and out-of-range codes.
/// Assert: every variant matches its exact spelling and nonzero wire code, admits known names and codes, and refuses unknown names, 0_u8, and out-of-range codes with typed KdfDeclarationError variants.
#[test]
fn closed_identifier_sets_enforce_spellings_wire_codes_and_boundary_admissions() {
    // Arrange
    let domain_names = [
        "domain",
        "member",
        "operation_mode",
        "input_slot",
        "domain_profile",
        "output_width_kind",
        "key_input_kind",
        "context_kind",
        "output_kind",
        "finality",
        "crash_repetition",
        "cross_slot_relation",
        "inherited_property",
    ];
    let profile_names = [
        "publisher_root",
        "asset_seed",
        "parameter_set_issuance_seed",
        "parameter_set_public_coins",
        "piece_group_capsule_coins",
        "publisher_piece_group_key",
        "kem_encapsulated_key",
        "alternative_d_dual_kem",
        "sidecar_wrapping_mask",
        "plaintext_root_verification_key",
        "holder_custody_subkey",
        "pairing_kem_hedge_seed",
        "q17g_hybrid_kem",
        "q17g_envelope_wrap_key",
        "envelope_stream_mask",
        "custom_derivation_label",
        "custom_dual_prf_label",
    ];

    // Act
    let domain_count = KdfDeclarationDomain::ALL.len();

    // Assert
    assert_eq!(domain_count, domain_names.len());
    check_identifier_set!(
        KdfDeclarationDomain::Domain,
        KdfDeclarationDomain,
        &domain_names
    );
    check_identifier_set!(
        KdfDeclarationDomain::Member,
        KdfIdentifier,
        &["kmac256", "blake3_keyed"]
    );
    check_identifier_set!(
        KdfDeclarationDomain::OperationMode,
        KdfOperationMode,
        &["domain_separated_derivation", "dual_prf_combine"]
    );
    check_identifier_set!(
        KdfDeclarationDomain::InputSlot,
        KdfInputSlot,
        &["primary_key", "secondary_key", "derivation_context"]
    );
    check_identifier_set!(
        KdfDeclarationDomain::DomainProfile,
        KdfDomainProfile,
        &profile_names
    );
    check_identifier_set!(
        KdfDeclarationDomain::OutputWidthKind,
        KdfOutputWidthKind,
        &[
            "output_bits_256",
            "output_bits_384",
            "output_bits_512",
            "output_bounded_stream",
        ]
    );
    check_identifier_set!(
        KdfDeclarationDomain::KeyInputKind,
        KdfKeyInputKind,
        &[
            "multi_use_secret",
            "single_use_secret",
            "multi_use_encapsulated_key",
            "single_use_encapsulated_key",
        ]
    );
    check_identifier_set!(
        KdfDeclarationDomain::ContextKind,
        KdfContextKind,
        &[
            "bounded_public_transcript",
            "deployment_piece_group",
            "sidecar_parameter_set_group",
            "dual_kem_capsule_transcript",
            "pairwise_session_transcript",
        ]
    );
    check_identifier_set!(
        KdfDeclarationDomain::OutputKind,
        KdfOutputKind,
        &[
            "output_multi_use_secret",
            "output_single_use_secret",
            "output_multi_use_piece_group_key",
            "output_single_use_piece_group_key",
            "output_multi_use_encapsulated_key",
            "output_single_use_encapsulated_key",
        ]
    );
    check_identifier_set!(
        KdfDeclarationDomain::Finality,
        KdfFinalityDeclaration,
        &[
            "no_irreversible_effect",
            "compensable",
            "resumable",
            "terminal",
        ]
    );
    check_identifier_set!(
        KdfDeclarationDomain::CrashRepetition,
        KdfCrashRepetition,
        &["stateless_deterministic", "keyed_idempotent_custody"]
    );
    check_identifier_set!(
        KdfDeclarationDomain::CrossSlotRelation,
        KdfCrossSlotRelation,
        &[
            "dual_kem_lattice_and_bls12_381_halves",
            "q17g_hybrid_ml_kem_1024_and_p384_halves",
            "piece_group_deployment_and_layout_binding",
            "sidecar_wrap_suite_and_credential_agreement",
            "kem_encapsulated_lattice_width_and_form",
            "classical_blake3_excludes_post_quantum_forms",
        ]
    );
    check_identifier_set!(
        KdfDeclarationDomain::InheritedProperty,
        KdfInheritedSlotProperty,
        &[
            "single_use_identity_scope",
            "piece_group_counter_layout_and_identity",
            "parameter_set_digest_binding",
            "dual_kem_entitlement_scope_and_capability",
        ]
    );
} // closed_identifier_sets_enforce_spellings_wire_codes_and_boundary_admissions

/// Covers: CR-05, CR-11, BRANCH-MEMBER-SUITE-AND-WRAP-PROJECTIONS, BRANCH-MEMBER-ADMITS-MODE-AND-CAPABILITY-KMAC256, BRANCH-MEMBER-CONFINE-CLASSICAL-BLAKE3
/// Contract: KdfIdentifier converts bijectively with SuiteKdfIdentifier and SidecarWrapSuiteIdentifier, reports Option H1 post-quantum capability, admits all modes and forms on Kmac256, and confines Blake3Keyed strictly to classical single-key pairing forms.
/// Arrange: KdfIdentifier::Kmac256 and KdfIdentifier::Blake3Keyed together with SuiteKdfIdentifier::ALL, SidecarWrapSuiteIdentifier::ALL, KdfOperationMode::ALL, AlgebraicCapabilityChoice::ALL, and CredentialForm::ALL.
/// Act: evaluate to/from suite and wrap projections, is_post_quantum_capable, admits_operation_mode, admits_capability_choice, and admits_credential_form.
/// Assert: bijections round-trip, Kmac256 returns true for every mode, capability, and credential form, and Blake3Keyed returns true solely for DomainSeparatedDerivation and Bls12_381/Bn254 BonehBoyen* forms.
#[test]
fn kdf_identifier_projects_suites_and_confines_blake3_to_classical_single_key_forms() {
    // Arrange
    let kmac = KdfIdentifier::Kmac256;
    let blake3 = KdfIdentifier::Blake3Keyed;

    // Act
    let kmac_suite = kmac.to_suite_kdf_identifier();
    let blake3_suite = blake3.to_suite_kdf_identifier();
    let kmac_wrap = kmac.to_sidecar_wrap_suite();
    let blake3_wrap = blake3.to_sidecar_wrap_suite();
    let kmac_pq = kmac.is_post_quantum_capable();
    let blake3_pq = blake3.is_post_quantum_capable();

    // Assert
    assert_eq!(kmac_suite, SuiteKdfIdentifier::Kmac256);
    assert_eq!(blake3_suite, SuiteKdfIdentifier::Blake3Keyed);
    assert_eq!(
        KdfIdentifier::from_suite_kdf_identifier(SuiteKdfIdentifier::Kmac256),
        kmac
    );
    assert_eq!(
        KdfIdentifier::from_suite_kdf_identifier(SuiteKdfIdentifier::Blake3Keyed),
        blake3
    );
    assert_eq!(kmac_wrap, SidecarWrapSuiteIdentifier::Kmac256OptionH1);
    assert_eq!(
        blake3_wrap,
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical
    );
    assert_eq!(
        KdfIdentifier::from_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        kmac
    );
    assert_eq!(
        KdfIdentifier::from_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
        blake3
    );
    assert!(kmac_pq);
    assert!(!blake3_pq);

    for mode in KdfOperationMode::ALL {
        assert!(kmac.admits_operation_mode(mode), "Kmac256 admits {mode:?}");
    }
    assert!(blake3.admits_operation_mode(KdfOperationMode::DomainSeparatedDerivation));
    assert!(!blake3.admits_operation_mode(KdfOperationMode::DualPrfCombine));

    for choice in AlgebraicCapabilityChoice::ALL {
        assert!(
            kmac.admits_capability_choice(choice),
            "Kmac256 admits {choice:?}"
        );
        let expected_classical = match choice {
            AlgebraicCapabilityChoice::Bls12_381 | AlgebraicCapabilityChoice::Bn254 => true,
            AlgebraicCapabilityChoice::ModuleLweCat5
            | AlgebraicCapabilityChoice::DualModuleLweBls12_381
            | AlgebraicCapabilityChoice::ModuleLweCat3 => false,
        };
        assert_eq!(
            blake3.admits_capability_choice(choice),
            expected_classical,
            "Blake3Keyed capability {choice:?}"
        );
    }

    for form in CredentialForm::ALL {
        assert!(kmac.admits_credential_form(form), "Kmac256 admits {form:?}");
        let expected_classical = match form {
            CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBls12_381Entitlement
            | CredentialForm::BonehBoyenBn254Asset
            | CredentialForm::BonehBoyenBn254Entitlement => true,
            CredentialForm::C12MpCat5Asset
            | CredentialForm::AlternativeDDualEntitlement
            | CredentialForm::C12MpCat3Asset => false,
        };
        assert_eq!(
            blake3.admits_credential_form(form),
            expected_classical,
            "Blake3Keyed credential form {form:?}"
        );
    }
} // kdf_identifier_projects_suites_and_confines_blake3_to_classical_single_key_forms

struct ProfileProjectionCase {
    profile: KdfDomainProfile,
    mode: KdfOperationMode,
    pq: bool,
    label: Option<&'static str>,
    context_kind: Option<KdfContextKind>,
    fixed_bytes: Option<usize>,
}

impl ProfileProjectionCase {
    const fn new(
        profile: KdfDomainProfile,
        mode: KdfOperationMode,
        pq: bool,
        label: Option<&'static str>,
        context_kind: Option<KdfContextKind>,
        fixed_bytes: Option<usize>,
    ) -> Self {
        Self {
            profile,
            mode,
            pq,
            label,
            context_kind,
            fixed_bytes,
        }
    }
}

/// Covers: CR-05, CR-11, BRANCH-OPERATION-MODE-SECONDARY-KEY, BRANCH-DOMAIN-PROFILE-SINGLE-KEY-PROTOCOL, BRANCH-DOMAIN-PROFILE-DUAL-PRF-PROTOCOL, BRANCH-DOMAIN-PROFILE-CUSTOM-LABEL
/// Contract: KdfOperationMode::requires_secondary_key distinguishes single-key vs dual-PRF modes, and all seventeen KdfDomainProfile variants project deterministic mode, PQ requirement, fixed label, required context kind, and required fixed output bytes.
/// Arrange: table of all seventeen KdfDomainProfile variants and their expected five-field projections alongside KdfOperationMode::ALL.
/// Act: query requires_secondary_key on KdfOperationMode and operation_mode, requires_post_quantum_kdf, fixed_customization_label, required_context_kind, and required_fixed_output_bytes on each profile.
/// Assert: requires_secondary_key is false on DomainSeparatedDerivation and true on DualPrfCombine, and every profile's projections match its normative protocol specification.
#[test]
fn operation_mode_and_domain_profiles_project_deterministic_protocol_rules() {
    // Arrange
    let expected_profiles = [
        ProfileProjectionCase::new(
            KdfDomainProfile::PublisherRoot,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(PUBLISHER_ROOT_CUSTOMIZATION),
            None,
            Some(KDF_OUTPUT_512_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::AssetSeed,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(ASSET_SEED_CUSTOMIZATION),
            None,
            Some(KDF_OUTPUT_512_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::ParameterSetIssuanceSeed,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(PARAMETER_SET_ISSUANCE_CUSTOMIZATION),
            None,
            Some(KDF_OUTPUT_512_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::ParameterSetPublicCoins,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(PARAMETER_SET_PUBLIC_CUSTOMIZATION),
            None,
            Some(KDF_OUTPUT_512_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::PieceGroupCapsuleCoins,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(CAPSULE_COINS_CUSTOMIZATION),
            Some(KdfContextKind::DeploymentPieceGroup),
            Some(KDF_OUTPUT_512_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::PublisherPieceGroupKey,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(PIECE_GROUP_KEY_CUSTOMIZATION),
            Some(KdfContextKind::DeploymentPieceGroup),
            Some(KDF_OUTPUT_256_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::KemEncapsulatedKey,
            KdfOperationMode::DomainSeparatedDerivation,
            true,
            Some(KEM_ENCAPS_CUSTOMIZATION),
            None,
            Some(KDF_OUTPUT_512_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::AlternativeDDualKem,
            KdfOperationMode::DualPrfCombine,
            true,
            Some(DUAL_KEM_COMBINER_CUSTOMIZATION),
            Some(KdfContextKind::DualKemCapsuleTranscript),
            None,
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::SidecarWrappingMask,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(SIDECAR_WRAP_CUSTOMIZATION),
            Some(KdfContextKind::SidecarParameterSetGroup),
            Some(KDF_OUTPUT_256_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::PlaintextRootVerificationKey,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            Some(PLAINTEXT_ROOT_KEY_CUSTOMIZATION),
            None,
            None,
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::HolderCustodySubkey,
            KdfOperationMode::DomainSeparatedDerivation,
            true,
            Some(HOLDER_CUSTODY_CUSTOMIZATION),
            None,
            None,
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::PairingKemHedgeSeed,
            KdfOperationMode::DomainSeparatedDerivation,
            true,
            Some(PAIRING_KEM_HEDGE_CUSTOMIZATION),
            Some(KdfContextKind::PairwiseSessionTranscript),
            Some(KDF_OUTPUT_256_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::Q17gHybridKem,
            KdfOperationMode::DualPrfCombine,
            true,
            Some(Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION),
            Some(KdfContextKind::PairwiseSessionTranscript),
            None,
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::Q17gEnvelopeWrapKey,
            KdfOperationMode::DomainSeparatedDerivation,
            true,
            Some(Q17G_ENVELOPE_WRAP_CUSTOMIZATION),
            Some(KdfContextKind::PairwiseSessionTranscript),
            Some(KDF_OUTPUT_256_BYTES),
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::EnvelopeStreamMask,
            KdfOperationMode::DomainSeparatedDerivation,
            true,
            Some(ENVELOPE_STREAM_MASK_CUSTOMIZATION),
            None,
            None,
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::CustomDerivationLabel,
            KdfOperationMode::DomainSeparatedDerivation,
            false,
            None,
            None,
            None,
        ),
        ProfileProjectionCase::new(
            KdfDomainProfile::CustomDualPrfLabel,
            KdfOperationMode::DualPrfCombine,
            true,
            None,
            Some(KdfContextKind::PairwiseSessionTranscript),
            None,
        ),
    ];

    // Act
    let single_requires_secondary =
        KdfOperationMode::DomainSeparatedDerivation.requires_secondary_key();
    let dual_requires_secondary = KdfOperationMode::DualPrfCombine.requires_secondary_key();

    // Assert
    assert!(!single_requires_secondary);
    assert!(dual_requires_secondary);

    for case in expected_profiles {
        assert_eq!(
            case.profile.operation_mode(),
            case.mode,
            "mode for {:?}",
            case.profile
        );
        assert_eq!(
            case.profile.requires_post_quantum_kdf(),
            case.pq,
            "pq flag for {:?}",
            case.profile
        );
        assert_eq!(
            case.profile.fixed_customization_label(),
            case.label,
            "label for {:?}",
            case.profile
        );
        assert_eq!(
            case.profile.required_context_kind(),
            case.context_kind,
            "context for {:?}",
            case.profile
        );
        assert_eq!(
            case.profile.required_fixed_output_bytes(),
            case.fixed_bytes,
            "fixed bytes for {:?}",
            case.profile
        );
    }
} // operation_mode_and_domain_profiles_project_deterministic_protocol_rules
