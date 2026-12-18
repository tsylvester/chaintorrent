//! Unit tests for closed-set ordering, identifier spellings and wire discriminants, `DerivationRole` metadata, and `DerivationContextForm` projections.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hashing_port::declaration::{HashingIdentifier, HashingSecurityTier};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

use super::{
    DeploymentInvariantField, DerivationContextError, DerivationContextForm, DerivationRole,
    DerivationScopeTier, DerivationTranscriptRequest, DerivationTranscriptVersion,
    DeriveContextMaterialParamsOverrides, NonceDisjointnessClassification,
    build_derive_context_material_params,
};

/// Covers: CR-05, CR-11, FF-04, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays on parameterless closed enums ascend strictly in Ord and nonzero wire discriminant order, match BTreeSet iteration, and parameterized closed-set enums/structs order by variant then carried fields.
/// Arrange: ALL slices for DerivationTranscriptVersion, DerivationScopeTier, DerivationRole, NonceDisjointnessClassification, and DeploymentInvariantField, plus parameterized DerivationContextForm, DerivationTranscriptRequest, and DeriveContextMaterialParams values.
/// Act: compare adjacent ALL pairs, collect BTreeSet orderings, and compare parameterized variants and differing fields.
/// Assert: every wire_tag/wire_code is >= 1 and strictly ascending, BTreeSet iteration equals ALL, and parameterized values order strictly by variant then field.
#[test]
fn closed_set_enums_and_parameterized_descriptors_order_canonically() {
    // Arrange
    let form_root_cat5 = DerivationContextForm::PublisherHierarchyRoot {
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let form_root_bls = DerivationContextForm::PublisherHierarchyRoot {
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let form_asset = DerivationContextForm::AssetSetup {
        role: DerivationRole::AssetSeed,
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let form_deployment_group = DerivationContextForm::DeploymentGroupKey {
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let form_param_set_group = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let req_pub_digest = DerivationTranscriptRequest::PublicDigest64;
    let req_pub_xof_16 = DerivationTranscriptRequest::PublicXofStream {
        output_byte_length: 16,
    };
    let req_pub_xof_32 = DerivationTranscriptRequest::PublicXofStream {
        output_byte_length: 32,
    };
    let req_sec_digest = DerivationTranscriptRequest::SecretDigest64 {
        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 64,
        },
    };
    let req_sec_xof = DerivationTranscriptRequest::SecretXofMaterial {
        output_secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    let params_ct = build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
        hashing_identifier: Some(HashingIdentifier::CtMerkle),
        expected_context_form: Some(form_root_cat5),
        request: Some(req_pub_digest),
    });
    let params_bao = build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
        hashing_identifier: Some(HashingIdentifier::Blake3Bao),
        expected_context_form: Some(form_root_cat5),
        request: Some(req_pub_digest),
    });

    // Act
    let version_ordered: Vec<DerivationTranscriptVersion> =
        BTreeSet::from(DerivationTranscriptVersion::ALL)
            .into_iter()
            .collect();
    let tier_ordered: Vec<DerivationScopeTier> = BTreeSet::from(DerivationScopeTier::ALL)
        .into_iter()
        .collect();
    let role_ordered: Vec<DerivationRole> =
        BTreeSet::from(DerivationRole::ALL).into_iter().collect();
    let disjoint_ordered: Vec<NonceDisjointnessClassification> =
        BTreeSet::from(NonceDisjointnessClassification::ALL)
            .into_iter()
            .collect();
    let field_ordered: Vec<DeploymentInvariantField> =
        BTreeSet::from(DeploymentInvariantField::ALL)
            .into_iter()
            .collect();

    // Assert
    assert_eq!(DerivationTranscriptVersion::V1.wire_tag(), 1_u8);
    assert_eq!(version_ordered, DerivationTranscriptVersion::ALL);
    assert_eq!(tier_ordered, DerivationScopeTier::ALL);
    assert_eq!(role_ordered, DerivationRole::ALL);
    assert_eq!(disjoint_ordered, NonceDisjointnessClassification::ALL);
    assert_eq!(field_ordered, DeploymentInvariantField::ALL);
    for pair in DerivationScopeTier::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() >= 1_u8 && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in DerivationRole::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() >= 1_u8 && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in NonceDisjointnessClassification::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() >= 1_u8 && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in DeploymentInvariantField::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() >= 1_u8 && pair[0].wire_code() < pair[1].wire_code());
    }
    assert!(
        form_root_cat5 < form_root_bls
            && form_root_bls < form_asset
            && form_asset < form_deployment_group
            && form_deployment_group < form_param_set_group
    );
    assert!(
        req_pub_digest < req_pub_xof_16
            && req_pub_xof_16 < req_pub_xof_32
            && req_pub_xof_32 < req_sec_digest
            && req_sec_digest < req_sec_xof
    );
    assert!(params_ct < params_bao);
} // closed_set_enums_and_parameterized_descriptors_order_canonically

/// Covers: CR-05, CR-11, FF-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-DISCRIMINANT, BRANCH-ROLE-CUSTOMIZATION-AND-TIER-CLASSIFICATION
/// Contract: every closed identifier maps to a distinct lowercase snake-case spelling and nonzero u8 discriminant, and DerivationRole maps each variant to its frozen customization tag and tier predicates.
/// Arrange: ALL arrays across DerivationTranscriptVersion, DerivationScopeTier, DerivationRole, NonceDisjointnessClassification, and DeploymentInvariantField.
/// Act: project spellings, wire discriminants, domain_customization_tag, scope_tier, and boolean classifications across every variant.
/// Assert: all spellings and wire codes within each closed set are distinct, tags match protocol constants within MAX_HASHING_DOMAIN_TAG_BYTES, and role predicates match declared subsets.
#[test]
fn closed_identifier_spellings_wire_discriminants_and_role_classifications_match_contract() {
    // Arrange
    let expected_role_table = [
        (
            DerivationRole::PublisherRoot,
            "publisher_root",
            1_u8,
            &b"ct.publisher-root.v1"[..],
            DerivationScopeTier::PublisherHierarchyRoot,
            true,
            false,
            false,
        ),
        (
            DerivationRole::AssetSeed,
            "asset_seed",
            2_u8,
            &b"ct.asset-seed.v1"[..],
            DerivationScopeTier::AssetSetup,
            true,
            false,
            false,
        ),
        (
            DerivationRole::IssuanceSecretSeed,
            "issuance_secret_seed",
            3_u8,
            &b"ct.publisher-issuance-secret.v1"[..],
            DerivationScopeTier::AssetSetup,
            true,
            false,
            false,
        ),
        (
            DerivationRole::ParameterSetPublicCoins,
            "parameter_set_public_coins",
            4_u8,
            &b"ct.publisher-parameter-set-public.v1"[..],
            DerivationScopeTier::AssetSetup,
            true,
            false,
            false,
        ),
        (
            DerivationRole::PublisherCapsuleCoins,
            "publisher_capsule_coins",
            5_u8,
            &b"ct.publisher-capsule-coins.v1"[..],
            DerivationScopeTier::ParameterSetGroup,
            true,
            false,
            true,
        ),
        (
            DerivationRole::PublisherPieceGroupKey,
            "publisher_piece_group_key",
            6_u8,
            &b"ct.publisher-piece-group-key.v1"[..],
            DerivationScopeTier::DeploymentGroupKey,
            true,
            false,
            true,
        ),
        (
            DerivationRole::KemEncapsulation,
            "kem_encapsulation",
            7_u8,
            &b"ct.kem.encaps.v1"[..],
            DerivationScopeTier::ParameterSetGroup,
            false,
            false,
            true,
        ),
        (
            DerivationRole::SidecarKeyWrap,
            "sidecar_key_wrap",
            8_u8,
            &b"ct.sidecar-wrap.v1"[..],
            DerivationScopeTier::ParameterSetGroup,
            false,
            false,
            true,
        ),
        (
            DerivationRole::DualKemCombine,
            "dual_kem_combine",
            9_u8,
            &b"ct.dual-kem.v1"[..],
            DerivationScopeTier::ParameterSetGroup,
            false,
            true,
            true,
        ),
    ];

    // Act
    let version_pair = (
        DerivationTranscriptVersion::V1.name(),
        DerivationTranscriptVersion::V1.wire_tag(),
    );
    let tier_names: Vec<(&'static str, u8)> = DerivationScopeTier::ALL
        .iter()
        .map(|t| (t.name(), t.wire_code()))
        .collect();
    let disjoint_names: Vec<(&'static str, u8)> = NonceDisjointnessClassification::ALL
        .iter()
        .map(|c| (c.name(), c.wire_code()))
        .collect();
    let field_names: Vec<(&'static str, u8)> = DeploymentInvariantField::ALL
        .iter()
        .map(|f| (f.name(), f.wire_code()))
        .collect();

    // Assert
    assert_eq!(version_pair, ("v1", 1_u8));
    assert_eq!(
        tier_names,
        vec![
            ("publisher_hierarchy_root", 1_u8),
            ("asset_setup", 2_u8),
            ("deployment_group_key", 3_u8),
            ("parameter_set_group", 4_u8),
        ]
    );
    assert_eq!(
        disjoint_names,
        vec![
            ("distinct_deployments", 1_u8),
            ("disjoint_group_counter_spans", 2_u8),
            ("separated_role_or_parameter_set", 3_u8),
        ]
    );
    assert_eq!(
        field_names,
        vec![
            ("compatibility_suite", 1_u8),
            ("authority_posture", 2_u8),
            ("credential_form", 3_u8),
            ("counter_layout", 4_u8),
            ("initialization_vector", 5_u8),
            ("geometry", 6_u8),
            ("commitment_scheme", 7_u8),
            ("ciphertext_root", 8_u8),
            ("plaintext_commitment", 9_u8),
        ]
    );
    for (role, name, code, tag, tier, req_pub, req_dual, binds_span) in expected_role_table {
        assert_eq!(role.name(), name);
        assert_eq!(role.wire_code(), code);
        assert_eq!(role.domain_customization_tag(), tag);
        assert!(!role.domain_customization_tag().is_empty());
        assert!(
            role.domain_customization_tag().len()
                <= hashing_port::declaration::MAX_HASHING_DOMAIN_TAG_BYTES
        );
        assert_eq!(role.scope_tier(), tier);
        assert_eq!(role.requires_explicit_publisher_posture(), req_pub);
        assert_eq!(role.requires_alternative_d_dual_form(), req_dual);
        assert_eq!(role.binds_group_counter_span(), binds_span);
    }
} // closed_identifier_spellings_wire_discriminants_and_role_classifications_match_contract

/// Covers: CR-05, CR-11, FF-04, BRANCH-FORM-METADATA-AND-SECURITY-TIER-PROJECTIONS, BRANCH-FORM-SIDECAR-ENTRY-PROJECTION-ADMITTED, BRANCH-FORM-SIDECAR-ENTRY-PROJECTION-REFUSED
/// Contract: DerivationContextForm projects closed metadata, security tiers, and key/sidecar forms across all four tiers and surfaces CapsuleAndKeyFormsError when lattice forms pair with Blake3KeyedClassical.
/// Arrange: PublisherHierarchyRoot, classical DeploymentGroupKey, valid ParameterSetGroup, and invalid lattice+Blake3KeyedClassical ParameterSetGroup forms.
/// Act: query all form projections and evaluate sidecar_entry_form across all four forms.
/// Assert: non-parameter-set tiers yield Ok(None) sidecar entry form, classical Blake3Keyed yields Classical128, lattice/KMAC yields PostQuantumCategory5, and lattice+Blake3KeyedClassical fails with CapsuleAndKeyForms.
#[test]
fn derivation_context_form_projections_and_sidecar_entry_resolution_cover_all_tiers() {
    // Arrange
    let root_form = DerivationContextForm::PublisherHierarchyRoot {
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let classical_group_form = DerivationContextForm::DeploymentGroupKey {
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let param_set_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::BonehBoyenBn254Entitlement,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let incompatible_sidecar_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat3Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };

    // Act
    let root_entry = root_form.sidecar_entry_form();
    let group_entry = classical_group_form.sidecar_entry_form();
    let param_entry = param_set_form.sidecar_entry_form();
    let incompatible_entry = incompatible_sidecar_form.sidecar_entry_form();

    // Assert
    assert_eq!(
        root_form.scope_tier(),
        DerivationScopeTier::PublisherHierarchyRoot
    );
    assert_eq!(root_form.role(), DerivationRole::PublisherRoot);
    assert_eq!(
        root_form.authority_posture(),
        DeploymentAuthorityPosture::ExplicitPublisher
    );
    assert_eq!(
        root_form.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat5
    );
    assert_eq!(root_form.identity_scope(), IdentityScope::Asset);
    assert_eq!(root_form.wrap_suite(), None);
    assert_eq!(root_form.counter_layout(), None);
    assert_eq!(root_form.piece_group_key_form(), None);
    assert_eq!(root_form.wrapped_piece_group_key_form(), None);
    assert_eq!(
        root_form.required_hashing_security_tier(),
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(root_entry, Ok(None));

    assert_eq!(
        classical_group_form.required_hashing_security_tier(),
        HashingSecurityTier::Classical128
    );
    assert_eq!(
        classical_group_form.piece_group_key_form(),
        Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo)
    );
    assert_eq!(classical_group_form.wrapped_piece_group_key_form(), None);
    assert_eq!(group_entry, Ok(None));

    assert_eq!(param_set_form.suite_kdf(), SuiteKdfIdentifier::Blake3Keyed);
    assert_eq!(
        param_set_form.wrapped_piece_group_key_form(),
        Some(WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour)
    );
    assert_eq!(
        param_entry,
        Ok(Some(
            SidecarEntryFormDescriptor::BonehBoyenBn254EntitlementBlake3Keyed
        ))
    );
    assert_eq!(
        incompatible_entry,
        Err(DerivationContextError::CapsuleAndKeyForms(
            CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                credential_form: CredentialForm::C12MpCat3Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            }
        ))
    );
} // derivation_context_form_projections_and_sidecar_entry_resolution_cover_all_tiers
