//! Unit tests for closed Boneh–Boyen identifiers, canonical closed-set ordering, secret-free error formatting and `source` chains, single-use recovery errors, and `Bb1KemCapability::try_new` collaborator admission.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseWrapperError};
use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarHashError};
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::credential_forms::{
    CredentialForm, CredentialFormsError, CredentialProductFormDescriptor, CredentialView,
    IdentityScope, IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretProductReceiptParamsOverrides, IssuanceSecretView,
    SingleUseCredentialProductConstructorParamsOverrides,
    SingleUseCredentialProductReceiptParamsOverrides, build_issuance_secret_product,
    build_issuance_secret_product_receipt_params, build_single_use_credential_product,
    build_single_use_credential_product_receipt_params,
};

use super::test_collaborators::{TestCyclicPairingCapability, TestPairingFault};
use super::test_scalar_hasher::{TestHashFault, TestPolynomialScalarHasher};
use super::{
    Bb1CoinRole, Bb1DeclarationParamsOverrides, Bb1DeclarationPayloadOverrides,
    Bb1HashAlgorithmParamsOverrides, Bb1HashAlgorithmPayloadOverrides, Bb1IdentityTarget,
    Bb1IssueErrorOverrides, Bb1KemCapability, Bb1KemCapabilityConstructorParamsOverrides,
    Bb1KemConformanceCheck, Bb1KemError, Bb1KemIdentifierDomain, Bb1ReissueErrorOverrides,
    Bb1ReissuePurpose, IBb1KemCapability, MAX_BB1_IDENTITY_COMPONENT_BYTES,
    MIN_BB1_IDENTITY_COMPONENT_BYTES, build_bb1_declaration_params, build_bb1_declaration_payload,
    build_bb1_hash_algorithm_params, build_bb1_hash_algorithm_payload, build_bb1_issue_error,
    build_bb1_kem_capability, build_bb1_kem_capability_constructor_params, build_bb1_reissue_error,
};

/// Covers: CR-08, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// Contract: every closed variant of Bb1KemIdentifierDomain, Bb1ReissuePurpose, and Bb1CoinRole maps to a distinct snake-case spelling and distinct nonzero u8 tag.
/// Arrange: ALL arrays of Bb1KemIdentifierDomain, Bb1ReissuePurpose, and Bb1CoinRole.
/// Act: project name() and tag() across all three closed identifier sets.
/// Assert: all spellings and tags match declared canonical tables with zero 0_u8 tags and zero duplicates.
#[test]
fn closed_identifiers_map_to_distinct_spellings_and_nonzero_tags() {
    // Arrange
    let domains = Bb1KemIdentifierDomain::ALL;
    let purposes = Bb1ReissuePurpose::ALL;
    let coin_roles = Bb1CoinRole::ALL;

    // Act
    let domain_pairs = domains.map(|d| (d.name(), d.tag()));
    let purpose_pairs = purposes.map(|p| (p.name(), p.tag()));
    let role_pairs = coin_roles.map(|r| (r.name(), r.tag()));

    // Assert
    assert_eq!(
        domain_pairs,
        [
            ("domain", 1_u8),
            ("reissue_purpose", 2_u8),
            ("coin_role", 3_u8),
        ]
    );
    assert_eq!(
        purpose_pairs,
        [("sale_transfer", 1_u8), ("holder_assisted_grant", 2_u8)]
    );
    assert_eq!(
        role_pairs,
        [
            ("master_scalar_alpha", 1_u8),
            ("generator_u0", 2_u8),
            ("generator_u1", 3_u8),
            ("issuance_scalar_r", 4_u8),
            ("rerandomization_scalar_s", 5_u8),
            ("encapsulation_scalar_t", 6_u8),
        ]
    );
} // closed_identifiers_map_to_distinct_spellings_and_nonzero_tags

/// Covers: CR-08, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> round-trip every declared spelling in ALL and refuse unrecognized spellings with UnknownIdentifierName.
/// Arrange: all declared spellings in ALL plus unrecognized boundary strings for each identifier domain.
/// Act: invoke try_from_name and TryFrom::try_from across known and unknown boundary strings.
/// Assert: known spellings admit their exact variant and unknown spellings return UnknownIdentifierName naming the owning Bb1KemIdentifierDomain.
#[test]
fn closed_identifier_boundary_admission_admits_known_and_refuses_unknown_names() {
    // Arrange
    let unknown_domain = "unrecognized_domain";
    let unknown_purpose = "unrecognized_purpose";
    let unknown_role = "unrecognized_coin_role";

    // Act
    let domain_refusal = Bb1KemIdentifierDomain::try_from_name(unknown_domain);
    let purpose_refusal = Bb1ReissuePurpose::try_from(unknown_purpose);
    let role_refusal = Bb1CoinRole::try_from_name(unknown_role);

    // Assert
    for variant in Bb1KemIdentifierDomain::ALL {
        assert_eq!(
            Bb1KemIdentifierDomain::try_from(variant.name()),
            Ok(variant)
        );
    }
    for variant in Bb1ReissuePurpose::ALL {
        assert_eq!(
            Bb1ReissuePurpose::try_from_name(variant.name()),
            Ok(variant)
        );
    }
    for variant in Bb1CoinRole::ALL {
        assert_eq!(Bb1CoinRole::try_from(variant.name()), Ok(variant));
    }
    assert_eq!(
        domain_refusal,
        Err(Bb1KemError::UnknownIdentifierName {
            domain: Bb1KemIdentifierDomain::Domain,
            unrecognized_name: String::from(unknown_domain),
        })
    );
    assert_eq!(
        purpose_refusal,
        Err(Bb1KemError::UnknownIdentifierName {
            domain: Bb1KemIdentifierDomain::ReissuePurpose,
            unrecognized_name: String::from(unknown_purpose),
        })
    );
    assert_eq!(
        role_refusal,
        Err(Bb1KemError::UnknownIdentifierName {
            domain: Bb1KemIdentifierDomain::CoinRole,
            unrecognized_name: String::from(unknown_role),
        })
    );
} // closed_identifier_boundary_admission_admits_known_and_refuses_unknown_names

/// Covers: CD-08, BRANCH-REISSUE-PURPOSE-SCOPE-AND-COMMIT-MODE, BRANCH-IDENTITY-TARGET-SCOPE-PROJECTION
/// Contract: Bb1ReissuePurpose enforces CD-08 grant scope gating and commit-mode mapping while Bb1IdentityTarget projects Asset and Entitlement scopes.
/// Arrange: SaleTransfer and HolderAssistedGrant purposes alongside Asset and Entitlement Bb1IdentityTarget values.
/// Act: evaluate target_scope, admits_identity_scope, and single_use_commit_mode.
/// Assert: Asset and Entitlement targets project matching IdentityScope values, SaleTransfer admits both under OutputEmission, and HolderAssistedGrant refuses Entitlement under HolderAssistedGrantEmission.
#[test]
fn reissue_purpose_and_identity_target_enforce_cd08_scope_and_commit_modes() {
    // Arrange
    let asset_target = Bb1IdentityTarget::Asset {
        asset_id_bytes: b"asset-alpha",
    };
    let entitlement_target = Bb1IdentityTarget::Entitlement {
        asset_id_bytes: b"asset-alpha",
        entitlement_id_bytes: b"tier-gold",
    };

    // Act
    let asset_scope = asset_target.target_scope();
    let entitlement_scope = entitlement_target.target_scope();

    // Assert
    assert_eq!(asset_scope, IdentityScope::Asset);
    assert_eq!(entitlement_scope, IdentityScope::Entitlement);
    assert!(Bb1ReissuePurpose::SaleTransfer.admits_identity_scope(asset_scope));
    assert!(Bb1ReissuePurpose::SaleTransfer.admits_identity_scope(entitlement_scope));
    assert_eq!(
        Bb1ReissuePurpose::SaleTransfer.single_use_commit_mode(),
        SingleUseCommitMode::OutputEmission
    );
    assert!(Bb1ReissuePurpose::HolderAssistedGrant.admits_identity_scope(asset_scope));
    assert!(!Bb1ReissuePurpose::HolderAssistedGrant.admits_identity_scope(entitlement_scope));
    assert_eq!(
        Bb1ReissuePurpose::HolderAssistedGrant.single_use_commit_mode(),
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
} // reissue_purpose_and_identity_target_enforce_cd08_scope_and_commit_modes

/// Covers: CR-08, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord and tag order strictly ascend across ALL and BTreeSet collection reproduces ALL for every closed set in bb1_kem.
/// Arrange: reversed ALL slices for Bb1KemIdentifierDomain, Bb1ReissuePurpose, Bb1CoinRole, and Bb1KemConformanceCheck.
/// Act: verify strict pairwise Ord and tag ascent and collect reversed slices into BTreeSet.
/// Assert: every adjacent pair in ALL satisfies left < right (and left.tag() < right.tag() where tagged), and BTreeSet iteration equals ALL.
#[test]
fn closed_sets_order_strictly_ascending_and_round_trip_through_btreeset() {
    // Arrange
    let mut rev_domains = Bb1KemIdentifierDomain::ALL;
    rev_domains.reverse();
    let mut rev_purposes = Bb1ReissuePurpose::ALL;
    rev_purposes.reverse();
    let mut rev_roles = Bb1CoinRole::ALL;
    rev_roles.reverse();
    let mut rev_checks = Bb1KemConformanceCheck::ALL;
    rev_checks.reverse();

    // Act
    let domain_set: BTreeSet<Bb1KemIdentifierDomain> = rev_domains.into_iter().collect();
    let purpose_set: BTreeSet<Bb1ReissuePurpose> = rev_purposes.into_iter().collect();
    let role_set: BTreeSet<Bb1CoinRole> = rev_roles.into_iter().collect();
    let check_set: BTreeSet<Bb1KemConformanceCheck> = rev_checks.into_iter().collect();

    // Assert
    for pair in Bb1KemIdentifierDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
    for pair in Bb1ReissuePurpose::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
    for pair in Bb1CoinRole::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
    for pair in Bb1KemConformanceCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        domain_set.into_iter().collect::<Vec<_>>(),
        Bb1KemIdentifierDomain::ALL
    );
    assert_eq!(
        purpose_set.into_iter().collect::<Vec<_>>(),
        Bb1ReissuePurpose::ALL
    );
    assert_eq!(role_set.into_iter().collect::<Vec<_>>(), Bb1CoinRole::ALL);
    assert_eq!(
        check_set.into_iter().collect::<Vec<_>>(),
        Bb1KemConformanceCheck::ALL
    );
} // closed_sets_order_strictly_ascending_and_round_trip_through_btreeset

/// Covers: CR-08, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATION-AND-LEAF
/// Contract: every Bb1KemError variant renders non-empty secret-free Display text, delegates Error::source on callee variants, and returns None on local variants.
/// Arrange: all six callee-error variants and all nineteen local refusal variants of Bb1KemError.
/// Act: format each variant via Display and inspect std::error::Error::source with typed downcasting.
/// Assert: every callee variant downcasts its exact inner error by reference and every local variant returns None for source() with non-empty Display output.
#[test]
fn bb1_kem_error_formats_secret_free_and_preserves_callee_sources() {
    // Arrange
    let secret_err = SecretWrapperError::ZeroDeclaredByteLength;
    let single_use_err = SingleUseWrapperError::ZeroDeclaredByteLength;
    let cred_err = CredentialFormsError::EmptyProductEncoding;
    let capsule_err = CapsuleAndKeyFormsError::EmptyProductEncoding;
    let pairing_err = PairingCapabilityError::EmptyPairingTerms;
    let hash_err = ScalarHashError::DomainTagLengthOutOfBounds {
        min_bytes: 1,
        max_bytes: 128,
        actual_bytes: 0,
    };
    let callee_variants = [
        Bb1KemError::SecretWrapper(secret_err),
        Bb1KemError::SingleUseWrapper(single_use_err),
        Bb1KemError::CredentialForms(cred_err.clone()),
        Bb1KemError::CapsuleAndKeyForms(capsule_err.clone()),
        Bb1KemError::PairingCapability(pairing_err),
        Bb1KemError::ScalarHash(hash_err.clone()),
    ];
    let local_variants = [
        Bb1KemError::UnknownIdentifierName {
            domain: Bb1KemIdentifierDomain::CoinRole,
            unrecognized_name: String::from("bad_role"),
        },
        Bb1KemError::CollaboratorHashAlgorithmMismatch {
            expected: HashToScalarAlgorithmId::Keccak256,
            actual: HashToScalarAlgorithmId::CShake256Wide,
        },
        Bb1KemError::UnsupportedCredentialForm {
            credential_form: CredentialForm::C12MpCat5Asset,
        },
        Bb1KemError::CredentialFormCurveMismatch {
            expected_curve: PairingCurveIdentifier::Bn254,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        },
        Bb1KemError::CredentialFormDisagreement {
            expected_form: CredentialForm::BonehBoyenBn254Asset,
            actual_form: CredentialForm::BonehBoyenBn254Entitlement,
        },
        Bb1KemError::IdentityTargetScopeMismatch {
            parameter_set_scope: IdentityScope::Asset,
            target_scope: IdentityScope::Entitlement,
        },
        Bb1KemError::HolderAssistedGrantRefusedForScope {
            scope: IdentityScope::Entitlement,
        },
        Bb1KemError::ParameterSetDigestMismatch,
        Bb1KemError::BoundIdentityTargetPointMismatch,
        Bb1KemError::SecretFormMismatch {
            expected_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
            actual_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        },
        Bb1KemError::InvalidSecretCoinByteLength {
            role: Bb1CoinRole::MasterScalarAlpha,
            actual_bytes: 16,
        },
        Bb1KemError::IdentityComponentLengthOutOfBounds {
            min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
            max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
            actual_bytes: 0,
        },
        Bb1KemError::InvalidCompressedCapsuleByteLength {
            expected_bytes: 128,
            actual_bytes: 96,
        },
        Bb1KemError::ParameterSetGeneratorMismatch {
            group: PairingGroupIdentifier::G1,
        },
        Bb1KemError::IdentityTargetPointIsIdentity,
        Bb1KemError::IssuanceSecretPublicKeyMismatch,
        Bb1KemError::DegenerateCredentialPoint {
            group: PairingGroupIdentifier::G2,
        },
        Bb1KemError::InvalidCredentialPairingEquation,
        Bb1KemError::InvalidCapsulePairingEquation,
    ];

    // Act
    let secret_downcast = callee_variants[0]
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>())
        .copied();
    let single_use_downcast = callee_variants[1]
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>())
        .copied();
    let cred_downcast = callee_variants[2]
        .source()
        .and_then(|s| s.downcast_ref::<CredentialFormsError>())
        .cloned();
    let capsule_downcast = callee_variants[3]
        .source()
        .and_then(|s| s.downcast_ref::<CapsuleAndKeyFormsError>())
        .cloned();
    let pairing_downcast = callee_variants[4]
        .source()
        .and_then(|s| s.downcast_ref::<PairingCapabilityError>())
        .copied();
    let hash_downcast = callee_variants[5]
        .source()
        .and_then(|s| s.downcast_ref::<ScalarHashError>())
        .cloned();

    // Assert
    assert_eq!(secret_downcast, Some(secret_err));
    assert_eq!(single_use_downcast, Some(single_use_err));
    assert_eq!(cred_downcast, Some(cred_err));
    assert_eq!(capsule_downcast, Some(capsule_err));
    assert_eq!(pairing_downcast, Some(pairing_err));
    assert_eq!(hash_downcast, Some(hash_err));
    for err in &callee_variants {
        assert!(!err.to_string().is_empty());
    }
    for err in &local_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
} // bb1_kem_error_formats_secret_free_and_preserves_callee_sources

/// Covers: CR-08, CD-08, BRANCH-RECOVERY-ERROR-DEBUG-DISPLAY-AND-EXTRACT, BRANCH-TEST-RECOVERY-ERROR-EQ
/// Contract: Bb1IssueError and Bb1ReissueError render form-descriptor-only Debug and Display, expose reason() as Error::source, compare under test PartialEq, and extract unconsumed single-use products intact.
/// Arrange: matching and non-matching Bb1IssueError and Bb1ReissueError values built via build_bb1_issue_error and build_bb1_reissue_error.
/// Act: format Debug/Display, compare via PartialEq, downcast Error::source, and extract unconsumed single-use products by move.
/// Assert: formatted output omits raw secret bytes, matching recovery errors compare equal while distinct ones compare unequal, source() downcasts to Bb1KemError, and extracted products match expected single-use products.
#[test]
fn recovery_errors_format_descriptor_only_compare_in_test_and_extract_unconsumed_products() {
    // Arrange
    let expected_issuance_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            view: None,
        });
    let expected_credential =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
            view: None,
        });
    let issue_err_a = build_bb1_issue_error(Bb1IssueErrorOverrides::default());
    let issue_err_b = build_bb1_issue_error(Bb1IssueErrorOverrides::default());
    let issue_err_diff = build_bb1_issue_error(Bb1IssueErrorOverrides {
        reason: Some(Bb1KemError::IssuanceSecretPublicKeyMismatch),
        unconsumed_issuance_secret: None,
    });
    let reissue_err_a = build_bb1_reissue_error(Bb1ReissueErrorOverrides::default());
    let reissue_err_b = build_bb1_reissue_error(Bb1ReissueErrorOverrides::default());
    let reissue_err_diff = build_bb1_reissue_error(Bb1ReissueErrorOverrides {
        reason: Some(Bb1KemError::ParameterSetDigestMismatch),
        unconsumed_credential: None,
    });

    // Act
    let issuance_view = expected_issuance_secret
        .decode_receipt(build_issuance_secret_product_receipt_params(
            IssuanceSecretProductReceiptParamsOverrides {
                accepted_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            },
        ))
        .expect("built issuance secret decodes");
    let alpha: &[u8] = match &issuance_view {
        IssuanceSecretView::BonehBoyenBn254Asset(material_view) => {
            material_view.master_scalar_alpha.expose_secret_bytes()
        }
        IssuanceSecretView::C12MpCat5Asset(_)
        | IssuanceSecretView::C12MpCat3Asset(_)
        | IssuanceSecretView::BonehBoyenBls12_381Asset(_)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(_)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(_)
        | IssuanceSecretView::AlternativeDDualEntitlement(_) => &[],
    };
    let alpha_debug = format!("{alpha:?}");
    let alpha_hex: String = alpha.iter().map(|b| format!("{b:02x}")).collect();
    let credential_view = expected_credential
        .decode_receipt(build_single_use_credential_product_receipt_params(
            SingleUseCredentialProductReceiptParamsOverrides {
                accepted_form: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
            },
        ))
        .expect("built single-use credential decodes");
    let point_a: &[u8] = match &credential_view {
        CredentialView::BonehBoyenBn254Entitlement(material_view) => {
            material_view.point_a_g1.expose_secret_bytes()
        }
        CredentialView::C12MpCat5Asset(_)
        | CredentialView::C12MpCat3Asset(_)
        | CredentialView::BonehBoyenBls12_381Asset(_)
        | CredentialView::BonehBoyenBls12_381Entitlement(_)
        | CredentialView::BonehBoyenBn254Asset(_)
        | CredentialView::AlternativeDDualEntitlement(_) => &[],
    };
    let point_a_debug = format!("{point_a:?}");
    let point_a_hex: String = point_a.iter().map(|b| format!("{b:02x}")).collect();

    let issue_debug = format!("{issue_err_a:?}");
    let issue_display = issue_err_a.to_string();
    let issue_source = issue_err_a
        .source()
        .and_then(|s| s.downcast_ref::<Bb1KemError>())
        .cloned();
    let issue_eq = issue_err_a == issue_err_b;
    let issue_ne = issue_err_a != issue_err_diff;
    let extracted_secret = issue_err_a.into_unconsumed_issuance_secret();

    let reissue_debug = format!("{reissue_err_a:?}");
    let reissue_display = reissue_err_a.to_string();
    let reissue_source = reissue_err_a
        .source()
        .and_then(|s| s.downcast_ref::<Bb1KemError>())
        .cloned();
    let reissue_eq = reissue_err_a == reissue_err_b;
    let reissue_ne = reissue_err_a != reissue_err_diff;
    let extracted_credential = reissue_err_a.into_unconsumed_credential();

    // Assert
    assert!(!alpha.is_empty());
    assert!(issue_debug.contains("IssuanceSecretProduct"));
    assert!(!issue_debug.contains(&alpha_debug));
    assert!(!issue_debug.contains(&alpha_hex));
    assert!(issue_display.contains("issuance_secret_boneh_boyen_bn254_asset"));
    assert!(!issue_display.contains(&alpha_debug));
    assert!(!issue_display.contains(&alpha_hex));
    assert_eq!(issue_source, Some(Bb1KemError::ParameterSetDigestMismatch));
    assert_eq!(
        issue_err_b.reason(),
        &Bb1KemError::ParameterSetDigestMismatch
    );
    assert!(issue_eq);
    assert!(issue_ne);
    assert_eq!(extracted_secret, expected_issuance_secret);

    assert!(!point_a.is_empty());
    assert!(reissue_debug.contains("SingleUseCredentialProduct"));
    assert!(!reissue_debug.contains(&point_a_debug));
    assert!(!reissue_debug.contains(&point_a_hex));
    assert!(reissue_display.contains("credential_boneh_boyen_bn254_entitlement"));
    assert!(!reissue_display.contains(&point_a_debug));
    assert!(!reissue_display.contains(&point_a_hex));
    assert_eq!(
        reissue_source,
        Some(Bb1KemError::HolderAssistedGrantRefusedForScope {
            scope: IdentityScope::Entitlement,
        })
    );
    assert_eq!(
        reissue_err_b.reason(),
        &Bb1KemError::HolderAssistedGrantRefusedForScope {
            scope: IdentityScope::Entitlement,
        }
    );
    assert!(reissue_eq);
    assert!(reissue_ne);
    assert_eq!(extracted_credential, expected_credential);
} // recovery_errors_format_descriptor_only_compare_in_test_and_extract_unconsumed_products

/// Covers: CR-08, BRANCH-CAPABILITY-TRY-NEW-PAIRING-REFUSAL, BRANCH-CAPABILITY-TRY-NEW-HASH-ALGORITHM-MISMATCH, BRANCH-CAPABILITY-TRY-NEW-ADMITTED, BRANCH-CAPABILITY-METADATA-PROJECTIONS
/// Contract: Bb1KemCapability::try_new refuses mismatched pairing curve declarations and scalar-hash algorithm IDs, admits matching Bn254 and Bls12_381 collaborators, and projects pairing_declaration and hash_algorithm_id.
/// Arrange: wrong-curve pairing collaborator, wrong-algorithm scalar-hash collaborator, and matching BN254/Keccak256 and BLS12-381/CShake256Wide collaborator pairs.
/// Act: invoke Bb1KemCapability::try_new on all four configurations and query pairing_declaration and hash_algorithm_id on admitted capabilities.
/// Assert: mismatched pairing fails with PairingCapability(CollaboratorCurveMismatch), mismatched hash fails with CollaboratorHashAlgorithmMismatch, and admitted capabilities project matching declarations and hash algorithms.
#[test]
fn capability_try_new_enforces_collaborator_admission_and_projects_metadata() {
    // Arrange
    let wrong_curve_params = build_bb1_kem_capability_constructor_params(
        TestCyclicPairingCapability::new(
            PairingCurveIdentifier::Bn254,
            TestPairingFault::WrongDeclarationCurve,
        ),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bn254),
            expected_hash_algorithm: Some(HashToScalarAlgorithmId::Keccak256),
        },
    );
    let wrong_hash_params = build_bb1_kem_capability_constructor_params(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::new(
            HashToScalarAlgorithmId::Keccak256,
            TestHashFault::WrongAlgorithm,
        ),
        Bb1KemCapabilityConstructorParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bn254),
            expected_hash_algorithm: Some(HashToScalarAlgorithmId::Keccak256),
        },
    );

    // Act
    let pairing_refusal = Bb1KemCapability::try_new(wrong_curve_params);
    let hash_refusal = Bb1KemCapability::try_new(wrong_hash_params);
    let bn254_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let bls_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bls12_381(),
        TestPolynomialScalarHasher::healthy_cshake(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let bn_decl = bn254_cap.pairing_declaration(
        build_bb1_declaration_params(Bb1DeclarationParamsOverrides),
        build_bb1_declaration_payload(Bb1DeclarationPayloadOverrides),
    );
    let bn_hash = bn254_cap.hash_algorithm_id(
        build_bb1_hash_algorithm_params(Bb1HashAlgorithmParamsOverrides),
        build_bb1_hash_algorithm_payload(Bb1HashAlgorithmPayloadOverrides),
    );
    let bls_decl = bls_cap.pairing_declaration(
        build_bb1_declaration_params(Bb1DeclarationParamsOverrides),
        build_bb1_declaration_payload(Bb1DeclarationPayloadOverrides),
    );
    let bls_hash = bls_cap.hash_algorithm_id(
        build_bb1_hash_algorithm_params(Bb1HashAlgorithmParamsOverrides),
        build_bb1_hash_algorithm_payload(Bb1HashAlgorithmPayloadOverrides),
    );

    // Assert
    assert_eq!(
        pairing_refusal.expect_err("mismatched curve pairing collaborator must be refused"),
        Bb1KemError::PairingCapability(PairingCapabilityError::CollaboratorCurveMismatch {
            expected: PairingCurveIdentifier::Bn254,
            actual: PairingCurveIdentifier::Bls12_381,
        })
    );
    assert_eq!(
        hash_refusal.expect_err("mismatched scalar-hash algorithm must be refused"),
        Bb1KemError::CollaboratorHashAlgorithmMismatch {
            expected: HashToScalarAlgorithmId::Keccak256,
            actual: HashToScalarAlgorithmId::CShake256Wide,
        }
    );
    assert_eq!(bn_decl.curve(), PairingCurveIdentifier::Bn254);
    assert_eq!(bn_hash, HashToScalarAlgorithmId::Keccak256);
    assert_eq!(bls_decl.curve(), PairingCurveIdentifier::Bls12_381);
    assert_eq!(bls_hash, HashToScalarAlgorithmId::CShake256Wide);
} // capability_try_new_enforces_collaborator_admission_and_projects_metadata
