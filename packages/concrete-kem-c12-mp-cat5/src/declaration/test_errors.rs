//! Unit tests for [`super::C12MpCat5DeclarationError`] thread safety, secret-free [`std::fmt::Display`] diagnostics, and [`std::error::Error::source`] reference delegation.

use std::collections::BTreeSet;
use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides, build_entropy_draw_bounds,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use kdf_port::declaration::{
    BoundedStreamWidthConstructorParamsOverrides, KdfCrossSlotRelation, KdfDomainProfile,
    KdfIdentifier, KdfOperationMode, KdfOutputWidthDescriptor, build_bounded_stream_width,
};
use kem_port::declaration::{KemDeclarationError, KemIdentifier, KemOperation, KemSupportedScopes};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use super::{C12MpCat5DeclarationDomain, C12MpCat5DeclarationError, C12MpCat5InnerFamily};

fn assert_send_sync_static_error<E: Error + Send + Sync + 'static>() {}

/// Covers: CD-08, CR-08, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE
/// Contract: C12MpCat5DeclarationError satisfies Send + Sync + 'static, formats secret-free canonical identifier spellings and bounds via Display without Debug variant tokens across all twenty-five variants, returns None from Error::source on all twenty-three local variants, and delegates Error::source by reference on KemDeclaration and EntropyDeclaration.
/// Arrange: all twenty-three local C12MpCat5DeclarationError variants (including both Some(Grant) and None on IncompatibleOperationDeliveryPurpose) plus wrapped KemDeclarationError and EntropyDeclarationError variants.
/// Act: verify Send + Sync + 'static bounds, format every variant via Display, and inspect std::error::Error::source on every variant.
/// Assert: every Display string contains its expected canonical snake-case spelling or numeric bounds and omits Debug variant identifiers, every local variant returns source().is_none(), and wrapped KemDeclaration and EntropyDeclaration variants downcast via source() to their exact upstream errors.
#[test]
fn declaration_error_display_formats_canonical_spellings_without_debug_tokens_and_delegates_sources()
 {
    // Arrange
    assert_send_sync_static_error::<C12MpCat5DeclarationError>();
    let bounds_32_512 = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(512),
    });
    let bounds_64_256 = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(64),
        max_draw_byte_length: Some(256),
    });
    let stream_48 = KdfOutputWidthDescriptor::BoundedStream(build_bounded_stream_width(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(48),
        },
    ));
    let upstream_kem_error = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: KemIdentifier::C12MpCat5,
        attempted_scope: IdentityScope::Entitlement,
        supported_scopes: KemSupportedScopes::AssetOnly,
    };
    let upstream_entropy_error = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds: bounds_64_256,
        requested_bounds: bounds_32_512,
    };

    let local_cases: [(&str, C12MpCat5DeclarationError, &[&str]); 24] = [
        (
            "unknown_identifier_name",
            C12MpCat5DeclarationError::UnknownIdentifierName {
                domain: C12MpCat5DeclarationDomain::InnerFamily,
                unrecognized_name: String::from("pairing_port"),
            },
            &["inner_family", "pairing_port"],
        ),
        (
            "unknown_wire_code",
            C12MpCat5DeclarationError::UnknownWireCode {
                domain: C12MpCat5DeclarationDomain::Domain,
                wire_code: 0_u8,
            },
            &["domain", "0"],
        ),
        (
            "member_selection_mismatch",
            C12MpCat5DeclarationError::MemberSelectionMismatch {
                expected: KemIdentifier::C12MpCat5,
                actual: KemIdentifier::C12MpCat3,
            },
            &["c12_mp_cat5", "c12_mp_cat3"],
        ),
        (
            "inner_families_set_mismatch",
            C12MpCat5DeclarationError::InnerFamiliesSetMismatch {
                expected: BTreeSet::from(C12MpCat5InnerFamily::ALL),
                actual: BTreeSet::from([C12MpCat5InnerFamily::Entropy]),
            },
            &["entropy_port", "hashing_port", "kdf_port"],
        ),
        (
            "invalid_entropy_draw_interval",
            C12MpCat5DeclarationError::InvalidEntropyDrawInterval {
                min_draw_bytes: 16,
                max_draw_bytes: 512,
            },
            &["16", "512"],
        ),
        (
            "entropy_handle_scope_disagreement",
            C12MpCat5DeclarationError::EntropyHandleScopeDisagreement {
                expected_bounds: bounds_32_512,
                actual_bounds: bounds_64_256,
            },
            &["32..=512", "64..=256"],
        ),
        (
            "entropy_draw_width_out_of_scope",
            C12MpCat5DeclarationError::EntropyDrawWidthOutOfScope {
                requested_draw_bytes: 1_024,
                allowed_bounds: bounds_32_512,
            },
            &["1024", "32..=512"],
        ),
        (
            "unexpected_hashing_member",
            C12MpCat5DeclarationError::UnexpectedHashingMember {
                expected: HashingIdentifier::CtMerkle,
                actual: HashingIdentifier::Blake3Bao,
            },
            &["ct_merkle", "blake3_bao"],
        ),
        (
            "insufficient_hashing_security_tier",
            C12MpCat5DeclarationError::InsufficientHashingSecurityTier {
                expected: HashingSecurityTier::PostQuantumCategory5,
                actual: HashingSecurityTier::Classical128,
            },
            &["post_quantum_category_5", "classical_128"],
        ),
        (
            "unsupported_hashing_customization",
            C12MpCat5DeclarationError::UnsupportedHashingCustomization {
                required_mode: HashingCustomizationMode::DomainSeparated,
            },
            &["domain_separated"],
        ),
        (
            "unsupported_hashing_input_role",
            C12MpCat5DeclarationError::UnsupportedHashingInputRole {
                required_role: HashingByteInputRole::DomainMessage,
            },
            &["domain_message"],
        ),
        (
            "hashing_operations_set_mismatch",
            C12MpCat5DeclarationError::HashingOperationsSetMismatch {
                expected: BTreeSet::from([
                    HashingOperationKind::DigestBytes64,
                    HashingOperationKind::ExpandXof,
                ]),
                actual: BTreeSet::from([HashingOperationKind::CommitMerkle]),
            },
            &["digest_bytes64", "expand_xof", "commit_merkle"],
        ),
        (
            "invalid_hashing_xof_ceiling_floor",
            C12MpCat5DeclarationError::InvalidHashingXofCeilingFloor {
                expected_min_bytes: 131_072,
                actual_min_bytes: 65_536,
            },
            &["131072", "65536"],
        ),
        (
            "insufficient_hashing_xof_ceiling",
            C12MpCat5DeclarationError::InsufficientHashingXofCeiling {
                required_min_bytes: 131_072,
                actual_public_xof_bytes: 65_536,
                actual_secret_xof_bytes: 131_071,
            },
            &["131072", "65536", "131071"],
        ),
        (
            "unexpected_kdf_member",
            C12MpCat5DeclarationError::UnexpectedKdfMember {
                expected: KdfIdentifier::Kmac256,
                actual: KdfIdentifier::Blake3Keyed,
            },
            &["kmac256", "blake3_keyed"],
        ),
        (
            "unsupported_kdf_operation_mode",
            C12MpCat5DeclarationError::UnsupportedKdfOperationMode {
                required_mode: KdfOperationMode::DomainSeparatedDerivation,
            },
            &["domain_separated_derivation"],
        ),
        (
            "unsupported_kdf_domain_profile",
            C12MpCat5DeclarationError::UnsupportedKdfDomainProfile {
                required_profile: KdfDomainProfile::KemEncapsulatedKey,
            },
            &["kem_encapsulated_key"],
        ),
        (
            "invalid_kdf_output_width",
            C12MpCat5DeclarationError::InvalidKdfOutputWidth {
                expected_width: KdfOutputWidthDescriptor::Bits512,
                actual_width: stream_48,
            },
            &["output_bits_512", "64", "output_bounded_stream", "48"],
        ),
        (
            "incompatible_kdf_output_bounds",
            C12MpCat5DeclarationError::IncompatibleKdfOutputBounds {
                required_bytes: 64,
                min_output_bytes: 32,
                max_output_bytes: 48,
            },
            &["64", "32", "48"],
        ),
        (
            "missing_kdf_cross_slot_relation",
            C12MpCat5DeclarationError::MissingKdfCrossSlotRelation {
                required_relation: KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm,
            },
            &["kem_encapsulated_lattice_width_and_form"],
        ),
        (
            "holder_assisted_grant_refused_for_entitlement_scope",
            C12MpCat5DeclarationError::HolderAssistedGrantRefusedForEntitlementScope,
            &["grant", "entitlement_scope"],
        ),
        (
            "unsupported_identity_scope",
            C12MpCat5DeclarationError::UnsupportedIdentityScope {
                attempted_scope: IdentityScope::Entitlement,
            },
            &["entitlement_scope"],
        ),
        (
            "incompatible_operation_delivery_purpose_some",
            C12MpCat5DeclarationError::IncompatibleOperationDeliveryPurpose {
                operation: KemOperation::Issue,
                delivery_purpose: Some(DeliveryPurpose::Grant),
            },
            &["issue", "grant"],
        ),
        (
            "incompatible_operation_delivery_purpose_none",
            C12MpCat5DeclarationError::IncompatibleOperationDeliveryPurpose {
                operation: KemOperation::Reissue,
                delivery_purpose: None,
            },
            &["reissue", "none"],
        ),
    ];

    let forbidden_debug_tokens = [
        "C12MpCat5",
        "InnerFamily",
        "PostQuantumCategory5",
        "DomainMessage",
        "Bits512",
        "KemEncapsulatedKey",
        "Some(",
    ];

    // Act & Assert
    for (case_name, error_value, expected_substrings) in local_cases {
        let formatted = error_value.to_string();
        assert!(
            !formatted.is_empty(),
            "Display output must not be empty for {case_name}"
        );
        for substring in expected_substrings {
            assert!(
                formatted.contains(substring),
                "Display for {case_name} ('{formatted}') missing expected token '{substring}'"
            );
        }
        for debug_token in forbidden_debug_tokens {
            assert!(
                !formatted.contains(debug_token),
                "Display for {case_name} ('{formatted}') leaked Debug token '{debug_token}'"
            );
        }
        assert!(
            error_value.source().is_none(),
            "local error {case_name} must return None from Error::source"
        );
    }

    let wrapped_kem = C12MpCat5DeclarationError::KemDeclaration(upstream_kem_error.clone());
    assert_eq!(wrapped_kem.to_string(), upstream_kem_error.to_string());
    assert_eq!(
        wrapped_kem
            .source()
            .expect("KemDeclaration must return Some(source)")
            .downcast_ref::<KemDeclarationError>(),
        Some(&upstream_kem_error)
    );

    let wrapped_entropy = C12MpCat5DeclarationError::EntropyDeclaration(upstream_entropy_error);
    assert_eq!(
        wrapped_entropy.to_string(),
        upstream_entropy_error.to_string()
    );
    assert_eq!(
        wrapped_entropy
            .source()
            .expect("EntropyDeclaration must return Some(source)")
            .downcast_ref::<EntropyDeclarationError>(),
        Some(&upstream_entropy_error)
    );
} // declaration_error_display_formats_canonical_spellings_without_debug_tokens_and_delegates_sources
