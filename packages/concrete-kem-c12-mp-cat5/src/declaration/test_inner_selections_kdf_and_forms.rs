//! Unit tests for [`super::C12MpCat5InnerSelections`] KDF profile refusal, canonical getters, and bounded entropy form resolution.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use entropy_port::declaration::{
    EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptor, EntropyIdentifier,
    EntropyRequestFormDescriptor, build_entropy_draw_bounds,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use kdf_port::declaration::{
    BoundedStreamWidthConstructorParamsOverrides, KdfCrossSlotRelation, KdfDomainProfile,
    KdfIdentifier, KdfOperationMode, KdfOutputWidthDescriptor, build_bounded_stream_width,
};

use super::{
    C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
    C12MpCat5DeclarationError, C12MpCat5InnerFamily, C12MpCat5InnerSelections,
    C12MpCat5InnerSelectionsConstructorParamsOverrides, build_c12_mp_cat5_inner_selections,
    build_c12_mp_cat5_inner_selections_constructor_params,
};

/// Covers: CR-08, BRANCH-INNER-SELECTIONS-REFUSE-KDF-PROFILE
/// Contract: C12MpCat5InnerSelections::try_new checks kdf_member, kdf_operation_mode, kdf_domain_profile, kdf_output_width, and kdf_cross_slot_relation in declared order and refuses any non-canonical Option H1 Kmac256 selection (including BoundedStream even at 64 bytes).
/// Arrange: canonical constructor params alongside cases violating each of the five KDF invariants (including BoundedStream(64) and precedence checks).
/// Act: invoke C12MpCat5InnerSelections::try_new on the canonical baseline and every KDF refusal case.
/// Assert: canonical baseline succeeds and each invalid case returns its exact C12MpCat5DeclarationError variant in check order.
#[test]
fn inner_selections_try_new_refuses_non_canonical_kdf_profile_fields_in_check_order() {
    // Arrange
    let stream_64 = KdfOutputWidthDescriptor::BoundedStream(build_bounded_stream_width(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(64),
        },
    ));
    let canonical_params = build_c12_mp_cat5_inner_selections_constructor_params(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "blake3_keyed_member_checked_first",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    kdf_member: Some(KdfIdentifier::Blake3Keyed),
                    kdf_operation_mode: Some(KdfOperationMode::DualPrfCombine),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::UnexpectedKdfMember {
                expected: KdfIdentifier::Kmac256,
                actual: KdfIdentifier::Blake3Keyed,
            },
        ),
        (
            "dual_prf_combine_mode",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    kdf_operation_mode: Some(KdfOperationMode::DualPrfCombine),
                    kdf_domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::UnsupportedKdfOperationMode {
                required_mode: KdfOperationMode::DomainSeparatedDerivation,
            },
        ),
        (
            "non_kem_encaps_profile",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    kdf_domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::UnsupportedKdfDomainProfile {
                required_profile: KdfDomainProfile::KemEncapsulatedKey,
            },
        ),
        (
            "bits_256_width",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    kdf_output_width: Some(KdfOutputWidthDescriptor::Bits256),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidKdfOutputWidth {
                expected_width: KdfOutputWidthDescriptor::Bits512,
                actual_width: KdfOutputWidthDescriptor::Bits256,
            },
        ),
        (
            "bounded_stream_64_bytes_still_refused",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    kdf_output_width: Some(stream_64),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidKdfOutputWidth {
                expected_width: KdfOutputWidthDescriptor::Bits512,
                actual_width: stream_64,
            },
        ),
        (
            "missing_kem_encapsulated_lattice_relation",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    kdf_cross_slot_relation: Some(
                        KdfCrossSlotRelation::PieceGroupDeploymentAndLayoutBinding,
                    ),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::MissingKdfCrossSlotRelation {
                required_relation: KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm,
            },
        ),
    ];

    // Act & Assert
    assert!(C12MpCat5InnerSelections::try_new(canonical_params).is_ok());
    for (case_name, params, expected_error) in cases {
        assert_eq!(
            C12MpCat5InnerSelections::try_new(params),
            Err(expected_error),
            "case {case_name} failed"
        );
    }
} // inner_selections_try_new_refuses_non_canonical_kdf_profile_fields_in_check_order

/// Covers: CR-08, BRANCH-INNER-SELECTIONS-ADMIT-CANONICAL, BRANCH-INNER-SELECTIONS-GETTERS
/// Contract: C12MpCat5InnerSelections::try_new admits canonical Category 5 inner-selection parameters and exposes every validated field without mutation through its fifteen read-only getters.
/// Arrange: canonical C12MpCat5InnerSelectionsConstructorParams from build_c12_mp_cat5_inner_selections_constructor_params.
/// Act: construct C12MpCat5InnerSelections via try_new and query all fifteen read-only getters.
/// Assert: try_new returns Ok and every getter matches the canonical Category 5 entropy (Os, 32..=512), hashing (CtMerkle, PostQuantumCategory5, DomainSeparated, DomainMessage, {DigestBytes64, ExpandXof}, 131_072), and KDF (Kmac256, DomainSeparatedDerivation, KemEncapsulatedKey, Bits512, KemEncapsulatedLatticeWidthAndForm) invariants.
#[test]
fn inner_selections_try_new_admits_canonical_profile_and_exposes_read_only_getters() {
    // Arrange
    let params = build_c12_mp_cat5_inner_selections_constructor_params(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );

    // Act
    let selections = C12MpCat5InnerSelections::try_new(params)
        .expect("canonical Category 5 inner-selection params must be admitted");

    // Assert
    assert_eq!(
        selections.declared_families(),
        &BTreeSet::from([
            C12MpCat5InnerFamily::Entropy,
            C12MpCat5InnerFamily::Hashing,
            C12MpCat5InnerFamily::Kdf,
        ])
    );
    assert_eq!(selections.entropy_member(), EntropyIdentifier::Os);
    assert_eq!(selections.entropy_draw_bounds().min_draw_byte_length(), 32);
    assert_eq!(selections.entropy_draw_bounds().max_draw_byte_length(), 512);
    assert_eq!(
        selections.entropy_handle_scope().allowed_draw_bounds(),
        selections.entropy_draw_bounds()
    );
    assert_eq!(selections.hashing_member(), HashingIdentifier::CtMerkle);
    assert_eq!(
        selections.hashing_security_tier(),
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(
        selections.hashing_customization_mode(),
        HashingCustomizationMode::DomainSeparated
    );
    assert_eq!(
        selections.hashing_byte_input_role(),
        HashingByteInputRole::DomainMessage
    );
    assert_eq!(
        selections.hashing_operations(),
        &BTreeSet::from([
            HashingOperationKind::DigestBytes64,
            HashingOperationKind::ExpandXof,
        ])
    );
    assert_eq!(selections.min_hashing_xof_ceiling_bytes(), 131_072);
    assert_eq!(selections.kdf_member(), KdfIdentifier::Kmac256);
    assert_eq!(
        selections.kdf_operation_mode(),
        KdfOperationMode::DomainSeparatedDerivation
    );
    assert_eq!(
        selections.kdf_domain_profile(),
        KdfDomainProfile::KemEncapsulatedKey
    );
    assert_eq!(
        selections.kdf_output_width(),
        KdfOutputWidthDescriptor::Bits512
    );
    assert_eq!(
        selections.kdf_cross_slot_relation(),
        KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm
    );
} // inner_selections_try_new_admits_canonical_profile_and_exposes_read_only_getters

/// Covers: CR-08, BRANCH-INNER-SELECTIONS-ENTROPY-FORM-ADMITTED, BRANCH-INNER-SELECTIONS-ENTROPY-FORM-OUT-OF-SCOPE
/// Contract: expected_entropy_request_form and expected_entropy_draw_form admit draw widths inside 32..=512 (mapping draws to SecretMaterialKind::EntropyDraw under SecretCustodyClass::MemoryOnly) and refuse draw widths < 32 or > 512 with EntropyDrawWidthOutOfScope.
/// Arrange: validated C12MpCat5InnerSelections, admitted widths [32, 64, 512], and out-of-scope widths [0, 1, 31, 513, 4096].
/// Act: evaluate expected_entropy_request_form and expected_entropy_draw_form across every admitted and out-of-scope width.
/// Assert: admitted widths return FreshDraw and SecretRandomBytes with EntropyDraw / MemoryOnly custody, while out-of-scope widths return Err(EntropyDrawWidthOutOfScope).
#[test]
fn inner_selections_expected_entropy_forms_admit_in_scope_widths_and_refuse_out_of_scope_widths() {
    // Arrange
    let selections = build_c12_mp_cat5_inner_selections(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );
    let expected_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES),
    });
    let admitted_widths = [32_usize, 64_usize, 512_usize];
    let refused_widths = [0_usize, 1_usize, 31_usize, 513_usize, 4_096_usize];

    // Act & Assert
    for width in admitted_widths {
        let req_form = selections
            .expected_entropy_request_form(width)
            .expect("in-scope request width must be admitted");
        let draw_form = selections
            .expected_entropy_draw_form(width)
            .expect("in-scope draw width must be admitted");
        assert_eq!(
            req_form,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: width,
            }
        );
        assert_eq!(
            draw_form,
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: width,
            }
        );
        assert_eq!(
            draw_form.secret_form_descriptor().material_kind(),
            SecretMaterialKind::EntropyDraw
        );
        assert_eq!(draw_form.custody_class(), SecretCustodyClass::MemoryOnly);
    }

    for bad_width in refused_widths {
        let expected_err = C12MpCat5DeclarationError::EntropyDrawWidthOutOfScope {
            requested_draw_bytes: bad_width,
            allowed_bounds: expected_bounds,
        };
        assert_eq!(
            selections.expected_entropy_request_form(bad_width),
            Err(expected_err.clone()),
            "request width {bad_width} must be refused"
        );
        assert_eq!(
            selections.expected_entropy_draw_form(bad_width),
            Err(expected_err),
            "draw width {bad_width} must be refused"
        );
    }
} // inner_selections_expected_entropy_forms_admit_in_scope_widths_and_refuse_out_of_scope_widths
