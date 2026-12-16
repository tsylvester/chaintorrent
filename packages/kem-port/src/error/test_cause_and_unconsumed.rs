//! Unit tests covering `KemErrorCause` downcasting, projections, outer equality, and display alongside `KemUnconsumedInput` scope projections (`CD-08`), consuming extractors, secret-free formatting, and constant-time equality.

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, CredentialForm, CredentialProductFormDescriptor,
    IdentityScope, IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretView, PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
    build_reissue_witness_product, build_single_use_credential_product,
};
use subtle::ConstantTimeEq;

use super::interface::{
    KemErrorCause, KemErrorCauseKind, KemRefusalDetail, KemSingleUseProductKind, KemUnconsumedInput,
};
use super::mock::{
    KemErrorPartsOverrides, SampleKemMemberError, build_kem_error_parts,
    build_kem_unconsumed_input_for_kind,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateMemberError;

impl std::fmt::Display for AlternateMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("alternate concrete pairing check failed")
    }
}

impl std::error::Error for AlternateMemberError {}

/// Covers: CR-08, BRANCH-ERROR-CAUSE-FROM-MEMBER-SOURCE-AND-DOWNCAST, BRANCH-ERROR-CAUSE-DOWNCAST-MISMATCH-OR-REFUSAL
/// Contract: KemErrorCause::from_member_error boxes a thread-safe member error for typed reference downcasting and returns None on mismatched concrete types or RefusalDetail causes.
/// Arrange: KemErrorCause::from_member_error(SampleKemMemberError::InnerCollaboratorFailure) and KemErrorCause::RefusalDetail(KemRefusalDetail::LiveLeaseConflict).
/// Act: evaluate kind(), admits_single_use_recovery(), member_source(), downcast_member_source_ref::<SampleKemMemberError>(), and downcast_member_source_ref::<AlternateMemberError>() on both causes.
/// Assert: MemberSource downcasts to Some(&InnerCollaboratorFailure), returns None for AlternateMemberError, and RefusalDetail returns None for member_source() and downcast_member_source_ref.
#[test]
fn kem_error_cause_boxes_member_source_and_downcasts_matching_error_type() {
    // Arrange
    let member_cause =
        KemErrorCause::from_member_error(SampleKemMemberError::InnerCollaboratorFailure);
    let refusal_cause = KemErrorCause::RefusalDetail(KemRefusalDetail::LiveLeaseConflict);

    // Act
    let member_kind = member_cause.kind();
    let member_admits = member_cause.admits_single_use_recovery();
    let borrowed_source = member_cause.member_source();
    let exact_downcast = member_cause.downcast_member_source_ref::<SampleKemMemberError>();
    let wrong_type_downcast = member_cause.downcast_member_source_ref::<AlternateMemberError>();
    let refusal_borrowed_source = refusal_cause.member_source();
    let refusal_downcast = refusal_cause.downcast_member_source_ref::<SampleKemMemberError>();

    // Assert
    assert_eq!(member_kind, KemErrorCauseKind::MemberSource);
    assert!(member_admits);
    assert!(borrowed_source.is_some());
    assert_eq!(
        exact_downcast,
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
    assert_eq!(wrong_type_downcast, None);
    assert!(refusal_borrowed_source.is_none());
    assert_eq!(refusal_downcast, None);
} // kem_error_cause_boxes_member_source_and_downcasts_matching_error_type

/// Covers: CR-08, BRANCH-ERROR-CAUSE-REFUSAL-DETAIL-PROJECTION, BRANCH-ERROR-CAUSE-OUTER-EQUALITY-MEMBER-SOURCES, BRANCH-ERROR-CAUSE-OUTER-EQUALITY-REFUSAL-OR-CROSS-ARM, BRANCH-ERROR-CAUSE-DISPLAY-DELEGATION
/// Contract: KemErrorCause projects RefusalDetail kind, recovery, and detail references, treats all MemberSource arms as outer-equal while comparing RefusalDetail values and rejecting cross-arm equality, and delegates Display to the underlying cause.
/// Arrange: two MemberSource causes wrapping distinct error types alongside LiveLeaseConflict (twice) and AlreadyClaimedSingleUseOutput RefusalDetail causes.
/// Act: evaluate kind(), admits_single_use_recovery(), refusal_detail(), PartialEq comparisons across all arm combinations, and Display formatting.
/// Assert: RefusalDetail projections match their details, MemberSource returns None for refusal_detail(), outer equality matches same-arm semantics, and Display matches the underlying source or detail text.
#[test]
fn kem_error_cause_projects_refusal_detail_outer_equality_and_display() {
    // Arrange
    let first_member =
        KemErrorCause::from_member_error(SampleKemMemberError::AlgebraicInvariantRefused);
    let second_member = KemErrorCause::from_member_error(AlternateMemberError);
    let lease_left = KemErrorCause::RefusalDetail(KemRefusalDetail::LiveLeaseConflict);
    let lease_right = KemErrorCause::RefusalDetail(KemRefusalDetail::LiveLeaseConflict);
    let already_claimed =
        KemErrorCause::RefusalDetail(KemRefusalDetail::AlreadyClaimedSingleUseOutput);

    // Act
    let lease_kind = lease_left.kind();
    let lease_recovery = lease_left.admits_single_use_recovery();
    let claimed_recovery = already_claimed.admits_single_use_recovery();
    let lease_detail = lease_left.refusal_detail();
    let member_detail = first_member.refusal_detail();
    let member_text = second_member.to_string();
    let refusal_text = lease_left.to_string();

    // Assert
    assert_eq!(lease_kind, KemErrorCauseKind::RefusalDetail);
    assert!(lease_recovery);
    assert!(!claimed_recovery);
    assert_eq!(lease_detail, Some(&KemRefusalDetail::LiveLeaseConflict));
    assert_eq!(member_detail, None);
    assert_eq!(first_member, second_member);
    assert_eq!(lease_left, lease_right);
    assert_ne!(lease_left, already_claimed);
    assert_ne!(first_member, lease_left);
    assert_ne!(lease_left, first_member);
    assert_eq!(member_text, "alternate concrete pairing check failed");
    assert_eq!(refusal_text, "live_lease_conflict");
} // kem_error_cause_projects_refusal_detail_outer_equality_and_display

/// Covers: CD-08, CR-08, BRANCH-UNCONSUMED-INPUT-PROJECTIONS-AND-ASSET-GRANT
/// Contract: KemUnconsumedInput projects KemSingleUseProductKind, CredentialForm, IdentityScope::Asset, SingleUseScope::AssetScope, grant admission true, SecretMaterialKind, and SecretCustodyClass across all four asset-scoped single-use wrappers.
/// Arrange: build all four asset-scoped KemUnconsumedInput variants via build_kem_unconsumed_input_for_kind.
/// Act: evaluate kind(), credential_form(), identity_scope(), single_use_scope(), admits_holder_assisted_grant(), secret_material_kind(), and secret_custody_class() on each variant.
/// Assert: every variant reports IdentityScope::Asset, SingleUseScope::AssetScope, admits_holder_assisted_grant() == true, and its exact material kind and custody class.
#[test]
fn kem_unconsumed_input_projects_asset_metadata_and_admits_holder_assisted_grant() {
    // Arrange
    let cases = [
        (
            "issuance_secret",
            build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::IssuanceSecret),
            KemSingleUseProductKind::IssuanceSecret,
            CredentialForm::BonehBoyenBls12_381Asset,
            SecretMaterialKind::IssuanceSecret,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            "credential",
            build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::Credential),
            KemSingleUseProductKind::Credential,
            CredentialForm::BonehBoyenBls12_381Asset,
            SecretMaterialKind::DecryptedCredential,
            SecretCustodyClass::MemoryOnly,
        ),
        (
            "reissue_witness",
            build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::ReissueWitness),
            KemSingleUseProductKind::ReissueWitness,
            CredentialForm::BonehBoyenBls12_381Asset,
            SecretMaterialKind::ProtocolWitness,
            SecretCustodyClass::MemoryOnly,
        ),
        (
            "encapsulated_key",
            build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::EncapsulatedKey),
            KemSingleUseProductKind::EncapsulatedKey,
            CredentialForm::BonehBoyenBls12_381Asset,
            SecretMaterialKind::DerivedKeyMaterial,
            SecretCustodyClass::MemoryOnly,
        ),
    ];

    // Act & Assert
    for (case_name, input, expected_kind, expected_form, expected_material, expected_custody) in
        cases
    {
        // Act
        let actual_kind = input.kind();
        let actual_form = input.credential_form();
        let actual_scope = input.identity_scope();
        let actual_single_use_scope = input.single_use_scope();
        let actual_grant = input.admits_holder_assisted_grant();
        let actual_material = input.secret_material_kind();
        let actual_custody = input.secret_custody_class();

        // Assert
        assert_eq!(actual_kind, expected_kind, "case: {case_name}");
        assert_eq!(actual_form, expected_form, "case: {case_name}");
        assert_eq!(actual_scope, IdentityScope::Asset, "case: {case_name}");
        assert_eq!(
            actual_single_use_scope,
            SingleUseScope::AssetScope,
            "case: {case_name}"
        );
        assert!(actual_grant, "case: {case_name}");
        assert_eq!(actual_material, expected_material, "case: {case_name}");
        assert_eq!(actual_custody, expected_custody, "case: {case_name}");
    }
} // kem_unconsumed_input_projects_asset_metadata_and_admits_holder_assisted_grant

/// Covers: CD-08, CR-08, BRANCH-UNCONSUMED-INPUT-ENTITLEMENT-GRANT-REFUSED
/// Contract: KemUnconsumedInput wrapping any entitlement-scoped single-use product reports IdentityScope::Entitlement and SingleUseScope::EntitlementScope and refuses holder-assisted grant authorship.
/// Arrange: build entitlement-scoped IssuanceSecretProduct, SingleUseCredentialProduct, ReissueWitnessProduct, and SingleUseEncapsulatedKeyProduct wrappers inside KemUnconsumedInput.
/// Act: evaluate credential_form(), identity_scope(), single_use_scope(), and admits_holder_assisted_grant() across all four entitlement-scoped variants.
/// Assert: every variant projects its entitlement CredentialForm, IdentityScope::Entitlement, SingleUseScope::EntitlementScope, and admits_holder_assisted_grant() == false.
#[test]
fn kem_unconsumed_input_refuses_holder_assisted_grant_under_entitlement_scope() {
    // Arrange
    let cases = [
        (
            "entitlement_issuance_secret",
            KemUnconsumedInput::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    view: None,
                },
            )),
            CredentialForm::AlternativeDDualEntitlement,
        ),
        (
            "entitlement_credential",
            KemUnconsumedInput::Credential(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                    ),
                    view: None,
                },
            )),
            CredentialForm::BonehBoyenBls12_381Entitlement,
        ),
        (
            "entitlement_witness",
            KemUnconsumedInput::ReissueWitness(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
                    ),
                    view: None,
                },
            )),
            CredentialForm::BonehBoyenBn254Entitlement,
        ),
        (
            "entitlement_encapsulated_key",
            KemUnconsumedInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    view: None,
                },
            )),
            CredentialForm::AlternativeDDualEntitlement,
        ),
    ];

    // Act & Assert
    for (case_name, input, expected_form) in cases {
        // Act
        let actual_form = input.credential_form();
        let actual_scope = input.identity_scope();
        let actual_single_use_scope = input.single_use_scope();
        let actual_grant = input.admits_holder_assisted_grant();

        // Assert
        assert_eq!(actual_form, expected_form, "case: {case_name}");
        assert_eq!(
            actual_scope,
            IdentityScope::Entitlement,
            "case: {case_name}"
        );
        assert_eq!(
            actual_single_use_scope,
            SingleUseScope::EntitlementScope,
            "case: {case_name}"
        );
        assert!(!actual_grant, "case: {case_name}");
    }
} // kem_unconsumed_input_refuses_holder_assisted_grant_under_entitlement_scope

/// Covers: CR-08, BRANCH-UNCONSUMED-INPUT-TRY-EXTRACT-MATCH, BRANCH-UNCONSUMED-INPUT-TRY-EXTRACT-MISMATCH-PRESERVES-CUSTODY
/// Contract: every try_into_* extractor on KemUnconsumedInput returns Err(self) preserving custody on a mismatched variant and returns Ok(product) by move on the matching variant.
/// Arrange: build all four KemUnconsumedInput variants alongside independently built expected product wrappers.
/// Act: run a mismatched try_into_* probe on each variant followed by the matching try_into_* extractor on the preserved Err payload.
/// Assert: every mismatched probe returns Err equal to an untouched fixture of that variant and every matching probe returns Ok equal to the expected product wrapper.
#[test]
fn kem_unconsumed_input_extractors_preserve_custody_on_mismatch_and_extract_on_match() {
    // Arrange
    let issuance = build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::IssuanceSecret);
    let credential = build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::Credential);
    let witness = build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::ReissueWitness);
    let encapsulated =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::EncapsulatedKey);

    let expected_issuance_input =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::IssuanceSecret);
    let expected_credential_input =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::Credential);
    let expected_witness_input =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::ReissueWitness);
    let expected_encapsulated_input =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::EncapsulatedKey);

    let expected_issuance_product =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let expected_credential_product = build_single_use_credential_product(
        SingleUseCredentialProductConstructorParamsOverrides::default(),
    );
    let expected_witness_product =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides::default());
    let expected_encapsulated_product = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
    );

    // Act
    let issuance_mismatch = issuance
        .try_into_credential()
        .expect_err("IssuanceSecret must refuse try_into_credential");
    let credential_mismatch = credential
        .try_into_reissue_witness()
        .expect_err("Credential must refuse try_into_reissue_witness");
    let witness_mismatch = witness
        .try_into_encapsulated_key()
        .expect_err("ReissueWitness must refuse try_into_encapsulated_key");
    let encapsulated_mismatch = encapsulated
        .try_into_issuance_secret()
        .expect_err("EncapsulatedKey must refuse try_into_issuance_secret");

    // Assert
    assert_eq!(issuance_mismatch, expected_issuance_input);
    assert_eq!(credential_mismatch, expected_credential_input);
    assert_eq!(witness_mismatch, expected_witness_input);
    assert_eq!(encapsulated_mismatch, expected_encapsulated_input);

    // Act
    let extracted_issuance = issuance_mismatch.try_into_issuance_secret();
    let extracted_credential = credential_mismatch.try_into_credential();
    let extracted_witness = witness_mismatch.try_into_reissue_witness();
    let extracted_encapsulated = encapsulated_mismatch.try_into_encapsulated_key();

    // Assert
    assert_eq!(extracted_issuance, Ok(expected_issuance_product));
    assert_eq!(extracted_credential, Ok(expected_credential_product));
    assert_eq!(extracted_witness, Ok(expected_witness_product));
    assert_eq!(extracted_encapsulated, Ok(expected_encapsulated_product));
} // kem_unconsumed_input_extractors_preserve_custody_on_mismatch_and_extract_on_match

/// Covers: CR-08, BRANCH-UNCONSUMED-INPUT-FORM-DESCRIPTOR-FORMATTING, BRANCH-UNCONSUMED-INPUT-TEST-CT-EQ-SAME-VARIANT, BRANCH-UNCONSUMED-INPUT-TEST-CT-EQ-DISTINCT-VARIANTS
/// Contract: KemUnconsumedInput and KemErrorParts format form-descriptor-only Debug and Display output without leaking secret bytes, and ConstantTimeEq compares equal only on matching variant, descriptor, and secret content.
/// Arrange: build IssuanceSecret KemUnconsumedInput instances with matching and differing 32-byte canary secrets, build all four product kinds, and build KemErrorParts holding the canary secret.
/// Act: format Debug and Display on KemUnconsumedInput and Debug on KemErrorParts, and evaluate ct_eq and PartialEq across matching, differing-secret, and distinct-variant pairs.
/// Assert: Debug and Display contain descriptor names and omit the raw secret canary, ct_eq returns 1_u8 on identical variant+secret and 0_u8 on differing secret or distinct variants.
#[test]
fn kem_unconsumed_input_formats_form_descriptors_without_leaking_secrets_and_compares_constant_time()
 {
    // Arrange
    let canary_bytes = b"ISSUANCE_SECRET_RAW_CANARY_32_B!";
    let alternate_bytes = b"DIFFERENT_SECRET_RAW_CANARY_32B!";
    let canary_left = KemUnconsumedInput::IssuanceSecret(build_issuance_secret_product(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(canary_bytes.to_vec()),
                            },
                        )),
                        ..Default::default()
                    },
                ),
            )),
        },
    ));
    let canary_right = KemUnconsumedInput::IssuanceSecret(build_issuance_secret_product(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(canary_bytes.to_vec()),
                            },
                        )),
                        ..Default::default()
                    },
                ),
            )),
        },
    ));
    let different_secret = KemUnconsumedInput::IssuanceSecret(build_issuance_secret_product(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(alternate_bytes.to_vec()),
                            },
                        )),
                        ..Default::default()
                    },
                ),
            )),
        },
    ));
    let parts_with_canary = build_kem_error_parts(KemErrorPartsOverrides {
        unconsumed_single_use: Some(Some(KemUnconsumedInput::IssuanceSecret(
            build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                    build_boneh_boyen_issuance_secret_material_view(
                        BonehBoyenIssuanceSecretMaterialViewOverrides {
                            master_scalar_alpha: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                        declared_byte_length: PAIRING_SCALAR_BYTES,
                                    }),
                                    secret_bytes: Some(canary_bytes.to_vec()),
                                },
                            )),
                            ..Default::default()
                        },
                    ),
                )),
            }),
        ))),
        ..Default::default()
    });
    let credential = build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::Credential);
    let witness = build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::ReissueWitness);
    let encapsulated =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::EncapsulatedKey);

    // Act
    let debug_text = format!("{canary_left:?}");
    let display_text = canary_left.to_string();
    let parts_debug_text = format!("{parts_with_canary:?}");
    let same_ct = canary_left.ct_eq(&canary_right).unwrap_u8();
    let diff_secret_ct = canary_left.ct_eq(&different_secret).unwrap_u8();
    let cross_ic = canary_left.ct_eq(&credential).unwrap_u8();
    let cross_cw = credential.ct_eq(&witness).unwrap_u8();
    let cross_we = witness.ct_eq(&encapsulated).unwrap_u8();
    let cross_ei = encapsulated.ct_eq(&canary_left).unwrap_u8();

    // Assert
    assert!(debug_text.contains("BonehBoyenBls12_381Asset"));
    assert!(!debug_text.contains("ISSUANCE_SECRET_RAW_CANARY_32_B!"));
    assert!(display_text.contains("issuance_secret_boneh_boyen_bls12_381_asset"));
    assert!(!display_text.contains("ISSUANCE_SECRET_RAW_CANARY_32_B!"));
    assert!(parts_debug_text.contains("KemErrorParts"));
    assert!(!parts_debug_text.contains("ISSUANCE_SECRET_RAW_CANARY_32_B!"));
    assert_eq!(same_ct, 1_u8);
    assert_eq!(canary_left, canary_right);
    assert_eq!(diff_secret_ct, 0_u8);
    assert_ne!(canary_left, different_secret);
    assert_eq!(cross_ic, 0_u8);
    assert_eq!(cross_cw, 0_u8);
    assert_eq!(cross_we, 0_u8);
    assert_eq!(cross_ei, 0_u8);
    assert_ne!(canary_left, credential);
    assert_ne!(credential, witness);
    assert_ne!(witness, encapsulated);
} // kem_unconsumed_input_formats_form_descriptors_without_leaking_secrets_and_compares_constant_time
