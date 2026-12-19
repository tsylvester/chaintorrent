//! Unit tests for [`super::ChainFormsSingleUseInput`] descriptor projections, form-descriptor-only `Debug`/`Display`, constant-time equality, and [`super::ChainFormsErrorCause`] / [`super::ChainFormsPreEffectCause`] constructors (`CR-09@v2`, `LC-13@v2`).

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    EvmSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_claim_voucher_product,
    build_evm_signed_intent_view, build_signed_intent_product,
};
use subtle::ConstantTimeEq;

use crate::declaration::ChainFormsIdentifier;

use super::{
    ChainFormsErrorCause, ChainFormsInputSlot, ChainFormsPreEffectCause, ChainFormsRefusalDetail,
    ChainFormsSingleUseInput, ChainFormsSingleUseInputKind, SampleChainFormsMemberError,
    SampleChainFormsMemberErrorOverrides, build_sample_chain_forms_member_error,
};

/// Covers: CR-09@v2, LC-13@v2, BRANCH-SINGLE-USE-INPUT-BOUNDARY-WRAPPER-METADATA, BRANCH-SINGLE-USE-INPUT-SIGNED-INTENT-METADATA, BRANCH-SINGLE-USE-INPUT-CLAIM-VOUCHER-METADATA
/// Contract: ChainFormsSingleUseInput projects exact kind and form descriptors across secret-backed and public-backed BoundaryWrapper, SignedIntent, and ClaimVoucher variants without consuming any input.
/// Arrange: one MemoryOnly DecryptedCredential BoundaryWrapper, one PublicUnscoped DeploymentId BoundaryWrapper, one EvmEip712 SignedIntent, and one PqPureMlDsa87 ClaimVoucher.
/// Act: evaluate kind, single_use_form_descriptor, secret_form_descriptor, secret_custody_class, signed_intent_form_descriptor, and claim_voucher_form_descriptor on all four inputs.
/// Assert: each variant populates strictly its owning descriptor projections and returns None for every non-owning projection.
#[test]
fn single_use_input_projects_boundary_wrapper_signed_intent_and_claim_voucher_descriptors() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 24,
    };
    let secret_single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let public_single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 64,
    };
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_single_use_form),
        material: None,
    });
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_single_use_form),
            material: None,
        });
    let signed_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: None,
    });
    let claim_voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    });
    let secret_input = ChainFormsSingleUseInput::BoundaryWrapper(secret_wrapper);
    let public_input = ChainFormsSingleUseInput::BoundaryWrapper(public_wrapper);
    let intent_input = ChainFormsSingleUseInput::SignedIntent(signed_intent);
    let voucher_input = ChainFormsSingleUseInput::ClaimVoucher(claim_voucher);

    // Act
    let secret_kind = secret_input.kind();
    let secret_single_use = secret_input.single_use_form_descriptor();
    let secret_descriptor = secret_input.secret_form_descriptor();
    let secret_custody = secret_input.secret_custody_class();
    let secret_intent = secret_input.signed_intent_form_descriptor();
    let secret_voucher = secret_input.claim_voucher_form_descriptor();

    let public_kind = public_input.kind();
    let public_single_use = public_input.single_use_form_descriptor();
    let public_descriptor = public_input.secret_form_descriptor();
    let public_custody = public_input.secret_custody_class();
    let public_intent = public_input.signed_intent_form_descriptor();
    let public_voucher = public_input.claim_voucher_form_descriptor();

    let intent_kind = intent_input.kind();
    let intent_single_use = intent_input.single_use_form_descriptor();
    let intent_descriptor = intent_input.secret_form_descriptor();
    let intent_custody = intent_input.secret_custody_class();
    let intent_projected = intent_input.signed_intent_form_descriptor();
    let intent_voucher = intent_input.claim_voucher_form_descriptor();

    let voucher_kind = voucher_input.kind();
    let voucher_single_use = voucher_input.single_use_form_descriptor();
    let voucher_descriptor = voucher_input.secret_form_descriptor();
    let voucher_custody = voucher_input.secret_custody_class();
    let voucher_intent = voucher_input.signed_intent_form_descriptor();
    let voucher_projected = voucher_input.claim_voucher_form_descriptor();

    // Assert
    assert_eq!(secret_kind, ChainFormsSingleUseInputKind::BoundaryWrapper);
    assert_eq!(secret_single_use, Some(secret_single_use_form));
    assert_eq!(secret_descriptor, Some(secret_form));
    assert_eq!(secret_custody, Some(SecretCustodyClass::MemoryOnly));
    assert_eq!(secret_intent, None);
    assert_eq!(secret_voucher, None);

    assert_eq!(public_kind, ChainFormsSingleUseInputKind::BoundaryWrapper);
    assert_eq!(public_single_use, Some(public_single_use_form));
    assert_eq!(public_descriptor, None);
    assert_eq!(public_custody, None);
    assert_eq!(public_intent, None);
    assert_eq!(public_voucher, None);

    assert_eq!(intent_kind, ChainFormsSingleUseInputKind::SignedIntent);
    assert_eq!(intent_single_use, None);
    assert_eq!(intent_descriptor, None);
    assert_eq!(intent_custody, None);
    assert_eq!(
        intent_projected,
        Some(SignedIntentFormDescriptor::EvmEip712)
    );
    assert_eq!(intent_voucher, None);

    assert_eq!(voucher_kind, ChainFormsSingleUseInputKind::ClaimVoucher);
    assert_eq!(voucher_single_use, None);
    assert_eq!(voucher_descriptor, None);
    assert_eq!(voucher_custody, None);
    assert_eq!(voucher_intent, None);
    assert_eq!(
        voucher_projected,
        Some(ClaimVoucherFormDescriptor::PqPureMlDsa87)
    );
} // single_use_input_projects_boundary_wrapper_signed_intent_and_claim_voucher_descriptors

/// Covers: CR-09@v2, LC-13@v2, BRANCH-SINGLE-USE-INPUT-METADATA-ONLY-DEBUG-AND-DISPLAY
/// Contract: Debug and Display on ChainFormsSingleUseInput emit closed kind spellings and form-descriptor-only summaries while never exposing private secret or single-use payload bytes.
/// Arrange: BoundaryWrapper carrying ASCII secret "SECRET_PAYLOAD_999", SignedIntent carrying call_payload "INTENT_PAYLOAD_777", and BaseDualSigned ClaimVoucher.
/// Act: format all three ChainFormsSingleUseInput variants through Debug and Display.
/// Assert: formatted outputs contain canonical kind().name() and form-descriptor spellings and omit "SECRET_PAYLOAD_999" and "INTENT_PAYLOAD_777".
#[test]
fn single_use_input_debug_and_display_emit_only_form_descriptors_without_payload_bytes() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 18,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(b"SECRET_PAYLOAD_999".to_vec()),
    });
    let boundary_input = ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(secret)),
        },
    ));
    let evm_view = build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
        call_payload: Some(b"INTENT_PAYLOAD_777".to_vec()),
        ..EvmSignedIntentViewOverrides::default()
    });
    let intent_input = ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
        SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(evm_view)),
        },
    ));
    let voucher_input = ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
        ClaimVoucherConstructorParamsOverrides::default(),
    ));

    // Act
    let boundary_debug = format!("{boundary_input:?}");
    let boundary_display = format!("{boundary_input}");
    let intent_debug = format!("{intent_input:?}");
    let intent_display = format!("{intent_input}");
    let voucher_debug = format!("{voucher_input:?}");
    let voucher_display = format!("{voucher_input}");

    // Assert
    assert!(boundary_debug.contains("boundary_single_use_wrapper"));
    assert!(boundary_debug.contains("WrappingKey"));
    assert!(boundary_display.contains("boundary_single_use_wrapper"));
    assert!(boundary_display.contains("asset_scope:wrapping_key:custody_protected:18B"));
    assert!(!boundary_debug.contains("SECRET_PAYLOAD_999"));
    assert!(!boundary_display.contains("SECRET_PAYLOAD_999"));
    assert!(intent_debug.contains("signed_intent_product"));
    assert!(intent_debug.contains("EvmEip712"));
    assert!(intent_display.contains("signed_intent_product"));
    assert!(intent_display.contains("signed_intent_evm_eip712"));
    assert!(!intent_debug.contains("INTENT_PAYLOAD_777"));
    assert!(!intent_display.contains("INTENT_PAYLOAD_777"));
    assert!(voucher_debug.contains("claim_voucher_product"));
    assert!(voucher_debug.contains("BaseDualSigned"));
    assert!(voucher_display.contains("claim_voucher_product"));
    assert!(voucher_display.contains("claim_voucher_base_dual_signed"));
} // single_use_input_debug_and_display_emit_only_form_descriptors_without_payload_bytes

/// Covers: CR-09@v2, LC-13@v2, BRANCH-SINGLE-USE-INPUT-TEST-CT-EQ-MATCH, BRANCH-SINGLE-USE-INPUT-TEST-CT-EQ-MISMATCH
/// Contract: ConstantTimeEq and PartialEq on ChainFormsSingleUseInput return 1_u8 / true for identical variants with matching descriptors and payloads, and 0_u8 / false across differing variants, descriptors, or payload bytes.
/// Arrange: matching twins and payload-mutated / variant-mismatched counterfactuals across BoundaryWrapper, SignedIntent, and ClaimVoucher.
/// Act: evaluate ct_eq and PartialEq across matching pairs, payload-altered pairs, and cross-variant pairs.
/// Assert: matching pairs yield 1_u8 and true while every payload-altered or cross-variant pair yields 0_u8 and false.
#[test]
fn single_use_input_constant_time_equality_matches_identical_wrappers_and_rejects_mismatches() {
    // Arrange
    let wrapper_a = ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(vec![0x11, 0x22, 0x33, 0x44])),
            ..SingleUseWrapperConstructorParamsOverrides::default()
        },
    ));
    let wrapper_b = ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(vec![0x11, 0x22, 0x33, 0x44])),
            ..SingleUseWrapperConstructorParamsOverrides::default()
        },
    ));
    let wrapper_diff = ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(vec![0x11, 0x22, 0x33, 0x99])),
            ..SingleUseWrapperConstructorParamsOverrides::default()
        },
    ));
    let intent_a = ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
        SignedIntentConstructorParamsOverrides::default(),
    ));
    let intent_b = ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
        SignedIntentConstructorParamsOverrides::default(),
    ));
    let intent_pq = ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
        SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: None,
        },
    ));
    let voucher_a = ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
        ClaimVoucherConstructorParamsOverrides::default(),
    ));
    let voucher_b = ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
        ClaimVoucherConstructorParamsOverrides::default(),
    ));

    // Act
    let wrapper_match_choice = wrapper_a.ct_eq(&wrapper_b).unwrap_u8();
    let wrapper_diff_choice = wrapper_a.ct_eq(&wrapper_diff).unwrap_u8();
    let cross_variant_choice = wrapper_a.ct_eq(&intent_a).unwrap_u8();
    let intent_match_choice = intent_a.ct_eq(&intent_b).unwrap_u8();
    let intent_diff_choice = intent_a.ct_eq(&intent_pq).unwrap_u8();
    let voucher_match_choice = voucher_a.ct_eq(&voucher_b).unwrap_u8();
    let voucher_cross_choice = voucher_a.ct_eq(&intent_a).unwrap_u8();

    // Assert
    assert_eq!(wrapper_match_choice, 1_u8);
    assert_eq!(wrapper_a, wrapper_b);
    assert_eq!(wrapper_diff_choice, 0_u8);
    assert_ne!(wrapper_a, wrapper_diff);
    assert_eq!(cross_variant_choice, 0_u8);
    assert_ne!(wrapper_a, intent_a);
    assert_eq!(intent_match_choice, 1_u8);
    assert_eq!(intent_a, intent_b);
    assert_eq!(intent_diff_choice, 0_u8);
    assert_ne!(intent_a, intent_pq);
    assert_eq!(voucher_match_choice, 1_u8);
    assert_eq!(voucher_a, voucher_b);
    assert_eq!(voucher_cross_choice, 0_u8);
    assert_ne!(voucher_a, intent_a);
} // single_use_input_constant_time_equality_matches_identical_wrappers_and_rejects_mismatches

/// Covers: CR-09@v2, BRANCH-CAUSE-FROM-MEMBER-ERROR, BRANCH-PRE-EFFECT-CAUSE-INTO-ERROR-CAUSE
/// Contract: ChainFormsErrorCause::from_member_error and ChainFormsPreEffectCause::from_member_error box concrete member errors with intact type identity, and ChainFormsPreEffectCause::into_error_cause maps all five pre-effect variants into ChainFormsErrorCause.
/// Arrange: a SampleChainFormsMemberError built with code 4_555 and all five ChainFormsPreEffectCause variants.
/// Act: wrap the member error via both from_member_error constructors, convert all five pre-effect causes via into_error_cause(), and downcast the moved boxed member source.
/// Assert: both member-source causes downcast to Some(&expected_member) and the four pre-effect refusal arms map to their matching ChainFormsErrorCause::RefusalDetail arms.
#[test]
fn cause_constructors_preserve_member_errors_and_convert_pre_effect_causes() {
    // Arrange
    let expected_member =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
            code: Some(4_555),
            detail: Some("pre-effect member refusal"),
        });
    let pre_receipt = ChainFormsPreEffectCause::ReceiptFormRefusal {
        expected_slot: ChainFormsInputSlot::ClaimVoucher,
    };
    let pre_unselected = ChainFormsPreEffectCause::UnselectedIdentifier {
        identifier: ChainFormsIdentifier::Pq,
    };
    let pre_lease = ChainFormsPreEffectCause::LiveLeaseConflict;
    let pre_mismatch = ChainFormsPreEffectCause::KeyPayloadMismatch;

    // Act
    let direct_cause = ChainFormsErrorCause::from_member_error(expected_member.clone());
    let pre_member_cause =
        ChainFormsPreEffectCause::from_member_error(expected_member.clone()).into_error_cause();
    let receipt_cause = pre_receipt.into_error_cause();
    let unselected_cause = pre_unselected.into_error_cause();
    let lease_cause = pre_lease.into_error_cause();
    let mismatch_cause = pre_mismatch.into_error_cause();

    // Assert
    let direct_downcast = match &direct_cause {
        ChainFormsErrorCause::MemberSource(source) => {
            source.downcast_ref::<SampleChainFormsMemberError>()
        }
        ChainFormsErrorCause::RefusalDetail(_) => None,
    };
    let pre_downcast = match &pre_member_cause {
        ChainFormsErrorCause::MemberSource(source) => {
            source.downcast_ref::<SampleChainFormsMemberError>()
        }
        ChainFormsErrorCause::RefusalDetail(_) => None,
    };
    assert_eq!(direct_downcast, Some(&expected_member));
    assert_eq!(pre_downcast, Some(&expected_member));
    assert_eq!(
        receipt_cause,
        ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::ReceiptFormRefusal {
            expected_slot: ChainFormsInputSlot::ClaimVoucher,
        })
    );
    assert_eq!(
        unselected_cause,
        ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::UnselectedIdentifier {
            identifier: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        lease_cause,
        ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        mismatch_cause,
        ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch)
    );
} // cause_constructors_preserve_member_errors_and_convert_pre_effect_causes
