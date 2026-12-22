//! Unit tests for [`DeliveryStageRecoveredInputs`] construction, extraction, secret-free formatting, and `test-support` constant-time equality in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, CredentialProductFormDescriptor,
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretView, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
    build_reissue_witness_product, build_single_use_credential_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};

use crate::declaration::DeliveryStageInputSlot;

use super::interface::DeliveryStageRecoveredInputs;
use super::mock::{
    DeliveryStageRecoveredInputFormsOverrides, DeliveryStageRecoveredInputsOverrides,
    DeliveryStageRecoveredInputsParamsOverrides, build_delivery_stage_recovered_input_forms,
    build_delivery_stage_recovered_inputs, build_delivery_stage_recovered_inputs_params,
};

/// Covers: CD-01, CD-02, CD-05, CD-06, CD-08, XA-04, BRANCH-RECOVERED-INPUTS-EMPTY
/// Contract: DeliveryStageRecoveredInputs::from_params with all six slots None constructs an empty recovery container whose into_params returns all-None params.
/// Arrange: all-None DeliveryStageRecoveredInputsParams built directly via build_delivery_stage_recovered_inputs_params.
/// Act: construct DeliveryStageRecoveredInputs, inspect is_empty, recovered_slots, form_descriptors, per-slot form accessors, and extract via into_params.
/// Assert: is_empty is true, recovered_slots is empty, all form descriptors are None, and into_params yields all-None params.
#[test]
fn recovered_inputs_empty_constructs_and_extracts_all_none() {
    // Arrange
    let params =
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        });

    // Act
    let recovered = DeliveryStageRecoveredInputs::from_params(params);
    let is_empty = recovered.is_empty();
    let slots = recovered.recovered_slots();
    let forms = recovered.form_descriptors();
    let per_slot = (
        recovered.issuance_secret_form(),
        recovered.holder_credential_form(),
        recovered.reissue_witness_form(),
        recovered.wrap_coins_form(),
        recovered.signed_intent_form(),
        recovered.claim_voucher_form(),
    );
    let extracted = recovered.into_params();

    // Assert
    assert!(is_empty);
    assert!(slots.is_empty());
    assert_eq!(
        forms,
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        })
    );
    assert_eq!(per_slot, (None, None, None, None, None, None));
    assert_eq!(
        extracted,
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        })
    );
} // recovered_inputs_empty_constructs_and_extracts_all_none

/// Covers: CD-01, CD-02, CD-05, CD-06, CD-08, XA-04, BRANCH-RECOVERED-INPUTS-PRESENT
/// Contract: DeliveryStageRecoveredInputs retains every supplied move-only single-use product across all six slots, projects exact slots and form descriptors, and returns all wrappers unchanged via into_params.
/// Arrange: DeliveryStageRecoveredInputsParams populated across all six single-use slots plus default builder values.
/// Act: construct via from_params, inspect is_empty, recovered_slots, form_descriptors, per-slot accessors, and extract via into_params.
/// Assert: is_empty is false, recovered_slots contains all six single-use slots in canonical order, form descriptors match every wrapper, and extracted params equal a fresh identical set.
#[test]
fn recovered_inputs_present_projects_all_six_slots_and_moves_wrappers_intact() {
    // Arrange
    let params =
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let expected_extracted =
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let default_recovered =
        build_delivery_stage_recovered_inputs(DeliveryStageRecoveredInputsOverrides::default());
    let default_forms = build_delivery_stage_recovered_input_forms(
        DeliveryStageRecoveredInputFormsOverrides::default(),
    );

    // Act
    let recovered = DeliveryStageRecoveredInputs::from_params(params);
    let is_empty = recovered.is_empty();
    let slots = recovered.recovered_slots();
    let forms = recovered.form_descriptors();
    let per_slot = (
        recovered.issuance_secret_form(),
        recovered.holder_credential_form(),
        recovered.reissue_witness_form(),
        recovered.wrap_coins_form(),
        recovered.signed_intent_form(),
        recovered.claim_voucher_form(),
    );
    let extracted = recovered.into_params();

    // Assert
    assert!(!is_empty);
    let expected_slots = BTreeSet::from([
        DeliveryStageInputSlot::IssuanceSecret,
        DeliveryStageInputSlot::HolderCredential,
        DeliveryStageInputSlot::ReissueWitness,
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlot::ClaimVoucher,
    ]);
    assert_eq!(slots, expected_slots);
    assert_eq!(
        forms,
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            holder_credential: Some(Some(
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
            )),
            claim_voucher: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
            ..Default::default()
        })
    );
    assert_eq!(
        per_slot,
        (
            forms.issuance_secret,
            forms.holder_credential,
            forms.reissue_witness,
            forms.wrap_coins,
            forms.signed_intent,
            forms.claim_voucher,
        )
    );
    assert_eq!(extracted, expected_extracted);
    assert_eq!(default_recovered.form_descriptors(), default_forms);
} // recovered_inputs_present_projects_all_six_slots_and_moves_wrappers_intact

/// Covers: CD-01, CD-02, CD-05, CD-06, CD-08, XA-04, BRANCH-RECOVERED-INPUTS-SECRET-FREE-FORMAT
/// Contract: Debug and Display on DeliveryStageRecoveredInputs and Debug on DeliveryStageRecoveredInputsParams emit only slot names and closed form descriptors, never raw secret bytes.
/// Arrange: an IssuanceSecretProduct holding recognizable canary secret bytes inside DeliveryStageRecoveredInputsParams and DeliveryStageRecoveredInputs, plus an empty DeliveryStageRecoveredInputs.
/// Act: format params with Debug and recovered inputs with both Debug and Display.
/// Assert: formatted outputs name slots and closed form descriptors, empty Display renders "none", and none contain the canary secret text or hex bytes.
#[test]
fn recovered_inputs_format_debug_and_display_without_secret_bytes() {
    // Arrange
    let canary_ascii = "DELIVERY_SECRET_LEAK_CANARY_9876";
    let canary_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: canary_ascii.len(),
        }),
        secret_bytes: Some(canary_ascii.as_bytes().to_vec()),
    });
    let view = IssuanceSecretView::BonehBoyenBls12_381Asset(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides {
                master_scalar_alpha: Some(canary_secret),
                ..Default::default()
            },
        ),
    );
    let issuance_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(view),
        });
    let params =
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            issuance_secret: Some(Some(issuance_secret)),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        });
    let empty_recovered =
        build_delivery_stage_recovered_inputs(DeliveryStageRecoveredInputsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        });

    // Act
    let params_debug = format!("{params:?}");
    let recovered = DeliveryStageRecoveredInputs::from_params(params);
    let recovered_debug = format!("{recovered:?}");
    let recovered_display = format!("{recovered}");
    let empty_display = format!("{empty_recovered}");

    // Assert
    for rendered in [&params_debug, &recovered_debug, &recovered_display] {
        assert!(!rendered.contains(canary_ascii));
        assert!(!rendered.contains("44454c4956455259"));
        assert!(!rendered.contains("44454C4956455259"));
    }
    assert!(params_debug.contains("issuance_secret"));
    assert!(recovered_debug.contains("issuance_secret"));
    assert!(recovered_display.contains("issuance_secret"));
    assert!(recovered_display.contains("issuance_secret_boneh_boyen_bls12_381_asset"));
    assert!(empty_display.contains("none"));
} // recovered_inputs_format_debug_and_display_without_secret_bytes

/// Covers: CD-01, CD-02, CD-05, CD-06, CD-08, BRANCH-RECOVERED-INPUTS-TEST-EQ-MATCH, BRANCH-RECOVERED-INPUTS-TEST-EQ-MISMATCH
/// Contract: Under test/test-support, DeliveryStageRecoveredInputs and DeliveryStageRecoveredInputsParams compare equal when all six single-use slots match in presence, form, and payload, and compare unequal when any single slot differs in presence, form descriptor, or wrapped payload bytes under an identical form descriptor.
/// Arrange: two identical six-slot bundles, six single-slot presence/form mismatch bundles, and one same-form-descriptor bundle differing solely in wrapped issuance-secret payload bytes.
/// Act: compare equal pairs and all seven mismatch pairs on both DeliveryStageRecoveredInputsParams and DeliveryStageRecoveredInputs.
/// Assert: identical pairs return true and all seven discrepancy pairs (including same-form different-payload bytes) return false.
#[test]
fn recovered_inputs_test_support_equality_detects_match_and_every_slot_mismatch() {
    // Arrange
    let left_params =
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let right_params =
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let alt_secret_view = IssuanceSecretView::BonehBoyenBls12_381Asset(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides {
                master_scalar_alpha: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: 32,
                        }),
                        secret_bytes: Some(vec![0x5A_u8; 32]),
                    },
                )),
                ..Default::default()
            },
        ),
    );
    let mismatch_cases = [
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            issuance_secret: Some(Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
                    view: None,
                },
            ))),
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(None),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            reissue_witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
                    ),
                    view: None,
                },
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            wrap_coins: Some(None),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    view: None,
                },
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    view: None,
                },
            ))),
            ..Default::default()
        }),
        build_delivery_stage_recovered_inputs_params(DeliveryStageRecoveredInputsParamsOverrides {
            issuance_secret: Some(Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                    view: Some(alt_secret_view),
                },
            ))),
            holder_credential: Some(Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))),
            claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
    ];

    // Act
    let params_match = left_params == right_params;
    let params_mismatches: Vec<bool> = mismatch_cases
        .iter()
        .map(|candidate| left_params == *candidate)
        .collect();
    let left_recovered = DeliveryStageRecoveredInputs::from_params(left_params);
    let right_recovered = DeliveryStageRecoveredInputs::from_params(right_params);
    let recovered_match = left_recovered == right_recovered;
    let recovered_mismatches: Vec<bool> = mismatch_cases
        .into_iter()
        .map(|candidate| left_recovered == DeliveryStageRecoveredInputs::from_params(candidate))
        .collect();

    // Assert
    assert!(params_match);
    assert_eq!(params_mismatches, vec![false; 7]);
    assert!(recovered_match);
    assert_eq!(recovered_mismatches, vec![false; 7]);
} // recovered_inputs_test_support_equality_detects_match_and_every_slot_mismatch
