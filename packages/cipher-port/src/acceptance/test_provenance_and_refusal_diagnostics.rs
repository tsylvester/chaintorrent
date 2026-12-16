//! Unit tests for `CipherProvenanceId` constructor/projection and `CipherCompositionRefusal` diagnostic and `Error` trait formatting (`IC-05`, `CR-01`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    SuiteCanonicalCodecIdentifier, SuiteExtentWireWidthIdentifier,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};

use crate::declaration::{
    AES_256_KEY_BYTES, CIPHER_IV_64_ENCODED_BYTES, CipherCrossSlotRelation, CipherIdentifier,
    CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvSlotFormDescriptor,
    CipherKeyCustodyMode, CipherKeySlotFormDescriptor, CipherOperation, CipherSliceFormDescriptor,
    CipherSlicePayloadKind,
};

use super::{
    CipherCompositionRefusal, CipherProvenanceId, CipherProvenanceIdConstructorParamsOverrides,
    CipherProvenanceIdOverrides, build_cipher_provenance_id,
    build_cipher_provenance_id_constructor_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct RefusalDiagnosticOutcome<'a> {
    refusal: CipherCompositionRefusal,
    expected_tokens: &'a [&'a str],
    rendered: String,
    has_source: bool,
}

/// Covers: IC-05, CR-01, BRANCH-PROVENANCE-ID-ZERO-REFUSED
/// Contract: `CipherProvenanceId::try_new` refuses `raw_id == 0_u64` with `CipherCompositionRefusal::ZeroProvenanceIdentifier`.
/// Arrange: `CipherProvenanceIdConstructorParams` built with `raw_id: Some(0_u64)`.
/// Act: invoke `CipherProvenanceId::try_new`.
/// Assert: returns `Err(CipherCompositionRefusal::ZeroProvenanceIdentifier)`.
#[test]
fn provenance_id_refuses_zero_raw_identifier() {
    // Arrange
    let params = build_cipher_provenance_id_constructor_params(
        CipherProvenanceIdConstructorParamsOverrides { raw_id: Some(0) },
    );

    // Act
    let result = CipherProvenanceId::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(CipherCompositionRefusal::ZeroProvenanceIdentifier)
    );
} // provenance_id_refuses_zero_raw_identifier

/// Covers: IC-05, CR-01, BRANCH-PROVENANCE-ID-VALID
/// Contract: `CipherProvenanceId::try_new` admits `raw_id >= 1_u64` (including `1_u64` and `u64::MAX`) and `get` projects the exact non-zero `u64`.
/// Arrange: `CipherProvenanceIdConstructorParams` at minimum non-zero `1_u64` and maximum `u64::MAX`.
/// Act: invoke `CipherProvenanceId::try_new` and `CipherProvenanceId::get` on both values.
/// Assert: both construct `Ok(CipherProvenanceId)` with `get() == 1_u64` and `get() == u64::MAX` and preserve total `Ord` ordering.
#[test]
fn provenance_id_admits_nonzero_values_and_projects_raw_u64() {
    // Arrange
    let min_params = build_cipher_provenance_id_constructor_params(
        CipherProvenanceIdConstructorParamsOverrides { raw_id: Some(1) },
    );
    let max_params = build_cipher_provenance_id_constructor_params(
        CipherProvenanceIdConstructorParamsOverrides {
            raw_id: Some(u64::MAX),
        },
    );

    // Act
    let min_id = CipherProvenanceId::try_new(min_params).expect("1_u64 is a valid provenance id");
    let max_id =
        CipherProvenanceId::try_new(max_params).expect("u64::MAX is a valid provenance id");

    // Assert
    assert_eq!(min_id.get(), 1_u64);
    assert_eq!(max_id.get(), u64::MAX);
    assert!(min_id < max_id);
} // provenance_id_admits_nonzero_values_and_projects_raw_u64

/// Covers: IC-05, CR-01, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every closed variant of `CipherCompositionRefusal` implements `Send + Sync + 'static`, formats canonical identifier spellings and non-zero provenance IDs via `Display` with zero secret bytes, and returns `None` from `Error::source`.
/// Arrange: table containing all 23 closed variants of `CipherCompositionRefusal` paired with expected diagnostic substrings.
/// Act: format each variant via `Display::to_string` and query `std::error::Error::source`.
/// Assert: `CipherCompositionRefusal` is `Send + Sync + 'static`, every rendered string contains its expected canonical identifier or provenance tokens, and `source()` returns `None` on every variant.
#[test]
fn composition_refusal_formats_all_variants_without_secrets_and_has_no_source() {
    // Arrange
    assert_send_sync_static::<CipherCompositionRefusal>();
    let geometry_64 = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let geometry_96 = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let expected_key_secret = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };
    let wrong_key_secret = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AES_256_KEY_BYTES,
    };
    let expected_iv_su = CipherIvFormDescriptor::SixtyFourBit.single_use_form_descriptor();
    let wrong_iv_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
    };
    let expected_key_su = SingleUseFormDescriptor::Unscoped {
        secret_form: expected_key_secret,
    };
    let wrong_key_su = SingleUseFormDescriptor::AssetScoped {
        secret_form: expected_key_secret,
    };
    let p10 = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(10) });
    let p20 = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(20) });
    let p30 = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(30) });

    let cases: [(CipherCompositionRefusal, &[&str]); 23] = [
        (CipherCompositionRefusal::ZeroProvenanceIdentifier, &["0"]),
        (
            CipherCompositionRefusal::PlanCounterLayoutUnsupportedByMember {
                member: CipherIdentifier::Aes256Ctr,
                declared_layout: CounterLayout::SixtyFourIvSixtyFour,
                planned_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            &[
                "aes_256_ctr",
                "aes_ctr_64_iv_64_block",
                "aes_ctr_96_iv_32_block",
            ],
        ),
        (
            CipherCompositionRefusal::SuiteGeometryCodecConflict {
                expected_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                actual_geometry_form: geometry_64,
            },
            &[
                "evm_abi",
                "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64",
            ],
        ),
        (
            CipherCompositionRefusal::SuiteGeometryExtentWidthConflict {
                expected_extent_width: SuiteExtentWireWidthIdentifier::TwoFiftySix,
                actual_geometry_form: geometry_64,
            },
            &[
                "uint256",
                "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64",
            ],
        ),
        (
            CipherCompositionRefusal::SlotCounterLayoutConflict {
                slot: CipherInputSlot::PieceGeometry,
                relation: CipherCrossSlotRelation::UniformCounterLayout,
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            &[
                "piece_geometry",
                "uniform_counter_layout",
                "aes_ctr_64_iv_64_block",
                "aes_ctr_96_iv_32_block",
            ],
        ),
        (
            CipherCompositionRefusal::UnacceptedPieceGeometryForm {
                member: CipherIdentifier::Aes256Ctr,
                slot: CipherInputSlot::PieceGeometry,
                actual_form: geometry_96,
            },
            &[
                "aes_256_ctr",
                "piece_geometry",
                "piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint256",
            ],
        ),
        (
            CipherCompositionRefusal::IvCustodyUnsupportedForOperation {
                operation: CipherOperation::Decrypt,
                slot: CipherInputSlot::InitializationVector,
                relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation,
                custody_mode: CipherIvCustodyMode::SingleUseAllocation,
            },
            &[
                "decrypt",
                "initialization_vector",
                "iv_custody_matches_plan_and_operation",
                "single_use_allocation",
            ],
        ),
        (
            CipherCompositionRefusal::IvSlotDescriptorDisagreement {
                slot: CipherInputSlot::InitializationVector,
                iv_slot_form: CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                iv_form: CipherIvFormDescriptor::NinetySixBit,
            },
            &[
                "initialization_vector",
                "cipher_iv_slot_multi_use_aes_ctr_64_iv_64_block",
                "cipher_iv_96_bit",
            ],
        ),
        (
            CipherCompositionRefusal::IvCustodyConflict {
                slot: CipherInputSlot::InitializationVector,
                relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation,
                expected_custody: CipherIvCustodyMode::MultiUseDeployment,
                actual_custody: CipherIvCustodyMode::SingleUseAllocation,
            },
            &[
                "initialization_vector",
                "multi_use_deployment",
                "single_use_allocation",
            ],
        ),
        (
            CipherCompositionRefusal::UnacceptedIvSlotForm {
                member: CipherIdentifier::Aes256Ctr,
                operation: CipherOperation::Encrypt,
                slot: CipherInputSlot::InitializationVector,
                actual_form: CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            },
            &[
                "aes_256_ctr",
                "encrypt",
                "initialization_vector",
                "cipher_iv_slot_single_use_aes_ctr_64_iv_64_block",
            ],
        ),
        (
            CipherCompositionRefusal::UnexpectedSingleUseIvWrapper {
                slot: CipherInputSlot::InitializationVector,
                custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                actual_single_use_form: expected_iv_su,
            },
            &[
                "initialization_vector",
                "multi_use_deployment",
                "unscoped:public:payload_cipher_iv:75B",
            ],
        ),
        (
            CipherCompositionRefusal::MissingSingleUseIvWrapper {
                slot: CipherInputSlot::InitializationVector,
                custody_mode: CipherIvCustodyMode::SingleUseAllocation,
                expected_single_use_form: expected_iv_su,
            },
            &[
                "initialization_vector",
                "single_use_allocation",
                "unscoped:public:payload_cipher_iv:75B",
            ],
        ),
        (
            CipherCompositionRefusal::IvSingleUseWrapperFormMismatch {
                slot: CipherInputSlot::InitializationVector,
                expected_single_use_form: expected_iv_su,
                actual_single_use_form: wrong_iv_su,
            },
            &[
                "initialization_vector",
                "unscoped:public:payload_cipher_iv:75B",
                "unscoped:public:signed_intent:75B",
            ],
        ),
        (
            CipherCompositionRefusal::KeySlotDescriptorDisagreement {
                slot: CipherInputSlot::PieceGroupKey,
                key_slot_form: CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            },
            &[
                "piece_group_key",
                "cipher_key_slot_multi_use_aes256_ctr_64_iv_64_block",
                "piece_group_key_aes256_ctr_96_iv_32_block",
            ],
        ),
        (
            CipherCompositionRefusal::KeyCustodyConflict {
                slot: CipherInputSlot::PieceGroupKey,
                relation: CipherCrossSlotRelation::KeyCustodyMatchesPlan,
                expected_custody: CipherKeyCustodyMode::MultiUseInMemory,
                actual_custody: CipherKeyCustodyMode::SingleUseMoveOnly,
            },
            &[
                "piece_group_key",
                "key_custody_matches_plan",
                "multi_use_in_memory",
                "single_use_move_only",
            ],
        ),
        (
            CipherCompositionRefusal::UnacceptedKeySlotForm {
                member: CipherIdentifier::Aes256Ctr,
                slot: CipherInputSlot::PieceGroupKey,
                actual_form: CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            },
            &[
                "aes_256_ctr",
                "piece_group_key",
                "cipher_key_slot_single_use_aes256_ctr_64_iv_64_block",
            ],
        ),
        (
            CipherCompositionRefusal::KeySecretWrapperFormMismatch {
                slot: CipherInputSlot::PieceGroupKey,
                expected_secret_form: expected_key_secret,
                actual_secret_form: wrong_key_secret,
            },
            &[
                "piece_group_key",
                "piece_group_key:memory_only:161B",
                "derived_key_material:memory_only:32B",
            ],
        ),
        (
            CipherCompositionRefusal::UnexpectedSingleUseKeyWrapper {
                slot: CipherInputSlot::PieceGroupKey,
                custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
                actual_single_use_form: expected_key_su,
            },
            &[
                "piece_group_key",
                "multi_use_in_memory",
                "unscoped:piece_group_key:memory_only:161B",
            ],
        ),
        (
            CipherCompositionRefusal::KeySingleUseWrapperFormMismatch {
                slot: CipherInputSlot::PieceGroupKey,
                expected_single_use_form: expected_key_su,
                actual_single_use_form: wrong_key_su,
            },
            &[
                "piece_group_key",
                "unscoped:piece_group_key:memory_only:161B",
                "asset_scope:piece_group_key:memory_only:161B",
            ],
        ),
        (
            CipherCompositionRefusal::InputSlicePayloadKindConflict {
                operation: CipherOperation::Encrypt,
                slot: CipherInputSlot::InputSlice,
                relation: CipherCrossSlotRelation::InputSliceKindMatchesOperation,
                expected_kind: CipherSlicePayloadKind::Plaintext,
                actual_kind: CipherSlicePayloadKind::Ciphertext,
                actual_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            },
            &[
                "encrypt",
                "input_slice",
                "input_slice_kind_matches_operation",
                "plaintext",
                "ciphertext",
                "cipher_slice_ciphertext_aes_ctr_64_iv_64_block",
            ],
        ),
        (
            CipherCompositionRefusal::DeploymentProvenanceConflict {
                relation: CipherCrossSlotRelation::MatchingDeploymentIdentity,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                iv_source: p10,
                key_source: p20,
                slice_source: p30,
            },
            &[
                "matching_deployment_identity",
                "deployment_id_bytes64",
                "10",
                "20",
                "30",
            ],
        ),
        (
            CipherCompositionRefusal::GroupIndexProvenanceConflict {
                relation: CipherCrossSlotRelation::MatchingPieceGroupIndex,
                group_index_form: GroupIndexForm::EvmAbi,
                key_group_source: p10,
                slice_group_source: p20,
            },
            &[
                "matching_piece_group_index",
                "group_index_evm_abi",
                "10",
                "20",
            ],
        ),
        (
            CipherCompositionRefusal::GeometryWindowProvenanceConflict {
                relation: CipherCrossSlotRelation::SliceWithinGroupAndExtentBounds,
                piece_geometry_form: geometry_64,
                geometry_slot_source: p10,
                slice_window_source: p30,
            },
            &[
                "slice_within_group_and_extent_bounds",
                "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64",
                "10",
                "30",
            ],
        ),
    ];

    // Act
    let outcomes: Vec<RefusalDiagnosticOutcome<'_>> = cases
        .into_iter()
        .map(|(refusal, expected_tokens)| RefusalDiagnosticOutcome {
            refusal,
            expected_tokens,
            rendered: refusal.to_string(),
            has_source: refusal.source().is_some(),
        })
        .collect();

    // Assert
    for outcome in outcomes {
        assert!(
            !outcome.rendered.is_empty(),
            "Display output must not be empty for {:?}",
            outcome.refusal
        );
        for token in outcome.expected_tokens {
            assert!(
                outcome.rendered.contains(token),
                "expected Display output `{}` to contain `{token}`",
                outcome.rendered
            );
        }
        assert!(
            !outcome.has_source,
            "Error::source must return None for {:?}",
            outcome.refusal
        );
    }
} // composition_refusal_formats_all_variants_without_secrets_and_has_no_source
