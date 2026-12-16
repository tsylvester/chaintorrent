//! Unit tests proving upstream vs direct `CipherReceiptRefusalReason` and `CipherRefusalDetail` `source()` and `Display` behavior, together with `CipherCause` member-source downcasting and family-refusal isolation.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_settled_output_slot, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError,
};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::compatibility_suite::{
    CompatibilitySuiteError, SuitePayloadCipherIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    DeploymentIdentityError, build_deployment_id, build_deployment_id_view,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexConstructorParamsOverrides, PieceGeometryError,
    PieceGeometryForm, build_group_index,
};

use crate::declaration::{
    CIPHER_BLOCK_BYTES, CipherDeclarationError, CipherIdentifier, CipherInputSlot,
    CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherOperation, CipherSliceFormDescriptor,
    CipherSlicePayloadKind,
};

use super::{
    CipherAlignmentRefusalReason, CipherCause, CipherCauseKind, CipherCounterOverflowReason,
    CipherDisposition, CipherReceiptRefusalReason, CipherRefusalDetail, SampleCipherMemberError,
    SampleCipherMemberErrorOverrides, build_sample_cipher_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct UnrelatedMemberError;

impl Display for UnrelatedMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("unrelated member error")
    }
}

impl Error for UnrelatedMemberError {}

/// Covers: CR-01@v2, CR-07@v2, BRANCH-REFUSAL-SOURCE-UPSTREAM-OR-NONE
/// Contract: CipherReceiptRefusalReason::source and CipherRefusalDetail::source borrow Some(inner) on the seven carried upstream error arms and return None on all direct refusal arms while Display formats canonical identifiers and metadata with zero raw payload bytes.
/// Arrange: all seven upstream-error CipherReceiptRefusalReason arms, all fourteen direct CipherReceiptRefusalReason arms, and direct CipherRefusalDetail variants including ReplayedFailure carrying b"RAW_SETTLED_SLOT_BYTES".
/// Act: evaluate source(), downcast carried upstream error references, and format Display strings across upstream and direct refusals.
/// Assert: all seven upstream arms downcast to their exact concrete upstream error values, all fourteen direct receipt reasons return None from source() and format non-empty text omitting raw DeploymentId Debug bytes ("65, 65" and "66, 66"), and all seven non-receipt CipherRefusalDetail arms return None from source() and format canonical kind identifiers while omitting "RAW_SETTLED_SLOT_BYTES" and its Debug byte sequence "82, 65, 87".
#[test]
fn refusal_sources_and_display_surface_upstream_errors_and_omit_raw_bytes() {
    // Arrange
    let declaration_reason =
        CipherReceiptRefusalReason::Declaration(CipherDeclarationError::EmptyProductEncoding);
    let secret_reason =
        CipherReceiptRefusalReason::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let single_use_reason = CipherReceiptRefusalReason::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    let deployment_reason =
        CipherReceiptRefusalReason::DeploymentIdentity(DeploymentIdentityError::ZeroDeploymentId);
    let geometry_reason =
        CipherReceiptRefusalReason::PieceGeometry(PieceGeometryError::EmptyProductEncoding);
    let capsule_reason = CipherReceiptRefusalReason::CapsuleAndKeyForms(
        CapsuleAndKeyFormsError::EmptyProductEncoding,
    );
    let suite_reason = CipherReceiptRefusalReason::CompatibilitySuite(
        CompatibilitySuiteError::EmptyProductEncoding,
    );

    let dep_a = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x41_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let dep_b = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let direct_reasons = [
        CipherReceiptRefusalReason::GeometryFormUnaccepted {
            received_form: PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            },
        },
        CipherReceiptRefusalReason::IvFormUnaccepted {
            expected_form: CipherIvFormDescriptor::SixtyFourBit,
            received_form: CipherIvFormDescriptor::NinetySixBit,
        },
        CipherReceiptRefusalReason::IvSlotFormUnaccepted {
            expected_form: CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            received_form: CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
        },
        CipherReceiptRefusalReason::KeySlotFormUnaccepted {
            expected_form: CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            received_form: CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
        },
        CipherReceiptRefusalReason::SliceFormUnaccepted {
            expected_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            received_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        },
        CipherReceiptRefusalReason::OperationSliceKindMismatch {
            operation: CipherOperation::Encrypt,
            expected_kind: CipherSlicePayloadKind::Plaintext,
            received_kind: CipherSlicePayloadKind::Ciphertext,
        },
        CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
            operation: CipherOperation::Decrypt,
            received_mode: CipherIvCustodyMode::SingleUseAllocation,
        },
        CipherReceiptRefusalReason::IvCustodyModeMismatch {
            expected_mode: CipherIvCustodyMode::MultiUseDeployment,
            received_mode: CipherIvCustodyMode::SingleUseAllocation,
        },
        CipherReceiptRefusalReason::KeyCustodyModeMismatch {
            expected_mode: CipherKeyCustodyMode::MultiUseInMemory,
            received_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
        },
        CipherReceiptRefusalReason::SuiteCipherMismatch {
            expected_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
            received_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
        },
        CipherReceiptRefusalReason::CrossSlotDeploymentIdMismatch {
            reference_slot: CipherInputSlot::InitializationVector,
            mismatched_slot: CipherInputSlot::InputSlice,
            expected_deployment_id: dep_a,
            received_deployment_id: dep_b,
        },
        CipherReceiptRefusalReason::CrossSlotGroupIndexMismatch {
            key_group_index: build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(0),
            }),
            slice_group_index: build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(3),
            }),
        },
        CipherReceiptRefusalReason::SingleUsePayloadIvFormMismatch {
            expected_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                declared_byte_length: 75,
            },
            received_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                },
            },
        },
        CipherReceiptRefusalReason::PieceGroupKeySecretMetadataMismatch {
            expected_material_kind: SecretMaterialKind::PieceGroupKey,
            received_material_kind: SecretMaterialKind::WrappingKey,
            expected_custody_class: SecretCustodyClass::MemoryOnly,
            received_custody_class: SecretCustodyClass::CustodyProtected,
        },
    ];

    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        encoded_bytes: Some(b"RAW_SETTLED_SLOT_BYTES".to_vec()),
                        ..SettledOutputSlotConstructorParamsOverrides::default()
                    },
                )],
            }),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let direct_details = [
        CipherRefusalDetail::CounterOverflow {
            reason: CipherCounterOverflowReason::BlockCounterWraparound {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                starting_block_index: u64::MAX,
                block_count: 1,
            },
        },
        CipherRefusalDetail::AlignmentRefusal {
            reason: CipherAlignmentRefusalReason::UnalignedGroupByteOffset {
                block_bytes: CIPHER_BLOCK_BYTES,
                group_byte_offset: 8,
            },
        },
        CipherRefusalDetail::UnselectedIdentifier {
            identifier: CipherIdentifier::Aes256Ctr,
        },
        CipherRefusalDetail::ReplayedFailure { outcome },
        CipherRefusalDetail::LiveLeaseConflict,
        CipherRefusalDetail::KeyPayloadMismatch,
        CipherRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    let upstream_detail = CipherRefusalDetail::ReceiptFormRefusal {
        slot: CipherInputSlot::PieceGroupKey,
        reason: secret_reason.clone(),
    };
    let upstream_detail_display = upstream_detail.to_string();
    let direct_detail_displays: Vec<String> =
        direct_details.iter().map(ToString::to_string).collect();

    // Assert
    assert_eq!(
        declaration_reason
            .source()
            .and_then(|err| err.downcast_ref::<CipherDeclarationError>()),
        Some(&CipherDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        secret_reason
            .source()
            .and_then(|err| err.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        single_use_reason
            .source()
            .and_then(|err| err.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        })
    );
    assert_eq!(
        deployment_reason
            .source()
            .and_then(|err| err.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::ZeroDeploymentId)
    );
    assert_eq!(
        geometry_reason
            .source()
            .and_then(|err| err.downcast_ref::<PieceGeometryError>()),
        Some(&PieceGeometryError::EmptyProductEncoding)
    );
    assert_eq!(
        capsule_reason
            .source()
            .and_then(|err| err.downcast_ref::<CapsuleAndKeyFormsError>()),
        Some(&CapsuleAndKeyFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        suite_reason
            .source()
            .and_then(|err| err.downcast_ref::<CompatibilitySuiteError>()),
        Some(&CompatibilitySuiteError::EmptyProductEncoding)
    );
    assert_eq!(
        upstream_detail
            .source()
            .and_then(|err| err.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert!(upstream_detail_display.contains("piece_group_key"));
    for reason in &direct_reasons {
        assert!(
            reason.source().is_none(),
            "expected None source for {reason}"
        );
        let rendered_reason = reason.to_string();
        assert!(!rendered_reason.is_empty());
        assert!(!rendered_reason.contains("65, 65"));
        assert!(!rendered_reason.contains("66, 66"));
    }
    for (detail, rendered) in direct_details.iter().zip(direct_detail_displays.iter()) {
        assert!(
            detail.source().is_none(),
            "expected None source for {detail}"
        );
        assert!(rendered.contains(detail.kind().name()));
        assert!(!rendered.contains("RAW_SETTLED_SLOT_BYTES"));
        assert!(!rendered.contains("82, 65, 87"));
    }
} // refusal_sources_and_display_surface_upstream_errors_and_omit_raw_bytes

/// Covers: CR-01@v2, CR-07@v2, BRANCH-CAUSE-INSPECT-AND-DOWNCAST-MEMBER-SOURCE
/// Contract: CipherCause::MemberSource projects MemberSource kind, Some(member_identifier), None refusal_detail, Some member_source, Some(&E) on matching downcast and None on mismatched type, admits all dispositions, delegates single-use recovery to CipherDisposition, and formats member_identifier.name() with source.
/// Arrange: CipherCause::MemberSource wrapping SampleCipherMemberError { failure_sequence: 42 } under CipherIdentifier::Aes256Ctr.
/// Act: query kind(), member_identifier(), refusal_detail(), member_source(), downcast_member_source_ref for SampleCipherMemberError and UnrelatedMemberError, admits_disposition(), admits_single_use_recovery(), and Display.
/// Assert: projections match MemberSource, Some(Aes256Ctr), None refusal_detail, and formatted member_source, matching downcast yields Some(&SampleCipherMemberError { failure_sequence: 42 }), mismatched downcast yields None, all four dispositions are admitted, single-use recovery matches [true, true, false, false], and Display names "aes_256_ctr" and "42".
#[test]
fn cipher_cause_member_source_projects_and_downcasts_concrete_type() {
    // Arrange
    let expected_member_error =
        build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
            failure_sequence: Some(42),
        });
    let cause = CipherCause::MemberSource {
        member_identifier: CipherIdentifier::Aes256Ctr,
        source: Box::new(expected_member_error),
    };

    // Act
    let kind = cause.kind();
    let identifier = cause.member_identifier();
    let refusal = cause.refusal_detail();
    let raw_source_text = cause.member_source().map(ToString::to_string);
    let matching_downcast = cause.downcast_member_source_ref::<SampleCipherMemberError>();
    let mismatched_downcast = cause.downcast_member_source_ref::<UnrelatedMemberError>();
    let admitted = CipherDisposition::ALL.map(|disp| cause.admits_disposition(disp));
    let recovery = CipherDisposition::ALL.map(|disp| cause.admits_single_use_recovery(disp));
    let rendered = cause.to_string();

    // Assert
    assert_eq!(kind, CipherCauseKind::MemberSource);
    assert_eq!(identifier, Some(CipherIdentifier::Aes256Ctr));
    assert_eq!(refusal, None);
    assert_eq!(raw_source_text, Some(expected_member_error.to_string()));
    assert_eq!(matching_downcast, Some(&expected_member_error));
    assert_eq!(mismatched_downcast, None);
    assert_eq!(admitted, [true, true, true, true]);
    assert_eq!(recovery, [true, true, false, false]);
    assert!(rendered.contains("aes_256_ctr"));
    assert!(rendered.contains("42"));
} // cipher_cause_member_source_projects_and_downcasts_concrete_type

/// Covers: CR-01@v2, CR-07@v2, BRANCH-CAUSE-INSPECT-FAMILY-REFUSAL
/// Contract: CipherCause::FamilyRefusal projects FamilyRefusal kind, None member_identifier, Some(&detail), and None for member_source and downcast_member_source_ref (even when detail carries an upstream error), delegates disposition and single-use checks to CipherRefusalDetail, and formats detail.
/// Arrange: CipherCause::FamilyRefusal carrying ReceiptFormRefusal(SecretWrapper(EmptyDigestKey)) and CipherCause::FamilyRefusal carrying ReplayedFailure.
/// Act: query kind(), member_identifier(), refusal_detail(), member_source(), downcast_member_source_ref::<SecretWrapperError>(), admits_disposition(), admits_single_use_recovery(), and Display.
/// Assert: kind is FamilyRefusal, member_identifier and member_source are None, downcast_member_source_ref::<SecretWrapperError>() returns None so upstream receipt errors never masquerade as concrete member errors, and delegated disposition/recovery masks and Display match detail.
#[test]
fn cipher_cause_family_refusal_projects_detail_and_blocks_member_downcast() {
    // Arrange
    let detail = CipherRefusalDetail::ReceiptFormRefusal {
        slot: CipherInputSlot::PieceGroupKey,
        reason: CipherReceiptRefusalReason::SecretWrapper(SecretWrapperError::EmptyDigestKey),
    };
    let expected_detail_text = detail.to_string();
    let cause = CipherCause::FamilyRefusal(detail.clone());
    let replayed_cause = CipherCause::FamilyRefusal(CipherRefusalDetail::ReplayedFailure {
        outcome: build_settlement_outcome_envelope(
            SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
        ),
    });

    // Act
    let kind = cause.kind();
    let identifier = cause.member_identifier();
    let projected_detail = cause.refusal_detail().cloned();
    let has_member_source = cause.member_source().is_some();
    let disguised_downcast = cause.downcast_member_source_ref::<SecretWrapperError>();
    let admitted = CipherDisposition::ALL.map(|disp| cause.admits_disposition(disp));
    let replayed_recovery =
        CipherDisposition::ALL.map(|disp| replayed_cause.admits_single_use_recovery(disp));
    let rendered = cause.to_string();

    // Assert
    assert_eq!(kind, CipherCauseKind::FamilyRefusal);
    assert_eq!(identifier, None);
    assert_eq!(projected_detail, Some(detail));
    assert!(!has_member_source);
    assert_eq!(disguised_downcast, None);
    assert_eq!(admitted, [true, true, false, false]);
    assert_eq!(replayed_recovery, [false, false, false, false]);
    assert_eq!(rendered, expected_detail_text);
} // cipher_cause_family_refusal_projects_detail_and_blocks_member_downcast
