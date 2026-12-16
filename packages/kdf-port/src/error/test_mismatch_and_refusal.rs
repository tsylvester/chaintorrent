//! Unit tests for `KdfReceiptFormMismatch` and `KdfRefusalDetail` kind projections and secret-free `std::fmt::Display` formatting.

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomeKind, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    build_fencing_token, build_observed_service_settlement, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    BoundedStreamWidthConstructorParamsOverrides, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor,
    KdfCrossSlotRelation, KdfIdentifier, KdfInputSlot, KdfKeyInputFormDescriptor, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputWidthDescriptor, build_bounded_stream_width,
};

use super::{KdfReceiptFormMismatch, KdfReceiptMismatchKind, KdfRefusalDetail, KdfRefusalKind};

/// Covers: CR-05, CR-07, BRANCH-RECEIPT-MISMATCH-KIND-AND-DISPLAY
/// Contract: every closed KdfReceiptFormMismatch variant maps to its matching KdfReceiptMismatchKind and formats a secret-free Display summary strictly from canonical identifier name() spellings and form descriptors.
/// Arrange: all nine closed KdfReceiptFormMismatch variants spanning key-slot, context-slot, deployment/parameter-set, piece-group geometry, sidecar/capsule suite, output-target, and cross-slot relation mismatches.
/// Act: evaluate kind() and format via std::fmt::Display across every mismatch variant (including Some and None optional sub-descriptors).
/// Assert: kind() matches the expected KdfReceiptMismatchKind and Display contains the expected canonical identifier spellings.
#[test]
fn receipt_form_mismatch_projects_kind_and_formats_secret_free_display() {
    // Arrange
    let stream_width = build_bounded_stream_width(BoundedStreamWidthConstructorParamsOverrides {
        byte_length: Some(96_usize),
    });
    let cases = [
        (
            KdfReceiptFormMismatch::UnacceptedKeyInputForm {
                received_form: KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                },
            },
            KdfReceiptMismatchKind::UnacceptedKeyInputForm,
            "encapsulated_key_c12_mp_cat5_asset",
        ),
        (
            KdfReceiptFormMismatch::MissingSecondaryKey {
                operation_mode: KdfOperationMode::DualPrfCombine,
            },
            KdfReceiptMismatchKind::MissingSecondaryKey,
            "dual_prf_combine",
        ),
        (
            KdfReceiptFormMismatch::UnexpectedSecondaryKey {
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                received_form: KdfKeyInputFormDescriptor::SingleUseSecret {
                    single_use_form: SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                            declared_byte_length: KDF_OUTPUT_512_BYTES,
                        },
                    },
                },
            },
            KdfReceiptMismatchKind::UnexpectedSecondaryKey,
            "domain_separated_derivation",
        ),
        (
            KdfReceiptFormMismatch::UnacceptedContextForm {
                received_form: KdfContextFormDescriptor::PairwiseSessionTranscript,
            },
            KdfReceiptMismatchKind::UnacceptedContextForm,
            "pairwise_session_transcript",
        ),
        (
            KdfReceiptFormMismatch::DeploymentOrParameterSetIdentityMismatch {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
            },
            KdfReceiptMismatchKind::DeploymentOrParameterSetIdentityMismatch,
            "parameter_set_digest_bytes64",
        ),
        (
            KdfReceiptFormMismatch::PieceGroupGeometryMismatch {
                group_index_form: GroupIndexForm::EvmAbi,
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            KdfReceiptMismatchKind::PieceGroupGeometryMismatch,
            "aes_ctr_96_iv_32_block",
        ),
        (
            KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                capsule_form: Some(CapsuleFormDescriptor::C12MpCat5Asset),
            },
            KdfReceiptMismatchKind::SidecarOrCapsuleSuiteMismatch,
            "blake3_keyed_classical",
        ),
        (
            KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
                target_output_form: KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                    piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                },
                piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                requested_width: KdfOutputWidthDescriptor::BoundedStream(stream_width),
            },
            KdfReceiptMismatchKind::OutputFormOrPieceGroupTargetMismatch,
            "piece_group_key_aes256_ctr_96_iv_32_block",
        ),
        (
            KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: Some(AlgebraicCapabilityChoice::ModuleLweCat5),
                identity_scope: Some(IdentityScope::Asset),
            },
            KdfReceiptMismatchKind::CrossSlotRelationViolation,
            "classical_blake3_excludes_post_quantum_forms",
        ),
        (
            KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::DualKemLatticeAndBls12_381Halves,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
                capability_choice: None,
                identity_scope: None,
            },
            KdfReceiptMismatchKind::CrossSlotRelationViolation,
            "none",
        ),
    ];

    // Act
    let evaluated = cases.map(|(mismatch, expected_kind, expected_token)| {
        (
            mismatch.kind(),
            mismatch.to_string(),
            expected_kind,
            expected_token,
        )
    });

    // Assert
    for (observed_kind, rendered, expected_kind, expected_token) in evaluated {
        assert_eq!(observed_kind, expected_kind);
        assert!(
            rendered.contains(expected_kind.name()),
            "Display missing kind spelling {} in {rendered}",
            expected_kind.name()
        );
        assert!(
            rendered.contains(expected_token),
            "Display missing token {expected_token} in {rendered}"
        );
    }
} // receipt_form_mismatch_projects_kind_and_formats_secret_free_display

/// Covers: CR-05, CR-07, BRANCH-REFUSAL-DETAIL-KIND-AND-DISPLAY
/// Contract: every closed KdfRefusalDetail variant maps to its matching KdfRefusalKind and formats a secret-free Display summary including expected_slot, identifier, or non-secret SettlementOutcomeEnvelope metadata.
/// Arrange: all six KdfRefusalDetail variants, with ReplayedFailure carrying ObservedServiceSettlement (version v1, fencing sequence 7, timestamp 1_700_000_099_000, and sentinel fact bytes).
/// Act: evaluate kind() and format via std::fmt::Display on each variant.
/// Assert: kind() matches expected KdfRefusalKind, ReplayedFailure formats record_version, fencing sequence, settlement timestamp, and SettlementOutcomeKind::name without raw fact bytes, and all six summaries are canonical.
#[test]
fn refusal_detail_projects_kind_and_formats_secret_free_display() {
    // Arrange
    let fencing = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(7_u64),
    });
    let observed =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(1_700_000_050_000_u64),
            observed_fact_bytes: Some(b"FACT_PAYLOAD_SENTINEL".to_vec()),
        });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(fencing),
            settled_at_unix_millis: Some(1_700_000_099_000_u64),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
        });
    let cases = [
        (
            KdfRefusalDetail::ReceiptFormRefusal {
                expected_slot: KdfInputSlot::SecondaryKey,
                mismatch: KdfReceiptFormMismatch::MissingSecondaryKey {
                    operation_mode: KdfOperationMode::DualPrfCombine,
                },
            },
            KdfRefusalKind::ReceiptFormRefusal,
            "secondary_key",
        ),
        (
            KdfRefusalDetail::UnselectedIdentifier {
                identifier: KdfIdentifier::Blake3Keyed,
            },
            KdfRefusalKind::UnselectedIdentifier,
            "blake3_keyed",
        ),
        (
            KdfRefusalDetail::ReplayedFailure { outcome: envelope },
            KdfRefusalKind::ReplayedFailure,
            SettlementOutcomeKind::ObservedServiceSettlement.name(),
        ),
        (
            KdfRefusalDetail::LiveLeaseConflict,
            KdfRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            KdfRefusalDetail::KeyPayloadMismatch,
            KdfRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
            KdfRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];

    // Act
    let evaluated = cases.map(|(detail, expected_kind, expected_token)| {
        (
            detail.kind(),
            detail.to_string(),
            expected_kind,
            expected_token,
        )
    });

    // Assert
    for (observed_kind, rendered, expected_kind, expected_token) in evaluated {
        assert_eq!(observed_kind, expected_kind);
        assert!(rendered.contains(expected_kind.name()));
        assert!(rendered.contains(expected_token));
        assert!(!rendered.contains("FACT_PAYLOAD_SENTINEL"));
        if expected_kind == KdfRefusalKind::ReplayedFailure {
            assert!(rendered.contains("v1"));
            assert!(rendered.contains('7'));
            assert!(rendered.contains("1700000099000"));
        }
    }
} // refusal_detail_projects_kind_and_formats_secret_free_display
