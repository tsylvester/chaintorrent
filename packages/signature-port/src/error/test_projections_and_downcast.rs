//! Unit tests for [`super::SignatureError`] metadata and safe-recovery projections, opaque member-source downcasting, and single-use signing-material inspection and move recovery.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureOperationKind,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    build_single_use_signing_material,
};

use super::{
    SignatureCauseKind, SignatureDisposition, SignatureErrorCause, SignatureErrorCauseRef,
    SignatureErrorConstructorParamsOverrides, SignatureRefusalDetail, SignatureSafeRecoveryAction,
    build_signature_error,
};

const ENCODED_32_BYTE_SEED_PRODUCT_FRAME_BYTES: usize = 105;

#[derive(Clone, Debug, PartialEq, Eq)]
struct NestedInnerPortError {
    detail_code: u16,
}

impl Display for NestedInnerPortError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "nested inner port failure {}", self.detail_code)
    }
}

impl Error for NestedInnerPortError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestMemberError {
    context_tag: &'static str,
    inner_port: NestedInnerPortError,
}

impl Display for TestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "member failure ({}): {}",
            self.context_tag, self.inner_port
        )
    }
}

impl Error for TestMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner_port)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MismatchedMemberError;

impl Display for MismatchedMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "distinct concrete member error")
    }
}

impl Error for MismatchedMemberError {}

/// Covers: CR-03, BRANCH-ERROR-METADATA-AND-RECOVERY-ACTION-PROJECTIONS
/// Contract: SignatureError projects exact disposition, member_identifier, operation, stage_idempotency_key, cause_kind, and exhaustive safe_recovery_action across every cause and disposition combination.
/// Arrange: explicit StageIdempotencyKey plus SignatureError instances covering UnselectedIdentifier, LiveLeaseConflict, ReplayedFailure, AlreadyClaimedSingleUseOutput, and MemberSource/ReceiptFormRefusal/KeyPayloadMismatch across all four dispositions.
/// Act: query metadata inspectors and safe_recovery_action() on each constructed error.
/// Assert: stored metadata matches exact inputs and every cause/disposition pair projects its exact SignatureSafeRecoveryAction.
#[test]
fn signature_error_projects_metadata_and_exhaustive_safe_recovery_actions() {
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        issued_at_unix_millis: Some(1_700_123_456_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let unselected_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::PreEffectFailure),
        member_identifier: Some(SignatureIdentifier::P384),
        operation: Some(SignatureOperationKind::Verify),
        stage_idempotency_key: Some(Some(stage_key)),
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::UnselectedIdentifier {
                identifier: SignatureIdentifier::P384,
            },
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let lease_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::ValueRefusal),
        stage_idempotency_key: Some(None),
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::LiveLeaseConflict,
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let replay_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::ValueRefusal),
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let claimed_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::PreEffectFailure),
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let disposition_expected = [
        (
            SignatureDisposition::ValueRefusal,
            SignatureSafeRecoveryAction::RejectInputAndInspectCause,
        ),
        (
            SignatureDisposition::PreEffectFailure,
            SignatureSafeRecoveryAction::RetryBeforeEffectWithRecoveredInput,
        ),
        (
            SignatureDisposition::AmbiguousInFlightFailure,
            SignatureSafeRecoveryAction::AwaitOrReconcileInFlightLease,
        ),
        (
            SignatureDisposition::SettledPostEffectFailure,
            SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay,
        ),
    ];

    let disposition_cases = disposition_expected.map(|(disposition, expected_action)| {
        let member_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                MismatchedMemberError,
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        let receipt_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReceiptFormRefusal {
                    expected_slot: SignatureInputSlot::MessageTranscript,
                },
            )),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        let mismatch_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::KeyPayloadMismatch,
            )),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        (expected_action, member_err, receipt_err, mismatch_err)
    });

    // Act
    let unselected_disposition = unselected_err.disposition();
    let unselected_member = unselected_err.member_identifier();
    let unselected_operation = unselected_err.operation();
    let unselected_stage_key = unselected_err.stage_idempotency_key();
    let unselected_cause_kind = unselected_err.cause_kind();
    let unselected_action = unselected_err.safe_recovery_action();
    let lease_stage_key = lease_err.stage_idempotency_key();
    let lease_action = lease_err.safe_recovery_action();
    let replay_action = replay_err.safe_recovery_action();
    let claimed_action = claimed_err.safe_recovery_action();
    let disposition_actions = disposition_cases.each_ref().map(
        |(expected_action, member_err, receipt_err, mismatch_err)| {
            (
                *expected_action,
                member_err.cause_kind(),
                member_err.safe_recovery_action(),
                receipt_err.safe_recovery_action(),
                mismatch_err.safe_recovery_action(),
            )
        },
    );

    // Assert
    assert_eq!(
        unselected_disposition,
        SignatureDisposition::PreEffectFailure
    );
    assert_eq!(unselected_member, SignatureIdentifier::P384);
    assert_eq!(unselected_operation, SignatureOperationKind::Verify);
    assert_eq!(unselected_stage_key, Some(&stage_key));
    assert_eq!(unselected_cause_kind, SignatureCauseKind::RefusalDetail);
    assert_eq!(
        unselected_action,
        SignatureSafeRecoveryAction::CorrectWiringOrPlanSelection
    );
    assert_eq!(lease_stage_key, None);
    assert_eq!(
        lease_action,
        SignatureSafeRecoveryAction::AwaitOrReconcileInFlightLease
    );
    assert_eq!(
        replay_action,
        SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay
    );
    assert_eq!(
        claimed_action,
        SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay
    );
    for (expected_action, member_cause_kind, member_action, receipt_action, mismatch_action) in
        disposition_actions
    {
        assert_eq!(member_cause_kind, SignatureCauseKind::MemberSource);
        assert_eq!(member_action, expected_action);
        assert_eq!(receipt_action, expected_action);
        assert_eq!(mismatch_action, expected_action);
    }
} // signature_error_projects_metadata_and_exhaustive_safe_recovery_actions

/// Covers: CR-03, BRANCH-CAUSE-MEMBER-SOURCE-AND-DOWNCAST-MATCH, BRANCH-CAUSE-MEMBER-SOURCE-DOWNCAST-MISMATCH, BRANCH-CAUSE-REFUSAL-DETAIL
/// Contract: SignatureError exposes MemberSource intact through cause(), member_source(), Error::source(), and downcast_member_source::<E>() (returning None on mismatched E), while RefusalDetail exposes Some(&detail) and None for member-source accessors.
/// Arrange: one MemberSource SignatureError carrying TestMemberError (with nested NestedInnerPortError) and one RefusalDetail SignatureError carrying KeyPayloadMismatch.
/// Act: inspect cause(), refusal_detail(), member_source(), Error::source(), and downcast_member_source for matching and non-matching error types across both instances.
/// Assert: MemberSource downcasts to exact TestMemberError and nested NestedInnerPortError while returning None for MismatchedMemberError; RefusalDetail returns Some(&KeyPayloadMismatch) and None for all member-source inspectors.
#[test]
fn signature_error_preserves_opaque_member_source_downcasting_and_refusal_detail_separation() {
    // Arrange
    let member_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            TestMemberError {
                context_tag: "mldsa-verify",
                inner_port: NestedInnerPortError { detail_code: 901 },
            },
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let detail_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::KeyPayloadMismatch,
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });

    // Act
    let matched_downcast = member_err.downcast_member_source::<TestMemberError>();
    let mismatched_downcast = member_err.downcast_member_source::<MismatchedMemberError>();
    let nested_downcast = matched_downcast
        .and_then(Error::source)
        .and_then(<dyn Error + 'static>::downcast_ref::<NestedInnerPortError>);
    let std_source_downcast = member_err
        .source()
        .and_then(<dyn Error + 'static>::downcast_ref::<TestMemberError>);

    // Assert
    let expected_member = TestMemberError {
        context_tag: "mldsa-verify",
        inner_port: NestedInnerPortError { detail_code: 901 },
    };
    assert!(matches!(
        member_err.cause(),
        SignatureErrorCauseRef::MemberSource(_)
    ));
    assert_eq!(member_err.refusal_detail(), None);
    assert!(member_err.member_source().is_some());
    assert_eq!(matched_downcast, Some(&expected_member));
    assert_eq!(std_source_downcast, Some(&expected_member));
    assert_eq!(
        nested_downcast,
        Some(&NestedInnerPortError { detail_code: 901 })
    );
    assert_eq!(mismatched_downcast, None);
    assert!(matches!(
        detail_err.cause(),
        SignatureErrorCauseRef::RefusalDetail(&SignatureRefusalDetail::KeyPayloadMismatch)
    ));
    assert_eq!(
        detail_err.refusal_detail(),
        Some(&SignatureRefusalDetail::KeyPayloadMismatch)
    );
    assert!(detail_err.member_source().is_none());
    assert!(detail_err.source().is_none());
    assert_eq!(detail_err.downcast_member_source::<TestMemberError>(), None);
} // signature_error_preserves_opaque_member_source_downcasting_and_refusal_detail_separation

/// Covers: CR-03, BRANCH-SINGLE-USE-RECOVERY-PRESENT, BRANCH-SINGLE-USE-RECOVERY-ABSENT
/// Contract: SignatureError projects form and scheme descriptors for present SingleUseSigningMaterial, extracts it once via take_unconsumed_signing_material or into_unconsumed_signing_material, and reports absence when None or after extraction.
/// Arrange: two pre-effect Sign SignatureError values carrying MlDsa87PqAnchorSeed SingleUseSigningMaterial and one Verify SignatureError carrying None.
/// Act: inspect descriptors, extract once via take_unconsumed_signing_material (and again after extraction), and extract by value via into_unconsumed_signing_material on the second error and the absent error.
/// Assert: present errors report expected descriptors and scheme MlDsa87 and yield exact SingleUseSigningMaterial once; post-take and initially-absent errors report false/None on every inspector and extractor.
#[test]
fn signature_error_inspects_and_recovers_single_use_signing_material_at_most_once() {
    // Arrange
    let mut take_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::ValueRefusal),
        operation: Some(SignatureOperationKind::Sign),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                ..SigningKeyConstructorParamsOverrides::default()
            },
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let into_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::PreEffectFailure),
        operation: Some(SignatureOperationKind::Sign),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                ..SigningKeyConstructorParamsOverrides::default()
            },
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let absent_err = build_signature_error(SignatureErrorConstructorParamsOverrides {
        operation: Some(SignatureOperationKind::Verify),
        unconsumed_signing_material: Some(None),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let expected_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
            ..SigningKeyConstructorParamsOverrides::default()
        });

    // Act
    let has_before = take_err.has_unconsumed_signing_material();
    let key_form_before = take_err.unconsumed_signing_key_form();
    let single_use_form_before = take_err.unconsumed_single_use_form();
    let scheme_before = take_err.unconsumed_signing_scheme_id();
    let first_take = take_err.take_unconsumed_signing_material();
    let second_take = take_err.take_unconsumed_signing_material();
    let into_recovered = into_err.into_unconsumed_signing_material();

    // Assert
    assert!(has_before);
    assert_eq!(
        key_form_before,
        Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed)
    );
    assert_eq!(
        single_use_form_before,
        Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: ENCODED_32_BYTE_SEED_PRODUCT_FRAME_BYTES,
            },
        })
    );
    assert_eq!(scheme_before, Some(SignatureSchemeId::MlDsa87));
    assert_eq!(first_take, Some(expected_material));
    assert_eq!(second_take, None);
    assert!(!take_err.has_unconsumed_signing_material());
    assert_eq!(take_err.unconsumed_signing_key_form(), None);
    assert_eq!(take_err.unconsumed_single_use_form(), None);
    assert_eq!(take_err.unconsumed_signing_scheme_id(), None);
    assert_eq!(
        into_recovered,
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                ..SigningKeyConstructorParamsOverrides::default()
            }
        ))
    );
    assert!(!absent_err.has_unconsumed_signing_material());
    assert_eq!(absent_err.unconsumed_signing_key_form(), None);
    assert_eq!(absent_err.unconsumed_single_use_form(), None);
    assert_eq!(absent_err.unconsumed_signing_scheme_id(), None);
    assert_eq!(absent_err.into_unconsumed_signing_material(), None);
} // signature_error_inspects_and_recovers_single_use_signing_material_at_most_once
