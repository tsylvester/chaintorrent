//! Unit tests for [`IdentityError`] infallible constructors, context accessors, opaque member-source downcasting, and consuming single-use recovery.

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind, IdentitySlotRelation,
};

use super::interface::{
    IdentityDisposition, IdentityError, IdentityNonRecoverableDisposition,
    IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail, IdentityRecoveryAction,
    IdentityRefusalDetail, IdentityReplayedFailureDisposition,
};
use super::mock::{
    IdentityNonRecoverableMemberSourceErrorParamsOverrides,
    IdentityNonRecoverableRefusalErrorParamsOverrides,
    IdentityRecoverableMemberSourceErrorParamsOverrides,
    IdentityRecoverableRefusalErrorParamsOverrides, IdentityReplayedFailureErrorParamsOverrides,
    StubIdentityMemberError, StubIdentityMemberErrorOverrides,
    build_identity_non_recoverable_member_source_error_params,
    build_identity_non_recoverable_refusal_error_params,
    build_identity_recoverable_member_source_error_params,
    build_identity_recoverable_refusal_error_params, build_identity_replayed_failure_error_params,
    build_stub_identity_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct AlternateMemberError {
    code: u16,
}

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate member error {}", self.code)
    }
}

impl std::error::Error for AlternateMemberError {}

/// Covers: IW-01, XA-04, BRANCH-ERROR-FROM-RECOVERABLE-MEMBER-SOURCE, BRANCH-ERROR-CONTEXT-ACCESSORS, BRANCH-ERROR-CAUSE-INSPECT-MEMBER-SOURCE-MATCH
/// Contract: IdentityError::from_recoverable_member_source widens the recoverable disposition, stores the opaque member source and moved single-use inputs, exposes exact context accessors, and recovers the concrete member error via downcast_member_source_ref.
/// Arrange: a StubIdentityMemberError and a secret-backed SingleUseWrapper in IdentityRecoverableMemberSourceErrorParams under PreEffectFailure.
/// Act: construct IdentityError via from_recoverable_member_source and inspect accessors, opaque member source, and extracted single-use wrappers.
/// Assert: disposition, operation, capability_layer, recovery_action, has_member_source, member_source, downcast_member_source_ref, refusal_detail(None), single-use form/count/presence accessors, and extracted SingleUseWrapper all match expected values.
#[test]
fn from_recoverable_member_source_stores_opaque_source_and_recovers_single_use_inputs() {
    // Arrange
    let expected_member = build_stub_identity_member_error(StubIdentityMemberErrorOverrides {
        reason: Some("recoverable-member-failure".to_owned()),
    });
    let expected_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_form = expected_wrapper.form_descriptor();
    let passed_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let params = build_identity_recoverable_member_source_error_params(
        IdentityRecoverableMemberSourceErrorParamsOverrides {
            disposition: Some(IdentityRecoverableDisposition::PreEffectFailure),
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            capability_layer: Some(IdentityCapabilityLayer::HandshakeSigning),
            recovery_action: Some(IdentityRecoveryAction::InspectMemberDiagnostic),
            member_source: Some(Box::new(expected_member.clone())),
            unconsumed_single_use_inputs: Some(vec![passed_wrapper]),
        },
    );

    // Act
    let error = IdentityError::from_recoverable_member_source(params);

    // Assert
    assert_eq!(error.disposition(), IdentityDisposition::PreEffectFailure);
    assert_eq!(
        error.operation(),
        IdentityOperationKind::BindPublisherAuthority
    );
    assert_eq!(
        error.capability_layer(),
        IdentityCapabilityLayer::HandshakeSigning
    );
    assert_eq!(
        error.recovery_action(),
        IdentityRecoveryAction::InspectMemberDiagnostic
    );
    assert!(error.refusal_detail().is_none());
    assert!(error.has_member_source());
    assert!(error.member_source().is_some());
    assert_eq!(
        error.downcast_member_source_ref::<StubIdentityMemberError>(),
        Some(&expected_member)
    );
    assert_eq!(error.unconsumed_single_use_forms(), vec![expected_form]);
    assert_eq!(error.unconsumed_single_use_input_count(), 1);
    assert!(error.has_unconsumed_single_use_inputs());
    let recovered = error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![expected_wrapper]);
} // from_recoverable_member_source_stores_opaque_source_and_recovers_single_use_inputs

/// Covers: XA-04, BRANCH-ERROR-FROM-NON-RECOVERABLE-MEMBER-SOURCE, BRANCH-ERROR-CAUSE-INSPECT-MEMBER-SOURCE-TYPE-MISMATCH
/// Contract: IdentityError::from_non_recoverable_member_source widens SettledPostEffect/AmbiguousInFlight, stores the capability context and recovery action with zero single-use inputs, and fails closed with None when downcast_member_source_ref receives a mismatched error type.
/// Arrange: an AlternateMemberError inside IdentityNonRecoverableMemberSourceErrorParams under AmbiguousInFlight with an explicit operation, capability_layer, and recovery_action.
/// Act: construct IdentityError via from_non_recoverable_member_source, attempt mismatched downcast to StubIdentityMemberError and matching downcast to AlternateMemberError, then extract single-use inputs.
/// Assert: disposition equals AmbiguousInFlightFailure, operation, capability_layer, and recovery_action equal the passed values, mismatched downcast returns None, matching downcast returns Some(&expected), and single-use presence, count, forms, and extraction are empty.
#[test]
fn from_non_recoverable_member_source_holds_zero_single_use_inputs_and_refuses_mismatched_downcast()
{
    // Arrange
    let expected_member = AlternateMemberError { code: 409 };
    let params = build_identity_non_recoverable_member_source_error_params(
        IdentityNonRecoverableMemberSourceErrorParamsOverrides {
            disposition: Some(IdentityNonRecoverableDisposition::AmbiguousInFlight),
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            capability_layer: Some(IdentityCapabilityLayer::KeyCustody),
            recovery_action: Some(IdentityRecoveryAction::RetryWithFreshIdempotencyKey),
            member_source: Some(Box::new(AlternateMemberError { code: 409 })),
        },
    );

    // Act
    let error = IdentityError::from_non_recoverable_member_source(params);
    let wrong_downcast = error.downcast_member_source_ref::<StubIdentityMemberError>();
    let right_downcast = error.downcast_member_source_ref::<AlternateMemberError>();

    // Assert
    assert_eq!(
        error.disposition(),
        IdentityDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        error.operation(),
        IdentityOperationKind::CommitZeroMaintainerEscrow
    );
    assert_eq!(
        error.capability_layer(),
        IdentityCapabilityLayer::KeyCustody
    );
    assert_eq!(
        error.recovery_action(),
        IdentityRecoveryAction::RetryWithFreshIdempotencyKey
    );
    assert_eq!(wrong_downcast, None);
    assert_eq!(right_downcast, Some(&expected_member));
    assert!(!error.has_unconsumed_single_use_inputs());
    assert_eq!(error.unconsumed_single_use_input_count(), 0);
    assert!(error.unconsumed_single_use_forms().is_empty());
    assert!(error.into_unconsumed_single_use_inputs().is_empty());
} // from_non_recoverable_member_source_holds_zero_single_use_inputs_and_refuses_mismatched_downcast

/// Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-ERROR-FROM-RECOVERABLE-REFUSAL, BRANCH-ERROR-CAUSE-INSPECT-REFUSAL-DETAIL
/// Contract: IdentityError::from_recoverable_refusal widens disposition and detail, stores the capability context and recovery action, exposes Some(&detail) with zero member source, and preserves moved single-use inputs.
/// Arrange: IdentityRecoverableRefusalErrorParams carrying SlotRelationRefusal and one single-use wrapper under ValueRefusal with an explicit operation, capability_layer, and recovery_action.
/// Act: construct IdentityError via from_recoverable_refusal and inspect refusal detail, member-source accessors, and single-use extraction.
/// Assert: disposition equals ValueRefusal, operation, capability_layer, and recovery_action equal the passed values, refusal_detail returns Some(&expected_detail), has_member_source is false, member_source and downcast_member_source_ref return None, and extracted wrapper matches verbatim.
#[test]
fn from_recoverable_refusal_exposes_refusal_detail_without_member_source() {
    // Arrange
    let expected_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let passed_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let params = build_identity_recoverable_refusal_error_params(
        IdentityRecoverableRefusalErrorParamsOverrides {
            disposition: Some(IdentityRecoverableDisposition::ValueRefusal),
            operation: Some(IdentityOperationKind::ConstructDidAnchor),
            capability_layer: Some(IdentityCapabilityLayer::RecipientEnvelopeKey),
            recovery_action: Some(IdentityRecoveryAction::SeparateCapabilityLayerKeys),
            detail: Some(IdentityRecoverableRefusalDetail::SlotRelationRefusal {
                violated_relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
            }),
            unconsumed_single_use_inputs: Some(vec![passed_wrapper]),
        },
    );

    // Act
    let error = IdentityError::from_recoverable_refusal(params);

    // Assert
    assert_eq!(error.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(error.operation(), IdentityOperationKind::ConstructDidAnchor);
    assert_eq!(
        error.capability_layer(),
        IdentityCapabilityLayer::RecipientEnvelopeKey
    );
    assert_eq!(
        error.recovery_action(),
        IdentityRecoveryAction::SeparateCapabilityLayerKeys
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&IdentityRefusalDetail::SlotRelationRefusal {
            violated_relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
        })
    );
    assert!(!error.has_member_source());
    assert!(error.member_source().is_none());
    assert_eq!(
        error.downcast_member_source_ref::<StubIdentityMemberError>(),
        None
    );
    assert_eq!(
        error.into_unconsumed_single_use_inputs(),
        vec![expected_wrapper]
    );
} // from_recoverable_refusal_exposes_refusal_detail_without_member_source

/// Covers: PC-02, XA-04, BRANCH-ERROR-FROM-NON-RECOVERABLE-REFUSAL
/// Contract: IdentityError::from_non_recoverable_refusal widens SettledPostEffect/AmbiguousInFlight and IdentityRecoverableRefusalDetail while storing the capability context, recovery action, and zero single-use inputs.
/// Arrange: IdentityNonRecoverableRefusalErrorParams under SettledPostEffect carrying Declaration(ZeroAssetRoot) with an explicit operation, capability_layer, and recovery_action.
/// Act: construct IdentityError via from_non_recoverable_refusal and inspect disposition, context accessors, refusal detail, and single-use extraction.
/// Assert: disposition equals SettledPostEffectFailure, operation, capability_layer, and recovery_action equal the passed values, refusal_detail equals Declaration(ZeroAssetRoot), has_member_source is false, and single-use inputs are empty.
#[test]
fn from_non_recoverable_refusal_widens_disposition_and_detail_with_empty_single_use_inputs() {
    // Arrange
    let params = build_identity_non_recoverable_refusal_error_params(
        IdentityNonRecoverableRefusalErrorParamsOverrides {
            disposition: Some(IdentityNonRecoverableDisposition::SettledPostEffect),
            operation: Some(IdentityOperationKind::VerifyDidAnchor),
            capability_layer: Some(IdentityCapabilityLayer::PostQuantumAnchor),
            recovery_action: Some(IdentityRecoveryAction::SupplyValidDidAnchorCommitments),
            detail: Some(IdentityRecoverableRefusalDetail::Declaration(
                IdentityDeclarationError::ZeroAssetRoot,
            )),
        },
    );

    // Act
    let error = IdentityError::from_non_recoverable_refusal(params);

    // Assert
    assert_eq!(
        error.disposition(),
        IdentityDisposition::SettledPostEffectFailure
    );
    assert_eq!(error.operation(), IdentityOperationKind::VerifyDidAnchor);
    assert_eq!(
        error.capability_layer(),
        IdentityCapabilityLayer::PostQuantumAnchor
    );
    assert_eq!(
        error.recovery_action(),
        IdentityRecoveryAction::SupplyValidDidAnchorCommitments
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&IdentityRefusalDetail::Declaration(
            IdentityDeclarationError::ZeroAssetRoot
        ))
    );
    assert!(!error.has_member_source());
    assert!(!error.has_unconsumed_single_use_inputs());
    assert!(error.into_unconsumed_single_use_inputs().is_empty());
} // from_non_recoverable_refusal_widens_disposition_and_detail_with_empty_single_use_inputs

/// Covers: XA-04, BRANCH-ERROR-FROM-REPLAYED-FAILURE
/// Contract: IdentityError::from_replayed_failure wraps ObservedSettlementOutcome in IdentityRefusalDetail::ReplayedFailure under ValueRefusal or SettledPostEffectFailure with the capability context, recovery action, and zero single-use inputs.
/// Arrange: a built ObservedSettlementOutcome, both IdentityReplayedFailureDisposition variants, and an explicit operation, capability_layer, and recovery_action.
/// Act: construct two IdentityError instances via from_replayed_failure and inspect disposition, context accessors, refusal detail, and single-use extraction.
/// Assert: dispositions widen to ValueRefusal and SettledPostEffectFailure, both carry the passed operation, capability_layer, and recovery_action, both hold ReplayedFailure { outcome }, and both extract empty single-use input vectors.
#[test]
fn from_replayed_failure_wraps_observed_outcome_with_zero_single_use_inputs() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let value_params =
        build_identity_replayed_failure_error_params(IdentityReplayedFailureErrorParamsOverrides {
            disposition: Some(IdentityReplayedFailureDisposition::ValueRefusal),
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            capability_layer: Some(IdentityCapabilityLayer::KeyCustody),
            recovery_action: Some(IdentityRecoveryAction::RecordZeroMaintainerEscrow),
            outcome: Some(outcome.clone()),
        });
    let settled_params =
        build_identity_replayed_failure_error_params(IdentityReplayedFailureErrorParamsOverrides {
            disposition: Some(IdentityReplayedFailureDisposition::SettledPostEffectFailure),
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            capability_layer: Some(IdentityCapabilityLayer::AccountRecovery),
            recovery_action: Some(IdentityRecoveryAction::InspectMemberDiagnostic),
            outcome: Some(outcome.clone()),
        });

    // Act
    let value_error = IdentityError::from_replayed_failure(value_params);
    let settled_error = IdentityError::from_replayed_failure(settled_params);

    // Assert
    assert_eq!(value_error.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(
        settled_error.disposition(),
        IdentityDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        value_error.operation(),
        IdentityOperationKind::CommitZeroMaintainerEscrow
    );
    assert_eq!(
        value_error.capability_layer(),
        IdentityCapabilityLayer::KeyCustody
    );
    assert_eq!(
        value_error.recovery_action(),
        IdentityRecoveryAction::RecordZeroMaintainerEscrow
    );
    assert_eq!(
        settled_error.operation(),
        IdentityOperationKind::BindPublisherAuthority
    );
    assert_eq!(
        settled_error.capability_layer(),
        IdentityCapabilityLayer::AccountRecovery
    );
    assert_eq!(
        settled_error.recovery_action(),
        IdentityRecoveryAction::InspectMemberDiagnostic
    );
    assert_eq!(
        value_error.refusal_detail(),
        Some(&IdentityRefusalDetail::ReplayedFailure {
            outcome: outcome.clone()
        })
    );
    assert_eq!(
        settled_error.refusal_detail(),
        Some(&IdentityRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(value_error.into_unconsumed_single_use_inputs().is_empty());
    assert!(settled_error.into_unconsumed_single_use_inputs().is_empty());
} // from_replayed_failure_wraps_observed_outcome_with_zero_single_use_inputs

/// Covers: IW-01, XA-04, BRANCH-ERROR-SINGLE-USE-INSPECT-AND-EXTRACT
/// Contract: unconsumed_single_use_forms preserves exact positional order including repeated descriptors, unconsumed_single_use_input_count and has_unconsumed_single_use_inputs reflect collection cardinality, and into_unconsumed_single_use_inputs returns all moved wrappers in exact order.
/// Arrange: three SingleUseWrapper inputs [form_a, form_b, form_a] where the first and third share the same form descriptor with distinct secret bytes.
/// Act: build IdentityError via from_recoverable_refusal, inspect form descriptors and cardinality, then consume via into_unconsumed_single_use_inputs().
/// Assert: unconsumed_single_use_forms returns [form_a, form_b, form_a], count is 3, has_unconsumed_single_use_inputs is true, and extracted wrappers match the exact three moved wrappers in positional order.
#[test]
fn single_use_inspection_preserves_positional_order_and_repeated_descriptors() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let form_a = SingleUseFormDescriptor::AssetScoped { secret_form };
    let expected = vec![
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_a),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![0x11_u8; 32]),
                },
            ))),
        }),
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_a),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![0x22_u8; 32]),
                },
            ))),
        }),
    ];
    let form_b = expected[1].form_descriptor();
    let params = build_identity_recoverable_refusal_error_params(
        IdentityRecoverableRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_a),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; 32]),
                        },
                    ))),
                }),
                build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                ),
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_a),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x22_u8; 32]),
                        },
                    ))),
                }),
            ]),
            ..Default::default()
        },
    );

    // Act
    let error = IdentityError::from_recoverable_refusal(params);
    let forms = error.unconsumed_single_use_forms();
    let count = error.unconsumed_single_use_input_count();
    let has_inputs = error.has_unconsumed_single_use_inputs();
    let extracted = error.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(forms, vec![form_a, form_b, form_a]);
    assert_eq!(count, 3);
    assert!(has_inputs);
    assert_eq!(extracted, expected);
} // single_use_inspection_preserves_positional_order_and_repeated_descriptors
