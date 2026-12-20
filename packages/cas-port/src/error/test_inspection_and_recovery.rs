//! Unit tests for `CasError` inspection, opaque downcasting, single-use extraction, recovery split, `CasErrorConstructorError`, and thread-safety bounds in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::merkle_commitment::build_ct_merkle_512_root;

use crate::declaration::{CasIdentifier, CasOperationKind, CasPrimaryIrreversibleOperationKind};

use super::interface::{
    CasDisposition, CasError, CasErrorAdmissionError, CasErrorCauseRef, CasErrorConstructorError,
    CasErrorInvariantViolation, CasErrorRecoverySplit, CasIrreversibleOperationTarget,
    CasPostCustodyDisposition, CasPreEffectDisposition, CasRecoveryAction, CasRefusalDetail,
    CasTicketEligibleRefusalDetail,
};
use super::mock::{
    CasErrorConstructorErrorOverrides, CasErrorConstructorParamsOverrides,
    CasPostCustodyMemberErrorParamsOverrides, CasPreEffectMemberErrorParamsOverrides,
    CasPreEffectRefusalErrorParamsOverrides, CasSampleMemberError, CasSampleMemberErrorOverrides,
    build_cas_error, build_cas_error_constructor_error, build_cas_member_error_source,
    build_cas_post_custody_member_error_params, build_cas_pre_effect_member_error_params,
    build_cas_pre_effect_refusal_error_params,
};

#[derive(Debug)]
struct UnrelatedMemberError;

impl Display for UnrelatedMemberError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "unrelated member error")
    }
}

impl Error for UnrelatedMemberError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04, BRANCH-CAS-ERROR-INSPECT-MEMBER-CAUSE
/// Contract: CasError holding a Member cause projects disposition, operation, Some(identifier), CasErrorCauseRef::Member, None refusal_detail, Some(source) on member_source and Error::source, exact downcast_member_source::<E>(), disposition-specific recovery_action across all four dispositions, and borrowed ticket/form without consuming self.
/// Arrange: four CasError instances with Member causes spanning ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure, with a tagged ticket on ValueRefusal.
/// Act: call every non-consuming inspection method and Error::source.
/// Assert: every projection matches, downcast_member_source succeeds for CasSampleMemberError and returns None for UnrelatedMemberError, and all four dispositions map to their exact CasRecoveryAction.
#[test]
fn inspect_member_cause_projects_opaque_source_downcast_and_recovery_actions() {
    // Arrange
    assert_send_sync_static::<CasError>();
    assert_send_sync_static::<CasErrorConstructorError>();
    assert_send_sync_static::<CasErrorAdmissionError>();
    assert_send_sync_static::<CasErrorInvariantViolation>();
    assert_send_sync_static::<CasErrorRecoverySplit>();
    assert_send_sync_static::<CasSampleMemberError>();

    let marker = b"MEMBER_TICKET_PAYLOAD_01";
    let expected_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: marker.len(),
    };
    let value_refusal = CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
        CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::ValueRefusal),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(
                CasSampleMemberErrorOverrides { code: Some(503) },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ));
    let pre_effect = CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
        CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::ServeHit),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(Default::default())),
            unconsumed_single_use_ticket: Some(None),
        },
    ));
    let settled = CasError::from_post_custody_member(build_cas_post_custody_member_error_params(
        CasPostCustodyMemberErrorParamsOverrides {
            disposition: Some(CasPostCustodyDisposition::SettledPostEffectFailure),
            operation: Some(CasIrreversibleOperationTarget::FinalizeCommit),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(Default::default())),
        },
    ));
    let ambiguous = CasError::from_post_custody_member(build_cas_post_custody_member_error_params(
        CasPostCustodyMemberErrorParamsOverrides {
            disposition: Some(CasPostCustodyDisposition::AmbiguousInFlightFailure),
            operation: Some(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            )),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(Default::default())),
        },
    ));

    // Act
    let cause_ref = value_refusal.cause();
    let downcast_hit = value_refusal.downcast_member_source::<CasSampleMemberError>();
    let downcast_miss = value_refusal.downcast_member_source::<UnrelatedMemberError>();
    let std_source_msg = value_refusal.source().map(ToString::to_string);
    let member_source_msg = value_refusal.member_source().map(ToString::to_string);

    // Assert
    assert_eq!(value_refusal.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(value_refusal.operation(), CasOperationKind::CommitArtifact);
    assert_eq!(
        value_refusal.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert!(value_refusal.refusal_detail().is_none());
    assert!(matches!(
        cause_ref,
        CasErrorCauseRef::Member {
            identifier: CasIdentifier::Filesystem,
            ..
        }
    ));
    assert_eq!(downcast_hit, Some(&CasSampleMemberError { code: 503 }));
    assert!(downcast_miss.is_none());
    assert_eq!(
        std_source_msg.as_deref(),
        Some("sample cas member error code 503")
    );
    assert_eq!(member_source_msg, std_source_msg);
    assert_eq!(
        value_refusal.unconsumed_single_use_ticket_form(),
        Some(expected_form)
    );
    assert_eq!(
        value_refusal.unconsumed_single_use_ticket(),
        Some(&build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        value_refusal.recovery_action(),
        CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect
    );
    assert_eq!(
        pre_effect.recovery_action(),
        CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect
    );
    assert_eq!(
        settled.recovery_action(),
        CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
    );
    assert_eq!(
        ambiguous.recovery_action(),
        CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey
    );
} // inspect_member_cause_projects_opaque_source_downcast_and_recovery_actions

/// Covers: PR-06, XA-04, BRANCH-CAS-ERROR-INSPECT-REFUSAL-CAUSE
/// Contract: CasError holding a Refusal cause projects disposition, operation, member_identifier, CasErrorCauseRef::Refusal, Some(&CasRefusalDetail), None on member_source, downcast_member_source, and Error::source, delegates recovery_action to CasRefusalDetail::recovery_action, and borrows ticket/form without consuming self.
/// Arrange: pre-effect ArtifactNotFound CasError carrying a tagged SingleUseWrapper.
/// Act: call all inspection methods and Error::source.
/// Assert: refusal_detail matches, opaque source accessors and Error::source return None, recovery_action returns AdvanceToNextResolutionSource, and borrowed ticket/form match.
#[test]
fn inspect_refusal_cause_projects_detail_none_sources_and_delegates_recovery_action() {
    // Arrange
    let root = build_ct_merkle_512_root(Default::default());
    let marker = b"REFUSAL_TICKET_PAYLOAD";
    let error = CasError::from_pre_effect_refusal(build_cas_pre_effect_refusal_error_params(
        CasPreEffectRefusalErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::ValueRefusal),
            operation: Some(CasOperationKind::ServeHit),
            member: Some(Some(CasIdentifier::Filesystem)),
            detail: Some(CasTicketEligibleRefusalDetail::ArtifactNotFound { target_root: root }),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ));

    // Act
    let cause = error.cause();
    let detail = error.refusal_detail();
    let recovery = error.recovery_action();

    // Assert
    assert_eq!(error.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(error.operation(), CasOperationKind::ServeHit);
    assert_eq!(error.member_identifier(), Some(CasIdentifier::Filesystem));
    assert_eq!(
        detail,
        Some(&CasRefusalDetail::ArtifactNotFound { target_root: root })
    );
    assert!(matches!(
        cause,
        CasErrorCauseRef::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::ArtifactNotFound { .. },
        }
    ));
    assert!(error.member_source().is_none());
    assert!(
        error
            .downcast_member_source::<CasSampleMemberError>()
            .is_none()
    );
    assert!(error.source().is_none());
    assert_eq!(recovery, CasRecoveryAction::AdvanceToNextResolutionSource);
    assert_eq!(
        error.unconsumed_single_use_ticket(),
        Some(&build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        error.unconsumed_single_use_ticket_form(),
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: marker.len(),
        })
    );
} // inspect_refusal_cause_projects_detail_none_sources_and_delegates_recovery_action

/// Covers: XA-04, BRANCH-CAS-ERROR-EXTRACT-SINGLE-USE-DIRECT
/// Contract: CasError::into_unconsumed_single_use_ticket consumes self and returns the moved Option<SingleUseWrapper> intact (Some when present, None when absent).
/// Arrange: one CasError carrying a tagged ticket and one CasError carrying None.
/// Act: consume both via into_unconsumed_single_use_ticket.
/// Assert: first returns Some matching the tagged ticket by constant-time equality and second returns None.
#[test]
fn into_unconsumed_single_use_ticket_extracts_ticket_by_move() {
    // Arrange
    let with_ticket = build_cas_error(CasErrorConstructorParamsOverrides {
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"DIRECT_EXTRACT_MARKER".to_vec())),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let without_ticket = build_cas_error(Default::default());

    // Act
    let extracted_some = with_ticket.into_unconsumed_single_use_ticket();
    let extracted_none = without_ticket.into_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(
        extracted_some,
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"DIRECT_EXTRACT_MARKER".to_vec())),
                ..Default::default()
            }
        ))
    );
    assert!(extracted_none.is_none());
} // into_unconsumed_single_use_ticket_extracts_ticket_by_move

/// Covers: XA-04, BRANCH-CAS-ERROR-EXTRACT-RECOVERY-SPLIT
/// Contract: CasError::into_recovery_split transfers Option<SingleUseWrapper> out by move while preserving disposition, operation, and opaque CasMemberErrorSource downcasting on split.error with unconsumed_single_use_ticket set to None.
/// Arrange: pre-effect Member CasError carrying CasSampleMemberError { code: 812 } and a tagged SingleUseWrapper.
/// Act: consume via into_recovery_split.
/// Assert: split.unconsumed_single_use_ticket equals the tagged ticket, split.error carries None ticket, retains disposition/operation/member_identifier, and still downcasts to CasSampleMemberError { code: 812 }.
#[test]
fn into_recovery_split_preserves_opaque_member_source_and_moves_ticket() {
    // Arrange
    let error = CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
        CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(
                CasSampleMemberErrorOverrides { code: Some(812) },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"SPLIT_TICKET_MARKER".to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ));

    // Act
    let split = error.into_recovery_split();

    // Assert
    assert_eq!(
        split.unconsumed_single_use_ticket,
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"SPLIT_TICKET_MARKER".to_vec())),
                ..Default::default()
            }
        ))
    );
    assert!(split.error.unconsumed_single_use_ticket().is_none());
    assert_eq!(split.error.disposition(), CasDisposition::PreEffectFailure);
    assert_eq!(split.error.operation(), CasOperationKind::CommitArtifact);
    assert_eq!(
        split.error.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert_eq!(
        split.error.downcast_member_source::<CasSampleMemberError>(),
        Some(&CasSampleMemberError { code: 812 })
    );
} // into_recovery_split_preserves_opaque_member_source_and_moves_ticket

/// Covers: XA-04, BRANCH-CONSTRUCTOR-ERROR-INSPECT-AND-EXTRACT
/// Contract: CasErrorConstructorError exposes reason(), borrowed unconsumed_single_use_ticket(), Error::source() returning Some(&reason), and consuming into_unconsumed_single_use_ticket().
/// Arrange: CasErrorConstructorError built with TicketlessRefusalCarriesSingleUseTicket and a tagged SingleUseWrapper.
/// Act: inspect reason(), unconsumed_single_use_ticket(), and Error::source(), then consume via into_unconsumed_single_use_ticket().
/// Assert: reason matches, borrowed ticket matches, source downcasts to CasErrorInvariantViolation, and consumed ticket equals the tagged ticket.
#[test]
fn constructor_error_exposes_reason_source_and_ticket_recovery() {
    // Arrange
    let marker = b"CTOR_ERROR_TICKET";
    let expected_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(marker.to_vec())),
            ..Default::default()
        });
    let err = build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
        reason: Some(CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            },
        ))),
    });

    // Act
    let reason = err.reason();
    let borrowed_matches = err.unconsumed_single_use_ticket() == Some(&expected_ticket);
    let source_downcast = err
        .source()
        .and_then(|s| s.downcast_ref::<CasErrorInvariantViolation>())
        .copied();
    let extracted = err.into_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(
        reason,
        CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket
    );
    assert!(borrowed_matches);
    assert_eq!(
        source_downcast,
        Some(CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket)
    );
    assert_eq!(extracted, Some(expected_ticket));
} // constructor_error_exposes_reason_source_and_ticket_recovery
