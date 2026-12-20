//! Unit tests for `CasError::try_new` invariant-violation refusals preserving `SingleUseWrapper` by move in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    build_execution_stage_idempotency_key, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};

use crate::declaration::{
    CasIdentifier, CasOperationKind, CasPrimaryIrreversibleOperationKind, CasReadOnlyOperationKind,
};

use super::interface::{
    CasDisposition, CasError, CasErrorCauseInput, CasErrorConstructorError,
    CasErrorInvariantViolation, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasRefusalDetail,
};
use super::mock::{
    CasErrorConstructorErrorOverrides, CasErrorConstructorParamsOverrides,
    build_cas_error_constructor_error, build_cas_error_constructor_params,
    build_cas_member_error_source,
};

/// Covers: PR-06, XA-04, BRANCH-CAS-ERROR-TRY-NEW-READ-ONLY-POST-CUSTODY
/// Contract: CasError::try_new refuses post-custody dispositions on read-only operations (ServeHit, InspectCachePolicy) and moves any supplied SingleUseWrapper intact into CasErrorConstructorError.
/// Arrange: CasErrorConstructorParams for ServeHit under SettledPostEffectFailure and InspectCachePolicy under AmbiguousInFlightFailure carrying a tagged ticket.
/// Act: evaluate CasError::try_new on both boundary inputs.
/// Assert: both fail with whole-error-equal PostCustodyDispositionOnReadOnlyOperation CasErrorConstructorError values and return the intact SingleUseWrapper by move.
#[test]
fn try_new_refuses_post_custody_disposition_on_read_only_operations() {
    // Arrange
    let serve_params = build_cas_error_constructor_params(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::SettledPostEffectFailure),
        operation: Some(CasOperationKind::ServeHit),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"RO-SERVE-TICKET".to_vec())),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let inspect_params = build_cas_error_constructor_params(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::AmbiguousInFlightFailure),
        operation: Some(CasOperationKind::InspectCachePolicy),
        unconsumed_single_use_ticket: Some(None),
        ..Default::default()
    });

    // Act
    let serve_err =
        CasError::try_new(serve_params).expect_err("ServeHit must refuse post-custody disposition");
    let inspect_err = CasError::try_new(inspect_params)
        .expect_err("InspectCachePolicy must refuse post-custody disposition");

    // Assert
    assert_eq!(
        serve_err,
        build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
            reason: Some(
                CasErrorInvariantViolation::PostCustodyDispositionOnReadOnlyOperation {
                    disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
                    operation: CasReadOnlyOperationKind::ServeHit,
                }
            ),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"RO-SERVE-TICKET".to_vec())),
                    ..Default::default()
                },
            ))),
        })
    );
    assert_eq!(
        serve_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"RO-SERVE-TICKET".to_vec())),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        inspect_err,
        build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
            reason: Some(
                CasErrorInvariantViolation::PostCustodyDispositionOnReadOnlyOperation {
                    disposition: CasPostCustodyDisposition::AmbiguousInFlightFailure,
                    operation: CasReadOnlyOperationKind::InspectCachePolicy,
                }
            ),
            unconsumed_single_use_ticket: Some(None),
        })
    );
    assert!(inspect_err.into_unconsumed_single_use_ticket().is_none());
} // try_new_refuses_post_custody_disposition_on_read_only_operations

/// Covers: XA-04, BRANCH-CAS-ERROR-TRY-NEW-POST-CUSTODY-WITH-TICKET
/// Contract: CasError::try_new refuses an unconsumed single-use ticket on a mutating operation under SettledPostEffectFailure or AmbiguousInFlightFailure and returns the ticket intact inside CasErrorConstructorError.
/// Arrange: mutating CommitArtifact under SettledPostEffectFailure carrying a tagged SingleUseWrapper.
/// Act: evaluate CasError::try_new.
/// Assert: returns Err(CasErrorConstructorError) matching whole-error PostCustodyDispositionCarriesSingleUseTicket and recovers the exact SingleUseWrapper.
#[test]
fn try_new_refuses_post_custody_disposition_carrying_single_use_ticket() {
    // Arrange
    let params = build_cas_error_constructor_params(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::SettledPostEffectFailure),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Member {
            identifier: CasIdentifier::Filesystem,
            source: build_cas_member_error_source(Default::default()),
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"POST-CUSTODY-TICKET".to_vec())),
                ..Default::default()
            },
        ))),
    });

    // Act
    let error: CasErrorConstructorError = CasError::try_new(params)
        .expect_err("post-custody disposition must refuse residual single-use ticket");

    // Assert
    assert_eq!(
        error,
        build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
            reason: Some(
                CasErrorInvariantViolation::PostCustodyDispositionCarriesSingleUseTicket {
                    disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
                }
            ),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"POST-CUSTODY-TICKET".to_vec())),
                    ..Default::default()
                },
            ))),
        })
    );
    assert_eq!(
        error.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"POST-CUSTODY-TICKET".to_vec())),
                ..Default::default()
            }
        ))
    );
} // try_new_refuses_post_custody_disposition_carrying_single_use_ticket

/// Covers: XA-04, BRANCH-CAS-ERROR-TRY-NEW-UNSELECTED-INVALID-CONTEXT
/// Contract: CasError::try_new refuses UnselectedIdentifier whenever member is Some(...) or disposition is post-custody, preserving any supplied SingleUseWrapper intact.
/// Arrange: one UnselectedIdentifier input carrying member Some(Filesystem) with a tagged ticket and one carrying member None under SettledPostEffectFailure.
/// Act: evaluate CasError::try_new on both inputs.
/// Assert: both return whole-error-equal UnselectedIdentifierInvalidContext CasErrorConstructorError values and preserve the supplied ticket.
#[test]
fn try_new_refuses_unselected_identifier_with_member_or_post_custody() {
    // Arrange
    let with_member = build_cas_error_constructor_params(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::UnselectedIdentifier {
                identifier: CasIdentifier::Filesystem,
            },
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(
                    b"UNSELECTED-MEMBER-TICKET".to_vec(),
                )),
                ..Default::default()
            },
        ))),
    });
    let post_custody = build_cas_error_constructor_params(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::SettledPostEffectFailure),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: None,
            detail: CasRefusalDetail::UnselectedIdentifier {
                identifier: CasIdentifier::Filesystem,
            },
        }),
        unconsumed_single_use_ticket: Some(None),
    });

    // Act
    let with_member_err = CasError::try_new(with_member)
        .expect_err("UnselectedIdentifier with selected member must fail");
    let post_custody_err = CasError::try_new(post_custody)
        .expect_err("UnselectedIdentifier under post-custody disposition must fail");

    // Assert
    assert_eq!(
        with_member_err,
        build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
            reason: Some(CasErrorInvariantViolation::UnselectedIdentifierInvalidContext),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(
                        b"UNSELECTED-MEMBER-TICKET".to_vec(),
                    )),
                    ..Default::default()
                },
            ))),
        })
    );
    assert_eq!(
        with_member_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(
                    b"UNSELECTED-MEMBER-TICKET".to_vec()
                )),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        post_custody_err,
        build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
            reason: Some(CasErrorInvariantViolation::UnselectedIdentifierInvalidContext),
            unconsumed_single_use_ticket: Some(None),
        })
    );
    assert!(
        post_custody_err
            .into_unconsumed_single_use_ticket()
            .is_none()
    );
} // try_new_refuses_unselected_identifier_with_member_or_post_custody

/// Covers: XA-04, BRANCH-CAS-ERROR-TRY-NEW-OPERATION-REFUSAL-MISMATCH
/// Contract: CasError::try_new refuses LiveLeaseConflict, ReplayedFailure, AlreadyClaimedSingleUseOutput, and UnknownResumeKey on read-only operations, and refuses ResumeByKeyRefusedOnReadOnlyOperation on mutating operations, preserving any SingleUseWrapper.
/// Arrange: four read-only ServeHit inputs paired with each irreversible refusal detail and one mutating CommitArtifact input paired with ResumeByKeyRefusedOnReadOnlyOperation carrying a tagged ticket.
/// Act: evaluate CasError::try_new across all five mismatched inputs.
/// Assert: read-only mismatches return whole-error-equal IrreversibleRefusalOnReadOnlyOperation (ServeHit), mutating mismatch returns whole-error-equal ReadOnlyResumeRefusalOnIrreversibleOperation (CommitArtifact), and the tagged ticket is preserved.
#[test]
fn try_new_refuses_operation_and_refusal_detail_mismatches() {
    // Arrange
    let irreversible_details = [
        CasRefusalDetail::LiveLeaseConflict,
        CasRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        CasRefusalDetail::AlreadyClaimedSingleUseOutput,
        CasRefusalDetail::UnknownResumeKey {
            idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        },
    ];
    let mutating_resume_params =
        build_cas_error_constructor_params(CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::ValueRefusal),
            operation: Some(CasOperationKind::CommitArtifact),
            cause: Some(CasErrorCauseInput::Refusal {
                member: Some(CasIdentifier::Filesystem),
                detail: CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation,
            }),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"OP-MISMATCH-TICKET".to_vec())),
                    ..Default::default()
                },
            ))),
        });

    // Act
    let read_only_errs: Vec<CasErrorConstructorError> = irreversible_details
        .into_iter()
        .map(|detail| {
            CasError::try_new(build_cas_error_constructor_params(
                CasErrorConstructorParamsOverrides {
                    disposition: Some(CasDisposition::ValueRefusal),
                    operation: Some(CasOperationKind::ServeHit),
                    cause: Some(CasErrorCauseInput::Refusal {
                        member: Some(CasIdentifier::Filesystem),
                        detail,
                    }),
                    unconsumed_single_use_ticket: Some(None),
                },
            ))
            .expect_err("read-only operation must refuse irreversible saga-custody detail")
        })
        .collect();
    let mutating_err = CasError::try_new(mutating_resume_params)
        .expect_err("mutating operation must refuse ResumeByKeyRefusedOnReadOnlyOperation");

    // Assert
    for err in read_only_errs {
        assert_eq!(
            err,
            build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
                reason: Some(
                    CasErrorInvariantViolation::IrreversibleRefusalOnReadOnlyOperation {
                        operation: CasReadOnlyOperationKind::ServeHit,
                    }
                ),
                unconsumed_single_use_ticket: Some(None),
            })
        );
        assert!(err.into_unconsumed_single_use_ticket().is_none());
    }
    assert_eq!(
        mutating_err,
        build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
            reason: Some(
                CasErrorInvariantViolation::ReadOnlyResumeRefusalOnIrreversibleOperation {
                    operation: CasIrreversibleOperationTarget::Primary(
                        CasPrimaryIrreversibleOperationKind::CommitArtifact,
                    ),
                }
            ),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"OP-MISMATCH-TICKET".to_vec())),
                    ..Default::default()
                },
            ))),
        })
    );
    assert_eq!(
        mutating_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"OP-MISMATCH-TICKET".to_vec())),
                ..Default::default()
            }
        ))
    );
} // try_new_refuses_operation_and_refusal_detail_mismatches

/// Covers: XA-04, BRANCH-CAS-ERROR-TRY-NEW-TICKETLESS-REFUSAL-WITH-TICKET
/// Contract: CasError::try_new refuses any unconsumed SingleUseWrapper paired with ReplayedFailure, AlreadyClaimedSingleUseOutput, UnknownResumeKey, or ResumeByKeyRefusedOnReadOnlyOperation and moves the ticket intact into CasErrorConstructorError.
/// Arrange: four pre-effect CasErrorConstructorParams covering all four ticketless refusals, each carrying a tagged SingleUseWrapper.
/// Act: evaluate CasError::try_new on each input.
/// Assert: every call returns whole-error-equal TicketlessRefusalCarriesSingleUseTicket CasErrorConstructorError and recovers the exact tagged SingleUseWrapper.
#[test]
fn try_new_refuses_single_use_ticket_on_ticketless_refusals() {
    // Arrange
    let cases = [
        (
            CasOperationKind::CommitArtifact,
            CasRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
            b"TL-REPLAY".as_slice(),
        ),
        (
            CasOperationKind::CommitArtifact,
            CasRefusalDetail::AlreadyClaimedSingleUseOutput,
            b"TL-CLAIMED".as_slice(),
        ),
        (
            CasOperationKind::CommitArtifact,
            CasRefusalDetail::UnknownResumeKey {
                idempotency_key: build_execution_stage_idempotency_key(Default::default()),
            },
            b"TL-UNKNOWN".as_slice(),
        ),
        (
            CasOperationKind::ServeHit,
            CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation,
            b"TL-RO-RESUME".as_slice(),
        ),
    ];

    // Act
    let evaluated: Vec<(&[u8], CasErrorConstructorError)> = cases
        .into_iter()
        .map(|(operation, detail, marker)| {
            let err = CasError::try_new(build_cas_error_constructor_params(
                CasErrorConstructorParamsOverrides {
                    disposition: Some(CasDisposition::ValueRefusal),
                    operation: Some(operation),
                    cause: Some(CasErrorCauseInput::Refusal {
                        member: Some(CasIdentifier::Filesystem),
                        detail,
                    }),
                    unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Public(marker.to_vec())),
                            ..Default::default()
                        },
                    ))),
                },
            ))
            .expect_err("ticketless refusal must reject unconsumed single-use ticket");
            (marker, err)
        })
        .collect();

    // Assert
    for (marker, err) in evaluated {
        assert_eq!(
            err,
            build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
                reason: Some(CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket),
                unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                ))),
            })
        );
        assert_eq!(
            err.into_unconsumed_single_use_ticket(),
            Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                }
            ))
        );
    }
} // try_new_refuses_single_use_ticket_on_ticketless_refusals
