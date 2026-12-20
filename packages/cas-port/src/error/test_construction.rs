//! Unit tests for `CasError::from_valid`, all eight single-struct infallible constructors, and `CasError::try_new` valid bijection in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::merkle_commitment::build_ct_merkle_512_root;

use crate::declaration::{
    CasIdentifier, CasOperationKind, CasPrimaryIrreversibleOperationKind, CasReadOnlyOperationKind,
};

use super::interface::{
    CasDisposition, CasError, CasErrorCauseInput, CasIrreversibleOperationTarget,
    CasPostCustodyDisposition, CasPostCustodyEligibleRefusalDetail, CasPreEffectDisposition,
    CasRefusalDetail, CasTicketEligibleRefusalDetail, CasTicketlessIrreversibleRefusalDetail,
    CasValidErrorParams,
};
use super::mock::{
    CasErrorConstructorParamsOverrides, CasLiveLeaseRefusalErrorParamsOverrides,
    CasPostCustodyMemberErrorParamsOverrides, CasPostCustodyRefusalErrorParamsOverrides,
    CasPreEffectMemberErrorParamsOverrides, CasPreEffectRefusalErrorParamsOverrides,
    CasReadOnlyResumeRefusalErrorParamsOverrides, CasSampleMemberError,
    CasSampleMemberErrorOverrides, CasTicketlessIrreversibleErrorParamsOverrides,
    CasUnselectedMemberErrorParamsOverrides, build_cas_error_constructor_params,
    build_cas_live_lease_refusal_error_params, build_cas_member_error_source,
    build_cas_post_custody_member_error_params, build_cas_post_custody_refusal_error_params,
    build_cas_pre_effect_member_error_params, build_cas_pre_effect_refusal_error_params,
    build_cas_read_only_resume_refusal_error_params,
    build_cas_ticketless_irreversible_error_params, build_cas_unselected_member_error_params,
};

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-CAS-ERROR-FROM-VALID
/// Contract: CasError::from_valid and all eight single-struct infallible constructors build exact CasError instances preserving opaque member sources and single-use tickets on eligible arms while fixing None tickets on post-custody, read-only resume, and ticketless replay/claim arms.
/// Arrange: valid parameter structs for all eight CasValidErrorParams arms, including sample member errors and tagged SingleUseWrapper tickets on ticket-eligible arms.
/// Act: construct CasError through each single-struct constructor and through CasError::from_valid.
/// Assert: every constructed CasError exposes matching disposition, operation, member_identifier, refusal detail or downcast CasSampleMemberError, and expected Option<SingleUseWrapper> recovery state.
#[test]
fn infallible_constructors_and_from_valid_cover_all_eight_arms() {
    // Arrange
    let pre_member_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(b"TICKET-PRE-MEMBER".to_vec())),
            ..Default::default()
        });
    let unselected_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(b"TICKET-UNSELECTED".to_vec())),
            ..Default::default()
        });
    let pre_refusal_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(b"TICKET-PRE-REFUSAL".to_vec())),
            ..Default::default()
        });
    let live_lease_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Public(b"TICKET-LIVE-LEASE".to_vec())),
            ..Default::default()
        });

    // Act
    let pre_member = CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
        CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::ServeHit),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(
                CasSampleMemberErrorOverrides { code: Some(701) },
            )),
            unconsumed_single_use_ticket: Some(Some(pre_member_ticket)),
        },
    ));
    let post_member = CasError::from_post_custody_member(
        build_cas_post_custody_member_error_params(CasPostCustodyMemberErrorParamsOverrides {
            disposition: Some(CasPostCustodyDisposition::AmbiguousInFlightFailure),
            operation: Some(CasIrreversibleOperationTarget::FinalizeCommit),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(
                CasSampleMemberErrorOverrides { code: Some(702) },
            )),
        }),
    );
    let unselected = CasError::from_unselected_member(build_cas_unselected_member_error_params(
        CasUnselectedMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::ValueRefusal),
            operation: Some(CasOperationKind::PinProject),
            identifier: Some(CasIdentifier::Filesystem),
            unconsumed_single_use_ticket: Some(Some(unselected_ticket)),
        },
    ));
    let read_only_resume =
        CasError::from_read_only_resume_refusal(build_cas_read_only_resume_refusal_error_params(
            CasReadOnlyResumeRefusalErrorParamsOverrides {
                disposition: Some(CasPreEffectDisposition::ValueRefusal),
                operation: Some(CasReadOnlyOperationKind::InspectCachePolicy),
                member: Some(None),
            },
        ));
    let pre_refusal = CasError::from_pre_effect_refusal(build_cas_pre_effect_refusal_error_params(
        CasPreEffectRefusalErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::ValueRefusal),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(Some(CasIdentifier::Filesystem)),
            detail: Some(CasTicketEligibleRefusalDetail::SymlinkEntryRejected),
            unconsumed_single_use_ticket: Some(Some(pre_refusal_ticket)),
        },
    ));
    let live_lease = CasError::from_live_lease_refusal(build_cas_live_lease_refusal_error_params(
        CasLiveLeaseRefusalErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasIrreversibleOperationTarget::CompensateCommit),
            member: Some(Some(CasIdentifier::Filesystem)),
            unconsumed_single_use_ticket: Some(Some(live_lease_ticket)),
        },
    ));
    let ticketless = CasError::from_ticketless_irreversible_refusal(
        build_cas_ticketless_irreversible_error_params(
            CasTicketlessIrreversibleErrorParamsOverrides {
                disposition: Some(CasDisposition::SettledPostEffectFailure),
                operation: Some(CasIrreversibleOperationTarget::EnforceQuotaEviction),
                member: Some(Some(CasIdentifier::Filesystem)),
                detail: Some(CasTicketlessIrreversibleRefusalDetail::AlreadyClaimedSingleUseOutput),
            },
        ),
    );
    let post_refusal = CasError::from_post_custody_refusal(
        build_cas_post_custody_refusal_error_params(CasPostCustodyRefusalErrorParamsOverrides {
            disposition: Some(CasPostCustodyDisposition::SettledPostEffectFailure),
            operation: Some(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::UnpinProject,
            )),
            member: Some(Some(CasIdentifier::Filesystem)),
            detail: Some(CasPostCustodyEligibleRefusalDetail::LiveLeaseConflict),
        }),
    );
    let via_from_valid = CasError::from_valid(CasValidErrorParams::ReadOnlyResumeRefusal(
        build_cas_read_only_resume_refusal_error_params(
            CasReadOnlyResumeRefusalErrorParamsOverrides {
                disposition: Some(CasPreEffectDisposition::ValueRefusal),
                operation: Some(CasReadOnlyOperationKind::InspectCachePolicy),
                member: Some(None),
            },
        ),
    ));

    // Assert
    assert_eq!(pre_member.disposition(), CasDisposition::PreEffectFailure);
    assert_eq!(pre_member.operation(), CasOperationKind::ServeHit);
    assert_eq!(
        pre_member.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert_eq!(
        pre_member.downcast_member_source::<CasSampleMemberError>(),
        Some(&CasSampleMemberError { code: 701 })
    );
    assert_eq!(
        pre_member.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET-PRE-MEMBER".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(
        post_member.disposition(),
        CasDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(post_member.operation(), CasOperationKind::FinalizeCommit);
    assert_eq!(
        post_member.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert_eq!(
        post_member.downcast_member_source::<CasSampleMemberError>(),
        Some(&CasSampleMemberError { code: 702 })
    );
    assert!(post_member.unconsumed_single_use_ticket().is_none());

    assert_eq!(unselected.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(unselected.operation(), CasOperationKind::PinProject);
    assert_eq!(unselected.member_identifier(), None);
    assert_eq!(
        unselected.refusal_detail(),
        Some(&CasRefusalDetail::UnselectedIdentifier {
            identifier: CasIdentifier::Filesystem,
        })
    );
    assert_eq!(
        unselected.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET-UNSELECTED".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(read_only_resume, via_from_valid);
    assert_eq!(read_only_resume.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        read_only_resume.operation(),
        CasOperationKind::InspectCachePolicy
    );
    assert_eq!(read_only_resume.member_identifier(), None);
    assert_eq!(
        read_only_resume.refusal_detail(),
        Some(&CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation)
    );
    assert!(read_only_resume.unconsumed_single_use_ticket().is_none());

    assert_eq!(pre_refusal.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(pre_refusal.operation(), CasOperationKind::CommitArtifact);
    assert_eq!(
        pre_refusal.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert_eq!(
        pre_refusal.refusal_detail(),
        Some(&CasRefusalDetail::SymlinkEntryRejected)
    );
    assert_eq!(
        pre_refusal.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET-PRE-REFUSAL".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(live_lease.disposition(), CasDisposition::PreEffectFailure);
    assert_eq!(live_lease.operation(), CasOperationKind::CompensateCommit);
    assert_eq!(
        live_lease.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert_eq!(
        live_lease.refusal_detail(),
        Some(&CasRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        live_lease.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET-LIVE-LEASE".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(
        ticketless.disposition(),
        CasDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        ticketless.operation(),
        CasOperationKind::EnforceQuotaEviction
    );
    assert_eq!(
        ticketless.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert_eq!(
        ticketless.refusal_detail(),
        Some(&CasRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(ticketless.unconsumed_single_use_ticket().is_none());

    assert_eq!(post_refusal.operation(), CasOperationKind::UnpinProject);
    assert_eq!(
        post_refusal.disposition(),
        CasDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_refusal.member_identifier(),
        Some(CasIdentifier::Filesystem)
    );
    assert_eq!(
        post_refusal.refusal_detail(),
        Some(&CasRefusalDetail::LiveLeaseConflict)
    );
    assert!(post_refusal.unconsumed_single_use_ticket().is_none());
} // infallible_constructors_and_from_valid_cover_all_eight_arms

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-CAS-ERROR-TRY-NEW-VALID
/// Contract: CasError::try_new admits every invariant-compliant combination across all eight CasValidErrorParams arms and produces the exact same CasError as CasError::from_valid.
/// Arrange: valid boundary inputs for all eight valid arms (pre-effect member, post-custody member, unselected member, read-only resume, pre-effect refusal, pre-effect live lease, ticketless irreversible refusal, post-custody refusal).
/// Act: construct every case through CasError::try_new.
/// Assert: every call succeeds and matches the corresponding infallible constructor by whole-error equality, member downcasting, and ticket recovery.
#[test]
fn try_new_admits_all_eight_valid_arms_matching_from_valid() {
    // Arrange
    let root = build_ct_merkle_512_root(Default::default());
    let outcome = build_observed_settlement_outcome(Default::default());

    // Act
    let pre_member = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::ServeHit),
            cause: Some(CasErrorCauseInput::Member {
                identifier: CasIdentifier::Filesystem,
                source: build_cas_member_error_source(CasSampleMemberErrorOverrides {
                    code: Some(901),
                }),
            }),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"VALID-PM".to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ))
    .expect("valid pre-effect member error");

    let post_member = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::SettledPostEffectFailure),
            operation: Some(CasOperationKind::FinalizeCommit),
            cause: Some(CasErrorCauseInput::Member {
                identifier: CasIdentifier::Filesystem,
                source: build_cas_member_error_source(CasSampleMemberErrorOverrides {
                    code: Some(902),
                }),
            }),
            unconsumed_single_use_ticket: Some(None),
        },
    ))
    .expect("valid post-custody member error");

    let unselected = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::ValueRefusal),
            operation: Some(CasOperationKind::CommitArtifact),
            cause: Some(CasErrorCauseInput::Refusal {
                member: None,
                detail: CasRefusalDetail::UnselectedIdentifier {
                    identifier: CasIdentifier::Filesystem,
                },
            }),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"VALID-UNSEL".to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ))
    .expect("valid unselected member refusal");

    let ro_resume = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::ValueRefusal),
            operation: Some(CasOperationKind::ServeHit),
            cause: Some(CasErrorCauseInput::Refusal {
                member: Some(CasIdentifier::Filesystem),
                detail: CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation,
            }),
            unconsumed_single_use_ticket: Some(None),
        },
    ))
    .expect("valid read-only resume refusal");

    let pre_refusal = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::ValueRefusal),
            operation: Some(CasOperationKind::ServeHit),
            cause: Some(CasErrorCauseInput::Refusal {
                member: Some(CasIdentifier::Filesystem),
                detail: CasRefusalDetail::ArtifactNotFound { target_root: root },
            }),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"VALID-PR".to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ))
    .expect("valid pre-effect refusal");

    let live_lease = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::PinProject),
            cause: Some(CasErrorCauseInput::Refusal {
                member: Some(CasIdentifier::Filesystem),
                detail: CasRefusalDetail::LiveLeaseConflict,
            }),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"VALID-LL".to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ))
    .expect("valid pre-effect live lease conflict");

    let ticketless = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::SettledPostEffectFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            cause: Some(CasErrorCauseInput::Refusal {
                member: Some(CasIdentifier::Filesystem),
                detail: CasRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            }),
            unconsumed_single_use_ticket: Some(None),
        },
    ))
    .expect("valid ticketless irreversible refusal");

    let post_refusal = CasError::try_new(build_cas_error_constructor_params(
        CasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::AmbiguousInFlightFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            cause: Some(CasErrorCauseInput::Refusal {
                member: Some(CasIdentifier::Filesystem),
                detail: CasRefusalDetail::SymlinkEntryRejected,
            }),
            unconsumed_single_use_ticket: Some(None),
        },
    ))
    .expect("valid post-custody refusal");

    // Assert
    assert_eq!(
        pre_member,
        CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
            CasPreEffectMemberErrorParamsOverrides {
                disposition: Some(CasPreEffectDisposition::PreEffectFailure),
                operation: Some(CasOperationKind::ServeHit),
                member: Some(CasIdentifier::Filesystem),
                source: Some(build_cas_member_error_source(
                    CasSampleMemberErrorOverrides { code: Some(901) },
                )),
                unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"VALID-PM".to_vec())),
                        ..Default::default()
                    },
                ))),
            },
        ))
    );
    assert_eq!(
        pre_member.downcast_member_source::<CasSampleMemberError>(),
        Some(&CasSampleMemberError { code: 901 })
    );
    assert_eq!(
        pre_member.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"VALID-PM".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(
        post_member,
        CasError::from_post_custody_member(build_cas_post_custody_member_error_params(
            CasPostCustodyMemberErrorParamsOverrides {
                disposition: Some(CasPostCustodyDisposition::SettledPostEffectFailure),
                operation: Some(CasIrreversibleOperationTarget::FinalizeCommit),
                member: Some(CasIdentifier::Filesystem),
                source: Some(build_cas_member_error_source(
                    CasSampleMemberErrorOverrides { code: Some(902) },
                )),
            },
        ))
    );
    assert_eq!(
        post_member.downcast_member_source::<CasSampleMemberError>(),
        Some(&CasSampleMemberError { code: 902 })
    );
    assert!(post_member.into_unconsumed_single_use_ticket().is_none());

    assert_eq!(
        unselected,
        CasError::from_unselected_member(build_cas_unselected_member_error_params(
            CasUnselectedMemberErrorParamsOverrides {
                disposition: Some(CasPreEffectDisposition::ValueRefusal),
                operation: Some(CasOperationKind::CommitArtifact),
                identifier: Some(CasIdentifier::Filesystem),
                unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"VALID-UNSEL".to_vec())),
                        ..Default::default()
                    },
                ))),
            }
        ))
    );
    assert_eq!(
        unselected.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"VALID-UNSEL".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(
        ro_resume,
        CasError::from_read_only_resume_refusal(build_cas_read_only_resume_refusal_error_params(
            CasReadOnlyResumeRefusalErrorParamsOverrides {
                disposition: Some(CasPreEffectDisposition::ValueRefusal),
                operation: Some(CasReadOnlyOperationKind::ServeHit),
                member: Some(Some(CasIdentifier::Filesystem)),
            }
        ))
    );
    assert!(ro_resume.into_unconsumed_single_use_ticket().is_none());

    assert_eq!(
        pre_refusal,
        CasError::from_pre_effect_refusal(build_cas_pre_effect_refusal_error_params(
            CasPreEffectRefusalErrorParamsOverrides {
                disposition: Some(CasPreEffectDisposition::ValueRefusal),
                operation: Some(CasOperationKind::ServeHit),
                member: Some(Some(CasIdentifier::Filesystem)),
                detail: Some(CasTicketEligibleRefusalDetail::ArtifactNotFound {
                    target_root: root,
                }),
                unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"VALID-PR".to_vec())),
                        ..Default::default()
                    },
                ))),
            }
        ))
    );
    assert_eq!(
        pre_refusal.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"VALID-PR".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(
        live_lease,
        CasError::from_live_lease_refusal(build_cas_live_lease_refusal_error_params(
            CasLiveLeaseRefusalErrorParamsOverrides {
                disposition: Some(CasPreEffectDisposition::PreEffectFailure),
                operation: Some(CasIrreversibleOperationTarget::Primary(
                    CasPrimaryIrreversibleOperationKind::PinProject,
                )),
                member: Some(Some(CasIdentifier::Filesystem)),
                unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"VALID-LL".to_vec())),
                        ..Default::default()
                    },
                ))),
            }
        ))
    );
    assert_eq!(
        live_lease.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"VALID-LL".to_vec())),
                ..Default::default()
            }
        ))
    );

    assert_eq!(
        ticketless,
        CasError::from_ticketless_irreversible_refusal(
            build_cas_ticketless_irreversible_error_params(
                CasTicketlessIrreversibleErrorParamsOverrides {
                    disposition: Some(CasDisposition::SettledPostEffectFailure),
                    operation: Some(CasIrreversibleOperationTarget::Primary(
                        CasPrimaryIrreversibleOperationKind::CommitArtifact,
                    )),
                    member: Some(Some(CasIdentifier::Filesystem)),
                    detail: Some(CasTicketlessIrreversibleRefusalDetail::ReplayedFailure {
                        outcome,
                    }),
                }
            )
        )
    );
    assert!(ticketless.into_unconsumed_single_use_ticket().is_none());

    assert_eq!(
        post_refusal,
        CasError::from_post_custody_refusal(build_cas_post_custody_refusal_error_params(
            CasPostCustodyRefusalErrorParamsOverrides {
                disposition: Some(CasPostCustodyDisposition::AmbiguousInFlightFailure),
                operation: Some(CasIrreversibleOperationTarget::Primary(
                    CasPrimaryIrreversibleOperationKind::CommitArtifact,
                )),
                member: Some(Some(CasIdentifier::Filesystem)),
                detail: Some(CasPostCustodyEligibleRefusalDetail::TicketEligible(
                    CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
                )),
            }
        ))
    );
    assert!(post_refusal.into_unconsumed_single_use_ticket().is_none());
} // try_new_admits_all_eight_valid_arms_matching_from_valid
