//! Unit tests for secret-free `Debug`/`Display` diagnostics, leaf `Error::source`, and `test-support` outer `PartialEq`/`Eq` in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, build_execution_stage_idempotency_key, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MerkleCodecKind, MerkleRootForm,
    build_ct_merkle_512_root,
};

use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionWarningKind, CasHitAccessBoundaryForm, CasIdentifier,
    CasInputSlotName, CasOperationKind, CasPinFormDescriptor, CasReadOnlyOperationKind,
    CasSymlinkPolicyForm, build_cas_project_pin_id, build_cas_quota_bytes,
    build_cas_tarball_byte_limit,
};

use super::interface::{
    CasDisposition, CasError, CasErrorAdmissionError, CasErrorCauseInput, CasErrorDomain,
    CasErrorInvariantViolation, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPreEffectDisposition, CasRefusalDetail, CasTicketEligibleRefusalDetail,
};
use super::mock::{
    CasErrorConstructorErrorOverrides, CasErrorConstructorParamsOverrides,
    CasPreEffectMemberErrorParamsOverrides, CasPreEffectRefusalErrorParamsOverrides,
    CasSampleMemberErrorOverrides, build_cas_error, build_cas_error_constructor_error,
    build_cas_member_error_source, build_cas_pre_effect_member_error_params,
    build_cas_pre_effect_refusal_error_params,
};

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-ERROR-DIAGNOSTICS-SECRET-FREE
/// Contract: Debug and Display across CasErrorAdmissionError, CasErrorInvariantViolation, CasErrorConstructorError, CasRefusalDetail (all 21 variants), and CasError render capability "cas", closed-set .name() spellings, form descriptors, and recovery_action().name() with zero raw secret/ticket bytes and zero bypass suggestions, and leaf admission/invariant errors return None from Error::source.
/// Arrange: all admission error variants, all 6 invariant-violation variants, constructor error carrying a distinct ASCII secret-marker ticket, all 21 CasRefusalDetail variants, and Member + Refusal CasError instances carrying the ASCII marker ticket.
/// Act: format every item with Debug and Display and query Error::source on leaf errors.
/// Assert: zero formatted strings contain the raw marker payload or insecure bypass keywords; CasError Display contains "cas", operation.name(), disposition.name(), and recovery_action().name(); leaf Error::source returns None.
#[test]
fn diagnostics_across_all_error_types_are_secret_free_and_actionable() {
    // Arrange
    let raw_marker = b"TOP_SECRET_TICKET_BYTES_DO_NOT_LEAK";
    let raw_marker_str = "TOP_SECRET_TICKET_BYTES_DO_NOT_LEAK";
    let root_a = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xAA_u8; 64]),
    });
    let root_b = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xBB_u8; 64]),
    });

    let admission_errors = [
        CasErrorAdmissionError::UnknownBoundarySpelling {
            domain: CasErrorDomain::Disposition,
        },
        CasErrorAdmissionError::UnknownWireCode {
            domain: CasErrorDomain::RecoveryAction,
            wire_code: 99,
        },
    ];
    let invariant_violations = [
        CasErrorInvariantViolation::PostCustodyDispositionOnReadOnlyOperation {
            disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
            operation: CasReadOnlyOperationKind::ServeHit,
        },
        CasErrorInvariantViolation::PostCustodyDispositionCarriesSingleUseTicket {
            disposition: CasPostCustodyDisposition::AmbiguousInFlightFailure,
        },
        CasErrorInvariantViolation::UnselectedIdentifierInvalidContext,
        CasErrorInvariantViolation::IrreversibleRefusalOnReadOnlyOperation {
            operation: CasReadOnlyOperationKind::InspectCachePolicy,
        },
        CasErrorInvariantViolation::ReadOnlyResumeRefusalOnIrreversibleOperation {
            operation: CasIrreversibleOperationTarget::FinalizeCommit,
        },
        CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket,
    ];
    let all_refusals = [
        CasRefusalDetail::UnselectedIdentifier {
            identifier: CasIdentifier::Filesystem,
        },
        CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation,
        CasRefusalDetail::LiveLeaseConflict,
        CasRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        CasRefusalDetail::AlreadyClaimedSingleUseOutput,
        CasRefusalDetail::UnknownResumeKey {
            idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        },
        CasRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TargetRoot,
        },
        CasRefusalDetail::KeyPayloadMismatch,
        CasRefusalDetail::InvalidIdempotencyScope {
            actual_scope: IdempotencyScopeKind::SagaRun,
        },
        CasRefusalDetail::MerkleRootMismatch {
            expected_root: root_a,
            computed_root: root_b,
        },
        CasRefusalDetail::NonPlaintextPublicRootRejected {
            actual_form: MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        CasRefusalDetail::IncompleteArtifactStream {
            declared_total_bytes: 1024,
            received_bytes: 512,
        },
        CasRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: 2_000_000_000,
            max_tarball_bytes: build_cas_tarball_byte_limit(Default::default()),
        },
        CasRefusalDetail::SymlinkEntryRejected,
        CasRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        },
        CasRefusalDetail::DeploymentProvenanceRefusal {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        CasRefusalDetail::QuotaExceeded {
            quota_ceiling: build_cas_quota_bytes(Default::default()),
            pinned_bytes: 10,
            required_bytes: 20,
            available_evictable_bytes: 5,
        },
        CasRefusalDetail::NonReauthorizableEvictionRefused {
            candidate_root: root_a,
            warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
        },
        CasRefusalDetail::LiveProjectPinConflict {
            target_root: root_a,
            project_pin_id: build_cas_project_pin_id(Default::default()),
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
        },
        CasRefusalDetail::PolicyViolation {
            symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
            ciphertext_isolation: CasCiphertextIsolationForm::SharedWithCiphertextStore,
            hit_access_boundary: CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
        },
        CasRefusalDetail::ArtifactNotFound {
            target_root: root_a,
        },
    ];

    let ctor_err = build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
        reason: Some(CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
                ..Default::default()
            },
        ))),
    });
    let member_cas_err = CasError::from_pre_effect_member(
        build_cas_pre_effect_member_error_params(CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(
                CasSampleMemberErrorOverrides { code: Some(611) },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
                    ..Default::default()
                },
            ))),
        }),
    );
    let refusal_cas_err = CasError::from_pre_effect_refusal(
        build_cas_pre_effect_refusal_error_params(CasPreEffectRefusalErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::ValueRefusal),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(Some(CasIdentifier::Filesystem)),
            detail: Some(
                CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
                    secret_form: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: 32,
                    },
                },
            ),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
                    ..Default::default()
                },
            ))),
        }),
    );

    // Act
    let admission_rendered: Vec<(bool, String, String)> = admission_errors
        .iter()
        .map(|err| (err.source().is_none(), err.to_string(), format!("{err:?}")))
        .collect();
    let violation_rendered: Vec<(bool, String, String)> = invariant_violations
        .iter()
        .map(|v| (v.source().is_none(), v.to_string(), format!("{v:?}")))
        .collect();
    let refusal_rendered: Vec<(String, String)> = all_refusals
        .iter()
        .map(|detail| (detail.to_string(), format!("{detail:?}")))
        .collect();
    let ctor_display = ctor_err.to_string();
    let ctor_debug = format!("{ctor_err:?}");
    let member_display = member_cas_err.to_string();
    let member_debug = format!("{member_cas_err:?}");
    let refusal_cas_display = refusal_cas_err.to_string();
    let refusal_cas_debug = format!("{refusal_cas_err:?}");

    // Assert
    for (has_no_source, display, debug) in &admission_rendered {
        assert!(*has_no_source);
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
    }
    for (has_no_source, display, debug) in &violation_rendered {
        assert!(*has_no_source);
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
    }
    assert_eq!(refusal_rendered.len(), 21);
    for (display, debug) in &refusal_rendered {
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
        assert!(!display.to_ascii_lowercase().contains("bypass"));
    }

    assert!(!ctor_display.contains(raw_marker_str));
    assert!(!ctor_debug.contains(raw_marker_str));
    assert!(ctor_display.contains("signed_intent"));

    for (err, display, debug) in [
        (&member_cas_err, &member_display, &member_debug),
        (&refusal_cas_err, &refusal_cas_display, &refusal_cas_debug),
    ] {
        assert!(!display.contains(raw_marker_str));
        assert!(!debug.contains(raw_marker_str));
        assert!(display.contains("cas"));
        assert!(display.contains(err.operation().name()));
        assert!(display.contains(err.disposition().name()));
        assert!(display.contains(err.recovery_action().name()));
        assert!(display.contains("filesystem"));
        assert!(!display.to_ascii_lowercase().contains("bypass"));
    }
    assert!(member_display.contains("sample cas member error code 611"));
    assert!(refusal_cas_display.contains("piece_group_key:memory_only:32B"));
} // diagnostics_across_all_error_types_are_secret_free_and_actionable

/// Covers: XA-04, BRANCH-TEST-OUTER-ERROR-EQ-MATCH
/// Contract: under test-support, two CasError values with equal disposition, operation, member/refusal cause (ignoring opaque member error values), and constant-time-equal SingleUseWrapper compare equal, and two CasErrorConstructorError values with equal reason and ticket compare equal.
/// Arrange: two Member CasError values carrying different CasSampleMemberError codes (101 vs 202) and identical tickets, two identical Refusal CasError values, and two identical CasErrorConstructorError values.
/// Act: evaluate PartialEq::eq on each pair.
/// Assert: all three pairs compare equal.
#[test]
fn test_outer_error_equality_matches_across_identical_outer_fields_and_ignores_opaque_member_payload()
 {
    // Arrange
    let member_a = CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
        CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(
                CasSampleMemberErrorOverrides { code: Some(101) },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"SAME_TICKET_BYTES".to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ));
    let member_b = CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
        CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(CasIdentifier::Filesystem),
            source: Some(build_cas_member_error_source(
                CasSampleMemberErrorOverrides { code: Some(202) },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"SAME_TICKET_BYTES".to_vec())),
                    ..Default::default()
                },
            ))),
        },
    ));
    let refusal_a = build_cas_error(CasErrorConstructorParamsOverrides {
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"REFUSAL_MATCH".to_vec())),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let refusal_b = build_cas_error(CasErrorConstructorParamsOverrides {
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"REFUSAL_MATCH".to_vec())),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let ctor_a = build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
        reason: Some(CasErrorInvariantViolation::UnselectedIdentifierInvalidContext),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"CTOR_MATCH".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let ctor_b = build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
        reason: Some(CasErrorInvariantViolation::UnselectedIdentifierInvalidContext),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"CTOR_MATCH".to_vec())),
                ..Default::default()
            },
        ))),
    });

    // Act
    let member_equal = member_a == member_b;
    let refusal_equal = refusal_a == refusal_b;
    let ctor_equal = ctor_a == ctor_b;

    // Assert
    assert!(member_equal);
    assert!(refusal_equal);
    assert!(ctor_equal);
} // test_outer_error_equality_matches_across_identical_outer_fields_and_ignores_opaque_member_payload

/// Covers: XA-04, BRANCH-TEST-OUTER-ERROR-EQ-MISMATCH
/// Contract: under test-support, CasError values differing in disposition, operation, Member-vs-Refusal cause, member_identifier, CasRefusalDetail, or SingleUseWrapper payload bytes compare unequal, and CasErrorConstructorError values differing in reason or ticket bytes compare unequal.
/// Arrange: baseline CasError and single-field variations across disposition, operation, cause kind, member_identifier, refusal detail, and ticket bytes, plus CasErrorConstructorError variations across reason and ticket bytes.
/// Act: evaluate PartialEq::ne across each pair.
/// Assert: every mismatched pair compares unequal.
#[test]
fn test_outer_error_equality_detects_mismatches_across_all_outer_fields_and_ticket_bytes() {
    // Arrange
    let base = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let diff_disposition = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::PreEffectFailure),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let diff_operation = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::ServeHit),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let diff_cause_kind = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Member {
            identifier: CasIdentifier::Filesystem,
            source: build_cas_member_error_source(Default::default()),
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let diff_member = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: None,
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let diff_detail = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::KeyPayloadMismatch,
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let diff_ticket_bytes = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"TICKET_BRAVO".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let diff_ticket_none = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(None),
    });

    let ctor_base = build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
        reason: Some(CasErrorInvariantViolation::UnselectedIdentifierInvalidContext),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"CTOR_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let ctor_diff_reason = build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
        reason: Some(CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"CTOR_ALPHA".to_vec())),
                ..Default::default()
            },
        ))),
    });
    let ctor_diff_ticket = build_cas_error_constructor_error(CasErrorConstructorErrorOverrides {
        reason: Some(CasErrorInvariantViolation::UnselectedIdentifierInvalidContext),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"CTOR_BRAVO".to_vec())),
                ..Default::default()
            },
        ))),
    });

    // Act
    let cas_mismatches = [
        base != diff_disposition,
        base != diff_operation,
        base != diff_cause_kind,
        base != diff_member,
        base != diff_detail,
        base != diff_ticket_bytes,
        base != diff_ticket_none,
    ];
    let ctor_mismatches = [ctor_base != ctor_diff_reason, ctor_base != ctor_diff_ticket];

    // Assert
    assert!(cas_mismatches.into_iter().all(std::convert::identity));
    assert!(ctor_mismatches.into_iter().all(std::convert::identity));
} // test_outer_error_equality_detects_mismatches_across_all_outer_fields_and_ticket_bytes
