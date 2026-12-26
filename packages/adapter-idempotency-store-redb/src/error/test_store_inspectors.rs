//! Unit tests proving `RedbIdempotencyStoreError` inspectors, telemetry views, and `Error::source` delegation for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use at_rest_cipher_port::error::{
    AtRestCipherDisposition, AtRestCipherError, AtRestCipherErrorConstructorParamsOverrides,
    build_at_rest_cipher_error,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, SingleUseCustodySlotOverrides, build_single_use_custody_slot,
};
use idempotency_store_port::error::{IdempotencyStoreDisposition, RecoveredSingleUseSlotSummary};

use crate::declaration::{RedbDeclarationError, RedbInnerFamilyKind};

use super::interface::{
    RedbErrorCauseKind, RedbErrorInstrumentationView, RedbIdempotencyStoreCause,
    RedbIdempotencyStoreError,
};
use super::mock::{
    RedbIdempotencyStoreCauseOverrides, RedbIdempotencyStoreErrorOverrides,
    RedbOperationErrorContextOverrides, build_redb_error_instrumentation_view,
    build_redb_idempotency_store_cause, build_redb_idempotency_store_error,
    build_redb_operation_error_context,
};

/// Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-INSPECTORS-AND-INNER-ERRORS, BRANCH-ERROR-SLOT-SUMMARIES-AND-INSTRUMENTATION, BRANCH-ERROR-SOURCE-DELEGATE-AND-NONE
/// Contract: all RedbIdempotencyStoreError inspectors, unconsumed_slot_summaries, instrumentation_view, and Error::source project exact closed identifiers, inner dispositions, duplicate encounter-ordered slot summaries, and delegated sources across all nine cause kinds.
/// Arrange: errors covering all nine RedbErrorCauseKind variants, including Clock/Filesystem/AtRestCipher inner dispositions and repeated (slot_index, slot_form) pre-custody slots.
/// Act: inspect every non-consuming accessor, unconsumed_slot_summaries(), instrumentation_view(), and std::error::Error::source().
/// Assert: member_identifier is always Redb, only matching cause accessors return Some, instrumentation_view matches exact independent expected fields and duplicate slot summaries, and Error::source returns None only for Storage while downcasting to the exact expected inner error on all other eight arms.
#[test]
fn inspectors_instrumentation_view_and_error_source_match_all_cause_arms() {
    // Arrange
    let clock_err = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        ..Default::default()
    });
    let fs_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
        ..Default::default()
    });
    let cipher_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        ..Default::default()
    });
    let expected_default_clock = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let expected_default_fs = build_filesystem_error(FilesystemErrorOverrides::default());
    let expected_default_cipher =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default());

    let duplicate_slot_a = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(3),
        ..Default::default()
    });
    let duplicate_slot_b = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(3),
        ..Default::default()
    });
    let expected_summary =
        RecoveredSingleUseSlotSummary::from_slot_form(3, duplicate_slot_a.slot_form());

    let clock_member = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        operation_context: Some(build_redb_operation_error_context(
            RedbOperationErrorContextOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                ..Default::default()
            },
        )),
        cause: Some(RedbIdempotencyStoreCause::Clock(Box::new(clock_err))),
        unconsumed_single_use_slots: Some(vec![duplicate_slot_a, duplicate_slot_b]),
    });
    let fs_member = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
        cause: Some(RedbIdempotencyStoreCause::Filesystem(Box::new(fs_err))),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let cipher_member = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        cause: Some(RedbIdempotencyStoreCause::AtRestCipher(Box::new(
            cipher_err,
        ))),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let all_cause_members: Vec<(RedbErrorCauseKind, RedbIdempotencyStoreError)> =
        RedbErrorCauseKind::ALL
            .into_iter()
            .map(|kind| {
                (
                    kind,
                    build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
                        cause: Some(build_redb_idempotency_store_cause(
                            RedbIdempotencyStoreCauseOverrides {
                                cause: None,
                                cause_kind: Some(kind),
                            },
                        )),
                        ..Default::default()
                    }),
                )
            })
            .collect();

    // Act
    let clock_summaries = clock_member.unconsumed_slot_summaries();
    let clock_view = clock_member.instrumentation_view();
    let fs_view = fs_member.instrumentation_view();
    let cipher_view = cipher_member.instrumentation_view();
    let default_view = build_redb_error_instrumentation_view(Default::default());

    // Assert
    assert_eq!(
        clock_member.member_identifier(),
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(
        clock_member.operation_kind(),
        IdempotencyStoreOperationKind::AcquireStageLease
    );
    assert_eq!(
        clock_member.operation_context().operation_kind(),
        IdempotencyStoreOperationKind::AcquireStageLease
    );
    assert_eq!(clock_member.cause().kind(), RedbErrorCauseKind::Clock);
    assert_eq!(clock_member.cause_kind(), RedbErrorCauseKind::Clock);
    assert_eq!(
        clock_member.inner_family_kind(),
        Some(RedbInnerFamilyKind::Clock)
    );
    assert_eq!(clock_summaries, vec![expected_summary, expected_summary]);
    assert_eq!(
        clock_view,
        RedbErrorInstrumentationView {
            member_identifier: IdempotencyStoreIdentifier::Redb,
            disposition: IdempotencyStoreDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            cause_kind: RedbErrorCauseKind::Clock,
            inner_family_kind: Some(RedbInnerFamilyKind::Clock),
            storage_failure_kind: None,
            inner_clock_disposition: Some(ClockDisposition::PreEffectFailure),
            inner_filesystem_disposition: None,
            inner_at_rest_disposition: None,
            unconsumed_slots: vec![expected_summary, expected_summary],
        }
    );
    assert_eq!(
        fs_view.inner_filesystem_disposition,
        Some(FilesystemDisposition::AmbiguousInFlightFailure)
    );
    assert_eq!(
        cipher_view.inner_at_rest_disposition,
        Some(AtRestCipherDisposition::ValueRefusal)
    );
    assert_eq!(
        default_view.member_identifier,
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(default_view.cause_kind, RedbErrorCauseKind::Storage);

    for (kind, member) in all_cause_members {
        assert_eq!(member.cause_kind(), kind);
        assert_eq!(
            member.storage_failure().is_some(),
            kind == RedbErrorCauseKind::Storage
        );
        assert_eq!(
            member.clock_error().is_some(),
            kind == RedbErrorCauseKind::Clock
        );
        assert_eq!(
            member.filesystem_error().is_some(),
            kind == RedbErrorCauseKind::Filesystem
        );
        assert_eq!(
            member.at_rest_cipher_error().is_some(),
            kind == RedbErrorCauseKind::AtRestCipher
        );
        assert_eq!(
            member.declaration_error().is_some(),
            kind == RedbErrorCauseKind::Declaration
        );
        assert_eq!(
            member.port_declaration_error().is_some(),
            kind == RedbErrorCauseKind::PortDeclaration
        );
        assert_eq!(
            member.primitive_error().is_some(),
            kind == RedbErrorCauseKind::Primitive
        );
        assert_eq!(
            member.single_use_wrapper_error().is_some(),
            kind == RedbErrorCauseKind::SingleUseWrapper
        );
        assert_eq!(
            member.secret_wrapper_error().is_some(),
            kind == RedbErrorCauseKind::SecretWrapper
        );

        match kind {
            RedbErrorCauseKind::Storage => assert!(member.source().is_none()),
            RedbErrorCauseKind::Clock => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<ClockError>()),
                Some(&expected_default_clock)
            ),
            RedbErrorCauseKind::Filesystem => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<FilesystemError>()),
                Some(&expected_default_fs)
            ),
            RedbErrorCauseKind::AtRestCipher => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<AtRestCipherError>()),
                Some(&expected_default_cipher)
            ),
            RedbErrorCauseKind::Declaration => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<RedbDeclarationError>()),
                Some(&RedbDeclarationError::NamespaceNarrowingMismatch)
            ),
            RedbErrorCauseKind::PortDeclaration => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<IdempotencyStoreDeclarationError>()),
                Some(&IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)
            ),
            RedbErrorCauseKind::Primitive => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<IdempotencyPrimitiveError>())
                    .copied(),
                Some(IdempotencyPrimitiveError::ZeroFencingToken)
            ),
            RedbErrorCauseKind::SingleUseWrapper => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<SingleUseWrapperError>())
                    .copied(),
                Some(SingleUseWrapperError::ZeroDeclaredByteLength)
            ),
            RedbErrorCauseKind::SecretWrapper => assert_eq!(
                member
                    .source()
                    .and_then(|src| src.downcast_ref::<SecretWrapperError>())
                    .copied(),
                Some(SecretWrapperError::ZeroDeclaredByteLength)
            ),
        }
    }
} // inspectors_instrumentation_view_and_error_source_match_all_cause_arms
