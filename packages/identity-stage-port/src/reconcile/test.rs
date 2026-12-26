//! Unit tests covering closed-set ordering, identifier spellings, and secret-free `Debug`/`Display`/`Error::source`/downcast diagnostics for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    ServiceDeduplicationForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
    SampleIdempotencyMemberError, SampleIdempotencyMemberErrorOverrides,
    build_sample_idempotency_member_error,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::acceptance::IdentityStageCompositionRefusal;
use crate::declaration::{
    IdentityStageIdentifier, IdentityStageOperationKind, IdentityStageOutputFormDescriptor,
};

use super::interface::{
    IdentityStageEscalationReason, IdentityStageReconcileDeps, IdentityStageReconcileEntryKind,
    IdentityStageReconcileError, IdentityStageReconcileErrorKind,
    IdentityStageReconcileFilterRefusal, IdentityStageReconcileMember,
    IdentityStageReconcileOutputMismatch, MAX_RECONCILE_BATCH_RECORDS, MIN_RECONCILE_BATCH_RECORDS,
};
use super::mock::{
    IdentityStageReconcileDepsOverrides, IdentityStageReconcileMemberOverrides,
    build_identity_stage_reconcile_deps, build_identity_stage_reconcile_member,
};
use super::test_harness::SentinelIdentityStagePort;

#[derive(Debug, PartialEq, Eq)]
struct UnrelatedError(u8);

impl Display for UnrelatedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "unrelated({})", self.0)
    }
}

impl Error for UnrelatedError {}

/// Covers: XA-03@v4, IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, LC-13@v3, X33@v3, BRANCH-RECONCILE-CLOSED-SET-ORDER@v2
/// Contract: `ALL` on every closed parameterless reconciliation enum is strictly ascending under `Ord` matching `BTreeSet` iteration, and parameterized closed enums compare deterministically by declared variant then field order.
/// Arrange: reversed slices of `IdentityStageReconcileEntryKind::ALL`, `IdentityStageEscalationReason::ALL`, and `IdentityStageReconcileErrorKind::ALL`, one value of every variant in declared order plus single-field variation pairs for `IdentityStageReconcileFilterRefusal` and `IdentityStageReconcileOutputMismatch`.
/// Act: check adjacent `Ord` pairs on `ALL`, collect reversed slices into `BTreeSet`s, and compare all parameterized enum variants and single-field pairs under `Ord`.
/// Assert: every `ALL` slice is strictly ascending, matches `BTreeSet` iteration verbatim, all 8 `IdentityStageReconcileFilterRefusal` variants and all 3 `IdentityStageReconcileOutputMismatch` variants are strictly ascending in declared order, and same-variant pairs differing in a single field order by that field.
#[test]
fn closed_reconcile_enums_preserve_strictly_ascending_all_and_deterministic_ord() {
    // Arrange
    let entry_rev: Vec<_> = IdentityStageReconcileEntryKind::ALL
        .into_iter()
        .rev()
        .collect();
    let reason_rev: Vec<_> = IdentityStageEscalationReason::ALL
        .into_iter()
        .rev()
        .collect();
    let error_rev: Vec<_> = IdentityStageReconcileErrorKind::ALL
        .into_iter()
        .rev()
        .collect();
    let filter_variants = [
        IdentityStageReconcileFilterRefusal::MemoryOnlyCustodyClassForbidden,
        IdentityStageReconcileFilterRefusal::PrincipalFormConflict {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            requested_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        IdentityStageReconcileFilterRefusal::Caip2NamespaceConflict {
            expected_namespace: Caip2ChainNamespace::Eip155,
            requested_namespace: Caip2ChainNamespace::ChainPq,
        },
        IdentityStageReconcileFilterRefusal::KeyRotationNamespaceUnsupported {
            requested_namespace: Caip2ChainNamespace::Eip155,
        },
        IdentityStageReconcileFilterRefusal::ReplayKeyingModeConflict {
            expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
            requested_mode: ReplayKeyingModeIdentifier::RotationCounter,
        },
        IdentityStageReconcileFilterRefusal::DeduplicationFormConflict {
            expected_form: ServiceDeduplicationForm::ChainIntentNonce {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            requested_form: ServiceDeduplicationForm::HostScopedLabel,
        },
        IdentityStageReconcileFilterRefusal::NonMlDsa87RotationSignerScheme {
            requested_scheme: SignatureSchemeId::Ed25519,
        },
        IdentityStageReconcileFilterRefusal::InvalidRotationPqCommitmentForm {
            requested_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
    ];
    let filter_same_variant_field_low =
        IdentityStageReconcileFilterRefusal::PrincipalFormConflict {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            requested_form: PrincipalIdFormDescriptor::EvmBytes20,
        };
    let filter_same_variant_field_mid =
        IdentityStageReconcileFilterRefusal::PrincipalFormConflict {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            requested_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        };
    let filter_same_variant_field_high =
        IdentityStageReconcileFilterRefusal::PrincipalFormConflict {
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            requested_form: PrincipalIdFormDescriptor::EvmBytes20,
        };
    let mismatch_variants = [
        IdentityStageReconcileOutputMismatch::DescriptorOperation {
            expected_output_form: IdentityStageOutputFormDescriptor::BoundIdentity,
            actual_output_form: IdentityStageOutputFormDescriptor::RevokedDevice,
        },
        IdentityStageReconcileOutputMismatch::BundleOperation {
            expected_operation: IdentityStageOperationKind::BindIdentity,
            actual_bundle_operation: IdentityStageOperationKind::RevokeDevice,
            expected_output_form: IdentityStageOutputFormDescriptor::BoundIdentity,
            actual_bundle_output_form: IdentityStageOutputFormDescriptor::RevokedDevice,
        },
        IdentityStageReconcileOutputMismatch::PrincipalForm {
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
    ];
    let mismatch_same_variant_field_low = IdentityStageReconcileOutputMismatch::PrincipalForm {
        expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let mismatch_same_variant_field_mid = IdentityStageReconcileOutputMismatch::PrincipalForm {
        expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let mismatch_same_variant_field_high = IdentityStageReconcileOutputMismatch::PrincipalForm {
        expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };

    // Act
    let entry_sorted: Vec<_> = entry_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reason_sorted: Vec<_> = reason_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let error_sorted: Vec<_> = error_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(
        IdentityStageReconcileEntryKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        IdentityStageEscalationReason::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        IdentityStageReconcileErrorKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(entry_sorted, IdentityStageReconcileEntryKind::ALL);
    assert_eq!(reason_sorted, IdentityStageEscalationReason::ALL);
    assert_eq!(error_sorted, IdentityStageReconcileErrorKind::ALL);
    assert!(filter_variants.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(filter_same_variant_field_low < filter_same_variant_field_mid);
    assert!(filter_same_variant_field_mid < filter_same_variant_field_high);
    assert!(mismatch_variants.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(mismatch_same_variant_field_low < mismatch_same_variant_field_mid);
    assert!(mismatch_same_variant_field_mid < mismatch_same_variant_field_high);
} // closed_reconcile_enums_preserve_strictly_ascending_all_and_deterministic_ord

/// Covers: XA-03@v4, BRANCH-RECONCILE-IDENTIFIER-SPELLING@v2
/// Contract: `name(self)` on `IdentityStageReconcileEntryKind`, `IdentityStageEscalationReason`, and `IdentityStageReconcileErrorKind` maps every variant to a distinct canonical lowercase snake-case `&'static str`.
/// Arrange: `ALL` arrays of all three parameterless closed reconciliation enums.
/// Act: map each variant via `name(self)` and collect into `BTreeSet`s.
/// Assert: every spelling is non-empty lowercase ASCII snake-case, unique within its enum, and matches the declared canonical names.
#[test]
fn closed_reconcile_enums_expose_distinct_canonical_snake_case_names() {
    // Arrange
    let entry_names: Vec<&str> = IdentityStageReconcileEntryKind::ALL
        .into_iter()
        .map(IdentityStageReconcileEntryKind::name)
        .collect();
    let reason_names: Vec<&str> = IdentityStageEscalationReason::ALL
        .into_iter()
        .map(IdentityStageEscalationReason::name)
        .collect();
    let error_names: Vec<&str> = IdentityStageReconcileErrorKind::ALL
        .into_iter()
        .map(IdentityStageReconcileErrorKind::name)
        .collect();

    // Act
    let is_snake_case = |s: &&str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };

    // Assert
    assert_eq!(
        entry_names,
        vec![
            "settled_output",
            "settled_observed_failure",
            "settled_already_claimed",
            "deferred_live_lease_conflict",
            "deferred_pre_effect_retry",
            "escalation_required",
        ]
    );
    assert_eq!(
        reason_names,
        vec![
            "unexpected_saga_run_record",
            "invalid_stage_key_scope",
            "memory_only_custody_violation",
            "deduplication_metadata_mismatch",
            "pq_rotation_authority_violation",
            "output_conformance_mismatch",
            "stage_value_refusal",
            "settled_post_effect_member_failure",
            "ambiguous_in_flight_member_failure",
        ]
    );
    assert_eq!(
        error_names,
        vec![
            "unselected_identity_stage_member",
            "member_declaration_identifier_mismatch",
            "stage_composition_refused",
            "operation_not_irreversible",
            "invalid_scan_batch_limit",
            "invalid_record_filter",
            "resume_cursor_scope_invalid",
            "execution_timestamp_zero",
            "store_list_failed",
            "unexpected_store_output_variant",
            "store_output_table_mismatch",
            "store_batch_limit_exceeded",
            "non_ascending_lapsed_record_order",
        ]
    );
    assert!(entry_names.iter().all(is_snake_case));
    assert!(reason_names.iter().all(is_snake_case));
    assert!(error_names.iter().all(is_snake_case));
    assert_eq!(
        entry_names.iter().copied().collect::<BTreeSet<_>>().len(),
        entry_names.len()
    );
    assert_eq!(
        reason_names.iter().copied().collect::<BTreeSet<_>>().len(),
        reason_names.len()
    );
    assert_eq!(
        error_names.iter().copied().collect::<BTreeSet<_>>().len(),
        error_names.len()
    );
} // closed_reconcile_enums_expose_distinct_canonical_snake_case_names

/// Covers: XA-03@v4, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-DEPS-DEBUG-SECRET-FREE
/// Contract: `Debug` on `IdentityStageReconcileMember` and `IdentityStageReconcileDeps` formats declaration metadata, `idempotency_store` metadata, and sorted `IdentityStageIdentifier::name()` keys without inspecting port internals or leaking secret bytes.
/// Arrange: a non-`Debug` `SentinelIdentityStagePort` holding a private sentinel string wired into `IdentityStageReconcileMember` and `IdentityStageReconcileDeps`.
/// Act: format both `member` and `deps` via `std::fmt::Debug`.
/// Assert: both formatted strings include struct names and closed metadata (`AccountLifecycle` / `"account_lifecycle"`) while strictly omitting the private sentinel string.
#[test]
fn reconcile_member_and_deps_debug_render_metadata_without_port_internals() {
    // Arrange
    let sentinel = "PRIVATE_PORT_SECRET_SENTINEL_91D3";
    let port = Arc::new(SentinelIdentityStagePort {
        private_sentinel: sentinel,
    });
    let member: IdentityStageReconcileMember = build_identity_stage_reconcile_member(
        port,
        IdentityStageReconcileMemberOverrides::default(),
    );
    let mut members = BTreeMap::new();
    members.insert(IdentityStageIdentifier::AccountLifecycle, member.clone());
    let deps: IdentityStageReconcileDeps =
        build_identity_stage_reconcile_deps(IdentityStageReconcileDepsOverrides {
            identity_stage_members: Some(members),
            ..Default::default()
        });

    // Act
    let member_debug = format!("{member:?}");
    let deps_debug = format!("{deps:?}");

    // Assert
    assert!(member_debug.contains("IdentityStageReconcileMember"));
    assert!(member_debug.contains("AccountLifecycle"));
    assert!(!member_debug.contains(sentinel));
    assert!(deps_debug.contains("IdentityStageReconcileDeps"));
    assert!(deps_debug.contains("idempotency_store"));
    assert!(deps_debug.contains("account_lifecycle"));
    assert!(!deps_debug.contains(sentinel));
} // reconcile_member_and_deps_debug_render_metadata_without_port_internals

/// Covers: XA-03@v4, IW-04@v3, BRANCH-RECONCILE-ERROR-KIND-DISPLAY-AND-SOURCE
/// Contract: every `IdentityStageReconcileError` variant maps bijectively via `kind()`, formats secret-free `Display`, returns `Some` from `Error::source` only on `StageCompositionRefused` and `StoreListFailed`, and recovers opaque store member sources via `downcast_store_member_source_ref`.
/// Arrange: all 13 `IdentityStageReconcileError` variants including `StoreListFailed` wrapping a `SampleIdempotencyMemberError` carrying a sentinel message.
/// Act: inspect `kind()`, `Display`, `Debug`, `Error::source()`, and `downcast_store_member_source_ref` on every variant.
/// Assert: all 13 variants cover `IdentityStageReconcileErrorKind::ALL` one-to-one; `Display` and `Debug` omit the opaque store member error text; `source()` is `Some` exclusively on `StageCompositionRefused` and `StoreListFailed`; and `downcast_store_member_source_ref` recovers the exact `SampleIdempotencyMemberError` while returning `None` for unrelated types and all other variants.
#[test]
fn reconcile_error_kind_display_source_and_store_downcast_cover_all_variants() {
    // Arrange
    let sample_store_member_err =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
            code: Some(777),
            detail: Some("OPAQUE_STORE_SECRET_TEXT_44A2".to_owned()),
        });
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(sample_store_member_err.clone()),
        unconsumed_single_use_slots: Vec::new(),
    });
    let key_a = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let key_b = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        issued_at_unix_millis: Some(1_700_000_000_100),
        ..Default::default()
    });
    let variants: Vec<(IdentityStageReconcileError, IdentityStageReconcileErrorKind)> = vec![
        (
            IdentityStageReconcileError::UnselectedIdentityStageMember {
                identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            IdentityStageReconcileErrorKind::UnselectedIdentityStageMember,
        ),
        (
            IdentityStageReconcileError::MemberDeclarationIdentifierMismatch {
                expected_identifier: IdentityStageIdentifier::AccountLifecycle,
                declaration_identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            IdentityStageReconcileErrorKind::MemberDeclarationIdentifierMismatch,
        ),
        (
            IdentityStageReconcileError::StageCompositionRefused(Box::new(
                IdentityStageCompositionRefusal::OperationNotAccepted {
                    operation: IdentityStageOperationKind::BindIdentity,
                },
            )),
            IdentityStageReconcileErrorKind::StageCompositionRefused,
        ),
        (
            IdentityStageReconcileError::OperationNotIrreversible {
                operation: IdentityStageOperationKind::CoordinateQ17gPairing,
            },
            IdentityStageReconcileErrorKind::OperationNotIrreversible,
        ),
        (
            IdentityStageReconcileError::InvalidScanBatchLimit {
                requested_records: 0,
                min_records: MIN_RECONCILE_BATCH_RECORDS,
                max_records: MAX_RECONCILE_BATCH_RECORDS,
            },
            IdentityStageReconcileErrorKind::InvalidScanBatchLimit,
        ),
        (
            IdentityStageReconcileError::InvalidRecordFilter(
                IdentityStageReconcileFilterRefusal::Caip2NamespaceConflict {
                    expected_namespace: Caip2ChainNamespace::Eip155,
                    requested_namespace: Caip2ChainNamespace::ChainPq,
                },
            ),
            IdentityStageReconcileErrorKind::InvalidRecordFilter,
        ),
        (
            IdentityStageReconcileError::ResumeCursorScopeInvalid {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            IdentityStageReconcileErrorKind::ResumeCursorScopeInvalid,
        ),
        (
            IdentityStageReconcileError::ExecutionTimestampZero,
            IdentityStageReconcileErrorKind::ExecutionTimestampZero,
        ),
        (
            IdentityStageReconcileError::StoreListFailed(Box::new(store_err)),
            IdentityStageReconcileErrorKind::StoreListFailed,
        ),
        (
            IdentityStageReconcileError::UnexpectedStoreOutputVariant {
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            },
            IdentityStageReconcileErrorKind::UnexpectedStoreOutputVariant,
        ),
        (
            IdentityStageReconcileError::StoreOutputTableMismatch {
                actual_table: IdempotencyRecordTableKind::SagaRuns,
            },
            IdentityStageReconcileErrorKind::StoreOutputTableMismatch,
        ),
        (
            IdentityStageReconcileError::StoreBatchLimitExceeded {
                actual_count: 10,
                max_records: 5,
            },
            IdentityStageReconcileErrorKind::StoreBatchLimitExceeded,
        ),
        (
            IdentityStageReconcileError::NonAscendingLapsedRecordOrder {
                previous_key: Box::new(key_b),
                offending_key: Box::new(key_a),
            },
            IdentityStageReconcileErrorKind::NonAscendingLapsedRecordOrder,
        ),
    ];

    // Act & Assert
    let mut seen_kinds = Vec::new();
    for (err, expected_kind) in &variants {
        assert_eq!(err.kind(), *expected_kind);
        seen_kinds.push(err.kind());
        let displayed = err.to_string();
        let debugged = format!("{err:?}");
        assert!(displayed.contains(expected_kind.name()));
        assert!(!displayed.contains("OPAQUE_STORE_SECRET_TEXT_44A2"));
        assert!(!debugged.contains("OPAQUE_STORE_SECRET_TEXT_44A2"));
        match expected_kind {
            IdentityStageReconcileErrorKind::StageCompositionRefused => {
                assert!(err.source().is_some());
                assert!(
                    err.downcast_store_member_source_ref::<SampleIdempotencyMemberError>()
                        .is_none()
                );
            }
            IdentityStageReconcileErrorKind::StoreListFailed => {
                assert!(err.source().is_some());
                assert_eq!(
                    err.downcast_store_member_source_ref::<SampleIdempotencyMemberError>(),
                    Some(&sample_store_member_err)
                );
                assert!(
                    err.downcast_store_member_source_ref::<UnrelatedError>()
                        .is_none()
                );
            }
            IdentityStageReconcileErrorKind::UnselectedIdentityStageMember
            | IdentityStageReconcileErrorKind::MemberDeclarationIdentifierMismatch
            | IdentityStageReconcileErrorKind::OperationNotIrreversible
            | IdentityStageReconcileErrorKind::InvalidScanBatchLimit
            | IdentityStageReconcileErrorKind::InvalidRecordFilter
            | IdentityStageReconcileErrorKind::ResumeCursorScopeInvalid
            | IdentityStageReconcileErrorKind::ExecutionTimestampZero
            | IdentityStageReconcileErrorKind::UnexpectedStoreOutputVariant
            | IdentityStageReconcileErrorKind::StoreOutputTableMismatch
            | IdentityStageReconcileErrorKind::StoreBatchLimitExceeded
            | IdentityStageReconcileErrorKind::NonAscendingLapsedRecordOrder => {
                assert!(err.source().is_none());
                assert!(
                    err.downcast_store_member_source_ref::<SampleIdempotencyMemberError>()
                        .is_none()
                );
            }
        }
    }
    assert_eq!(seen_kinds, IdentityStageReconcileErrorKind::ALL);
} // reconcile_error_kind_display_source_and_store_downcast_cover_all_variants
