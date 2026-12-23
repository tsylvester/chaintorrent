//! [`RedbIdempotencyStoreDeclaration`] validation, accessors, monotonic holder-scope authority narrowing, and custody storage policy classification for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, MAX_LEASE_DURATION_MILLIS,
    MAX_RETENTION_DURATION_MILLIS, MAX_SCAN_BATCH_RECORDS, MIN_LEASE_DURATION_MILLIS,
    MIN_RETENTION_DURATION_MILLIS, SingleUseCustodySlotForm,
};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettings,
};

use super::interface::{
    REDB_MAX_FINGERPRINT_SLOTS, REDB_MAX_SAGA_COMPENSABLE_STAGES,
    REDB_MAX_SINGLE_USE_CUSTODY_SLOTS, RedbCrashRepetitionBehavior, RedbCustodySlotAdmissionReturn,
    RedbCustodyStoragePolicy, RedbDeclarationError, RedbDeclarationScopeKind, RedbFinalityMode,
    RedbIdempotencyStoreDeclaration, RedbIdempotencyStoreDeclarationConstructorParams,
    RedbIdempotencyStoreDeclarationReturn, RedbInnerFamilySelections,
    RedbScopedInnerSelectionsParams,
};

impl RedbIdempotencyStoreDeclaration {
    /// Validates member identity, retained record versions, fixed ceilings, finality posture, deadline alignment, and static-versus-holder scope invariants.
    pub fn try_new(
        params: RedbIdempotencyStoreDeclarationConstructorParams,
    ) -> RedbIdempotencyStoreDeclarationReturn {
        if params.member_declaration.identifier() != IdempotencyStoreIdentifier::Redb {
            return Err(RedbDeclarationError::UnexpectedMemberIdentifier {
                actual_identifier: params.member_declaration.identifier(),
            });
        }
        if params.member_declaration.supported_record_versions()
            != &BTreeSet::from(SettlementOutcomeRecordVersion::ALL)
        {
            return Err(RedbDeclarationError::UnsupportedRecordVersionSet);
        }
        if params.member_declaration.max_fingerprint_slots() != REDB_MAX_FINGERPRINT_SLOTS
            || params.member_declaration.max_single_use_custody_slots()
                != REDB_MAX_SINGLE_USE_CUSTODY_SLOTS
            || params.member_declaration.max_saga_compensable_stages()
                != REDB_MAX_SAGA_COMPENSABLE_STAGES
        {
            return Err(RedbDeclarationError::MemberSlotOrStageCeilingMismatch);
        }
        if !params.member_declaration.can_raise_post_admission_failure() {
            return Err(RedbDeclarationError::PostAdmissionFailureFlagRequired);
        }
        if !params.performs_irreversible_side_effect {
            return Err(RedbDeclarationError::IrreversibleEffectFlagRequired);
        }
        if params.can_refuse_after_irreversible_effect {
            return Err(RedbDeclarationError::PostEffectRefusalForbidden);
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(RedbDeclarationError::CallDeadlineOutOfBounds {
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
                actual_millis: params.call_deadline_millis,
            });
        }
        let filesystem_deadline_millis = params
            .inner_selections
            .filesystem()
            .call_deadline_ceiling_millis();
        if params.call_deadline_millis != filesystem_deadline_millis {
            return Err(RedbDeclarationError::InnerDeadlineMismatch {
                declaration_deadline_millis: params.call_deadline_millis,
                filesystem_deadline_millis,
            });
        }

        match params.scope_kind {
            RedbDeclarationScopeKind::StaticFullCapability => {
                if params.holder_plan_params.is_some() {
                    return Err(RedbDeclarationError::ScopePlanParamsMismatch {
                        scope_kind: RedbDeclarationScopeKind::StaticFullCapability,
                    });
                }
                let lease_bounds = params.member_declaration.lease_duration_bounds();
                let retention_bounds = params.member_declaration.retention_bounds();
                let full_tables = BTreeSet::from(IdempotencyRecordTableKind::ALL);
                let full_operations = BTreeSet::from(IdempotencyStoreOperationKind::ALL);
                if params.member_declaration.supported_tables() != &full_tables
                    || params.member_declaration.supported_operations() != &full_operations
                    || lease_bounds.min_millis() != MIN_LEASE_DURATION_MILLIS
                    || lease_bounds.max_millis() != MAX_LEASE_DURATION_MILLIS
                    || retention_bounds.min_millis() != MIN_RETENTION_DURATION_MILLIS
                    || retention_bounds.max_millis() != MAX_RETENTION_DURATION_MILLIS
                    || params.member_declaration.max_scan_batch_records() != MAX_SCAN_BATCH_RECORDS
                    || params.call_deadline_millis != MAX_CALL_DEADLINE_MILLIS
                {
                    return Err(RedbDeclarationError::StaticCapabilitySetNarrowed);
                }
            }
            RedbDeclarationScopeKind::HolderScoped => {
                let Some(ref plan_params) = params.holder_plan_params else {
                    return Err(RedbDeclarationError::ScopePlanParamsMismatch {
                        scope_kind: RedbDeclarationScopeKind::HolderScoped,
                    });
                };
                if params.member_declaration.supported_tables() != plan_params.admitted_tables()
                    || params.member_declaration.supported_operations()
                        != plan_params.admitted_operations()
                {
                    return Err(RedbDeclarationError::HolderCapabilitySetMismatch);
                }
                let _validated_policy = plan_params.timing_policy().validate_against_bounds(
                    params.member_declaration.lease_duration_bounds(),
                    params.member_declaration.retention_bounds(),
                )?;
            }
        }

        Ok(Self {
            scope_kind: params.scope_kind,
            member_declaration: params.member_declaration,
            holder_plan_params: params.holder_plan_params,
            call_deadline_millis: params.call_deadline_millis,
            inner_selections: params.inner_selections,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            finality_mode: params.finality_mode,
            crash_repetition_behavior: params.crash_repetition_behavior,
            can_refuse_after_irreversible_effect: params.can_refuse_after_irreversible_effect,
        })
    }

    /// Returns whether this declaration is unnarrowed static full capability or holder-scoped.
    #[must_use]
    pub const fn scope_kind(&self) -> RedbDeclarationScopeKind {
        self.scope_kind
    }

    /// Returns the adapter's member identifier ([`IdempotencyStoreIdentifier::Redb`]).
    #[must_use]
    pub const fn member_identifier(&self) -> IdempotencyStoreIdentifier {
        self.member_declaration.identifier()
    }

    /// Borrows the validated upstream [`IdempotencyStoreDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &IdempotencyStoreDeclaration {
        &self.member_declaration
    }

    /// Borrows the optional holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn holder_plan_params(&self) -> Option<&IdempotencyStorePlanParams> {
        self.holder_plan_params.as_ref()
    }

    /// Returns the operational call deadline ceiling in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Borrows the aggregate fixed inner family selections.
    #[must_use]
    pub const fn inner_selections(&self) -> &RedbInnerFamilySelections {
        &self.inner_selections
    }

    /// Reports whether this adapter performs irreversible durable store mutations (always `true`).
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Returns the adapter's declared [`RedbFinalityMode`] (`Resumable`).
    #[must_use]
    pub const fn finality_mode(&self) -> RedbFinalityMode {
        self.finality_mode
    }

    /// Returns the adapter's declared [`RedbCrashRepetitionBehavior`].
    #[must_use]
    pub const fn crash_repetition_behavior(&self) -> RedbCrashRepetitionBehavior {
        self.crash_repetition_behavior
    }

    /// Reports whether the adapter can raise post-admission runtime failures (always `true`).
    #[must_use]
    pub const fn can_raise_post_admission_failure(&self) -> bool {
        self.member_declaration.can_raise_post_admission_failure()
    }

    /// Reports whether the adapter can refuse after committing an irreversible effect (always `false`).
    #[must_use]
    pub const fn can_refuse_after_irreversible_effect(&self) -> bool {
        self.can_refuse_after_irreversible_effect
    }

    /// Reports whether the adapter enforces mandatory at-rest encryption on secret custody slots (`CR-07`, always `true`).
    #[must_use]
    pub const fn enforces_at_rest_secret_encryption(&self) -> bool {
        self.member_declaration.enforces_at_rest_secret_encryption()
    }

    /// Monotonically narrows this declaration to `settings`, refusing namespace reassignment or any widening of tables, operations, lease/retention bounds, scan batch ceiling, or call deadline.
    pub fn narrow_for_holder_settings(
        &self,
        settings: &RedbIdempotencyStoreSettings,
    ) -> RedbIdempotencyStoreDeclarationReturn {
        let requested_plan = settings.plan_params();
        if let Some(existing_plan) = &self.holder_plan_params
            && requested_plan.namespace() != existing_plan.namespace()
        {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                scope_kind = RedbDeclarationScopeKind::HolderScoped.name(),
                "holder-scoped redb declaration namespace narrowing mismatch refused"
            );
            return Err(RedbDeclarationError::NamespaceNarrowingMismatch);
        }

        for table in requested_plan.admitted_tables() {
            if !self.member_declaration.supported_tables().contains(table) {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    disallowed_table = table.name(),
                    "redb declaration table scope widening refused"
                );
                return Err(RedbDeclarationError::TableScopeWideningRefused {
                    disallowed_table: *table,
                });
            }
        }

        for operation in requested_plan.admitted_operations() {
            if !self
                .member_declaration
                .supported_operations()
                .contains(operation)
            {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    disallowed_operation = operation.name(),
                    "redb declaration operation scope widening refused"
                );
                return Err(RedbDeclarationError::OperationScopeWideningRefused {
                    disallowed_operation: *operation,
                });
            }
        }

        let parent_lease = self.member_declaration.lease_duration_bounds();
        let requested_lease = settings.lease_duration_bounds();
        if requested_lease.min_millis() < parent_lease.min_millis()
            || requested_lease.max_millis() > parent_lease.max_millis()
        {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                scope_kind = self.scope_kind.name(),
                parent_min_millis = parent_lease.min_millis(),
                parent_max_millis = parent_lease.max_millis(),
                requested_min_millis = requested_lease.min_millis(),
                requested_max_millis = requested_lease.max_millis(),
                "redb declaration lease duration bounds widening refused"
            );
            return Err(RedbDeclarationError::LeaseBoundsWideningRefused {
                parent_min_millis: parent_lease.min_millis(),
                parent_max_millis: parent_lease.max_millis(),
                requested_min_millis: requested_lease.min_millis(),
                requested_max_millis: requested_lease.max_millis(),
            });
        }

        let parent_retention = self.member_declaration.retention_bounds();
        let requested_retention = settings.retention_bounds();
        if requested_retention.min_millis() < parent_retention.min_millis()
            || requested_retention.max_millis() > parent_retention.max_millis()
        {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                scope_kind = self.scope_kind.name(),
                parent_min_millis = parent_retention.min_millis(),
                parent_max_millis = parent_retention.max_millis(),
                requested_min_millis = requested_retention.min_millis(),
                requested_max_millis = requested_retention.max_millis(),
                "redb declaration retention duration bounds widening refused"
            );
            return Err(RedbDeclarationError::RetentionBoundsWideningRefused {
                parent_min_millis: parent_retention.min_millis(),
                parent_max_millis: parent_retention.max_millis(),
                requested_min_millis: requested_retention.min_millis(),
                requested_max_millis: requested_retention.max_millis(),
            });
        }

        let parent_scan = self.member_declaration.max_scan_batch_records();
        let requested_scan = settings.max_scan_batch_records();
        if requested_scan > parent_scan {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                scope_kind = self.scope_kind.name(),
                parent_max_records = parent_scan,
                requested_max_records = requested_scan,
                "redb declaration scan batch ceiling widening refused"
            );
            return Err(RedbDeclarationError::ScanBatchWideningRefused {
                parent_max_records: parent_scan,
                requested_max_records: requested_scan,
            });
        }

        let requested_deadline = settings.call_deadline_millis();
        if requested_deadline > self.call_deadline_millis {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                scope_kind = self.scope_kind.name(),
                parent_deadline_millis = self.call_deadline_millis,
                requested_deadline_millis = requested_deadline,
                "redb declaration call deadline widening refused"
            );
            return Err(RedbDeclarationError::CallDeadlineWideningRefused {
                parent_deadline_millis: self.call_deadline_millis,
                requested_deadline_millis: requested_deadline,
            });
        }

        let narrowed_member =
            IdempotencyStoreDeclaration::try_new(IdempotencyStoreDeclarationConstructorParams {
                identifier: IdempotencyStoreIdentifier::Redb,
                supported_tables: requested_plan.admitted_tables().clone(),
                supported_operations: requested_plan.admitted_operations().clone(),
                supported_record_versions: self
                    .member_declaration
                    .supported_record_versions()
                    .clone(),
                lease_duration_bounds: requested_lease,
                retention_bounds: requested_retention,
                max_fingerprint_slots: REDB_MAX_FINGERPRINT_SLOTS,
                max_single_use_custody_slots: REDB_MAX_SINGLE_USE_CUSTODY_SLOTS,
                max_saga_compensable_stages: REDB_MAX_SAGA_COMPENSABLE_STAGES,
                max_scan_batch_records: requested_scan,
                enforces_at_rest_secret_encryption: true,
                can_raise_post_admission_failure: true,
            })?;
        let narrowed_inner =
            RedbInnerFamilySelections::from_settings(RedbScopedInnerSelectionsParams { settings });

        Ok(Self {
            scope_kind: RedbDeclarationScopeKind::HolderScoped,
            member_declaration: narrowed_member,
            holder_plan_params: Some(requested_plan.clone()),
            call_deadline_millis: requested_deadline,
            inner_selections: narrowed_inner,
            performs_irreversible_side_effect: true,
            finality_mode: RedbFinalityMode::Resumable,
            crash_repetition_behavior: RedbCrashRepetitionBehavior::FencingTokenLeaseAndKeyReplay,
            can_refuse_after_irreversible_effect: false,
        })
    }

    /// Classifies a single-use custody slot form into encrypted `at-rest-cipher-port` storage or canonical public byte storage while refusing `MemoryOnly` secret slots (`CR-07`).
    pub fn admits_custody_slot_form(
        &self,
        slot_form: SingleUseCustodySlotForm,
    ) -> RedbCustodySlotAdmissionReturn {
        let validated = slot_form.validate_custody_eligibility()?;
        if validated.requires_at_rest_encryption() {
            Ok(RedbCustodyStoragePolicy::AtRestEncryptedViaAes256Gcm)
        } else {
            Ok(RedbCustodyStoragePolicy::CanonicalPublicBytes)
        }
    }
}
