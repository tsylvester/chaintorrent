//! Receipt-form, live-lease, superseded-fencing-token, and lapsed-lease refusal context implementations for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, StageIdempotencyKey,
};

use crate::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind,
};

use super::interface::{
    IdempotencyStoreErrorBuildReason, IdempotencyStoreSlotKind, LeaseLapsedContext,
    LeaseLapsedContextConstructorParams, LeaseLapsedContextReturn, LeaseLapsedFromWitnessParams,
    LiveLeaseConflictContext, LiveLeaseConflictContextConstructorParams,
    LiveLeaseConflictContextReturn, LiveLeaseConflictFromLeaseParams, ReceiptFormRefusalContext,
    ReceiptFormRefusalContextConstructorParams, ReceiptFormRefusalContextReturn,
    ScopedReceiptFormRefusalParams, SupersededFencingTokenContext,
    SupersededFencingTokenContextConstructorParams, SupersededFencingTokenContextReturn,
    SupersededTokenFromWitnessParams,
};

impl ReceiptFormRefusalContext {
    /// Constructs a [`ReceiptFormRefusalContext`] totally from an [`super::OperationScopedReceiptSlot`].
    #[must_use]
    pub fn from_scoped_slot(params: ScopedReceiptFormRefusalParams) -> Self {
        Self {
            operation_kind: params.target.operation_kind(),
            rejected_slot: params.target.rejected_slot(),
            declaration_error: params.declaration_error,
        }
    }

    /// Validates `params.rejected_slot.admits_operation(params.operation_kind)` and preserves any upstream [`IdempotencyStoreDeclarationError`].
    pub fn try_new(
        params: ReceiptFormRefusalContextConstructorParams,
    ) -> ReceiptFormRefusalContextReturn {
        if !params.rejected_slot.admits_operation(params.operation_kind) {
            return Err(
                IdempotencyStoreErrorBuildReason::SlotNotApplicableToOperation {
                    operation_kind: params.operation_kind,
                    rejected_slot: params.rejected_slot,
                },
            );
        }
        Ok(Self {
            operation_kind: params.operation_kind,
            rejected_slot: params.rejected_slot,
            declaration_error: params.declaration_error,
        })
    }

    /// Returns the [`IdempotencyStoreOperationKind`] rejecting `rejected_slot`.
    #[must_use]
    pub const fn operation_kind(&self) -> IdempotencyStoreOperationKind {
        self.operation_kind
    }

    /// Returns the rejected [`IdempotencyStoreSlotKind`].
    #[must_use]
    pub const fn rejected_slot(&self) -> IdempotencyStoreSlotKind {
        self.rejected_slot
    }

    /// Borrows the optional upstream [`IdempotencyStoreDeclarationError`].
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&IdempotencyStoreDeclarationError> {
        self.declaration_error.as_ref()
    }
}

impl LiveLeaseConflictContext {
    /// Projects a [`LiveLeaseConflictContext`] infallibly from a validated [`crate::declaration::InFlightRecordLease`].
    #[must_use]
    pub fn from_in_flight_lease(params: LiveLeaseConflictFromLeaseParams) -> Self {
        Self {
            namespace: params.lease.namespace().clone(),
            table_kind: params.lease.table_kind(),
            stage_key: params.lease.key(),
            active_fencing_token: params.lease.active_fencing_token(),
            lease_expires_at_unix_millis: params.lease.lease_expires_at_unix_millis(),
        }
    }

    /// Validates `table_kind.admits_scope_kind(stage_key.scope_kind())` and `lease_expires_at_unix_millis > stage_key.issued_at_unix_millis()`.
    pub fn try_new(
        params: LiveLeaseConflictContextConstructorParams,
    ) -> LiveLeaseConflictContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !params.table_kind.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: params.table_kind,
                scope_kind,
            });
        }
        let issued_at_unix_millis = params.stage_key.issued_at_unix_millis();
        if params.lease_expires_at_unix_millis <= issued_at_unix_millis {
            return Err(
                IdempotencyStoreErrorBuildReason::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                },
            );
        }
        Ok(Self {
            namespace: params.namespace,
            table_kind: params.table_kind,
            stage_key: params.stage_key,
            active_fencing_token: params.active_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.table_kind
    }

    /// Returns the conflicting [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the active monotonic [`FencingToken`] holding the live lease.
    #[must_use]
    pub const fn active_fencing_token(&self) -> FencingToken {
        self.active_fencing_token
    }

    /// Returns the active lease expiry deadline in Unix milliseconds.
    #[must_use]
    pub const fn lease_expires_at_unix_millis(&self) -> u64 {
        self.lease_expires_at_unix_millis
    }
}

impl SupersededFencingTokenContext {
    /// Projects a [`SupersededFencingTokenContext`] infallibly from a validated [`crate::declaration::NonCurrentFencingWitness`].
    #[must_use]
    pub fn from_non_current_witness(params: SupersededTokenFromWitnessParams) -> Self {
        let presented_token = params.witness.presented_token();
        let current_grant = params.witness.current_grant();
        let comparison = params.witness.comparison();
        let parts = params.witness.into_record_key().into_parts();
        Self {
            namespace: parts.namespace,
            table_kind: parts.table_kind,
            stage_key: parts.key,
            presented_token,
            current_grant,
            comparison,
        }
    }

    /// Validates table-scope isolation and `presented_token != current_grant`, recording computed [`FencingTokenComparison`].
    pub fn try_new(
        params: SupersededFencingTokenContextConstructorParams,
    ) -> SupersededFencingTokenContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !params.table_kind.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: params.table_kind,
                scope_kind,
            });
        }
        match params
            .presented_token
            .compare_to_grant(params.current_grant)
        {
            FencingTokenComparison::Current => Err(
                IdempotencyStoreErrorBuildReason::FencingTokenMatchesActiveGrant {
                    active_grant: params.current_grant,
                },
            ),
            comparison @ (FencingTokenComparison::Superseded
            | FencingTokenComparison::AheadOfGrant) => Ok(Self {
                namespace: params.namespace,
                table_kind: params.table_kind,
                stage_key: params.stage_key,
                presented_token: params.presented_token,
                current_grant: params.current_grant,
                comparison,
            }),
        }
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.table_kind
    }

    /// Returns the fenced [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the non-current [`FencingToken`] presented by the caller.
    #[must_use]
    pub const fn presented_token(&self) -> FencingToken {
        self.presented_token
    }

    /// Returns the store's authoritative active [`FencingToken`] grant.
    #[must_use]
    pub const fn current_grant(&self) -> FencingToken {
        self.current_grant
    }

    /// Returns the computed [`FencingTokenComparison`] (`Superseded` or `AheadOfGrant`).
    #[must_use]
    pub const fn comparison(&self) -> FencingTokenComparison {
        self.comparison
    }
}

impl LeaseLapsedContext {
    /// Projects a [`LeaseLapsedContext`] infallibly from a validated [`crate::declaration::LapsedRecordLease`].
    #[must_use]
    pub fn from_lapsed_lease(params: LeaseLapsedFromWitnessParams) -> Self {
        Self {
            namespace: params.lapsed_lease.namespace().clone(),
            table_kind: params.lapsed_lease.table_kind(),
            stage_key: params.lapsed_lease.key(),
            lapsed_fencing_token: params.lapsed_lease.lapsed_fencing_token(),
            lease_expires_at_unix_millis: params.lapsed_lease.lease_expires_at_unix_millis(),
            observed_at_unix_millis: params.lapsed_lease.observed_at_unix_millis(),
        }
    }

    /// Validates table-scope isolation and `stage_key.issued_at_unix_millis() < lease_expires_at_unix_millis <= observed_at_unix_millis`.
    pub fn try_new(params: LeaseLapsedContextConstructorParams) -> LeaseLapsedContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !params.table_kind.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: params.table_kind,
                scope_kind,
            });
        }
        let issued_at_unix_millis = params.stage_key.issued_at_unix_millis();
        if params.lease_expires_at_unix_millis <= issued_at_unix_millis {
            return Err(
                IdempotencyStoreErrorBuildReason::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                },
            );
        }
        if params.observed_at_unix_millis < params.lease_expires_at_unix_millis {
            return Err(
                IdempotencyStoreErrorBuildReason::LeaseStillLiveAtObservation {
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                    observed_at_unix_millis: params.observed_at_unix_millis,
                },
            );
        }
        Ok(Self {
            namespace: params.namespace,
            table_kind: params.table_kind,
            stage_key: params.stage_key,
            lapsed_fencing_token: params.lapsed_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
            observed_at_unix_millis: params.observed_at_unix_millis,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.table_kind
    }

    /// Returns the lapsed [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the lapsed [`FencingToken`].
    #[must_use]
    pub const fn lapsed_fencing_token(&self) -> FencingToken {
        self.lapsed_fencing_token
    }

    /// Returns the lease expiry deadline in Unix milliseconds.
    #[must_use]
    pub const fn lease_expires_at_unix_millis(&self) -> u64 {
        self.lease_expires_at_unix_millis
    }

    /// Returns the observation Unix timestamp in milliseconds.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }
}
