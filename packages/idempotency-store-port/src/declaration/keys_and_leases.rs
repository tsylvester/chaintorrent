//! Table-partitioned namespaced key and in-flight lease grant/witness implementations for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};

use super::interface::{
    ClassifiedNamespacedKey, IdempotencyNamespace, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationError, InFlightRecordLease, InFlightRecordLeaseConstructorParams,
    InFlightRecordLeaseReturn, InFlightSagaLease, InFlightSagaLeaseConstructorParams,
    InFlightSagaLeaseReturn, InFlightStageLease, InFlightStageLeaseConstructorParams,
    InFlightStageLeaseReturn, InitialSagaRunProgressParams, NamespacedExecutionStageKeyParams,
    NamespacedRecordKey, NamespacedRecordKeyConstructorParams, NamespacedRecordKeyParts,
    NamespacedRecordKeyPartsParams, NamespacedRecordKeyReturn, NamespacedSagaRunKey,
    NamespacedSagaRunKeyConstructorParams, NamespacedSagaRunKeyReturn, NamespacedStageKey,
    NamespacedStageKeyConstructorParams, NamespacedStageKeyReturn, RetentionAndLeasePolicy,
    SagaLeaseGrantParams, SagaRunProgressRecord, StageLeaseGrantParams,
};

impl NamespacedRecordKey {
    /// Derives `table_kind` totally from `params.key.scope_kind()` via [`IdempotencyRecordTableKind::for_scope_kind`].
    #[must_use]
    pub fn from_parts(params: NamespacedRecordKeyPartsParams) -> Self {
        let table_kind = IdempotencyRecordTableKind::for_scope_kind(params.key.scope_kind());
        Self {
            namespace: params.namespace,
            table_kind,
            key: params.key,
        }
    }

    /// Validates `params.table_kind.admits_scope_kind(params.key.scope_kind())`.
    pub fn try_new(params: NamespacedRecordKeyConstructorParams) -> NamespacedRecordKeyReturn {
        let scope_kind = params.key.scope_kind();
        if !params.table_kind.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: params.table_kind,
                scope_kind,
            });
        }
        Ok(Self {
            namespace: params.namespace,
            table_kind: params.table_kind,
            key: params.key,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the validated [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.table_kind
    }

    /// Returns the validated [`StageIdempotencyKey`].
    #[must_use]
    pub const fn key(&self) -> StageIdempotencyKey {
        self.key
    }

    /// Consumes this key into owned [`NamespacedRecordKeyParts`].
    #[must_use]
    pub fn into_parts(self) -> NamespacedRecordKeyParts {
        NamespacedRecordKeyParts {
            namespace: self.namespace,
            table_kind: self.table_kind,
            key: self.key,
        }
    }

    /// Partitions this key exhaustively by `self.table_kind` without re-validation.
    #[must_use]
    pub fn classify_table(self) -> ClassifiedNamespacedKey {
        match self.table_kind {
            IdempotencyRecordTableKind::StageLeasesAndOutcomes => {
                ClassifiedNamespacedKey::Stage(NamespacedStageKey {
                    namespace: self.namespace,
                    stage_key: self.key,
                })
            }
            IdempotencyRecordTableKind::SagaRuns => {
                ClassifiedNamespacedKey::SagaRun(NamespacedSagaRunKey {
                    namespace: self.namespace,
                    run_key: self.key,
                })
            }
        }
    }
}

impl NamespacedStageKey {
    /// Validates `StageLeasesAndOutcomes.admits_scope_kind(params.stage_key.scope_kind())`.
    pub fn try_new(params: NamespacedStageKeyConstructorParams) -> NamespacedStageKeyReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind,
            });
        }
        Ok(Self {
            namespace: params.namespace,
            stage_key: params.stage_key,
        })
    }

    /// Widens a narrowed [`boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey`] infallibly into [`NamespacedStageKey`].
    #[must_use]
    pub fn from_execution_key(params: NamespacedExecutionStageKeyParams) -> Self {
        Self {
            namespace: params.namespace,
            stage_key: params.execution_key.into_stage_idempotency_key(),
        }
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the validated stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Projects [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    }

    /// Widens into a table-tagged [`NamespacedRecordKey`].
    #[must_use]
    pub fn into_record_key(self) -> NamespacedRecordKey {
        NamespacedRecordKey {
            namespace: self.namespace,
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            key: self.stage_key,
        }
    }
}

impl NamespacedSagaRunKey {
    /// Validates `SagaRuns.admits_scope_kind(params.run_key.scope_kind())`.
    pub fn try_new(params: NamespacedSagaRunKeyConstructorParams) -> NamespacedSagaRunKeyReturn {
        let scope_kind = params.run_key.scope_kind();
        if !IdempotencyRecordTableKind::SagaRuns.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                scope_kind,
            });
        }
        Ok(Self {
            namespace: params.namespace,
            run_key: params.run_key,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the validated `SagaRun` [`StageIdempotencyKey`].
    #[must_use]
    pub const fn run_key(&self) -> StageIdempotencyKey {
        self.run_key
    }

    /// Projects [`IdempotencyRecordTableKind::SagaRuns`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        IdempotencyRecordTableKind::SagaRuns
    }

    /// Widens into a table-tagged [`NamespacedRecordKey`].
    #[must_use]
    pub fn into_record_key(self) -> NamespacedRecordKey {
        NamespacedRecordKey {
            namespace: self.namespace,
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            key: self.run_key,
        }
    }
}

impl RetentionAndLeasePolicy {
    /// Mints a checked [`InFlightStageLease`] from `granted_at_unix_millis` and causal expiry rules.
    pub fn grant_stage_lease(self, params: StageLeaseGrantParams) -> InFlightStageLeaseReturn {
        let lease_expires_at_unix_millis =
            self.lease_expires_at_unix_millis(params.granted_at_unix_millis)?;
        InFlightStageLease::try_new(InFlightStageLeaseConstructorParams {
            stage_key: params.stage_key,
            active_fencing_token: params.active_fencing_token,
            lease_expires_at_unix_millis,
        })
    }

    /// Mints a checked [`InFlightSagaLease`] from `granted_at_unix_millis` and causal expiry rules.
    pub fn grant_saga_lease(self, params: SagaLeaseGrantParams) -> InFlightSagaLeaseReturn {
        let lease_expires_at_unix_millis =
            self.lease_expires_at_unix_millis(params.granted_at_unix_millis)?;
        InFlightSagaLease::try_new(InFlightSagaLeaseConstructorParams {
            progress_record: params.progress_record,
            active_fencing_token: params.active_fencing_token,
            lease_expires_at_unix_millis,
        })
    }
}

impl InFlightStageLease {
    /// Validates `lease_expires_at_unix_millis > stage_key.stage_key().issued_at_unix_millis()`.
    pub fn try_new(params: InFlightStageLeaseConstructorParams) -> InFlightStageLeaseReturn {
        let issued_at_unix_millis = params.stage_key.stage_key().issued_at_unix_millis();
        if params.lease_expires_at_unix_millis <= issued_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                },
            );
        }
        Ok(Self {
            stage_key: params.stage_key,
            active_fencing_token: params.active_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
        })
    }

    /// Borrows the validated [`NamespacedStageKey`].
    #[must_use]
    pub const fn namespaced_stage_key(&self) -> &NamespacedStageKey {
        &self.stage_key
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        self.stage_key.namespace()
    }

    /// Returns the stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key.stage_key()
    }

    /// Projects [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.stage_key.table_kind()
    }

    /// Returns the active [`FencingToken`].
    #[must_use]
    pub const fn active_fencing_token(&self) -> FencingToken {
        self.active_fencing_token
    }

    /// Returns the lease expiry Unix timestamp in milliseconds.
    #[must_use]
    pub const fn lease_expires_at_unix_millis(&self) -> u64 {
        self.lease_expires_at_unix_millis
    }
}

impl InFlightSagaLease {
    /// Validates `lease_expires_at_unix_millis > progress_record.run_key().issued_at_unix_millis()`.
    pub fn try_new(params: InFlightSagaLeaseConstructorParams) -> InFlightSagaLeaseReturn {
        let issued_at_unix_millis = params.progress_record.run_key().issued_at_unix_millis();
        if params.lease_expires_at_unix_millis <= issued_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                },
            );
        }
        Ok(Self {
            progress_record: params.progress_record,
            active_fencing_token: params.active_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
        })
    }

    /// Borrows the [`SagaRunProgressRecord`].
    #[must_use]
    pub const fn progress_record(&self) -> &SagaRunProgressRecord {
        &self.progress_record
    }

    /// Projects the narrowed [`NamespacedSagaRunKey`].
    #[must_use]
    pub fn namespaced_run_key(&self) -> NamespacedSagaRunKey {
        self.progress_record.namespaced_run_key()
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        self.progress_record.namespace()
    }

    /// Returns the `SagaRun` [`StageIdempotencyKey`].
    #[must_use]
    pub const fn run_key(&self) -> StageIdempotencyKey {
        self.progress_record.run_key()
    }

    /// Projects [`IdempotencyRecordTableKind::SagaRuns`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        IdempotencyRecordTableKind::SagaRuns
    }

    /// Returns the active [`FencingToken`].
    #[must_use]
    pub const fn active_fencing_token(&self) -> FencingToken {
        self.active_fencing_token
    }

    /// Returns the lease expiry Unix timestamp in milliseconds.
    #[must_use]
    pub const fn lease_expires_at_unix_millis(&self) -> u64 {
        self.lease_expires_at_unix_millis
    }

    /// Consumes this lease witness into its [`SagaRunProgressRecord`].
    #[must_use]
    pub fn into_progress_record(self) -> SagaRunProgressRecord {
        self.progress_record
    }
}

impl InFlightRecordLease {
    /// Partitions `params.record_key` via [`NamespacedRecordKey::classify_table`] and validates causal lease expiry.
    pub fn try_new(params: InFlightRecordLeaseConstructorParams) -> InFlightRecordLeaseReturn {
        match params.record_key.classify_table() {
            ClassifiedNamespacedKey::Stage(stage_key) => {
                InFlightStageLease::try_new(InFlightStageLeaseConstructorParams {
                    stage_key,
                    active_fencing_token: params.active_fencing_token,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                })
                .map(Self::Stage)
            }
            ClassifiedNamespacedKey::SagaRun(run_key) => {
                let progress_record =
                    SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
                        record_version: params.saga_record_version,
                        run_key,
                        fencing_token: params.active_fencing_token,
                        lifecycle_and_escalation: params.saga_lifecycle_and_escalation,
                    });
                InFlightSagaLease::try_new(InFlightSagaLeaseConstructorParams {
                    progress_record,
                    active_fencing_token: params.active_fencing_token,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                })
                .map(|lease| Self::Saga(Box::new(lease)))
            }
        }
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        match self {
            Self::Stage(lease) => lease.namespace(),
            Self::Saga(lease) => lease.namespace(),
        }
    }

    /// Returns the target [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        match self {
            Self::Stage(lease) => lease.table_kind(),
            Self::Saga(lease) => lease.table_kind(),
        }
    }

    /// Returns the [`StageIdempotencyKey`].
    #[must_use]
    pub const fn key(&self) -> StageIdempotencyKey {
        match self {
            Self::Stage(lease) => lease.stage_key(),
            Self::Saga(lease) => lease.run_key(),
        }
    }

    /// Returns the active [`FencingToken`].
    #[must_use]
    pub const fn active_fencing_token(&self) -> FencingToken {
        match self {
            Self::Stage(lease) => lease.active_fencing_token(),
            Self::Saga(lease) => lease.active_fencing_token(),
        }
    }

    /// Returns the lease expiry Unix timestamp in milliseconds.
    #[must_use]
    pub const fn lease_expires_at_unix_millis(&self) -> u64 {
        match self {
            Self::Stage(lease) => lease.lease_expires_at_unix_millis(),
            Self::Saga(lease) => lease.lease_expires_at_unix_millis(),
        }
    }
}
