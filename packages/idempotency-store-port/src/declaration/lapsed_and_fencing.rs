//! Observed-lease, lapsed-lease, and fencing-comparison protocol witness implementations for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, StageIdempotencyKey,
};

use super::interface::{
    ClassifiedFencingCheck, ClassifiedNamespacedKey, ClassifiedSagaLease, ClassifiedStageLease,
    FencingCheckFromRecordKeyParams, IdempotencyNamespace, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationError, InFlightSagaLease, InFlightSagaLeaseConstructorParams,
    InFlightStageLease, InFlightStageLeaseConstructorParams, InitialSagaRunProgressParams,
    LapsedRecordLease, LapsedRecordLeaseConstructorParams, LapsedRecordLeaseReturn,
    LapsedSagaLease, LapsedSagaLeaseConstructorParams, LapsedSagaLeaseReturn, LapsedStageLease,
    LapsedStageLeaseConstructorParams, LapsedStageLeaseReturn, NamespacedFencingCheck,
    NamespacedFencingCheckConstructorParams, NamespacedFencingCheckReturn, NamespacedRecordKey,
    NamespacedRecordKeyConstructorParams, NamespacedSagaRunKey, NamespacedStageKey,
    NonCurrentFencingWitness, NonCurrentFencingWitnessConstructorParams,
    NonCurrentFencingWitnessReturn, ObserveSagaLeaseParams, ObserveStageLeaseParams,
    ObservedSagaLease, ObservedSagaLeaseConstructorParams, ObservedSagaLeaseReturn,
    ObservedStageLease, ObservedStageLeaseConstructorParams, ObservedStageLeaseReturn,
    SagaRunProgressRecord,
};

impl ObservedStageLease {
    /// Pairs an already-validated [`InFlightStageLease`] with `observed_at_unix_millis` without runtime checks.
    #[must_use]
    pub fn from_lease(params: ObserveStageLeaseParams) -> Self {
        Self {
            lease: params.lease,
            observed_at_unix_millis: params.observed_at_unix_millis,
        }
    }

    /// Validates the stage lease candidate via [`InFlightStageLease::try_new`] and pairs `observed_at_unix_millis`.
    pub fn try_new(params: ObservedStageLeaseConstructorParams) -> ObservedStageLeaseReturn {
        let lease = InFlightStageLease::try_new(InFlightStageLeaseConstructorParams {
            stage_key: params.stage_key,
            active_fencing_token: params.active_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
        })?;
        Ok(Self {
            lease,
            observed_at_unix_millis: params.observed_at_unix_millis,
        })
    }

    /// Borrows the underlying [`InFlightStageLease`].
    #[must_use]
    pub const fn lease(&self) -> &InFlightStageLease {
        &self.lease
    }

    /// Returns the observation Unix timestamp in milliseconds.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }
}

impl ObservedSagaLease {
    /// Pairs an already-validated [`InFlightSagaLease`] with `observed_at_unix_millis` without runtime checks.
    #[must_use]
    pub fn from_lease(params: ObserveSagaLeaseParams) -> Self {
        Self {
            lease: params.lease,
            observed_at_unix_millis: params.observed_at_unix_millis,
        }
    }

    /// Validates the saga lease candidate via [`InFlightSagaLease::try_new`] and pairs `observed_at_unix_millis`.
    pub fn try_new(params: ObservedSagaLeaseConstructorParams) -> ObservedSagaLeaseReturn {
        let lease = InFlightSagaLease::try_new(InFlightSagaLeaseConstructorParams {
            progress_record: params.progress_record,
            active_fencing_token: params.active_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
        })?;
        Ok(Self {
            lease,
            observed_at_unix_millis: params.observed_at_unix_millis,
        })
    }

    /// Borrows the underlying [`InFlightSagaLease`].
    #[must_use]
    pub const fn lease(&self) -> &InFlightSagaLease {
        &self.lease
    }

    /// Returns the observation Unix timestamp in milliseconds.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }
}

impl LapsedStageLease {
    /// Partitions [`ObservedStageLease`] into `Live` (`< expiry`) vs `Lapsed` (`>= expiry`) without re-validation.
    #[must_use]
    pub fn classify(observed: ObservedStageLease) -> ClassifiedStageLease {
        if observed.observed_at_unix_millis < observed.lease.lease_expires_at_unix_millis() {
            ClassifiedStageLease::Live(observed.lease)
        } else {
            ClassifiedStageLease::Lapsed(Self {
                stage_key: observed.lease.stage_key,
                lapsed_fencing_token: observed.lease.active_fencing_token,
                lease_expires_at_unix_millis: observed.lease.lease_expires_at_unix_millis,
                observed_at_unix_millis: observed.observed_at_unix_millis,
            })
        }
    }

    /// Validates `issued_at < lease_expires_at_unix_millis <= observed_at_unix_millis`.
    pub fn try_new(params: LapsedStageLeaseConstructorParams) -> LapsedStageLeaseReturn {
        let issued_at_unix_millis = params.stage_key.stage_key().issued_at_unix_millis();
        if params.lease_expires_at_unix_millis <= issued_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                },
            );
        }
        if params.observed_at_unix_millis < params.lease_expires_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::LeaseStillLiveAtObservation {
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                    observed_at_unix_millis: params.observed_at_unix_millis,
                },
            );
        }
        Ok(Self {
            stage_key: params.stage_key,
            lapsed_fencing_token: params.lapsed_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
            observed_at_unix_millis: params.observed_at_unix_millis,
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

    /// Returns the lapsed [`FencingToken`].
    #[must_use]
    pub const fn lapsed_fencing_token(&self) -> FencingToken {
        self.lapsed_fencing_token
    }

    /// Returns the lease expiry Unix timestamp in milliseconds.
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

impl LapsedSagaLease {
    /// Partitions [`ObservedSagaLease`] into `Live` (`< expiry`) vs `Lapsed` (`>= expiry`) without re-validation.
    #[must_use]
    pub fn classify(observed: ObservedSagaLease) -> ClassifiedSagaLease {
        if observed.observed_at_unix_millis < observed.lease.lease_expires_at_unix_millis() {
            ClassifiedSagaLease::Live(observed.lease)
        } else {
            ClassifiedSagaLease::Lapsed(Self {
                progress_record: observed.lease.progress_record,
                lapsed_fencing_token: observed.lease.active_fencing_token,
                lease_expires_at_unix_millis: observed.lease.lease_expires_at_unix_millis,
                observed_at_unix_millis: observed.observed_at_unix_millis,
            })
        }
    }

    /// Validates `issued_at < lease_expires_at_unix_millis <= observed_at_unix_millis`.
    pub fn try_new(params: LapsedSagaLeaseConstructorParams) -> LapsedSagaLeaseReturn {
        let issued_at_unix_millis = params.progress_record.run_key().issued_at_unix_millis();
        if params.lease_expires_at_unix_millis <= issued_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                },
            );
        }
        if params.observed_at_unix_millis < params.lease_expires_at_unix_millis {
            return Err(
                IdempotencyStoreDeclarationError::LeaseStillLiveAtObservation {
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                    observed_at_unix_millis: params.observed_at_unix_millis,
                },
            );
        }
        Ok(Self {
            progress_record: params.progress_record,
            lapsed_fencing_token: params.lapsed_fencing_token,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
            observed_at_unix_millis: params.observed_at_unix_millis,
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

    /// Returns the lapsed [`FencingToken`].
    #[must_use]
    pub const fn lapsed_fencing_token(&self) -> FencingToken {
        self.lapsed_fencing_token
    }

    /// Returns the lease expiry Unix timestamp in milliseconds.
    #[must_use]
    pub const fn lease_expires_at_unix_millis(&self) -> u64 {
        self.lease_expires_at_unix_millis
    }

    /// Returns the observation Unix timestamp in milliseconds.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }

    /// Consumes this lapsed witness into its [`SagaRunProgressRecord`].
    #[must_use]
    pub fn into_progress_record(self) -> SagaRunProgressRecord {
        self.progress_record
    }
}

impl LapsedRecordLease {
    /// Partitions `params.record_key` via [`NamespacedRecordKey::classify_table`] and validates causal lapsed timestamps.
    pub fn try_new(params: LapsedRecordLeaseConstructorParams) -> LapsedRecordLeaseReturn {
        match params.record_key.classify_table() {
            ClassifiedNamespacedKey::Stage(stage_key) => {
                LapsedStageLease::try_new(LapsedStageLeaseConstructorParams {
                    stage_key,
                    lapsed_fencing_token: params.lapsed_fencing_token,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                    observed_at_unix_millis: params.observed_at_unix_millis,
                })
                .map(Self::Stage)
            }
            ClassifiedNamespacedKey::SagaRun(run_key) => {
                let progress_record =
                    SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
                        record_version: params.saga_record_version,
                        run_key,
                        fencing_token: params.lapsed_fencing_token,
                        lifecycle_and_escalation: params.saga_lifecycle_and_escalation,
                    });
                LapsedSagaLease::try_new(LapsedSagaLeaseConstructorParams {
                    progress_record,
                    lapsed_fencing_token: params.lapsed_fencing_token,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                    observed_at_unix_millis: params.observed_at_unix_millis,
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

    /// Returns the lapsed [`FencingToken`].
    #[must_use]
    pub const fn lapsed_fencing_token(&self) -> FencingToken {
        match self {
            Self::Stage(lease) => lease.lapsed_fencing_token(),
            Self::Saga(lease) => lease.lapsed_fencing_token(),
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

    /// Returns the observation Unix timestamp in milliseconds.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        match self {
            Self::Stage(lease) => lease.observed_at_unix_millis(),
            Self::Saga(lease) => lease.observed_at_unix_millis(),
        }
    }
}

impl NamespacedFencingCheck {
    /// Constructs a [`NamespacedFencingCheck`] infallibly from a validated [`NamespacedRecordKey`].
    #[must_use]
    pub fn from_record_key(params: FencingCheckFromRecordKeyParams) -> Self {
        Self {
            record_key: params.record_key,
            presented_token: params.presented_token,
            current_grant: params.current_grant,
        }
    }

    /// Validates `(namespace, table_kind, key)` via [`NamespacedRecordKey::try_new`].
    pub fn try_new(
        params: NamespacedFencingCheckConstructorParams,
    ) -> NamespacedFencingCheckReturn {
        let record_key = NamespacedRecordKey::try_new(NamespacedRecordKeyConstructorParams {
            namespace: params.namespace,
            table_kind: params.table_kind,
            key: params.key,
        })?;
        Ok(Self {
            record_key,
            presented_token: params.presented_token,
            current_grant: params.current_grant,
        })
    }

    /// Borrows the validated [`NamespacedRecordKey`].
    #[must_use]
    pub const fn record_key(&self) -> &NamespacedRecordKey {
        &self.record_key
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        self.record_key.namespace()
    }

    /// Returns the [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.record_key.table_kind()
    }

    /// Returns the [`StageIdempotencyKey`].
    #[must_use]
    pub const fn key(&self) -> StageIdempotencyKey {
        self.record_key.key()
    }

    /// Returns the presented [`FencingToken`].
    #[must_use]
    pub const fn presented_token(&self) -> FencingToken {
        self.presented_token
    }

    /// Returns the store's current active [`FencingToken`] grant.
    #[must_use]
    pub const fn current_grant(&self) -> FencingToken {
        self.current_grant
    }
}

impl NonCurrentFencingWitness {
    /// Classifies [`NamespacedFencingCheck`] exhaustively into `AuthoritativeCurrent` vs `RejectedNonCurrent`.
    #[must_use]
    pub fn classify(check: NamespacedFencingCheck) -> ClassifiedFencingCheck {
        match check.presented_token.compare_to_grant(check.current_grant) {
            FencingTokenComparison::Current => ClassifiedFencingCheck::AuthoritativeCurrent {
                record_key: check.record_key,
                active_grant: check.current_grant,
            },
            comparison @ (FencingTokenComparison::Superseded
            | FencingTokenComparison::AheadOfGrant) => {
                ClassifiedFencingCheck::RejectedNonCurrent(Self {
                    record_key: check.record_key,
                    presented_token: check.presented_token,
                    current_grant: check.current_grant,
                    comparison,
                })
            }
        }
    }

    /// Validates `presented_token != current_grant`, refusing `FencingTokenComparison::Current` with `FencingTokenMatchesActiveGrant`.
    pub fn try_new(
        params: NonCurrentFencingWitnessConstructorParams,
    ) -> NonCurrentFencingWitnessReturn {
        match params
            .presented_token
            .compare_to_grant(params.current_grant)
        {
            FencingTokenComparison::Current => Err(
                IdempotencyStoreDeclarationError::FencingTokenMatchesActiveGrant {
                    active_grant: params.current_grant,
                },
            ),
            comparison @ (FencingTokenComparison::Superseded
            | FencingTokenComparison::AheadOfGrant) => Ok(Self {
                record_key: params.record_key,
                presented_token: params.presented_token,
                current_grant: params.current_grant,
                comparison,
            }),
        }
    }

    /// Borrows the validated [`NamespacedRecordKey`].
    #[must_use]
    pub const fn record_key(&self) -> &NamespacedRecordKey {
        &self.record_key
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        self.record_key.namespace()
    }

    /// Returns the [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.record_key.table_kind()
    }

    /// Returns the [`StageIdempotencyKey`].
    #[must_use]
    pub const fn key(&self) -> StageIdempotencyKey {
        self.record_key.key()
    }

    /// Returns the non-current presented [`FencingToken`].
    #[must_use]
    pub const fn presented_token(&self) -> FencingToken {
        self.presented_token
    }

    /// Returns the store's current active [`FencingToken`] grant.
    #[must_use]
    pub const fn current_grant(&self) -> FencingToken {
        self.current_grant
    }

    /// Returns the [`FencingTokenComparison`] (`Superseded` or `AheadOfGrant`).
    #[must_use]
    pub const fn comparison(&self) -> FencingTokenComparison {
        self.comparison
    }

    /// Consumes this witness into its [`NamespacedRecordKey`].
    #[must_use]
    pub fn into_record_key(self) -> NamespacedRecordKey {
        self.record_key
    }
}
