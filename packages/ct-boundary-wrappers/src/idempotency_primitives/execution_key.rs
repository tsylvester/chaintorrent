//! Non-`SagaRun` [`ExecutionIdempotencyScopeKind`], [`ExecutionStageIdempotencyKey`], and [`StageIdempotencyKey::into_narrowing`] implementations for [`super`].

use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, ExecutionStageIdempotencyKeyReturn,
    IdempotencyPrimitiveError, IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};

impl ExecutionIdempotencyScopeKind {
    /// All closed [`ExecutionIdempotencyScopeKind`] variants in canonical strictly ascending `Ord` and widened [`IdempotencyScopeKind`] order.
    pub const ALL: [Self; 4] = [
        Self::StageExecution,
        Self::InnerFamilyCall,
        Self::SagaCompensation,
        Self::SagaFinalizer,
    ];

    /// Returns the total canonical snake-case spelling for this non-`SagaRun` execution scope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StageExecution => "stage_execution",
            Self::InnerFamilyCall => "inner_family_call",
            Self::SagaCompensation => "saga_compensation",
            Self::SagaFinalizer => "saga_finalizer",
        }
    }

    /// Widens this non-`SagaRun` execution scope kind infallibly to its matching [`IdempotencyScopeKind`] variant.
    #[must_use]
    pub const fn into_scope_kind(self) -> IdempotencyScopeKind {
        match self {
            Self::StageExecution => IdempotencyScopeKind::StageExecution,
            Self::InnerFamilyCall => IdempotencyScopeKind::InnerFamilyCall,
            Self::SagaCompensation => IdempotencyScopeKind::SagaCompensation,
            Self::SagaFinalizer => IdempotencyScopeKind::SagaFinalizer,
        }
    }
}

impl ExecutionStageIdempotencyKey {
    /// Validates non-zero correlation identity, non-zero stage digest, and nonzero issue timestamp and constructs [`ExecutionStageIdempotencyKey`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-03@v4, BRANCH-EXECUTION-SCOPE-KIND-SPELLING-AND-WIDENING, BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING
    /// // Contract: ExecutionStageIdempotencyKey::try_new admits non-zero identities under an ExecutionIdempotencyScopeKind, exposes all five accessors, and widens infallibly to StageIdempotencyKey.
    /// // Arrange: ExecutionStageIdempotencyKeyConstructorParams at ExecutionIdempotencyScopeKind::InnerFamilyCall, [0x42_u8; 32], [0x53_u8; 64], and 1_700_000_001_000.
    /// // Act: construct ExecutionStageIdempotencyKey via try_new, read execution_scope_kind().name(), scope_kind(), correlation_id(), stage_identity_digest(), and issued_at_unix_millis(), and widen via into_stage_idempotency_key().
    /// // Assert: spelling equals "inner_family_call", scope_kind equals IdempotencyScopeKind::InnerFamilyCall, all accessors equal the independent expected values, and the widened StageIdempotencyKey carries identical fields.
    /// use ct_boundary_wrappers::idempotency_primitives::{
    ///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ///     ExecutionStageIdempotencyKeyConstructorParams, IdempotencyPrimitiveError,
    ///     IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    /// };
    ///
    /// // Arrange
    /// let params = ExecutionStageIdempotencyKeyConstructorParams {
    ///     scope_kind: ExecutionIdempotencyScopeKind::InnerFamilyCall,
    ///     correlation_id: [0x42_u8; CORRELATION_ID_BYTE_LENGTH],
    ///     stage_identity_digest: [0x53_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    ///     issued_at_unix_millis: 1_700_000_001_000,
    /// };
    ///
    /// // Act
    /// let exec_key = ExecutionStageIdempotencyKey::try_new(params)?;
    /// let spelling = exec_key.execution_scope_kind().name();
    /// let widened = exec_key.into_stage_idempotency_key();
    ///
    /// // Assert
    /// assert_eq!(spelling, "inner_family_call");
    /// assert_eq!(exec_key.scope_kind(), IdempotencyScopeKind::InnerFamilyCall);
    /// assert_eq!(exec_key.correlation_id(), &[0x42_u8; CORRELATION_ID_BYTE_LENGTH]);
    /// assert_eq!(
    ///     exec_key.stage_identity_digest(),
    ///     &[0x53_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]
    /// );
    /// assert_eq!(exec_key.issued_at_unix_millis(), 1_700_000_001_000);
    /// assert_eq!(widened.scope_kind(), IdempotencyScopeKind::InnerFamilyCall);
    /// assert_eq!(widened.correlation_id(), &[0x42_u8; CORRELATION_ID_BYTE_LENGTH]);
    /// assert_eq!(
    ///     widened.stage_identity_digest(),
    ///     &[0x53_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]
    /// );
    /// assert_eq!(widened.issued_at_unix_millis(), 1_700_000_001_000);
    /// Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    pub fn try_new(
        params: ExecutionStageIdempotencyKeyConstructorParams,
    ) -> ExecutionStageIdempotencyKeyReturn {
        if params.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(IdempotencyPrimitiveError::ZeroCorrelationId);
        }
        if params.stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
            return Err(IdempotencyPrimitiveError::ZeroStageIdentityDigest);
        }
        if params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IdempotencyPrimitiveError::ZeroIssueTimestamp);
        }
        Ok(Self {
            scope_kind: params.scope_kind,
            correlation_id: params.correlation_id,
            stage_identity_digest: params.stage_identity_digest,
            issued_at_unix_millis: params.issued_at_unix_millis,
        })
    }

    /// Returns this key's narrowed [`ExecutionIdempotencyScopeKind`] classification.
    #[must_use]
    pub const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind {
        self.scope_kind
    }

    /// Returns this key's widened [`IdempotencyScopeKind`] classification via [`ExecutionIdempotencyScopeKind::into_scope_kind`].
    #[must_use]
    pub const fn scope_kind(&self) -> IdempotencyScopeKind {
        self.scope_kind.into_scope_kind()
    }

    /// Borrows this key's `32`-byte correlation identifier in place.
    #[must_use]
    pub const fn correlation_id(&self) -> &[u8; CORRELATION_ID_BYTE_LENGTH] {
        &self.correlation_id
    }

    /// Borrows this key's `64`-byte stage or derived child identity digest in place.
    #[must_use]
    pub const fn stage_identity_digest(&self) -> &[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
        &self.stage_identity_digest
    }

    /// Returns this key's clock-issued Unix timestamp in milliseconds.
    #[must_use]
    pub const fn issued_at_unix_millis(&self) -> u64 {
        self.issued_at_unix_millis
    }

    /// Widens this narrowed execution key infallibly to [`StageIdempotencyKey`] with zero runtime checks.
    #[must_use]
    pub const fn into_stage_idempotency_key(self) -> StageIdempotencyKey {
        StageIdempotencyKey {
            scope_kind: self.scope_kind.into_scope_kind(),
            correlation_id: self.correlation_id,
            stage_identity_digest: self.stage_identity_digest,
            issued_at_unix_millis: self.issued_at_unix_millis,
        }
    }
}

impl StageIdempotencyKey {
    /// Consumes this validated [`StageIdempotencyKey`] and narrows its [`IdempotencyScopeKind`] into [`StageIdempotencyKeyNarrowing`] without re-checking invariants.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-03@v4, BRANCH-KEY-NARROW-SAGA-RUN, BRANCH-KEY-NARROW-EXECUTION
    /// // Contract: StageIdempotencyKey::into_narrowing partitions SagaRun keys into StageIdempotencyKeyNarrowing::SagaRun unchanged and non-SagaRun keys into StageIdempotencyKeyNarrowing::Execution without re-validation.
    /// // Arrange: one validated SagaRun StageIdempotencyKey at 1_700_000_000_000 and one validated SagaCompensation StageIdempotencyKey at 1_700_000_002_000.
    /// // Act: consume both keys via StageIdempotencyKey::into_narrowing.
    /// // Assert: the SagaRun key narrows to SagaRun preserving SagaRun and 1_700_000_000_000, and the SagaCompensation key narrows to Execution with ExecutionIdempotencyScopeKind::SagaCompensation and 1_700_000_002_000.
    /// use ct_boundary_wrappers::idempotency_primitives::{
    ///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyPrimitiveError,
    ///     IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    ///     StageIdempotencyKeyConstructorParams, StageIdempotencyKeyNarrowing,
    /// };
    ///
    /// // Arrange
    /// let saga_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
    ///     scope_kind: IdempotencyScopeKind::SagaRun,
    ///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
    ///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    ///     issued_at_unix_millis: 1_700_000_000_000,
    /// })?;
    /// let comp_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
    ///     scope_kind: IdempotencyScopeKind::SagaCompensation,
    ///     correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
    ///     stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    ///     issued_at_unix_millis: 1_700_000_002_000,
    /// })?;
    ///
    /// // Act
    /// let narrowed_saga = saga_key.into_narrowing();
    /// let narrowed_comp = comp_key.into_narrowing();
    ///
    /// // Assert
    /// match narrowed_saga {
    ///     StageIdempotencyKeyNarrowing::SagaRun(returned) => {
    ///         assert_eq!(returned.scope_kind(), IdempotencyScopeKind::SagaRun);
    ///         assert_eq!(returned.issued_at_unix_millis(), 1_700_000_000_000);
    ///     }
    ///     StageIdempotencyKeyNarrowing::Execution(_) => {
    ///         return Err(IdempotencyPrimitiveError::ZeroIssueTimestamp);
    ///     }
    /// }
    /// match narrowed_comp {
    ///     StageIdempotencyKeyNarrowing::Execution(exec_key) => {
    ///         assert_eq!(
    ///             exec_key.execution_scope_kind(),
    ///             ExecutionIdempotencyScopeKind::SagaCompensation
    ///         );
    ///         assert_eq!(exec_key.issued_at_unix_millis(), 1_700_000_002_000);
    ///     }
    ///     StageIdempotencyKeyNarrowing::SagaRun(_) => {
    ///         return Err(IdempotencyPrimitiveError::ZeroIssueTimestamp);
    ///     }
    /// }
    /// Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    #[must_use]
    pub const fn into_narrowing(self) -> StageIdempotencyKeyNarrowing {
        match self.scope_kind {
            IdempotencyScopeKind::SagaRun => StageIdempotencyKeyNarrowing::SagaRun(self),
            IdempotencyScopeKind::StageExecution => {
                StageIdempotencyKeyNarrowing::Execution(ExecutionStageIdempotencyKey {
                    scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
                    correlation_id: self.correlation_id,
                    stage_identity_digest: self.stage_identity_digest,
                    issued_at_unix_millis: self.issued_at_unix_millis,
                })
            }
            IdempotencyScopeKind::InnerFamilyCall => {
                StageIdempotencyKeyNarrowing::Execution(ExecutionStageIdempotencyKey {
                    scope_kind: ExecutionIdempotencyScopeKind::InnerFamilyCall,
                    correlation_id: self.correlation_id,
                    stage_identity_digest: self.stage_identity_digest,
                    issued_at_unix_millis: self.issued_at_unix_millis,
                })
            }
            IdempotencyScopeKind::SagaCompensation => {
                StageIdempotencyKeyNarrowing::Execution(ExecutionStageIdempotencyKey {
                    scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
                    correlation_id: self.correlation_id,
                    stage_identity_digest: self.stage_identity_digest,
                    issued_at_unix_millis: self.issued_at_unix_millis,
                })
            }
            IdempotencyScopeKind::SagaFinalizer => {
                StageIdempotencyKeyNarrowing::Execution(ExecutionStageIdempotencyKey {
                    scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
                    correlation_id: self.correlation_id,
                    stage_identity_digest: self.stage_identity_digest,
                    issued_at_unix_millis: self.issued_at_unix_millis,
                })
            }
        }
    }
}
