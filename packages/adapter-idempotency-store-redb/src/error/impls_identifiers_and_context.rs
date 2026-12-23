//! Closed error-identifier admissions, `RedbStorageFailureDetail`, `RedbOperationErrorContext`, and `RedbErrorBuildReason` implementations for [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};

use crate::declaration::RedbInnerFamilyKind;

use super::interface::{
    OptionalErrorSourceRef, RedbErrorBuildReason, RedbErrorCauseKind,
    RedbErrorCauseKindAdmissionReturn, RedbErrorDomain, RedbErrorDomainAdmissionReturn,
    RedbOperationErrorContext, RedbOperationErrorContextConstructorParams,
    RedbOperationErrorContextNewParams, RedbOperationErrorContextReturn, RedbSagaRunTargetContext,
    RedbScanOperationKind, RedbStageTargetContext, RedbStorageFailureDetail,
    RedbStorageFailureDetailParams, RedbStorageFailureKind, RedbStorageFailureKindAdmissionReturn,
    RedbTypedOperationContext,
};

impl RedbErrorDomain {
    /// Complete ordered array of all three closed [`RedbErrorDomain`] variants.
    pub const ALL: [Self; 3] = [Self::Domain, Self::StorageFailure, Self::CauseKind];

    /// Returns the total canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::StorageFailure => "storage_failure",
            Self::CauseKind => "cause_kind",
        }
    }

    /// Admits a canonical [`RedbErrorDomain`] spelling, refusing unrecognized text fail-closed.
    pub fn try_from_name(name: &str) -> RedbErrorDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbErrorBuildReason::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbErrorDomain {
    type Error = RedbErrorBuildReason;

    fn try_from(value: &str) -> RedbErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbStorageFailureKind {
    /// Complete ordered array of all eight closed [`RedbStorageFailureKind`] variants.
    pub const ALL: [Self; 8] = [
        Self::DatabaseOpen,
        Self::TableAccess,
        Self::TransactionLifecycle,
        Self::KeyValueStorage,
        Self::TransactionCommit,
        Self::RecordFraming,
        Self::CallDeadlineExceeded,
        Self::CustodyInvariant,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this storage failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DatabaseOpen => "database_open",
            Self::TableAccess => "table_access",
            Self::TransactionLifecycle => "transaction_lifecycle",
            Self::KeyValueStorage => "key_value_storage",
            Self::TransactionCommit => "transaction_commit",
            Self::RecordFraming => "record_framing",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::CustodyInvariant => "custody_invariant",
        }
    }

    /// Admits a canonical [`RedbStorageFailureKind`] spelling, refusing unrecognized text fail-closed.
    pub fn try_from_name(name: &str) -> RedbStorageFailureKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbErrorBuildReason::UnknownIdentifierName {
            domain: RedbErrorDomain::StorageFailure,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbStorageFailureKind {
    type Error = RedbErrorBuildReason;

    fn try_from(value: &str) -> RedbStorageFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbErrorCauseKind {
    /// Complete ordered array of all nine closed [`RedbErrorCauseKind`] variants.
    pub const ALL: [Self; 9] = [
        Self::Storage,
        Self::Clock,
        Self::Filesystem,
        Self::AtRestCipher,
        Self::Declaration,
        Self::PortDeclaration,
        Self::Primitive,
        Self::SingleUseWrapper,
        Self::SecretWrapper,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::Clock => "clock",
            Self::Filesystem => "filesystem",
            Self::AtRestCipher => "at_rest_cipher",
            Self::Declaration => "declaration",
            Self::PortDeclaration => "port_declaration",
            Self::Primitive => "primitive",
            Self::SingleUseWrapper => "single_use_wrapper",
            Self::SecretWrapper => "secret_wrapper",
        }
    }

    /// Admits a canonical [`RedbErrorCauseKind`] spelling, refusing unrecognized text fail-closed.
    pub fn try_from_name(name: &str) -> RedbErrorCauseKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbErrorBuildReason::UnknownIdentifierName {
            domain: RedbErrorDomain::CauseKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Projects the corresponding inner family selection kind for `Clock`, `Filesystem`, and `AtRestCipher`, or `None` for local and validation causes.
    #[must_use]
    pub const fn inner_family_kind(self) -> Option<RedbInnerFamilyKind> {
        match self {
            Self::Clock => Some(RedbInnerFamilyKind::Clock),
            Self::Filesystem => Some(RedbInnerFamilyKind::Filesystem),
            Self::AtRestCipher => Some(RedbInnerFamilyKind::AtRestCipher),
            Self::Storage
            | Self::Declaration
            | Self::PortDeclaration
            | Self::Primitive
            | Self::SingleUseWrapper
            | Self::SecretWrapper => None,
        }
    }
}

impl TryFrom<&str> for RedbErrorCauseKind {
    type Error = RedbErrorBuildReason;

    fn try_from(value: &str) -> RedbErrorCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbScanOperationKind {
    /// Complete ordered array of both closed [`RedbScanOperationKind`] variants.
    pub const ALL: [Self; 2] = [Self::ListLapsed, Self::PurgeExpired];

    /// Returns the total canonical lowercase snake-case spelling matching [`IdempotencyStoreOperationKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ListLapsed => "list_lapsed_records",
            Self::PurgeExpired => "purge_expired_records",
        }
    }

    /// Infallibly widens this table-scan operation to its [`IdempotencyStoreOperationKind`] variant.
    #[must_use]
    pub const fn into_operation_kind(self) -> IdempotencyStoreOperationKind {
        match self {
            Self::ListLapsed => IdempotencyStoreOperationKind::ListLapsedRecords,
            Self::PurgeExpired => IdempotencyStoreOperationKind::PurgeExpiredRecords,
        }
    }
}

impl RedbStorageFailureDetail {
    /// Constructs a confined vendor-free [`RedbStorageFailureDetail`] infallibly.
    #[must_use]
    pub const fn new(params: RedbStorageFailureDetailParams) -> Self {
        Self {
            failure_kind: params.failure_kind,
            table_kind: params.table_kind,
        }
    }

    /// Returns the closed confined [`RedbStorageFailureKind`].
    #[must_use]
    pub const fn failure_kind(self) -> RedbStorageFailureKind {
        self.failure_kind
    }

    /// Returns the optional durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(self) -> Option<IdempotencyRecordTableKind> {
        self.table_kind
    }
}

impl Display for RedbStorageFailureDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.table_kind {
            Some(table) => write!(f, "{} (table={})", self.failure_kind.name(), table.name()),
            None => write!(f, "{}", self.failure_kind.name()),
        }
    }
}

impl RedbOperationErrorContext {
    /// Constructs a validated [`RedbOperationErrorContext`] infallibly from a closed [`RedbTypedOperationContext`].
    #[must_use]
    pub fn new(params: RedbOperationErrorContextNewParams) -> Self {
        match params.target {
            RedbTypedOperationContext::StageScope { operation, target } => {
                let (namespace, stage_key, fencing_token) = match target {
                    RedbStageTargetContext::Unscoped => (None, None, None),
                    RedbStageTargetContext::NamespaceOnly { namespace } => {
                        (Some(namespace), None, None)
                    }
                    RedbStageTargetContext::Keyed {
                        stage_key,
                        optional_fencing_token,
                    } => (
                        Some(stage_key.namespace().clone()),
                        Some(stage_key.stage_key()),
                        optional_fencing_token,
                    ),
                };
                Self {
                    operation_kind: operation.to_operation_kind(),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    namespace,
                    stage_key,
                    fencing_token,
                }
            }
            RedbTypedOperationContext::SagaRunScope { target } => {
                let (namespace, stage_key, fencing_token) = match target {
                    RedbSagaRunTargetContext::Unscoped => (None, None, None),
                    RedbSagaRunTargetContext::NamespaceOnly { namespace } => {
                        (Some(namespace), None, None)
                    }
                    RedbSagaRunTargetContext::Keyed {
                        run_key,
                        optional_fencing_token,
                    } => (
                        Some(run_key.namespace().clone()),
                        Some(run_key.run_key()),
                        optional_fencing_token,
                    ),
                };
                Self {
                    operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    namespace,
                    stage_key,
                    fencing_token,
                }
            }
            RedbTypedOperationContext::TableScan {
                operation,
                table_kind,
                namespace,
            } => Self {
                operation_kind: operation.into_operation_kind(),
                table_kind,
                namespace,
                stage_key: None,
                fencing_token: None,
            },
        }
    }

    /// Validates fixed-table alignment, scan key/token exclusion, fencing-token and namespace prerequisites, and table-scope admission fail-closed.
    pub fn try_new(
        params: RedbOperationErrorContextConstructorParams,
    ) -> RedbOperationErrorContextReturn {
        match params.operation_kind.fixed_table_kind() {
            Some(expected_table) => {
                if params.table_kind != Some(expected_table) {
                    return Err(RedbErrorBuildReason::OperationTableMismatch {
                        operation_kind: params.operation_kind,
                        expected_table,
                        actual_table: params.table_kind,
                    });
                }
            }
            None => {
                if params.stage_key.is_some() || params.fencing_token.is_some() {
                    return Err(RedbErrorBuildReason::ScanOperationForbidsKeyOrToken {
                        operation_kind: params.operation_kind,
                    });
                }
            }
        }

        if params.fencing_token.is_some() && params.stage_key.is_none() {
            return Err(RedbErrorBuildReason::FencingTokenWithoutStageKey);
        }

        if let Some(stage_key) = params.stage_key {
            if params.namespace.is_none() {
                return Err(RedbErrorBuildReason::StageKeyWithoutNamespace);
            }
            if let Some(table_kind) = params.table_kind {
                let scope_kind = stage_key.scope_kind();
                if !table_kind.admits_scope_kind(scope_kind) {
                    return Err(RedbErrorBuildReason::ScopeNotAdmittedByTable {
                        table_kind,
                        scope_kind,
                    });
                }
            }
        }

        Ok(Self {
            operation_kind: params.operation_kind,
            table_kind: params.table_kind,
            namespace: params.namespace,
            stage_key: params.stage_key,
            fencing_token: params.fencing_token,
        })
    }

    /// Returns the store [`IdempotencyStoreOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> IdempotencyStoreOperationKind {
        self.operation_kind
    }

    /// Returns the optional durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> Option<IdempotencyRecordTableKind> {
        self.table_kind
    }

    /// Borrows the optional confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub fn namespace(&self) -> Option<&IdempotencyNamespace> {
        self.namespace.as_ref()
    }

    /// Returns the optional [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> Option<StageIdempotencyKey> {
        self.stage_key
    }

    /// Returns the optional [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> Option<FencingToken> {
        self.fencing_token
    }
}

impl Display for RedbOperationErrorContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "operation={}", self.operation_kind.name())?;
        if let Some(table) = self.table_kind {
            write!(f, ", table={}", table.name())?;
        }
        if let Some(namespace) = &self.namespace {
            write!(f, ", namespace={}", namespace.as_str())?;
        }
        if let Some(stage_key) = self.stage_key {
            write!(f, ", scope={}", stage_key.scope_kind().name())?;
        }
        if let Some(fencing_token) = self.fencing_token {
            write!(f, ", fencing_token={fencing_token}")?;
        }
        Ok(())
    }
}

impl Display for RedbErrorBuildReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown redb error identifier in domain {}: {}",
                domain.name(),
                unrecognized_name
            ),
            Self::OperationTableMismatch {
                operation_kind,
                expected_table,
                actual_table,
            } => match actual_table {
                Some(actual) => write!(
                    f,
                    "operation {} requires table {}, got {}",
                    operation_kind.name(),
                    expected_table.name(),
                    actual.name()
                ),
                None => write!(
                    f,
                    "operation {} requires table {}, got none",
                    operation_kind.name(),
                    expected_table.name()
                ),
            },
            Self::ScanOperationForbidsKeyOrToken { operation_kind } => write!(
                f,
                "table-scan operation {} forbids stage_key and fencing_token",
                operation_kind.name()
            ),
            Self::FencingTokenWithoutStageKey => {
                write!(f, "fencing_token requires a stage_key on operation context")
            }
            Self::StageKeyWithoutNamespace => {
                write!(
                    f,
                    "stage_key requires a holder namespace on operation context"
                )
            }
            Self::ScopeNotAdmittedByTable {
                table_kind,
                scope_kind,
            } => write!(
                f,
                "table {} does not admit key scope {}",
                table_kind.name(),
                scope_kind.name()
            ),
            Self::SingleUseRecoveryForbiddenForDisposition {
                disposition,
                slot_count,
            } => write!(
                f,
                "disposition {} forbids recovering {} unconsumed single-use custody slots",
                disposition.name(),
                slot_count
            ),
            Self::StorageTableContextMismatch {
                context_table,
                failure_table,
            } => match context_table {
                Some(table) => write!(
                    f,
                    "storage failure table {} disagrees with operation context table {}",
                    failure_table.name(),
                    table.name()
                ),
                None => write!(
                    f,
                    "storage failure table {} disagrees with unscoped operation context",
                    failure_table.name()
                ),
            },
        }
    }
}

impl std::error::Error for RedbErrorBuildReason {
    fn source(&self) -> OptionalErrorSourceRef<'_> {
        None
    }
}
