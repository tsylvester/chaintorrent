//! Metadata-only `Debug` for [`CasReconcileRegisteredMember`], [`CasReconcileRetryMode`] projections, and [`CasReconcileSuccessReturn`] projections for [`super`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;

use crate::declaration::CasIdentifier;
use crate::port::{CasOperationInput, CasOutput};

use super::interface::{
    CasReconcileRegisteredMember, CasReconcileRetryMode, CasReconcileRetryModeKind,
    CasReconcileSuccessKind, CasReconcileSuccessReturn,
};

impl Debug for CasReconcileRegisteredMember {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CasReconcileRegisteredMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl CasReconcileRetryMode {
    /// Classifies this retry mode without storing variant names as text.
    #[must_use]
    pub const fn kind(&self) -> CasReconcileRetryModeKind {
        match self {
            Self::KeyOnly => CasReconcileRetryModeKind::KeyOnly,
            Self::RerunOnUnknownKey(_) => CasReconcileRetryModeKind::RerunOnUnknownKey,
        }
    }

    /// Borrows the boxed [`CasOperationInput`] when this mode is `RerunOnUnknownKey`, or `None` on `KeyOnly`.
    #[must_use]
    pub fn as_rerun_input(&self) -> Option<&CasOperationInput> {
        match self {
            Self::KeyOnly => None,
            Self::RerunOnUnknownKey(input) => Some(input.as_ref()),
        }
    }
}

impl CasReconcileSuccessReturn {
    /// Classifies this reconciliation outcome as `ReconciledCommitted` or `SettledOutputReplay`.
    #[must_use]
    pub const fn kind(&self) -> CasReconcileSuccessKind {
        match self {
            Self::ReconciledCommitted(_) => CasReconcileSuccessKind::ReconciledCommitted,
            Self::SettledOutputReplay(_) => CasReconcileSuccessKind::SettledOutputReplay,
        }
    }

    /// Returns the narrowed execution stage idempotency key.
    #[must_use]
    pub const fn stage_key(&self) -> ExecutionStageIdempotencyKey {
        match self {
            Self::ReconciledCommitted(report) => report.stage_key,
            Self::SettledOutputReplay(report) => report.stage_key,
        }
    }

    /// Returns the selected [`CasIdentifier`].
    #[must_use]
    pub const fn cas_identifier(&self) -> CasIdentifier {
        match self {
            Self::ReconciledCommitted(report) => report.cas_identifier,
            Self::SettledOutputReplay(report) => report.cas_identifier,
        }
    }

    /// Returns the selected [`IdempotencyStoreIdentifier`].
    #[must_use]
    pub const fn store_identifier(&self) -> IdempotencyStoreIdentifier {
        match self {
            Self::ReconciledCommitted(report) => report.store_identifier,
            Self::SettledOutputReplay(report) => report.store_identifier,
        }
    }

    /// Returns the authoritative settled [`FencingToken`].
    #[must_use]
    pub const fn settled_fencing_token(&self) -> FencingToken {
        match self {
            Self::ReconciledCommitted(report) => report.settled_fencing_token,
            Self::SettledOutputReplay(report) => report.settled_fencing_token,
        }
    }

    /// Returns the store settlement Unix timestamp in milliseconds.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        match self {
            Self::ReconciledCommitted(report) => report.settled_at_unix_millis,
            Self::SettledOutputReplay(report) => report.settled_at_unix_millis,
        }
    }

    /// Returns the durable retention expiry deadline in Unix milliseconds.
    #[must_use]
    pub const fn retention_expires_at_unix_millis(&self) -> u64 {
        match self {
            Self::ReconciledCommitted(report) => report.retention_expires_at_unix_millis,
            Self::SettledOutputReplay(report) => report.retention_expires_at_unix_millis,
        }
    }

    /// Borrows the validated mutating [`CasOutput`].
    #[must_use]
    pub fn cas_output(&self) -> &CasOutput {
        match self {
            Self::ReconciledCommitted(report) => &report.cas_output,
            Self::SettledOutputReplay(report) => &report.cas_output,
        }
    }

    /// Consumes this return value and moves out the validated mutating [`CasOutput`].
    #[must_use]
    pub fn into_cas_output(self) -> CasOutput {
        match self {
            Self::ReconciledCommitted(report) => report.cas_output,
            Self::SettledOutputReplay(report) => report.cas_output,
        }
    }
}
