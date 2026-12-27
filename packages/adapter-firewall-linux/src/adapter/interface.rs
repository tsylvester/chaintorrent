//! Public constants, setup error, constructor/four-slot entrypoint types, and [`LinuxFirewallAdapter`] struct definition for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use firewall_port::declaration::{FirewallActivePresenceForm, FirewallRuleSpec};
use firewall_port::reconcile::FirewallReconcileFingerprintContext;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, NamespacedStageKey,
};

use crate::declaration::{LinuxFirewallDeclaration, LinuxFirewallDeclarationError};
use crate::settings::LinuxFirewallSettings;

use super::backend::LinuxFirewallBackendDriver;

/// Canonical `tracing` target used by every span and structured event emitted by [`super`].
pub const LINUX_FIREWALL_TELEMETRY_TARGET: &str = "adapter_firewall_linux::adapter";

/// Canonical [`idempotency_store_port::declaration::InputFingerprintSlot`] index holding the [`FirewallRuleSpec`] keyed digest (`0_u16`).
pub const LINUX_FIREWALL_RULE_DIGEST_SLOT_INDEX: u16 = 0_u16;

/// Canonical [`idempotency_store_port::declaration::InputFingerprintSlot`] index holding the [`firewall_port::declaration::FirewallPresenceNonce`] keyed digest (`1_u16`).
pub const LINUX_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX: u16 = 1_u16;

/// Uniquely owned secret-free setup error for [`LinuxFirewallAdapter::try_new`] and [`super::construct_linux_firewall_adapter`] (`XA-03@v2`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// // Contract: LinuxFirewallAdapterSetupError renders secret-free Display diagnostics and returns None from Error::source on local setup variants.
/// // Arrange: LinuxFirewallAdapterSetupError::ZeroInitialTimestamp.
/// // Act: format via Display and query std::error::Error::source.
/// // Assert: Display is non-empty and source() returns None.
/// use std::error::Error;
/// use adapter_firewall_linux::adapter::LinuxFirewallAdapterSetupError;
///
/// // Arrange
/// let err = LinuxFirewallAdapterSetupError::ZeroInitialTimestamp;
///
/// // Act
/// let rendered = err.to_string();
/// let source = err.source();
///
/// // Assert
/// assert!(rendered.contains("timestamp"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxFirewallAdapterSetupError {
    /// Upstream Linux declaration validation failure delegating [`Error::source`] to `Some(inner)`.
    Declaration(LinuxFirewallDeclarationError),
    /// Initial adapter timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Injected [`IdempotencyStoreCallDeps`] map contained zero registered store members.
    EmptyIdempotencyStoreMembers,
    /// Configured `store_identifier` was absent from `idempotency_store.members` or mismatched its declaration.
    UnregisteredIdempotencyStoreMember {
        /// Unregistered or mismatched store member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Required [`IdempotencyRecordTableKind`] was absent from `store_plan_params` or the store member declaration.
    MissingRequiredStoreTable {
        /// Required durable store table absent from admitted or supported tables.
        required_table: IdempotencyRecordTableKind,
    },
    /// Required [`IdempotencyStoreOperationKind`] was absent from `store_plan_params` or the store member declaration.
    MissingRequiredStoreOperation {
        /// Required durable store operation absent from admitted or supported operations.
        required_operation: IdempotencyStoreOperationKind,
    },
}

impl fmt::Display for LinuxFirewallAdapterSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(inner) => {
                write!(f, "linux firewall adapter declaration error: {inner}")
            }
            Self::ZeroInitialTimestamp => {
                write!(
                    f,
                    "linux firewall adapter initial timestamp must be at least 1 unix millisecond"
                )
            }
            Self::EmptyIdempotencyStoreMembers => {
                write!(
                    f,
                    "linux firewall adapter requires at least one registered idempotency store member"
                )
            }
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                f,
                "linux firewall adapter idempotency store member {} is not registered or mismatched",
                identifier.name()
            ),
            Self::MissingRequiredStoreTable { required_table } => write!(
                f,
                "linux firewall adapter requires idempotency store table {}",
                required_table.name()
            ),
            Self::MissingRequiredStoreOperation { required_operation } => write!(
                f,
                "linux firewall adapter requires idempotency store operation {}",
                required_operation.name()
            ),
        }
    }
}

impl Error for LinuxFirewallAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::ZeroInitialTimestamp
            | Self::EmptyIdempotencyStoreMembers
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::MissingRequiredStoreTable { .. }
            | Self::MissingRequiredStoreOperation { .. } => None,
        }
    }
}

/// Direct two-arm setup return type for [`LinuxFirewallAdapter::try_new`] and [`super::construct_linux_firewall_adapter`].
pub type LinuxFirewallAdapterReturn = Result<LinuxFirewallAdapter, LinuxFirewallAdapterSetupError>;

/// Constructor parameters for [`LinuxFirewallAdapter::try_new`].
#[derive(Clone)]
pub struct LinuxFirewallAdapterConstructorParams {
    /// Validated static Linux host firewall declaration wrapping [`LinuxFirewallSettings`].
    pub declaration: LinuxFirewallDeclaration,
    /// Durable idempotency-store collaborator map backing `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Registered durable idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority durable idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Validated `KMAC256` fingerprinting context for input fingerprinting.
    pub fingerprint_context: FirewallReconcileFingerprintContext,
    /// Initial monotonic Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

impl fmt::Debug for LinuxFirewallAdapterConstructorParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxFirewallAdapterConstructorParams")
            .field("declaration", &self.declaration)
            .field("store_identifier", &self.store_identifier.name())
            .field("store_plan_params", &self.store_plan_params)
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish_non_exhaustive()
    }
}

/// Collaborator dependency slot for [`super::construct_linux_firewall_adapter`].
#[derive(Clone)]
pub struct LinuxFirewallAdapterConstructDeps {
    /// Durable idempotency-store collaborator map backing `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
}

impl fmt::Debug for LinuxFirewallAdapterConstructDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxFirewallAdapterConstructDeps")
            .field("store_member_count", &self.idempotency_store.members.len())
            .finish()
    }
}

/// Fixed setup parameters for [`super::construct_linux_firewall_adapter`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallAdapterConstructParams {
    /// Registered durable idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority durable idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Initial monotonic Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Per-construction payload carrying validated [`LinuxFirewallSettings`] and [`FirewallReconcileFingerprintContext`] for [`super::construct_linux_firewall_adapter`].
#[derive(Clone)]
pub struct LinuxFirewallAdapterConstructPayload {
    /// Validated Linux host firewall operational settings.
    pub settings: LinuxFirewallSettings,
    /// Validated `KMAC256` fingerprinting context for input fingerprinting.
    pub fingerprint_context: FirewallReconcileFingerprintContext,
}

impl fmt::Debug for LinuxFirewallAdapterConstructPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxFirewallAdapterConstructPayload")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// Standalone four-slot function pointer signature implemented by [`super::construct_linux_firewall_adapter`].
pub type ConstructLinuxFirewallAdapterFn = fn(
    &LinuxFirewallAdapterConstructDeps,
    LinuxFirewallAdapterConstructParams,
    LinuxFirewallAdapterConstructPayload,
) -> LinuxFirewallAdapterReturn;

pub(super) struct AdapterSharedState {
    pub(super) staged_specs: BTreeMap<NamespacedStageKey, FirewallRuleSpec>,
    pub(super) staged_presence_forms: BTreeMap<NamespacedStageKey, FirewallActivePresenceForm>,
    pub(super) current_unix_millis: u64,
}

pub(super) fn lock_adapter_state(
    mutex: &Mutex<AdapterSharedState>,
) -> MutexGuard<'_, AdapterSharedState> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Production Linux `nftables`/`ufw` [`firewall_port::port::IFirewallPort`] adapter over private Linux rule management and `idempotency-store-port/call` (`SI-19`, `ST-06`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
#[derive(Clone)]
pub struct LinuxFirewallAdapter {
    pub(super) declaration: LinuxFirewallDeclaration,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_identifier: IdempotencyStoreIdentifier,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) fingerprint_context: FirewallReconcileFingerprintContext,
    pub(super) backend_driver: Arc<dyn LinuxFirewallBackendDriver>,
    pub(super) shared_state: Arc<Mutex<AdapterSharedState>>,
}

impl fmt::Debug for LinuxFirewallAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxFirewallAdapter")
            .field("identifier", &self.identifier().name())
            .field("backend", &self.backend().name())
            .field("chain_name", &self.settings().chain_name().as_str())
            .field(
                "rule_label_prefix",
                &self.settings().rule_label_prefix().as_str(),
            )
            .field("store_identifier", &self.store_identifier.name())
            .field("namespace", &self.store_plan_params.namespace().as_str())
            .finish()
    }
}
