//! Reusable four-slot port-contract runner inputs, report, violation error, and named future/function aliases for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::PlatformPathsCompositionRefusal;
use crate::call::{
    PlatformPathsConsumerContractReport, PlatformPathsContractRunnerParams,
    PlatformPathsContractRunnerPayload, PlatformPathsContractViolation,
    PlatformPathsProducerContractReport, PlatformPathsRegisteredMember,
};
use crate::declaration::{
    HostArchitectureIdentifier, PlatformPathsIdentifier, PrincipalPermissionScope, StoreRootKind,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
};
use crate::port::{IPlatformPathsPort, PlatformPathsPortProductError};

use super::interface_identifiers::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractStage,
    PlatformPathsPortVerificationMode,
};
use super::interface_substitute::PlatformPathsOuterRefusalFixtureMap;

/// Collaborator `deps` slot for [`super::run_platform_paths_port_contract`] typed exclusively by [`IPlatformPathsPort`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone)]
pub struct PlatformPathsPortContractDeps {
    /// Registered healthy member under full producer, consumer, repeatability, and isolation verification.
    pub healthy_member: PlatformPathsRegisteredMember,
    /// Outer-edge host refusal port fixtures keyed by [`PlatformPathsOuterRefusalScenario`].
    pub refusal_fixtures: PlatformPathsOuterRefusalFixtureMap,
    /// Optional port fixture exhibiting a retryable transient failure that recovers on retry within `call_bounds`.
    pub transient_recovery_port: Option<Arc<dyn IPlatformPathsPort>>,
}

/// Trusted configuration `params` slot for [`super::run_platform_paths_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortContractParams {
    /// Deterministic complete vs out-of-band live host verification mode.
    pub verification_mode: PlatformPathsPortVerificationMode,
    /// Bounded seeded `proptest` parameters forwarded to producer/consumer sweeps and probe synthesis.
    pub runner_params: PlatformPathsContractRunnerParams,
}

/// Per-run `payload` slot for [`super::run_platform_paths_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformPathsPortContractPayload {
    /// Execution key, secret wrapper, and `KMAC256` PRF key forwarded to producer/consumer sweeps and digest verification.
    pub runner_payload: PlatformPathsContractRunnerPayload,
}

/// Verified outcome summary returned by [`super::run_platform_paths_port_contract`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortContractReport {
    /// Verified OS platform-paths family member identifier.
    pub member: PlatformPathsIdentifier,
    /// Verification mode executed for this report.
    pub verification_mode: PlatformPathsPortVerificationMode,
    /// Report returned by delegated `run_platform_paths_producer_contract`.
    pub producer_report: PlatformPathsProducerContractReport,
    /// Report returned by delegated `run_platform_paths_consumer_contract`.
    pub consumer_report: PlatformPathsConsumerContractReport,
    /// Total read-only crash-repetition determinism probes verified across distinct execution keys.
    pub verified_repeatability_probes: usize,
    /// Total distinct-principal isolation pairs verified without cross-principal path coincidence.
    pub verified_principal_isolation_pairs: usize,
    /// Total `HolderUserExclusive` vs `ServicePrincipalExclusive` isolation pairs verified without coincidence.
    pub verified_permission_scope_pairs: usize,
    /// Total outer-edge refusal scenarios verified across both direct port and family call entrypoints.
    pub verified_outer_refusal_scenarios: usize,
    /// Total transient-retry recovery fixtures verified directly via `IPlatformPathsPort::discover`.
    pub verified_transient_recoveries: usize,
}

/// Secret-free, uniquely owned violation error returned by [`super::run_platform_paths_port_contract`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformPathsPortContractViolation {
    /// Complete deterministic verification omitted an outer-refusal fixture for `missing_scenario`.
    MissingOuterRefusalFixture {
        /// Lowest-ordered [`PlatformPathsOuterRefusalScenario`] absent from `deps.refusal_fixtures`.
        missing_scenario: PlatformPathsOuterRefusalScenario,
    },
    /// Complete deterministic verification omitted `deps.transient_recovery_port`.
    MissingTransientRecoveryFixture,
    /// Delegated `run_platform_paths_producer_contract` or `run_platform_paths_consumer_contract` returned a violation.
    ProducerOrConsumerContract {
        /// Delegated port-contract stage (`ProducerContract` or `ConsumerContract`).
        stage: PlatformPathsPortContractStage,
        /// Underlying [`PlatformPathsContractViolation`] from [`crate::call`].
        violation: PlatformPathsContractViolation,
    },
    /// `accept_platform_paths` unexpectedly refused a declaration-derived probe combination at `stage`.
    UnexpectedAcceptanceFailure {
        /// Port-contract stage where pre-decode acceptance refused.
        stage: PlatformPathsPortContractStage,
        /// Underlying [`PlatformPathsCompositionRefusal`] from [`crate::acceptance`].
        refusal: PlatformPathsCompositionRefusal,
    },
    /// Seeded sample generation or probe key/plan synthesis failed at `stage`.
    SampleGenerationFailed {
        /// Port-contract stage where sample synthesis failed.
        stage: PlatformPathsPortContractStage,
    },
    /// An accepted determinism or isolation probe call was refused by `member` at `stage`.
    AcceptedProbeCallRefused {
        /// Port-contract stage where the accepted probe call failed.
        stage: PlatformPathsPortContractStage,
        /// Member identifier whose accepted probe failed.
        member: PlatformPathsIdentifier,
        /// Failure disposition returned by the refusing call.
        disposition: PlatformPathsDisposition,
    },
    /// Receipt decoding or `KMAC256` keyed-digest computation failed on a probe output at `stage`.
    ProbeReceiptOrDigestFailed {
        /// Port-contract stage where receipt decode or digest failed.
        stage: PlatformPathsPortContractStage,
        /// Underlying [`PlatformPathsPortProductError`] from [`crate::port`].
        product_error: PlatformPathsPortProductError,
    },
    /// Two repeat read-only calls for identical inputs across distinct execution keys emitted unequal views or keyed digests.
    NonDeterministicRepeatDiscovery {
        /// Member identifier exhibiting non-deterministic repeat discovery.
        member: PlatformPathsIdentifier,
    },
    /// Two distinct `PrincipalId` values produced coinciding store-root directories (`SI-05`, `ST-02`).
    CoincidingPathsAcrossDistinctPrincipals {
        /// Member identifier whose discovered paths coincided across distinct principals.
        member: PlatformPathsIdentifier,
        /// Principal form descriptor under which coincidence occurred.
        principal_form: PrincipalIdFormDescriptor,
        /// Store-root kind from the first principal's bundle.
        left_root: StoreRootKind,
        /// Coinciding store-root kind from the second principal's bundle.
        right_root: StoreRootKind,
    },
    /// `HolderUserExclusive` and `ServicePrincipalExclusive` produced coinciding store-root directories for the same `PrincipalId` (`SI-05`, `ST-02`).
    CoincidingPathsAcrossPermissionScopes {
        /// Member identifier whose discovered paths coincided across permission scopes.
        member: PlatformPathsIdentifier,
        /// Store-root kind from the `HolderUserExclusive` bundle.
        left_root: StoreRootKind,
        /// Coinciding store-root kind from the `ServicePrincipalExclusive` bundle.
        right_root: StoreRootKind,
    },
    /// An outer-edge refusal fixture unexpectedly returned `Ok` for `scenario`.
    OuterRefusalUnexpectedlySucceeded {
        /// Outer-edge refusal scenario that failed to refuse.
        scenario: PlatformPathsOuterRefusalScenario,
        /// Member identifier under verification.
        member: PlatformPathsIdentifier,
    },
    /// An outer-edge refusal fixture returned an unexpected [`PlatformPathsDisposition`] for `scenario`.
    OuterRefusalDispositionMismatch {
        /// Outer-edge refusal scenario whose disposition mismatched.
        scenario: PlatformPathsOuterRefusalScenario,
        /// Expected [`PlatformPathsDisposition`] for `scenario`.
        expected_disposition: PlatformPathsDisposition,
        /// Actual [`PlatformPathsDisposition`] observed.
        actual_disposition: PlatformPathsDisposition,
    },
    /// An outer-edge refusal fixture omitted an opaque member source (`!has_member_source()`, `Error::source().is_none()`, or `refusal_detail().is_some()`).
    OuterRefusalMissingOpaqueMemberSource {
        /// Outer-edge refusal scenario lacking an opaque member source.
        scenario: PlatformPathsOuterRefusalScenario,
    },
    /// An outer-edge refusal fixture returned mismatched `failed_capability` or `recovery_action` for `scenario`.
    OuterRefusalContextMismatch {
        /// Outer-edge refusal scenario whose failure context mismatched.
        scenario: PlatformPathsOuterRefusalScenario,
        /// Expected [`PlatformPathsFailedCapability`].
        expected_capability: PlatformPathsFailedCapability,
        /// Actual [`PlatformPathsFailedCapability`] observed.
        actual_capability: PlatformPathsFailedCapability,
        /// Expected [`PlatformPathsRecoveryAction`].
        expected_action: PlatformPathsRecoveryAction,
        /// Actual [`PlatformPathsRecoveryAction`] observed.
        actual_action: PlatformPathsRecoveryAction,
    },
    /// An outer-edge refusal fixture omitted exact `member` or `execution_key` attribution in `PlatformPathsFailureContext`.
    OuterRefusalMemberOrKeyAttributionMismatch {
        /// Outer-edge refusal scenario whose member or key attribution mismatched.
        scenario: PlatformPathsOuterRefusalScenario,
    },
    /// An outer-edge refusal fixture unexpectedly carried non-empty single-use or secret recovery custody.
    OuterRefusalUnexpectedSingleUseRecovery {
        /// Outer-edge refusal scenario carrying unexpected recovery metadata or wrappers.
        scenario: PlatformPathsOuterRefusalScenario,
        /// Non-zero count of unexpected single-use or secret recovery entries.
        count: usize,
    },
    /// The `transient_recovery_port` fixture refused instead of recovering cleanly via `IPlatformPathsPort::discover`.
    TransientRecoveryRefused {
        /// Member identifier under verification.
        member: PlatformPathsIdentifier,
        /// Failure disposition returned by the refusing recovery fixture.
        disposition: PlatformPathsDisposition,
    },
    /// The `transient_recovery_port` fixture emitted a six-root bundle failing `DiscoveredPlatformPaths::decode_receipt`.
    TransientRecoveryOutputInvalid {
        /// Member identifier under verification.
        member: PlatformPathsIdentifier,
        /// Underlying [`PlatformPathsPortProductError`] from `decode_receipt`.
        product_error: PlatformPathsPortProductError,
    },
}

/// Direct two-arm return alias for [`super::run_platform_paths_port_contract`].
pub type PlatformPathsPortContractReturn =
    Result<PlatformPathsPortContractReport, PlatformPathsPortContractViolation>;

/// Heap-allocated `Send` future returned by [`super::run_platform_paths_port_contract`].
pub type PlatformPathsPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = PlatformPathsPortContractReturn> + Send + 'a>>;

/// Four-slot function-pointer alias matching [`super::run_platform_paths_port_contract`].
pub type PlatformPathsPortContractFn = for<'a> fn(
    &'a PlatformPathsPortContractDeps,
    PlatformPathsPortContractParams,
    PlatformPathsPortContractPayload,
) -> PlatformPathsPortContractFuture<'a>;

/// Internal generic two-arm return alias for port-contract verification helpers.
pub(super) type InternalPortContractCheckReturn<T> = Result<T, PlatformPathsPortContractViolation>;

/// Internal named default execution-scope, architecture, and permission-scope selection for contract probes.
#[derive(Clone, Copy)]
pub(super) struct DeclaredProbeDefaults {
    pub(super) execution_scope: ExecutionIdempotencyScopeKind,
    pub(super) architecture: HostArchitectureIdentifier,
    pub(super) permission_scope: PrincipalPermissionScope,
}

/// Internal named pair of coinciding [`StoreRootKind`] slots across compared discovery views.
#[derive(Clone, Copy)]
pub(super) struct CoincidingStoreRootPair {
    pub(super) left_root: StoreRootKind,
    pub(super) right_root: StoreRootKind,
}

/// Optional [`CoincidingStoreRootPair`] returned by cross-bundle coincidence checks.
pub(super) type OptionalCoincidingStoreRootPair = Option<CoincidingStoreRootPair>;

/// Internal named tally of verified principal-isolation and permission-scope-isolation pairs.
#[derive(Clone, Copy)]
pub(super) struct IsolationVerificationCounts {
    pub(super) principal_pairs: usize,
    pub(super) scope_pairs: usize,
}
