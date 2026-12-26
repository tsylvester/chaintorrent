//! Public stateful substitute types, outer-edge refusal sum, snapshot, validation error, and port-contract runner types for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::deployment_identity::{DeploymentId, DeploymentIdentityError};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::call::{
    PackageHostCallDeps, PackageHostConsumerContractReport, PackageHostConsumerRegressionCase,
    PackageHostContractSeedCorpus, PackageHostContractViolation, PackageHostProducerContractReport,
    PackageHostSingleUseFormMap,
};
use crate::declaration::{
    AliasLookupQueryView, AliasStatementRecord, CanonicalRegistryHost, DistTagName,
    LedgerAliasCandidate, PackageAliasKey, PackageHostAuthorityScope, PackageHostDeclarationError,
    PackageHostIdentifier, PackageHostOperationKind, PackageIntegrityDigest, PackageName,
    PackageNamespaceIdentifier, PackageVersion, PackumentSynthesisInputView,
    UpstreamRegistryAvailability,
};
use crate::error::{
    PackageHostDisposition, PackageHostError, PostCustodyPackageHostDisposition,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
};

/// Inclusive maximum distinct [`PackageAliasKey`] tarball records held in [`InMemoryPackageHostPortSubstitute`] (`256`).
pub const MAX_SUBSTITUTE_SEEDED_TARBALLS: usize = 256;

/// Inclusive maximum distinct [`PackageName`] keys held in `seeded_dist_tags` (`128`).
pub const MAX_SUBSTITUTE_PACKAGES: usize = 128;

/// Inclusive maximum distinct [`PackageAliasKey`] entries held in `seeded_alias_candidates` (`256`).
pub const MAX_SUBSTITUTE_SEEDED_ALIASES: usize = 256;

/// Inclusive maximum chronological [`PackageHostOperationKind`] entries retained in [`PackageHostSubstituteSnapshot::observed_operations`] (`1_024`).
pub const MAX_SUBSTITUTE_OBSERVED_OPERATIONS: usize = 1_024;

/// Deterministic map of seeded verified tarball records keyed by [`PackageAliasKey`].
pub type SeededTarballMap = BTreeMap<PackageAliasKey, SeededPackageTarballRecord>;

/// Deterministic map of npm dist-tag names to [`PackageVersion`] targets for one package.
pub type PackageDistTagMap = BTreeMap<DistTagName, PackageVersion>;

/// Deterministic map of seeded package dist-tag tables keyed by [`PackageName`].
pub type SeededDistTagMap = BTreeMap<PackageName, PackageDistTagMap>;

/// Deterministic map of seeded ledger alias candidate lists keyed by [`PackageAliasKey`].
pub type SeededAliasCandidateMap = BTreeMap<PackageAliasKey, Vec<LedgerAliasCandidate>>;

/// Direct two-arm return alias for [`InMemoryPackageHostPortSubstitute::try_new`].
pub type PackageHostSubstituteReturn =
    Result<InMemoryPackageHostPortSubstitute, PackageHostSubstituteError>;

/// Direct two-arm return alias for fallible in-memory substitute mutation methods.
pub type PackageHostSubstituteUpdateReturn = Result<(), PackageHostSubstituteError>;

/// Direct two-arm return alias for [`super::run_package_host_port_contract`].
pub type PackageHostPortContractReturn =
    Result<PackageHostPortContractReport, PackageHostPortContractViolation>;

/// Heap-allocated `Send` boxed future returned by [`super::run_package_host_port_contract`].
pub type PackageHostPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = PackageHostPortContractReturn> + Send + 'a>>;

/// Four-slot function pointer signature implemented by [`super::run_package_host_port_contract`].
pub type RunPackageHostPortContractFn = for<'a> fn(
    &'a PackageHostPortContractDeps,
    PackageHostPortContractParams,
    PackageHostPortContractPayload,
) -> PackageHostPortContractFuture<'a>;

/// Concrete secret-free opaque member error returned inside [`PackageHostError`] when an outer-edge member failure state is active (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, BRANCH-SUBSTITUTE-AND-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// // Contract: SubstituteMemberAdapterError renders its secret-free message on Display and returns None from Error::source.
/// // Arrange: SubstituteMemberAdapterError with a diagnostic message.
/// // Act: format via Display and inspect Error::source.
/// // Assert: Display matches the message and source() is None.
/// use std::error::Error;
///
/// use package_host_port::port_substitute::SubstituteMemberAdapterError;
///
/// // Arrange
/// let err = SubstituteMemberAdapterError {
///     message: "loopback socket closed".to_owned(),
/// };
///
/// // Act
/// let rendered = format!("{err}");
///
/// // Assert
/// assert_eq!(rendered, "loopback socket closed");
/// assert!(err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstituteMemberAdapterError {
    /// Non-empty secret-free diagnostic message for the simulated member failure.
    pub message: String,
}

/// Closed sum covering every outer-edge refusal no request payload reaches on [`InMemoryPackageHostPortSubstitute`] (`XA-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostSubstituteOuterEdgeRefusal {
    /// Returns [`PackageHostError::from_pre_effect_member`] carrying [`SubstituteMemberAdapterError`] and all moved single-use inputs intact.
    PreEffectMember {
        /// Simulated originating package-host member identifier.
        member: PackageHostIdentifier,
        /// Narrowed pre-effect disposition admitting single-use input recovery.
        disposition: PreEffectPackageHostDisposition,
        /// Non-empty secret-free diagnostic message.
        message: String,
    },
    /// Returns [`PackageHostError::from_post_custody_member`] carrying [`SubstituteMemberAdapterError`] and zero single-use inputs.
    PostCustodyMember {
        /// Simulated originating package-host member identifier.
        member: PackageHostIdentifier,
        /// Narrowed post-custody disposition carrying zero single-use inputs.
        disposition: PostCustodyPackageHostDisposition,
        /// Non-empty secret-free diagnostic message.
        message: String,
    },
    /// Returns [`PackageHostError::from_pre_effect_refusal`] carrying the configured [`PreEffectPackageHostRefusalDetail`] and all moved single-use inputs intact.
    PreEffectRefusal(PreEffectPackageHostRefusalDetail),
    /// Returns [`PackageHostError::from_replayed_failure`] carrying `SettledPostEffectFailure` and zero single-use inputs.
    ReplayedOutcome(ObservedSettlementOutcome),
}

/// One verified tarball fixture and decrypted `package.json` held in [`InMemoryPackageHostPortSubstitute`] for zero-metadata-store packument synthesis (`PR-09`) and tarball serving (`PR-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededPackageTarballRecord {
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Canonical `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub integrity: PackageIntegrityDigest,
    /// Valid UTF-8 trimmed `{...}` `package.json` manifest bytes bounded to `1..=MAX_PACKAGE_JSON_BYTES`.
    pub package_json_bytes: Vec<u8>,
    /// Inline verified tarball bytes bounded to `1..=MAX_TARBALL_RESPONSE_BYTES`.
    pub tarball_bytes: Vec<u8>,
    /// Signed upstream release statement or recorded absence.
    pub statement: AliasStatementRecord,
    /// When `true`, loopback tarball fetches refuse with `VerifiedTarballRootMismatch` (`XA-01`).
    pub simulate_root_mismatch: bool,
}

/// Validated constructor parameters for [`InMemoryPackageHostPortSubstitute::try_new`] (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostSubstituteConstructorParams {
    /// Served package namespace identifier.
    pub namespace: PackageNamespaceIdentifier,
    /// Read-only least-authority scope reported on readiness acknowledgements.
    pub authority_scope: PackageHostAuthorityScope,
    /// Portable canonical HTTPS registry origin used for zero-metadata-store loopback packument synthesis.
    pub canonical_registry_host: CanonicalRegistryHost,
    /// Initial upstream registry availability mode.
    pub upstream_availability: UpstreamRegistryAvailability,
    /// Initial seeded verified tarball fixtures bounded to `MAX_SUBSTITUTE_SEEDED_TARBALLS`.
    pub seeded_tarballs: SeededTarballMap,
    /// Initial seeded package `dist-tags` bounded to `MAX_SUBSTITUTE_PACKAGES`.
    pub seeded_dist_tags: SeededDistTagMap,
    /// Initial seeded ledger alias candidates bounded to `MAX_SUBSTITUTE_SEEDED_ALIASES`.
    pub seeded_alias_candidates: SeededAliasCandidateMap,
    /// Optional initial outer-edge refusal active ahead of payload decoding.
    pub outer_edge_refusal: Option<PackageHostSubstituteOuterEdgeRefusal>,
}

/// Mutation parameters for [`InMemoryPackageHostPortSubstitute::upsert_seeded_tarball`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpsertSeededTarballParams {
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Verified tarball record to insert or replace.
    pub record: SeededPackageTarballRecord,
}

/// Mutation parameters for [`InMemoryPackageHostPortSubstitute::upsert_seeded_alias_candidates`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpsertSeededAliasCandidatesParams {
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Ledger alias candidates bounded to `0..=MAX_ALIAS_CANDIDATE_ENTRIES`.
    pub candidates: Vec<LedgerAliasCandidate>,
}

/// Mutation parameters for [`InMemoryPackageHostPortSubstitute::upsert_seeded_dist_tags`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpsertSeededDistTagsParams {
    /// Target canonical npm package name.
    pub package_name: PackageName,
    /// Package `dist-tags` map bounded to `0..=MAX_PACKUMENT_DIST_TAGS`.
    pub dist_tags: PackageDistTagMap,
}

/// Secret-free observable state snapshot returned by [`InMemoryPackageHostPortSubstitute::snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostSubstituteSnapshot {
    /// Currently configured upstream registry availability mode.
    pub upstream_availability: UpstreamRegistryAvailability,
    /// Whether an outer-edge refusal state is currently active.
    pub outer_edge_refusal_active: bool,
    /// Total `IPackageHostPort::invoke` calls observed (counted via `saturating_add`).
    pub invocation_count: u64,
    /// Total loopback requests served successfully (counted via `saturating_add`).
    pub served_loopback_count: u64,
    /// Total client-evidence alias lookups resolved successfully (counted via `saturating_add`).
    pub resolved_alias_count: u64,
    /// Total portable packuments synthesized successfully (counted via `saturating_add`).
    pub synthesized_packument_count: u64,
    /// Total invocations refused (counted via `saturating_add`).
    pub refused_count: u64,
    /// Chronological invocation sequence of observed [`PackageHostOperationKind`] values (repeats preserved, bounded to `MAX_SUBSTITUTE_OBSERVED_OPERATIONS`).
    pub observed_operations: Vec<PackageHostOperationKind>,
}

/// Secret-free uniquely owned thread-safe validation error returned by [`InMemoryPackageHostPortSubstitute`] constructors and mutators (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostSubstituteError {
    /// Underlying [`PackageHostDeclarationError`] surfaced via `Error::source`.
    Declaration(PackageHostDeclarationError),
    /// Underlying [`DeploymentIdentityError`] surfaced via `Error::source`.
    DeploymentIdentity(DeploymentIdentityError),
    /// Distinct seeded tarball records exceeded [`MAX_SUBSTITUTE_SEEDED_TARBALLS`].
    SeededTarballLimitExceeded {
        /// Attempted distinct tarball count.
        actual_count: usize,
        /// Inclusive maximum distinct tarball count.
        max_count: usize,
    },
    /// Distinct seeded `dist-tags` package entries exceeded [`MAX_SUBSTITUTE_PACKAGES`].
    SeededPackageLimitExceeded {
        /// Attempted distinct package count.
        actual_count: usize,
        /// Inclusive maximum distinct package count.
        max_count: usize,
    },
    /// Distinct seeded alias candidate keys exceeded [`MAX_SUBSTITUTE_SEEDED_ALIASES`].
    SeededAliasLimitExceeded {
        /// Attempted distinct alias key count.
        actual_count: usize,
        /// Inclusive maximum distinct alias key count.
        max_count: usize,
    },
    /// One package's `dist-tags` map exceeded `MAX_PACKUMENT_DIST_TAGS`.
    TooManySeededDistTags {
        /// Package whose dist-tags exceeded the ceiling.
        package_name: PackageName,
        /// Observed dist-tag entry count.
        actual_count: usize,
        /// Inclusive maximum dist-tag entry count.
        max_count: usize,
    },
    /// One alias key's candidate list exceeded `MAX_ALIAS_CANDIDATE_ENTRIES`.
    TooManySeededAliasCandidates {
        /// Alias key whose candidate list exceeded the ceiling.
        alias_key: PackageAliasKey,
        /// Observed candidate entry count.
        actual_count: usize,
        /// Inclusive maximum candidate entry count.
        max_count: usize,
    },
    /// Seeded key or package name belonged to a different [`PackageNamespaceIdentifier`] than the substitute.
    NamespaceMismatch {
        /// Substitute's declared package namespace.
        expected: PackageNamespaceIdentifier,
        /// Mismatched namespace carried by the incoming entry.
        actual: PackageNamespaceIdentifier,
    },
    /// Seeded tarball payload length lay outside `1..=MAX_TARBALL_RESPONSE_BYTES`.
    InvalidTarballBytesLength {
        /// Observed tarball byte length.
        actual_bytes: usize,
        /// Inclusive maximum tarball byte length.
        max_bytes: usize,
    },
    /// Seeded `package.json` slice was empty, oversized, non-UTF-8, or not a trimmed `{...}` JSON object.
    InvalidSeededPackageJson {
        /// Observed `package.json` byte length.
        byte_length: usize,
    },
    /// Seeded `SignedStatement` disagreed with the enclosing `alias_key` or tarball `integrity`.
    SeededStatementMismatch {
        /// Enclosing target alias key.
        alias_key: PackageAliasKey,
    },
    /// Configured `PreEffectMember` or `PostCustodyMember` outer-edge refusal carried a blank message.
    EmptyMemberFailureMessage,
}

pub(super) struct PackageHostSubstituteState {
    pub(super) namespace: PackageNamespaceIdentifier,
    pub(super) authority_scope: PackageHostAuthorityScope,
    pub(super) canonical_registry_host: CanonicalRegistryHost,
    pub(super) upstream_availability: UpstreamRegistryAvailability,
    pub(super) seeded_tarballs: SeededTarballMap,
    pub(super) seeded_dist_tags: SeededDistTagMap,
    pub(super) seeded_alias_candidates: SeededAliasCandidateMap,
    pub(super) outer_edge_refusal: Option<PackageHostSubstituteOuterEdgeRefusal>,
    pub(super) invocation_count: u64,
    pub(super) served_loopback_count: u64,
    pub(super) resolved_alias_count: u64,
    pub(super) synthesized_packument_count: u64,
    pub(super) refused_count: u64,
    pub(super) observed_operations: Vec<PackageHostOperationKind>,
}

/// Stateful in-memory [`crate::port::IPackageHostPort`] substitute simulating loopback serving, competing roots, outer-edge refusals, and offline packument synthesis (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-SUBSTITUTE-CONSTRUCT-AND-WIRE-VALID, BRANCH-SUBSTITUTE-STATE-MUTATION-AND-SNAPSHOT, BRANCH-SUBSTITUTE-INVOKE-LOOPBACK-READINESS-PACKUMENT-OR-TARBALL@v3
/// // Contract: InMemoryPackageHostPortSubstitute::try_new seals bounded state, serves GET /-/ping via IPackageHostPort::invoke, and records counts in snapshot().
/// // Arrange: default PackageHostSubstituteConstructorParams and a GET /-/ping PackageHostPortPayload.
/// // Act: construct substitute via try_new, invoke GET /-/ping through IPackageHostPort, decode the output, and inspect snapshot().
/// // Assert: output decodes to ReadinessAck and snapshot reports invocation_count == 1 and served_loopback_count == 1.
/// use std::collections::BTreeMap;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
/// };
/// use package_host_port::declaration::{
///     LoopbackOutboundResponseView, LoopbackRegistryProduct, PackageHostAuthorityScope,
///     PackageHostOperationKind, PackageNamespaceIdentifier, RawLoopbackRequestParams,
/// };
/// use package_host_port::port::{
///     IPackageHostPort, PackageHostInput, PackageHostPortParamsOverrides, PackageHostPortPayload,
///     VerifiedPackageHostOutputView, build_package_host_port_params,
/// };
/// use package_host_port::port_substitute::{
///     InMemoryPackageHostPortSubstitute, PackageHostSubstituteConstructorParamsOverrides,
///     build_package_host_substitute_constructor_params,
/// };
///
/// // Arrange
/// let substitute = InMemoryPackageHostPortSubstitute::try_new(
///     build_package_host_substitute_constructor_params(
///         PackageHostSubstituteConstructorParamsOverrides::default(),
///     ),
/// )?;
/// let params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
/// let request = LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
///     form_descriptor: params.expected_input_forms().loopback_request,
///     raw_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
/// })?;
/// let payload = PackageHostPortPayload {
///     idempotency_key: build_stage_idempotency_key(
///         StageIdempotencyKeyConstructorParamsOverrides::default(),
///     ),
///     input: PackageHostInput::ServeLoopbackRequest {
///         loopback_request: request,
///     },
///     single_use_inputs: BTreeMap::new(),
/// };
///
/// // Act
/// let mut future = substitute.invoke(params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let output = match Pin::as_mut(&mut future).poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => panic!("ready future unexpectedly returned Pending"),
/// };
/// let verified = output.decode_verified_output(params)?;
/// let snapshot = substitute.snapshot();
///
/// // Assert
/// assert_eq!(
///     verified,
///     VerifiedPackageHostOutputView::LoopbackResponse(
///         LoopbackOutboundResponseView::ReadinessAck {
///             namespace: PackageNamespaceIdentifier::Npm,
///             authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///         }
///     )
/// );
/// assert_eq!(snapshot.invocation_count, 1);
/// assert_eq!(snapshot.served_loopback_count, 1);
/// assert_eq!(
///     snapshot.observed_operations,
///     vec![PackageHostOperationKind::ServeLoopbackRequest]
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct InMemoryPackageHostPortSubstitute {
    pub(super) state: Mutex<PackageHostSubstituteState>,
}

/// Closed port-contract check identifier in strictly ascending `Ord` and [`Self::ALL`] order (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-PORT-CONTRACT-CHECK-SPELLING-AND-DEBUG
/// // Contract: PackageHostPortContractCheck::ALL ascends strictly by Ord, matches BTreeSet order, and maps every variant to its canonical snake-case name.
/// // Arrange: PackageHostPortContractCheck::ALL.
/// // Act: collect into a BTreeSet and project name() across all six variants.
/// // Assert: BTreeSet order matches ALL and names equal the six declared spellings.
/// use std::collections::BTreeSet;
///
/// use package_host_port::port_substitute::PackageHostPortContractCheck;
///
/// // Arrange
/// let all = PackageHostPortContractCheck::ALL;
///
/// // Act
/// let ordered: Vec<PackageHostPortContractCheck> =
///     all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(PackageHostPortContractCheck::name);
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     names,
///     [
///         "producer_and_consumer_contracts",
///         "loopback_readiness_and_serving",
///         "alias_order_independence_and_competing_roots",
///         "offline_and_online_packument_portability",
///         "direct_port_least_authority_and_recovery",
///         "unregistered_alias_and_boundary_refusal",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostPortContractCheck {
    /// Delegates to `run_package_host_producer_contract` and `run_package_host_consumer_contract`.
    ProducerAndConsumerContracts,
    /// Verifies `GET`/`HEAD` `/-/ping`, loopback packument serving, and verified tarball serving (`PR-01`).
    LoopbackReadinessAndServing,
    /// Verifies absent alias handling, candidate registration-order independence, decrypted-integrity fallback vs `SignedStatementOnly`, and competing-root fail-closed refusal (`PR-02`).
    AliasOrderIndependenceAndCompetingRoots,
    /// Verifies canonical HTTPS tarball URLs, online dangling `dist-tag` refusal, and offline `Outage` pruning (`PR-09`).
    OfflineAndOnlinePackumentPortability,
    /// Verifies direct `IPackageHostPort::invoke` least-authority enforcement and intact single-use move recovery (`XA-01`).
    DirectPortLeastAuthorityAndRecovery,
    /// Verifies unregistered tarball alias refusal and boundary refusal disposition (`XA-01`, `PR-01`).
    UnregisteredAliasAndBoundaryRefusal,
}

/// Adapter-agnostic dependency bundle for [`super::run_package_host_port_contract`] (`Clone`, secret-free `Debug`, `Send + Sync + 'static`).
#[derive(Clone)]
pub struct PackageHostPortContractDeps {
    /// Registered package-host call dependency table hosting the target member under test.
    pub call_deps: PackageHostCallDeps,
}

/// Static parameters controlling target member selection, bounded sample count, and deterministic `proptest` seed for [`super::run_package_host_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostPortContractParams {
    /// Target [`PackageHostIdentifier`] registered inside [`PackageHostPortContractDeps::call_deps`].
    pub identifier: PackageHostIdentifier,
    /// Sample count per form forwarded to the producer and consumer contract runners.
    pub cases_per_form: u16,
    /// Deterministic `32`-byte ChaCha seed forwarded to the producer and consumer contract runners.
    pub proptest_seed: [u8; 32],
}

/// Verification payload consumed by [`super::run_package_host_port_contract`] (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostPortContractPayload {
    /// Shared data-only contract seed corpus aligned with the target substitute's or adapter's fixtures.
    pub corpus: PackageHostContractSeedCorpus,
    /// Persisted malformed consumer regression fixtures replayed ahead of seeded `proptest` malformed samples.
    pub persisted_regressions: Vec<PackageHostConsumerRegressionCase>,
    /// Alias key absent from ledger and seeded alias candidates verifying `AbsentFromLedger` (`PR-02`).
    pub absent_alias_key: PackageAliasKey,
    /// Alias key absent from seeded/stored tarballs verifying unregistered tarball refusal (`PR-01`).
    pub unregistered_tarball_alias: PackageAliasKey,
    /// Unsigned decrypted-integrity alias query succeeding under `SignedStatementOrDecryptedIntegrity` and failing closed under `SignedStatementOnly` (`PR-02`).
    pub unsigned_decrypted_alias_query: AliasLookupQueryView,
    /// Online (`Available`) packument synthesis input verifying canonical URLs and complete `dist-tags` (`PR-09`).
    pub online_packument_input: PackumentSynthesisInputView,
    /// Offline (`Outage`) packument synthesis input carrying a dangling `dist-tag` pruned during `Outage` and refused during `Available` (`PR-09`).
    pub offline_packument_input: PackumentSynthesisInputView,
}

/// Success report returned by [`super::run_package_host_port_contract`] (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostPortContractReport {
    /// Verified package-host family member identifier.
    pub identifier: PackageHostIdentifier,
    /// Producer-contract verification report from [`crate::call::run_package_host_producer_contract`].
    pub producer_report: PackageHostProducerContractReport,
    /// Consumer-contract verification report from [`crate::call::run_package_host_consumer_contract`].
    pub consumer_report: PackageHostConsumerContractReport,
    /// Total direct port-contract cases verified via `saturating_add`.
    pub port_cases_verified: usize,
    /// Complete set of verified [`PackageHostPortContractCheck`] categories.
    pub verified_checks: BTreeSet<PackageHostPortContractCheck>,
}

/// Move-only uniquely owned thread-safe violation error returned by [`super::run_package_host_port_contract`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes; `XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Debug, PartialEq, Eq)]
pub enum PackageHostPortContractViolation {
    /// Producer or consumer contract runner returned a violation, preserved intact via `Error::source`.
    CallContract(PackageHostContractViolation),
    /// Target [`PackageHostIdentifier`] was absent from `deps.call_deps`.
    UnregisteredTargetMember {
        /// Unregistered package-host member identifier.
        identifier: PackageHostIdentifier,
    },
    /// Caller-supplied payload omitted required fixtures for `check`.
    EmptyFixtureCoverage {
        /// Port-contract check missing required fixtures.
        check: PackageHostPortContractCheck,
    },
    /// Encoding a fixture view into a boundary product failed.
    SampleEncoding {
        /// Port-contract check whose fixture failed encoding.
        check: PackageHostPortContractCheck,
        /// Underlying declaration error surfaced via `Error::source`.
        source: PackageHostDeclarationError,
    },
    /// Target port refused a case expected to succeed.
    ExpectedSuccessRefused {
        /// Port-contract check expecting `Ok`.
        check: PackageHostPortContractCheck,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Target port admitted a case expected to fail closed.
    ExpectedRefusalAdmitted {
        /// Port-contract check expecting refusal.
        check: PackageHostPortContractCheck,
        /// Operation kind that unexpectedly succeeded.
        operation_kind: PackageHostOperationKind,
    },
    /// Target port refused an invalid case with a disposition other than `expected`.
    UnexpectedRefusalDisposition {
        /// Port-contract check verifying refusal disposition.
        check: PackageHostPortContractCheck,
        /// Expected failure disposition.
        expected: PackageHostDisposition,
        /// Actual failure disposition returned by the port.
        actual: PackageHostDisposition,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Target port returned a decoded output view disagreeing with the checked contract invariant.
    UnexpectedOutputView {
        /// Port-contract check detecting the unexpected view.
        check: PackageHostPortContractCheck,
        /// Operation kind producing the unexpected view.
        operation_kind: PackageHostOperationKind,
    },
    /// Reversing `ledger_candidates` changed either the resolved `(asset_root, deployment_id, evidence_kind)` or the refused `CompetingAssetRoots` (`PR-02`).
    AliasOrderDependenceDetected {
        /// Target alias key exhibiting order dependence.
        alias_key: PackageAliasKey,
    },
    /// Competing or unverified `PR-02` alias refusal omitted `CompetingAliasRoots` detail.
    MissingCompetingRootsRefusal {
        /// Target alias key whose refusal omitted `competing_roots()`.
        alias_key: PackageAliasKey,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Portable packument synthesis violated canonical HTTPS tarball URL derivation or `Available`/`Outage` `dist-tags` rules (`PR-09`).
    PackumentPortabilityViolation {
        /// Package name violating portability semantics.
        package_name: PackageName,
        /// Upstream availability mode under which the violation occurred.
        upstream_availability: UpstreamRegistryAvailability,
    },
    /// Direct `IPackageHostPort::invoke` pre-effect refusal failed to recover misrouted `SingleUseWrapper` inputs intact by move (`XA-01`).
    DirectPortSingleUseRecoveryMismatch {
        /// Expected recovered single-use form descriptor map.
        expected_forms: PackageHostSingleUseFormMap,
        /// Actual recovered single-use form descriptor map.
        actual_forms: PackageHostSingleUseFormMap,
    },
}
