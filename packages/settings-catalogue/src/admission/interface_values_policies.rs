//! Validated seeding policies, network contract bindings, `Q17g` pairing policies, `LC-03` publisher issuance policies, `XA-11` trace export configs, bounded operational scalars, IPC endpoint configs, and the closed `49`-arm [`SettingValue`] union in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use cas_port::declaration::CasQuotaFormDescriptor;
use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
};
use ipc_port::declaration::{IpcEndpointLabel, IpcIdentifier, IpcPresenceConfirmationSurface};
use package_host_port::declaration::CanonicalRegistryHost;
use pairing_stage_port::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingStageIdentifier,
};
use payment_port::declaration::{CheckedPaymentAmount, PaymentFundingMode, PaymentIdentifier};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PaymentAssetId, PaymentAssetIdView,
    PrincipalId, SettlementTierIdentifier,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostCapacityQuota, SeedHostHoldingKind, SeedHostIdentifier,
    VoluntaryHoldingPolicy,
};
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    AdapterDeadlinesAndRetriesConfig, BandwidthLimitDescriptor, ChainNetworkProfileIdentifier,
    HedgedResolutionTimingConfig, IdleCpuLimitDescriptor, InstrumentationLevelIdentifier,
    LogLevelIdentifier, PeerConnectionLimitsConfig, PreParseIntakeBoundsConfig, SettingIdentifier,
    SettingsLoopbackPort, TraceExportTargetIdentifier, WorkerPoolSizesConfig,
};

use super::interface_identifiers::{
    ActiveTraceExportTarget, MetricsRetentionPreset, PublisherCatalogDisclosureKind,
    ValidatedPairingAntiGrindingPair,
};
use super::interface_values_paths::{
    ValidatedFirewallPortSelection, ValidatedHttpsEndpointUrl, ValidatedRpcEndpointList,
    ValidatedScheduleWindowList, ValidatedServiceEndpointUrl, ValidatedStoreRootPath,
    ValidatedTrackerUrlList,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum DecodedPrincipalBytes {
    EvmBytes20([u8; EVM_PRINCIPAL_ID_BYTES]),
    ProtocolBytes64([u8; BYTES64_IDENTIFIER_BYTES]),
}

/// Closed specification making `(Obligated, DoNotSeed)` unrepresentable by construction (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedObjectSeedingSpec {
    /// Obligated holding unconditionally required to seed.
    ObligatedSeed,
    /// Voluntary holding permitting any [`ObjectSeedingDirective`].
    Voluntary {
        /// Seeding directive applied to this voluntary holding.
        directive: ObjectSeedingDirective,
    },
}

/// Boundary constructor parameters for [`ValidatedObjectSeedingEntry::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedObjectSeedingEntryConstructorParams {
    /// Holding obligation class (`Obligated` or `Voluntary`).
    pub holding_kind: SeedHostHoldingKind,
    /// Requested seeding directive (`Seed` or `DoNotSeed`).
    pub directive: ObjectSeedingDirective,
}

/// Typed infallible constructor parameters for [`ValidatedObjectSeedingEntry::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedObjectSeedingEntrySpecParams {
    /// Closed valid seeding specification.
    pub spec: ValidatedObjectSeedingSpec,
}

/// Validated per-object seeding entry preserving obligated-holding seeding protection (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedObjectSeedingEntry {
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) directive: ObjectSeedingDirective,
}

/// Boundary constructor parameters for [`ValidatedPerObjectSeedingPolicy::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPerObjectSeedingPolicyConstructorParams {
    /// Default seeding directive applied to objects without an explicit root override.
    pub default_directive: ObjectSeedingDirective,
    /// Per-`bytes64`-root override map (`0..=MAX_PER_OBJECT_SEEDING_OVERRIDES`, refusing `[0_u8; 64]` keys).
    pub overrides: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], ValidatedObjectSeedingEntry>,
}

/// Typed infallible constructor parameters for [`ValidatedPerObjectSeedingPolicy::from_default_directive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DefaultPerObjectSeedingPolicyParams {
    /// Default seeding directive with an empty override map.
    pub default_directive: ObjectSeedingDirective,
}

/// Validated per-object seeding policy bounding per-root overrides and rejecting zeroed roots (`ST-03`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPerObjectSeedingPolicy {
    pub(super) default_directive: ObjectSeedingDirective,
    pub(super) overrides: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], ValidatedObjectSeedingEntry>,
}

/// Boundary constructor parameters for [`ValidatedNetworkContractBinding::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedNetworkContractBindingConstructorParams {
    /// Network profile whose chain and principal form govern this binding.
    pub network_profile: ChainNetworkProfileIdentifier,
    /// Registry contract principal matching `network_profile.principal_form()`.
    pub registry_contract: PrincipalId,
    /// Entitlement contract principal matching `network_profile.principal_form()` and distinct from `registry_contract`.
    pub entitlement_contract: PrincipalId,
    /// Optional non-zero `B_freeze` snapshot root (`None` on `Base`; `Option<non-zero [u8; 64]>` on `ChainPq`).
    pub b_freeze_snapshot_root: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Validated per-network contract address and optional `B_freeze` snapshot-root binding (`ST-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedNetworkContractBinding {
    pub(super) network_profile: ChainNetworkProfileIdentifier,
    pub(super) registry_contract: PrincipalId,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) registry_contract_bytes: DecodedPrincipalBytes,
    pub(super) entitlement_contract_bytes: DecodedPrincipalBytes,
    pub(super) b_freeze_snapshot_root: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Boundary constructor parameters for [`ValidatedNetworkContractBindings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedNetworkContractBindingsConstructorParams {
    /// Non-empty map of network profile to validated contract binding (`1..=MAX_NETWORK_CONTRACT_BINDINGS`).
    pub bindings: BTreeMap<ChainNetworkProfileIdentifier, ValidatedNetworkContractBinding>,
}

/// Typed infallible constructor parameters for [`ValidatedNetworkContractBindings::from_single`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleNetworkContractBindingParams {
    /// Single validated network contract binding.
    pub binding: ValidatedNetworkContractBinding,
}

/// Validated non-empty map of per-network contract bindings (`1..=6`, `ST-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedNetworkContractBindings {
    pub(super) bindings: BTreeMap<ChainNetworkProfileIdentifier, ValidatedNetworkContractBinding>,
}

/// Boundary constructor parameters for [`ValidatedDevicePairingPolicy::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedDevicePairingPolicyConstructorParams {
    /// Pairing stage member identifier (`Q17g`).
    pub pairing_stage: PairingStageIdentifier,
    /// Pairwise KEM cipher suite (`0x0042` or `0x0051`).
    pub kem_suite: PairingKemSuite,
    /// Reader-bootstrap anti-grinding commitment form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Daemon-owned interactive presence and SAS confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
}

/// Typed infallible constructor parameters for [`ValidatedDevicePairingPolicy::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedDevicePairingPolicySpecParams {
    /// Pairing stage member identifier (`Q17g`).
    pub pairing_stage: PairingStageIdentifier,
    /// Pairwise KEM cipher suite (`0x0042` or `0x0051`).
    pub kem_suite: PairingKemSuite,
    /// Narrowed valid anti-grinding and confirmation pair.
    pub anti_grinding_pair: ValidatedPairingAntiGrindingPair,
}

/// Validated `Q17g` device-pairing policy enforcing anti-grinding SAS compatibility (`ST-03`, `XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedDevicePairingPolicy {
    pub(super) pairing_stage: PairingStageIdentifier,
    pub(super) kem_suite: PairingKemSuite,
    pub(super) commit_reveal_form: PairingCommitRevealFormDescriptor,
    pub(super) sas_confirmation_form: PairingSasConfirmationFormDescriptor,
}

/// Boundary constructor parameters for [`ValidatedPricedPaymentBinding::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPricedPaymentBindingConstructorParams {
    /// Payment member (`Native` or `ContractAsset`).
    pub payment_member: PaymentIdentifier,
    /// Payment asset product matching `payment_member.expected_payment_asset_form()`.
    pub payment_asset_id: PaymentAssetId,
    /// Strictly positive minor-unit price.
    pub price: CheckedPaymentAmount,
    /// Payment funding mode (must admit nonzero payment: `BuyerSelfFunded`).
    pub funding_mode: PaymentFundingMode,
}

/// Validated buyer-funded nonzero payment binding for priced publisher issuance (`LC-03`, `ST-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPricedPaymentBinding {
    pub(super) payment_member: PaymentIdentifier,
    pub(super) payment_asset_id: PaymentAssetId,
    pub(super) payment_asset_view: PaymentAssetIdView,
    pub(super) price: CheckedPaymentAmount,
    pub(super) funding_mode: PaymentFundingMode,
}

/// Closed validated publisher issuance specification enforcing `LC-03` across `Base` and `Chain_PQ`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedPublisherIssuanceSpec {
    /// Package not offered for sale.
    NotAvailableForSale,
    /// Stage-1 `$0.00` public-plaintext catalog on `Base`.
    BaseZeroPricePublic {
        /// Whether each grant request requires explicit publisher approval.
        require_per_request_approval: bool,
    },
    /// Stage-1 public-plaintext project dogfood flow-proof priced catalog on `Base`.
    BaseProjectDogfoodFlowProof {
        /// Validated buyer-funded payment binding.
        payment: ValidatedPricedPaymentBinding,
        /// Whether each grant request requires explicit publisher approval.
        require_per_request_approval: bool,
    },
    /// Stage-2 unpriced catalog on `Chain_PQ` (public plaintext or confidential encrypted).
    ChainPqFree {
        /// Plaintext disclosure posture.
        disclosure: PublisherCatalogDisclosureKind,
        /// Whether each grant request requires explicit publisher approval.
        require_per_request_approval: bool,
    },
    /// Stage-2 priced catalog on `Chain_PQ` (public plaintext or confidential encrypted).
    ChainPqPriced {
        /// Plaintext disclosure posture.
        disclosure: PublisherCatalogDisclosureKind,
        /// Validated buyer-funded payment binding.
        payment: ValidatedPricedPaymentBinding,
        /// Whether each grant request requires explicit publisher approval.
        require_per_request_approval: bool,
    },
}

/// Boundary constructor parameters for [`ValidatedPublisherIssuancePolicy::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPublisherIssuancePolicyConstructorParams {
    /// Target chain (`Base` or `ChainPq`).
    pub target_chain: ChainIdentifier,
    /// Whether the publisher offers the package for sale.
    pub available_for_sale: bool,
    /// Catalog plaintext disclosure mode.
    pub disclosure: PublisherCatalogDisclosureKind,
    /// Optional `Base` catalog pricing policy (`Some` on `Base` when available; `None` on `ChainPq`).
    pub base_pricing_policy: Option<BaseCatalogPricingPolicy>,
    /// Optional validated buyer-funded payment binding.
    pub payment: Option<ValidatedPricedPaymentBinding>,
    /// Whether per-request publisher approval is required.
    pub require_per_request_approval: bool,
}

/// Typed infallible constructor parameters for [`ValidatedPublisherIssuancePolicy::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPublisherIssuanceSpecParams {
    /// Closed valid publisher issuance specification.
    pub spec: ValidatedPublisherIssuanceSpec,
}

/// Validated publisher issuance policy refusing confidential paid `Base` catalogs unconditionally (`LC-03`, `ST-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPublisherIssuancePolicy {
    pub(super) spec: ValidatedPublisherIssuanceSpec,
}

/// Closed validated trace export specification enforcing `XA-11` `0-RTT`-rejecting TLS 1.3.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedTraceExportSpec {
    /// Remote trace export disabled.
    Disabled,
    /// Remote trace export enabled over a `0-RTT`-rejecting TLS 1.3 profile and HTTPS endpoint.
    Enabled {
        /// Active remote trace export protocol (`OtlpGrpcTls13` or `OtlpHttpTls13`).
        target: ActiveTraceExportTarget,
        /// `XA-11` TLS 1.3 profile form descriptor.
        tls_profile_form: TlsProfileDescriptorFormDescriptor,
        /// Validated remote HTTPS collector endpoint URL.
        endpoint: ValidatedHttpsEndpointUrl,
    },
}

/// Boundary constructor parameters for [`ValidatedTraceExportConfig::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedTraceExportConfigConstructorParams {
    /// Target trace export protocol (`None`, `OtlpGrpcTls13`, or `OtlpHttpTls13`).
    pub target: TraceExportTargetIdentifier,
    /// Optional `XA-11` TLS 1.3 profile form descriptor (required iff `target != None`).
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional remote HTTPS collector endpoint URL (required iff `target != None`).
    pub endpoint: Option<ValidatedHttpsEndpointUrl>,
}

/// Typed infallible constructor parameters for [`ValidatedTraceExportConfig::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedTraceExportConfigSpecParams {
    /// Closed valid trace export specification.
    pub spec: ValidatedTraceExportSpec,
}

/// Validated `XA-11` trace export configuration (`XA-11`, `ST-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedTraceExportConfig {
    pub(super) target: TraceExportTargetIdentifier,
    pub(super) tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub(super) endpoint: Option<ValidatedHttpsEndpointUrl>,
}

/// Boundary constructor parameters for [`ValidatedMetricsRetentionHours::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedMetricsRetentionHoursConstructorParams {
    /// Candidate local metrics retention window in hours (`1..=8_760`).
    pub hours: u32,
}

/// Typed infallible constructor parameters for [`ValidatedMetricsRetentionHours::from_preset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MetricsRetentionPresetParams {
    /// Closed retention window preset.
    pub preset: MetricsRetentionPreset,
}

/// Validated local metrics retention duration in hours bounded to `1..=8_760` (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedMetricsRetentionHours {
    pub(super) hours: u32,
}

/// Boundary constructor parameters for [`ValidatedJobConcurrency::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedJobConcurrencyConstructorParams {
    /// Candidate maximum concurrent daemon jobs (`1..=128`).
    pub max_concurrent_jobs: u16,
}

/// Typed infallible constructor parameters for [`ValidatedJobConcurrency::from_worker_pool_sizes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobConcurrencyFromWorkerPoolParams {
    /// Validated [`WorkerPoolSizesConfig`] carrying an already-bounded `max_concurrent_jobs`.
    pub worker_pool_sizes: WorkerPoolSizesConfig,
}

/// Validated maximum concurrent daemon job limit bounded to `1..=128` (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedJobConcurrency {
    pub(super) max_concurrent_jobs: u16,
}

/// Boundary constructor parameters for [`ValidatedIpcEndpointConfig::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedIpcEndpointConfigConstructorParams {
    /// Platform IPC transport member (`UnixSocket` or `NamedPipe`).
    pub ipc_member: IpcIdentifier,
    /// Validated logical IPC endpoint label.
    pub endpoint_label: IpcEndpointLabel,
    /// Non-empty set of daemon-owned `XA-02` interactive presence confirmation surfaces.
    pub presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>,
}

/// Typed infallible constructor parameters for [`ValidatedIpcEndpointConfig::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedIpcEndpointConfigParams {
    /// Platform IPC transport member (`UnixSocket` or `NamedPipe`).
    pub ipc_member: IpcIdentifier,
    /// Validated logical IPC endpoint label.
    pub endpoint_label: IpcEndpointLabel,
    /// Primary required daemon-owned `XA-02` interactive presence confirmation surface.
    pub primary_presence_surface: IpcPresenceConfirmationSurface,
    /// Optional additional daemon-owned presence confirmation surfaces.
    pub additional_presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>,
}

/// Validated platform IPC endpoint configuration guaranteeing non-empty daemon-owned presence surfaces (`XA-02`, `ST-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedIpcEndpointConfig {
    pub(super) ipc_member: IpcIdentifier,
    pub(super) endpoint_label: IpcEndpointLabel,
    pub(super) presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>,
}

/// Boundary constructor parameters for [`SettingValue::try_new`] narrowing untrusted JSON entry values (`XA-01`, `ST-03`).
#[derive(Clone, Copy, Debug)]
pub struct SettingValueJsonConstructorParams<'a> {
    /// Target catalogue setting determining the expected [`crate::declaration::SettingValueDomainKind`].
    pub setting: SettingIdentifier,
    /// Raw untrusted `serde_json::Value` narrowed on entry.
    pub raw_value: &'a serde_json::Value,
}

/// Closed `49`-arm secret-free typed value union in exact bijection with [`crate::declaration::SettingValueDomainKind`] (`ST-01`, `ST-03`, `ST-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingValue {
    /// Repointable `ST-02` store-root directory path.
    StoreRootPath(ValidatedStoreRootPath),
    /// Plaintext CAS quota configuration.
    CasQuota(CasQuotaFormDescriptor),
    /// Ciphertext store capacity configuration.
    SeedHostQuota(SeedHostCapacityQuota),
    /// Secret-free boolean toggle.
    BooleanToggle(bool),
    /// Voluntary holding retention policy.
    VoluntaryHoldingPolicy(VoluntaryHoldingPolicy),
    /// Stage-1 `Base` or Stage-2 `Chain_PQ` network profile.
    ChainNetworkProfile(ChainNetworkProfileIdentifier),
    /// Quorum RPC endpoint list (`3..=16`).
    RpcEndpointList(ValidatedRpcEndpointList),
    /// Required remote HTTPS endpoint URL.
    EndpointUrl(ValidatedHttpsEndpointUrl),
    /// Per-network contract addresses and `B_freeze` snapshot roots.
    NetworkContractBindings(ValidatedNetworkContractBindings),
    /// Optional stricter local settlement tier.
    OptionalSettlementTier(Option<SettlementTierIdentifier>),
    /// Strict five-stage hedged `PR-03` timing configuration.
    HedgedResolutionTiming(HedgedResolutionTimingConfig),
    /// Unprivileged package-host loopback port.
    LoopbackPort(SettingsLoopbackPort),
    /// Package-manager redirect scope.
    RedirectScope(RedirectScope),
    /// Set of redirected package-manager members.
    RedirectMemberSet(BTreeSet<RedirectIdentifier>),
    /// Canonical upstream registry host URL.
    CanonicalRegistryHost(CanonicalRegistryHost),
    /// `RO-07` upload or download bandwidth limit.
    BandwidthLimit(BandwidthLimitDescriptor),
    /// `RO-07` idle-CPU limit.
    IdleCpuLimit(IdleCpuLimitDescriptor),
    /// Per-day seeding schedule windows (`0..=16`).
    ScheduleWindowList(ValidatedScheduleWindowList),
    /// Swarm listening port selection.
    FirewallPortSelection(ValidatedFirewallPortSelection),
    /// Host network interface binding scope.
    FirewallInterfaceScope(FirewallInterfaceScope),
    /// Automatic port-mapping policy.
    FirewallPortMappingPolicy(FirewallPortMappingPolicy),
    /// Consented host firewall rule policy.
    FirewallConsentPolicy(FirewallConsentPolicy),
    /// Active `seed-host-port` member.
    SeedHostMember(SeedHostIdentifier),
    /// Optional external `rqbit` HTTP/HTTPS service endpoint URL.
    OptionalEndpointUrl(Option<ValidatedServiceEndpointUrl>),
    /// Per-object seeding policy and overrides.
    ObjectSeedingDirective(ValidatedPerObjectSeedingPolicy),
    /// Enabled swarm transport member set.
    TransportMemberSet(BTreeSet<TransportIdentifier>),
    /// Enabled peer discovery member set.
    DiscoveryMemberSet(BTreeSet<DiscoveryIdentifier>),
    /// Discovery tracker URL list (`0..=32`).
    TrackerUrlList(ValidatedTrackerUrlList),
    /// Global and per-swarm peer connection limits.
    PeerConnectionLimits(PeerConnectionLimitsConfig),
    /// Selected `custody-port` member.
    CustodyMember(CustodyIdentifier),
    /// Local device authority role.
    DeviceRole(DeviceRole),
    /// Validated `Q17g` device-pairing policy.
    DevicePairingPolicy(ValidatedDevicePairingPolicy),
    /// Optional external wallet provider member.
    OptionalWalletMember(Option<WalletIdentifier>),
    /// Custody recovery mode.
    CustodyRecoveryMode(CustodyRecoveryMode),
    /// Validated `LC-03` publisher issuance policy.
    PublisherIssuancePolicy(ValidatedPublisherIssuancePolicy),
    /// Publisher proof-class preference.
    PublisherProofPreference(PublisherProofIdentifier),
    /// Privacy instrumentation level.
    InstrumentationLevel(InstrumentationLevelIdentifier),
    /// Informational first-run disclosure replay marker.
    DisclosureReplayAction,
    /// Software update release channel.
    UpdateChannel(ArtifactUpdateChannel),
    /// Enabled artifact verifier member set.
    ArtifactVerifierMemberSet(BTreeSet<ArtifactVerifierIdentifier>),
    /// Reserved unavailable MVP `account-link` consent marker.
    ReservedUnavailableConsent,
    /// Diagnostic log level.
    LogLevel(LogLevelIdentifier),
    /// Validated `XA-11` trace export configuration.
    TraceExportTarget(ValidatedTraceExportConfig),
    /// Validated local metrics retention duration in hours.
    MetricsRetention(ValidatedMetricsRetentionHours),
    /// Validated worker pool sizes.
    WorkerPoolSizes(WorkerPoolSizesConfig),
    /// Validated maximum concurrent daemon jobs.
    JobConcurrency(ValidatedJobConcurrency),
    /// Validated pre-parse intake byte ceilings.
    PreParseIntakeBounds(PreParseIntakeBoundsConfig),
    /// Validated adapter deadlines, retries, backoff, and shutdown drain ceiling.
    AdapterDeadlinesAndRetries(AdapterDeadlinesAndRetriesConfig),
    /// Validated platform IPC endpoint configuration.
    IpcEndpointConfig(ValidatedIpcEndpointConfig),
}
