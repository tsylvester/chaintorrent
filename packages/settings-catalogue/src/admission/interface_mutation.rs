//! Admission policy context, move-only `XA-02` presence nonce and caller authority, four-slot standalone admission types, and admitted outcome records in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use chain_port::declaration::PricedSettlementTier;
use custody_port::declaration::DeviceRole;
use firewall_port::declaration::FirewallPortMappingPolicy;
use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
use protocol_products::deployment_identity::{PrincipalId, SettlementTierIdentifier};
use seed_host_port::declaration::SeedHostIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    ChainNetworkProfileIdentifier, ForbiddenSettingKind, InstrumentationLevelIdentifier,
    ProtocolFixedFieldKind, SettingCatalogueEntry, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier, TraceExportTargetIdentifier,
};

use super::interface_values_paths::ValidatedStoreRootSet;
use super::interface_values_policies::{SettingValue, ValidatedPublisherIssuancePolicy};

/// Closed deployment settlement-tier floor making unpriced-only `Included` unrepresentable on priced deployments (`ST-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedDeploymentTierFloor {
    /// Unpriced deployment admitting any [`SettlementTierIdentifier`] including `Included`.
    Unpriced {
        /// Deployment's declared minimum settlement tier.
        minimum_tier: SettlementTierIdentifier,
    },
    /// Priced deployment restricted strictly to [`PricedSettlementTier`] (`Soft`, `Hard`, or `Settled`).
    Priced {
        /// Deployment's declared minimum priced settlement tier.
        minimum_tier: PricedSettlementTier,
    },
}

/// Boundary constructor parameters for [`SettingsAdmissionPolicyContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsAdmissionPolicyContextConstructorParams {
    /// Whether the active deployment is priced (`true` forbids `SettlementTierIdentifier::Included`).
    pub deployment_is_priced: bool,
    /// Deployment's declared minimum settlement tier floor.
    pub deployment_minimum_tier: SettlementTierIdentifier,
    /// Active local device authority role (`Root` or `Reader`).
    pub device_role: DeviceRole,
    /// Active chain network profile.
    pub current_network_profile: ChainNetworkProfileIdentifier,
    /// Active optional external wallet provider.
    pub current_external_wallet: Option<WalletIdentifier>,
    /// Active validated publisher issuance policy.
    pub current_publisher_issuance_policy: ValidatedPublisherIssuancePolicy,
    /// Whether `PCN-CACHE-ONLY-MODE` is currently active.
    pub current_cache_only_mode: bool,
    /// Whether automatic grant requests are currently enabled.
    pub current_automatic_grant_requests: bool,
    /// Whether ciphertext prefetching pending grants is currently enabled.
    pub current_prefetch_ciphertext: bool,
    /// Whether First Finder bootstrap is currently permitted.
    pub current_first_finder_bootstrap: bool,
    /// Active automatic port-mapping policy.
    pub current_port_mapping_policy: FirewallPortMappingPolicy,
    /// Active privacy instrumentation level.
    pub current_instrumentation_level: InstrumentationLevelIdentifier,
    /// Active remote trace export target identifier.
    pub current_trace_export_target: TraceExportTargetIdentifier,
    /// Active `seed-host-port` member.
    pub current_seed_host_member: SeedHostIdentifier,
    /// Whether an external `rqbit` HTTP endpoint is currently configured.
    pub current_rqbit_endpoint_present: bool,
    /// Active pairwise-distinct six-store-root `ST-02` set.
    pub current_store_roots: ValidatedStoreRootSet,
    /// Optional stage idempotency key propagated into `SettingsCatalogueFailureContext` and telemetry.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional lease fencing token propagated into `SettingsCatalogueFailureContext`.
    pub fencing_token: Option<FencingToken>,
}

/// Typed infallible constructor parameters for [`SettingsAdmissionPolicyContext::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSettingsAdmissionPolicyContextParams {
    /// Closed valid deployment pricing and minimum settlement-tier floor.
    pub tier_floor: ValidatedDeploymentTierFloor,
    /// Active local device authority role (`Root` or `Reader`).
    pub device_role: DeviceRole,
    /// Active chain network profile.
    pub current_network_profile: ChainNetworkProfileIdentifier,
    /// Active optional external wallet provider.
    pub current_external_wallet: Option<WalletIdentifier>,
    /// Active validated publisher issuance policy.
    pub current_publisher_issuance_policy: ValidatedPublisherIssuancePolicy,
    /// Whether `PCN-CACHE-ONLY-MODE` is currently active.
    pub current_cache_only_mode: bool,
    /// Whether automatic grant requests are currently enabled.
    pub current_automatic_grant_requests: bool,
    /// Whether ciphertext prefetching pending grants is currently enabled.
    pub current_prefetch_ciphertext: bool,
    /// Whether First Finder bootstrap is currently permitted.
    pub current_first_finder_bootstrap: bool,
    /// Active automatic port-mapping policy.
    pub current_port_mapping_policy: FirewallPortMappingPolicy,
    /// Active privacy instrumentation level.
    pub current_instrumentation_level: InstrumentationLevelIdentifier,
    /// Active remote trace export target identifier.
    pub current_trace_export_target: TraceExportTargetIdentifier,
    /// Active `seed-host-port` member.
    pub current_seed_host_member: SeedHostIdentifier,
    /// Whether an external `rqbit` HTTP endpoint is currently configured.
    pub current_rqbit_endpoint_present: bool,
    /// Active pairwise-distinct six-store-root `ST-02` set.
    pub current_store_roots: ValidatedStoreRootSet,
    /// Optional stage idempotency key propagated into `SettingsCatalogueFailureContext` and telemetry.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional lease fencing token propagated into `SettingsCatalogueFailureContext`.
    pub fencing_token: Option<FencingToken>,
}

/// Validated baseline policy context against which proposed mutations and snapshots are evaluated (`ST-01`, `ST-02`, `ST-03`, `SI-20`, `PCN-CACHE-ONLY-MODE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsAdmissionPolicyContext {
    pub(super) deployment_is_priced: bool,
    pub(super) deployment_minimum_tier: SettlementTierIdentifier,
    pub(super) device_role: DeviceRole,
    pub(super) current_network_profile: ChainNetworkProfileIdentifier,
    pub(super) current_external_wallet: Option<WalletIdentifier>,
    pub(super) current_publisher_issuance_policy: ValidatedPublisherIssuancePolicy,
    pub(super) current_cache_only_mode: bool,
    pub(super) current_automatic_grant_requests: bool,
    pub(super) current_prefetch_ciphertext: bool,
    pub(super) current_first_finder_bootstrap: bool,
    pub(super) current_port_mapping_policy: FirewallPortMappingPolicy,
    pub(super) current_instrumentation_level: InstrumentationLevelIdentifier,
    pub(super) current_trace_export_target: TraceExportTargetIdentifier,
    pub(super) current_seed_host_member: SeedHostIdentifier,
    pub(super) current_rqbit_endpoint_present: bool,
    pub(super) current_store_roots: ValidatedStoreRootSet,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) fencing_token: Option<FencingToken>,
}

/// Boundary constructor parameters for [`ValidatedPresenceConfirmationNonce::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ValidatedPresenceConfirmationNonceConstructorParams {
    /// Control surface where the presence-gated mutation entered.
    pub surface: SettingsSurfaceIdentifier,
    /// Optional target setting attributed on refusal.
    pub setting: Option<SettingIdentifier>,
    /// Optional setting scope attributed on refusal.
    pub scope: Option<SettingScopeIdentifier>,
    /// Candidate move-only [`SingleUseWrapper`] checked non-consumingly and preserved by move on refusal.
    pub wrapper: SingleUseWrapper,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) validated non-zero `32..=64`-byte `XA-02` presence confirmation nonce wrapper (`XA-02`).
pub struct ValidatedPresenceConfirmationNonce {
    pub(super) wrapper: SingleUseWrapper,
}

/// Move-only closed caller authority union pairing control principal and daemon-confirmed presence nonce (`XA-02`).
pub enum ValidatedCallerAuthority {
    /// Unauthenticated local caller restricted to read-only operations.
    AnyLocalCaller,
    /// Authenticated local control principal without interactive presence confirmation.
    ControlPrincipal {
        /// Authenticated caller principal identifier.
        principal: PrincipalId,
    },
    /// Authenticated local control principal backed by daemon-confirmed interactive `XA-02` local presence.
    ControlPrincipalWithPresence {
        /// Authenticated caller principal identifier.
        principal: PrincipalId,
        /// Daemon-owned interactive presence confirmation surface.
        confirmation_surface: IpcPresenceConfirmationSurface,
        /// Validated move-only presence confirmation nonce.
        presence_nonce: ValidatedPresenceConfirmationNonce,
    },
}

/// Boundary constructor parameters for [`SettingsAdmissionCaller::from_raw`].
pub struct RawSettingsAdmissionCallerParams {
    /// Control surface where the mutation entered (`Cli`, `Desktop`, `VscodeExtension`, or `Ipc`).
    pub surface: SettingsSurfaceIdentifier,
    /// Declared caller authority tier.
    pub authority_tier: IpcCallerAuthorityTier,
    /// Optional authenticated control principal.
    pub principal: Option<PrincipalId>,
    /// Optional daemon-owned interactive presence confirmation surface.
    pub confirmation_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional unvalidated move-only presence confirmation nonce wrapper.
    pub presence_nonce: Option<SingleUseWrapper>,
}

/// Typed infallible constructor parameters for [`SettingsAdmissionCaller::from_validated`].
pub struct ValidatedSettingsAdmissionCallerParams {
    /// Control surface where the mutation entered.
    pub surface: SettingsSurfaceIdentifier,
    /// Validated caller authority union.
    pub authority: ValidatedCallerAuthority,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) caller authority record passed into [`super::admit_settings_mutation`] (`XA-02`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03, XA-01, XA-02, BRANCH-CALLER-CONSTRUCTION, BRANCH-CALLER-SURFACE-AND-PRESENCE-RECOVERY
/// // Contract: SettingsAdmissionCaller exposes read-only surface, authority tier, principal, confirmation surface, and presence-nonce inspection accessors alongside consuming into_presence_nonce() recovery preserving held SingleUseWrapper unconsumed.
/// // Arrange: a 32-byte PresenceConfirmationNonce SingleUseWrapper wrapped inside a ValidatedPresenceConfirmationNonce and a ControlPrincipalWithPresence caller plus an AnyLocalCaller without a nonce.
/// // Act: inspect all read-only accessors and extract the nonce by move via into_presence_nonce().
/// // Assert: accessors match caller fields without reading nonce bytes; into_presence_nonce() returns Some(wrapper) unconsumed on the presence caller and None on AnyLocalCaller.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
///     SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use settings_catalogue::admission::{
///     SettingsAdmissionCaller, ValidatedCallerAuthority, ValidatedPresenceConfirmationNonce,
///     ValidatedPresenceConfirmationNonceConstructorParams, ValidatedSettingsAdmissionCallerParams,
/// };
/// use settings_catalogue::declaration::SettingsSurfaceIdentifier;
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 32,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: nonce_form,
///     material: SingleUseMaterial::Public(vec![0x5A_u8; 32]),
/// })?;
/// let nonce = ValidatedPresenceConfirmationNonce::try_new(
///     ValidatedPresenceConfirmationNonceConstructorParams {
///         surface: SettingsSurfaceIdentifier::Desktop,
///         setting: None,
///         scope: None,
///         wrapper,
///     },
/// )?;
/// let with_presence = SettingsAdmissionCaller::from_validated(
///     ValidatedSettingsAdmissionCallerParams {
///         surface: SettingsSurfaceIdentifier::Desktop,
///         authority: ValidatedCallerAuthority::ControlPrincipalWithPresence {
///             principal: principal.clone(),
///             confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///             presence_nonce: nonce,
///         },
///     },
/// );
/// let without_presence = SettingsAdmissionCaller::from_validated(
///     ValidatedSettingsAdmissionCallerParams {
///         surface: SettingsSurfaceIdentifier::Cli,
///         authority: ValidatedCallerAuthority::AnyLocalCaller,
///     },
/// );
///
/// // Act & Assert
/// assert_eq!(with_presence.surface(), SettingsSurfaceIdentifier::Desktop);
/// assert_eq!(
///     with_presence.authority_tier(),
///     IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
/// );
/// assert_eq!(with_presence.principal(), Some(&principal));
/// assert_eq!(
///     with_presence.confirmation_surface(),
///     Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)
/// );
/// assert!(with_presence.has_presence_nonce());
/// let recovered = with_presence
///     .into_presence_nonce()
///     .expect("presence nonce must be recovered unconsumed");
/// assert_eq!(
///     recovered.inspect_for_receipt(ReceiptInspectionParams {
///         accepted_form: nonce_form,
///     })?,
///     &[0x5A_u8; 32]
/// );
/// assert_eq!(without_presence.surface(), SettingsSurfaceIdentifier::Cli);
/// assert!(!without_presence.has_presence_nonce());
/// assert!(without_presence.into_presence_nonce().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SettingsAdmissionCaller {
    pub(super) surface: SettingsSurfaceIdentifier,
    pub(super) authority_tier: IpcCallerAuthorityTier,
    pub(super) principal: Option<PrincipalId>,
    pub(super) confirmation_surface: Option<IpcPresenceConfirmationSurface>,
    pub(super) presence_nonce: Option<SingleUseWrapper>,
}

/// Fieldless dependency bundle for pure pre-effect [`super::admit_settings_mutation`] (zero process-boundary port dependencies).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsAdmissionDeps {}

/// Move-only admission parameters pairing baseline policy context with caller authority (`XA-02`).
pub struct SettingsAdmissionParams {
    /// Validated baseline policy context.
    pub policy_context: SettingsAdmissionPolicyContext,
    /// Move-only caller authority and optional unconsumed presence nonce.
    pub caller: SettingsAdmissionCaller,
}

/// Closed proposed setting target union admitting declared settings, explicit refusals, or raw untrusted keys (`XA-01`, `ST-01`, `ST-03`, `ST-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposedSettingTarget {
    /// Declared catalogue setting identifier.
    Declared(SettingIdentifier),
    /// Protocol-fixed or hash-card field attempt.
    ProtocolFixed(ProtocolFixedFieldKind),
    /// Specification-forbidden setting attempt.
    Forbidden(ForbiddenSettingKind),
    /// Explicit secret material injection attempt.
    SecretAttempt {
        /// Optional secret material classification.
        material_kind: Option<SecretMaterialKind>,
        /// Optional secret custody classification.
        custody_class: Option<SecretCustodyClass>,
    },
    /// Raw untrusted setting key classified via [`super::SettingsAdmissionKeyClassification::classify`].
    RawKey(String),
}

/// Single proposed setting mutation pairing target and typed [`SettingValue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposedSettingUpdate {
    /// Target setting or raw untrusted key.
    pub target: ProposedSettingTarget,
    /// Candidate typed setting value.
    pub value: SettingValue,
}

/// Full proposed settings snapshot pairing declared setting entries with optional extra untrusted targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposedSettingsSnapshot {
    /// Proposed declared catalogue setting entries.
    pub entries: BTreeMap<SettingIdentifier, SettingValue>,
    /// Additional proposed targets checked fail-closed ahead of admission.
    pub extra_targets: Vec<ProposedSettingTarget>,
}

/// Closed payload union accepted by [`super::admit_settings_mutation`] (`XA-01`, `ST-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsAdmissionPayload {
    /// Typed single-setting update proposal.
    SingleUpdate(ProposedSettingUpdate),
    /// Typed full-snapshot import proposal (`settings.import`, unconditionally requiring `XA-02` local presence).
    FullSnapshot(ProposedSettingsSnapshot),
    /// Untrusted `serde_json::Value` envelope narrowed on entry.
    UntrustedBoundaryJson(serde_json::Value),
    /// Untrusted raw UTF-8 JSON bytes checked against [`super::MAX_RAW_ADMISSION_INPUT_BYTES`] ahead of parsing.
    UntrustedBoundaryBytes(Vec<u8>),
}

/// Admitted single-setting mutation record pairing identifier, catalogue metadata entry, and validated value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedSettingUpdate {
    pub(super) setting: SettingIdentifier,
    pub(super) entry: SettingCatalogueEntry,
    pub(super) value: SettingValue,
}

/// Boundary read-only constructor parameters for [`AdmittedSettingsSnapshot::try_new`] (`ST-01`, `ST-02`, `ST-03`, `ST-04`, `SI-20`, `PCN-CACHE-ONLY-MODE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedSettingsSnapshotConstructorParams {
    /// Proposed non-empty persisted setting entries map.
    pub entries: BTreeMap<SettingIdentifier, SettingValue>,
    /// Validated baseline admission policy context against which snapshot invariants are verified.
    pub policy_context: SettingsAdmissionPolicyContext,
    /// Invoking control surface for refusal context attribution.
    pub surface: SettingsSurfaceIdentifier,
}

/// Admitted full settings snapshot holding canonically ordered validated entries (`ST-03`, `ST-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedSettingsSnapshot {
    pub(super) entries: BTreeMap<SettingIdentifier, SettingValue>,
}

/// Closed admitted mutation outcome distinguishing single-setting updates from full-snapshot imports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmittedSettingsMutationOutcome {
    /// Single admitted setting update.
    SingleUpdate(AdmittedSettingUpdate),
    /// Full admitted settings snapshot.
    FullSnapshot(AdmittedSettingsSnapshot),
}

/// Owned fields extracted from [`AdmittedSettingsMutation::into_parts`] by move with zero cloning.
pub struct AdmittedSettingsMutationParts {
    /// Admitted single update or full snapshot outcome.
    pub outcome: AdmittedSettingsMutationOutcome,
    /// Effective validated pairwise-distinct six-store-root set.
    pub effective_store_roots: ValidatedStoreRootSet,
    /// Effective `PCN-CACHE-ONLY-MODE` state after applying the admitted mutation.
    pub effective_cache_only_mode: bool,
    /// Required least-authority IPC caller tier enforced for this mutation.
    pub required_authority_tier: IpcCallerAuthorityTier,
    /// Whether applying this mutation requires a daemon restart.
    pub requires_daemon_restart: bool,
    /// Whether applying this mutation requires an `ST-02` store-root migration job.
    pub requires_migration_job: bool,
    /// Unconsumed move-only `XA-02` presence confirmation nonce handed forward to the caller.
    pub presence_nonce: Option<SingleUseWrapper>,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) pre-effect admitted settings mutation returned by [`super::admit_settings_mutation`] (`ST-01`, `ST-02`, `ST-03`, `XA-02`, `SI-20`, `PCN-CACHE-ONLY-MODE`).
///
/// # Examples
///
/// ```
/// // Covers: ST-01, ST-02, ST-03, XA-02, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-ADMIT-SUCCESS
/// // Contract: admit_settings_mutation admits a valid single-setting update from an authenticated control principal, returning effective store roots, restart/migration flags, and preserving any handed presence nonce unconsumed.
/// // Arrange: a valid SettingsAdmissionPolicyContext over six distinct POSIX store roots, a ControlPrincipalWithPresence caller carrying a 32-byte PresenceConfirmationNonce, and a SingleUpdate setting UpstreamFallbackAllowed to false.
/// // Act: call admit_settings_mutation and inspect the returned AdmittedSettingsMutation accessors and into_parts().
/// // Assert: returns Ok with SingleUpdate(UpstreamFallbackAllowed, BooleanToggle(false)), required_authority_tier ControlPrincipal, zero restart/migration flags, and presence_nonce preserved unconsumed.
/// use std::collections::BTreeMap;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use custody_port::declaration::DeviceRole;
/// use firewall_port::declaration::FirewallPortMappingPolicy;
/// use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
/// use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
/// };
/// use seed_host_port::declaration::SeedHostIdentifier;
/// use settings_catalogue::admission::{
///     AdmittedSettingsMutationOutcome, ProposedSettingTarget, ProposedSettingUpdate, SettingValue,
///     SettingsAdmissionCaller, SettingsAdmissionDeps, SettingsAdmissionParams,
///     SettingsAdmissionPayload, SettingsAdmissionPolicyContext, ValidatedCallerAuthority,
///     ValidatedDeploymentTierFloor, ValidatedPresenceConfirmationNonce,
///     ValidatedPresenceConfirmationNonceConstructorParams, ValidatedPublisherIssuancePolicy,
///     ValidatedPublisherIssuanceSpec, ValidatedPublisherIssuanceSpecParams,
///     ValidatedSettingsAdmissionCallerParams, ValidatedSettingsAdmissionPolicyContextParams,
///     ValidatedStoreRootPath, ValidatedStoreRootPathConstructorParams, ValidatedStoreRootSet,
///     ValidatedStoreRootSetConstructorParams, admit_settings_mutation,
/// };
/// use settings_catalogue::declaration::{
///     ChainNetworkProfileIdentifier, InstrumentationLevelIdentifier, SettingIdentifier,
///     SettingsSurfaceIdentifier, TraceExportTargetIdentifier,
/// };
///
/// // Arrange
/// let mut roots = BTreeMap::new();
/// for (root, suffix) in [
///     (StoreRootKind::Config, "config"),
///     (StoreRootKind::PlaintextCas, "cas"),
///     (StoreRootKind::CiphertextStore, "ciphertext"),
///     (StoreRootKind::JobStore, "jobs"),
///     (StoreRootKind::LogsAndMetrics, "logs"),
///     (StoreRootKind::Temporary, "tmp"),
/// ] {
///     let path = ValidatedStoreRootPath::try_new(ValidatedStoreRootPathConstructorParams {
///         store_root: root,
///         path_syntax: PathSyntaxKind::PosixAbsolute,
///         raw_path: format!("/var/lib/chaintorrent/{suffix}"),
///     })?;
///     roots.insert(root, path);
/// }
/// let store_roots = ValidatedStoreRootSet::try_new(ValidatedStoreRootSetConstructorParams {
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     roots,
/// })?;
/// let policy_context = SettingsAdmissionPolicyContext::from_validated(
///     ValidatedSettingsAdmissionPolicyContextParams {
///         tier_floor: ValidatedDeploymentTierFloor::Unpriced {
///             minimum_tier: SettlementTierIdentifier::Included,
///         },
///         device_role: DeviceRole::Root,
///         current_network_profile: ChainNetworkProfileIdentifier::BaseMainnet,
///         current_external_wallet: None,
///         current_publisher_issuance_policy: ValidatedPublisherIssuancePolicy::from_validated(
///             ValidatedPublisherIssuanceSpecParams {
///                 spec: ValidatedPublisherIssuanceSpec::NotAvailableForSale,
///             },
///         ),
///         current_cache_only_mode: false,
///         current_automatic_grant_requests: false,
///         current_prefetch_ciphertext: false,
///         current_first_finder_bootstrap: false,
///         current_port_mapping_policy: FirewallPortMappingPolicy::Off,
///         current_instrumentation_level: InstrumentationLevelIdentifier::LocalOnly,
///         current_trace_export_target: TraceExportTargetIdentifier::None,
///         current_seed_host_member: SeedHostIdentifier::Owned,
///         current_rqbit_endpoint_present: false,
///         current_store_roots: store_roots,
///         stage_idempotency_key: None,
///         fencing_token: None,
///     },
/// );
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: 32,
///     },
///     material: SingleUseMaterial::Public(vec![0x42_u8; 32]),
/// })?;
/// let nonce = ValidatedPresenceConfirmationNonce::try_new(
///     ValidatedPresenceConfirmationNonceConstructorParams {
///         surface: SettingsSurfaceIdentifier::Cli,
///         setting: None,
///         scope: None,
///         wrapper,
///     },
/// )?;
/// let caller = SettingsAdmissionCaller::from_validated(ValidatedSettingsAdmissionCallerParams {
///     surface: SettingsSurfaceIdentifier::Cli,
///     authority: ValidatedCallerAuthority::ControlPrincipalWithPresence {
///         principal,
///         confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///         presence_nonce: nonce,
///     },
/// });
/// let deps = SettingsAdmissionDeps {};
/// let params = SettingsAdmissionParams { policy_context, caller };
/// let payload = SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
///     target: ProposedSettingTarget::Declared(SettingIdentifier::UpstreamFallbackAllowed),
///     value: SettingValue::BooleanToggle(false),
/// });
///
/// // Act
/// let admitted = admit_settings_mutation(&deps, params, payload)?;
/// let required_tier = admitted.required_authority_tier();
/// let restart = admitted.requires_daemon_restart();
/// let migration = admitted.requires_migration_job();
/// let cache_only = admitted.effective_cache_only_mode();
/// let has_nonce = admitted.has_presence_nonce();
/// let cas_root = admitted
///     .effective_store_roots()
///     .get(StoreRootKind::PlaintextCas)
///     .raw_path()
///     .to_owned();
/// assert!(matches!(
///     admitted.outcome(),
///     AdmittedSettingsMutationOutcome::SingleUpdate(_)
/// ));
/// let parts = admitted.into_parts();
///
/// // Assert
/// assert_eq!(required_tier, IpcCallerAuthorityTier::ControlPrincipal);
/// assert!(!restart);
/// assert!(!migration);
/// assert!(!cache_only);
/// assert!(has_nonce);
/// assert_eq!(cas_root, "/var/lib/chaintorrent/cas");
/// assert!(!parts.effective_cache_only_mode);
/// assert!(parts.presence_nonce.is_some());
/// match parts.outcome {
///     AdmittedSettingsMutationOutcome::SingleUpdate(update) => {
///         assert_eq!(update.setting(), SettingIdentifier::UpstreamFallbackAllowed);
///         assert_eq!(update.value(), &SettingValue::BooleanToggle(false));
///     }
///     AdmittedSettingsMutationOutcome::FullSnapshot(_) => {
///         panic!("expected SingleUpdate outcome");
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AdmittedSettingsMutation {
    pub(super) outcome: AdmittedSettingsMutationOutcome,
    pub(super) effective_store_roots: ValidatedStoreRootSet,
    pub(super) effective_cache_only_mode: bool,
    pub(super) required_authority_tier: IpcCallerAuthorityTier,
    pub(super) requires_daemon_restart: bool,
    pub(super) requires_migration_job: bool,
    pub(super) presence_nonce: Option<SingleUseWrapper>,
}
