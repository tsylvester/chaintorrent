//! Public closed-set identifiers, endpoint probe error, `IBaseCapabilityProbePort`, validated probe snapshot, and four-slot service-declaration reader and quorum-evaluation signatures for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;

use chain_port::declaration::{BaseRecipientArchiveEnvelopeForm, DistinctBaseContractPair};
use chain_port::error::ServiceDeclarationRefusal;
use chain_port::ledger_views::{BaseCatalogPricingPolicy, BaseSettlementReference};
use chain_port::port::{
    ReadServiceDeclarationFuture, ReadServiceDeclarationParams, ReadServiceDeclarationPayload,
    ReadServiceDeclarationReturn,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Eip155Caip2ChainId;
use protocol_products::key_commitment::{TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor};

use crate::settings::{BaseChainAdapterSettings, HttpsRpcEndpointUrl};

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseProbeDomain {
    /// Domain of [`BaseProbeDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`BaseEndpointProbeFailureKind`] (`"probe_failure"`, wire code `2_u8`).
    ProbeFailure,
    /// Domain of [`BaseCapabilityCheckKind`] (`"capability_check"`, wire code `3_u8`).
    CapabilityCheck,
}

/// Two-arm boundary admission return type for [`BaseProbeDomain`].
pub type BaseProbeDomainAdmissionReturn = Result<BaseProbeDomain, BaseProbeDomainAdmissionError>;

/// Secret-free boundary admission and HTTP status-code validation error for [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseProbeDomainAdmissionError {
    /// Candidate spelling matched no canonical name in `domain`.
    UnknownName {
        /// Closed domain that refused the candidate spelling.
        domain: BaseProbeDomain,
    },
    /// Candidate wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireCode {
        /// Closed domain that refused `wire_code`.
        domain: BaseProbeDomain,
        /// Reserved `0_u8` or out-of-range wire code.
        wire_code: u8,
    },
    /// Candidate optional HTTP status code lay outside valid HTTP `100..=599` status codes.
    InvalidHttpStatusCode {
        /// Rejected HTTP status code (`0` or outside `100..=599`).
        status_code: u16,
    },
}

/// Closed transport and wire failure classification for read-only `Base` endpoint capability probes (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseEndpointProbeFailureKind {
    /// Endpoint could not be reached over the network (`"unreachable"`, wire code `1_u8`).
    Unreachable,
    /// Endpoint probe exceeded its bounded per-call deadline (`"deadline_elapsed"`, wire code `2_u8`).
    DeadlineElapsed,
    /// Endpoint failed mandatory `0-RTT`-rejecting `XA-11@v2` TLS 1.3 verification (`"tls_rejected"`, wire code `3_u8`).
    TlsRejected,
    /// Endpoint returned a malformed or unparseable read-only capability payload (`"malformed_payload"`, wire code `4_u8`).
    MalformedPayload,
    /// Configured `Registry` or `AdapterRegistry` contract had no deployed code (`"missing_contract_code"`, wire code `5_u8`).
    MissingContractCode,
}

/// Two-arm boundary admission return type for [`BaseEndpointProbeFailureKind`].
pub type BaseEndpointProbeFailureKindAdmissionReturn =
    Result<BaseEndpointProbeFailureKind, BaseProbeDomainAdmissionError>;

/// Closed identifier naming each Stage-1 `Base` capability invariant verified on every endpoint snapshot (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseCapabilityCheckKind {
    /// Stage-1 `$0.00` public-plaintext / public dogfood pricing policy and disabled confidential paid catalogs (`"pricing_policy"`, wire code `1_u8`, `LC-03`, `S23`).
    PricingPolicy,
    /// Mandatory `LI-01` content terms and non-empty admitted content-terms form set (`"content_terms"`, wire code `2_u8`, `LI-01`).
    ContentTerms,
    /// Mandatory Day-1 `bytes64` `pq_key_commitment` and `ML-DSA-87` rotation self-signature guard (`"pq_key_anchor"`, wire code `3_u8`, `LC-01`, `X33@v2`).
    PqKeyAnchor,
    /// Active `RIP-7212` `P-256` attestation verification (`"rip7212_precompile"`, wire code `4_u8`, `LC08`).
    Rip7212Precompile,
    /// Disabled direct entitlement transfer/approval and enforced post-final-state reentrancy + `E_n` recording (`"delivery_guard"`, wire code `5_u8`, `LC-11`).
    DeliveryGuard,
    /// Dynamic unbounded supply without a protocol supply cap (`"unbounded_supply"`, wire code `6_u8`, `R10`).
    UnboundedSupply,
    /// State-locked `deployment_id` allocation (`"state_locked_deployment_id"`, wire code `7_u8`, `FF-04`).
    StateLockedDeploymentId,
    /// Non-empty admitted verifier, payment-asset, and archive-envelope form sets (`"declared_forms_non_empty"`, wire code `8_u8`).
    DeclaredFormsNonEmpty,
    /// Observed head reference satisfies `target_minimum_tier` (`"minimum_settlement_tier"`, wire code `9_u8`).
    MinimumSettlementTier,
}

/// Two-arm boundary admission return type for [`BaseCapabilityCheckKind`].
pub type BaseCapabilityCheckKindAdmissionReturn =
    Result<BaseCapabilityCheckKind, BaseProbeDomainAdmissionError>;

/// Boundary constructor parameters for [`BaseEndpointProbeError::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseEndpointProbeErrorConstructorParams {
    /// Closed probe failure classification.
    pub failure_kind: BaseEndpointProbeFailureKind,
    /// Optional HTTP status code (`100..=599` when `Some`).
    pub http_status_code: Option<u16>,
}

/// Two-arm boundary constructor return type for [`BaseEndpointProbeError::try_new`].
pub type BaseEndpointProbeErrorReturn =
    Result<BaseEndpointProbeError, BaseProbeDomainAdmissionError>;

/// Secret-free, uniquely owned, thread-safe endpoint probe error carried as opaque `member_source` inside [`ServiceDeclarationRefusal`] (`IC-05`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseEndpointProbeError {
    pub(super) failure_kind: BaseEndpointProbeFailureKind,
    pub(super) http_status_code: Option<u16>,
}

/// Per-endpoint read-only probe parameters passed to [`IBaseCapabilityProbePort::probe_base_endpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseEndpointProbeParams {
    /// Admitted HTTPS quorum RPC endpoint to probe.
    pub endpoint: HttpsRpcEndpointUrl,
    /// Expected `CAIP-2` `eip155:<chain_id>` chain identifier.
    pub expected_caip2_chain_id: Eip155Caip2ChainId,
    /// Expected distinct `20`-byte `Registry` and `AdapterRegistry` contract pair (`R-14`).
    pub contracts: DistinctBaseContractPair,
    /// Expected `0-RTT`-rejecting `XA-11@v2` TLS 1.3 profile form descriptor.
    pub expected_tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Bounded per-call deadline in milliseconds.
    pub call_deadline_millis: u64,
    /// Minimum settlement finality tier required for the observed head reference.
    pub target_minimum_tier: SettlementTierIdentifier,
}

/// Per-endpoint read-only probe payload passed to [`IBaseCapabilityProbePort::probe_base_endpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseEndpointProbePayload {
    /// Active validated `0-RTT`-rejecting `XA-11@v2` TLS 1.3 profile descriptor.
    pub active_tls_profile: TlsProfileDescriptor,
    /// Observation Unix timestamp in seconds.
    pub observed_now_unix_seconds: u64,
}

/// Endpoint-independent Stage-1 `Base` capability tuple projected for `2-of-3` quorum equivalence-class comparison.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseCapabilityConsensusKey {
    /// Observed numeric `eip155` chain ID.
    pub observed_chain_id: u64,
    /// Observed `20`-byte `Registry` contract principal (`R-14`).
    pub registry_contract: PrincipalId,
    /// Observed `20`-byte `AdapterRegistry` contract principal (`R-14`).
    pub adapter_registry_contract: PrincipalId,
    /// Admitted `Base` catalog pricing policies (`LC-03`, `S23`).
    pub admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>,
    /// Whether confidential paid catalogs are disabled (`LC-03`, `S23`).
    pub confidential_paid_catalogs_disabled: bool,
    /// Admitted `LI-01` content-terms form descriptors (`LI-01`).
    pub admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Whether mandatory `LI-01` content terms are enforced (`LI-01`).
    pub requires_mandatory_content_terms: bool,
    /// Whether Day-1 `bytes64` `pq_key_commitment` is required (`LC-01`, `X33@v2`).
    pub requires_day_one_pq_key_commitment: bool,
    /// Whether `ML-DSA-87` rotation self-signature guard is required (`LC-01`, `X33@v2`).
    pub requires_mldsa87_rotation_self_signature: bool,
    /// Whether `RIP-7212` `P-256` attestation verification is enabled (`LC08`).
    pub rip7212_p256_attestation_verifier_enabled: bool,
    /// Whether direct entitlement transfer and approval are disabled (`LC-11`).
    pub direct_entitlement_transfer_and_approval_disabled: bool,
    /// Whether post-final-state reentrancy and `E_n` envelope recording are enforced (`LC-11`).
    pub reentrancy_and_envelope_recording_enforced: bool,
    /// Whether dynamic unbounded supply is enabled (`R10`).
    pub dynamic_unbounded_supply_enabled: bool,
    /// Whether state-locked `deployment_id` allocation is enabled (`FF-04`).
    pub state_locked_deployment_id_allocation_enabled: bool,
    /// Admitted verifiable-delivery proof verifier forms.
    pub admitted_verifier_forms: BTreeSet<VerifierForm>,
    /// Admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Admitted recipient-delivery archive `E_n` envelope forms.
    pub admitted_archive_envelope_forms: BTreeSet<BaseRecipientArchiveEnvelopeForm>,
    /// Observed `XA-11@v2` TLS 1.3 profile form descriptor.
    pub observed_tls_profile_form: TlsProfileDescriptorFormDescriptor,
}

/// Boundary constructor parameters for [`BaseEndpointProbeSnapshot::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseEndpointProbeSnapshotConstructorParams {
    /// Probed HTTPS quorum RPC endpoint (must carry `BaseEndpointRole::QuorumRpc`).
    pub endpoint: HttpsRpcEndpointUrl,
    /// Observed non-zero numeric `eip155` chain ID.
    pub observed_chain_id: u64,
    /// Observed `Base` head settlement reference.
    pub observed_head_reference: BaseSettlementReference,
    /// Observed `20`-byte `Registry` contract principal (`R-14`).
    pub registry_contract: PrincipalId,
    /// Observed distinct `20`-byte `AdapterRegistry` contract principal (`R-14`).
    pub adapter_registry_contract: PrincipalId,
    /// Observed admitted `Base` catalog pricing policies (`LC-03`, `S23`).
    pub admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>,
    /// Whether confidential paid catalogs are disabled (`LC-03`, `S23`).
    pub confidential_paid_catalogs_disabled: bool,
    /// Observed admitted `LI-01` content-terms form descriptors (`LI-01`).
    pub admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Whether mandatory `LI-01` content terms are enforced (`LI-01`).
    pub requires_mandatory_content_terms: bool,
    /// Whether Day-1 `bytes64` `pq_key_commitment` is required (`LC-01`, `X33@v2`).
    pub requires_day_one_pq_key_commitment: bool,
    /// Whether `ML-DSA-87` rotation self-signature guard is required (`LC-01`, `X33@v2`).
    pub requires_mldsa87_rotation_self_signature: bool,
    /// Whether `RIP-7212` `P-256` attestation verification is enabled (`LC08`).
    pub rip7212_p256_attestation_verifier_enabled: bool,
    /// Whether direct entitlement transfer and approval are disabled (`LC-11`).
    pub direct_entitlement_transfer_and_approval_disabled: bool,
    /// Whether post-final-state reentrancy and `E_n` envelope recording are enforced (`LC-11`).
    pub reentrancy_and_envelope_recording_enforced: bool,
    /// Whether dynamic unbounded supply is enabled (`R10`).
    pub dynamic_unbounded_supply_enabled: bool,
    /// Whether state-locked `deployment_id` allocation is enabled (`FF-04`).
    pub state_locked_deployment_id_allocation_enabled: bool,
    /// Observed admitted verifiable-delivery proof verifier forms.
    pub admitted_verifier_forms: BTreeSet<VerifierForm>,
    /// Observed admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Observed admitted recipient-delivery archive `E_n` envelope forms.
    pub admitted_archive_envelope_forms: BTreeSet<BaseRecipientArchiveEnvelopeForm>,
    /// Observed `XA-11@v2` TLS 1.3 profile form descriptor.
    pub observed_tls_profile_form: TlsProfileDescriptorFormDescriptor,
}

/// Pre-validated typed parameters consumed by infallible [`BaseEndpointProbeSnapshot::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedBaseEndpointProbeSnapshotParams {
    /// Probed HTTPS quorum RPC endpoint.
    pub endpoint: HttpsRpcEndpointUrl,
    /// Validated non-zero numeric `eip155` chain ID.
    pub observed_chain_id: NonZeroU64,
    /// Observed `Base` head settlement reference.
    pub observed_head_reference: BaseSettlementReference,
    /// Validated distinct `20`-byte `Registry` and `AdapterRegistry` contract pair (`R-14`).
    pub contracts: DistinctBaseContractPair,
    /// Observed admitted `Base` catalog pricing policies (`LC-03`, `S23`).
    pub admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>,
    /// Whether confidential paid catalogs are disabled (`LC-03`, `S23`).
    pub confidential_paid_catalogs_disabled: bool,
    /// Observed admitted `LI-01` content-terms form descriptors (`LI-01`).
    pub admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Whether mandatory `LI-01` content terms are enforced (`LI-01`).
    pub requires_mandatory_content_terms: bool,
    /// Whether Day-1 `bytes64` `pq_key_commitment` is required (`LC-01`, `X33@v2`).
    pub requires_day_one_pq_key_commitment: bool,
    /// Whether `ML-DSA-87` rotation self-signature guard is required (`LC-01`, `X33@v2`).
    pub requires_mldsa87_rotation_self_signature: bool,
    /// Whether `RIP-7212` `P-256` attestation verification is enabled (`LC08`).
    pub rip7212_p256_attestation_verifier_enabled: bool,
    /// Whether direct entitlement transfer and approval are disabled (`LC-11`).
    pub direct_entitlement_transfer_and_approval_disabled: bool,
    /// Whether post-final-state reentrancy and `E_n` envelope recording are enforced (`LC-11`).
    pub reentrancy_and_envelope_recording_enforced: bool,
    /// Whether dynamic unbounded supply is enabled (`R10`).
    pub dynamic_unbounded_supply_enabled: bool,
    /// Whether state-locked `deployment_id` allocation is enabled (`FF-04`).
    pub state_locked_deployment_id_allocation_enabled: bool,
    /// Observed admitted verifiable-delivery proof verifier forms.
    pub admitted_verifier_forms: BTreeSet<VerifierForm>,
    /// Observed admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Observed admitted recipient-delivery archive `E_n` envelope forms.
    pub admitted_archive_envelope_forms: BTreeSet<BaseRecipientArchiveEnvelopeForm>,
    /// Observed `XA-11@v2` TLS 1.3 profile form descriptor.
    pub observed_tls_profile_form: TlsProfileDescriptorFormDescriptor,
}

/// Two-arm boundary constructor return type for [`BaseEndpointProbeSnapshot::try_new`].
pub type BaseEndpointProbeSnapshotReturn =
    Result<BaseEndpointProbeSnapshot, ServiceDeclarationRefusal>;

/// Validated read-only capability probe snapshot returned by one `Base` quorum RPC endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseEndpointProbeSnapshot {
    pub(super) endpoint: HttpsRpcEndpointUrl,
    pub(super) observed_chain_id: u64,
    pub(super) observed_head_reference: BaseSettlementReference,
    pub(super) registry_contract: PrincipalId,
    pub(super) adapter_registry_contract: PrincipalId,
    pub(super) admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>,
    pub(super) confidential_paid_catalogs_disabled: bool,
    pub(super) admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    pub(super) requires_mandatory_content_terms: bool,
    pub(super) requires_day_one_pq_key_commitment: bool,
    pub(super) requires_mldsa87_rotation_self_signature: bool,
    pub(super) rip7212_p256_attestation_verifier_enabled: bool,
    pub(super) direct_entitlement_transfer_and_approval_disabled: bool,
    pub(super) reentrancy_and_envelope_recording_enforced: bool,
    pub(super) dynamic_unbounded_supply_enabled: bool,
    pub(super) state_locked_deployment_id_allocation_enabled: bool,
    pub(super) admitted_verifier_forms: BTreeSet<VerifierForm>,
    pub(super) admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    pub(super) admitted_archive_envelope_forms: BTreeSet<BaseRecipientArchiveEnvelopeForm>,
    pub(super) observed_tls_profile_form: TlsProfileDescriptorFormDescriptor,
}

/// Direct two-arm return type for [`IBaseCapabilityProbePort::probe_base_endpoint`].
pub type BaseEndpointProbeReturn = Result<BaseEndpointProbeSnapshot, BaseEndpointProbeError>;

/// Heap-allocated `Send` future type for [`IBaseCapabilityProbePort::probe_base_endpoint`].
pub type BaseEndpointProbeFuture<'a> =
    Pin<Box<dyn Future<Output = BaseEndpointProbeReturn> + Send + 'a>>;

/// Cohesive `dyn`-compatible read-only pre-fold capability probe port across admitted `Base` HTTPS quorum RPC endpoints (`IC-05`, `XA-11@v2`).
pub trait IBaseCapabilityProbePort: Send + Sync {
    /// Probes one configured `Base` HTTPS quorum RPC endpoint strictly read-only without mutating on-chain state or holding locks across `.await`.
    fn probe_base_endpoint<'a>(
        &'a self,
        params: BaseEndpointProbeParams,
        payload: BaseEndpointProbePayload,
    ) -> BaseEndpointProbeFuture<'a>;
}

/// Collaborator bag passed to [`super::read_base_service_declaration`].
#[derive(Clone, Copy)]
pub struct BaseServiceDeclarationDeps<'a> {
    /// Injected `dyn`-compatible read-only capability probe port.
    pub probe_port: &'a dyn IBaseCapabilityProbePort,
}

/// Parameters passed to [`super::read_base_service_declaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseServiceDeclarationParams {
    /// Validated Stage-1 `Base` chain adapter settings.
    pub settings: BaseChainAdapterSettings,
    /// Pre-fold `IChainPort::read_service_declaration` parameters.
    pub request: ReadServiceDeclarationParams,
}

/// Payload passed to [`super::read_base_service_declaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseServiceDeclarationPayload {
    /// Pre-fold `IChainPort::read_service_declaration` payload.
    pub request: ReadServiceDeclarationPayload,
}

/// Standalone four-slot function signature for [`super::read_base_service_declaration`].
pub type ReadBaseServiceDeclarationFn = for<'a> fn(
    BaseServiceDeclarationDeps<'a>,
    BaseServiceDeclarationParams,
    BaseServiceDeclarationPayload,
) -> ReadServiceDeclarationFuture<'a>;

/// Pure collaborator bag passed to [`super::evaluate_base_probe_quorum`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseProbeQuorumDeps {}

/// Parameters passed to [`super::evaluate_base_probe_quorum`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseProbeQuorumParams {
    /// Validated Stage-1 `Base` chain adapter settings.
    pub settings: BaseChainAdapterSettings,
    /// Pre-fold `IChainPort::read_service_declaration` parameters.
    pub request: ReadServiceDeclarationParams,
}

/// Payload passed to [`super::evaluate_base_probe_quorum`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseProbeQuorumPayload {
    /// Collected per-endpoint read-only probe outcomes across configured quorum RPC endpoints.
    pub probe_outcomes: Vec<BaseEndpointProbeReturn>,
}

/// Standalone four-slot function signature for [`super::evaluate_base_probe_quorum`].
pub type EvaluateBaseProbeQuorumFn = fn(
    &BaseProbeQuorumDeps,
    BaseProbeQuorumParams,
    BaseProbeQuorumPayload,
) -> ReadServiceDeclarationReturn;
