//! Pre-fold read-only Stage-1 `Base` service-declaration reader over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::compatibility_suite`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`chain_forms_port::declaration`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], and [`chain_port::port`].
//!
//! This public node folder of `adapter-chain-base` sits directly above [`crate::settings`] with zero sibling transport, ABI, archive, adapter, vendor RPC, or TLS-runtime dependencies.
//! Ahead of the DAG fold, it opens a strictly read-only capability-probe session across the admitted HTTPS quorum RPC endpoints of `BaseChainAdapterSettings` through the injected `dyn`-compatible `IBaseCapabilityProbePort` seam, verifying `Base` `CAIP-2` `eip155:<chain_id>` identity, distinct `20`-byte `Registry` and `AdapterRegistry` contract bindings (`R-14`), Stage-1 `$0.00` public-plaintext plus optional public open-source dogfood policy with confidential paid catalogs disabled (`LC-03`, `S23`), mandatory `LI-01` content terms, `FF-04` state-locked `deployment_id` allocation, `R10` dynamic unbounded supply, `LC-11` delivery-only and reentrancy guards, `RIP-7212` `P-256` attestation verification (`LC08`), mandatory Day-1 `bytes64` `pq_key_commitment` with `ML-DSA-87` rotation self-signature guard (`LC-01`, `X33@v2`), `0-RTT`-rejecting `XA-11@v2` TLS 1.3 posture, and `2-of-3` quorum agreement (`REQUIRED_QUORUM_AGREEMENT_COUNT`).
//! On any pre-probe, TLS, reachability, chain-ID, contract-binding, capability-policy, or quorum-readiness failure it fails closed with `ServiceDeclarationRefusal` from [`chain_port::error`] (`IC-05`, `XA-04`), performing zero on-chain mutations, holding zero lock guards across `.await`, and exposing zero `From` conversion to `ChainError`.
//!
//! Requirements:
//! - `IC-05`
//! - `LC-01`
//! - `LC-03`
//! - `FF-04`
//! - `LI-01`
//! - `R10`
//! - `LC-11`
//! - `LC08`
//! - `S23`
//! - `R-14`
//! - `X33@v2`
//! - `XA-04`
//! - `XA-11@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations; zero raw secrets, private keys, or vendor handles; checked integer arithmetic on every quorum count and comparison; zero shared variant prefix or suffix across closed enums):
//! - Reused upstream constants and bounds (never redeclared locally):
//!   - `EVM_PRINCIPAL_ID_BYTES` (`20`) and `BYTES64_IDENTIFIER_BYTES` (`64`) from [`protocol_products::deployment_identity`]; `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`), `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`), and `CHAIN_OPERATION_DECLARATIONS` from [`chain_port::declaration`]; and `MIN_RPC_ENDPOINTS` (`3`), `MAX_RPC_ENDPOINTS` (`16`), `BASE_MAINNET_CHAIN_ID` (`8_453`), and `BASE_SEPOLIA_CHAIN_ID` (`84_532`) from [`crate::settings`].
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and distinct nonzero `wire_code` (`1_u8..=N_u8`; `0_u8` reserved and refused so zero-initialized or scrubbed memory never aliases a valid variant), total lowercase snake-case `const fn name(self) -> &'static str`, `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`, where `<Identifier>AdmissionReturn = Result<Self, BaseProbeDomainAdmissionError>`):
//!   - `BaseProbeDomain` (`BaseProbeDomainAdmissionReturn`; `Domain` `"domain"` at `1_u8`, `ProbeFailure` `"probe_failure"` at `2_u8`, `CapabilityCheck` `"capability_check"` at `3_u8`; `ALL: [Self; 3]`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set domain names as text, paired with `BaseProbeDomainAdmissionError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `UnknownName { domain: BaseProbeDomain }`, `UnrecognizedWireCode { domain: BaseProbeDomain, wire_code: u8 }`, `InvalidHttpStatusCode { status_code: u16 }`).
//!   - `BaseEndpointProbeFailureKind` (`BaseEndpointProbeFailureKindAdmissionReturn`; `Unreachable` `"unreachable"` at `1_u8`, `DeadlineElapsed` `"deadline_elapsed"` at `2_u8`, `TlsRejected` `"tls_rejected"` at `3_u8`, `MalformedPayload` `"malformed_payload"` at `4_u8`, `MissingContractCode` `"missing_contract_code"` at `5_u8`; `ALL: [Self; 5]`) classifying read-only endpoint probe transport and wire failures.
//!   - `BaseCapabilityCheckKind` (`BaseCapabilityCheckKindAdmissionReturn`; `PricingPolicy` `"pricing_policy"` at `1_u8`, `ContentTerms` `"content_terms"` at `2_u8`, `PqKeyAnchor` `"pq_key_anchor"` at `3_u8`, `Rip7212Precompile` `"rip7212_precompile"` at `4_u8`, `DeliveryGuard` `"delivery_guard"` at `5_u8`, `UnboundedSupply` `"unbounded_supply"` at `6_u8`, `StateLockedDeploymentId` `"state_locked_deployment_id"` at `7_u8`, `DeclaredFormsNonEmpty` `"declared_forms_non_empty"` at `8_u8`, `MinimumSettlementTier` `"minimum_settlement_tier"` at `9_u8`; `ALL: [Self; 9]`) identifying each Stage-1 `Base` capability invariant verified on every endpoint snapshot.
//! - Secret-free, uniquely owned, thread-safe endpoint probe error `BaseEndpointProbeError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero `From` conversion to `ChainError`, zero raw secrets or vendor error handles):
//!   - Private validated fields `failure_kind: BaseEndpointProbeFailureKind` and `http_status_code: Option<u16>`, constructed via `BaseEndpointProbeError::try_new(params: BaseEndpointProbeErrorConstructorParams) -> BaseEndpointProbeErrorReturn` (`Result<Self, BaseProbeDomainAdmissionError>`) or infallibly via `BaseEndpointProbeError::from_kind(kind: BaseEndpointProbeFailureKind) -> Self` (`http_status_code: None`), exposing `const fn failure_kind(self) -> BaseEndpointProbeFailureKind` and `const fn http_status_code(self) -> Option<u16>`.
//!   - Carried unchanged as the optional opaque `member_source` (`Box<dyn std::error::Error + Send + Sync + 'static>`) inside `ServiceDeclarationRefusal` from [`chain_port::error`] so callers can recover `&BaseEndpointProbeError` via `ServiceDeclarationRefusal::downcast_member_source_ref` (`IC-05`, `XA-04`).
//! - Cohesive `dyn`-compatible read-only pre-fold probe seam (`IBaseCapabilityProbePort: Send + Sync`, zero `Sized` bound, zero associated types or constants, zero generic methods, `&'a self` receiver, cancel-safe, zero lock guards across `.await`, zero on-chain mutations):
//!   - `BaseEndpointProbeParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub endpoint: HttpsRpcEndpointUrl`, `pub expected_caip2_chain_id: Eip155Caip2ChainId`, `pub contracts: DistinctBaseContractPair`, `pub expected_tls_profile_form: TlsProfileDescriptorFormDescriptor`, `pub call_deadline_millis: u64`, `pub target_minimum_tier: SettlementTierIdentifier`) over [`crate::settings`], [`protocol_products::intent_and_voucher_forms`], [`chain_port::declaration`], [`protocol_products::key_commitment`], and [`protocol_products::deployment_identity`].
//!   - `BaseEndpointProbePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub active_tls_profile: TlsProfileDescriptor`, `pub observed_now_unix_seconds: u64`) over [`protocol_products::key_commitment`].
//!   - `BaseEndpointProbeSnapshot` (`Clone`, `Debug`, `PartialEq`, `Eq`; private validated fields, constructed via `BaseEndpointProbeSnapshot::try_new(params: BaseEndpointProbeSnapshotConstructorParams) -> BaseEndpointProbeSnapshotReturn` (`Result<Self, ServiceDeclarationRefusal>`) and infallibly via `BaseEndpointProbeSnapshot::from_validated(params: ValidatedBaseEndpointProbeSnapshotParams) -> Self` with zero runtime checks and zero defaulted fields):
//!     - Encapsulates `endpoint: HttpsRpcEndpointUrl`, `observed_chain_id: u64`, `observed_head_reference: BaseSettlementReference` (from [`chain_port::ledger_views`]), `registry_contract: PrincipalId` and `adapter_registry_contract: PrincipalId` (`20`-byte `EvmBytes20` addresses from [`protocol_products::deployment_identity`], `R-14`), `admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>` and `confidential_paid_catalogs_disabled: bool` (`LC-03`, `S23`), `admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>` and `requires_mandatory_content_terms: bool` (`LI-01`), and `requires_day_one_pq_key_commitment: bool` plus `requires_mldsa87_rotation_self_signature: bool` (`LC-01`, `X33@v2`).
//!     - Also holds `rip7212_p256_attestation_verifier_enabled: bool` (`LC08`), `direct_entitlement_transfer_and_approval_disabled: bool` and `reentrancy_and_envelope_recording_enforced: bool` (`LC-11`), `dynamic_unbounded_supply_enabled: bool` (`R10`), `state_locked_deployment_id_allocation_enabled: bool` (`FF-04`), `admitted_verifier_forms: BTreeSet<VerifierForm>` (from [`protocol_products::delivery_statements`]), `admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>`, `admitted_archive_envelope_forms: BTreeSet<BaseRecipientArchiveEnvelopeForm>` (from [`chain_port::declaration`]), and `observed_tls_profile_form: TlsProfileDescriptorFormDescriptor` (`XA-11@v2`).
//!     - Exposes typed getters alongside `fn capability_consensus_key(&self) -> BaseCapabilityConsensusKey` projecting the endpoint-independent capability tuple compared for `2-of-3` quorum agreement (excluding `endpoint` and `observed_head_reference` so healthy nodes at adjacent block heights agree on identical service capabilities).
//!   - `BaseEndpointProbeReturn = Result<BaseEndpointProbeSnapshot, BaseEndpointProbeError>` and `BaseEndpointProbeFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = BaseEndpointProbeReturn> + Send + 'a>>`.
//!   - `pub trait IBaseCapabilityProbePort: Send + Sync` declaring one cohesive read-only method `fn probe_base_endpoint<'a>(&'a self, params: BaseEndpointProbeParams, payload: BaseEndpointProbePayload) -> BaseEndpointProbeFuture<'a>`.
//! - Primary four-slot pre-fold service-declaration reader (`read_base_service_declaration`, function type alias `ReadBaseServiceDeclarationFn`) and synchronous quorum-evaluation helper (`evaluate_base_probe_quorum`, function type alias `EvaluateBaseProbeQuorumFn`):
//!   - `BaseServiceDeclarationDeps<'a> { pub probe_port: &'a dyn IBaseCapabilityProbePort }` (`Clone`, `Copy`, manual `Debug` rendering descriptor-only summary).
//!   - `BaseServiceDeclarationParams { pub settings: BaseChainAdapterSettings, pub request: ReadServiceDeclarationParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::settings`] and [`chain_port::port`].
//!   - `BaseServiceDeclarationPayload { pub request: ReadServiceDeclarationPayload }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`chain_port::port`].
//!   - `pub fn read_base_service_declaration<'a>(deps: BaseServiceDeclarationDeps<'a>, params: BaseServiceDeclarationParams, payload: BaseServiceDeclarationPayload) -> ReadServiceDeclarationFuture<'a>` returning `ReadServiceDeclarationReturn` (`Result<ReadServiceDeclarationOutput, ServiceDeclarationRefusal>` from [`chain_port::port`] and [`chain_port::error`]):
//!     - Validates all pre-probe invariants fail-closed before touching `deps.probe_port` (zero network I/O on invalid chain, scope, release set, or TLS profile), then probes every configured `HttpsRpcEndpointUrl` in `params.settings.rpc_endpoints().endpoints()` strictly read-only with zero locks across `.await`, and delegates collected probe outcomes to `evaluate_base_probe_quorum`.
//!   - `BaseProbeQuorumDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `BaseProbeQuorumParams { pub settings: BaseChainAdapterSettings, pub request: ReadServiceDeclarationParams }`, `BaseProbeQuorumPayload { pub probe_outcomes: Vec<BaseEndpointProbeReturn> }`, and `pub fn evaluate_base_probe_quorum(deps: &BaseProbeQuorumDeps, params: BaseProbeQuorumParams, payload: BaseProbeQuorumPayload) -> ReadServiceDeclarationReturn`:
//!     - Enforces `XA-11@v2` TLS rejection across all outcomes, `EndpointUnreachable` when zero endpoints respond, chain-ID (`ChainIdMismatch`), `R-14` `20`-byte `Registry`/`AdapterRegistry` contract-binding (`ContractBindingInvalid`), Stage-1 `Base` capability policy (`LC-01`, `LC-03`, `FF-04`, `LI-01`, `R10`, `LC-11`, `LC08`, `S23`, `X33@v2`), and `2-of-3` (`REQUIRED_QUORUM_AGREEMENT_COUNT`) equivalence-class agreement (`QuorumReadinessInsufficient`).
//!     - Assembles `BaseServiceCapabilities` via `BaseServiceCapabilities::try_new` and `ChainMemberDeclaration` via `ChainMemberDeclaration::try_new` (binding `ChainIdentifier::Base`, `ChainFormsIdentifier::Evm` from [`chain_forms_port::declaration`], `DeploymentIdFormDescriptor::CanonicalBytes64`, `CHAIN_OPERATION_DECLARATIONS`, `ChainDeclaredEffect::ReadOnlyExternalView`, `ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery`, and `can_raise_post_admission_refusal == true`, compatible with `InputFingerprint` correlation over [`boundary_wrappers::idempotency_primitives`]), pairing it with the highest monotonic agreeing `BaseSettlementReference::into_settlement_reference()` in `ReadServiceDeclarationOutput`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for `BaseEndpointProbeErrorConstructorParams`, `BaseEndpointProbeParams`, `BaseEndpointProbePayload`, `BaseEndpointProbeSnapshotConstructorParams`, `ValidatedBaseEndpointProbeSnapshotParams`, `BaseEndpointProbeSnapshot`, `BaseServiceDeclarationParams`, `BaseServiceDeclarationPayload`, `BaseProbeQuorumDeps`, `BaseProbeQuorumParams`, and `BaseProbeQuorumPayload`.
//!   - Deterministic in-memory `IBaseCapabilityProbePort` substitute (`StubBaseCapabilityProbePort`, `StubBaseCapabilityProbePortOverrides`, `build_stub_base_capability_probe_port`) supporting scripted per-endpoint snapshots, partial 1-of-3 unreachable/stale faults, TLS rejections, chain-ID mismatches, contract-binding mismatches, and capability-flag violations without network I/O, plus standalone function mocks `mock_evaluate_base_probe_quorum` (`EvaluateBaseProbeQuorumFn`) and `mock_read_base_service_declaration` (`ReadBaseServiceDeclarationFn`).
//!
//! Branches (closed-set identifier `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `ALL` ordering across `BaseProbeDomain`, `BaseEndpointProbeFailureKind`, and `BaseCapabilityCheckKind`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `BaseProbeDomain`, `BaseEndpointProbeFailureKind`, or `BaseCapabilityCheckKind` is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=N_u8` (`0_u8` reserved outside `ALL`). Dependency: none. Outcome: returns the exact static spelling or nonzero `u8` wire code matching strictly ascending `ALL` and derived `Ord` order.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary text `name: &str` matches a canonical spelling in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `name` to its unique typed identifier variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<&str>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary text `name: &str` matches no canonical spelling in the target identifier's `ALL` slice (including empty, uppercase, padded, or unknown spellings). Decision: fails closed at the text intake boundary with the target `BaseProbeDomain`. Dependency: none. Outcome: returns `Err(BaseProbeDomainAdmissionError::UnknownName { domain })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: `wire_code: u8` matches a declared nonzero code in `1_u8..=N_u8` for the target closed set. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<u8>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `wire_code == 0_u8` or `wire_code > N_u8` for the target closed set. Decision: fails closed on reserved zero or out-of-range wire code. Dependency: none. Outcome: returns `Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode { domain, wire_code })`.
//!
//! Branches (`BaseEndpointProbeError::try_new`, `BaseEndpointProbeError::from_kind`, `BaseEndpointProbeSnapshot::try_new`, `BaseEndpointProbeSnapshot::from_validated`, and `BaseEndpointProbeSnapshot::capability_consensus_key`):
//! - `BRANCH-PROBE-ERROR-CONSTRUCT`: Condition: `BaseEndpointProbeError::try_new` receives `BaseEndpointProbeErrorConstructorParams { failure_kind, http_status_code }` (refusing `Some(0_u16)` or `Some(status)` outside `100_u16..=599_u16` with `InvalidHttpStatusCode`) or `BaseEndpointProbeError::from_kind` receives any `BaseEndpointProbeFailureKind`. Decision: admits valid optional HTTP status code or sets `None` without retaining raw vendor error strings or handles. Dependency: none. Outcome: returns `Ok(BaseEndpointProbeError)`, `Err(BaseProbeDomainAdmissionError::InvalidHttpStatusCode { status_code })`, or `BaseEndpointProbeError` directly on `from_kind`.
//! - `BRANCH-SNAPSHOT-TRY-NEW-INVALID-ENDPOINT-OR-CONTRACTS`: Condition: `params.endpoint.role() != BaseEndpointRole::QuorumRpc`, `params.observed_chain_id == 0`, or `DistinctBaseContractPair::try_new` fails on `(params.registry_contract, params.adapter_registry_contract)` (non-`EvmBytes20` width or identical `Registry` and `AdapterRegistry` addresses, `R-14`). Decision: enforces `QuorumRpc` endpoint role, nonzero chain ID, and distinct `20`-byte EVM contract addresses ahead of snapshot sealing. Dependency: `HttpsRpcEndpointUrl::role` from [`crate::settings`] and `DistinctBaseContractPair::try_new` from [`chain_port::declaration`]. Outcome: returns `Err(ServiceDeclarationRefusal)` carrying `ChainIdMismatch` (on zero chain ID) or `ContractBindingInvalid` (on invalid/identical contract pair) or `CapabilityPolicyViolation` (on non-quorum endpoint role).
//! - `BRANCH-SNAPSHOT-TRY-NEW-VALID`: Condition: `params.endpoint.role() == BaseEndpointRole::QuorumRpc`, `params.observed_chain_id >= 1`, and `DistinctBaseContractPair::try_new` validates `(params.registry_contract, params.adapter_registry_contract)`. Decision: delegates to `BaseEndpointProbeSnapshot::from_validated`. Dependency: `DistinctBaseContractPair::try_new` and `BaseEndpointProbeSnapshot::from_validated`. Outcome: returns `Ok(BaseEndpointProbeSnapshot)`.
//! - `BRANCH-SNAPSHOT-FROM-VALIDATED-AND-CONSENSUS-KEY`: Condition: `BaseEndpointProbeSnapshot::from_validated` receives `ValidatedBaseEndpointProbeSnapshotParams` or `capability_consensus_key(&self)` is called on a validated snapshot. Decision: moves validated fields directly with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulted fields, and projects the endpoint-independent `BaseCapabilityConsensusKey` for `2-of-3` quorum comparison. Dependency: none. Outcome: returns `BaseEndpointProbeSnapshot` or `BaseCapabilityConsensusKey`.
//!
//! Branches (`read_base_service_declaration`):
//! - `BRANCH-READ-PREPROBE-CHAIN-OR-CHAIN-ID-MISMATCH`: Condition: `params.request.expected_chain != ChainIdentifier::Base` or `payload.request.expected_caip2_chain_id != *params.settings.caip2_chain_id().as_caip2_chain_id()`. Decision: refuses non-`Base` chain targets or mismatched `CAIP-2` `eip155:<chain_id>` identities strictly before invoking `deps.probe_port` (zero network I/O, `IC-05`, `LC-01`). Dependency: `BaseChainAdapterSettings::caip2_chain_id` from [`crate::settings`], `Caip2ChainId::chain_id` from [`protocol_products::intent_and_voucher_forms`], and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`]. Outcome: returns `Err(ServiceDeclarationRefusal)` (`ChainIdMismatch { expected_chain: ChainIdentifier::Base, observed_chain_id }`, `member_source: None`).
//! - `BRANCH-READ-PREPROBE-SCOPE-OR-RELEASE-SET-REFUSAL`:
//!   Condition: `params.request.required_access_scope.chain_identifier() != ChainIdentifier::Base`, `params.request.required_access_scope.caip2_chain_id() != params.settings.caip2_chain_id().as_caip2_chain_id()`, `!params.request.required_access_scope.admits_operation(ChainOperation::ReadServiceDeclaration)`, `params.request.release_compatibility_form != ReleaseCompatibilitySetFormDescriptor::DualStage`, or `payload.request.release_compatibility_set` is `Some(set)` failing `set.decode_receipt(ReleaseCompatibilitySetReceiptParams { accepted_form: ReleaseCompatibilitySetFormDescriptor::DualStage })`.
//!   Decision: enforces holder least-authority scope admission and Stage-1 `DualStage` release compatibility set conformance strictly before invoking `deps.probe_port` (zero network I/O, `IC-05`, `XA-04`).
//!   Dependency: `ChainAccessScope::{chain_identifier, caip2_chain_id, admits_operation}` from [`chain_port::declaration`], `ReleaseCompatibilitySetProduct::decode_receipt` from [`protocol_products::compatibility_suite`], and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`].
//!   Outcome: returns `Err(ServiceDeclarationRefusal)` (`CapabilityPolicyViolation`, using `release_form: None` when `PostQuantumOnly` was requested and `release_form: Some(DualStage)` when a `DualStage` set failed `decode_receipt`).
//! - `BRANCH-READ-PREPROBE-TLS-PROFILE-REFUSAL`:
//!   Condition: `params.request.expected_tls_profile_form != params.settings.tls_profile_form()`, or `payload.request.active_tls_profile` is `Some(profile)` whose `form_descriptor() != params.settings.tls_profile_form()` or whose `profile.decode_receipt(TlsProfileDescriptorReceiptParams { accepted_form: params.settings.tls_profile_form() })` fails (such as `0-RTT` early data enabled, classical-only ECDHE, or `KyberDraft`).
//!   Decision: verifies `0-RTT`-rejecting `XA-11@v2` TLS 1.3 profile alignment strictly before invoking `deps.probe_port` (zero network I/O).
//!   Dependency: `BaseChainAdapterSettings::tls_profile_form` from [`crate::settings`], `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`], and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`].
//!   Outcome: returns `Err(ServiceDeclarationRefusal)` (`TlsProfileRejected { expected_profile_form: params.settings.tls_profile_form() }`, `member_source: None`).
//! - `BRANCH-READ-PROBE-AND-DELEGATE-QUORUM`: Condition: all pre-probe chain, scope, release-set, and `XA-11@v2` TLS checks succeed. Decision: probes each configured `HttpsRpcEndpointUrl` in `params.settings.rpc_endpoints().endpoints()` via `deps.probe_port.probe_base_endpoint` under `params.settings.retry_and_deadline().call_deadline_millis()` with zero on-chain mutations and zero lock guards held across `.await`, collects all `BaseEndpointProbeReturn` outcomes, and delegates quorum verification and declaration assembly to `evaluate_base_probe_quorum`. Dependency: `IBaseCapabilityProbePort::probe_base_endpoint` and `evaluate_base_probe_quorum`. Outcome: returns `evaluate_base_probe_quorum`'s exact `ReadServiceDeclarationReturn` (`Ok(ReadServiceDeclarationOutput)` or `Err(ServiceDeclarationRefusal)`).
//!
//! Branches (`evaluate_base_probe_quorum`):
//! - `BRANCH-QUORUM-TLS-REJECTED`: Condition: any outcome in `payload.probe_outcomes` is `Err(err)` with `err.failure_kind() == BaseEndpointProbeFailureKind::TlsRejected`, or any `Ok(snapshot)` reports `snapshot.observed_tls_profile_form() != params.settings.tls_profile_form()`. Decision: fails closed on any `XA-11@v2` TLS handshake or profile mismatch across the configured endpoint set so a downgraded or `0-RTT`-permitting endpoint is never silently ignored. Dependency: `BaseEndpointProbeError::failure_kind`, `BaseEndpointProbeSnapshot::observed_tls_profile_form`, and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`]. Outcome: returns `Err(ServiceDeclarationRefusal)` (`TlsProfileRejected { expected_profile_form }`, carrying `Some(Box::new(err))` as `member_source` when raised by transport).
//! - `BRANCH-QUORUM-ALL-ENDPOINTS-UNREACHABLE`: Condition: zero outcomes are `TlsRejected`, and zero outcomes in `payload.probe_outcomes` are `Ok(snapshot)` (all configured RPC endpoints failed with `Unreachable`, `DeadlineElapsed`, `MalformedPayload`, or `MissingContractCode`). Decision: classifies complete endpoint outage as `EndpointUnreachable` with `configured_endpoint_count` from `params.settings.quorum_endpoint_count()` and `reachable_endpoint_count == 0` (`IC-05`, `XA-04`). Dependency: `VerifiedUnreachableEndpoints::from_valid` and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`]. Outcome: returns `Err(ServiceDeclarationRefusal)` (`EndpointUnreachable`, carrying the first `BaseEndpointProbeError` as opaque `member_source`).
//! - `BRANCH-QUORUM-CHAIN-ID-MISMATCH`: Condition: at least one endpoint returned `Ok(snapshot)`, no `TlsRejected` occurred, and every reachable snapshot reports `snapshot.observed_chain_id() != params.settings.caip2_chain_id().chain_id()`. Decision: fails closed with exact observed chain ID before contract or capability admission (`IC-05`, `LC-01`). Dependency: `BaseChainAdapterSettings::caip2_chain_id` from [`crate::settings`] and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`]. Outcome: returns `Err(ServiceDeclarationRefusal)` (`ChainIdMismatch { expected_chain: ChainIdentifier::Base, observed_chain_id: Some(observed_chain_id) }`).
//! - `BRANCH-QUORUM-CONTRACT-BINDING-INVALID`: Condition: at least one reachable snapshot matches `caip2_chain_id`, and every chain-ID-matching snapshot disagrees with `params.settings.registry_contract()` or `params.settings.adapter_registry_contract()` (`R-14`). Decision: refuses misbound `Registry` or `AdapterRegistry` `20`-byte EVM contract addresses (`R-14`, `IC-05`). Dependency: `BaseChainAdapterSettings::{registry_contract, adapter_registry_contract}` from [`crate::settings`] and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`]. Outcome: returns `Err(ServiceDeclarationRefusal)` (`ContractBindingInvalid { principal_form: PrincipalIdFormDescriptor::EvmBytes20, contract_principal: Some(offending_principal) }`).
//! - `BRANCH-QUORUM-CAPABILITY-POLICY-VIOLATION`:
//!   Condition: at least one reachable snapshot matches chain ID and `R-14` contracts, and every such snapshot violates one or more Stage-1 `Base` capability invariants: missing `BaseCatalogPricingPolicy::PublicPlaintextZeroPrice`, missing any policy in `params.settings.admitted_pricing_policies()`, `!confidential_paid_catalogs_disabled` (`LC-03`, `S23`), `!requires_mandatory_content_terms` or empty `admitted_content_terms_forms` (`LI-01`), `!requires_day_one_pq_key_commitment` or `!requires_mldsa87_rotation_self_signature` (`LC-01`, `X33@v2`), `!rip7212_p256_attestation_verifier_enabled` (`LC08`), `!direct_entitlement_transfer_and_approval_disabled` or `!reentrancy_and_envelope_recording_enforced` (`LC-11`), `!dynamic_unbounded_supply_enabled` (`R10`), `!state_locked_deployment_id_allocation_enabled` (`FF-04`), empty verifier/payment-asset/archive-envelope sets, or `observed_head_reference` below `params.request.target_minimum_tier`.
//!   Decision: fails closed on any unmet Stage-1 `Base` protocol invariant with zero mutations.
//!   Dependency: `BaseChainAdapterSettings::admitted_pricing_policies` from [`crate::settings`], `SettlementReference::satisfies_minimum_tier` from [`chain_port::ledger_views`], and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`].
//!   Outcome: returns `Err(ServiceDeclarationRefusal)` (`CapabilityPolicyViolation { release_form: Some(DualStage), hash_card_form: None, declaration_error: None }`).
//! - `BRANCH-QUORUM-INSUFFICIENT-AGREEMENT`: Condition: at least one reachable snapshot satisfies all Stage-1 `Base` invariants, and the largest equivalence class grouped by `BaseEndpointProbeSnapshot::capability_consensus_key` has cardinality `< REQUIRED_QUORUM_AGREEMENT_COUNT` (`2`, including when only one endpoint is reachable or two reachable endpoints disagree on admitted policies or forms). Decision: refuses uncorroborated single-endpoint or split-quorum declarations using checked `usize::checked_add` and `u8::try_from` counting (`IC-05`, `XA-04`). Dependency: `BaseEndpointProbeSnapshot::capability_consensus_key`, `VerifiedQuorumReadinessDeficit::try_new`, and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`]. Outcome: returns `Err(ServiceDeclarationRefusal)` (`QuorumReadinessInsufficient { configured_endpoint_count, agreeing_endpoint_count, required_endpoint_count: REQUIRED_QUORUM_AGREEMENT_COUNT }`).
//! - `BRANCH-QUORUM-DECLARATION-INVARIANT-REFUSAL`: Condition: `>= REQUIRED_QUORUM_AGREEMENT_COUNT` (`2`) endpoints agree on a valid Stage-1 `Base` capability set, and constructing `BaseServiceCapabilities::try_new` or `ChainMemberDeclaration::try_new` returns `Err(declaration_error)`. Decision: preserves `ChainDeclarationError` unchanged inside `ServiceDeclarationRefusal` (`IC-05`, `XA-04`). Dependency: `BaseServiceCapabilities::try_new` and `ChainMemberDeclaration::try_new` from [`chain_port::declaration`], and `ServiceDeclarationRefusal::from_valid` from [`chain_port::error`]. Outcome: returns `Err(ServiceDeclarationRefusal)` (`DeclarationInvariantRejected { declaration_error }`).
//! - `BRANCH-QUORUM-ADMIT-SUCCESS`:
//!   Condition: `>= REQUIRED_QUORUM_AGREEMENT_COUNT` (`2`) endpoints agree on identical validated Stage-1 `Base` capabilities (even when up to one other endpoint is unreachable or lagging), and `BaseServiceCapabilities::try_new` plus `ChainMemberDeclaration::try_new` succeed.
//!   Decision: selects the highest monotonic `BaseSettlementReference` among agreeing quorum endpoints, widens it via `BaseSettlementReference::into_settlement_reference`, and binds `ChainMemberDeclaration` (`ChainIdentifier::Base`, `ChainFormsIdentifier::Evm`, `DeploymentIdFormDescriptor::CanonicalBytes64`, `CHAIN_OPERATION_DECLARATIONS`, `ChainDeclaredEffect::ReadOnlyExternalView`, `ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery`, `can_raise_post_admission_refusal == true`) into `ReadServiceDeclarationOutput` with zero on-chain mutations.
//!   Dependency: `BaseServiceCapabilities::try_new`, `BaseRecipientArchiveEnvelopeForm::into_envelope_form`, and `ChainMemberDeclaration::try_new` from [`chain_port::declaration`], and `BaseSettlementReference::into_settlement_reference` from [`chain_port::ledger_views`].
//!   Outcome: returns `Ok(ReadServiceDeclarationOutput { member_declaration, observed_head_reference })`.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_quorum;
mod quorum;
mod reader;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_quorum;
#[cfg(test)]
mod test_reader;
mod values;

use chain_port::port::{ReadServiceDeclarationFuture, ReadServiceDeclarationReturn};

pub use self::interface::{
    BaseCapabilityCheckKind, BaseCapabilityCheckKindAdmissionReturn, BaseCapabilityConsensusKey,
    BaseEndpointProbeError, BaseEndpointProbeErrorConstructorParams, BaseEndpointProbeErrorReturn,
    BaseEndpointProbeFailureKind, BaseEndpointProbeFailureKindAdmissionReturn,
    BaseEndpointProbeFuture, BaseEndpointProbeParams, BaseEndpointProbePayload,
    BaseEndpointProbeReturn, BaseEndpointProbeSnapshot, BaseEndpointProbeSnapshotConstructorParams,
    BaseEndpointProbeSnapshotReturn, BaseProbeDomain, BaseProbeDomainAdmissionError,
    BaseProbeDomainAdmissionReturn, BaseProbeQuorumDeps, BaseProbeQuorumParams,
    BaseProbeQuorumPayload, BaseServiceDeclarationDeps, BaseServiceDeclarationParams,
    BaseServiceDeclarationPayload, EvaluateBaseProbeQuorumFn, IBaseCapabilityProbePort,
    ReadBaseServiceDeclarationFn, ValidatedBaseEndpointProbeSnapshotParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BaseEndpointProbeErrorConstructorParamsOverrides, BaseEndpointProbeParamsOverrides,
    BaseEndpointProbePayloadOverrides, BaseEndpointProbeSnapshotConstructorParamsOverrides,
    BaseEndpointProbeSnapshotOverrides, ValidatedBaseEndpointProbeSnapshotParamsOverrides,
    build_base_endpoint_probe_error, build_base_endpoint_probe_error_constructor_params,
    build_base_endpoint_probe_params, build_base_endpoint_probe_payload,
    build_base_endpoint_probe_snapshot, build_base_endpoint_probe_snapshot_constructor_params,
    build_validated_base_endpoint_probe_snapshot_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_quorum::{
    BaseProbeQuorumDepsOverrides, BaseProbeQuorumParamsOverrides, BaseProbeQuorumPayloadOverrides,
    BaseServiceDeclarationParamsOverrides, BaseServiceDeclarationPayloadOverrides,
    StubBaseCapabilityProbePort, StubBaseCapabilityProbePortOverrides,
    build_base_probe_quorum_deps, build_base_probe_quorum_params, build_base_probe_quorum_payload,
    build_base_service_declaration_params, build_base_service_declaration_payload,
    build_stub_base_capability_probe_port, mock_evaluate_base_probe_quorum,
    mock_read_base_service_declaration,
};

/// Synchronous `2-of-3` quorum evaluator verifying TLS, reachability, chain ID, `R-14` contracts, Stage-1 `Base` capability invariants, and quorum agreement before assembling `ChainMemberDeclaration` (`IC-05`, `LC-01`, `LC-03`, `FF-04`, `LI-01`, `R10`, `LC-11`, `LC08`, `S23`, `R-14`, `X33@v2`, `XA-04`, `XA-11@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC-01, LC-03, FF-04, LI-01, R10, LC-11, LC08, S23, R-14, X33@v2, XA-04, XA-11@v2, BRANCH-QUORUM-ALL-ENDPOINTS-UNREACHABLE
/// // Contract: evaluate_base_probe_quorum fails closed with EndpointUnreachable and preserves the first BaseEndpointProbeError as opaque member_source when zero endpoints return snapshots.
/// // Arrange: BaseProbeQuorumDeps, default settings/request via public settings admission, and three Unreachable probe errors.
/// // Act: invoke evaluate_base_probe_quorum.
/// // Assert: returns Err(ServiceDeclarationRefusal) with ServiceDeclarationFailureKind::EndpointUnreachable and downcastable BaseEndpointProbeError.
/// use std::collections::BTreeSet;
/// use std::num::NonZeroU64;
/// use adapter_chain_base::service_declaration::{
///     BaseEndpointProbeError, BaseEndpointProbeFailureKind, BaseProbeQuorumDeps,
///     BaseProbeQuorumParams, BaseProbeQuorumPayload, evaluate_base_probe_quorum,
/// };
/// use adapter_chain_base::settings::{
///     BASE_MAINNET_CHAIN_ID, BaseSettingsAdmissionDeps, BaseSettingsAdmissionParams,
///     BaseSettingsAdmissionPayload, admit_base_chain_settings,
/// };
/// use chain_port::declaration::{
///     ChainAccessScope, NonArchiveChainOperation, ValidatedChainAccessScopeParams,
///     ValidatedChainContractBinding, ValidatedOperationsAndNamespaces,
/// };
/// use chain_port::error::ServiceDeclarationFailureKind;
/// use chain_port::ledger_views::ChainIdentifier;
/// use chain_port::port::ReadServiceDeclarationParams;
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::{
///     Eip155Caip2ChainId, ValidatedEip155Caip2ChainIdParams,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use serde_json::json;
///
/// // Arrange
/// let settings = admit_base_chain_settings(
///     &BaseSettingsAdmissionDeps {},
///     BaseSettingsAdmissionParams::standard_ceilings(),
///     BaseSettingsAdmissionPayload::JsonValue(json!({
///         "schema_version": "v1",
///         "chain_id": BASE_MAINNET_CHAIN_ID,
///         "rpc_endpoints": [
///             "https://base-rpc-1.example.invalid",
///             "https://base-rpc-2.example.invalid",
///             "https://base-rpc-3.example.invalid"
///         ],
///         "archive_endpoints": ["https://base-archive-1.example.invalid"],
///         "registry_contract": "0x1111111111111111111111111111111111111111",
///         "adapter_registry_contract": "0x2222222222222222222222222222222222222222",
///         "tls_profile": {
///             "form": "tls_profile_webpki_browser_endpoint",
///             "primary_group": "secp384r1_mlkem1024",
///             "fallback_floor_group": "x25519_mlkem768",
///             "cipher_suite": "tls_aes_256_gcm_sha384",
///             "peer_authentication_mode": "webpki_hybrid_chain",
///             "classical_only_ecdhe_enabled": false,
///             "kyber_draft_enabled": false,
///             "fips203_ek_validation_required": true,
///             "hedged_encapsulation_rng_required": true,
///             "zero_rtt_early_data_enabled": false
///         }
///     })),
/// )
/// .expect("valid Stage-1 Base settings must admit");
/// let eip155 = Eip155Caip2ChainId::from_validated(ValidatedEip155Caip2ChainIdParams {
///     chain_id: NonZeroU64::new(BASE_MAINNET_CHAIN_ID).expect("non-zero chain id"),
/// });
/// let scope = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
///     contract_binding: ValidatedChainContractBinding::Base {
///         caip2_chain_id: eip155,
///         allowlisted_contracts: None,
///     },
///     operations_and_namespaces: ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
///         primary_operation: NonArchiveChainOperation::ReadServiceDeclaration,
///         additional_operations: BTreeSet::new(),
///     },
/// });
/// let err = BaseEndpointProbeError::from_kind(BaseEndpointProbeFailureKind::Unreachable);
///
/// // Act
/// let refusal = evaluate_base_probe_quorum(
///     &BaseProbeQuorumDeps {},
///     BaseProbeQuorumParams {
///         settings,
///         request: ReadServiceDeclarationParams {
///             expected_chain: ChainIdentifier::Base,
///             required_access_scope: scope,
///             release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
///             expected_tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///             target_minimum_tier: SettlementTierIdentifier::Soft,
///         },
///     },
///     BaseProbeQuorumPayload {
///         probe_outcomes: vec![Err(err), Err(err), Err(err)],
///     },
/// )
/// .expect_err("all-unreachable quorum must fail closed");
///
/// // Assert
/// assert_eq!(refusal.failure_kind(), ServiceDeclarationFailureKind::EndpointUnreachable);
/// assert_eq!(refusal.downcast_member_source_ref::<BaseEndpointProbeError>(), Some(&err));
/// ```
#[allow(clippy::result_large_err)]
pub fn evaluate_base_probe_quorum(
    deps: &BaseProbeQuorumDeps,
    params: BaseProbeQuorumParams,
    payload: BaseProbeQuorumPayload,
) -> ReadServiceDeclarationReturn {
    self::quorum::evaluate_base_probe_quorum_impl(deps, params, payload)
}

/// Pre-fold read-only Stage-1 `Base` service-declaration reader validating chain, scope, release-set, and `XA-11@v2` TLS invariants before probing every configured quorum RPC endpoint through [`IBaseCapabilityProbePort`] (`IC-05`, `LC-01`, `LC-03`, `FF-04`, `LI-01`, `R10`, `LC-11`, `LC08`, `S23`, `R-14`, `X33@v2`, `XA-04`, `XA-11@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, XA-11@v2, BRANCH-READ-PREPROBE-TLS-PROFILE-REFUSAL
/// // Contract: read_base_service_declaration fails closed with TlsProfileRejected before touching deps.probe_port when expected_tls_profile_form disagrees with settings.
/// // Arrange: a minimal Send + Sync IBaseCapabilityProbePort, valid Stage-1 Base settings, and a request expecting PinnedMlDsa87Channel instead of WebPkiBrowserEndpoint.
/// // Act: invoke read_base_service_declaration and poll the ready future.
/// // Assert: returns Err(ServiceDeclarationRefusal) with ServiceDeclarationFailureKind::TlsProfileRejected.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::num::NonZeroU64;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use adapter_chain_base::service_declaration::{
///     BaseEndpointProbeError, BaseEndpointProbeFailureKind, BaseEndpointProbeFuture,
///     BaseEndpointProbeParams, BaseEndpointProbePayload, BaseServiceDeclarationDeps,
///     BaseServiceDeclarationParams, BaseServiceDeclarationPayload, IBaseCapabilityProbePort,
///     read_base_service_declaration,
/// };
/// use adapter_chain_base::settings::{
///     BASE_MAINNET_CHAIN_ID, BaseSettingsAdmissionDeps, BaseSettingsAdmissionParams,
///     BaseSettingsAdmissionPayload, admit_base_chain_settings,
/// };
/// use chain_port::declaration::{
///     ChainAccessScope, NonArchiveChainOperation, ValidatedChainAccessScopeParams,
///     ValidatedChainContractBinding, ValidatedOperationsAndNamespaces,
/// };
/// use chain_port::error::ServiceDeclarationFailureKind;
/// use chain_port::ledger_views::ChainIdentifier;
/// use chain_port::port::{ReadServiceDeclarationParams, ReadServiceDeclarationPayload};
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::{
///     Eip155Caip2ChainId, ValidatedEip155Caip2ChainIdParams,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use serde_json::json;
///
/// struct NoopProbePort;
/// impl IBaseCapabilityProbePort for NoopProbePort {
///     fn probe_base_endpoint<'a>(
///         &'a self,
///         _params: BaseEndpointProbeParams,
///         _payload: BaseEndpointProbePayload,
///     ) -> BaseEndpointProbeFuture<'a> {
///         Box::pin(std::future::ready(Err(BaseEndpointProbeError::from_kind(
///             BaseEndpointProbeFailureKind::Unreachable,
///         ))))
///     }
/// }
///
/// // Arrange
/// let settings = admit_base_chain_settings(
///     &BaseSettingsAdmissionDeps {},
///     BaseSettingsAdmissionParams::standard_ceilings(),
///     BaseSettingsAdmissionPayload::JsonValue(json!({
///         "schema_version": "v1",
///         "chain_id": BASE_MAINNET_CHAIN_ID,
///         "rpc_endpoints": [
///             "https://base-rpc-1.example.invalid",
///             "https://base-rpc-2.example.invalid",
///             "https://base-rpc-3.example.invalid"
///         ],
///         "archive_endpoints": ["https://base-archive-1.example.invalid"],
///         "registry_contract": "0x1111111111111111111111111111111111111111",
///         "adapter_registry_contract": "0x2222222222222222222222222222222222222222",
///         "tls_profile": {
///             "form": "tls_profile_webpki_browser_endpoint",
///             "primary_group": "secp384r1_mlkem1024",
///             "fallback_floor_group": "x25519_mlkem768",
///             "cipher_suite": "tls_aes_256_gcm_sha384",
///             "peer_authentication_mode": "webpki_hybrid_chain",
///             "classical_only_ecdhe_enabled": false,
///             "kyber_draft_enabled": false,
///             "fips203_ek_validation_required": true,
///             "hedged_encapsulation_rng_required": true,
///             "zero_rtt_early_data_enabled": false
///         }
///     })),
/// )
/// .expect("valid Stage-1 Base settings must admit");
/// let eip155 = Eip155Caip2ChainId::from_validated(ValidatedEip155Caip2ChainIdParams {
///     chain_id: NonZeroU64::new(BASE_MAINNET_CHAIN_ID).expect("non-zero chain id"),
/// });
/// let caip2 = eip155.clone().into_caip2_chain_id();
/// let scope = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
///     contract_binding: ValidatedChainContractBinding::Base {
///         caip2_chain_id: eip155,
///         allowlisted_contracts: None,
///     },
///     operations_and_namespaces: ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
///         primary_operation: NonArchiveChainOperation::ReadServiceDeclaration,
///         additional_operations: BTreeSet::new(),
///     },
/// });
/// let port = NoopProbePort;
/// let mut fut = read_base_service_declaration(
///     BaseServiceDeclarationDeps { probe_port: &port },
///     BaseServiceDeclarationParams {
///         settings,
///         request: ReadServiceDeclarationParams {
///             expected_chain: ChainIdentifier::Base,
///             required_access_scope: scope,
///             release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
///             expected_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///             target_minimum_tier: SettlementTierIdentifier::Soft,
///         },
///     },
///     BaseServiceDeclarationPayload {
///         request: ReadServiceDeclarationPayload {
///             expected_caip2_chain_id: caip2,
///             release_compatibility_set: None,
///             active_tls_profile: None,
///             observed_now_unix_seconds: 1_700_000_060,
///         },
///     },
/// );
///
/// // Act
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let outcome = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => unreachable!("pre-probe refusal future completes immediately"),
/// };
///
/// // Assert
/// let refusal = outcome.expect_err("TLS profile mismatch must refuse pre-probe");
/// assert_eq!(refusal.failure_kind(), ServiceDeclarationFailureKind::TlsProfileRejected);
/// ```
pub fn read_base_service_declaration<'a>(
    deps: BaseServiceDeclarationDeps<'a>,
    params: BaseServiceDeclarationParams,
    payload: BaseServiceDeclarationPayload,
) -> ReadServiceDeclarationFuture<'a> {
    self::reader::read_base_service_declaration_impl(deps, params, payload)
}
