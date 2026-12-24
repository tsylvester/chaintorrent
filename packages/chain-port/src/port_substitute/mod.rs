//! Stateful in-memory `IChainPort` substitute and reusable port-contract test runner behind `test-support` over [`crate::ledger_views`], [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This `#[cfg(any(test, feature = "test-support"))]` family-port folder sits above [`crate::ledger_views`], [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`crate::call`] with zero concrete, adapter, algebraic-capability, uninjected process-boundary, or vendor RPC dependencies, owning the stateful in-memory `ChainPortSubstitute` (`IChainPort` implementer) and the reusable `run_chain_port_contract` verification runner consumed by `chain-port` substitute tests, `chain-port/quorum_view`, `adapter-chain-base`, `adapter-chain-pq`, downstream stage tests, and composition-root plan tests.
//! Implementing `IChainPort` directly on `ChainPortSubstitute` over `ChainIdentifier::Base` and `ChainIdentifier::ChainPq` keeps `ChainIdentifier` free of mock variants while letting callers wire single endpoints or `2-of-3` multi-endpoint quorum pools (`MIN_QUORUM_ENDPOINT_COUNT` = `3_u8`) into `ChainRegisteredEndpoint` and `ChainCallDeps` as `Arc<dyn IChainPort>` handles (`XA-06`).
//! Keeping all thirteen `IChainPort` read operations free of side effects on internal ledger tables preserves `ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery` and non-consuming shared-borrow inspection of `SignedIntentProduct` and `ClaimVoucherProduct` single-use wrappers, while explicit transition methods mutate settlement tiers (`Included`, `Soft`, `Hard`, `Settled`), pre-`Hard` reorganizations, outbound-transfer `EC-08` lifecycle states, device-signer revocations, and `XA-06` staleness, lagging-head, divergence, proof-corruption, and transport-failure postures between reads.
//! Guarding mutable state inside a private `std::sync::Mutex` acquired only within synchronous blocks that drop the guard before returning `Box::pin(std::future::ready(...))` guarantees zero lock guards across `.await` points and recovers poisoned guards via `std::sync::PoisonError::into_inner` with zero `unwrap`, `expect`, or `panic!`.
//! Every `ServiceDeclarationRefusal`, `ChainQuorumRefusal`, and `ChainError` emitted from typed substitute state is constructed through its infallible `from_valid` constructor rather than `try_new`; boundary relational proof witnesses (`VerifiedChainDeclarationAndHead`, `VerifiedAuthorizedEvaluation`, and `ChainSubstituteSupersededReorgEntry`) validate cross-record invariants via `try_new`, and every composite state record constructed from typed state (`VerifiedSubstitutePostureBinding`, `ChainSubstituteEntitlementLifecycleRecord`, `ChainSubstituteTierTimeline`, and `ChainSubstituteInitialState`) pairs boundary `try_new` admission with a dedicated typed `from_valid` constructor.
//!
//! Requirements:
//! - `XA-06@v2`
//! - `EC-08`
//!
//! Coupled: `crate::call`, `crate::quorum_view`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero `as` conversions):
//! - Bounds, upstream protocol limits, and direct workspace instrumentation constants:
//!   - Upstream ledger-view, declaration, and call bounds reused without redeclaration: `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` (`256`), `MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` (`256`), `MAX_ALIAS_OPAQUE_KEY_BYTES` (`256`), `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` (`4_096`, strict `< 4 KiB` exclusive proof-packet ceiling), `MAX_CT_PROOF_PACKET_BYTES` (`4_095`, inclusive `1..=4_095` proof-packet byte ceiling), `MAX_RECEIPT_EVENT_TOPICS` (`4`), and `MAX_RECEIPT_EVENT_DATA_BYTES` (`65_536`) from [`crate::ledger_views`]; `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`), `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`), `EVM_BLOCK_HASH_BYTES` (`32`), `MIN_ALIAS_NAMESPACE_BYTES` (`1`), and `MAX_ALIAS_NAMESPACE_BYTES` (`128`) from [`crate::declaration`]; and `PRIMARY_CHAIN_ENDPOINT_INDEX` (`0_u8`) and `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN` (`16_u8`) from [`crate::call`].
//!   - Upstream product bounds reused without redeclaration: `BYTES64_IDENTIFIER_BYTES` (`64`), `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`), and `ProductKeyedDigestParams` from [`protocol_products::deployment_identity`]; and `MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`86_400_u32`) from [`protocol_products::compatibility_suite`].
//!   - Owned table-capacity and instrumentation constants: `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE` (`256`, bounding each in-memory timeline, authorization, deployment, asset, alias, entitlement, grant-request, account, proof-verification, archive, and estimation table inside `ChainPortSubstitute`) and `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` (`"chaintorrent::chain_port::port_substitute"`, fixed direct workspace `tracing` target emitting secret-free identifier and form-descriptor span and outcome metadata).
//!     - Captures and asserts spans and outcome events under `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]`, `features = ["test-support"]`) with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, and zero capture-serialization locks (`XA-06@v2`).
//! - Closed domain, endpoint-health, transfer-lifecycle, scenario-slot, verification-profile, ledger-table, and narrowed tier-finality identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Wire-coded closed identifiers exposing `ALL` in strictly ascending derived `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning their named two-arm `*AdmissionReturn` alias (`Result<Self, ChainSubstituteError>`):
//!     - `ChainSubstituteDomain` (`ChainSubstituteDomainAdmissionReturn`; `Domain` `"substitute_domain"` at `1_u8`, `EndpointHealthMode` `"endpoint_health_mode"` at `2_u8`, `TransferLifecycleStage` `"transfer_lifecycle_stage"` at `3_u8`, `ScenarioSlot` `"port_contract_scenario_slot"` at `4_u8`, `VerificationProfile` `"port_contract_verification_profile"` at `5_u8`, `LedgerTable` `"substitute_ledger_table"` at `6_u8`).
//!     - `ChainSubstituteEndpointHealth` (`ChainSubstituteEndpointHealthAdmissionReturn`; `HealthyCanonical` at `1_u8`, `PreFoldFaultInjected` at `2_u8`, `TransportUnavailable` at `3_u8`, `LaggingBehindHead` at `4_u8`, `StalledHeadReference` at `5_u8`, `DivergentViewOverlay` at `6_u8`, `QuorumFaultInjected` at `7_u8`, canonical snake-case `name()` spellings).
//!     - `ChainSubstituteTransferStage` (`ChainSubstituteTransferStageAdmissionReturn`; `ActiveHolderAuthorized` at `1_u8`, `ObservedPreHardStop` at `2_u8`, `FinalizedAtHardDestroy` at `3_u8`, `RolledBackByPreHardReorg` at `4_u8`, modeling `EC-08` outbound-transfer progression where `ObservedPreHardStop` halts decryption attempts at the declared pre-`Hard` tier without premature destruction, `RolledBackByPreHardReorg` restores pre-`Hard` reorganized transfers, and `FinalizedAtHardDestroy` locks irreversible `HARD` destruction once `SettlementReference::has_reached_hard_destruction_tier` / `ReferenceTierInspectionView::hard_destruction_reference` reaches `Hard` or `Settled`).
//!     - `ChainPortScenarioSlot` (`ChainPortScenarioSlotAdmissionReturn`; `PreFoldUnreachable` at `1_u8`, `PreFoldTlsRejected` at `2_u8`, `PreFoldChainIdMismatch` at `3_u8`, `PreFoldContractBindingInvalid` at `4_u8`, `PreFoldCapabilityPolicy` at `5_u8`, `PreFoldQuorumReadiness` at `6_u8`, `PostAdmissionTransportFault` at `7_u8`, `NarrowedHolderScope` at `8_u8`, `IncludedTierPending` at `9_u8`, `SoftTierTransferStop` at `10_u8`, `HardTierTransferDestroy` at `11_u8`, `SettledTierMonotonic` at `12_u8`, `PreHardReorgSupersession` at `13_u8`, `RevokedDeviceDenial` at `14_u8`, `StaleBeyondTauSoftNode` at `15_u8`, `DivergentOrInvalidProofNode` at `16_u8`).
//!     - `ChainPortVerificationProfile` (`ChainPortVerificationProfileAdmissionReturn`; `DeterministicFullMatrix` `"deterministic_full_matrix"` at `1_u8`, `LiveServiceSubset` `"live_service_subset"` at `2_u8`).
//!     - `ChainSubstituteTable` (`ChainSubstituteTableAdmissionReturn`; `TierHead` at `1_u8`, `CanonicalInspection` at `2_u8`, `SupersededReorg` at `3_u8`, `EntitlementLifecycle` at `4_u8`, `AuthorizationEvaluation` at `5_u8`, `AuthorizationBatchPage` at `6_u8`, `DeploymentRecord` at `7_u8`, `AssetByRoot` at `8_u8`, `AliasToRoot` at `9_u8`, `EntitlementView` at `10_u8`, `GrantRequestPage` at `11_u8`, `AccountByPrincipal` at `12_u8`, `ProofVerification` at `13_u8`, `ArchiveEnvelope` at `14_u8`, `ResourceEstimate` at `15_u8`, canonical snake-case `name()` spellings).
//!   - Narrowed settlement-tier finality subsets over `SettlementTierIdentifier` from [`protocol_products::deployment_identity`], ensuring pre-`Hard` reorganizable states and `Hard`/`Settled` irreversible destruction states are distinct by construction (`EC-08`, `XA-06`):
//!     - `PreHardSettlementTier` (`Included`, `Soft`; `ALL`, `const fn name(self) -> &'static str`, `const fn into_tier(self) -> SettlementTierIdentifier`) and `HardOrSettledTier` (`Hard`, `Settled`; `ALL`, `const fn name(self) -> &'static str`, `const fn into_tier(self) -> SettlementTierIdentifier`).
//!     - Closed consuming narrowing `SettlementTierFinalitySplit` (`PreHard(PreHardSettlementTier)`, `Finalized(HardOrSettledTier)`), produced via `const fn from_settlement_tier(tier: SettlementTierIdentifier) -> Self` with exhaustive four-arm matching and zero runtime checks.
//! - Opaque member-source error and substitute validation/transition error (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and `std::mem::size_of::<Self>() < 128` bytes):
//!   - `ChainSubstituteMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`), carried as the uniquely owned boxed opaque `MemberSource` inside `ServiceDeclarationRefusal` and `ChainError` and recoverable via `downcast_member_source_ref::<ChainSubstituteMemberError>()`:
//!     `PreFoldTransportTimeout { chain: ChainIdentifier }`, `RpcEndpointUnavailable { chain: ChainIdentifier, operation: ChainOperation }`, `TargetTierNotYetReached { chain: ChainIdentifier, requested_tier: SettlementTierIdentifier, highest_available_tier: SettlementTierIdentifier }`, `UnseededLedgerResource { chain: ChainIdentifier, operation: ChainOperation }`, and `EndpointDataCorruption { chain: ChainIdentifier, operation: ChainOperation }` over [`crate::ledger_views`], [`crate::declaration`], and [`protocol_products::deployment_identity`].
//!   - `ChainSubstituteError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`), returned by boundary `try_new` constructors and `ChainPortSubstitute` state-transition methods:
//!     - Intake, chain-alignment, reference-binding, capacity, and timeline variants: `UnknownIdentifierName { domain: ChainSubstituteDomain }`, `UnrecognizedWireCode { domain: ChainSubstituteDomain, wire_code: u8 }`, `ChainIdentityMismatch { expected_chain: ChainIdentifier, actual_chain: ChainIdentifier }`, `ChainIdNumberMismatch { expected_chain_id: u64, actual_chain_id: u64 }`, `InspectionReferenceMismatch { expected_height: u64, actual_height: u64 }`, `TimelineCanonicalSupersededConflict { block_height: u64 }`, `TableCapacityExceeded { table: ChainSubstituteTable, actual_count: usize, max_count: usize }`, `DuplicateLedgerEntryKey { table: ChainSubstituteTable }`, `UnseededAliasTargetRoot`, `NonMonotonicTierTimeline { lower_tier: SettlementTierIdentifier, higher_tier: SettlementTierIdentifier }`, and `BackwardHeadProgressionRefused { current_height: u64, current_tier: SettlementTierIdentifier, proposed_height: u64, proposed_tier: SettlementTierIdentifier }`.
//!     - Reorganization, `EC-08` transfer-stage, and device-revocation variants: `FinalizedReferenceReorgForbidden { finalized_tier: HardOrSettledTier, block_height: u64 }`, `ReorgReplacementInvalid { block_height: u64 }`, `InvalidTransferStageProgression { from_stage: ChainSubstituteTransferStage, attempted_stage: ChainSubstituteTransferStage, observed_tier: SettlementTierIdentifier }`, `EvaluationStageMismatch { stage: ChainSubstituteTransferStage, decision: AuthorizationDecision, denial_reason: Option<AuthorizationDenialReason>, reached_hard_destruction_tier: bool }`, and `RevokedDeviceMissingInAccountState` over [`crate::ledger_views`] and [`protocol_products::deployment_identity`].
//! - Active endpoint postures, relational proof witnesses, invariant-checked ledger state records (`try_new` plus infallible `from_valid`), and stateful `ChainPortSubstitute`:
//!   - Endpoint fault and `2-of-3` quorum posture descriptors (`Clone`, `Debug`, `PartialEq`, `Eq`, `XA-06`):
//!     - `ChainSubstituteDivergentOverlay { pub target_reference: SettlementReference, pub conflicting_evaluation: Option<AuthorizationItemEvaluation>, pub conflicting_batch_page: Option<AuthorizationBatchPageView>, pub conflicting_interval_state: Option<EntitlementIntervalStateView>, pub corrupt_proof_verification: bool }`, modeling an endpoint returning conflicting state or corrupted `< 4 KiB` `CT-JMT-512` / `receipts_root_64B` proof outcomes at the same `SettlementReference` as an honest peer.
//!     - Narrowed chain-independent posture subset `ChainSubstituteChainAgnosticPosture` (`Copy`, `PartialOrd`, `Ord`, `Hash`; `ALL`, `const fn name(self) -> &'static str`, `const fn into_active_posture(self) -> ChainSubstituteActivePosture`; `HealthyCanonical`, `TransportUnavailable`).
//!     - Closed seven-arm `ChainSubstituteActivePosture` (exposing `const fn health_mode(&self) -> ChainSubstituteEndpointHealth`):
//!       `HealthyCanonical`, `PreFoldFault { failure: ValidServiceDeclarationFailure, attach_member_source: bool }`, `TransportUnavailable`, `LaggingBehindHead { lagging_head: SettlementReference, canonical_inspection: ReferenceTierInspectionView }`, `StalledHeadReference { stalled_head: SettlementReference, canonical_inspection: ReferenceTierInspectionView }`, `DivergentOverlay(Box<ChainSubstituteDivergentOverlay>)`, and `QuorumFault { disposition: ChainPreEffectDisposition, refusal: ValidChainQuorumRefusal }` over [`crate::ledger_views`], [`crate::declaration`], and [`crate::error`].
//!   - Relational boundary witnesses and invariant-checked owned state records (`Clone`, `Debug`, `PartialEq`, `Eq`, private fields, omitting `Default` in production):
//!     - `VerifiedChainDeclarationAndHead` (private `member_declaration: ChainMemberDeclaration`, `canonical_head: SettlementReference`, `canonical_inspection: ReferenceTierInspectionView`, constructed via `VerifiedChainDeclarationAndHead::try_new(params: VerifiedChainDeclarationAndHeadConstructorParams) -> VerifiedChainDeclarationAndHeadTryNewReturn` enforcing `member_declaration.identifier() == canonical_head.chain_identifier()`, `canonical_head.chain_id_number() == member_declaration.service_capabilities().caip2_chain_id().chain_id()`, and `canonical_inspection.read_reference()` equaling `canonical_head`).
//!     - `VerifiedSubstitutePostureBinding` (private `verified_head: VerifiedChainDeclarationAndHead` and `active_posture: ChainSubstituteActivePosture`, constructed via boundary `VerifiedSubstitutePostureBinding::try_new(params: VerifiedSubstitutePostureBindingConstructorParams) -> VerifiedSubstitutePostureBindingTryNewReturn` verifying chain, `chain_id_number`, `read_reference()`, and proof-capability agreement across all `ChainSubstituteActivePosture` arms, and infallible `VerifiedSubstitutePostureBinding::from_valid(params: ValidChainAgnosticPostureBindingParams) -> Self` over `ValidChainAgnosticPostureBindingParams { pub verified_head: VerifiedChainDeclarationAndHead, pub posture: ChainSubstituteChainAgnosticPosture }`).
//!     - `VerifiedAuthorizedEvaluation` (private `evaluation: AuthorizationItemEvaluation`, constructed via `VerifiedAuthorizedEvaluation::try_new(params: VerifiedAuthorizedEvaluationConstructorParams) -> VerifiedAuthorizedEvaluationTryNewReturn` requiring `AuthorizationDecision::Authorized`) and `ChainSubstituteEntitlementLifecycleRecord` (`EC-08`, private `chain_identifier`, `entitlement_contract`, `entitlement_id`, `stage: ChainSubstituteTransferStage`, `observed_at_reference: SettlementReference`, `hard_destruction_reference: Option<SettlementReference>`, `active_evaluation: AuthorizationItemEvaluation`, and `pre_hard_authorized_backup: Option<AuthorizationItemEvaluation>`):
//!       Constructed via boundary `ChainSubstituteEntitlementLifecycleRecord::try_new(params: ChainSubstituteEntitlementLifecycleRecordConstructorParams) -> ChainSubstituteEntitlementLifecycleRecordTryNewReturn` and infallible `ChainSubstituteEntitlementLifecycleRecord::from_valid(params: ValidAuthorizedLifecycleRecordParams) -> Self` over `ValidAuthorizedLifecycleRecordParams { pub verified_authorized: VerifiedAuthorizedEvaluation }`.
//!       Enforces `AuthorizationEvaluationOutcome::Authorized { .. }` with `hard_destruction_reference == None` on `ActiveHolderAuthorized` and `RolledBackByPreHardReorg`; `PreHardSettlementTier` (`!observed_at_reference.has_reached_hard_destruction_tier()`), `hard_destruction_reference == None`, and `AuthorizationEvaluationOutcome::Denied { reason: AuthorizationDenialReason::PrincipalNotCurrentHolder | AuthorizationDenialReason::StaleOrMismatchedInterval, .. }` on `ObservedPreHardStop`; and `HardOrSettledTier` (`observed_at_reference.has_reached_hard_destruction_tier()`), `Some(hard_destruction_reference)` reaching `Hard`, `pre_hard_authorized_backup == None`, and `Denied { reason: PrincipalNotCurrentHolder | StaleOrMismatchedInterval, .. }` on `FinalizedAtHardDestroy`.
//!     - `ChainSubstituteSupersededReorgEntry` (`XA-06`, `EC-08`, private `superseded_reference: SettlementReference`, `superseded_inspection: ReferenceTierInspectionView`, and `replacement_reference: Option<SettlementReference>`, constructed via `ChainSubstituteSupersededReorgEntry::try_new(params: ChainSubstituteSupersededReorgEntryConstructorParams) -> ChainSubstituteSupersededReorgEntryTryNewReturn` requiring `SettlementTierFinalitySplit::PreHard` on `superseded_reference`, `superseded_inspection.read_reference()` equaling `superseded_reference`, and distinct same-chain, same-`chain_id_number` `replacement_reference` when `Some`).
//!     - `ChainSubstituteTierTimeline` (private `chain_identifier: ChainIdentifier`, `chain_id_number: u64`, `tier_heads: BTreeMap<SettlementTierIdentifier, SettlementReference>`, `canonical_inspections: Vec<ReferenceTierInspectionView>`, and `superseded_reorgs: Vec<ChainSubstituteSupersededReorgEntry>`):
//!       Models canonical vs. superseded status directly in timeline state via boundary `ChainSubstituteTierTimeline::try_new(params: ChainSubstituteTierTimelineConstructorParams) -> ChainSubstituteTierTimelineTryNewReturn` (enforcing non-empty `tier_heads`, uniform `(chain_identifier, chain_id_number)`, monotonic `Settled <= Hard <= Soft <= Included` height and timestamp ordering, disjointness between `tier_heads` / `canonical_inspections` and `superseded_reorgs`, and `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE` bounds) and infallible `ChainSubstituteTierTimeline::from_valid(params: ValidChainSubstituteTierTimelineParams) -> Self` over `ValidChainSubstituteTierTimelineParams { pub verified_head: VerifiedChainDeclarationAndHead }`.
//!     - Named ledger-entry structs (zero inline tuples, zero `HashMap`/`HashSet`, zero local ordering newtypes over upstream non-`Ord` wrappers):
//!       `ChainSubstituteAliasKey { pub namespace: String, pub opaque_version_key: Vec<u8> }` (`PartialOrd`, `Ord`, `Hash`), `ChainSubstituteAssetEntry { pub asset_state: AssetLedgerStateView, pub registered_deployments: Vec<DeploymentId> }`, `ChainSubstituteEntitlementViewsEntry { pub interval_state: EntitlementIntervalStateView, pub active_or_latest_lock: Option<PaymentLockStateView>, pub transitions: Vec<EntitlementTransitionRecordView> }`, `ChainSubstituteBatchPageEntry { pub batch_request: AuthorizationEvaluationBatchRequest, pub page_view: AuthorizationBatchPageView }`, and `ChainSubstituteGrantPageEntry { pub asset_root: MerkleRoot, pub include_closed_requests: bool, pub requester_filter: Option<PrincipalId>, pub page_offset: u32, pub max_page_items: u16, pub page_view: GrantRequestBatchPageView }`.
//!     - `ChainSubstituteInitialState` (private validated fields holding `chain_identifier`, `member_declaration`, `active_posture`, `tier_timeline`, `entitlement_lifecycles`, `authorization_evaluations`, `authorization_batch_pages`, `deployments`, `assets_by_root: BTreeMap<MerkleRoot, ChainSubstituteAssetEntry>`, `aliases_to_root: BTreeMap<ChainSubstituteAliasKey, MerkleRoot>`, `entitlement_views`, `grant_request_pages`, `accounts_by_principal: BTreeMap<PrincipalId, ChainAccountStateView>`, `proof_verifications` over `ChainProofVerificationOutcome` from [`crate::port`], `archive_envelopes`, and `resource_estimates`):
//!       Constructed via boundary `ChainSubstituteInitialState::try_new(params: ChainSubstituteInitialStateConstructorParams) -> ChainSubstituteInitialStateTryNewReturn` (enforcing uniform `chain_identifier`, duplicate-free table keys, seeded alias target roots, and `<= MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE` per table) and infallible `ChainSubstituteInitialState::from_valid(params: ValidChainSubstituteInitialStateParams) -> Self` over `ValidChainSubstituteInitialStateParams { pub posture_binding: VerifiedSubstitutePostureBinding }`.
//!   - Stateful in-memory adapter substitute `ChainPortSubstitute` (`Send + Sync`, metadata-only `Debug` formatting `(chain_identifier, endpoint_health)`, omitting `Default` in production, implemented as the sole adapter class in `mod.rs` with zero standalone exported functions beside it):
//!     - Constructed infallibly via `ChainPortSubstitute::new(params: ChainPortSubstituteConstructorParams) -> ChainPortSubstitute` over `ChainPortSubstituteConstructorParams { pub initial_state: ChainSubstituteInitialState }`, implementing `IChainPort` from [`crate::port`] across all thirteen `ChainOperation` methods and exposing `const fn chain_identifier(&self) -> ChainIdentifier` and `fn endpoint_health(&self) -> ChainSubstituteEndpointHealth`.
//!     - Stateful `(params, payload)` control methods mutating internal `std::sync::Mutex` state atomically between reads without holding any lock guard across `.await`:
//!       - `configure_endpoint_posture(&self, params: ConfigureEndpointPostureParams, payload: ConfigureEndpointPosturePayload) -> ConfigureEndpointPostureReturn` (`Result<ConfigureEndpointPostureSuccessReturn, ChainSubstituteError>`), switching `ChainSubstituteActivePosture` across healthy, pre-fold refusal, transport-unavailable, lagging, stalled, divergent-overlay, and quorum-refusal states (`XA-06`).
//!       - `advance_tier_or_reorg(&self, params: AdvanceTierOrReorgParams, payload: AdvanceTierOrReorgPayload) -> AdvanceTierOrReorgReturn` (`Result<AdvanceTierOrReorgSuccessReturn, ChainSubstituteError>`), advancing canonical references monotonically across `Included -> Soft -> Hard -> Settled` or superseding a `PreHardSettlementTier` (`Included` or `Soft`) reference via chain reorganization while refusing reorganization of `Hard` or `Settled` references and rolling back pre-`Hard` `ObservedPreHardStop` outbound transfers to `RolledBackByPreHardReorg` (`XA-06`, `EC-08`).
//!       - `apply_entitlement_or_device_lifecycle(&self, params: ApplyLifecycleTransitionParams, payload: ApplyLifecycleTransitionPayload) -> ApplyLifecycleTransitionReturn` (`Result<ApplyLifecycleTransitionSuccessReturn, ChainSubstituteError>`), driving `EC-08` `ObservePreHardOutboundTransfer` (`!observed_at_reference.has_reached_hard_destruction_tier()`, `hard_destruction_reference == None`), irreversible `FinalizeOutboundTransferAtHard` (`observed_at_reference.has_reached_hard_destruction_tier()` with `Some(hard_destruction_reference)` at `Hard` or `Settled`), and `RevokeAccountDeviceSigner` (`!is_currently_active()` / `revoked_at_unix_seconds().is_some()` and `AuthorizationDenialReason::HandshakeKeyNotAdmitted`) transitions.
//!       - `upsert_ledger_records(&self, params: UpsertLedgerRecordsParams, payload: UpsertLedgerRecordsPayload) -> UpsertLedgerRecordsReturn` (`Result<UpsertLedgerRecordsSuccessReturn, ChainSubstituteError>`), inserting or updating bounded deployment, asset, alias, entitlement/lock/transition, authorization, batch-page, grant-request, account, chain-aligned `ChainProofVerificationOutcome` (`BaseReceiptEvents` on `Base` and `< 4 KiB` `CT-JMT-512` / `receipts_root_64B` `ChainPqBundle` on `Chain_PQ`), archive `E_n`, and resource-estimation records.
//! - Reusable four-slot port-contract test runner and `mock.rs` builders (re-exported at the folder module root):
//!   - Four-slot `run_chain_port_contract` signature types (typing `deps` strictly by `Arc<dyn IChainPort>` with zero concrete or substitute type in `deps`, so `chain-port` runs it over `ChainPortSubstitute` and `adapter-chain-base` / `adapter-chain-pq` run it over real adapters against deterministic fixtures and out-of-band live services):
//!     - `ChainPortContractDeps { pub active_port: Arc<dyn IChainPort>, pub scenario_ports: BTreeMap<ChainPortScenarioSlot, Arc<dyn IChainPort>> }` (metadata-only `Debug` formatting `scenario_ports` keys without exposing internal adapter handles, omitting `Default` in production).
//!     - `ChainPortContractParams { pub expected_chain: ChainIdentifier, pub verification_profile: ChainPortVerificationProfile, pub required_scenarios: BTreeSet<ChainPortScenarioSlot> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - `ChainPortContractPayload` (`Debug`, plus `PartialEq` and `Eq` under `#[cfg(any(test, feature = "test-support"))]`), carrying chain-matched pre-fold `ReadServiceDeclarationParams` / `ReadServiceDeclarationPayload`, post-admission request/expectation fixtures across all twelve post-admission `ChainOperation`s (owning move-only `SignedIntentProduct` and `ClaimVoucherProduct` fixtures borrowed by shared reference during `EstimateFeeAndResources` and re-decoded via `decode_receipt` afterward to prove single-use custody remains unconsumed), least-authority `NarrowedHolderScope` rejection targets, `Included -> Soft -> Hard -> Settled` tier probes, `EC-08` pre-`Hard` transfer-stop / `Hard` destruction / pre-`Hard` reorg / revoked-device probes, and `XA-06` stale (`> τ_soft`), divergent, invalid-proof (`Chain_PQ` `< 4 KiB` `CT-JMT-512` / `receipts_root_64B`), and transport-fault probes.
//!     - `ChainPortContractSummary { pub chain_identifier: ChainIdentifier, pub pre_fold_checks_verified: usize, pub post_admission_operations_verified: usize, pub scenario_slots_verified: usize, pub idempotent_replays_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - `ChainPortContractFailure` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and `std::mem::size_of::<Self>() < 128` bytes by boxing `ChainCompositionRefusal`):
//!       `MissingScenarioPort { slot: ChainPortScenarioSlot }`, `PreFoldDeclarationUnexpectedOutcome { slot: Option<ChainPortScenarioSlot> }`, `CallDepsWiringRejected { source: ChainCallDepsBuildError }`, `AcceptanceCheckFailed { operation: ChainOperation, source: Box<ChainCompositionRefusal> }`, `PostAdmissionOperationFailed { operation: ChainOperation, disposition: ChainDisposition }`, `IdempotentReadReplayDrift { operation: ChainOperation }`, `BorrowedSingleUseCustodyCorrupted { operation: ChainOperation }`, `ScenarioExpectationViolated { slot: ChainPortScenarioSlot, operation: ChainOperation }`, and `CounterOverflow` over [`crate::declaration`], [`crate::error`], [`crate::acceptance`], and [`crate::call`].
//!     - Direct return, future, and function-pointer aliases: `ChainPortContractReturn = Result<ChainPortContractSummary, ChainPortContractFailure>`, `ChainPortContractFuture<'a> = Pin<Box<dyn Future<Output = ChainPortContractReturn> + Send + 'a>>`, and `RunChainPortContractFn = for<'a> fn(&'a ChainPortContractDeps, ChainPortContractParams, ChainPortContractPayload) -> ChainPortContractFuture<'a>`, implemented in `mock.rs` by `pub fn run_chain_port_contract<'a>(deps: &'a ChainPortContractDeps, params: ChainPortContractParams, payload: ChainPortContractPayload) -> ChainPortContractFuture<'a>` alongside standalone function mock `mock_run_chain_port_contract` matching `RunChainPortContractFn` with zero extra parameters or hidden call-recording state.
//!   - Builders in `mock.rs` (`*Overrides` with `#[derive(Default)]` and `build_*`, omitting ad-hoc suffixes and never generating `invalidate_*` or `mock_chain_port_substitute`):
//!     - Covers every owned `*ConstructorParams`, `Valid*Params`, relational proof witness, `ChainSubstituteEntitlementLifecycleRecord`, `ChainSubstituteSupersededReorgEntry`, `ChainSubstituteTierTimeline`, named ledger-entry struct, `ChainSubstituteDivergentOverlay`, `ChainSubstituteInitialState`, `ChainPortSubstituteConstructorParams`, and `ChainPortSubstitute` (`build_chain_port_substitute` constructing real stateful instances across `ChainIdentifier::Base` and `ChainIdentifier::ChainPq`).
//!     - Covers every `ChainPortSubstitute` control-method `Params`, `Payload`, and `*SuccessReturn` struct, plus `ChainPortContractDepsOverrides` + `build_chain_port_contract_deps` (taking handed `active_port: Arc<dyn IChainPort>` ahead of `ChainPortContractDepsOverrides`), `ChainPortContractParamsOverrides` + `build_chain_port_contract_params`, `ChainPortContractPayloadOverrides` + `build_chain_port_contract_payload`, and `ChainPortContractSummaryOverrides` + `build_chain_port_contract_summary`.
//!
//! Branches (closed-set ordering, identifier spellings and wire codes, boundary admissions, settlement-tier finality narrowing, and error diagnostics):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members across `ChainSubstituteDomain`, `ChainSubstituteEndpointHealth`, `ChainSubstituteTransferStage`, `ChainPortScenarioSlot`, `ChainPortVerificationProfile`, `ChainSubstituteTable`, `PreHardSettlementTier`, `HardOrSettledTier`, `SettlementTierFinalitySplit`, `ChainSubstituteChainAgnosticPosture`, `ChainSubstituteMemberError`, `ChainSubstituteAliasKey`, `ChainPortContractParams`, and `ChainPortContractSummary` are compared via `PartialOrd` / `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every `ALL` slice in strictly ascending declaration (and nonzero `wire_code` where present) order with zero hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp` and each wire-coded identifier's `wire_code`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` (and `wire_code` where applicable) with `BTreeSet` iteration reproducing `ALL`, and parameterized `SettlementTierFinalitySplit`, `ChainSubstituteMemberError`, and `ChainSubstituteAliasKey` values order strictly by variant then declared fields.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `ChainSubstituteDomain` (`6` variants), `ChainSubstituteEndpointHealth` (`7` variants), `ChainSubstituteTransferStage` (`4` variants), `ChainPortScenarioSlot` (`16` variants), `ChainPortVerificationProfile` (`2` variants), or `ChainSubstituteTable` (`15` variants) is queried via `name(self)` or `wire_code(self)`, or any variant of `PreHardSettlementTier`, `HardOrSettledTier`, or `ChainSubstituteChainAgnosticPosture` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name: &str` matches one variant's canonical `name()` spelling in the target closed set's `ALL` slice.
//!   Decision: total scan over `ALL` locates the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name: &str` matches no variant's `name()` spelling in `ALL` (including empty, uppercase, whitespace-padded, or unrecognized spellings).
//!   Decision: fails closed at the text intake boundary with the target closed set's `ChainSubstituteDomain` without carrying raw untrusted strings in the error.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ChainSubstituteError::UnknownIdentifierName { domain })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches one nonzero `wire_code()` in the target closed set's `ALL` slice.
//!   Decision: exhaustive `match` admits the nonzero discriminant into its unique closed variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` is `0_u8` or exceeds the target closed set's declared nonzero range.
//!   Decision: rejects reserved zero and out-of-range discriminants fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ChainSubstituteError::UnrecognizedWireCode { domain, wire_code })`.
//! - `BRANCH-TIER-FINALITY-NARROWING-AND-POSTURE-PROJECTIONS`:
//!   Condition: `SettlementTierFinalitySplit::from_settlement_tier(tier)` narrows any `SettlementTierIdentifier`, `PreHardSettlementTier` or `HardOrSettledTier` is projected via `into_tier(self)`, `ChainSubstituteChainAgnosticPosture` is projected via `into_active_posture(self)`, or `ChainSubstituteActivePosture` is queried via `health_mode(&self)`.
//!   Decision: exhaustive `match` with zero wildcard arms partitions `Included` and `Soft` into `SettlementTierFinalitySplit::PreHard` and `Hard` and `Settled` into `SettlementTierFinalitySplit::Finalized` (`EC-08`), projects narrowed tiers and postures onto their wider closed types, and maps each of the seven `ChainSubstituteActivePosture` arms bijectively onto `ChainSubstituteEndpointHealth` (`XA-06`).
//!   Dependency: `SettlementTierIdentifier` from [`protocol_products::deployment_identity`].
//!   Outcome: returns the exact `SettlementTierFinalitySplit`, `SettlementTierIdentifier`, `ChainSubstituteActivePosture`, or `ChainSubstituteEndpointHealth`.
//! - `BRANCH-MEMBER-AND-SUBSTITUTE-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any variant of `ChainSubstituteMemberError` or `ChainSubstituteError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats secret-free diagnostics from canonical `name()` spellings and scalar bounds and returns `None` from `Error::source`.
//!   Dependency: `ChainIdentifier::name`, `AuthorizationDecision::name`, and `AuthorizationDenialReason::name` from [`crate::ledger_views`], `ChainOperation::name` from [`crate::declaration`], `SettlementTierIdentifier::name` from [`protocol_products::deployment_identity`], and owned closed-identifier `name()` methods.
//!   Outcome: writes a secret-free diagnostic (`std::fmt::Result`) or returns `None`.
//!
//! Branches (relational boundary witnesses, invariant-checked state `try_new` and infallible `from_valid` constructors, and `ChainPortSubstitute::new`):
//! - `BRANCH-DECLARATION-AND-HEAD-WITNESS-REFUSAL`:
//!   Condition: `VerifiedChainDeclarationAndHead::try_new` receives `params.member_declaration.identifier() != params.canonical_head.chain_identifier()`, `params.canonical_head.chain_id_number() != params.member_declaration.service_capabilities().caip2_chain_id().chain_id()`, or `params.canonical_inspection.read_reference()` differing from `params.canonical_head`.
//!   Decision: refuses mismatched declaration-and-head chain identities, numeric chain IDs, or unaligned head `ReferenceTierInspectionView::read_reference` bindings at the fixture boundary.
//!   Dependency: `SettlementReference` and `ReferenceTierInspectionView::read_reference` from [`crate::ledger_views`], `ChainMemberDeclaration` accessors from [`crate::declaration`], and `Caip2ChainId::chain_id` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainSubstituteError::ChainIdentityMismatch { .. })`, `Err(ChainSubstituteError::ChainIdNumberMismatch { .. })`, or `Err(ChainSubstituteError::InspectionReferenceMismatch { .. })`.
//! - `BRANCH-DECLARATION-AND-HEAD-WITNESS-VALID`:
//!   Condition: `VerifiedChainDeclarationAndHead::try_new` receives chain- and `chain_id_number`-matched `(member_declaration, canonical_head)` and `canonical_inspection` whose `read_reference()` equals `canonical_head`.
//!   Decision: encapsulates the validated declaration-and-head tuple into private fields.
//!   Dependency: `SettlementReference` and `ReferenceTierInspectionView::read_reference` from [`crate::ledger_views`], `ChainMemberDeclaration` accessors from [`crate::declaration`], and `Caip2ChainId::chain_id` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Ok(VerifiedChainDeclarationAndHead)`.
//! - `BRANCH-POSTURE-BINDING-REFUSAL`:
//!   Condition: `VerifiedSubstitutePostureBinding::try_new` receives a `ChainSubstituteActivePosture` whose carried `ValidServiceDeclarationFailure`, `SettlementReference`, `ReferenceTierInspectionView`, `ChainSubstituteDivergentOverlay`, or `ValidChainQuorumRefusal` disagrees with `params.verified_head`'s `(chain_identifier, chain_id_number)`, carries `canonical_inspection.read_reference()` differing from `lagging_head` or `stalled_head` on `LaggingBehindHead` / `StalledHeadReference`, or enables `corrupt_proof_verification` on `ChainIdentifier::Base`.
//!   Decision: refuses cross-chain or cross-`chain_id_number` posture bindings, mismatched lagging/stalled `read_reference()` inspections, or `CT-JMT-512` proof corruption on non-proof-bearing `Base` (`XA-06`).
//!   Dependency: `SettlementReference`, `ReferenceTierInspectionView::read_reference`, and `ChainIdentifier::requires_ct_jmt_and_receipt_proofs` from [`crate::ledger_views`], plus `ValidServiceDeclarationFailure` and `ValidChainQuorumRefusal` from [`crate::error`].
//!   Outcome: returns `Err(ChainSubstituteError::ChainIdentityMismatch { .. })`, `Err(ChainSubstituteError::ChainIdNumberMismatch { .. })`, or `Err(ChainSubstituteError::InspectionReferenceMismatch { .. })`.
//! - `BRANCH-POSTURE-BINDING-TRY-NEW-AND-FROM-VALID`:
//!   Condition: `VerifiedSubstitutePostureBinding::try_new` receives a chain-aligned `ChainSubstituteActivePosture`, or `VerifiedSubstitutePostureBinding::from_valid` receives `ValidChainAgnosticPostureBindingParams` over `ChainSubstituteChainAgnosticPosture` (`HealthyCanonical` or `TransportUnavailable`).
//!   Decision: constructs `VerifiedSubstitutePostureBinding` (mapping `ValidChainAgnosticPostureBindingParams` exhaustively with zero runtime checks, `unwrap`, `expect`, `panic!`, or field defaults on `from_valid`).
//!   Dependency: `ChainSubstituteChainAgnosticPosture::into_active_posture`.
//!   Outcome: returns `Ok(VerifiedSubstitutePostureBinding)` on `try_new` or `VerifiedSubstitutePostureBinding` directly on `from_valid`.
//! - `BRANCH-LIFECYCLE-RECORD-STAGE-OR-TIER-REFUSAL`:
//!   Condition: `VerifiedAuthorizedEvaluation::try_new` receives `params.evaluation.decision() != AuthorizationDecision::Authorized`, or `ChainSubstituteEntitlementLifecycleRecord::try_new` receives cross-chain references, mismatched `(entitlement_contract, entitlement_id, observed_at_reference)` on `active_evaluation.attempt_context()`, non-`Authorized` `pre_hard_authorized_backup`, or `ActiveHolderAuthorized` / `RolledBackByPreHardReorg` with `hard_destruction_reference.is_some()` or without `Authorized` (`EC-08`).
//!   This branch likewise selects when `ChainSubstituteEntitlementLifecycleRecord::try_new` receives `ObservedPreHardStop` at `Hard`/`Settled` (`observed_at_reference.has_reached_hard_destruction_tier()`), with `hard_destruction_reference.is_some()`, or without `AuthorizationEvaluationOutcome::Denied { reason: PrincipalNotCurrentHolder | StaleOrMismatchedInterval, .. }`, or `FinalizedAtHardDestroy` at `Included`/`Soft` (`!observed_at_reference.has_reached_hard_destruction_tier()`), lacking valid `hard_destruction_reference`, retaining `pre_hard_authorized_backup.is_some()`, or without `Denied { reason: PrincipalNotCurrentHolder | StaleOrMismatchedInterval, .. }` (`EC-08`).
//!   Decision: refuses contradictory `EC-08` transfer-stage, settlement-tier, `hard_destruction_reference`, and `AuthorizationEvaluationOutcome` combinations so premature pre-`HARD` destruction and unfinalized `HARD` states are unrepresentable.
//!   Dependency: `SettlementTierFinalitySplit::from_settlement_tier`, plus `SettlementReference::has_reached_hard_destruction_tier`, `AuthorizationItemEvaluation`, `AuthorizationEvaluationOutcome`, `AuthorizationDecision`, `AuthorizationDenialReason`, and `AttemptContext` accessors from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainSubstituteError::ChainIdentityMismatch { .. })`, `Err(ChainSubstituteError::ChainIdNumberMismatch { .. })`, `Err(ChainSubstituteError::InvalidTransferStageProgression { .. })`, or `Err(ChainSubstituteError::EvaluationStageMismatch { .. })`.
//! - `BRANCH-LIFECYCLE-RECORD-TRY-NEW-AND-FROM-VALID`:
//!   Condition: `VerifiedAuthorizedEvaluation::try_new` receives an `Authorized` evaluation, `ChainSubstituteEntitlementLifecycleRecord::try_new` receives valid `EC-08` stage, tier, `hard_destruction_reference`, and evaluation parameters, or `ChainSubstituteEntitlementLifecycleRecord::from_valid` receives `ValidAuthorizedLifecycleRecordParams`.
//!   Decision: constructs `VerifiedAuthorizedEvaluation` or `ChainSubstituteEntitlementLifecycleRecord` (extracting `(chain_identifier, entitlement_contract, entitlement_id, observed_at_reference)` via `AuthorizationItemEvaluation::attempt_context` and `AttemptContext::settlement_reference` into `ActiveHolderAuthorized` with `hard_destruction_reference: None`, zero runtime checks, `unwrap`, `expect`, `panic!`, or field defaults on `from_valid`).
//!   Dependency: `AuthorizationItemEvaluation::attempt_context` and `AttemptContext::settlement_reference` from [`crate::ledger_views`].
//!   Outcome: returns `Ok(...)` on `try_new` or `ChainSubstituteEntitlementLifecycleRecord` directly on `from_valid`.
//! - `BRANCH-TIER-TIMELINE-AND-REORG-ENTRY-REFUSAL`:
//!   Condition: `ChainSubstituteSupersededReorgEntry::try_new` targets a `Hard` or `Settled` `superseded_reference` (`SettlementTierFinalitySplit::Finalized(finalized_tier)`), carries `superseded_inspection.read_reference()` differing from `superseded_reference`, or carries an identical, cross-chain, or cross-`chain_id_number` `replacement_reference`; or `ChainSubstituteTierTimeline::try_new` receives empty `tier_heads`, mismatched tier keys, chain identifiers, or `chain_id_number` values, non-monotonic `Settled <= Hard <= Soft <= Included` heights or timestamps, duplicate `canonical_inspections` or `superseded_reorgs`, overlap between `tier_heads` / `canonical_inspections` and `superseded_reorgs`, or table lengths exceeding `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE`.
//!   Decision: forbids reorganizing finalized `Hard` or `Settled` blocks (`EC-08`, `XA-06`), enforces disjoint canonical vs. superseded timeline state, and refuses non-monotonic or unbounded tier timelines.
//!   Dependency: `SettlementTierFinalitySplit::from_settlement_tier`, plus `SettlementReference` and `ReferenceTierInspectionView::read_reference` accessors from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainSubstituteError)` (`FinalizedReferenceReorgForbidden`, `InspectionReferenceMismatch`, `ReorgReplacementInvalid`, `ChainIdentityMismatch`, `ChainIdNumberMismatch`, `NonMonotonicTierTimeline`, `DuplicateLedgerEntryKey`, `TimelineCanonicalSupersededConflict`, or `TableCapacityExceeded`).
//! - `BRANCH-TIER-TIMELINE-AND-REORG-ENTRY-VALID-AND-FROM-VALID`:
//!   Condition: `ChainSubstituteSupersededReorgEntry::try_new` or `ChainSubstituteTierTimeline::try_new` receives valid monotonic timeline and pre-`Hard` reorg entries, or `ChainSubstituteTierTimeline::from_valid` receives `ValidChainSubstituteTierTimelineParams`.
//!   Decision: constructs `ChainSubstituteSupersededReorgEntry` or `ChainSubstituteTierTimeline` (mapping `ValidChainSubstituteTierTimelineParams` exhaustively with zero runtime checks, `unwrap`, `expect`, `panic!`, or field defaults on `from_valid`).
//!   Dependency: `VerifiedChainDeclarationAndHead` accessors and `BTreeMap::insert`.
//!   Outcome: returns `Ok(...)` on `try_new` or `ChainSubstituteTierTimeline` directly on `from_valid`.
//! - `BRANCH-INITIAL-STATE-TABLE-OR-CHAIN-REFUSAL`:
//!   Condition: `ChainSubstituteInitialState::try_new` receives cross-chain or cross-`chain_id_number` declarations, postures, timelines, proof outcomes, or ledger records, duplicate keys within any bounded `Vec` ledger table, an alias pointing to an unseeded `MerkleRoot` in `assets_by_root`, or any table exceeding `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE`.
//!   Decision: refuses inconsistent, dangling-alias, or oversized initial substitute snapshots before `ChainPortSubstitute` construction.
//!   Dependency: `VerifiedSubstitutePostureBinding::try_new`, ledger record chain-identifier accessors from [`crate::ledger_views`], and `ChainProofVerificationOutcome::chain_identifier` from [`crate::port`].
//!   Outcome: returns `Err(ChainSubstituteError)` (`ChainIdentityMismatch`, `ChainIdNumberMismatch`, `InspectionReferenceMismatch`, `DuplicateLedgerEntryKey`, `UnseededAliasTargetRoot`, or `TableCapacityExceeded`).
//! - `BRANCH-INITIAL-STATE-VALID-FROM-VALID-AND-SUBSTITUTE-NEW`:
//!   Condition: `ChainSubstituteInitialState::try_new` validates all initial tables, or `ChainSubstituteInitialState::from_valid` receives `ValidChainSubstituteInitialStateParams`, and `ChainPortSubstitute::new(ChainPortSubstituteConstructorParams { initial_state })` constructs the live substitute and is queried via `chain_identifier`, `endpoint_health`, or `Debug::fmt`.
//!   Decision: maps `ValidChainSubstituteInitialStateParams` exhaustively with zero runtime checks, `unwrap`, `expect`, `panic!`, or field defaults on `from_valid`, wraps the validated mutable state inside `ChainPortSubstitute`'s private `std::sync::Mutex` (recovering poisoned guards via `PoisonError::into_inner` on `endpoint_health` and `Debug::fmt`), and renders only `(chain_identifier, endpoint_health)` in `Debug`.
//!   Dependency: `ChainSubstituteTierTimeline::from_valid` and `ChainSubstituteActivePosture::health_mode`.
//!   Outcome: returns `Ok(ChainSubstituteInitialState)` / `ChainSubstituteInitialState` and `ChainPortSubstitute` projecting its exact `ChainIdentifier`, `ChainSubstituteEndpointHealth`, and secret-free `Debug` output.
//!
//! Branches (`ChainPortSubstitute` stateful control methods `configure_endpoint_posture`, `advance_tier_or_reorg`, `apply_entitlement_or_device_lifecycle`, and `upsert_ledger_records`):
//! - `BRANCH-CONFIGURE-POSTURE-REFUSAL`:
//!   Condition: `ChainPortSubstitute::configure_endpoint_posture` receives a `ChainSubstituteActivePosture` carrying a cross-chain or cross-`chain_id_number` reference, failure, overlay, or quorum refusal, `canonical_inspection.read_reference()` differing from `lagging_head` or `stalled_head` on `LaggingBehindHead` / `StalledHeadReference`, or `corrupt_proof_verification == true` on `ChainIdentifier::Base`.
//!   Decision: rejects the invalid posture inside a synchronous lock block without mutating `active_posture` (`XA-06`).
//!   Dependency: `SettlementReference`, `ReferenceTierInspectionView::read_reference`, and `ChainIdentifier::requires_ct_jmt_and_receipt_proofs` from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainSubstituteError::ChainIdentityMismatch { .. })`, `Err(ChainSubstituteError::ChainIdNumberMismatch { .. })`, or `Err(ChainSubstituteError::InspectionReferenceMismatch { .. })`.
//! - `BRANCH-CONFIGURE-POSTURE-SUCCESS`:
//!   Condition: `ChainPortSubstitute::configure_endpoint_posture` receives a chain-aligned `ChainSubstituteActivePosture`.
//!   Decision: atomically replaces `active_posture` inside the synchronous `Mutex` block (recovering poisoned guards via `PoisonError::into_inner`) and drops the guard before returning (`XA-06`).
//!   Dependency: `ChainSubstituteActivePosture::health_mode`.
//!   Outcome: returns `Ok(ConfigureEndpointPostureSuccessReturn { active_health: new_health })`.
//! - `BRANCH-ADVANCE-TIER-OR-REORG-BACKWARD-OR-FINALIZED-REFUSAL`:
//!   Condition: `ChainPortSubstitute::advance_tier_or_reorg` receives a cross-chain or cross-`chain_id_number` reference, a canonical head step that regresses below the current head height/tier for that slot, violates monotonic `Settled <= Hard <= Soft <= Included` height/timestamp ordering, or targets an already-superseded block, a reorganization targeting a `Hard` or `Settled` reference (`SettlementTierFinalitySplit::Finalized(finalized_tier)`), mismatched `inspection.read_reference()`, an identical replacement reference, or a new entry exceeding `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE`.
//!   Decision: fails closed without mutating `tier_timeline`, enforcing irreversible `Hard` and `Settled` finality, disjoint canonical vs. superseded timeline state, and monotonic tier progression (`XA-06`, `EC-08`).
//!   Dependency: `SettlementTierFinalitySplit::from_settlement_tier`, `SettlementReference`, and `ReferenceTierInspectionView::read_reference` accessors from [`crate::ledger_views`], plus `usize::checked_add`.
//!   Outcome: returns `Err(ChainSubstituteError)` (`ChainIdentityMismatch`, `ChainIdNumberMismatch`, `BackwardHeadProgressionRefused`, `NonMonotonicTierTimeline`, `TimelineCanonicalSupersededConflict`, `FinalizedReferenceReorgForbidden`, `InspectionReferenceMismatch`, `ReorgReplacementInvalid`, or `TableCapacityExceeded`).
//! - `BRANCH-ADVANCE-TIER-MONOTONIC-PROGRESSION`:
//!   Condition: `ChainPortSubstitute::advance_tier_or_reorg` receives a monotonic canonical head progression (`Included`, `Soft`, `Hard`, or `Settled`) with a valid `ReferenceTierInspectionView` (`read_reference()` matching the advanced head) within table bounds.
//!   Decision: updates `tier_heads` and `canonical_inspections` atomically under the synchronous lock block (`XA-06`, `EC-08`).
//!   Dependency: `BTreeMap::insert` and `SettlementReference::settlement_tier` from [`crate::ledger_views`].
//!   Outcome: returns `Ok(AdvanceTierOrReorgSuccessReturn)` reporting the updated canonical tier head and zero rolled-back transfers.
//! - `BRANCH-ADVANCE-PRE-HARD-REORG-AND-TRANSFER-ROLLBACK`:
//!   Condition: `ChainPortSubstitute::advance_tier_or_reorg` receives a reorganization superseding a `PreHardSettlementTier` (`Included` or `Soft`) reference onto an optional distinct same-chain, same-`chain_id_number` `replacement_reference`.
//!   Decision: removes the superseded block from `canonical_inspections`, records the `ChainSubstituteSupersededReorgEntry` (and updates `tier_heads` / `canonical_inspections` when `replacement_reference` and its canonical inspection are supplied), and rolls back every `ObservedPreHardStop` entitlement lifecycle record pinned to `superseded_reference` to `RolledBackByPreHardReorg` (restoring its `pre_hard_authorized_backup` when carried so pre-`HARD` reorgs never cause premature credential destruction, `XA-06`, `EC-08`).
//!   Dependency: `ChainSubstituteSupersededReorgEntry::try_new` and `usize::checked_add`.
//!   Outcome: returns `Ok(AdvanceTierOrReorgSuccessReturn)` reporting the recorded reorganization and exact count of rolled-back pre-`Hard` outbound transfers.
//! - `BRANCH-LIFECYCLE-TRANSITION-REFUSAL`:
//!   Condition: `ChainPortSubstitute::apply_entitlement_or_device_lifecycle` receives cross-chain records, attempts to transition an already-`FinalizedAtHardDestroy` entitlement back to `ActiveHolderAuthorized`, `ObservedPreHardStop`, or `RolledBackByPreHardReorg`, or supplies `ObservePreHardOutboundTransfer` at `Hard`/`Settled` (`observed_at_reference.has_reached_hard_destruction_tier()`), with `hard_destruction_reference.is_some()`, or without `AuthorizationEvaluationOutcome::Denied { reason: PrincipalNotCurrentHolder | StaleOrMismatchedInterval, .. }`.
//!   This branch likewise selects when `apply_entitlement_or_device_lifecycle` supplies `FinalizeOutboundTransferAtHard` at `Included`/`Soft` (`!observed_at_reference.has_reached_hard_destruction_tier()`), without valid `hard_destruction_reference`, or without `Denied { reason: PrincipalNotCurrentHolder | StaleOrMismatchedInterval, .. }`, supplies `RevokeAccountDeviceSigner` without a matching `!is_currently_active()` (`revoked_at_unix_seconds().is_some()`) `AccountDeviceSignerEntry` or without `Denied { reason: AuthorizationDenialReason::HandshakeKeyNotAdmitted, .. }`, or exceeds `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE`.
//!   Decision: refuses invalid `EC-08` transfer-finality or device-revocation transitions without mutating state.
//!   Dependency: `SettlementTierFinalitySplit::from_settlement_tier`, plus `SettlementReference::has_reached_hard_destruction_tier`, `AuthorizationItemEvaluation`, `AuthorizationEvaluationOutcome`, `AuthorizationDenialReason`, `ChainAccountStateView`, and `AccountDeviceSignerEntry` (`is_currently_active`, `revoked_at_unix_seconds`) accessors from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainSubstituteError)` (`ChainIdentityMismatch`, `ChainIdNumberMismatch`, `InvalidTransferStageProgression`, `EvaluationStageMismatch`, `RevokedDeviceMissingInAccountState`, or `TableCapacityExceeded`).
//! - `BRANCH-LIFECYCLE-PRE-HARD-STOP-HARD-DESTROY-AND-DEVICE-REVOKE`:
//!   Condition: `ChainPortSubstitute::apply_entitlement_or_device_lifecycle` receives a valid `ObservePreHardOutboundTransfer` (`Included` or `Soft`), `FinalizeOutboundTransferAtHard` (`Hard` or `Settled` with `Some(hard_destruction_reference)`), or `RevokeAccountDeviceSigner` transition within table bounds.
//!   Decision: atomically updates `entitlement_lifecycles`, `canonical_inspections` (`ReferenceTierInspectionView::hard_destruction_reference` on `Hard` destruction), `authorization_evaluations`, optional `authorization_batch_pages` and `entitlement_views`, or `accounts_by_principal` inside the synchronous lock block so subsequent reads stop attempts at the declared pre-`Hard` tier, expose `hard_destruction_reference()` / `has_reached_hard_destruction_tier()` once finalized at `Hard`/`Settled`, or deny revoked device keys via `AuthorizationDenialReason::HandshakeKeyNotAdmitted` (`EC-08`).
//!   Dependency: `ReferenceTierInspectionView::hard_destruction_reference` and `SettlementReference::has_reached_hard_destruction_tier` from [`crate::ledger_views`], `BTreeMap::insert`, and `usize::checked_add`.
//!   Outcome: returns `Ok(ApplyLifecycleTransitionSuccessReturn)` reporting the active `ChainSubstituteTransferStage` or revoked device commitment.
//! - `BRANCH-UPSERT-LEDGER-RECORDS-REFUSAL`:
//!   Condition: `ChainPortSubstitute::upsert_ledger_records` receives any record or `ChainProofVerificationOutcome` whose `ChainIdentifier` or `chain_id_number` disagrees with `self`, an alias binding targeting an unseeded `MerkleRoot`, duplicate keys within the same upsert batch, or a new key insertion that would push a target table past `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE`.
//!   Decision: refuses cross-chain, dangling-alias, duplicate, or out-of-bounds ledger upserts without mutating state.
//!   Dependency: ledger record chain-identifier accessors from [`crate::ledger_views`], `ChainProofVerificationOutcome::chain_identifier` from [`crate::port`], and `usize::checked_add`.
//!   Outcome: returns `Err(ChainSubstituteError)` (`ChainIdentityMismatch`, `ChainIdNumberMismatch`, `UnseededAliasTargetRoot`, `DuplicateLedgerEntryKey`, or `TableCapacityExceeded`).
//! - `BRANCH-UPSERT-LEDGER-RECORDS-SUCCESS`:
//!   Condition: `ChainPortSubstitute::upsert_ledger_records` receives chain-matched ledger records within `MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE`.
//!   Decision: inserts or replaces matching entries in place across the targeted deployment, asset, alias, entitlement/lock/transition, authorization, batch-page, grant-request, account, chain-aligned `ChainProofVerificationOutcome` (`BaseReceiptEvents` on `Base` and `< 4 KiB` `CT-JMT-512` / `receipts_root_64B` `ChainPqBundle` on `Chain_PQ`), archive `E_n`, or resource-estimation tables inside the synchronous lock block.
//!   Dependency: `BTreeMap::insert` and `usize::checked_add`.
//!   Outcome: returns `Ok(UpsertLedgerRecordsSuccessReturn)` reporting the count of upserted records.
//!
//! Branches (`IChainPort` implementation on `ChainPortSubstitute` across pre-fold `read_service_declaration` and all twelve post-admission operations):
//! - `BRANCH-PORT-PRE-FOLD-INJECTED-OR-TRANSPORT-REFUSAL`:
//!   Condition: `IChainPort::read_service_declaration` is invoked while `active_posture` is `PreFoldFault { failure, attach_member_source }` or `TransportUnavailable`.
//!   Decision: constructs `ServiceDeclarationRefusal` synchronously via `ServiceDeclarationRefusal::from_valid` (attaching `Box::new(ChainSubstituteMemberError::PreFoldTransportTimeout { chain })` when `attach_member_source` is `true` or on `TransportUnavailable` via `VerifiedUnreachableEndpoints::from_valid`), drops the `Mutex` guard before creating the future, and never aliases into `ChainError` (`XA-06`).
//!   Dependency: `ServiceDeclarationRefusal::from_valid` and `VerifiedUnreachableEndpoints::from_valid` from [`crate::error`].
//!   Outcome: returns `ReadServiceDeclarationFuture<'a>` resolving immediately to `Err(ServiceDeclarationRefusal)`.
//! - `BRANCH-PORT-PRE-FOLD-PARAM-POLICY-OR-TIER-REFUSAL`:
//!   Condition: `IChainPort::read_service_declaration` runs under a reachable posture, and `params.expected_chain != member_declaration.identifier()`, `payload.expected_caip2_chain_id != *member_declaration.service_capabilities().caip2_chain_id()`, `params.expected_tls_profile_form` or `payload.active_tls_profile` (`TlsProfileDescriptor::decode_receipt`) disagrees with `service_capabilities()`, `!member_declaration.access_scope().contains_subscope(&params.required_access_scope)`, `params.release_compatibility_form` or `payload.release_compatibility_set` (`ReleaseCompatibilitySetProduct::decode_receipt`) violates `Base` vs `Chain_PQ` policy, or no active/canonical head reference satisfies `params.target_minimum_tier`.
//!   Decision: fails closed ahead of the DAG fold via `ServiceDeclarationRefusal::from_valid` (`ChainIdMismatch`, `TlsProfileRejected`, `BaseCapabilityPolicy` / `ChainPqCapabilityPolicy`, or `QuorumReadinessInsufficient` via `VerifiedQuorumReadinessDeficit::from_valid`) with zero side effects (`XA-06`).
//!   Dependency: `SettlementReference::satisfies_minimum_tier` from [`crate::ledger_views`], `ChainMemberDeclaration` and `ChainAccessScope::contains_subscope` from [`crate::declaration`], `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`], `ReleaseCompatibilitySetProduct::decode_receipt` from [`protocol_products::compatibility_suite`], and `ServiceDeclarationRefusal::from_valid` and `VerifiedQuorumReadinessDeficit::from_valid` from [`crate::error`].
//!   Outcome: returns `ReadServiceDeclarationFuture<'a>` resolving immediately to `Err(ServiceDeclarationRefusal)`.
//! - `BRANCH-PORT-PRE-FOLD-DECLARATION-SUCCESS@v2`:
//!   Condition: `IChainPort::read_service_declaration` runs under a reachable posture and all chain-ID, TLS-profile, holder-subscope, release-compatibility, and `target_minimum_tier` checks pass.
//!   Decision: clones `(member_declaration, observed_head_reference)` synchronously (selecting the lagging or stalled head under `LaggingBehindHead` / `StalledHeadReference`, or the highest/target-satisfying canonical head from `tier_timeline`), emits a secret-free completion event in `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET`, and drops the `Mutex` guard before returning the ready future (`XA-06@v2`).
//!   Dependency: `SettlementReference` from [`crate::ledger_views`] and `ChainMemberDeclaration` from [`crate::declaration`].
//!   Outcome: returns `ReadServiceDeclarationFuture<'a>` resolving immediately to `Ok(ReadServiceDeclarationOutput { member_declaration, observed_head_reference })`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` capturing the secret-free `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` span and structured completion event (`XA-06@v2`).
//! - `BRANCH-PORT-POST-ADMISSION-TRANSPORT-OR-QUORUM-FAULT@v2`:
//!   Condition: any of the twelve post-admission `IChainPort` methods is invoked while `active_posture` is `TransportUnavailable`, `PreFoldFault { .. }`, or `QuorumFault { disposition, refusal }`.
//!   Decision: emits a secret-free refusal event in `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` and constructs `ChainError` synchronously via `ChainError::from_valid` (`PreEffectMember` with `ChainPreEffectDisposition::PreEffectFailure` and boxed `ChainSubstituteMemberError::RpcEndpointUnavailable` on `TransportUnavailable` / `PreFoldFault`; `QuorumRefusal` over `ChainQuorumRefusal::from_valid` aligned to the called `ChainOperation` on `QuorumFault`), leaving any borrowed `SignedIntentProduct` or `ClaimVoucherProduct` unconsumed (`XA-06@v2`).
//!   Dependency: `ChainQuorumRefusal::from_valid` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns the method's `Send` future resolving immediately to `Err(ChainError)`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` capturing the secret-free `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` span and structured refusal event (`XA-06@v2`).
//! - `BRANCH-PORT-POST-ADMISSION-SCOPE-OR-PLAN-REFUSAL`:
//!   Condition: any post-admission `IChainPort` method runs under a reachable data-serving posture, and `plan_params.operation()` or `plan_params.expected_chain()` mismatches, `!active_scope.admits_operation(operation)` or `!active_scope.contains_subscope(plan_params.required_access_scope())`, `!active_scope.permits_archive_history_reads()` on `RecoverArchiveEnvelope`, `!active_scope.admits_contract(...)` on a contract-targeted query, or `!active_scope.admits_namespace(...)` on an `AliasKey` query.
//!   Decision: validates boundary scope violations via `ChainVerifiedScopeRejection::try_new` and returns `ChainError::from_valid` (`ScopeViolation` on admitted-width disallowed operations/contracts/namespaces/archive flags; `ReceiptForm` on plan-parameter or wrong-width principal mismatches) without touching ledger records.
//!   Dependency: `ChainAccessScope` predicates and `ChainStagePlanParams` accessors (`operation`, `expected_chain`, `required_access_scope`) from [`crate::declaration`], plus `ChainVerifiedScopeRejection::try_new` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns the method's `Send` future resolving immediately to `Err(ChainError)` with `ChainDisposition::ValueRefusal` and `AccessScopeViolation` or `ReceiptFormRefusal`.
//! - `BRANCH-PORT-SETTLEMENT-REFERENCE-AND-INSPECT-TIER`:
//!   Condition: `IChainPort::current_settlement_reference` or `IChainPort::inspect_reference_tier` passes posture, scope, and tier/clock boundary checks (`target_tier` pricing/floor checks or `checkpoint.age_seconds_at(observed_now_unix_seconds)`).
//!   Decision: on `current_settlement_reference`, returns the lagging or stalled head under `LaggingBehindHead` / `StalledHeadReference` or the matching/highest canonical tier head from `tier_timeline` (returning `ChainError::from_valid` with `ChainPreEffectDisposition::ValueRefusal` and `ChainSubstituteMemberError::TargetTierNotYetReached` when `target_tier` is not yet reached); on `inspect_reference_tier`, checks `superseded_reorgs` ahead of `canonical_inspections` so reorganized pre-`Hard` checkpoints return `InspectReferenceTierOutput { inspection, replacement_reference: Some(replacement) }` when replaced or `ChainQuorumRefusalDetail::ReferenceSupersededByReorg` (`ValidQuorumReorg::Unreplaced`) when unreplaced, while canonical checkpoints return `replacement_reference: None` with `ReferenceTierInspectionView::hard_destruction_reference()` (`XA-06`, `EC-08`).
//!   Dependency: `SettlementReference` (`age_seconds_at`, `satisfies_minimum_tier`) and `ReferenceTierInspectionView` from [`crate::ledger_views`], `InspectReferenceTierOutput` from [`crate::port`], `SettlementTierIdentifier` checks from [`protocol_products::deployment_identity`], and `ChainQuorumRefusal::from_valid` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Ok(CurrentSettlementReferenceOutput)` / `Ok(InspectReferenceTierOutput)` (or `Err(ChainError)` on invalid receipt input, unreplaced reorg supersession, unreached tier, or unseeded checkpoint).
//! - `BRANCH-PORT-AUTHORIZATION-SINGLE-AND-BATCH-LIFECYCLE`:
//!   Condition: `IChainPort::evaluate_authorization` or `IChainPort::evaluate_authorization_batch` passes posture, contract scope, `reference` tier/pricing, integer-offset batch pagination bounds (`page_offset: u32`, `max_page_items: u16` in `1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS`), and `AttemptContext` wrapper `decode_receipt` checks.
//!   Decision: serves any matching `DivergentOverlay` conflicting evaluation/page first (`XA-06`), otherwise resolves from stateful `entitlement_lifecycles`, `accounts_by_principal` revoked-device entries (`!is_currently_active()` / `revoked_at_unix_seconds().is_some()`), `authorization_evaluations`, and `authorization_batch_pages` — reflecting `ActiveHolderAuthorized` / `RolledBackByPreHardReorg` (`AuthorizationEvaluationOutcome::Authorized`), `ObservedPreHardStop` (`AuthorizationEvaluationOutcome::Denied { reason: PrincipalNotCurrentHolder | StaleOrMismatchedInterval, .. }` while `!reference.has_reached_hard_destruction_tier()`), `FinalizedAtHardDestroy` (`Denied { reason: PrincipalNotCurrentHolder | StaleOrMismatchedInterval, .. }` at `reference.has_reached_hard_destruction_tier()`), and revoked device signers (`Denied { reason: AuthorizationDenialReason::HandshakeKeyNotAdmitted, .. }`) (`XA-06`, `EC-08`).
//!   Dependency: `AttemptContext`, `AuthorizationEvaluationBatchRequest`, `AuthorizationEvaluationOutcome`, `AuthorizationDenialReason`, `AuthorizationItemEvaluation`, `AuthorizationBatchPageView`, and `AccountDeviceSignerEntry` from [`crate::ledger_views`], `decode_receipt` across [`protocol_products::deployment_identity`] and [`protocol_products::key_commitment`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Ok(EvaluateAuthorizationOutput)` / `Ok(EvaluateAuthorizationBatchOutput)` (or `Err(ChainError)` with `ReceiptFormRefusal` on malformed inputs or `PreEffectMember` `UnseededLedgerResource` when unseeded).
//! - `BRANCH-PORT-DEPLOYMENT-ASSET-TRANSITION-GRANT-AND-ACCOUNT-READS`:
//!   Condition: `read_deployment_and_locators`, `read_asset_supply_and_parameter_sets`, `read_entitlement_transitions_and_locks`, `read_grant_requests_batch`, or `read_account_and_envelope_keys` passes posture, scope, `reference`, `page_offset: u32` and `max_page_items: u16` (`1..=MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS`) pagination, and inbound product `decode_receipt` checks.
//!   Decision: serves any matching `DivergentOverlay` conflicting interval state on `read_entitlement_transitions_and_locks` (`XA-06`), otherwise looks up the matching record in `deployments`, `assets_by_root` / `aliases_to_root`, `entitlement_views`, `grant_request_pages`, or `accounts_by_principal` without mutating any table (`IdempotentReadOnlyQuery`, `EC-08`).
//!   Dependency: ledger view types from [`crate::ledger_views`], `AssetLedgerQueryTarget` from [`crate::port`], `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Ok(ReadDeploymentAndLocatorsOutput)`, `Ok(ReadAssetSupplyAndParameterSetsOutput)`, `Ok(ReadEntitlementTransitionsAndLocksOutput)`, `Ok(ReadGrantRequestsBatchOutput)`, or `Ok(ReadAccountAndEnvelopeKeysOutput)` (or `Err(ChainError)` on receipt-decode failure or unseeded key).
//! - `BRANCH-PORT-PROOFS-ARCHIVE-ENVELOPE-AND-NON-CONSUMING-ESTIMATE`:
//!   Condition: `verify_state_and_event_proofs`, `recover_archive_envelope`, or `estimate_fee_and_resources` passes posture, scope (`permits_archive_history_reads` on archive recovery), `reference`, query bounds (refusing non-empty `state_slot_queries` or `supplied_proof_bundle.is_some()` on `ChainIdentifier::Base`, and enforcing `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` / `1..=MAX_CT_PROOF_PACKET_BYTES` `< 4 KiB` `CT-JMT-512` and `receipts_root_64B` packet bounds on `ChainIdentifier::ChainPq`), and non-consuming inbound `decode_receipt` checks (borrowing `&'a SignedIntentProduct` and `&'a ClaimVoucherProduct` by shared reference without consuming `SingleUseWrapper` custody).
//!   Decision: on `verify_state_and_event_proofs` under `DivergentOverlay` with `corrupt_proof_verification == true` at `target_reference`, returns `ChainError::from_valid` with `ChainPreEffectDisposition::ValueRefusal` and `ChainSubstituteMemberError::EndpointDataCorruption` (`XA-06`); otherwise resolves the chain-aligned `ChainProofVerificationOutcome` (`BaseReceiptEvents` on `ChainIdentifier::Base` or `ChainPqBundle(VerifiedChainProofBundle)` on `ChainIdentifier::ChainPq`), `RecoveredArchiveEnvelope`, or `ChainResourceEstimate` from the substitute's bounded tables without mutating state.
//!   Dependency: `ChainProofVerificationOutcome` from [`crate::port`], `VerifiedChainProofBundle`, `RecoveredArchiveEnvelope`, and `ChainResourceEstimate` from [`crate::ledger_views`], `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`], `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::intent_and_voucher_forms`], and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Ok(VerifyStateAndEventProofsOutput)`, `Ok(RecoverArchiveEnvelopeOutput)`, or `Ok(EstimateFeeAndResourcesOutput)` with borrowed single-use wrappers unconsumed (or `Err(ChainError)` on corrupted proof, malformed input, or unseeded resource).
//!
//! Branches (`run_chain_port_contract`, `mock_run_chain_port_contract`, and `ChainPortContractFailure` diagnostics):
//! - `BRANCH-PORT-CONTRACT-SCENARIO-OR-PRE-FOLD-FAILURE`:
//!   Condition: `run_chain_port_contract(deps, params, payload)` lacks a required `ChainPortScenarioSlot` in `deps.scenario_ports` (`ChainPortScenarioSlot::ALL` under `DeterministicFullMatrix`, or any slot in `params.required_scenarios` under `LiveServiceSubset`), `deps.active_port.read_service_declaration(...)` rejects the valid pre-fold fixture or disagrees with `params.expected_chain` or `accept_chain` over `ReadServiceDeclaration`, or wiring `deps.active_port` into `ChainRegisteredEndpoint` and `ChainCallDeps` fails.
//!   Decision: aborts the port-contract run deterministically naming the missing scenario slot, unexpected pre-fold outcome, boxed `accept_chain` `ChainCompositionRefusal`, or `ChainCallDepsBuildError`.
//!   Dependency: `IChainPort::read_service_declaration` from [`crate::port`], `accept_chain` from [`crate::acceptance`], and `ChainEndpointOrdinal::try_new`, `ChainRegisteredEndpoint::try_new`, and `ChainCallDeps::try_new` from [`crate::call`].
//!   Outcome: returns `Err(ChainPortContractFailure::MissingScenarioPort { .. })`, `Err(ChainPortContractFailure::PreFoldDeclarationUnexpectedOutcome { .. })`, `Err(ChainPortContractFailure::AcceptanceCheckFailed { .. })`, or `Err(ChainPortContractFailure::CallDepsWiringRejected { .. })`.
//! - `BRANCH-PORT-CONTRACT-POST-ADMISSION-REPLAY-OR-SCENARIO-FAILURE`:
//!   Condition: executing any of the twelve post-admission operations on `deps.active_port` directly or via `call_chain` returns `Err(chain_error)`, repeating a read query produces a differing output, re-decoding borrowed `SignedIntentProduct` or `ClaimVoucherProduct` after `EstimateFeeAndResources` fails, any configured `ChainPortScenarioSlot` port violates its expected pre-fold refusal, transport fault, least-authority `AccessScopeViolation`, monotonic `Included -> Soft -> Hard -> Settled` tier progression, `EC-08` pre-`Hard` transfer stop / `Hard` destruction / pre-`Hard` reorg supersession / revoked-device denial, or `XA-06` stale (`> τ_soft`) / divergent / invalid-proof outcome, or `usize::checked_add` overflows.
//!   Decision: fails closed naming the exact failing operation, `ChainDisposition`, or `ChainPortScenarioSlot` (`XA-06`, `EC-08`).
//!   Dependency: `IChainPort` from [`crate::port`], `call_chain` from [`crate::call`], `SignedIntentProduct::decode_receipt` and `ClaimVoucherProduct::decode_receipt` from [`protocol_products::intent_and_voucher_forms`], and `usize::checked_add`.
//!   Outcome: returns `Err(ChainPortContractFailure)` (`PostAdmissionOperationFailed`, `IdempotentReadReplayDrift`, `BorrowedSingleUseCustodyCorrupted`, `PreFoldDeclarationUnexpectedOutcome`, `ScenarioExpectationViolated`, or `CounterOverflow`).
//! - `BRANCH-PORT-CONTRACT-PASS-AND-MOCK`:
//!   Condition: `run_chain_port_contract(deps, params, payload)` verifies `deps.active_port` pre-fold `read_service_declaration`, `accept_chain`, all twelve post-admission `IChainPort` and `call_chain` operations, idempotent repeated reads, non-consuming `SignedIntentProduct` and `ClaimVoucherProduct` borrows, and every required `ChainPortScenarioSlot` across `XA-06` and `EC-08` (or `mock_run_chain_port_contract` is invoked through `RunChainPortContractFn`).
//!   Decision: tallies verified pre-fold checks, post-admission operations, scenario slots, and idempotent replays via `usize::checked_add` with zero lock guards across `.await` and zero bare arithmetic.
//!   Dependency: `IChainPort` from [`crate::port`], `accept_chain` from [`crate::acceptance`], `call_chain` from [`crate::call`], `build_chain_port_contract_summary`, and `usize::checked_add`.
//!   Outcome: returns `Ok(ChainPortContractSummary)`.
//! - `BRANCH-PORT-CONTRACT-FAILURE-DISPLAY-AND-SOURCE`:
//!   Condition: any `ChainPortContractFailure` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats secret-free diagnostics from closed identifier `name()` spellings and surfaces `Some(source)` referencing `ChainCallDepsBuildError` on `CallDepsWiringRejected` and `Some(source.as_ref())` referencing boxed `ChainCompositionRefusal` on `AcceptanceCheckFailed` (`None` on domain-local variants).
//!   Dependency: `ChainOperation::name` from [`crate::declaration`], `ChainDisposition::name` from [`crate::error`], `ChainCompositionRefusal` from [`crate::acceptance`], `ChainCallDepsBuildError` from [`crate::call`], and `ChainPortScenarioSlot::name`.
//!   Outcome: writes a secret-free diagnostic (`std::fmt::Result`) or returns the exact `Option<&(dyn std::error::Error + 'static)>`.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod controls;
mod controls_lifecycle;
mod error_fmt;
mod identifiers;
mod identifiers_narrowed;
mod interface;
mod interface_contract;
mod interface_controls;
mod interface_state;
mod mock;
mod mock_contract;
mod mock_contract_builders;
mod mock_contract_ops;
mod mock_contract_scenarios;
mod mock_contract_verify;
mod mock_controls;
mod mock_seed;
mod mock_state;
mod mock_timeline;
mod port_impl;
mod port_impl_auth_and_catalog;
mod port_impl_extended;
mod port_impl_pre_fold;
mod port_impl_proofs_archive_estimate;
mod state;
mod state_initial;
mod state_timeline;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract;
#[cfg(test)]
mod test_controls;
#[cfg(test)]
mod test_port_reads;
#[cfg(test)]
mod test_port_reads_data;
#[cfg(test)]
mod test_state;

pub use self::interface::{
    CHAIN_PORT_SUBSTITUTE_SPAN_TARGET, ChainPortScenarioSlot, ChainPortScenarioSlotAdmissionReturn,
    ChainPortVerificationProfile, ChainPortVerificationProfileAdmissionReturn,
    ChainSubstituteChainAgnosticPosture, ChainSubstituteDomain,
    ChainSubstituteDomainAdmissionReturn, ChainSubstituteEndpointHealth,
    ChainSubstituteEndpointHealthAdmissionReturn, ChainSubstituteError, ChainSubstituteMemberError,
    ChainSubstituteTable, ChainSubstituteTableAdmissionReturn, ChainSubstituteTransferStage,
    ChainSubstituteTransferStageAdmissionReturn, HardOrSettledTier,
    MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE, PreHardSettlementTier, SettlementTierFinalitySplit,
};
pub use self::interface_contract::{
    ChainPortContractDeps, ChainPortContractFailure, ChainPortContractFuture,
    ChainPortContractParams, ChainPortContractPayload, ChainPortContractReturn,
    ChainPortContractSummary, RunChainPortContractFn,
};
pub use self::interface_controls::{
    AdvanceTierOrReorgParams, AdvanceTierOrReorgPayload, AdvanceTierOrReorgReturn,
    AdvanceTierOrReorgSuccessReturn, ApplyLifecycleTransitionParams,
    ApplyLifecycleTransitionPayload, ApplyLifecycleTransitionReturn,
    ApplyLifecycleTransitionSuccessReturn, ConfigureEndpointPostureParams,
    ConfigureEndpointPosturePayload, ConfigureEndpointPostureReturn,
    ConfigureEndpointPostureSuccessReturn, UpsertLedgerRecordsParams, UpsertLedgerRecordsPayload,
    UpsertLedgerRecordsReturn, UpsertLedgerRecordsSuccessReturn,
};
pub use self::interface_state::{
    ChainPortSubstitute, ChainPortSubstituteConstructorParams, ChainSubstituteActivePosture,
    ChainSubstituteAliasKey, ChainSubstituteAssetEntry, ChainSubstituteBatchPageEntry,
    ChainSubstituteDivergentOverlay, ChainSubstituteEntitlementLifecycleRecord,
    ChainSubstituteEntitlementLifecycleRecordConstructorParams,
    ChainSubstituteEntitlementLifecycleRecordTryNewReturn, ChainSubstituteEntitlementViewsEntry,
    ChainSubstituteGrantPageEntry, ChainSubstituteInitialState,
    ChainSubstituteInitialStateConstructorParams, ChainSubstituteInitialStateTryNewReturn,
    ChainSubstituteSupersededReorgEntry, ChainSubstituteSupersededReorgEntryConstructorParams,
    ChainSubstituteSupersededReorgEntryTryNewReturn, ChainSubstituteTierTimeline,
    ChainSubstituteTierTimelineConstructorParams, ChainSubstituteTierTimelineTryNewReturn,
    ValidAuthorizedLifecycleRecordParams, ValidChainAgnosticPostureBindingParams,
    ValidChainSubstituteInitialStateParams, ValidChainSubstituteTierTimelineParams,
    VerifiedAuthorizedEvaluation, VerifiedAuthorizedEvaluationConstructorParams,
    VerifiedAuthorizedEvaluationTryNewReturn, VerifiedChainDeclarationAndHead,
    VerifiedChainDeclarationAndHeadConstructorParams, VerifiedChainDeclarationAndHeadTryNewReturn,
    VerifiedSubstitutePostureBinding, VerifiedSubstitutePostureBindingConstructorParams,
    VerifiedSubstitutePostureBindingTryNewReturn,
};
pub use self::mock::{
    AdvanceTierOrReorgParamsOverrides, AdvanceTierOrReorgPayloadOverrides,
    AdvanceTierOrReorgSuccessReturnOverrides, ApplyLifecycleTransitionParamsOverrides,
    ApplyLifecycleTransitionPayloadOverrides, ApplyLifecycleTransitionSuccessReturnOverrides,
    ChainPortContractDepsOverrides, ChainPortContractParamsOverrides,
    ChainPortContractPayloadOverrides, ChainPortContractSummaryOverrides,
    ChainPortSubstituteConstructorParamsOverrides, ChainPortSubstituteOverrides,
    ChainSubstituteAliasKeyOverrides, ChainSubstituteAssetEntryOverrides,
    ChainSubstituteBatchPageEntryOverrides, ChainSubstituteDivergentOverlayOverrides,
    ChainSubstituteEntitlementLifecycleRecordConstructorParamsOverrides,
    ChainSubstituteEntitlementLifecycleRecordOverrides,
    ChainSubstituteEntitlementViewsEntryOverrides, ChainSubstituteGrantPageEntryOverrides,
    ChainSubstituteInitialStateConstructorParamsOverrides, ChainSubstituteInitialStateOverrides,
    ChainSubstituteSupersededReorgEntryConstructorParamsOverrides,
    ChainSubstituteSupersededReorgEntryOverrides,
    ChainSubstituteTierTimelineConstructorParamsOverrides, ChainSubstituteTierTimelineOverrides,
    ConfigureEndpointPostureParamsOverrides, ConfigureEndpointPosturePayloadOverrides,
    ConfigureEndpointPostureSuccessReturnOverrides, UpsertLedgerRecordsParamsOverrides,
    UpsertLedgerRecordsPayloadOverrides, UpsertLedgerRecordsSuccessReturnOverrides,
    ValidAuthorizedLifecycleRecordParamsOverrides, ValidChainAgnosticPostureBindingParamsOverrides,
    ValidChainSubstituteInitialStateParamsOverrides,
    ValidChainSubstituteTierTimelineParamsOverrides,
    VerifiedAuthorizedEvaluationConstructorParamsOverrides, VerifiedAuthorizedEvaluationOverrides,
    VerifiedChainDeclarationAndHeadConstructorParamsOverrides,
    VerifiedChainDeclarationAndHeadOverrides,
    VerifiedSubstitutePostureBindingConstructorParamsOverrides,
    VerifiedSubstitutePostureBindingOverrides, build_advance_tier_or_reorg_params,
    build_advance_tier_or_reorg_payload, build_advance_tier_or_reorg_success_return,
    build_apply_lifecycle_transition_params, build_apply_lifecycle_transition_payload,
    build_apply_lifecycle_transition_success_return, build_chain_port_contract_deps,
    build_chain_port_contract_params, build_chain_port_contract_payload,
    build_chain_port_contract_summary, build_chain_port_substitute,
    build_chain_port_substitute_constructor_params, build_chain_substitute_alias_key,
    build_chain_substitute_asset_entry, build_chain_substitute_batch_page_entry,
    build_chain_substitute_divergent_overlay, build_chain_substitute_entitlement_lifecycle_record,
    build_chain_substitute_entitlement_lifecycle_record_constructor_params,
    build_chain_substitute_entitlement_views_entry, build_chain_substitute_grant_page_entry,
    build_chain_substitute_initial_state, build_chain_substitute_initial_state_constructor_params,
    build_chain_substitute_superseded_reorg_entry,
    build_chain_substitute_superseded_reorg_entry_constructor_params,
    build_chain_substitute_tier_timeline, build_chain_substitute_tier_timeline_constructor_params,
    build_configure_endpoint_posture_params, build_configure_endpoint_posture_payload,
    build_configure_endpoint_posture_success_return, build_upsert_ledger_records_params,
    build_upsert_ledger_records_payload, build_upsert_ledger_records_success_return,
    build_valid_authorized_lifecycle_record_params,
    build_valid_chain_agnostic_posture_binding_params,
    build_valid_chain_substitute_initial_state_params,
    build_valid_chain_substitute_tier_timeline_params, build_verified_authorized_evaluation,
    build_verified_authorized_evaluation_constructor_params,
    build_verified_chain_declaration_and_head,
    build_verified_chain_declaration_and_head_constructor_params,
    build_verified_substitute_posture_binding,
    build_verified_substitute_posture_binding_constructor_params, mock_run_chain_port_contract,
    run_chain_port_contract,
};
