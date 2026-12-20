//! Cohesive dynamically dispatchable chain state and archive-read port interface over [`crate::ledger_views`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port interface folder sits directly above [`crate::ledger_views`], [`crate::declaration`], and [`crate::error`] with zero concrete, adapter, algebraic-capability, process-boundary, or vendor RPC dependencies, owning the cohesive `dyn`-compatible `IChainPort` trait and its fixed three-arity parameter, payload, output, two-arm return, and heap-allocated `Send` future types consumed across `chain-port` sibling folders, `adapter-chain-base`, `adapter-chain-pq`, downstream discovery and stage packages, and composition roots.
//! Keeping `IChainPort` strictly `dyn`-compatible (`Send + Sync`, zero `Sized` bound on implementers or supertraits, zero associated types or constants, zero generic methods, shared-reference `&'a self` receivers, and zero `async fn` or `impl Trait` returns) lets `chain-port/call` and concurrent `2-of-3` `chain-port/quorum_view` aggregation dispatch uniformly over `Arc<dyn IChainPort>` handles across classical-launch `Base` and post-quantum `Chain_PQ` without leaking vendor clients or triggering positional-argument lints.
//! Separating pre-fold `IChainPort::read_service_declaration` (`Result<ReadServiceDeclarationOutput, ServiceDeclarationRefusal>`) from the twelve post-admission state, authorization, locator, transition, grant-request, account, proof-verification, archive-recovery, and resource-estimation operations (`Result<<Method>Output, ChainError>`) preserves distinct pre-fold service-declaration refusals with zero `From` conversion aliasing into runtime `ValueRefusal` outcomes and zero per-function return wrapper structs.
//! Because `chain-port` models read-only ledger, proof, archive, and estimation views (`performs_irreversible_effect == false`, zero `reconcile` entrypoint), every `IChainPort` operation executes with zero on-chain mutations, zero session locks, and zero `SingleUseWrapper` consumption (`EstimateFeeAndResourcesPayload<'a>` inspecting borrowed `&'a SignedIntentProduct` and `&'a ClaimVoucherProduct` references by shared borrow so explicit `IntentNonce` and `VoucherNonce` artifacts remain unconsumed for downstream submission).
//!
//! Requirements:
//! - `LC-01`
//! - `LC-02`
//! - `LC-03`
//! - `LC-04`
//! - `LC-05`
//! - `LC-06`
//! - `LC-07`
//! - `LC-08`
//! - `LC-09`
//! - `LC-10`
//! - `LC-11`
//! - `LC-12`
//! - `LC-13`
//! - `FF-04`
//! - `CD-04`
//! - `LI-01`
//! - `R10`
//! - `BS20`
//! - `BS36`
//!
//! Architectural surface and owned types in `interface.rs` (with inherent `ChainProofVerificationOutcome` projections in `mod.rs`, zero standalone production functions, and zero shared prefix or suffix across every owned enum's variants):
//! - Cohesive `dyn`-compatible port trait, least-authority scoping, and process-boundary execution rules:
//!   - `pub trait IChainPort: Send + Sync` declares all thirteen cohesive read-only ledger, proof, archive, and estimation methods aligned bijectively with `ChainOperation` from [`crate::declaration`]: `read_service_declaration`, `current_settlement_reference`, `inspect_reference_tier`, `evaluate_authorization`, `evaluate_authorization_batch`, `read_deployment_and_locators`, `read_asset_supply_and_parameter_sets`, `read_entitlement_transitions_and_locks`, `read_grant_requests_batch`, `read_account_and_envelope_keys`, `verify_state_and_event_proofs`, `recover_archive_envelope`, and `estimate_fee_and_resources`.
//!   - Every `IChainPort` implementer provides all thirteen methods whole without leaving any operation unimplemented or refusing every input by construction, enforces its constructed handle's `ChainAccessScope` (`allowed_operations`, `contract_scope`, `namespace_scope`, and `permits_archive_history_reads` from [`crate::declaration`]), and surfaces out-of-scope or form-incompatible requests as `ChainError` (`ChainDisposition::ValueRefusal` with `ChainRefusalDetail::AccessScopeViolation` or `ChainRefusalDetail::ReceiptFormRefusal` from [`crate::error`]).
//!   - Every adapter implementation executes each process-boundary call under its declared settings deadline and bounded transient-only retry schedule (`ChainDisposition::PreEffectFailure` with uniquely owned opaque `MemberSource` on post-admission transport or deadline failure; `ServiceDeclarationRefusal` on pre-fold capability-session failure), remains cancel-safe when a returned future drops before completion, never blocks an async worker thread, and never holds a lock guard or borrowed cell across an `.await` point.
//! - Named two-arm `Result` aliases and heap-allocated `Send` future aliases (`std::pin::Pin<Box<dyn std::future::Future<Output = ...> + Send + 'a>>`, eliminating inline nested generics in trait method signatures while adding zero per-function `*SuccessReturn` or `*ErrorReturn` wrapper structs):
//!   - Pre-fold service-declaration aliases over `ServiceDeclarationRefusal` from [`crate::error`]: `ReadServiceDeclarationReturn = Result<ReadServiceDeclarationOutput, ServiceDeclarationRefusal>` and `ReadServiceDeclarationFuture<'a> = Pin<Box<dyn Future<Output = ReadServiceDeclarationReturn> + Send + 'a>>`.
//!   - Post-admission settlement-reference and authorization aliases over `ChainError` from [`crate::error`]: `CurrentSettlementReferenceReturn = Result<CurrentSettlementReferenceOutput, ChainError>`, `CurrentSettlementReferenceFuture<'a>`, `InspectReferenceTierReturn = Result<InspectReferenceTierOutput, ChainError>`, `InspectReferenceTierFuture<'a>`, `EvaluateAuthorizationReturn = Result<EvaluateAuthorizationOutput, ChainError>`, `EvaluateAuthorizationFuture<'a>`, `EvaluateAuthorizationBatchReturn = Result<EvaluateAuthorizationBatchOutput, ChainError>`, and `EvaluateAuthorizationBatchFuture<'a>`.
//!   - Post-admission deployment, asset-supply, transition, grant-request, and account aliases over `ChainError` from [`crate::error`]: `ReadDeploymentAndLocatorsReturn = Result<ReadDeploymentAndLocatorsOutput, ChainError>`, `ReadDeploymentAndLocatorsFuture<'a>`, `ReadAssetSupplyAndParameterSetsReturn = Result<ReadAssetSupplyAndParameterSetsOutput, ChainError>`, `ReadAssetSupplyAndParameterSetsFuture<'a>`, `ReadEntitlementTransitionsAndLocksReturn = Result<ReadEntitlementTransitionsAndLocksOutput, ChainError>`, `ReadEntitlementTransitionsAndLocksFuture<'a>`, `ReadGrantRequestsBatchReturn = Result<ReadGrantRequestsBatchOutput, ChainError>`, `ReadGrantRequestsBatchFuture<'a>`, `ReadAccountAndEnvelopeKeysReturn = Result<ReadAccountAndEnvelopeKeysOutput, ChainError>`, and `ReadAccountAndEnvelopeKeysFuture<'a>`.
//!   - Post-admission proof-verification, archive-recovery, and resource-estimation aliases over `ChainError` from [`crate::error`]: `VerifyStateAndEventProofsReturn = Result<VerifyStateAndEventProofsOutput, ChainError>`, `VerifyStateAndEventProofsFuture<'a>`, `RecoverArchiveEnvelopeReturn = Result<RecoverArchiveEnvelopeOutput, ChainError>`, `RecoverArchiveEnvelopeFuture<'a>`, `EstimateFeeAndResourcesReturn = Result<EstimateFeeAndResourcesOutput, ChainError>`, and `EstimateFeeAndResourcesFuture<'a>`.
//! - Pre-fold service-declaration, settlement-reference, tier-inspection, and zero-gas `BS36` authorization parameter, payload, and output structs (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   - `IChainPort::read_service_declaration<'a>(&'a self, params: ReadServiceDeclarationParams, payload: ReadServiceDeclarationPayload) -> ReadServiceDeclarationFuture<'a>` (`ChainOperation::ReadServiceDeclaration`):
//!     - `ReadServiceDeclarationParams { pub expected_chain: ChainIdentifier, pub required_access_scope: ChainAccessScope, pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor, pub expected_tls_profile_form: TlsProfileDescriptorFormDescriptor, pub target_minimum_tier: SettlementTierIdentifier }` over [`crate::ledger_views`], [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::compatibility_suite`].
//!     - `ReadServiceDeclarationPayload { pub expected_caip2_chain_id: Caip2ChainId, pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>, pub active_tls_profile: Option<TlsProfileDescriptor>, pub observed_now_unix_seconds: u64 }` over [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], and [`protocol_products::key_commitment`].
//!     - `ReadServiceDeclarationOutput { pub member_declaration: ChainMemberDeclaration, pub observed_head_reference: SettlementReference }` over [`crate::declaration`] and [`crate::ledger_views`], binding `ChainServiceCapabilities` (`BaseServiceCapabilities` and `ChainPqServiceCapabilities`) across `$0.00` public-plaintext and project-dogfood `Base` policy (`BaseCatalogPricingPolicy`, `LC-03`), mandatory `LI-01` content terms, Day-1 `ML-DSA-87` `pq_key_commitment` and self-signed rotation guards (`LC-01`), `Chain_PQ` `64`-byte `QRVM` precompile posture and `HARD` `B_freeze` continuity (`ChainPqBFreezeContinuitySummary`, `LC-09`), `< 4 KiB` (`1..=MAX_CT_PROOF_PACKET_BYTES`) `CT-JMT-512` `ct_getProof` and `receipts_root_64B` capability (`LC-06`), state-locked `SingleUseFormDescriptor` `deployment_id` allocation (`FF-04` over [`boundary_wrappers::single_use_wrapper`]), dynamic post-registration unbounded supply (`R10`), and `LC-11` delivery-only reentrancy-guarded transitions.
//!   - `IChainPort::current_settlement_reference<'a>(&'a self, params: CurrentSettlementReferenceParams, payload: CurrentSettlementReferencePayload) -> CurrentSettlementReferenceFuture<'a>` (`ChainOperation::CurrentSettlementReference`, `LC-04`):
//!     - `CurrentSettlementReferenceParams { pub plan_params: ChainStagePlanParams, pub target_tier: SettlementTierIdentifier }` and `CurrentSettlementReferencePayload { pub observation_context: ChainReadObservationContext }` over [`crate::declaration`], [`crate::ledger_views`], and [`protocol_products::deployment_identity`], where `ChainReadObservationContext` pairs `(settlement_reference, observed_at_unix_millis)` with optional `StageIdempotencyKey`, optional `FencingToken`, and optional `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`] (computed on borrowed `&SingleUseWrapper` targets without consumption via secret-free `KMAC256` `KeyedDigest` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`]).
//!     - `CurrentSettlementReferenceOutput { pub reference: SettlementReference }` over [`crate::ledger_views`], returning the latest monotonic `Included`, `Soft`, `Hard`, or `Settled` reference satisfying `target_tier` with non-zero `SettlementHeaderRoots` (`[u8; 32]` `Base` block-hash and state-root commitments or `[u8; 64]` `Chain_PQ` multi-root `ChainPqMultiRootHeaderParams` commitments) and `block_timestamp_unix_seconds` for `τ_soft` freshness and `LC-04` pricing-tier gating.
//!   - `IChainPort::inspect_reference_tier<'a>(&'a self, params: InspectReferenceTierParams, payload: InspectReferenceTierPayload) -> InspectReferenceTierFuture<'a>` (`ChainOperation::InspectReferenceTier`, `LC-04`):
//!     - `InspectReferenceTierParams { pub plan_params: ChainStagePlanParams }`, `InspectReferenceTierPayload { pub observation_context: ChainReadObservationContext, pub checkpoint: SettlementReference, pub observed_now_unix_seconds: u64 }`, and `InspectReferenceTierOutput { pub inspection: ReferenceTierInspectionView, pub replacement_reference: Option<SettlementReference> }` over [`crate::declaration`] and [`crate::ledger_views`], reporting `ReferenceTierInspectionView` pricing and stricter-local tier floors (`effective_read_tier`), `tau_soft_seconds` freshness (`reference_age_seconds`, `is_within_tau_soft`), `hard_destruction_reference` progression to `Hard`/`Settled` finality for outbound-transfer credential destruction, or reorganization replacement.
//!   - `IChainPort::evaluate_authorization<'a>(&'a self, params: EvaluateAuthorizationParams, payload: EvaluateAuthorizationPayload) -> EvaluateAuthorizationFuture<'a>` (`ChainOperation::EvaluateAuthorization`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`):
//!     - `EvaluateAuthorizationParams { pub plan_params: ChainStagePlanParams }` and `EvaluateAuthorizationPayload { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub attempt_context: AttemptContext }` over [`crate::declaration`] and [`crate::ledger_views`] (binding `MerkleRoot`, `DeploymentId`, `PrincipalId`, `EntitlementId`, `HandshakeKeyCommitment`, `IntervalIndex`, and `SettlementReference` from [`protocol_products::merkle_commitment`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`]).
//!     - `EvaluateAuthorizationOutput { pub evaluation: AuthorizationItemEvaluation }` over [`crate::ledger_views`], preserving the complete `AttemptContext` with zero gas spend and zero session locks (`BS36`) and projecting three-state `AuthorizationDecision` (`Authorized`, `PendingSettlement`, or `Denied` via `AuthorizationEvaluationOutcome`) enforcing single-asset entitlement binding (`LC-02`), non-zero `64`-byte `recorded_envelope_digest` (`LC-11`), `Soft` or higher tier floors on priced deployments (`LC-04`), revoked or unadmitted handshake-key denial (`AuthorizationDenialReason::HandshakeKeyNotAdmitted`, `LC-13`), and zero authority from open grant requests (`AuthorizationDenialReason::OpenGrantRequestConfersZeroAuthority`, `LC-12`, `BS36`).
//!   - `IChainPort::evaluate_authorization_batch<'a>(&'a self, params: EvaluateAuthorizationBatchParams, payload: EvaluateAuthorizationBatchPayload) -> EvaluateAuthorizationBatchFuture<'a>` (`ChainOperation::EvaluateAuthorizationBatch`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`):
//!     - `EvaluateAuthorizationBatchParams { pub plan_params: ChainStagePlanParams }`, `EvaluateAuthorizationBatchPayload { pub observation_context: ChainReadObservationContext, pub batch_request: AuthorizationEvaluationBatchRequest }`, and `EvaluateAuthorizationBatchOutput { pub page: AuthorizationBatchPageView }` over [`crate::declaration`] and [`crate::ledger_views`], evaluating `1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` (`256`) uniform-chain `AttemptContext` items at one `SettlementReference` with zero gas spend, zero session locks, checked zero-based integer-offset pagination (`page_offset: u32`, `max_page_items: u16`, `total_requested_items: u32`, `next_page_offset: Option<u32>`), optional `< 4 KiB` `Chain_PQ` `CtJmtStateProofPacket`, and zero broadened authorization across mixed assets, principals, intervals, or settlements (`LC-06`, `BS36`).
//! - Deployment, locator, asset-supply, entitlement-transition, grant-request, and account-key parameter, payload, and output structs (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   - `IChainPort::read_deployment_and_locators<'a>(&'a self, params: ReadDeploymentAndLocatorsParams, payload: ReadDeploymentAndLocatorsPayload) -> ReadDeploymentAndLocatorsFuture<'a>` (`ChainOperation::ReadDeploymentAndLocators`, `LC-01`, `LC-03`, `LC-09`, `FF-04`, `LI-01`, `BS20`):
//!     - `ReadDeploymentAndLocatorsParams { pub plan_params: ChainStagePlanParams }` and `ReadDeploymentAndLocatorsPayload { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub deployment_id: DeploymentId }` over [`crate::declaration`], [`crate::ledger_views`], and [`protocol_products::deployment_identity`].
//!     - `ReadDeploymentAndLocatorsOutput { pub deployment: DeploymentLedgerRecordView }` over [`crate::ledger_views`], exposing the registry-assigned state-locked `DeploymentId` (`FF-04`, aligned with `SingleUseDeploymentId` from [`protocol_products::deployment_identity`]), `asset_root` (`MerkleRoot` from [`protocol_products::merkle_commitment`]), and Option C1 `PlaintextRootCommitment`.
//!       Also exposes `CompatibilityStatementProduct` and `DeploymentHashCardProduct` from [`protocol_products::compatibility_suite`], mandatory `ContentTermsProduct` (`LI-01`), `PieceGeometryProduct` from [`protocol_products::piece_geometry`], `BaseCatalogPricingPolicy` (`LC-03`), and magnet-sufficient `DeploymentLocatorsView` (`DeploymentSidecarLocatorEntry` and `SwarmLocatorProduct` from [`protocol_products::swarm_locators`] covering every live `ParameterSetDigest` sidecar with immutable registered sidecars `LC-09` and zero on-chain raw `ip:port` endpoints or static seeder snapshots `BS20`).
//!   - `IChainPort::read_asset_supply_and_parameter_sets<'a>(&'a self, params: ReadAssetSupplyAndParameterSetsParams, payload: ReadAssetSupplyAndParameterSetsPayload) -> ReadAssetSupplyAndParameterSetsFuture<'a>` (`ChainOperation::ReadAssetSupplyAndParameterSets`, `LC-01`, `LC-03`, `LC-07`, `LC-08`, `LC-09`, `FF-04`, `R10`):
//!     - Query selector `AssetLedgerQueryTarget` (`AssetRoot { asset_root: MerkleRoot, root_product: Option<MerkleRootProduct> }`, `AliasKey { namespace: String, opaque_version_key: Vec<u8> }`) over [`protocol_products::merkle_commitment`], `ReadAssetSupplyAndParameterSetsParams { pub plan_params: ChainStagePlanParams }`, and `ReadAssetSupplyAndParameterSetsPayload { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub query: AssetLedgerQueryTarget }` over [`crate::declaration`] and [`crate::ledger_views`].
//!     - `ReadAssetSupplyAndParameterSetsOutput { pub asset_state: AssetLedgerStateView, pub registered_deployments: Vec<DeploymentId> }` over [`crate::ledger_views`] and [`protocol_products::deployment_identity`], returning append-only `AliasBindingRecordView` records (`LC-01`), `EscrowAndClaimStateView` (`DeploymentAuthorityPosture::FirstFinderEscrow` at `$0.00` zero price `LC-03`, or `DeploymentAuthorityPosture::ExplicitPublisher` either registered directly `LC-01` or claimed with `claimed_from_escrow == true` under explicit `VoucherNonce` and `ML-DSA-87` `PqKeyCommitment` `LC-07`), `EntitlementSupplyStateView` confirming dynamic post-registration unbounded discretionary minting (`has_protocol_supply_cap == false`, `R10`), and `AssetParameterSetRecordView` records (`ParameterSetProduct` from [`protocol_products::credential_forms`] retired as `ParameterSetLifecycleState::RetiredZeroLiveEntitlements` solely when `live_entitlement_count == 0`, `LC-08`, `LC-09`).
//!   - `IChainPort::read_entitlement_transitions_and_locks<'a>(&'a self, params: ReadEntitlementTransitionsAndLocksParams, payload: ReadEntitlementTransitionsAndLocksPayload) -> ReadEntitlementTransitionsAndLocksFuture<'a>` (`ChainOperation::ReadEntitlementTransitionsAndLocks`, `LC-01`, `LC-02`, `LC-05`, `LC-10`, `LC-11`):
//!     - `ReadEntitlementTransitionsAndLocksParams { pub plan_params: ChainStagePlanParams }` and `ReadEntitlementTransitionsAndLocksPayload { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub entitlement_contract: PrincipalId, pub entitlement_id: EntitlementId, pub target_interval: Option<IntervalIndex> }` over [`crate::declaration`], [`crate::ledger_views`], and [`protocol_products::deployment_identity`].
//!     - `ReadEntitlementTransitionsAndLocksOutput { pub interval_state: EntitlementIntervalStateView, pub active_or_latest_lock: Option<PaymentLockStateView>, pub transitions: Vec<EntitlementTransitionRecordView> }` over [`crate::ledger_views`], exposing single-asset bearer interval state (`LC-02`), `CAIP-19`-mapped `PaymentAssetId` lock state (`PaymentLockStatus` variants `ActiveEscrowed`, `ReleasedOnDelivery`, `RefundedAtExpiry`, and `AutoRefundedAtBFreeze`, `LC-05`, `LC-09`, `LC-10`), and delivery-only reentrancy-guarded transitions (`EntitlementTransitionKind` bijective with `DeliveryPurpose`, `VerifierForm`, and `DeliveryStatementVersion` from [`protocol_products::delivery_statements`], explicit `IntentNonce` from [`protocol_products::intent_and_voucher_forms`], mandatory non-zero `64`-byte `recorded_envelope_digest`, `reentrancy_guard_post_final_state == true`, and `direct_transfer_and_approval_disabled == true`, `LC-05`, `LC-11`).
//!   - `IChainPort::read_grant_requests_batch<'a>(&'a self, params: ReadGrantRequestsBatchParams, payload: ReadGrantRequestsBatchPayload) -> ReadGrantRequestsBatchFuture<'a>` (`ChainOperation::ReadGrantRequestsBatch`, `LC-06`, `LC-12`):
//!     - `ReadGrantRequestsBatchParams { pub plan_params: ChainStagePlanParams, pub include_closed_requests: bool }`, `ReadGrantRequestsBatchPayload { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub asset_root: MerkleRoot, pub requester_filter: Option<PrincipalId>, pub page_offset: u32, pub max_page_items: u16 }`, and `ReadGrantRequestsBatchOutput { pub page: GrantRequestBatchPageView }` over [`crate::declaration`], [`crate::ledger_views`], [`protocol_products::merkle_commitment`], and [`protocol_products::deployment_identity`], returning `0..=MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` (`256`) durable `GrantRequestRecordView` records keyed by `(requester_principal, asset_root)` with checked zero-based integer-offset pagination (`page_offset: u32`, `total_matching_requests: u32`, `next_page_offset: Option<u32>`), optional `< 4 KiB` `Chain_PQ` `CtJmtStateProofPacket`, and `confers_decryption_authority == false` (`LC-06`, `LC-12`).
//!   - `IChainPort::read_account_and_envelope_keys<'a>(&'a self, params: ReadAccountAndEnvelopeKeysParams, payload: ReadAccountAndEnvelopeKeysPayload) -> ReadAccountAndEnvelopeKeysFuture<'a>` (`ChainOperation::ReadAccountAndEnvelopeKeys`, `LC-01`, `LC-08`, `LC-13`):
//!     - `ReadAccountAndEnvelopeKeysParams { pub plan_params: ChainStagePlanParams, pub suite_filter: Option<CompatibilitySuiteId> }`, `ReadAccountAndEnvelopeKeysPayload { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub account_principal: PrincipalId }`, and `ReadAccountAndEnvelopeKeysOutput { pub account_state: ChainAccountStateView }` over [`crate::declaration`], [`crate::ledger_views`], and [`protocol_products::deployment_identity`].
//!     - Exposes `20`-byte `Base` `ERC-1271` or `64`-byte `Chain_PQ` native `0x03` `ML-DSA-87` device-signer registries (`AccountDeviceSignerEntry` over `SignatureSchemeId` and `HandshakeKeyCommitment`, mandatory `pq_key_commitment: PqKeyCommitment`, and mandatory `did_document_anchor: DidDocumentAnchor` from [`protocol_products::key_commitment`], explicit `next_intent_nonce: IntentNonce`, and `BFreezeContinuityPosture`, `LC-01`, `LC-13`) alongside PoP-verified recipient `RegisteredEnvelopeKeyRecordView` entries (`EnvelopePublicKeyProduct`, `EnvelopeAlgebraIdentifier`, and `verified_pop_form: PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`] with identity-element rejection enforced, `LC-08`).
//! - State and event proof-verification, archive `E_n` envelope-recovery, fee and three-dimensional vector resource-estimation, and `test-support` builder surfaces:
//!   - `IChainPort::verify_state_and_event_proofs<'a>(&'a self, params: VerifyStateAndEventProofsParams, payload: VerifyStateAndEventProofsPayload) -> VerifyStateAndEventProofsFuture<'a>` (`ChainOperation::VerifyStateAndEventProofs`, `LC-06`, `LC-12`, `BS36`):
//!     - Supporting query structs (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) `StateProofSlotQuery { pub account_principal: PrincipalId, pub storage_slot_key_64b: [u8; BYTES64_IDENTIFIER_BYTES] }` and `ReceiptEventFilterQuery { pub emitting_contract: PrincipalId, pub topic_filters: Vec<[u8; BYTES64_IDENTIFIER_BYTES]> }` (`1..=MAX_RECEIPT_EVENT_TOPICS` `64`-byte indexed event topics matching `ChainReceiptEventProofPacket::topics_64b` on `Chain_PQ` and zero-padded `32`-byte EVM event topics on `Base`) over [`crate::ledger_views`] and [`protocol_products::deployment_identity`].
//!     - Closed chain-aligned verification outcome `ChainProofVerificationOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; zero shared variant prefix or suffix: `BaseReceiptEvents { settlement_reference: BaseSettlementReference, matched_event_count: u32 }` for `ChainIdentifier::Base` where `requires_ct_jmt_and_receipt_proofs()` is `false` and `state_slot_queries` is empty, and `ChainPqBundle(VerifiedChainProofBundle)` for `ChainIdentifier::ChainPq` where `CtJmtStateProofPacket`, `ChainReceiptEventProofPacket`, and `VerifiedChainProofBundle` are `ChainIdentifier::ChainPq`-only), exposing `chain_identifier(&self) -> ChainIdentifier`, `settlement_reference(&self) -> SettlementReference`, and `const fn chain_pq_bundle(&self) -> Option<&VerifiedChainProofBundle>` over [`crate::ledger_views`].
//!     - `VerifyStateAndEventProofsParams { pub plan_params: ChainStagePlanParams }`, `VerifyStateAndEventProofsPayload { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub state_slot_queries: Vec<StateProofSlotQuery>, pub event_log_queries: Vec<ReceiptEventFilterQuery>, pub supplied_proof_bundle: Option<VerifiedChainProofBundle> }`, and `VerifyStateAndEventProofsOutput { pub verification: ChainProofVerificationOutcome }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) over [`crate::declaration`] and [`crate::ledger_views`].
//!       Verifies `< 4 KiB` (`1..=MAX_CT_PROOF_PACKET_BYTES` `4_095`-byte inclusive per-packet ceiling, strictly below `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` `4_096` B combined with `0..=MAX_ANCESTRY_MMR_PEAK_BYTES` `2_048`-byte `FlyClient` MMR peaks) `512`-bit `CT-JMT-512` `ct_getProof` state packets (`CtJmtStateProofPacket`) and `Chain_PQ`-only `receipts_root_64B` event-log proof packets (`ChainReceiptEventProofPacket`) against `reference`'s `[u8; 64]` `Chain_PQ` header roots alongside `Base` receipt-event filter verification (`LC-06`, `LC-12`, `BS36`).
//!   - `IChainPort::recover_archive_envelope<'a>(&'a self, params: RecoverArchiveEnvelopeParams, payload: RecoverArchiveEnvelopePayload) -> RecoverArchiveEnvelopeFuture<'a>` (`ChainOperation::RecoverArchiveEnvelope`, `CD-04`, `LC-05`, `LC-06`, `LC-11`):
//!     - `RecoverArchiveEnvelopeParams { pub plan_params: ChainStagePlanParams }` (gated by `ChainAccessScope::permits_archive_history_reads()`), `RecoverArchiveEnvelopePayload { pub observation_context: ChainReadObservationContext, pub minimum_reference: Option<SettlementReference>, pub lookup_key: ArchiveEnvelopeLookupKey }`, and `RecoverArchiveEnvelopeOutput { pub recovered_envelope: RecoveredArchiveEnvelope }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::declaration`] and [`crate::ledger_views`].
//!     - Recovers a settled interval's encrypted recipient-delivery credential envelope `E_n` (`EnvelopeProduct` from [`protocol_products::envelope_and_pop_forms`] verified against non-zero `64`-byte `recorded_envelope_digest` and `ChainMemberDeclaration::admitted_archive_envelope_forms` / `ChainStagePlanParams::expected_archive_envelope_form`) from `Base` archive settlement calldata or event logs (`ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog`) or `Chain_PQ`'s segregated permanent `tx_envelope_root_64B` tree (`ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree` with `< 4 KiB` `tx_envelope_inclusion_proof_bytes`, decoupled from post-`HARD` prunable `witness_root_64B` proofs) when local envelope custody is lost (`CD-04`, `LC-05`, `LC-06`, `LC-11`).
//!   - `IChainPort::estimate_fee_and_resources<'a>(&'a self, params: EstimateFeeAndResourcesParams, payload: EstimateFeeAndResourcesPayload<'a>) -> EstimateFeeAndResourcesFuture<'a>` (`ChainOperation::EstimateFeeAndResources`, `LC-05`, `LC-07`, `LC-10`, `LC-13`):
//!     - Borrow-capable estimation target `ResourceEstimationTarget<'a>` (`Debug`, plus `PartialEq` and `Eq` under `#[cfg(any(test, feature = "test-support"))]`) enumerating `UnsignedIntentCall { action_kind: IntentActionKind, caip2_chain_id: Caip2ChainId, acting_principal: PrincipalId, target_contract: PrincipalId, intent_nonce: IntentNonce, call_payload_bytes: Vec<u8> }`, `DeliveryStatementBundle { action_kind: IntentActionKind, statement: DeliveryStatementProduct, proof: DeliveryProofProduct }`, `SignedIntentBorrow { signed_intent: &'a SignedIntentProduct }`, and `ClaimVoucherBorrow { claim_voucher: &'a ClaimVoucherProduct }` over [`protocol_products::deployment_identity`], [`protocol_products::delivery_statements`], and [`protocol_products::intent_and_voucher_forms`] (inspecting single-use artifacts by shared reference without consuming `SingleUseWrapper` custody from [`boundary_wrappers::single_use_wrapper`]).
//!     - `EstimateFeeAndResourcesParams { pub plan_params: ChainStagePlanParams, pub input_form: ResourceEstimationInputForm, pub is_priced_settlement: bool }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `EstimateFeeAndResourcesPayload<'a> { pub observation_context: ChainReadObservationContext, pub reference: SettlementReference, pub target: ResourceEstimationTarget<'a> }` (`Debug`, plus `PartialEq` and `Eq` under `#[cfg(any(test, feature = "test-support"))]`), and `EstimateFeeAndResourcesOutput { pub resource_estimate: ChainResourceEstimate }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::declaration`] and [`crate::ledger_views`].
//!     - Computes `ChainMeteringEstimate::BaseEvm(BaseFeeEstimate)` (`exec_gas_limit`, `max_fee_per_gas_wei`, `max_priority_fee_per_gas_wei`, `l1_data_fee_ceiling_wei`, and checked `total_fee_ceiling_wei` on `Base`) or `ChainMeteringEstimate::ChainPqVector(ChainPqVectorResourceEstimate)` (`[exec_gas, transient_witness_bytes, archive_bytes]` three-dimensional vector metering, refundable `StateSlotQuota` deposit, and checked `total_vector_fee_ceiling_atomic` alongside `PqUtilityPrecompilePosture` and `PqStarkVerifierPosture` on `Chain_PQ`) paired with optional `SponsorshipAllowanceEvaluation` bounding global-window, outstanding-liability, and per-identity sponsorship exposure via `quota_status: SponsorshipQuotaStatus` (`AdmittedWithinCap`, `GlobalWindowExhausted`, `LiabilityCeilingReached`, `IdentityWindowExhausted`) while refusing priced First-Finder claims and conferring zero fallback authorization (`LC-05`, `LC-07`, `LC-10`, `LC-13`).
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`, `Option`-override builders (`*Overrides` with `#[derive(Default)]` and `build_*`) in `mock.rs` for every owned `Params`, `Payload`, `Output`, and query struct across `ChainIdentifier::Base` and `ChainIdentifier::ChainPq` (with `build_estimate_fee_and_resources_payload` taking the handed `ResourceEstimationTarget<'a>` parameter ahead of `EstimateFeeAndResourcesPayloadOverrides`), while the stateful in-memory `IChainPort` substitute and reusable port-contract runner live in `chain-port/port_substitute`.
//!   - As a public family-port folder owning types, the `dyn`-compatible `IChainPort` trait, and `ChainProofVerificationOutcome`'s three inherent projections, this folder proves all nineteen `Requirements:` tags and both projection branches through `Covers:`-tagged public `///` executable documentation examples and `#[cfg(test)]` `dyn`-compatibility, projection, and builder unit tests.
//!
//! Branches (`ChainProofVerificationOutcome::chain_identifier`, `ChainProofVerificationOutcome::settlement_reference`, and `ChainProofVerificationOutcome::chain_pq_bundle`):
//! - `BRANCH-PROOF-OUTCOME-BASE-RECEIPT-EVENTS`: Condition: `self` is `ChainProofVerificationOutcome::BaseReceiptEvents { settlement_reference, matched_event_count }` (`ChainIdentifier::Base`).
//!   Decision: exhaustive `match` with zero wildcard arms projects `ChainIdentifier::Base`, widens `settlement_reference` via `BaseSettlementReference::into_settlement_reference`, and returns `None` from `chain_pq_bundle` because `CtJmtStateProofPacket` and `ChainReceiptEventProofPacket` bundles apply exclusively on `ChainIdentifier::ChainPq` (`LC-06`, `LC-12`, `BS36`).
//!   Dependency: `BaseSettlementReference::into_settlement_reference` from [`crate::ledger_views`].
//!   Outcome: `chain_identifier` returns `ChainIdentifier::Base`, `settlement_reference` returns the widened `SettlementReference`, and `chain_pq_bundle` returns `None`.
//! - `BRANCH-PROOF-OUTCOME-CHAIN-PQ-BUNDLE`: Condition: `self` is `ChainProofVerificationOutcome::ChainPqBundle(bundle)` (`ChainIdentifier::ChainPq`).
//!   Decision: exhaustive `match` with zero wildcard arms projects `ChainIdentifier::ChainPq`, reads `bundle`'s `SettlementReference` via `VerifiedChainProofBundle::settlement_reference`, and borrows `Some(bundle)` from `chain_pq_bundle` (`LC-06`, `LC-12`, `BS36`).
//!   Dependency: `VerifiedChainProofBundle::settlement_reference` from [`crate::ledger_views`].
//!   Outcome: `chain_identifier` returns `ChainIdentifier::ChainPq`, `settlement_reference` returns `bundle`'s `SettlementReference`, and `chain_pq_bundle` returns `Some(bundle)`.

mod interface;
mod interface_catalog_and_proofs;
mod interface_core_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_catalog;
#[cfg(any(test, feature = "test-support"))]
mod mock_proofs_and_estimate;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_builders;
#[cfg(test)]
mod test_builders_catalog_and_proofs;
#[cfg(test)]
mod test_outcomes_and_errors;

use crate::ledger_views::{ChainIdentifier, SettlementReference, VerifiedChainProofBundle};

pub use self::interface::{
    CurrentSettlementReferenceFuture, CurrentSettlementReferenceReturn,
    EstimateFeeAndResourcesFuture, EstimateFeeAndResourcesReturn, EvaluateAuthorizationBatchFuture,
    EvaluateAuthorizationBatchReturn, EvaluateAuthorizationFuture, EvaluateAuthorizationReturn,
    IChainPort, InspectReferenceTierFuture, InspectReferenceTierReturn,
    ReadAccountAndEnvelopeKeysFuture, ReadAccountAndEnvelopeKeysReturn,
    ReadAssetSupplyAndParameterSetsFuture, ReadAssetSupplyAndParameterSetsReturn,
    ReadDeploymentAndLocatorsFuture, ReadDeploymentAndLocatorsReturn,
    ReadEntitlementTransitionsAndLocksFuture, ReadEntitlementTransitionsAndLocksReturn,
    ReadGrantRequestsBatchFuture, ReadGrantRequestsBatchReturn, ReadServiceDeclarationFuture,
    ReadServiceDeclarationReturn, RecoverArchiveEnvelopeFuture, RecoverArchiveEnvelopeReturn,
    VerifyStateAndEventProofsFuture, VerifyStateAndEventProofsReturn,
};
pub use self::interface_catalog_and_proofs::{
    AssetLedgerQueryTarget, ChainProofVerificationOutcome, EstimateFeeAndResourcesOutput,
    EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    ReadAccountAndEnvelopeKeysOutput, ReadAccountAndEnvelopeKeysParams,
    ReadAccountAndEnvelopeKeysPayload, ReadAssetSupplyAndParameterSetsOutput,
    ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
    ReadDeploymentAndLocatorsOutput, ReadDeploymentAndLocatorsParams,
    ReadDeploymentAndLocatorsPayload, ReadEntitlementTransitionsAndLocksOutput,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchOutput, ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload,
    ReceiptEventFilterQuery, RecoverArchiveEnvelopeOutput, RecoverArchiveEnvelopeParams,
    RecoverArchiveEnvelopePayload, ResourceEstimationTarget, StateProofSlotQuery,
    VerifyStateAndEventProofsOutput, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};
pub use self::interface_core_ops::{
    CurrentSettlementReferenceOutput, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, EvaluateAuthorizationBatchOutput,
    EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    EvaluateAuthorizationOutput, EvaluateAuthorizationParams, EvaluateAuthorizationPayload,
    InspectReferenceTierOutput, InspectReferenceTierParams, InspectReferenceTierPayload,
    ReadServiceDeclarationOutput, ReadServiceDeclarationParams, ReadServiceDeclarationPayload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CurrentSettlementReferenceOutputOverrides, CurrentSettlementReferenceParamsOverrides,
    CurrentSettlementReferencePayloadOverrides, EvaluateAuthorizationBatchOutputOverrides,
    EvaluateAuthorizationBatchParamsOverrides, EvaluateAuthorizationBatchPayloadOverrides,
    EvaluateAuthorizationOutputOverrides, EvaluateAuthorizationParamsOverrides,
    EvaluateAuthorizationPayloadOverrides, InspectReferenceTierOutputOverrides,
    InspectReferenceTierParamsOverrides, InspectReferenceTierPayloadOverrides,
    ReadServiceDeclarationOutputOverrides, ReadServiceDeclarationParamsOverrides,
    ReadServiceDeclarationPayloadOverrides, build_current_settlement_reference_output,
    build_current_settlement_reference_params, build_current_settlement_reference_payload,
    build_evaluate_authorization_batch_output, build_evaluate_authorization_batch_params,
    build_evaluate_authorization_batch_payload, build_evaluate_authorization_output,
    build_evaluate_authorization_params, build_evaluate_authorization_payload,
    build_inspect_reference_tier_output, build_inspect_reference_tier_params,
    build_inspect_reference_tier_payload, build_read_service_declaration_output,
    build_read_service_declaration_params, build_read_service_declaration_payload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_catalog::{
    ReadAccountAndEnvelopeKeysOutputOverrides, ReadAccountAndEnvelopeKeysParamsOverrides,
    ReadAccountAndEnvelopeKeysPayloadOverrides, ReadAssetSupplyAndParameterSetsOutputOverrides,
    ReadAssetSupplyAndParameterSetsParamsOverrides,
    ReadAssetSupplyAndParameterSetsPayloadOverrides, ReadDeploymentAndLocatorsOutputOverrides,
    ReadDeploymentAndLocatorsParamsOverrides, ReadDeploymentAndLocatorsPayloadOverrides,
    ReadEntitlementTransitionsAndLocksOutputOverrides,
    ReadEntitlementTransitionsAndLocksParamsOverrides,
    ReadEntitlementTransitionsAndLocksPayloadOverrides, ReadGrantRequestsBatchOutputOverrides,
    ReadGrantRequestsBatchParamsOverrides, ReadGrantRequestsBatchPayloadOverrides,
    build_read_account_and_envelope_keys_output, build_read_account_and_envelope_keys_params,
    build_read_account_and_envelope_keys_payload,
    build_read_asset_supply_and_parameter_sets_output,
    build_read_asset_supply_and_parameter_sets_params,
    build_read_asset_supply_and_parameter_sets_payload, build_read_deployment_and_locators_output,
    build_read_deployment_and_locators_params, build_read_deployment_and_locators_payload,
    build_read_entitlement_transitions_and_locks_output,
    build_read_entitlement_transitions_and_locks_params,
    build_read_entitlement_transitions_and_locks_payload, build_read_grant_requests_batch_output,
    build_read_grant_requests_batch_params, build_read_grant_requests_batch_payload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proofs_and_estimate::{
    EstimateFeeAndResourcesOutputOverrides, EstimateFeeAndResourcesParamsOverrides,
    EstimateFeeAndResourcesPayloadOverrides, ReceiptEventFilterQueryOverrides,
    RecoverArchiveEnvelopeOutputOverrides, RecoverArchiveEnvelopeParamsOverrides,
    RecoverArchiveEnvelopePayloadOverrides, StateProofSlotQueryOverrides,
    VerifyStateAndEventProofsOutputOverrides, VerifyStateAndEventProofsParamsOverrides,
    VerifyStateAndEventProofsPayloadOverrides, build_estimate_fee_and_resources_output,
    build_estimate_fee_and_resources_params, build_estimate_fee_and_resources_payload,
    build_receipt_event_filter_query, build_recover_archive_envelope_output,
    build_recover_archive_envelope_params, build_recover_archive_envelope_payload,
    build_state_proof_slot_query, build_verify_state_and_event_proofs_output,
    build_verify_state_and_event_proofs_params, build_verify_state_and_event_proofs_payload,
};

impl ChainProofVerificationOutcome {
    /// Projects the owning [`ChainIdentifier`] (`Base` vs `ChainPq`) via exhaustive matching.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        match self {
            Self::BaseReceiptEvents {
                settlement_reference: _,
                matched_event_count: _,
            } => ChainIdentifier::Base,
            Self::ChainPqBundle(_) => ChainIdentifier::ChainPq,
        }
    }

    /// Projects the verified [`SettlementReference`] across both `Base` and `Chain_PQ` outcomes.
    #[must_use]
    pub const fn settlement_reference(&self) -> SettlementReference {
        match self {
            Self::BaseReceiptEvents {
                settlement_reference,
                matched_event_count: _,
            } => (*settlement_reference).into_settlement_reference(),
            Self::ChainPqBundle(bundle) => *bundle.settlement_reference(),
        }
    }

    /// Borrows the verified `Chain_PQ` proof bundle, or returns `None` on `BaseReceiptEvents`.
    #[must_use]
    pub const fn chain_pq_bundle(&self) -> Option<&VerifiedChainProofBundle> {
        match self {
            Self::BaseReceiptEvents {
                settlement_reference: _,
                matched_event_count: _,
            } => None,
            Self::ChainPqBundle(bundle) => Some(bundle),
        }
    }
}
