//! Lock-free-across-`await` 2-of-3 quorum view aggregation across configured classical-launch `Base` or post-quantum `Chain_PQ` endpoints at a common settlement reference within `τ_soft` freshness bounds over [`crate::ledger_views`], [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], and [`clock_port::call`].
//!
//! This family-port helper folder sits above [`crate::ledger_views`], [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`crate::call`] and consumes [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], and [`clock_port::call`] with zero concrete, adapter, algebraic-capability, uninjected operating-system clock, or vendor RPC dependencies, owning the sole `2-of-3` quorum state, authorization, proof, and archive view entrypoint (`read_quorum_view`) consumed by `concrete-consumption-stage`, read-path and write-path stages, and composition roots.
//! Routing every per-endpoint ledger query exclusively through `call_chain` from [`crate::call`] (`ChainCallDeps` keeping `Arc<dyn IChainPort>` handles private) and every `τ_soft` freshness evaluation exclusively through `call_clock` from [`clock_port::call`] ensures pre-decode slot acceptance (`accept_chain` from [`crate::acceptance`] and `accept_clock_forms` from [`clock_port::acceptance`]), holder least-authority `ChainAccessScope` and `ClockAuthorityScope` containment, and receipt-decoder conformance run uniformly across every configured endpoint without holding any `Mutex`, `RwLock`, or `RefCell` guard across an `.await` point.
//! Across at least `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`) configured endpoints per active chain, `read_quorum_view` converges honest heads at differing heights onto the highest canonical `SettlementReference` reachable by at least `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) endpoints and treats one unreachable or behind-reference lagging node as non-disagreeing (`XA-06`).
//! On `Chain_PQ` it verifies `< 4 KiB` (`1..=MAX_CT_PROOF_PACKET_BYTES`, strictly `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES`) `CT-JMT-512` `ct_getProof` state proofs and `receipts_root_64B` event-log proofs via `ChainProofVerificationOutcome` against committed `SettlementHeaderRoots`, enforces zero-gas zero-session-lock integer-offset paginated `BS36` authorization (`AuthorizationEvaluationOutcome` and `AuthorizationDenialReason`) and `P15`-clamped `valid_until_unix_seconds` expiry, and fails closed on same-reference state divergence, invalid header proofs, `InspectReferenceTierOutput` reorganization supersession, insufficient settlement tier, insufficient reachable agreement, backward wall-clock regression, or `τ_soft` staleness.
//!
//! Requirements:
//! - `XA-06@v2`
//! - `BS36`
//!
//! Coupled: `crate::call`, `crate::port_substitute`
//!
//! Architectural surface and owned types in `interface.rs` (with zero shared prefix or suffix across every closed enum's variants, zero production `Default` implementations, zero bare integer operators, zero `as` conversions, and `std::mem::size_of::<Self>() < 128` bytes on every error type):
//! - Quorum, proof-packet, pagination, freshness, scaling, and direct workspace instrumentation constants:
//!   - Upstream ledger-view, declaration, and call bounds reused without redeclaration: `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` (`4_096`, strict `< 4 KiB` exclusive proof-packet ceiling), `MAX_CT_PROOF_PACKET_BYTES` (`4_095`, inclusive `1..=4_095` per-packet proof byte ceiling), `MAX_RECEIPT_EVENT_TOPICS` (`4`), `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` (`256`), and `MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` (`256`) from [`crate::ledger_views`]; `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`) and `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) from [`crate::declaration`]; and `PRIMARY_CHAIN_ENDPOINT_INDEX` (`0_u8`) and `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN` (`16_u8`) from [`crate::call`].
//!   - Upstream wrapper, product, and clock bounds reused without redeclaration: `MIN_ISSUED_AT_UNIX_MILLIS` (`1_u64`) and `MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` (`256`) from [`boundary_wrappers::idempotency_primitives`]; `BYTES64_IDENTIFIER_BYTES` (`64`) from [`protocol_products::deployment_identity`]; `MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`86_400_u32`) from [`protocol_products::compatibility_suite`]; and `MIN_WALL_CLOCK_UNIX_MILLIS` (`1_u64`), `MAX_REPRESENTABLE_CLOCK_MILLIS` (`9_223_372_036_854_775_807_u64`), and `MIN_FRESHNESS_WINDOW_MILLIS` (`1_u64`) from [`clock_port::declaration`].
//!   - Owned scaling and instrumentation constants: `MILLIS_PER_SECOND` (`1_000_u64`, fixed Unix second-to-millisecond factor used with `u64::checked_mul`, `u64::checked_div`, and `u64::checked_rem` so sub-second millisecond staleness overruns round upward to whole ceiling seconds rather than truncating below `VerifiedStaleQuorumReference`'s strict `> tau_soft_seconds` invariant) and `CHAIN_QUORUM_VIEW_SPAN_TARGET` (`"chaintorrent::chain_port::quorum_view"`, fixed direct workspace `tracing` target emitting secret-free identifier and form-descriptor span and outcome metadata).
//! - Closed domain, reference-mode, query-kind, and endpoint-disposition identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `std::fmt::Display` so boundary rendering routes strictly through `name()`), each exposing `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` alias (`Result<Self, QuorumViewValidationError>`):
//!   - `QuorumViewDomain` (`QuorumViewDomainAdmissionReturn`; `Domain` `"quorum_view_domain"` at `1_u8`, `ReferenceMode` `"quorum_reference_mode"` at `2_u8`, `QueryKind` `"quorum_query_kind"` at `3_u8`, `EndpointDisposition` `"quorum_endpoint_disposition"` at `4_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `QuorumReferenceMode` (`QuorumReferenceModeAdmissionReturn`; `DiscoverCommonHead` `"discover_common_head"` at `1_u8`, `PinnedCheckpoint` `"pinned_checkpoint"` at `2_u8`) distinguishing automatic multi-endpoint canonical head convergence from caller-pinned checkpoint evaluation.
//!   - `QuorumQueryKind` (`QuorumQueryKindAdmissionReturn`; `SettlementHead` at `1_u8`, `ReferenceTierInspection` at `2_u8`, `SingleAuthorization` at `3_u8`, `AuthorizationBatch` at `4_u8`, `DeploymentAndLocators` at `5_u8`, `AssetSupplyAndParameterSets` at `6_u8`, `EntitlementTransitionsAndLocks` at `7_u8`, `GrantRequestsBatch` at `8_u8`, `AccountAndEnvelopeKeys` at `9_u8`, `StateAndEventProofs` at `10_u8`, `ArchiveEnvelopeRecovery` at `11_u8`, canonical `ChainOperation::name()` spellings):
//!     - Exposes `const fn into_chain_operation(self) -> ChainOperation` and `const fn from_chain_operation(operation: ChainOperation) -> QuorumQueryKindAdmissionReturn` over [`crate::declaration`] (admitting the eleven reference-pinned read-only operations and refusing pre-fold `ReadServiceDeclaration` and borrow-only single-endpoint `EstimateFeeAndResources` with `QuorumViewValidationError::DisallowedNonQuorumOperation { operation }`), plus `const fn requires_chain_pq_proof_companion(self, chain: ChainIdentifier) -> bool` over [`crate::ledger_views`] (returning `true` when `chain.requires_ct_jmt_and_receipt_proofs()` holds on `ChainIdentifier::ChainPq` and `self` is one of the eight state, authorization, or archive view queries outside `SettlementHead`, `ReferenceTierInspection`, and `StateAndEventProofs`, and `false` otherwise).
//!   - `QuorumEndpointDisposition` (`QuorumEndpointDispositionAdmissionReturn`; `AgreedAtReference` `"agreed_at_reference"` at `1_u8`, `LaggingBehindReference` `"lagging_behind_reference"` at `2_u8`, `TransportUnreachable` `"transport_unreachable"` at `3_u8`, `SupersededByReorg` `"superseded_by_reorg"` at `4_u8`, `InvalidHeaderProof` `"invalid_header_proof"` at `5_u8`, `DissentingViewAtReference` `"dissenting_view_at_reference"` at `6_u8`, `XA-06`).
//! - Reference-selection, `Chain_PQ` header-proof companion, reference-bound query, and verified-output types (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   - `QuorumReferenceSelection` (`PartialOrd`, `Ord`, `Hash`, omitting `Copy` because `544`-byte `SettlementReference` is boxed alongside `1`-byte `DiscoverCommonHead` to bound enum variant stack delta; `DiscoverCommonHead { target_tier: SettlementTierIdentifier }`, `PinnedCheckpoint { reference: Box<SettlementReference> }` over [`protocol_products::deployment_identity`] and [`crate::ledger_views`]), exposing `const fn mode(&self) -> QuorumReferenceMode`, `fn target_tier(&self) -> SettlementTierIdentifier` (projecting `target_tier` on `DiscoverCommonHead` and `reference.settlement_tier()` on `PinnedCheckpoint`), and `fn pinned_reference(&self) -> Option<&SettlementReference>`.
//!   - `ChainPqProofCompanion { pub proof_plan_params: ChainStagePlanParams, pub proof_input_forms: ChainInputForms, pub state_slot_queries: Vec<StateProofSlotQuery>, pub event_log_queries: Vec<ReceiptEventFilterQuery>, pub supplied_proof_bundle: Option<VerifiedChainProofBundle> }` over [`crate::ledger_views`], [`crate::declaration`], and [`crate::port`], pairing `Chain_PQ` state, authorization, and archive views with `< 4 KiB` (`1..=MAX_CT_PROOF_PACKET_BYTES`, `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES`) `CT-JMT-512` `ct_getProof` state proof and/or `receipts_root_64B` event-log proof verification against committed `SettlementHeaderRoots` (`XA-06`).
//!   - `QuorumReadQuery` (eleven reference-pinned variants aligned bijectively with `QuorumQueryKind`, binding the discovered or pinned common `SettlementReference` into per-endpoint `ChainCallInput` frames during fan-out and exposing `const fn query_kind(&self) -> QuorumQueryKind` and `const fn operation(&self) -> ChainOperation`):
//!     - Reference and zero-gas `BS36` authorization variants: `SettlementHead`, `ReferenceTierInspection`, `SingleAuthorization { attempt_context: AttemptContext }`, and `AuthorizationBatch { contexts: Vec<AttemptContext>, page_offset: u32, max_page_items: u16 }` over [`crate::ledger_views`] (evaluating `1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` uniform-chain items with zero-based integer-offset pagination via `AuthorizationEvaluationBatchRequest`).
//!     - Deployment, asset-supply, transition, grant-request, and account variants: `DeploymentAndLocators { deployment_id: DeploymentId }`, `AssetSupplyAndParameterSets { target: AssetLedgerQueryTarget }`, `EntitlementTransitionsAndLocks { entitlement_contract: PrincipalId, entitlement_id: EntitlementId, target_interval: Option<IntervalIndex> }`, `GrantRequestsBatch { include_closed_requests: bool, asset_root: MerkleRoot, requester_filter: Option<PrincipalId>, page_offset: u32, max_page_items: u16 }`, and `AccountAndEnvelopeKeys { suite_filter: Option<CompatibilitySuiteId>, account_principal: PrincipalId }` over [`crate::port`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!     - Proof-verification and archive-recovery variants: `StateAndEventProofs { state_slot_queries: Vec<StateProofSlotQuery>, event_log_queries: Vec<ReceiptEventFilterQuery>, supplied_proof_bundle: Option<VerifiedChainProofBundle> }` and `ArchiveEnvelopeRecovery { lookup_key: ArchiveEnvelopeLookupKey }` over [`crate::ledger_views`] and [`crate::port`].
//!   - `QuorumVerifiedOutput` (eleven variants wrapping the verified `<Method>Output` structs from [`crate::port`] aligned bijectively with `QuorumQueryKind` and exposing `const fn query_kind(&self) -> QuorumQueryKind`, `const fn operation(&self) -> ChainOperation`, and `const fn output_slot(&self) -> ChainOutputSlot` over [`crate::declaration`]):
//!     `SettlementHead(CurrentSettlementReferenceOutput)`, `ReferenceTierInspection(InspectReferenceTierOutput)`, `SingleAuthorization(EvaluateAuthorizationOutput)`, `AuthorizationBatch(EvaluateAuthorizationBatchOutput)`, `DeploymentAndLocators(ReadDeploymentAndLocatorsOutput)`, `AssetSupplyAndParameterSets(ReadAssetSupplyAndParameterSetsOutput)`, `EntitlementTransitionsAndLocks(ReadEntitlementTransitionsAndLocksOutput)`, `GrantRequestsBatch(ReadGrantRequestsBatchOutput)`, `AccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysOutput)`, `StateAndEventProofs(VerifyStateAndEventProofsOutput)` (carrying `ChainProofVerificationOutcome`), and `ArchiveEnvelopeRecovery(RecoverArchiveEnvelopeOutput)`.
//! - Endpoint participation records, `τ_soft` freshness evidence, four-slot `read_quorum_view` signature types, boxed typed errors (`std::mem::size_of::<Self>() < 128` bytes), and `test-support` builders:
//!   - `QuorumEndpointObservation { pub endpoint_ordinal: ChainEndpointOrdinal, pub disposition: QuorumEndpointDisposition, pub observed_head_height: Option<u64> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::call`], recording each configured endpoint's exact disposition and reported head height.
//!   - `QuorumFreshnessEvidence { pub anchor_unix_millis: u64, pub evaluated_unix_millis: u64, pub evaluated_monotonic_millis: u64, pub observed_age_millis: u64, pub observed_age_seconds: u64, pub effective_tau_soft_seconds: u32, pub effective_window_millis: u64, pub view_expires_at_unix_millis: u64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), recording the `clock_port` evaluation timestamps, non-regressing reference age, effective stricter-only `τ_soft` window, and `P15`-clamped view expiry deadline (`BS36`, `XA-06`).
//!   - Four-slot `read_quorum_view` input, output, return, future, and function-pointer types (omitting `Default` in production):
//!     - `ReadQuorumViewDeps { pub chain_deps: ChainCallDeps, pub clock_deps: CallClockDeps }` (`Debug`, omitting `Default` and `Clone`, holding only the `ChainCallDeps` table from [`crate::call`] and `CallClockDeps` table from [`clock_port::call`] invoked across `read_quorum_view` branches).
//!     - `ReadQuorumViewParams { pub chain_identifier: ChainIdentifier, pub plan_params: ChainStagePlanParams, pub input_forms: ChainInputForms, pub clock_identifier: ClockIdentifier, pub clock_plan_params: ClockStagePlanParams, pub tau_soft_seconds: u32 }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::ledger_views`], [`crate::declaration`], and [`clock_port::declaration`].
//!     - `ReadQuorumViewPayload { pub observation_context: ChainReadObservationContext, pub reference_selection: QuorumReferenceSelection, pub query: QuorumReadQuery, pub chain_pq_proof_companion: Option<ChainPqProofCompanion> }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::ledger_views`].
//!     - `ReadQuorumViewSuccessReturn { pub chain_identifier: ChainIdentifier, pub agreed_reference: SettlementReference, pub configured_endpoint_count: u8, pub reachable_endpoint_count: u8, pub agreeing_ordinals: BTreeSet<ChainEndpointOrdinal>, pub endpoint_observations: Vec<QuorumEndpointObservation>, pub freshness: QuorumFreshnessEvidence, pub verified_chain_pq_proofs: Option<VerifiedChainProofBundle>, pub verified_output: QuorumVerifiedOutput }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::ledger_views`] and [`crate::call`], where `agreeing_ordinals` holds the distinct `>= REQUIRED_QUORUM_AGREEMENT_COUNT` agreeing endpoints in canonical `BTreeSet` order and `endpoint_observations` lists all configured endpoints in strictly ascending zero-based `ChainEndpointOrdinal` sequence (`0..configured_endpoint_count`) with zero repeats.
//!     - Direct two-arm return, sendable future, and function-pointer aliases: `ReadQuorumViewReturn = Result<ReadQuorumViewSuccessReturn, QuorumViewError>`, `ReadQuorumViewFuture<'a> = Pin<Box<dyn Future<Output = ReadQuorumViewReturn> + Send + 'a>>`, and `ReadQuorumViewFn = for<'a> fn(&'a ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload) -> ReadQuorumViewFuture<'a>`, implemented by the folder's sole production function `pub fn read_quorum_view<'a>(deps: &'a ReadQuorumViewDeps, params: ReadQuorumViewParams, payload: ReadQuorumViewPayload) -> ReadQuorumViewFuture<'a>`.
//!   - Lock-free concurrency and direct workspace `tracing` instrumentation under `CHAIN_QUORUM_VIEW_SPAN_TARGET`: attaches an async-aware `tracing::Instrument::instrument` span carrying `(run_key, stage_id, member_id)` derived from `payload.observation_context.stage_idempotency_key()`, `params.chain_identifier.name()`, `params.plan_params.operation().name()`, and `params.clock_identifier.name()`, polls concurrent per-endpoint `ChainCallFuture<'a>` instances over owned stack state with zero `Mutex`, `RwLock`, or `RefCell` guards held across `.await` points and zero blocking calls on async worker threads, and emits structured secret-free outcome events carrying write-only monotonic telemetry `duration_micros: u64`, endpoint counts, canonical `name()` spellings, and closed form descriptors (`ChainDisposition::name`, `ChainQuorumFailureKind::name`, `ClockDisposition::name`, `ChainSafeRecoveryAction::name`).
//!     - Captures and asserts spans and outcome events in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]`, `features = ["test-support"]`) with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, and zero capture-serialization locks (`XA-06@v2`).
//!   - Uniquely owned secret-free thread-safe error payload structs and error enums (`Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, zero raw secret bytes, and `std::mem::size_of::<Self>() < 128` bytes by boxing composite payloads and upstream errors):
//!     - Composite domain-local failure payload structs: `BackwardClockRegressionDetail { pub chain: ChainIdentifier, pub operation: ChainOperation, pub reference: SettlementReference, pub reference_unix_millis: u64, pub evaluated_unix_millis: u64, pub backward_skew_millis: u64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) and `LicenseWindowClampedExpiredDetail { pub chain: ChainIdentifier, pub operation: ChainOperation, pub reference: SettlementReference, pub entitlement_id: EntitlementId, pub valid_until_unix_seconds: u64, pub evaluated_unix_millis: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) over [`crate::ledger_views`], [`crate::declaration`], and [`protocol_products::deployment_identity`].
//!     - `QuorumViewValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `std::mem::size_of::<Self>() < 128` bytes):
//!       - Domain, operation, chain, and idempotency-scope variants: `UnknownIdentifierName { domain: QuorumViewDomain }`, `UnrecognizedWireCode { domain: QuorumViewDomain, wire_code: u8 }`, `DisallowedNonQuorumOperation { operation: ChainOperation }`, `OperationMismatch { plan_operation: ChainOperation, forms_operation: ChainOperation, query_operation: ChainOperation }`, `ChainIdentityMismatch { expected_chain: ChainIdentifier, actual_chain: ChainIdentifier }`, `MissingStageIdempotencyKey`, and `DisallowedSagaRunScope`.
//!       - Freshness-window and proof-companion variants: `TauSoftWindowOutOfBounds { supplied_seconds: u32, max_seconds: u32 }`, `ClockPlanRequiresFreshnessCheck { actual_operation: ClockOperationKind }`, `ClockFreshnessWindowIncompatible { clock_window_millis: u64, expected_max_window_millis: u64 }`, `TimestampConversionOverflow`, `MissingChainPqProofCompanion { operation: ChainOperation }`, `UnexpectedBaseProofCompanion { operation: ChainOperation }`, and `InvalidProofCompanion { operation: ChainOperation }`.
//!       - Boxed upstream identity and acceptance variants: `DeploymentIdentity(Box<DeploymentIdentityError>)`, `ChainAcceptance(Box<ChainCompositionRefusal>)`, and `ClockAcceptance(Box<ClockCompositionRefusal>)` over [`crate::acceptance`], [`protocol_products::deployment_identity`], and [`clock_port::acceptance`].
//!     - `QuorumViewError` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `std::mem::size_of::<Self>() < 128` bytes, exposing `recovery_action(&self) -> ChainSafeRecoveryAction` from [`crate::error`]):
//!       - Boxed and scalar callee-error variants: `Validation(Box<QuorumViewValidationError>)`, `Chain(Box<ChainError>)`, `LedgerViews(Box<ChainLedgerViewError>)`, `ChainInvariant(ChainErrorInvariantViolation)`, `Clock(Box<ClockError>)`, `ClockDeclaration(Box<ClockDeclarationError>)`, and `IdempotencyPrimitives(IdempotencyPrimitiveError)` over [`crate::ledger_views`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], and [`clock_port::error`].
//!       - Boxed domain-local freshness and license-expiry variants: `BackwardClockRegression(Box<BackwardClockRegressionDetail>)` and `LicenseWindowClampedExpired(Box<LicenseWindowClampedExpiredDetail>)`.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`, `Option`-override builders (`*Overrides` with `#[derive(Default)]` and `build_*`, omitting ad-hoc suffixes) in `mock.rs` for `ChainPqProofCompanion`, `QuorumEndpointObservation`, `QuorumFreshnessEvidence`, `BackwardClockRegressionDetail`, `LicenseWindowClampedExpiredDetail`, `ReadQuorumViewDeps` (taking handed `chain_deps: ChainCallDeps` and `clock_deps: CallClockDeps` as leading parameters ahead of fieldless `ReadQuorumViewDepsOverrides`), `ReadQuorumViewParams`, `ReadQuorumViewPayload`, and `ReadQuorumViewSuccessReturn` across `ChainIdentifier::Base` and `ChainIdentifier::ChainPq`, paired with standalone function mock `mock_read_quorum_view` matching `ReadQuorumViewFn` with zero extra parameters and zero hidden call-recording state.
//!
//! Branches (closed-set ordering, identifier spellings and wire codes, boundary admissions, and reference, query, and output projections):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members across `QuorumViewDomain`, `QuorumReferenceMode`, `QuorumQueryKind`, `QuorumEndpointDisposition`, `QuorumReferenceSelection`, `QuorumEndpointObservation`, and `QuorumFreshnessEvidence` are compared via `PartialOrd` / `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every `ALL` slice in strictly ascending declaration and nonzero `wire_code` order (`1_u8..=N`) with zero hand-written `Ord` implementations, and orders `QuorumReferenceSelection`, `QuorumEndpointObservation`, and `QuorumFreshnessEvidence` deterministically by variant and declared fields.
//!   Dependency: `Ord::cmp`, `SettlementReference` ordering from [`crate::ledger_views`], `SettlementTierIdentifier` ordering from [`protocol_products::deployment_identity`], `ChainEndpointOrdinal` ordering from [`crate::call`], and each wire-coded identifier's `wire_code`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and `wire_code` with `BTreeSet` iteration reproducing `ALL`.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `QuorumViewDomain` (`4` variants), `QuorumReferenceMode` (`2` variants), `QuorumQueryKind` (`11` variants), or `QuorumEndpointDisposition` (`6` variants) is queried via `name(self)` or `wire_code(self)`.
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
//!   Decision: fails closed at the text intake boundary with the target closed set's `QuorumViewDomain` without carrying raw untrusted strings in the error.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(QuorumViewValidationError::UnknownIdentifierName { domain })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches one nonzero `wire_code()` in the target closed set's `ALL` slice.
//!   Decision: exhaustive `match` admits the nonzero discriminant into its unique closed variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` is `0_u8` or exceeds the target closed set's declared nonzero range.
//!   Decision: rejects reserved zero and out-of-range discriminants fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(QuorumViewValidationError::UnrecognizedWireCode { domain, wire_code })`.
//! - `BRANCH-QUERY-AND-REFERENCE-PROJECTIONS`:
//!   Condition: `QuorumQueryKind` is projected via `into_chain_operation(self)`, `from_chain_operation(operation)`, or `requires_chain_pq_proof_companion(self, chain)`, `QuorumReferenceSelection` is queried via `mode(&self)`, `target_tier(&self)`, or `pinned_reference(&self)`, `QuorumReadQuery` is queried via `query_kind(&self)` or `operation(&self)`, or `QuorumVerifiedOutput` is queried via `query_kind(&self)`, `operation(&self)`, or `output_slot(&self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps the eleven reference-pinned `QuorumQueryKind` variants bijectively onto their `ChainOperation` and `ChainOutputSlot`, refuses pre-fold `ReadServiceDeclaration` and non-quorum `EstimateFeeAndResources` on `from_chain_operation` with `DisallowedNonQuorumOperation`, flags `ChainIdentifier::ChainPq` state, authorization, and archive view queries requiring `< 4 KiB` `CT-JMT-512` / `receipts_root_64B` header proof companions, and projects reference selection modes and tiers.
//!   Dependency: `ChainIdentifier::requires_ct_jmt_and_receipt_proofs` and `SettlementReference::settlement_tier` from [`crate::ledger_views`], `ChainOperation` and `ChainOutputSlot` from [`crate::declaration`], and `SettlementTierIdentifier` from [`protocol_products::deployment_identity`].
//!   Outcome: returns the exact `ChainOperation`, `QuorumQueryKindAdmissionReturn`, `bool`, `QuorumReferenceMode`, `SettlementTierIdentifier`, `Option<&SettlementReference>`, or `ChainOutputSlot`.
//!
//! Branches (`QuorumViewValidationError` and `QuorumViewError` safe-recovery projections, secret-free `Display`, and `std::error::Error::source`):
//! - `BRANCH-VALIDATION-AND-QUORUM-ERROR-DIAGNOSTICS`:
//!   Condition: `QuorumViewValidationError` or `QuorumViewError` is queried via `QuorumViewError::recovery_action(&self)`, formatted via `std::fmt::Display`, or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms projects `ChainSafeRecoveryAction` (delegating `Chain(err)` to `err.recovery_action()`, mapping `Validation(_)`, `LedgerViews(_)`, `ChainInvariant(_)`, `IdempotencyPrimitives(_)`, and `Clock(err)` with `err.disposition() == ClockDisposition::ValueRefusal` to `InspectPlanAndAdapterSelection`, mapping non-`ValueRefusal` `Clock(err)`, `ClockDeclaration(_)`, and `BackwardClockRegression(_)` to `RefreshHealthyQuorumEndpoints`, and mapping `LicenseWindowClampedExpired(_)` to `VerifyOnChainResourceState` with zero insecure bypass suggestions), formats secret-free diagnostics exclusively from closed identifier `name()` spellings and scalar bounds, and surfaces `Some(source)` across `Chain`, `LedgerViews`, `ChainInvariant`, `Clock`, `ClockDeclaration`, `IdempotencyPrimitives`, `Validation`, `DeploymentIdentity`, `ChainAcceptance`, and `ClockAcceptance` (`None` on domain-local variants).
//!   Dependency: `ChainError::recovery_action`, `ChainErrorInvariantViolation`, and `ChainSafeRecoveryAction::name` from [`crate::error`], `ChainLedgerViewError` and `ChainIdentifier::name` from [`crate::ledger_views`], `ChainOperation::name` from [`crate::declaration`], `IdempotencyPrimitiveError` from [`boundary_wrappers::idempotency_primitives`], `DeploymentIdentityError` from [`protocol_products::deployment_identity`], `ClockError::disposition` and `ClockDisposition::name` from [`clock_port::error`], `ClockDeclarationError` and `ClockOperationKind::name` from [`clock_port::declaration`], `ChainCompositionRefusal` from [`crate::acceptance`], and `ClockCompositionRefusal` from [`clock_port::acceptance`].
//!   Outcome: returns the exact `ChainSafeRecoveryAction`, writes a secret-free `std::fmt::Result`, or returns `Option<&(dyn std::error::Error + 'static)>` preserving downstream `ChainError::downcast_member_source_ref` and `ClockError::downcast_member_source` type recovery.
//!
//! Branches (`read_quorum_view` pre-fanout request invariants, clock acceptance, endpoint readiness, chain acceptance, and settlement-tier floors):
//! - `BRANCH-QUORUM-REQUEST-INVARIANT-OR-CLOCK-PLAN-REFUSAL@v2`:
//!   Condition: `QuorumQueryKind::from_chain_operation(params.plan_params.operation())` fails (refusing pre-fold `ReadServiceDeclaration` or non-quorum `EstimateFeeAndResources`), `payload.query.operation() != params.plan_params.operation()`, `params.input_forms.operation() != params.plan_params.operation()`, `params.plan_params.expected_chain() != params.chain_identifier`, `payload.observation_context.settlement_reference().chain_identifier() != params.chain_identifier`, `payload.reference_selection` is `PinnedCheckpoint { reference }` with `reference.chain_identifier() != params.chain_identifier`, or `payload.query` carries an `AttemptContext` or `ArchiveEnvelopeLookupKey` whose `chain_identifier()` differs from `params.chain_identifier`.
//!   This branch likewise selects when `payload.observation_context.stage_idempotency_key()` is `None` (`MissingStageIdempotencyKey`) or narrows via `StageIdempotencyKey::into_narrowing` to `StageIdempotencyKeyNarrowing::SagaRun(_)` (`DisallowedSagaRunScope`), `params.tau_soft_seconds` lies outside `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`1..=86_400_u32`), `params.clock_plan_params.requested_form` is not `ClockRequestForm::FreshnessWindowCheck(clock_bounds)`, `u64::from(params.tau_soft_seconds).checked_mul(MILLIS_PER_SECOND)` returns `None`, or `clock_bounds.effective_window_millis()` lies outside `MILLIS_PER_SECOND..=expected_max_window_millis` or has `clock_bounds.effective_window_millis().checked_rem(MILLIS_PER_SECOND) != Some(0_u64)`.
//!   This branch also selects when `payload.chain_pq_proof_companion.is_some()` disagrees with `payload.query.query_kind().requires_chain_pq_proof_companion(params.chain_identifier)`, or when `Some(companion)` carries `proof_plan_params.expected_chain() != ChainIdentifier::ChainPq`, `proof_plan_params.operation() != ChainOperation::VerifyStateAndEventProofs`, `proof_input_forms.operation() != ChainOperation::VerifyStateAndEventProofs`, empty `state_slot_queries` and `event_log_queries` and `supplied_proof_bundle` (or query counts exceeding `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS`), any query principal failing `PrincipalId::decode_receipt` under `PrincipalIdFormDescriptor::ProtocolBytes64` (`DeploymentIdentity(Box::new(error))`), `topic_filters` outside `1..=MAX_RECEIPT_EVENT_TOPICS` or with an all-zero primary `[u8; BYTES64_IDENTIFIER_BYTES]` topic, or `Some(bundle)` disagreeing with `ChainIdentifier::ChainPq` (`XA-06@v2`, `BS36`).
//!   Decision: refuses non-quorum, mismatched, cross-chain, unkeyed or `SagaRun`-scoped, out-of-bounds-`τ_soft`, non-freshness-clock, sub-second or looser-than-`τ_soft` clock-window (`ClockFreshnessWindowIncompatible`), or unproved-`Chain_PQ` quorum requests inside the `CHAIN_QUORUM_VIEW_SPAN_TARGET` `tracing` span before dispatching any chain or clock call, surfacing any boxed `DeploymentIdentityError` intact.
//!   Dependency: `QuorumQueryKind::from_chain_operation`, `QuorumQueryKind::requires_chain_pq_proof_companion`, `AttemptContext`, `ArchiveEnvelopeLookupKey`, `ChainReadObservationContext`, `SettlementReference::chain_identifier`, `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS`, and `MAX_RECEIPT_EVENT_TOPICS` from [`crate::ledger_views`], `ChainStagePlanParams::{operation, expected_chain}` and `ChainInputForms::operation` from [`crate::declaration`], `StageIdempotencyKey::into_narrowing` and `StageIdempotencyKeyNarrowing` from [`boundary_wrappers::idempotency_primitives`], `PrincipalId::decode_receipt` and `PrincipalIdFormDescriptor::ProtocolBytes64` from [`protocol_products::deployment_identity`], `MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` from [`protocol_products::compatibility_suite`], `ClockRequestForm` and `FreshnessWindowBounds::effective_window_millis` from [`clock_port::declaration`], and `u64::{checked_mul, checked_rem}`.
//!   Outcome: returns `Err(QuorumViewError::Validation(Box<QuorumViewValidationError>))`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` capturing the secret-free `CHAIN_QUORUM_VIEW_SPAN_TARGET` span and structured refusal event (`XA-06@v2`).
//! - `BRANCH-QUORUM-UNWIRED-OR-UNACCEPTED-CLOCK-REFUSAL`:
//!   Condition: request invariants pass, and either `params.clock_identifier` is absent from `deps.clock_deps.members` or pre-fanout `accept_clock_forms` over `(wired_clock.declaration.clone(), params.clock_plan_params, params.clock_plan_params.requested_form)` returns `Err(clock_refusal)`.
//!   Decision: fails closed ahead of RPC fan-out by delegating an unwired `ClockIdentifier` through `call_clock` (producing `ClockDisposition::ValueRefusal` with `ClockRefusalDetail::UnselectedIdentifier`) and surfacing boxed `ClockCompositionRefusal` intact when the wired clock handle's `ClockDeclaration` or `ClockAuthorityScope` rejects `params.clock_plan_params` (`XA-06`).
//!   Dependency: `accept_clock_forms` from [`clock_port::acceptance`], `ClockProductSlot` from [`clock_port::error`], `ClockInvocationEnvelope` from [`clock_port::port`], and `call_clock` from [`clock_port::call`].
//!   Outcome: returns `Err(QuorumViewError::Clock(Box<ClockError>))` when `params.clock_identifier` is unwired or `Err(QuorumViewError::Validation(Box::new(QuorumViewValidationError::ClockAcceptance(Box::new(clock_refusal)))))` when `accept_clock_forms` rejects the clock stage plan.
//! - `BRANCH-QUORUM-UNSELECTED-CHAIN-OR-INSUFFICIENT-CONFIGURED-ENDPOINTS`:
//!   Condition: request and clock checks pass, and either `!deps.chain_deps.has_chain(params.chain_identifier)` (`configured_endpoint_count == 0_u8`) or `deps.chain_deps.configured_endpoint_count(params.chain_identifier) < MIN_QUORUM_ENDPOINT_COUNT` (`1_u8` or `2_u8` configured endpoints, below the `3_u8` `XA-06` quorum floor).
//!   Decision: constructs `ChainError::from_valid` (`UnselectedMember` with `ChainDisposition::ValueRefusal` and `ChainRefusalDetail::UnselectedIdentifier { identifier: params.chain_identifier }`) when `params.chain_identifier` is unconfigured, or constructs `VerifiedInsufficientQuorumAgreement::from_valid(ZeroReachableQuorumParams { configured_endpoint_count })` and `ChainQuorumRefusal::from_valid` (`ValidChainQuorumRefusal::InsufficientAgreement`, `ChainPreEffectDisposition::ValueRefusal`) without issuing under-quorum RPC calls (`XA-06`).
//!   Dependency: `ChainCallDeps::has_chain` and `ChainCallDeps::configured_endpoint_count` from [`crate::call`], `std::num::NonZeroU8`, and `VerifiedInsufficientQuorumAgreement::from_valid`, `ChainQuorumRefusal::from_valid`, and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(QuorumViewError::Chain(Box<ChainError>))`.
//! - `BRANCH-QUORUM-PRE-FANOUT-CHAIN-ACCEPTANCE-OR-TIER-FLOOR-REFUSAL`:
//!   Condition: at least `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`) endpoints are configured for `params.chain_identifier`, and across the configured endpoint declarations in `deps.chain_deps` either pre-fanout `accept_chain` over `(declaration.clone(), params.plan_params.clone(), params.input_forms, execution_scope, OutputSlotCustodyMode::PublicMultiUse, ChainSingleUseInspection::FoldDeclarationOnly)` (or over `chain_pq_proof_companion`'s `(proof_plan_params, proof_input_forms)`, or over auxiliary `CurrentSettlementReference` and `InspectReferenceTier` stage plans constructed infallibly via `ChainStagePlanParams::from_validated` checking `declaration.access_scope()` containment and `DiscoverCommonHead { target_tier }` pricing/tier floors, or uniform `TlsProfileDescriptorFormDescriptor` across endpoints) rejects the plan, or `payload.reference_selection` is `PinnedCheckpoint { reference }` failing `!reference.satisfies_minimum_tier(params.plan_params.minimum_settlement_tier())`.
//!   Decision: refuses inadmissible slot descriptors, holder least-authority `ChainAccessScope` violations, cross-endpoint `TlsProfileDescriptorFormDescriptor` mismatches, or under-tiered pinned checkpoints (`ValidChainQuorumRefusal::InsufficientTier` via `VerifiedInsufficientSettlementTier::try_new` and `ChainQuorumRefusal::from_valid`) ahead of concurrent RPC fan-out (`XA-06`, `BS36`).
//!   Dependency: `ChainCallDeps::endpoint_ordinals` and `ChainCallDeps::endpoint_declaration` from [`crate::call`], `accept_chain` and `ChainCompositionRefusal` from [`crate::acceptance`], `SettlementReference::satisfies_minimum_tier` from [`crate::ledger_views`], and `VerifiedBaseOperationScope::from_validated`, `VerifiedChainPqOperationScope::from_validated`, `ChainStagePlanParams::from_validated`, `ChainServiceCapabilities::tls_profile_form`, `CurrentSettlementReferenceInputForms`, and `InspectReferenceTierInputForms` from [`crate::declaration`];
//!   `ExecutionStageIdempotencyKey::scope_kind` and `OutputSlotCustodyMode::PublicMultiUse` from [`boundary_wrappers::idempotency_primitives`], `TlsProfileDescriptorFormDescriptor` from [`protocol_products::key_commitment`], `Caip2ChainId::into_narrowing` and `Caip2ChainIdNarrowing` from [`protocol_products::intent_and_voucher_forms`], and `VerifiedInsufficientSettlementTier::try_new`, `ChainQuorumRefusal::from_valid`, and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(QuorumViewError::Validation(Box::new(QuorumViewValidationError::ChainAcceptance(Box::new(refusal)))))` on pre-fanout `accept_chain` or TLS-profile rejection, `Err(QuorumViewError::Chain(Box<ChainError>))` carrying `ChainQuorumRefusal` (`InsufficientSettlementTier`) when a pinned checkpoint's tier lies below `params.plan_params.minimum_settlement_tier()`, or `Err(QuorumViewError::ChainInvariant(violation))`.
//!
//! Branches (`read_quorum_view` lock-free concurrent reference convergence, reorganization detection, `Chain_PQ` header-proof verification, and `2-of-3` state agreement):
//! - `BRANCH-QUORUM-DISCOVER-HEAD-SAME-HEIGHT-FORK-OR-INSUFFICIENT-REACHABLE`:
//!   Condition: `read_quorum_view` polls concurrent lock-free `call_chain` (`ChainOperation::CurrentSettlementReference`) futures across all configured `ChainEndpointOrdinal`s using derived per-endpoint child `StageIdempotencyKey`s (`StageIdempotencyKey::derive_child` with `child_scope_kind = target_plan_params.observation_correlation_scope().map_or(IdempotencyScopeKind::InnerFamilyCall, ExecutionIdempotencyScopeKind::into_scope_kind)` and `issued_at_unix_millis = payload.observation_context.observed_at_unix_millis()`, wrapped infallibly via `ChainReadObservationContext::from_validated` over `payload.observation_context.observation_clock()`), marking any peer returning an unreached-tier `MemberSource` `ValueRefusal` (or `InsufficientSettlementTier` quorum refusal) — or returning a head below `reference.block_height()` under `PinnedCheckpoint { reference }` — as `LaggingBehindReference`.
//!   Under `QuorumReferenceSelection::DiscoverCommonHead { target_tier }`, either two reachable endpoints report conflicting `SettlementReference` (`header_roots()`) values at the identical `block_height()` or fewer than `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) endpoints return a reachable head satisfying `target_tier`.
//!   Decision: fails closed via `ChainQuorumRefusal::from_valid` (`ValidChainQuorumRefusal::DivergentState` over `std::num::NonZeroU8::MIN` and `NonZeroU8::saturating_add` on same-height header equivocation, or `ValidChainQuorumRefusal::InsufficientAgreement` via `VerifiedInsufficientQuorumAgreement::try_new` with `ChainPreEffectDisposition::PreEffectFailure` when transport faults prevented quorum and `ChainPreEffectDisposition::ValueRefusal` otherwise) wrapped in `ChainError::from_valid` (`XA-06`), surfacing any `IdempotencyPrimitiveError` or `ChainErrorInvariantViolation` intact.
//!   Dependency: `call_chain` from [`crate::call`], `ChainStagePlanParams::observation_correlation_scope` from [`crate::declaration`], `StageIdempotencyKey::derive_child` and `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `ChainReadObservationContext::{observation_clock, from_validated}` and `SettlementReference` accessors from [`crate::ledger_views`], `std::num::NonZeroU8`, and `VerifiedInsufficientQuorumAgreement::try_new`, `ChainQuorumRefusal::from_valid`, and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(QuorumViewError::Chain(Box<ChainError>))` (or `Err(QuorumViewError::IdempotencyPrimitives(error))` or `Err(QuorumViewError::ChainInvariant(violation))`).
//! - `BRANCH-QUORUM-REFERENCE-SUPERSEDED-BY-REORG`:
//!   Condition: over the pinned `SettlementReference` (under `PinnedCheckpoint`) or the highest candidate `SettlementReference` whose `block_height()` is at or below at least `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) reachable endpoints' heads (under `DiscoverCommonHead`, converging honest heads at different heights onto their common ancestor height while marking any lower-height peer `LaggingBehindReference`), concurrent lock-free `call_chain` (`ChainOperation::InspectReferenceTier` at `checkpoint = candidate_reference` and checked `observed_now_unix_seconds`) observes any reachable non-lagging endpoint returning `InspectReferenceTierOutput { inspection, replacement_reference: Some(replacement) }` or surfacing `ChainRefusalDetail::QuorumVerification` with `ChainQuorumRefusalDetail::ReferenceSupersededByReorg`.
//!   Decision: marks the superseded endpoint `QuorumEndpointDisposition::SupersededByReorg` and fails closed on reorganization supersession via `ChainQuorumRefusal::from_valid` (`ValidChainQuorumRefusal::SupersededByReorg` carrying `ValidQuorumReorg::Replaced(VerifiedReorgReplacement)` when a distinct same-chain `replacement_reference` passes `VerifiedReorgReplacement::try_new` or `ValidQuorumReorg::Unreplaced { superseded_reference: candidate_reference }` otherwise) wrapped in `ChainError::from_valid` (`XA-06`).
//!   Dependency: `call_chain` from [`crate::call`], `InspectReferenceTierOutput` from [`crate::port`], `ReferenceTierInspectionView` and `SettlementReference` accessors from [`crate::ledger_views`], `u64::{checked_mul, checked_div}`, and `VerifiedReorgReplacement::try_new`, `ChainQuorumRefusal::from_valid`, and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(QuorumViewError::Chain(Box<ChainError>))` with `ChainQuorumFailureKind::ReferenceSupersededByReorg` (or `Err(QuorumViewError::Validation(Box::new(QuorumViewValidationError::TimestampConversionOverflow)))`).
//! - `BRANCH-QUORUM-CHAIN-PQ-PROOF-INVALID-AGAINST-HEADER`:
//!   Condition: `params.chain_identifier == ChainIdentifier::ChainPq`, and during concurrent lock-free evaluation at the canonical `SettlementReference` (either when `payload.query` is `QuorumReadQuery::StateAndEventProofs` or when `payload.chain_pq_proof_companion` executes `ChainOperation::VerifyStateAndEventProofs` alongside a `Chain_PQ` state, authorization, or archive view across the non-lagging endpoints at that reference), any reachable non-lagging endpoint at that reference fails proof verification with a non-`AccessScopeViolation`, non-input-slot `ChainDisposition::ValueRefusal` (`MemberSource`, output-slot `ReceiptFormRefusal`, or `InvalidProofAgainstHeader`).
//!   This branch likewise selects when any reachable non-lagging endpoint returns `VerifyStateAndEventProofsOutput { verification }` (`ChainProofVerificationOutcome`) whose `verification.settlement_reference() != agreed_reference` or whose `verification.chain_pq_bundle()` (`ChainProofVerificationOutcome::ChainPqBundle(bundle)`) is `None`, omits requested queries, disagrees with `supplied_proof_bundle`, or violates the `< 4 KiB` (`1..=MAX_CT_PROOF_PACKET_BYTES`, `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES`) `CtJmtStateProofPacket` / `ChainReceiptEventProofPacket` bounds against `agreed_reference.header_roots().chain_pq_multi_root()`.
//!   Decision: marks that endpoint `QuorumEndpointDisposition::InvalidHeaderProof`, extracts the target `state_root_64b` (`ChainQuorumProofTarget::CtJmtStateRoot`) or `receipts_root_64b` (`ChainQuorumProofTarget::ReceiptsEventLog`) from `agreed_reference.header_roots().chain_pq_multi_root()` (`ChainPqMultiRootHeaderParams`) as a `CtMerkle512_4kV1` `MerkleRoot` via `CtMerkle512Root::try_new` and `CtMerkle512Root::into_merkle_root`, and fails closed via `VerifiedChainPqProofTarget::try_new`, `ChainQuorumRefusal::from_valid` (`ValidChainQuorumRefusal::InvalidProof`), and `ChainError::from_valid` (`XA-06`), surfacing any `ChainLedgerViewError` or `ChainErrorInvariantViolation` intact.
//!   Dependency: `call_chain` from [`crate::call`], `ChainProofVerificationOutcome` and `VerifyStateAndEventProofsOutput` from [`crate::port`], `SettlementHeaderRoots`, `ChainPqMultiRootHeaderParams`, `CtJmtStateProofPacket`, `ChainReceiptEventProofPacket`, `VerifiedChainProofBundle`, `ChainLedgerViewError`, `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES`, and `MAX_CT_PROOF_PACKET_BYTES` from [`crate::ledger_views`], `CtMerkle512Root::try_new`, `CtMerkle512Root::into_merkle_root`, and `CommitmentSchemeId::CtMerkle512_4kV1` from [`protocol_products::merkle_commitment`], and `VerifiedChainPqProofTarget::try_new`, `ChainQuorumRefusal::from_valid`, and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(QuorumViewError::Chain(Box<ChainError>))` with `ChainQuorumFailureKind::InvalidProofAgainstHeader` and `ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum` (or `Err(QuorumViewError::LedgerViews(Box<ChainLedgerViewError>))` or `Err(QuorumViewError::ChainInvariant(violation))`).
//! - `BRANCH-QUORUM-DIVERGENT-STATE-AT-COMMON-REFERENCE`:
//!   Condition: at the canonical `SettlementReference`, `read_quorum_view` binds `QuorumVerifiedOutput::SettlementHead(CurrentSettlementReferenceOutput { reference: agreed_reference })` and `QuorumVerifiedOutput::ReferenceTierInspection(InspectReferenceTierOutput { inspection, replacement_reference: None })` directly from `InspectReferenceTier` confirmations at `agreed_reference` (so higher-height honest peers confirming `agreed_reference` canonical agree rather than dissenting with their higher tip), rebinds `AttemptContext` to `agreed_reference` via `AttemptContext::try_new` under `DiscoverCommonHead`, and executes concurrent lock-free `call_chain` calls (with per-endpoint `ChainReadObservationContext::from_validated` child keys matching each target `ChainStagePlanParams::observation_correlation_scope()`) for the remaining nine `QuorumReadQuery` variants and any `Chain_PQ` proof companion across the non-lagging endpoints.
//!   During that comparison, any reachable non-lagging endpoint returns `InspectReferenceTierOutput { inspection, replacement_reference: None }` with `inspection.read_reference() != &agreed_reference`, or two or more reachable non-lagging endpoints at that identical `SettlementReference` return differing `QuorumVerifiedOutput` values (including differing `ChainProofVerificationOutcome` arms), differing companion `VerifiedChainProofBundle` views, or conflicting valid vs `ValueRefusal` outcomes.
//!   Decision: fails closed on same-reference state divergence even when two other nodes agree (`XA-06`), tallying non-zero counts from `std::num::NonZeroU8::MIN` via `NonZeroU8::saturating_add` and constructing `ChainQuorumRefusal::from_valid` (`ValidChainQuorumRefusal::DivergentState { operation: params.plan_params.operation(), reference: agreed_reference, agreeing_endpoint_count, dissenting_endpoint_count }`) and `ChainError::from_valid` with `ChainPreEffectDisposition::ValueRefusal`.
//!   Dependency: `call_chain` from [`crate::call`], `InspectReferenceTierOutput` and `ChainProofVerificationOutcome` from [`crate::port`], `ReferenceTierInspectionView::read_reference` from [`crate::ledger_views`], `std::num::NonZeroU8`, and `ChainQuorumRefusal::from_valid` and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(QuorumViewError::Chain(Box<ChainError>))` with `ChainQuorumFailureKind::DivergentStateAtReference` and `ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum`.
//! - `BRANCH-QUORUM-CALLER-INPUT-OR-INSUFFICIENT-VIEW-AGREEMENT-REFUSAL`:
//!   Condition: across all configured endpoints at the target `SettlementReference`, zero same-reference state divergence, reorganization supersession, or `Chain_PQ` header-proof failure occurred, and either `AttemptContext::try_new` or `AuthorizationEvaluationBatchRequest::try_new` (over `contexts`, `page_offset: u32`, and `max_page_items: u16`) rejects an invalid `SingleAuthorization` or `AuthorizationBatch` request, every reached endpoint rejected the caller's request ahead of RPC state comparison with an input or scope `ChainError` (`AccessScopeViolation` or input-slot `ReceiptFormRefusal`), or transport `PreEffectFailure` faults and `LaggingBehindReference` nodes leave fewer than `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) reachable agreeing endpoints at the target `SettlementReference`.
//!   Decision: surfaces boxed `ChainLedgerViewError` intact on `AttemptContext::try_new` or `AuthorizationEvaluationBatchRequest::try_new` failure, surfaces the boxed pre-RPC caller `AccessScopeViolation` or input-slot `ReceiptFormRefusal` `ChainError` unchanged when the request itself was inadmissible, or constructs `VerifiedInsufficientQuorumAgreement::try_new`, `ChainQuorumRefusal::from_valid` (`ValidChainQuorumRefusal::InsufficientAgreement`), and `ChainError::from_valid` (`ChainPreEffectDisposition::PreEffectFailure` when transport unavailability prevented quorum and `ChainPreEffectDisposition::ValueRefusal` when lagging nodes prevented quorum) (`XA-06`).
//!   Dependency: `call_chain` from [`crate::call`], `AttemptContext::try_new` and `AuthorizationEvaluationBatchRequest::try_new` from [`crate::ledger_views`], and `VerifiedInsufficientQuorumAgreement::try_new`, `ChainQuorumRefusal::from_valid`, and `ChainError::from_valid` from [`crate::error`].
//!   Outcome: returns `Err(QuorumViewError::LedgerViews(Box<ChainLedgerViewError>))`, `Err(QuorumViewError::Chain(Box<ChainError>))`, or `Err(QuorumViewError::ChainInvariant(violation))`.
//!
//! Branches (`read_quorum_view` `clock_port` `τ_soft` freshness verification, backward clock regression, `BS36` `P15`-clamped license expiry, and `2-of-3` verified quorum emission):
//! - `BRANCH-QUORUM-CLOCK-PORT-ERROR-OR-RECEIPT-DECODE-FAILURE`:
//!   Condition: at least `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) reachable endpoints agree identically at the canonical `SettlementReference` (tolerating any unreachable or behind-reference peer, `XA-06`), and `agreed_reference.block_timestamp_unix_seconds().checked_mul(MILLIS_PER_SECOND)` overflows (`None`), deriving the clock child `StageIdempotencyKey` via `StageIdempotencyKey::derive_child` returns `Err(IdempotencyPrimitiveError)`, or encoding `ClockRequestProduct::encode`, awaiting `call_clock(&deps.clock_deps, ...)`, decoding `ClockTimestampProduct::decode_receipt`, or computing `FreshnessWindowBounds::compute_expiry_deadline` returns `Err(ClockDeclarationError)` or `Err(ClockError)`.
//!   Decision: refuses overflowing timestamp scaling with `TimestampConversionOverflow` and surfaces `IdempotencyPrimitiveError`, `ClockDeclarationError`, and `ClockError` failures intact without coercing or swallowing `ClockDisposition` or opaque `ClockError::downcast_member_source` causes (`XA-06`).
//!   Dependency: `SettlementReference::block_timestamp_unix_seconds` from [`crate::ledger_views`], `StageIdempotencyKey::derive_child` and `IdempotencyScopeKind::InnerFamilyCall` from [`boundary_wrappers::idempotency_primitives`], `ClockRequestProduct::encode`, `ClockTimestampProduct::decode_receipt`, and `FreshnessWindowBounds::compute_expiry_deadline` from [`clock_port::declaration`], `ClockInvocationEnvelope` from [`clock_port::port`], `call_clock` from [`clock_port::call`], and `u64::checked_mul`.
//!   Outcome: returns `Err(QuorumViewError::Validation(Box::new(QuorumViewValidationError::TimestampConversionOverflow)))`, `Err(QuorumViewError::IdempotencyPrimitives(error))`, `Err(QuorumViewError::ClockDeclaration(Box<ClockDeclarationError>))`, or `Err(QuorumViewError::Clock(Box<ClockError>))`.
//! - `BRANCH-QUORUM-BACKWARD-CLOCK-REGRESSION-REFUSAL`:
//!   Condition: `call_clock` and `ClockTimestampProduct::decode_receipt` resolve to `ClockTimestampView::FreshnessEvaluated { anchor_millis, evaluated_unix_millis, evaluation, .. }`, and `evaluation.verdict == ClockFreshnessVerdict::ClockRegressionDetected` or `evaluated_unix_millis < anchor_millis` (wall-clock time regressed behind `agreed_reference.block_timestamp_unix_seconds()`).
//!   Decision: fails closed on backward wall-clock regression rather than wrapping or treating a future-dated block reference as fresh (`XA-06`).
//!   Dependency: `ClockFreshnessVerdict` from [`clock_port::declaration`], `SettlementReference::block_timestamp_unix_seconds` from [`crate::ledger_views`], and `ChainStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(QuorumViewError::BackwardClockRegression(Box::new(BackwardClockRegressionDetail { chain: params.chain_identifier, operation: params.plan_params.operation(), reference: agreed_reference, reference_unix_millis: anchor_millis, evaluated_unix_millis, backward_skew_millis: evaluation.delta_millis })))`.
//! - `BRANCH-QUORUM-STALE-BEYOND-TAU-SOFT-REFUSAL`:
//!   Condition: `ClockTimestampView::FreshnessEvaluated` confirms non-regressing wall-clock time (`evaluated_unix_millis >= anchor_millis`), and either `evaluation.verdict == ClockFreshnessVerdict::StalePastWindow` (`evaluation.delta_millis > clock_bounds.effective_window_millis()`) or `evaluation.delta_millis` exceeds the stricter effective `τ_soft` ceiling `u64::from(effective_tau_soft_seconds).checked_mul(MILLIS_PER_SECOND)` clamped downward across `params.tau_soft_seconds`, the whole-second `clock_bounds` ceiling (`u32::try_from` over `clock_bounds.effective_window_millis().checked_div(MILLIS_PER_SECOND)`), any `ReferenceTierInspectionView::tau_soft_seconds()` on `ReferenceTierInspection`, any `BS36` `AuthorizationItemEvaluation::declared_tau_soft_seconds()` on `SingleAuthorization` or `AuthorizationBatch`, and any `DeploymentLedgerRecordView::tau_soft_seconds()` on `DeploymentAndLocators` (as during a prolonged sequencer or RPC provider stall).
//!   Decision: computes ceiling `observed_age_seconds` via checked `u64::checked_div(MILLIS_PER_SECOND)`, `u64::checked_rem(MILLIS_PER_SECOND)`, and `u64::checked_add(1_u64)` (returning `TimestampConversionOverflow` on `None`) so sub-second millisecond overruns past `effective_tau_soft_seconds` satisfy `observed_age_seconds > u64::from(effective_tau_soft_seconds)`, and fails closed via `VerifiedStaleQuorumReference::try_new`, `ChainQuorumRefusal::from_valid` (`ValidChainQuorumRefusal::StaleReference`), and `ChainError::from_valid` (`XA-06`, `BS36`).
//!   Dependency: `ClockFreshnessVerdict` and `FreshnessWindowBounds::effective_window_millis` from [`clock_port::declaration`], `ReferenceTierInspectionView::tau_soft_seconds`, `AuthorizationItemEvaluation::declared_tau_soft_seconds`, and `DeploymentLedgerRecordView::tau_soft_seconds` from [`crate::ledger_views`], `VerifiedStaleQuorumReference::try_new`, `ChainQuorumRefusal::from_valid`, and `ChainError::from_valid` from [`crate::error`], `u32::try_from`, and `u64::{checked_mul, checked_div, checked_rem, checked_add}`.
//!   Outcome: returns `Err(QuorumViewError::Chain(Box<ChainError>))` with `ChainQuorumFailureKind::StaleBeyondTauSoft` and `ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints` (or `Err(QuorumViewError::Validation(Box::new(QuorumViewValidationError::TimestampConversionOverflow)))` or `Err(QuorumViewError::ChainInvariant(violation))`).
//! - `BRANCH-QUORUM-BS36-P15-LICENSE-WINDOW-EXPIRED-REFUSAL`:
//!   Condition: `agreed_reference` is fresh within `τ_soft`, `verified_output` is `SingleAuthorization` or `AuthorizationBatch` containing an `AuthorizationItemEvaluation` whose `outcome()` is `AuthorizationEvaluationOutcome::Authorized { .. }` (whereas `AuthorizationEvaluationOutcome::Denied { reason: AuthorizationDenialReason::LicenseWindowExpired, .. }` and `PendingSettlement` return as verified ledger evaluations) and whose `valid_until_unix_seconds()` is `Some(valid_until)`, and either `valid_until.checked_mul(MILLIS_PER_SECOND)` overflows (`None`) or yields `Some(valid_until_millis)` where `valid_until < agreed_reference.block_timestamp_unix_seconds()` or `evaluated_unix_millis > valid_until_millis`, meaning the `BS36` `P15`-clamped `TimeLimited` or `Subscription` license window has already terminated at the observed wall-clock timestamp despite `agreed_reference` lying within `τ_soft`.
//!   Decision: refuses overflowing `valid_until` scaling with `TimestampConversionOverflow` and enforces `BS36` `P15`-clamped license-expiry termination of conforming `τ_soft` views so an expired time-limited entitlement never passes quorum authorization during the residual `τ_soft` tail after `valid_until_unix_seconds`.
//!   Dependency: `AuthorizationItemEvaluation`, `AuthorizationEvaluationOutcome`, `AuthorizationDenialReason`, and `AttemptContext::entitlement_id` from [`crate::ledger_views`], `ChainStagePlanParams::operation` from [`crate::declaration`], `EntitlementId` from [`protocol_products::deployment_identity`], and `u64::checked_mul`.
//!   Outcome: returns `Err(QuorumViewError::LicenseWindowClampedExpired(Box::new(LicenseWindowClampedExpiredDetail { chain: params.chain_identifier, operation: params.plan_params.operation(), reference: agreed_reference, entitlement_id, valid_until_unix_seconds: valid_until, evaluated_unix_millis })))` (or `Err(QuorumViewError::Validation(Box::new(QuorumViewValidationError::TimestampConversionOverflow)))` on `checked_mul` overflow).
//! - `BRANCH-QUORUM-AGREEMENT-AND-FRESHNESS-VERIFIED-SUCCESS@v2`:
//!   Condition: at least `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) of `>= MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`) configured endpoints agree identically on the canonical `SettlementReference` and `QuorumVerifiedOutput` (with zero same-reference state divergence, zero `InspectReferenceTierOutput` reorganization supersession, verified `< 4 KiB` `CT-JMT-512` `ct_getProof` and/or `receipts_root_64B` header proofs via `ChainProofVerificationOutcome::ChainPqBundle(VerifiedChainProofBundle)` on `Chain_PQ` where applicable, and any single unreachable or behind-reference peer tolerated without denying the read), `call_clock` confirms `ClockFreshnessVerdict::FreshWithinWindow` within `effective_tau_soft_seconds`, every `AuthorizationEvaluationOutcome::Authorized` `BS36` evaluation satisfies `P15`-clamped `valid_until_unix_seconds`, and `FreshnessWindowBounds::compute_expiry_deadline` and `anchor_unix_millis.checked_add(effective_window_millis)` succeed within bounds.
//!   Decision: computes `view_expires_at_unix_millis` via `FreshnessWindowBounds::compute_expiry_deadline` clamped strictly downward against `anchor_unix_millis.checked_add(effective_window_millis)` and any `AuthorizationEvaluationOutcome::Authorized` `valid_until_unix_seconds.checked_mul(MILLIS_PER_SECOND)` (`BS36`), records the ordered `BTreeSet<ChainEndpointOrdinal>` of agreeing endpoints and ascending `Vec<QuorumEndpointObservation>` across all configured endpoints, records `Some(VerifiedChainProofBundle)` on `Chain_PQ` proof-verified reads (`None` otherwise), emits a secret-free completion event in `CHAIN_QUORUM_VIEW_SPAN_TARGET` with zero lock guards held across `.await`, and returns `ReadQuorumViewSuccessReturn` (`XA-06@v2`, `BS36`).
//!   Dependency: `call_chain` from [`crate::call`], `call_clock` from [`clock_port::call`], `FreshnessWindowBounds::compute_expiry_deadline` from [`clock_port::declaration`], `ChainProofVerificationOutcome` from [`crate::port`], `AuthorizationItemEvaluation`, `AuthorizationEvaluationOutcome`, and `VerifiedChainProofBundle` from [`crate::ledger_views`], and `u64::{checked_add, checked_mul}`.
//!   Outcome: returns `Ok(ReadQuorumViewSuccessReturn)`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` capturing the secret-free `CHAIN_QUORUM_VIEW_SPAN_TARGET` span and structured completion event (`XA-06@v2`).
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `mock_read_quorum_view`):
//! - `BRANCH-TEST-SUPPORT-MOCK-READ-QUORUM-VIEW`:
//!   Condition: `mock_read_quorum_view(_deps, params, payload)` is invoked under `#[cfg(any(test, feature = "test-support"))]` through `ReadQuorumViewFn`.
//!   Decision: exhaustively matches all eleven `QuorumReadQuery` variants with zero wildcard arms, zero extra parameters, and zero hidden call-recording state, constructing a chain- and query-matched `ReadQuorumViewSuccessReturn` (`MIN_QUORUM_ENDPOINT_COUNT` configured endpoints, `3_u8` reachable agreeing ordinals `0..=2`, `QuorumVerifiedOutput` matching `(params.chain_identifier, payload.query)` including `ChainProofVerificationOutcome::BaseReceiptEvents` on `Base` `StateAndEventProofs` and `ChainProofVerificationOutcome::ChainPqBundle` on `Chain_PQ` `StateAndEventProofs`, and `Some(VerifiedChainProofBundle)` when `params.chain_identifier == ChainIdentifier::ChainPq` and proofs apply) via `#[cfg(any(test, feature = "test-support"))]` builders from [`crate::ledger_views`], [`crate::port`], and [`crate::call`].
//!   Dependency: `#[cfg(any(test, feature = "test-support"))]` builders from [`crate::ledger_views`], [`crate::port`], and [`crate::call`].
//!   Outcome: returns `ReadQuorumViewFuture<'a>` resolving immediately to `Ok(ReadQuorumViewSuccessReturn)`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful chain and clock substitutes in [`crate::port_substitute`] and [`clock_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod error_fmt;
mod fanout;
mod fanout_head;
mod fanout_helpers;
mod freshness;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_fn;
mod pre_fanout;
mod pre_fanout_plans;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_convergence_and_proofs;
#[cfg(test)]
mod test_error_diagnostics_and_mock;
#[cfg(test)]
mod test_fixture;
#[cfg(test)]
mod test_fixture_helpers;
#[cfg(test)]
mod test_fixture_port;
#[cfg(test)]
mod test_freshness_and_success;
#[cfg(test)]
mod test_identifiers_and_errors;
#[cfg(test)]
mod test_pre_fanout;
#[cfg(test)]
mod test_pre_fanout_invariants;
#[cfg(test)]
mod test_success;
#[cfg(test)]
mod test_telemetry_harness;

use tracing::Instrument;

pub use interface::{
    CHAIN_QUORUM_VIEW_SPAN_TARGET, ChainPqProofCompanion, MILLIS_PER_SECOND,
    QuorumEndpointDisposition, QuorumEndpointDispositionAdmissionReturn, QuorumEndpointObservation,
    QuorumFreshnessEvidence, QuorumQueryKind, QuorumQueryKindAdmissionReturn, QuorumReadQuery,
    QuorumReferenceMode, QuorumReferenceModeAdmissionReturn, QuorumReferenceSelection,
    QuorumVerifiedOutput, QuorumViewDomain, QuorumViewDomainAdmissionReturn, ReadQuorumViewDeps,
    ReadQuorumViewFn, ReadQuorumViewFuture, ReadQuorumViewParams, ReadQuorumViewPayload,
    ReadQuorumViewReturn, ReadQuorumViewSuccessReturn,
};
pub use interface_error::{
    BackwardClockRegressionDetail, LicenseWindowClampedExpiredDetail, QuorumViewError,
    QuorumViewValidationError,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    BackwardClockRegressionDetailOverrides, ChainPqProofCompanionOverrides,
    LicenseWindowClampedExpiredDetailOverrides, QuorumEndpointObservationOverrides,
    QuorumFreshnessEvidenceOverrides, ReadQuorumViewDepsOverrides, ReadQuorumViewParamsOverrides,
    ReadQuorumViewPayloadOverrides, ReadQuorumViewSuccessReturnOverrides,
    build_backward_clock_regression_detail, build_chain_pq_proof_companion,
    build_license_window_clamped_expired_detail, build_quorum_endpoint_observation,
    build_quorum_freshness_evidence, build_read_quorum_view_deps, build_read_quorum_view_params,
    build_read_quorum_view_payload, build_read_quorum_view_success_return, mock_read_quorum_view,
};

/// Executes a lock-free-across-`.await` `2`-of-`3` quorum view aggregation across configured `Base` or `Chain_PQ` RPC endpoints at a common canonical `SettlementReference` within `τ_soft` freshness bounds (`XA-06`, `BS36`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BS36, BRANCH-QUORUM-REQUEST-INVARIANT-OR-CLOCK-PLAN-REFUSAL
/// // Contract: read_quorum_view refuses a missing StageIdempotencyKey on observation_context fail-closed before dispatching any chain or clock call.
/// // Arrange: a minimal 1-endpoint ChainCallDeps and empty CallClockDeps paired with a ReadQuorumViewPayload whose observation_context carries stage_idempotency_key: None.
/// // Act: poll read_quorum_view once with Waker::noop().
/// // Assert: returns Err(QuorumViewError::Validation(Box::new(QuorumViewValidationError::MissingStageIdempotencyKey))).
/// # #[cfg(feature = "test-support")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::BTreeMap;
/// use std::future::{Future, ready};
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use chain_port::call::{
///     ChainCallDepsConstructorParamsOverrides, ChainRegisteredEndpointConstructorParamsOverrides,
///     build_chain_call_deps, build_chain_registered_endpoint,
/// };
/// use chain_port::declaration::ChainOperation;
/// use chain_port::error::{
///     ChainError, ChainValidErrorParams, ChainValidFailureEnvelope,
///     ServiceDeclarationRefusalOverrides, build_service_declaration_refusal,
/// };
/// use chain_port::ledger_views::{
///     ChainIdentifier, ChainReadObservationContextOverrides,
///     build_chain_read_observation_context,
/// };
/// use chain_port::port::{
///     CurrentSettlementReferenceFuture, CurrentSettlementReferenceParams,
///     CurrentSettlementReferencePayload, EstimateFeeAndResourcesFuture,
///     EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
///     EvaluateAuthorizationBatchFuture, EvaluateAuthorizationBatchParams,
///     EvaluateAuthorizationBatchPayload, EvaluateAuthorizationFuture,
///     EvaluateAuthorizationParams, EvaluateAuthorizationPayload, IChainPort,
///     InspectReferenceTierFuture, InspectReferenceTierParams, InspectReferenceTierPayload,
///     ReadAccountAndEnvelopeKeysFuture, ReadAccountAndEnvelopeKeysParams,
///     ReadAccountAndEnvelopeKeysPayload, ReadAssetSupplyAndParameterSetsFuture,
///     ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
///     ReadDeploymentAndLocatorsFuture, ReadDeploymentAndLocatorsParams,
///     ReadDeploymentAndLocatorsPayload, ReadEntitlementTransitionsAndLocksFuture,
///     ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
///     ReadGrantRequestsBatchFuture, ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload,
///     ReadServiceDeclarationFuture, ReadServiceDeclarationParams, ReadServiceDeclarationPayload,
///     RecoverArchiveEnvelopeFuture, RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload,
///     VerifyStateAndEventProofsFuture, VerifyStateAndEventProofsParams,
///     VerifyStateAndEventProofsPayload,
/// };
/// use chain_port::quorum_view::{
///     QuorumViewError, QuorumViewValidationError, ReadQuorumViewDepsOverrides,
///     ReadQuorumViewParamsOverrides, ReadQuorumViewPayloadOverrides, build_read_quorum_view_deps,
///     build_read_quorum_view_params, build_read_quorum_view_payload, read_quorum_view,
/// };
/// use clock_port::call::{CallClockDepsOverrides, build_call_clock_deps};
///
/// struct UnusedPort;
/// fn err(operation: ChainOperation) -> ChainError {
///     ChainError::from_valid(ChainValidErrorParams {
///         envelope: ChainValidFailureEnvelope::UnselectedMember {
///             member: Some(ChainIdentifier::Base),
///             operation,
///             identifier: ChainIdentifier::Base,
///             recovered_input: None,
///         },
///         observation_context: None,
///     })
/// }
/// impl IChainPort for UnusedPort {
///     fn read_service_declaration<'a>(&'a self, _p: ReadServiceDeclarationParams, _pl: ReadServiceDeclarationPayload) -> ReadServiceDeclarationFuture<'a> { Box::pin(ready(Err(build_service_declaration_refusal(ServiceDeclarationRefusalOverrides::default())))) }
///     fn current_settlement_reference<'a>(&'a self, _p: CurrentSettlementReferenceParams, _pl: CurrentSettlementReferencePayload) -> CurrentSettlementReferenceFuture<'a> { Box::pin(ready(Err(err(ChainOperation::CurrentSettlementReference)))) }
///     fn inspect_reference_tier<'a>(&'a self, _p: InspectReferenceTierParams, _pl: InspectReferenceTierPayload) -> InspectReferenceTierFuture<'a> { Box::pin(ready(Err(err(ChainOperation::InspectReferenceTier)))) }
///     fn evaluate_authorization<'a>(&'a self, _p: EvaluateAuthorizationParams, _pl: EvaluateAuthorizationPayload) -> EvaluateAuthorizationFuture<'a> { Box::pin(ready(Err(err(ChainOperation::EvaluateAuthorization)))) }
///     fn evaluate_authorization_batch<'a>(&'a self, _p: EvaluateAuthorizationBatchParams, _pl: EvaluateAuthorizationBatchPayload) -> EvaluateAuthorizationBatchFuture<'a> { Box::pin(ready(Err(err(ChainOperation::EvaluateAuthorizationBatch)))) }
///     fn read_deployment_and_locators<'a>(&'a self, _p: ReadDeploymentAndLocatorsParams, _pl: ReadDeploymentAndLocatorsPayload) -> ReadDeploymentAndLocatorsFuture<'a> { Box::pin(ready(Err(err(ChainOperation::ReadDeploymentAndLocators)))) }
///     fn read_asset_supply_and_parameter_sets<'a>(&'a self, _p: ReadAssetSupplyAndParameterSetsParams, _pl: ReadAssetSupplyAndParameterSetsPayload) -> ReadAssetSupplyAndParameterSetsFuture<'a> { Box::pin(ready(Err(err(ChainOperation::ReadAssetSupplyAndParameterSets)))) }
///     fn read_entitlement_transitions_and_locks<'a>(&'a self, _p: ReadEntitlementTransitionsAndLocksParams, _pl: ReadEntitlementTransitionsAndLocksPayload) -> ReadEntitlementTransitionsAndLocksFuture<'a> { Box::pin(ready(Err(err(ChainOperation::ReadEntitlementTransitionsAndLocks)))) }
///     fn read_grant_requests_batch<'a>(&'a self, _p: ReadGrantRequestsBatchParams, _pl: ReadGrantRequestsBatchPayload) -> ReadGrantRequestsBatchFuture<'a> { Box::pin(ready(Err(err(ChainOperation::ReadGrantRequestsBatch)))) }
///     fn read_account_and_envelope_keys<'a>(&'a self, _p: ReadAccountAndEnvelopeKeysParams, _pl: ReadAccountAndEnvelopeKeysPayload) -> ReadAccountAndEnvelopeKeysFuture<'a> { Box::pin(ready(Err(err(ChainOperation::ReadAccountAndEnvelopeKeys)))) }
///     fn verify_state_and_event_proofs<'a>(&'a self, _p: VerifyStateAndEventProofsParams, _pl: VerifyStateAndEventProofsPayload) -> VerifyStateAndEventProofsFuture<'a> { Box::pin(ready(Err(err(ChainOperation::VerifyStateAndEventProofs)))) }
///     fn recover_archive_envelope<'a>(&'a self, _p: RecoverArchiveEnvelopeParams, _pl: RecoverArchiveEnvelopePayload) -> RecoverArchiveEnvelopeFuture<'a> { Box::pin(ready(Err(err(ChainOperation::RecoverArchiveEnvelope)))) }
///     fn estimate_fee_and_resources<'a>(&'a self, _p: EstimateFeeAndResourcesParams, _pl: EstimateFeeAndResourcesPayload<'a>) -> EstimateFeeAndResourcesFuture<'a> { Box::pin(ready(Err(err(ChainOperation::EstimateFeeAndResources)))) }
/// }
///
/// // Arrange
/// let chain_deps = build_chain_call_deps(
///     vec![build_chain_registered_endpoint(
///         Arc::new(UnusedPort),
///         ChainRegisteredEndpointConstructorParamsOverrides::default(),
///     )],
///     ChainCallDepsConstructorParamsOverrides,
/// );
/// let clock_deps = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
/// let deps = build_read_quorum_view_deps(chain_deps, clock_deps, ReadQuorumViewDepsOverrides::default());
/// let params = build_read_quorum_view_params(ReadQuorumViewParamsOverrides::default());
/// let payload = build_read_quorum_view_payload(ReadQuorumViewPayloadOverrides {
///     observation_context: Some(build_chain_read_observation_context(
///         ChainReadObservationContextOverrides {
///             stage_idempotency_key: Some(None),
///             ..ChainReadObservationContextOverrides::default()
///         },
///     )),
///     ..ReadQuorumViewPayloadOverrides::default()
/// });
///
/// // Act
/// let mut fut = read_quorum_view(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = Pin::as_mut(&mut fut).poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     polled,
///     Poll::Ready(Err(QuorumViewError::Validation(Box::new(
///         QuorumViewValidationError::MissingStageIdempotencyKey
///     ))))
/// );
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "test-support"))]
/// # fn main() {}
/// ```
pub fn read_quorum_view<'a>(
    deps: &'a ReadQuorumViewDeps,
    params: ReadQuorumViewParams,
    payload: ReadQuorumViewPayload,
) -> ReadQuorumViewFuture<'a> {
    let timer = telemetry::TelemetryTimer::start();
    let span = telemetry::build_quorum_view_span(&params, &payload);
    Box::pin(
        async move {
            let outcome = async {
                let pre = pre_fanout::validate_pre_fanout(deps, &params, &payload).await?;
                let agreed = fanout::execute_quorum_fanout(deps, &params, &payload, &pre).await?;
                freshness::verify_freshness_and_finalize(deps, &params, &payload, &pre, agreed)
                    .await
            }
            .await;
            telemetry::emit_quorum_view_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
