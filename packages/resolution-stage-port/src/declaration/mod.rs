//! Closed `ResolutionStageIdentifier` member identifier (`hedged_resolution`), `SI-20` `PCN-CACHE-ONLY-MODE` bypass versus strict five-stage hedged `PR-03` resolution, batched `LC-12` and `PR-10` grant-request, `SET_MATCH` prefetch (`PR-11`), outage packument synthesis (`PR-09`), independence-health (`PR-12`, `SI-13`), and `compensable` and `resumable` static member finality declarations.
//!
//! Cross-references [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-declaration folder sits at the root of `resolution-stage-port` (an irreversible write-path in-process application plan-stage family port carrying `+ reconcile` and zero `port_substitute`), depends solely on the cross-referenced `boundary-wrappers` and `protocol-products` folders with zero concrete, adapter, or process-boundary dependencies, and owns the closed identifiers, bounded form descriptors computable strictly from declarations and plan parameters with zero runtime payload reads, validated plan-parameter and policy records, static concrete-independent member declarations, boundary execution envelopes, move-only single-use input recovery carriers, validated stage outputs, and secret-free declaration validation errors consumed by `error`, `port`, `acceptance`, `call`, and `reconcile`.
//!
//! Requirements:
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `PR-10`
//! - `PR-11`
//! - `PR-12`
//! - `LC-12`
//! - `SI-13`
//! - `SI-20`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero production `Default` implementations, checked integer arithmetic on every production length/count/bound calculation, and zero wildcard match arms over closed sets):
//! - Operational deadline, batching, concurrency, outage, independence, and active-probe bound constants:
//!   - `MIN_HEDGE_DELAY_MILLIS` (`1_u64`) and `MAX_HEDGE_DELAY_MILLIS` (`30_000_u64`), refusing zero hedge delay that collapses strict sequential source preference while capping per-source hedge lag at thirty seconds so interactive installs stay bounded against registry parity (`PR-03`).
//!   - `MIN_GRANT_WAIT_BUDGET_MILLIS` (`1_u64`) and `MAX_GRANT_WAIT_BUDGET_MILLIS` (`300_000_u64`), refusing zero or unbounded waits during ingest-unavailable swarm grant acquisition (`PR-03`).
//!   - `MIN_HEALTH_PROBE_DEADLINE_MILLIS` (`1_u64`) and `MAX_HEALTH_PROBE_DEADLINE_MILLIS` (`30_000_u64`), enforcing a finite active end-to-end readiness probe deadline (`SI-13`).
//!   - `MIN_GRANT_REQUEST_BATCH_SIZE` (`1_u16`) and `MAX_GRANT_REQUEST_BATCH_SIZE` (`256_u16`), requiring at least one asset per batch while bounding single-operation sponsored `LC-12` and `PR-10` batch calldata across `Base` and `Chain_PQ`.
//!   - `MIN_PREFETCH_CONCURRENCY` (`1_u16`) and `MAX_PREFETCH_CONCURRENCY` (`16_u16`), capping concurrent low-priority `PR-11` background ciphertext and sidecar fetches.
//!   - `MAX_OUTAGE_PACKUMENT_VERSIONS` (`1_024_u16`) and `MAX_COMPETING_ROOTS_REPORTED` (`32_u16`), bounding `PR-09` zero-metadata-store outage packument synthesis and fail-closed competing-root diagnostics without truncating realistic alias conflict sets.
//!   - `MAX_PROJECT_INDEPENDENCE_ASSETS` (`16_384_u16`), bounding per-project lockfile independence evaluation (`PR-12`) via infallible `usize::from` across targets, while active readiness probe component sets (`SI-13`) are bounded inherently by the seven-variant closed `HealthProbeComponent::ALL` cardinality.
//! - Closed domain, member, operating-mode, operation, source-stage, finality, slot, and status identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and nonzero `wire_code` (`1_u8..=N_u8`, reserving `0_u8` so zero-initialized memory never aliases a valid variant), total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` (`Result<Self, ResolutionStageDeclarationError>`):
//!   - `ResolutionStageDeclarationDomain` (`Domain`, `Member`, `OperatingMode`, `Operation`, `SourceStage`, `PathReason`, `FinalityMode`, `CrashRepetition`, `InnerFamilySlot`, `CrossSlotRelation`, `GrantDisposition`, `GrantRequestState`, `PrefetchConstraint`, `SetMatchStatus`, `IndependenceState`, `PendingReason`, `OutageEvidence`, `HealthComponent`, `ProbeStatus`, `InputSlot`, `InputForm`, `OutputForm`, spellings `"domain"` through `"output_form"`, wire codes `1_u8..=22_u8`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set names as text.
//!   - `ResolutionStageIdentifier` (`HedgedResolution`, spelling `"hedged_resolution"`, wire code `1_u8`, `ALL: [Self; 1]`) with zero mock or substitute variants because `resolution-stage-port` carries zero `port_substitute`.
//!   - `ResolutionOperatingMode` (`DefaultHedged`, `CacheOnly`, spellings `"default_hedged"` and `"cache_only"`, wire codes `1_u8`, `2_u8`; `SI-20`), exposing `const fn permits_chain_relayer_or_swarm_traffic(self) -> bool`, `const fn creates_chain_identity_or_requests(self) -> bool`, and `const fn canonical_source_sequence(self) -> &'static [ResolutionSourceStage]` (`[LocalPlaintextCas, IngestSource]` in `CacheOnly`, all five `PR-03` sources in strict order in `DefaultHedged`).
//!   - `ResolutionStageOperationKind` (`ResolvePackage`, `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, `PrefetchSetMatch`, `EvaluateIndependenceHealth`, spellings `"resolve_package"`, `"synthesize_outage_packument"`, `"enqueue_grant_request_batch"`, `"prefetch_set_match"`, `"evaluate_independence_health"`, wire codes `1_u8..=5_u8`):
//!     exposes `const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool` (admitting `ResolvePackage` and `EvaluateIndependenceHealth` in both modes while confining `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, and `PrefetchSetMatch` strictly to `DefaultHedged`), `const fn performs_irreversible_effect(self) -> bool` (`true` for `ResolvePackage`, `EnqueueGrantRequestBatch`, and `PrefetchSetMatch`; `false` for read-only `SynthesizeOutagePackument` and `EvaluateIndependenceHealth`), and `const fn requires_reconciliation_on_lease_lapse(self) -> bool` (`true` solely for lease-fenced write-path `EnqueueGrantRequestBatch` and `PrefetchSetMatch`).
//!   - `ResolutionSourceStage` (`LocalPlaintextCas`, `LocalCiphertextHeldCredential`, `SwarmCiphertextHeldCredential`, `IngestSource`, `SwarmCiphertextBoundedWaitGrant`, spellings `"local_plaintext_cas"`, `"local_ciphertext_held_credential"`, `"swarm_ciphertext_held_credential"`, `"ingest_source"`, `"swarm_ciphertext_bounded_wait_grant"`, wire codes `1_u8..=5_u8` encoding strict `PR-03` source precedence), exposing `const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool` (`LocalPlaintextCas` and `IngestSource` in `CacheOnly`, all five in `DefaultHedged`), `const fn requires_decryption_authorization(self) -> bool` (`true` for ciphertext stages, `false` for `LocalPlaintextCas` per `PR-06` and `IngestSource` per `PR-08`), `const fn requires_remote_network_or_chain(self) -> bool` (`false` solely for `LocalPlaintextCas` per `PR-06`), and `const fn requires_ingest_unavailable(self) -> bool` (`true` solely for `SwarmCiphertextBoundedWaitGrant` per `PR-03`).
//!   - `ResolutionPathReason` (`PlaintextCasHit`, `CacheOnlyUpstreamFallback`, `LocalCiphertextAuthorized`, `SwarmCiphertextAuthorized`, `IngestWonHedgeRace`, `IngestServedUnheldAsset`, `IngestServedAbsentAsset`, `IngestServedAfterDeadDeploymentRoot`, `BoundedWaitGrantFulfilledDuringOutage`, spellings `"plaintext_cas_hit"` through `"bounded_wait_grant_fulfilled_during_outage"`, wire codes `1_u8..=9_u8`) recording the exact typed reason for the resolution path taken (`PR-03`).
//!   - `ResolutionStageFinalityMode` (`Compensable`, `Resumable`, spellings `"compensable"` and `"resumable"`, wire codes `1_u8`, `2_u8`, with zero `Terminal` variant because resolution grant-request batches and pinned prefetches are either compensable ahead of refusal-capable stages or lease-fenced resumable downstream), exposing `const fn requires_finalizer_and_compensation_wiring(self) -> bool`.
//!   - `ResolutionCrashRepetitionPolicy` (`PureRetryableProbe`, `LeaseFencedReconcileOnLapse`, spellings `"pure_retryable_probe"` and `"lease_fenced_reconcile_on_lapse"`, wire codes `1_u8`, `2_u8`).
//!   - `ResolutionInnerFamilySlot` (`Cas`, `Ingest`, `ConsumptionStage`, `Chain`, `Submission`, `Transport`, `Discovery`, `SeedHost`, `Custody`, `Storage`, `Clock`, `IdempotencyStore`, spellings `"cas"` through `"idempotency_store"`, wire codes `1_u8..=12_u8`) declaring inner family dependencies for declaration-graph cycle checking without naming concrete packages, exposing `const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool` (admitting `Cas`, `Ingest`, `Storage`, and `Clock` alone in `CacheOnly` per `SI-20`).
//!   - `ResolutionCrossSlotRelation` (`CacheOnlyZeroRemoteTraffic`, `StrictFiveStageSourceOrder`, `UniversalCtMerkle512AssetRoot`, `CiphertextRequiresAuthenticatedDecryption`, `OpenGrantRequestConfersZeroAuthorization`, `PrincipalAndSignedIntentFormMatch`, `CompatibilityStatementSuiteAlignment`, `SetMatchGrantedParameterSetAlignment`, `ActiveEndToEndHealthProbeRequired`, `CompensableFinalityWhenRefusalFollowsEffect`, spellings `"cache_only_zero_remote_traffic"` through `"compensable_finality_when_refusal_follows_effect"`, wire codes `1_u8..=10_u8`).
//!   - `GrantRequestAssetDisposition` (`EligibleBatchedFree`, `QueuedBehindKeyRegistration`, `QueuedInfrastructureUnavailable`, `SkippedAlreadyHeld`, `SkippedAbsentFromLedger`, `WithdrawnDeadDeploymentRoot`, `RoutedExplicitPublisherPolicy`, `PricedNoticeOnlyNoTransaction`, spellings `"eligible_batched_free"` through `"priced_notice_only_no_transaction"`, wire codes `1_u8..=8_u8`; `PR-10`), exposing `const fn emits_chain_grant_request(self) -> bool` (`true` solely for `EligibleBatchedFree`).
//!   - `DurableGrantRequestState` (`Queued`, `Open`, `FulfilledSettled`, `WithdrawnByRequester`, `PolicyRefused`, spellings `"queued"` through `"policy_refused"`, wire codes `1_u8..=5_u8`; `LC-12`, `PR-10`), exposing `const fn confers_authorization_without_entitlement_view(self) -> bool` returning `false` across every closed variant via exhaustive match so an open request never confers decryption authorization by itself (`LC-12`).
//!   - `PrefetchDeferralConstraint` (`BandwidthLimit`, `MeteredNetwork`, `BatteryPower`, `CiphertextStoreQuota`, `ConsentDisabled`, `CacheOnlyBypass`, spellings `"bandwidth_limit"` through `"cache_only_bypass"`, wire codes `1_u8..=6_u8`; `PR-11`, `SI-20`).
//!   - `SetMatchStatus` (`PendingGrant`, `MatchedHeldDeployment`, `MismatchRefetchRequired`, `RefetchedMatchingDeployment`, spellings `"pending_grant"` through `"refetched_matching_deployment"`, wire codes `1_u8..=4_u8`; `PR-11`), exposing `const fn satisfies_set_match(self) -> bool` (`true` for `MatchedHeldDeployment` and `RefetchedMatchingDeployment`).
//!   - `AssetIndependenceState` (`Independent`, `Pending`, `CacheOnlyNotApplicable`, spellings `"independent"`, `"pending"`, `"cache_only_not_applicable"`, wire codes `1_u8..=3_u8`; `PR-12`, `SI-20`).
//!   - `IndependencePendingReason` (`NoHolder`, `Quota`, `Metered`, `Battery`, `Budget`, `Policy`, `ChainUnavailable`, `RelayerUnavailable`, `KeyRegistrationPending`, `PricedNoticeOnly`, `DeploymentDead`, `SetMatchRefetchPending`, `PlaintextNotCached`, `CiphertextNotPrefetched`, `CredentialNotLoaded`, spellings `"no_holder"` through `"credential_not_loaded"`, wire codes `1_u8..=15_u8`; `PR-12`).
//!   - `OutageAliasEvidenceKind` (`SignedStatementMatchingIntegrity`, `DecryptedTarballIntegrityMatch`, `CompetingRootsNoClientEvidence`, spellings `"signed_statement_matching_integrity"`, `"decrypted_tarball_integrity_match"`, `"competing_roots_no_client_evidence"`, wire codes `1_u8..=3_u8`; `PR-09`), exposing `const fn resolves_unambiguously(self) -> bool` (`false` solely for `CompetingRootsNoClientEvidence`).
//!   - `HealthProbeComponent` (`PlaintextCas`, `IngestEndpoint`, `LedgerQuorum`, `SwarmTransport`, `SeedHost`, `KeyCustody`, `IdempotencyStore`, spellings `"plaintext_cas"` through `"idempotency_store"`, wire codes `1_u8..=7_u8`; `SI-13`), exposing `const fn is_admitted_in_mode(self, mode: ResolutionOperatingMode) -> bool` (`PlaintextCas` and `IngestEndpoint` alone in `CacheOnly`, all seven in `DefaultHedged`).
//!   - `ActiveHealthProbeStatus` (`ReadyActiveProbePassed`, `NotReadyEndpointNonfunctional`, `NotReadyProbeDeadlineExceeded`, `SkippedCacheOnlyBypass`, spellings `"ready_active_probe_passed"` through `"skipped_cache_only_bypass"`, wire codes `1_u8..=4_u8`; `SI-13`), exposing `const fn is_ready(self) -> bool` (`true` solely for `ReadyActiveProbePassed`).
//!   - `ResolutionStageInputSlot` (`PackageRequest`, `OutageAliasQuery`, `GrantRequestBatch`, `SetMatchPrefetch`, `HealthProbeQuery`, spellings `"package_request"` through `"health_probe_query"`, wire codes `1_u8..=5_u8`) naming the input slots from which output forms inherit properties.
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from declarations and plan parameters with zero runtime payload values:
//!   - `ResolutionStageInputForm`:
//!     - `ResolvePackageCacheOnly { plaintext_root_form: MerkleRootForm }` (`SI-20`, `PR-06`, `PR-08`; `MerkleRootForm` from [`protocol_products::merkle_commitment`]).
//!     - `ResolvePackageHedged { commitment_scheme: CommitmentSchemeId, statement_form: CompatibilityStatementFormDescriptor, hash_card_form: DeploymentHashCardFormDescriptor, principal_form: PrincipalIdFormDescriptor }` (`PR-03`, `PR-06`–`PR-08`, binding plan-fixed form descriptors across [`protocol_products::merkle_commitment`], [`protocol_products::compatibility_suite`], and [`protocol_products::deployment_identity`]).
//!     - `SynthesizeOutagePackument { commitment_scheme: CommitmentSchemeId, hash_card_form: DeploymentHashCardFormDescriptor, principal_form: PrincipalIdFormDescriptor }` (`PR-09`).
//!     - `EnqueueGrantRequestBatch { principal_form: PrincipalIdFormDescriptor, signed_intent_form: SignedIntentFormDescriptor, caip2_namespace: Caip2ChainNamespace, finality_mode: ResolutionStageFinalityMode }` (`PR-10`, `LC-12`, binding plan-fixed principal, signed-intent, and `CAIP-2` namespace descriptors from [`protocol_products::deployment_identity`] and [`protocol_products::intent_and_voucher_forms`] without reading runtime payload byte lengths).
//!     - `PrefetchSetMatch { commitment_scheme: CommitmentSchemeId, locator_kind: SwarmLocatorKind, credential_form: CredentialForm, finality_mode: ResolutionStageFinalityMode }` (`PR-11`, binding plan-fixed commitment, swarm-locator, and `SET_MATCH` credential descriptors from [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`protocol_products::credential_forms`]).
//!     - `EvaluateIndependenceHealth { operating_mode: ResolutionOperatingMode, tls_profile_form: TlsProfileDescriptorFormDescriptor, secret_custody_class: SecretCustodyClass }` (`PR-12`, `SI-13`, `SI-20`, binding plan-fixed active-probe TLS channel descriptors from [`protocol_products::key_commitment`] and payload-length-independent secret custody class from [`boundary_wrappers::secret_wrapper`]).
//!     - Exposes `const fn operation_kind(&self) -> ResolutionStageOperationKind`, `const fn input_slot(&self) -> ResolutionStageInputSlot`, `const fn required_operating_mode(&self) -> ResolutionOperatingMode`, and `const fn declared_finality_mode(&self) -> Option<ResolutionStageFinalityMode>`.
//!   - `ResolutionStageOutputForm`:
//!     - `ResolvedPackageCacheOnly { plaintext_root_form: MerkleRootForm }` (inherits `plaintext_root_form` from `ResolutionStageInputSlot::PackageRequest`).
//!     - `ResolvedPackageHedged { commitment_scheme: CommitmentSchemeId, statement_form: CompatibilityStatementFormDescriptor, hash_card_form: DeploymentHashCardFormDescriptor, non_blocking_upstream_serve: bool }` (inherits `commitment_scheme`, `statement_form`, and `hash_card_form` from `ResolutionStageInputSlot::PackageRequest` and `non_blocking_upstream_serve` from plan parameters; plaintext CAS commits always use universal `CtMerkle512Root` under `UniversalCtMerkle512AssetRoot`).
//!     - `SynthesizedOutagePackument { commitment_scheme: CommitmentSchemeId, dist_tags_best_effort: bool }` (inherits `commitment_scheme` from `ResolutionStageInputSlot::OutageAliasQuery`).
//!     - `EnqueuedGrantRequestBatch { principal_form: PrincipalIdFormDescriptor, caip2_namespace: Caip2ChainNamespace, finality_mode: ResolutionStageFinalityMode, open_request_authorizes_nothing: bool }` (inherits `principal_form`, `caip2_namespace`, and `finality_mode` from `ResolutionStageInputSlot::GrantRequestBatch`).
//!     - `PrefetchedSetMatch { commitment_scheme: CommitmentSchemeId, locator_kind: SwarmLocatorKind, credential_form: CredentialForm, finality_mode: ResolutionStageFinalityMode }` (inherits `commitment_scheme`, `locator_kind`, `credential_form`, and `finality_mode` from `ResolutionStageInputSlot::SetMatchPrefetch`).
//!     - `EvaluatedIndependenceHealth { operating_mode: ResolutionOperatingMode, active_probe_verified: bool }` (inherits `operating_mode` from `ResolutionStageInputSlot::HealthProbeQuery`).
//!     - Exposes `const fn operation_kind(&self) -> ResolutionStageOperationKind`, `const fn inherited_input_slot(&self) -> ResolutionStageInputSlot`, and `const fn declared_finality_mode(&self) -> Option<ResolutionStageFinalityMode>`.
//! - Validated consent, policy, plan-parameter, and static member-declaration structs (each holding private fields, zero production `Default`, and constructed exclusively via `try_new(params)` returning its named `*Return` alias `Result<Self, ResolutionStageDeclarationError>`):
//!   - `ResolutionConsentState` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ResolutionConsentStateConstructorParams` -> `ResolutionConsentStateTryNewReturn`; `SI-20`): holds `operating_mode`, `automatic_grant_requests_consented`, `ciphertext_prefetch_consented`, and `first_run_doubling_disclosed`; refuses either consent item enabled in `CacheOnly`, and refuses either consent item enabled in `DefaultHedged` when `first_run_doubling_disclosed` is `false`.
//!   - `ResolutionHedgeDeadlinePolicy` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ResolutionHedgeDeadlinePolicyConstructorParams` -> `ResolutionHedgeDeadlinePolicyTryNewReturn`; `PR-03`, `PR-08`): holds `operating_mode`, `hedge_delay_millis` (`MIN_HEDGE_DELAY_MILLIS..=MAX_HEDGE_DELAY_MILLIS`), `bounded_grant_wait_millis` (`MIN_GRANT_WAIT_BUDGET_MILLIS..=MAX_GRANT_WAIT_BUDGET_MILLIS`), `source_sequence: Vec<ResolutionSourceStage>` (ordered `Vec` because source precedence order carries meaning, enforcing exact equality with `operating_mode.canonical_source_sequence()` with zero skips, duplicates, or reorderings), and `non_blocking_upstream_serve: bool` (required `true` per `PR-08`).
//!   - `ResolutionGrantRequestBatchPolicy` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ResolutionGrantRequestBatchPolicyConstructorParams` -> `ResolutionGrantRequestBatchPolicyTryNewReturn`; `PR-10`, `LC-12`): holds `max_batch_size` (`MIN_GRANT_REQUEST_BATCH_SIZE..=MAX_GRANT_REQUEST_BATCH_SIZE`), `caip2_namespace: Caip2ChainNamespace`, `require_zero_price_on_base: bool` (required `true` when `caip2_namespace == Caip2ChainNamespace::Eip155`), `skip_held_absent_and_dead_roots: bool` (required `true`), `priced_assets_notice_only: bool` (required `true`), and `require_key_and_pop_registration_ahead: bool` (required `true`).
//!   - `ResolutionPrefetchPolicy` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ResolutionPrefetchPolicyConstructorParams` -> `ResolutionPrefetchPolicyTryNewReturn`; `PR-11`): holds `max_concurrency` (`MIN_PREFETCH_CONCURRENCY..=MAX_PREFETCH_CONCURRENCY`), `respect_bandwidth_limit: bool` (required `true`), `defer_on_metered_network: bool`, `defer_on_battery_power: bool`, `enforce_ciphertext_store_quota: bool` (required `true`), `pin_and_seed_until_grant_lands: bool` (required `true`), and `refetch_on_set_mismatch: bool` (required `true`).
//!   - `ResolutionHealthProbePolicy` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ResolutionHealthProbePolicyConstructorParams` -> `ResolutionHealthProbePolicyTryNewReturn`; `SI-13`, `SI-20`): holds `operating_mode`, `probe_deadline_millis` (`MIN_HEALTH_PROBE_DEADLINE_MILLIS..=MAX_HEALTH_PROBE_DEADLINE_MILLIS`), and `required_components: BTreeSet<HealthProbeComponent>` (non-empty, inherently bounded by `HealthProbeComponent::ALL.len()`, every component admitted by `component.is_admitted_in_mode(operating_mode)`).
//!   - `ResolutionStagePlanParameters` (`Clone`, `Debug`, `PartialEq`, `Eq`; `ResolutionStagePlanParametersConstructorParams` -> `ResolutionStagePlanParametersTryNewReturn`): binds `operating_mode`, `operation_kind`, `consent_state`, `hedge_policy`, `grant_batch_policy: Option<ResolutionGrantRequestBatchPolicy>`, `prefetch_policy: Option<ResolutionPrefetchPolicy>`, `health_probe_policy`, `finality_mode`, `outage_packument_max_versions: u16` (`1..=MAX_OUTAGE_PACKUMENT_VERSIONS`), and `admitted_release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>`, enforcing mode agreement across all sub-policies, `operation_kind.is_admitted_in_mode(operating_mode)`, `None` for `grant_batch_policy` and `prefetch_policy` in `CacheOnly`, and `Some` for `grant_batch_policy`, `prefetch_policy`, and `admitted_release_set_form` in `DefaultHedged`.
//!   - `ResolutionStageMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`; `ResolutionStageMemberDeclarationConstructorParams` -> `ResolutionStageMemberDeclarationTryNewReturn`): concrete-independent static member declaration holding `member_id: ResolutionStageIdentifier`, non-empty `BTreeSet` sets `supported_operating_modes`, `supported_operations`, `accepted_input_forms`, `emitted_output_forms`, `required_cross_slot_relations`, `inner_family_slots`, and `supported_finality_modes`, alongside `performs_irreversible_side_effect: bool`, `crash_repetition_policy: ResolutionCrashRepetitionPolicy`, `can_raise_post_admission_refusal: bool`, and `refusal_can_follow_own_effect: bool` (refusing any declaration where `performs_irreversible_side_effect && can_raise_post_admission_refusal && refusal_can_follow_own_effect` lacks `ResolutionStageFinalityMode::Compensable`).
//!     Exposes `ResolutionStageMemberDeclaration::for_member(identifier: ResolutionStageIdentifier) -> ResolutionStageMemberDeclaration` returning the canonical static declaration for `ResolutionStageIdentifier::HedgedResolution`:
//!     both `ResolutionOperatingMode::ALL` modes, all five `ResolutionStageOperationKind::ALL` operations, all `134` canonical `accepted_input_forms` (`2` `PlaintextPublic` `ResolvePackageCacheOnly`, `48` `ResolvePackageHedged`, `16` `SynthesizeOutagePackument`, `4` namespace-aligned `EnqueueGrantRequestBatch`, `56` `PrefetchSetMatch`, and `8` `EvaluateIndependenceHealth`), and all `90` canonical `emitted_output_forms` (`2` `PlaintextPublic` `ResolvedPackageCacheOnly`, `24` `ResolvedPackageHedged` with `non_blocking_upstream_serve: true`, `2` `SynthesizedOutagePackument` with `dist_tags_best_effort: true`, `4` namespace-aligned `EnqueuedGrantRequestBatch` with `open_request_authorizes_nothing: true`, `56` `PrefetchedSetMatch`, and `2` `EvaluatedIndependenceHealth` with `active_probe_verified: true`),
//!     alongside all ten `ResolutionCrossSlotRelation::ALL` relations, all twelve `ResolutionInnerFamilySlot::ALL` slots, both `ResolutionStageFinalityMode::ALL` finality modes, `performs_irreversible_side_effect: true`, `crash_repetition_policy: ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse`, `can_raise_post_admission_refusal: true`, and `refusal_can_follow_own_effect: true`.
//! - Boundary execution context, move-only single-use input recovery, invocation envelopes, params, and validated outputs shared across `error`, `port`, `acceptance`, `call`, and `reconcile`:
//!   - `ResolutionStageExecutionContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; `ResolutionStageExecutionContextConstructorParams` -> `ResolutionStageExecutionContextTryNewReturn`): binds `operation_kind: ResolutionStageOperationKind`, `idempotency_key: ExecutionStageIdempotencyKey`, `fencing_token: Option<FencingToken>` (`Some` required whenever `operation_kind.requires_reconciliation_on_lease_lapse()`), `input_fingerprint: InputFingerprint`, and `outcome_record_version: SettlementOutcomeRecordVersion` from [`boundary_wrappers::idempotency_primitives`].
//!   - `ResolutionStageUnconsumedSingleUseInputs` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display` rendering counts and closed descriptors alone): holds private `signed_intents: Vec<SignedIntentProduct>` ([`protocol_products::intent_and_voucher_forms`]) and `extra_single_use: Vec<SingleUseWrapper>` ([`boundary_wrappers::single_use_wrapper`]) so `error` returns all unconsumed single-use inputs by move on `ValueRefusal` and `PreEffectFailure` (`XA-04`).
//!     Exposes infallible `empty()`, `from_signed_intents(params: ResolutionStageUnconsumedSignedIntentsParams) -> Self`, `from_parts(params: ResolutionStageUnconsumedSingleUseInputsParams) -> Self`, `is_empty`, `signed_intent_count`, `extra_single_use_count`, `into_signed_intents`, and `into_parts(self) -> ResolutionStageUnconsumedSingleUseInputsParts` (named struct `{ pub signed_intents: Vec<SignedIntentProduct>, pub extra_single_use: Vec<SingleUseWrapper> }`, zero unnamed tuples), plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//!   - `ResolutionStageFreshInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`) enumerating `ResolvePackage(ResolvePackageInput)`, `SynthesizeOutagePackument(SynthesizeOutagePackumentInput)`, `EnqueueGrantRequestBatch(EnqueueGrantRequestBatchInput)`, `PrefetchSetMatch(PrefetchSetMatchInput)`, and `EvaluateIndependenceHealth(EvaluateIndependenceHealthInput)`:
//!     - `ResolvePackageInput` holds `input_form`, `expected_asset_root: Option<CtMerkle512Root>`, `hash_card: Option<DeploymentHashCardProduct>`, `release_set: Option<ReleaseCompatibilitySetProduct>`, `requester_principal: Option<PrincipalId>`, and `ingest_available: bool`.
//!     - `SynthesizeOutagePackumentInput` holds `input_form`, ordered `candidate_roots: Vec<CtMerkle512Root>` (ordered by client alias priority, `1..=MAX_OUTAGE_PACKUMENT_VERSIONS`), `evidence_kind: OutageAliasEvidenceKind`, and `decrypted_hash_cards: Vec<DeploymentHashCardProduct>`.
//!     - `GrantRequestBatchEntry` holds `asset_root: CtMerkle512Root`, `deployment_id: Option<DeploymentId>`, `parameter_set_digest: Option<ParameterSetDigest>`, `authority_posture: Option<DeploymentAuthorityPosture>`, `is_priced: bool`, and `disposition: GrantRequestAssetDisposition`; `EnqueueGrantRequestBatchInput` holds `input_form`, `requester_principal: PrincipalId`, `caip2_chain_id: Caip2ChainId`, ordered `asset_entries: Vec<GrantRequestBatchEntry>` (`1..=MAX_GRANT_REQUEST_BATCH_SIZE`), and move-only `signed_intents: Vec<SignedIntentProduct>`.
//!     - `PrefetchSetMatchInput` holds `input_form`, `asset_root: CtMerkle512Root`, `deployment_id: DeploymentId`, `held_parameter_set_digest: Option<ParameterSetDigest>`, `granted_parameter_set_digest: Option<ParameterSetDigest>`, ordered `ciphertext_locators: Vec<SwarmLocatorProduct>`, ordered `sidecar_locators: Vec<SwarmLocatorProduct>`, `active_constraints: BTreeSet<PrefetchDeferralConstraint>`, and `set_match_status: SetMatchStatus`.
//!     - `EvaluateIndependenceHealthInput` holds `input_form`, `asset_roots: BTreeSet<CtMerkle512Root>` (`0..=MAX_PROJECT_INDEPENDENCE_ASSETS`), and `probe_components: BTreeSet<HealthProbeComponent>` (non-empty, inherently bounded by `HealthProbeComponent::ALL.len()`).
//!     - `ResolutionStageFreshInput` exposes `const fn operation_kind(&self) -> ResolutionStageOperationKind`, `const fn input_form(&self) -> ResolutionStageInputForm`, and consuming `into_unconsumed_single_use_inputs(self) -> ResolutionStageUnconsumedSingleUseInputs`.
//!   - `ResolutionStageResumeInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `operation_kind`, `input_form`, `expected_fencing_token: FencingToken`, `recorded_settlement: Option<ObservedSettlementOutcome>`), move-only `ResolutionStageInvocationEnvelope` (`Fresh(Box<ResolutionStageFreshInput>)`, `ResumeByKey(ResolutionStageResumeInput)`), `ResolutionStagePortParams` (`plan_parameters`, `accepted_input_form`, `expected_output_form`), `ResolutionStageCallParams` (`member_id: ResolutionStageIdentifier`, `port_params: ResolutionStagePortParams`), and move-only `ResolutionStagePayload` (`execution_context`, `envelope`).
//!   - Validated boundary outputs (`Clone`, `Debug`, `PartialEq`, `Eq`, with private invariant fields constructed via `try_new` returning their named `*TryNewReturn` alias):
//!     - `ResolvedPackageOutput` (`ResolvedPackageOutputConstructorParams` -> `ResolvedPackageOutputTryNewReturn`): holds `output_form`, `asset_root: CtMerkle512Root`, `chosen_stage: ResolutionSourceStage`, `path_reason: ResolutionPathReason`, `served_without_blocking_background: bool`, `decryption_authorized: bool`, `marked_deployment_dead: Option<DeploymentId>`, `background_grant_request_queued: bool`, and `background_prefetch_queued: bool`; enforces cache-only isolation on `ResolvedPackageCacheOnly` (`SI-20`), `decryption_authorized == false` on `LocalPlaintextCas` (`PR-06`), `decryption_authorized == true` on ciphertext stages (`PR-07`), and `served_without_blocking_background == true` on `IngestSource` (`PR-08`).
//!     - `SynthesizedOutagePackumentOutput` (`SynthesizedOutagePackumentOutputConstructorParams` -> `SynthesizedOutagePackumentOutputTryNewReturn`): holds `output_form`, ordered `resolved_roots: Vec<CtMerkle512Root>`, `evidence_kind: OutageAliasEvidenceKind`, `dist_tags_best_effort: bool` (required `true` per `PR-09`), and ordered `competing_roots: Vec<CtMerkle512Root>` (`<= MAX_COMPETING_ROOTS_REPORTED`, non-empty solely when `evidence_kind == OutageAliasEvidenceKind::CompetingRootsNoClientEvidence`).
//!     - `EnqueuedGrantRequestBatchOutput` (`EnqueuedGrantRequestBatchOutputConstructorParams` -> `EnqueuedGrantRequestBatchOutputTryNewReturn`): holds `output_form`, `requester_principal: PrincipalId`, `request_state: DurableGrantRequestState`, `submitted_asset_roots: BTreeSet<CtMerkle512Root>` (`<= MAX_GRANT_REQUEST_BATCH_SIZE`), `withdrawn_asset_roots: BTreeSet<CtMerkle512Root>`, `priced_notice_asset_roots: BTreeSet<CtMerkle512Root>`, `explicit_publisher_routed_roots: BTreeSet<CtMerkle512Root>`, and `commit_receipts: Vec<SingleUseCommitReceipt>`; enforces `output_form.operation_kind() == ResolutionStageOperationKind::EnqueueGrantRequestBatch` and `submitted_asset_roots.len() <= usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)` (`PR-10`, `LC-12`).
//!     - `PrefetchedSetMatchOutput` (`PrefetchedSetMatchOutputConstructorParams` -> `PrefetchedSetMatchOutputTryNewReturn`): holds `output_form`, `asset_root: CtMerkle512Root`, `deployment_id: DeploymentId`, `held_parameter_set_digest: ParameterSetDigest`, `set_match_status: SetMatchStatus`, `pinned_and_seeding: bool`, and `deferred_by: BTreeSet<PrefetchDeferralConstraint>`; enforces `output_form.operation_kind() == ResolutionStageOperationKind::PrefetchSetMatch` (`PR-11`).
//!     - `AssetIndependenceReport` (`AssetIndependenceReportConstructorParams` -> `AssetIndependenceReportTryNewReturn`; `PR-12`): holds `asset_root: CtMerkle512Root`, `plaintext_held: bool`, `ciphertext_and_sidecar_held: bool`, `credential_held: bool`, `set_matched: bool`, `state: AssetIndependenceState`, and `pending_reasons: BTreeSet<IndependencePendingReason>`; enforces that `Independent` holds all four flags with empty `pending_reasons`, `Pending` omits at least one flag with non-empty `pending_reasons`, and `CacheOnlyNotApplicable` carries empty `pending_reasons`.
//!     - `EvaluatedIndependenceHealthOutput` (`EvaluatedIndependenceHealthOutputConstructorParams` -> `EvaluatedIndependenceHealthOutputTryNewReturn`; `PR-12`, `SI-13`): holds `output_form`, `operating_mode`, ordered `asset_reports: Vec<AssetIndependenceReport>` (`<= MAX_PROJECT_INDEPENDENCE_ASSETS`), `project_independent: bool` (required to equal `operating_mode == ResolutionOperatingMode::DefaultHedged && !asset_reports.is_empty() && asset_reports.iter().all(|r| r.state() == AssetIndependenceState::Independent)`), `component_probes: BTreeMap<HealthProbeComponent, ActiveHealthProbeStatus>` (non-empty, inherently bounded by `HealthProbeComponent::ALL.len()`), and `overall_ready: bool` (required to equal every mode-required probed component reporting `ActiveHealthProbeStatus::ReadyActiveProbePassed`, refusing passive readiness without active probe success).
//!     - Closed output sum `ResolutionStageOutput` (`ResolvedPackage`, `SynthesizedOutagePackument`, `EnqueuedGrantRequestBatch`, `PrefetchedSetMatch`, `EvaluatedIndependenceHealth`) exposing `const fn operation_kind(&self) -> ResolutionStageOperationKind` and `const fn output_form(&self) -> ResolutionStageOutputForm`.
//! - Uniquely owned secret-free typed error `ResolutionStageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, distinct from `ResolutionStageError` in `error` and composition refusals in `acceptance`):
//!   - Boundary identifier and mode-consent variants: `UnknownIdentifierName { domain: ResolutionStageDeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: ResolutionStageDeclarationDomain, wire_code: u8 }`, `CacheOnlyConsentViolation`, and `FirstRunDoublingDisclosureRequired`.
//!   - Hedge, grant-batch, prefetch, and active-probe policy variants: `HedgeDelayOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `GrantWaitBudgetOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `InvalidResolutionSourceSequence { operating_mode: ResolutionOperatingMode }`, `BlockingUpstreamServeForbidden`, `GrantRequestBatchSizeOutOfBounds { actual_size: u16, min_size: u16, max_size: u16 }`, `BaseZeroPriceGuardRequired`, `MandatoryGrantExclusionPolicyDisabled`, `PrefetchConcurrencyOutOfBounds { actual_concurrency: u16, min_concurrency: u16, max_concurrency: u16 }`, `MandatoryPrefetchSafetyPolicyDisabled`, `HealthProbeDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `EmptyHealthProbeComponents`, and `CacheOnlyDisallowsRemoteHealthComponent { component: HealthProbeComponent }`.
//!   - Plan-parameter, member-declaration, and execution-context variants: `OperationDisallowedInOperatingMode { operating_mode: ResolutionOperatingMode, operation_kind: ResolutionStageOperationKind }`, `OperatingModePolicyPresenceMismatch { operating_mode: ResolutionOperatingMode }`, `OutagePackumentVersionLimitOutOfBounds { actual_limit: u16, max_limit: u16 }`, `EmptyMemberDeclarationSet { domain: ResolutionStageDeclarationDomain }`, `CompensableFinalityRequiredForPostEffectRefusal`, and `MissingFencingTokenForReconcilableOperation { operation_kind: ResolutionStageOperationKind }`.
//!   - Validated stage-output invariant variants: `OutputFormOperationMismatch { expected_operation: ResolutionStageOperationKind, actual_operation: ResolutionStageOperationKind }`, `CacheOnlyOutputViolation`, `PlaintextCasHitCannotRequireDecryption`, `CiphertextServeRequiresDecryptionAuthorization { stage: ResolutionSourceStage }`, `DistTagsMustBeBestEffortOnOutage`, `CompetingRootsCountExceedsMaximum { actual_count: usize, max_count: usize }`, `CompetingRootsEvidenceMismatch { evidence_kind: OutageAliasEvidenceKind }`, `SubmittedGrantBatchCountExceedsMaximum { actual_count: usize, max_count: usize }`, `AssetIndependenceStateMismatch { state: AssetIndependenceState }`, `ProjectAssetCountExceedsMaximum { actual_count: usize, max_count: usize }`, `ProjectIndependenceFlagMismatch { expected_independent: bool, actual_independent: bool }`, and `ActiveHealthReadinessFlagMismatch { expected_ready: bool, actual_ready: bool }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for every owned struct, constructor-params struct, validated policy/declaration/context/output struct, input struct, `ResolutionStageUnconsumedSingleUseInputs` (and its params/parts structs), `ResolutionStagePortParams`, `ResolutionStageCallParams`, and `ResolutionStagePayload` (reusing upstream `protocol-products` and `boundary-wrappers` builders rather than re-authoring foreign builders, with zero enum builders on closed sets).
//!
//! Branches (canonical `Ord`, `ALL`, and `wire_code` ordering across all owned closed-set identifiers and form descriptors):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier (`ResolutionStageDeclarationDomain`, `ResolutionStageIdentifier`, `ResolutionOperatingMode`, `ResolutionStageOperationKind`, `ResolutionSourceStage`, `ResolutionPathReason`, `ResolutionStageFinalityMode`, `ResolutionCrashRepetitionPolicy`, `ResolutionInnerFamilySlot`, `ResolutionCrossSlotRelation`, `GrantRequestAssetDisposition`, `DurableGrantRequestState`, `PrefetchDeferralConstraint`, `SetMatchStatus`, `AssetIndependenceState`, `IndependencePendingReason`, `OutageAliasEvidenceKind`, `HealthProbeComponent`, `ActiveHealthProbeStatus`, and `ResolutionStageInputSlot`) is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized `ResolutionStageInputForm` and `ResolutionStageOutputForm` values are compared across variants and fields.
//!   Decision: derived `Ord` ranks every parameterless closed identifier in strictly ascending `ALL` and nonzero `wire_code` (`1_u8..=N_u8`) order and orders parameterized form descriptors deterministically by variant then fields.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic form-descriptor ordering.
//!
//! Branches (`name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across all owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"hedged_resolution"` on `ResolutionStageIdentifier::HedgedResolution`) and distinct nonzero `u8` wire code (`0_u8` reserved against zero-initialized memory).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan over `ALL` locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals a declared nonzero `u8` code in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or outside the target identifier's declared wire codes.
//!   Decision: boundary wire-code admission fails closed on unrecognized code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ResolutionOperatingMode::permits_chain_relayer_or_swarm_traffic`, `creates_chain_identity_or_requests`, `canonical_source_sequence`):
//! - `BRANCH-MODE-DEFAULT-HEDGED-PROJECTIONS`: Condition: `self` equals `ResolutionOperatingMode::DefaultHedged`.
//!   Decision: exhaustive `match` admits chain, relayer, and swarm traffic, identity/request creation, and the strict five-stage `PR-03` source slice `[LocalPlaintextCas, LocalCiphertextHeldCredential, SwarmCiphertextHeldCredential, IngestSource, SwarmCiphertextBoundedWaitGrant]`.
//!   Dependency: none.
//!   Outcome: returns `true`, `true`, and the five-element `PR-03` source slice.
//! - `BRANCH-MODE-CACHE-ONLY-PROJECTIONS`: Condition: `self` equals `ResolutionOperatingMode::CacheOnly` (`SI-20` `PCN-CACHE-ONLY-MODE`).
//!   Decision: exhaustive `match` refuses chain, relayer, and swarm traffic and identity/request creation, restricting source resolution to `[LocalPlaintextCas, IngestSource]`.
//!   Dependency: none.
//!   Outcome: returns `false`, `false`, and the two-element cache-only source slice.
//!
//! Branches (`ResolutionStageOperationKind::is_admitted_in_mode`, `performs_irreversible_effect`, `requires_reconciliation_on_lease_lapse`):
//! - `BRANCH-OPERATION-MODE-ADMISSION`: Condition: `(self, mode)` is evaluated for mode admission.
//!   Decision: exhaustive `match` admits `ResolvePackage` and `EvaluateIndependenceHealth` in both `DefaultHedged` and `CacheOnly`, admits `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, and `PrefetchSetMatch` solely in `DefaultHedged`, and refuses those three in `CacheOnly` (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `true` for admitted `(operation, mode)` pairs and `false` for mode-disallowed pairs.
//! - `BRANCH-OPERATION-EFFECT-AND-RECONCILIATION-CLASSIFICATION`: Condition: any closed `ResolutionStageOperationKind` variant is queried for irreversible effect and lease-lapse reconciliation requirements.
//!   Decision: exhaustive `match` marks `ResolvePackage`, `EnqueueGrantRequestBatch`, and `PrefetchSetMatch` as irreversible (`true`) and read-only `SynthesizeOutagePackument` and `EvaluateIndependenceHealth` as non-irreversible (`false`), while marking `EnqueueGrantRequestBatch` and `PrefetchSetMatch` alone as requiring lease-lapse reconciliation (`true`).
//!   Dependency: none.
//!   Outcome: returns the exact `bool` classification for each operation.
//!
//! Branches (`ResolutionSourceStage::is_admitted_in_mode`, `requires_decryption_authorization`, `requires_remote_network_or_chain`, `requires_ingest_unavailable`):
//! - `BRANCH-SOURCE-STAGE-MODE-AND-GATE-PROJECTIONS`: Condition: any closed `ResolutionSourceStage` variant is queried for mode admission, decryption-authorization gating (`PR-06`, `PR-07`, `PR-08`), remote network/chain independence (`PR-06`), or ingest-unavailability precondition (`PR-03`).
//!   Decision: exhaustive `match` admits `LocalPlaintextCas` and `IngestSource` in `CacheOnly` and all five in `DefaultHedged`; requires decryption authorization on the three ciphertext stages alone; marks `LocalPlaintextCas` alone as requiring zero remote network or chain access; and marks `SwarmCiphertextBoundedWaitGrant` alone as requiring `IngestSource` unavailable.
//!   Dependency: none.
//!   Outcome: returns the exact `bool` for each projection.
//!
//! Branches (`ResolutionStageFinalityMode::requires_finalizer_and_compensation_wiring`, `ResolutionInnerFamilySlot::is_admitted_in_mode`, `GrantRequestAssetDisposition::emits_chain_grant_request`, `DurableGrantRequestState::confers_authorization_without_entitlement_view`, `SetMatchStatus::satisfies_set_match`, `OutageAliasEvidenceKind::resolves_unambiguously`, `HealthProbeComponent::is_admitted_in_mode`, `ActiveHealthProbeStatus::is_ready`):
//! - `BRANCH-POLICY-IDENTIFIER-PROJECTIONS`: Condition: any closed variant of these policy/status identifiers is queried through its projection method.
//!   Decision: exhaustive `match` maps `Compensable` to `true` (`Resumable` to `false`); admits `Cas`, `Ingest`, `Storage`, and `Clock` alone in `CacheOnly` (`ResolutionInnerFamilySlot`); emits a chain grant request solely on `EligibleBatchedFree` (`PR-10`); maps every `DurableGrantRequestState` variant including `Open` to `false` so an open request never authorizes decryption alone (`LC-12`); marks `MatchedHeldDeployment` and `RefetchedMatchingDeployment` alone as satisfying `SET_MATCH` (`PR-11`); resolves unambiguously on client-evidence variants while refusing `CompetingRootsNoClientEvidence` (`PR-09`); admits `PlaintextCas` and `IngestEndpoint` alone in `CacheOnly` (`HealthProbeComponent`); and marks `ReadyActiveProbePassed` alone as ready (`SI-13`).
//!   Dependency: none.
//!   Outcome: returns the exact `bool` policy projection.
//!
//! Branches (`ResolutionStageInputForm` and `ResolutionStageOutputForm` projections `operation_kind`, `input_slot`/`inherited_input_slot`, `required_operating_mode`, and `declared_finality_mode`):
//! - `BRANCH-FORM-DESCRIPTOR-PROJECTIONS`: Condition: any closed `ResolutionStageInputForm` or `ResolutionStageOutputForm` variant is inspected for its operation, input/inherited slot, required operating mode, or declared finality mode.
//!   Decision: exhaustive `match` maps each form descriptor variant to its owning `ResolutionStageOperationKind`, `ResolutionStageInputSlot`, `ResolutionOperatingMode`, and `Option<ResolutionStageFinalityMode>` (`Some(finality_mode)` on `EnqueueGrantRequestBatch`/`EnqueuedGrantRequestBatch` and `PrefetchSetMatch`/`PrefetchedSetMatch`, `None` on non-reconciled forms).
//!   Dependency: none.
//!   Outcome: returns the exact projected closed identifier or optional finality mode without reading runtime payload values.
//!
//! Branches (`ResolutionConsentState::try_new`):
//! - `BRANCH-CONSENT-CACHE-ONLY-REFUSED`: Condition: `params.operating_mode == ResolutionOperatingMode::CacheOnly` and either `params.automatic_grant_requests_consented` or `params.ciphertext_prefetch_consented` is `true`.
//!   Decision: enforces `SI-20` cache-only prohibition against automatic grant requests and ciphertext prefetch.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::CacheOnlyConsentViolation)`.
//! - `BRANCH-CONSENT-DISCLOSURE-REQUIRED`: Condition: `params.operating_mode == ResolutionOperatingMode::DefaultHedged`, either consent item is `true`, and `params.first_run_doubling_disclosed` is `false`.
//!   Decision: enforces mandatory `SI-20` first-run ~2x disk and bandwidth doubling disclosure before admitting default-mode grant requests or prefetch.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::FirstRunDoublingDisclosureRequired)`.
//! - `BRANCH-CONSENT-VALID`: Condition: consent flags satisfy `operating_mode` and disclosure requirements.
//!   Decision: admits the validated `ResolutionConsentState`.
//!   Dependency: none.
//!   Outcome: returns `Ok(ResolutionConsentState)`.
//!
//! Branches (`ResolutionHedgeDeadlinePolicy::try_new`):
//! - `BRANCH-HEDGE-DELAY-OUT-OF-BOUNDS`: Condition: `params.hedge_delay_millis < MIN_HEDGE_DELAY_MILLIS` or `params.hedge_delay_millis > MAX_HEDGE_DELAY_MILLIS`.
//!   Decision: rejects zero or unbounded per-source hedge delay (`PR-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::HedgeDelayOutOfBounds { actual_millis, min_millis: MIN_HEDGE_DELAY_MILLIS, max_millis: MAX_HEDGE_DELAY_MILLIS })`.
//! - `BRANCH-GRANT-WAIT-BUDGET-OUT-OF-BOUNDS`: Condition: `params.bounded_grant_wait_millis < MIN_GRANT_WAIT_BUDGET_MILLIS` or `params.bounded_grant_wait_millis > MAX_GRANT_WAIT_BUDGET_MILLIS`.
//!   Decision: rejects zero or unbounded ingest-unavailable grant-wait budget (`PR-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::GrantWaitBudgetOutOfBounds { actual_millis, min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS, max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS })`.
//! - `BRANCH-HEDGE-INVALID-SOURCE-SEQUENCE`: Condition: `params.source_sequence.as_slice() != params.operating_mode.canonical_source_sequence()`.
//!   Decision: rejects skipped, duplicated, reordered, or mode-violating resolution source sequences (`PR-03`, `SI-20`).
//!   Dependency: `ResolutionOperatingMode::canonical_source_sequence`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::InvalidResolutionSourceSequence { operating_mode: params.operating_mode })`.
//! - `BRANCH-HEDGE-BLOCKING-UPSTREAM-FORBIDDEN`: Condition: `params.non_blocking_upstream_serve == false`.
//!   Decision: enforces `PR-08` non-blocking upstream serve ahead of asynchronous bootstrap, request registration, prefetch, and grant pickup.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::BlockingUpstreamServeForbidden)`.
//! - `BRANCH-HEDGE-POLICY-VALID`: Condition: hedge delay, grant-wait budget, canonical source sequence, and non-blocking upstream flag all satisfy bounds.
//!   Decision: admits the validated `ResolutionHedgeDeadlinePolicy`.
//!   Dependency: `ResolutionOperatingMode::canonical_source_sequence`.
//!   Outcome: returns `Ok(ResolutionHedgeDeadlinePolicy)`.
//!
//! Branches (`ResolutionGrantRequestBatchPolicy::try_new`):
//! - `BRANCH-GRANT-BATCH-SIZE-OUT-OF-BOUNDS`: Condition: `params.max_batch_size < MIN_GRANT_REQUEST_BATCH_SIZE` or `params.max_batch_size > MAX_GRANT_REQUEST_BATCH_SIZE`.
//!   Decision: rejects empty or oversized grant-request batches (`PR-10`, `LC-12`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds { actual_size, min_size: MIN_GRANT_REQUEST_BATCH_SIZE, max_size: MAX_GRANT_REQUEST_BATCH_SIZE })`.
//! - `BRANCH-GRANT-BATCH-BASE-ZERO-PRICE-REQUIRED`: Condition: `params.caip2_namespace == Caip2ChainNamespace::Eip155` and `params.require_zero_price_on_base == false`.
//!   Decision: enforces the `$0.00` public-plaintext `Base` guard on `eip155` networks.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::BaseZeroPriceGuardRequired)`.
//! - `BRANCH-GRANT-BATCH-EXCLUSIONS-REQUIRED`: Condition: any of `params.skip_held_absent_and_dead_roots`, `params.priced_assets_notice_only`, or `params.require_key_and_pop_registration_ahead` is `false`.
//!   Decision: enforces `PR-10` mandatory exclusion of held, absent, and `DEPLOYMENT_DEAD` assets, notice-only handling of priced assets, and queueing behind identity key and envelope-key PoP registration.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::MandatoryGrantExclusionPolicyDisabled)`.
//! - `BRANCH-GRANT-BATCH-POLICY-VALID`: Condition: batch size, `Base` zero-price guard, and all mandatory `PR-10` exclusion flags hold.
//!   Decision: admits the validated `ResolutionGrantRequestBatchPolicy`.
//!   Dependency: none.
//!   Outcome: returns `Ok(ResolutionGrantRequestBatchPolicy)`.
//!
//! Branches (`ResolutionPrefetchPolicy::try_new`):
//! - `BRANCH-PREFETCH-CONCURRENCY-OUT-OF-BOUNDS`: Condition: `params.max_concurrency < MIN_PREFETCH_CONCURRENCY` or `params.max_concurrency > MAX_PREFETCH_CONCURRENCY`.
//!   Decision: rejects zero or unbounded background prefetch concurrency (`PR-11`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::PrefetchConcurrencyOutOfBounds { actual_concurrency, min_concurrency: MIN_PREFETCH_CONCURRENCY, max_concurrency: MAX_PREFETCH_CONCURRENCY })`.
//! - `BRANCH-PREFETCH-SAFETY-REQUIRED`: Condition: any of `params.respect_bandwidth_limit`, `params.enforce_ciphertext_store_quota`, `params.pin_and_seed_until_grant_lands`, or `params.refetch_on_set_mismatch` is `false`.
//!   Decision: enforces mandatory `PR-11` bandwidth/quota respect, pinning/blind-seeding until grant settlement, and `SET_MATCH` refetch when the held deployment lacks the granted parameter set.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::MandatoryPrefetchSafetyPolicyDisabled)`.
//! - `BRANCH-PREFETCH-POLICY-VALID`: Condition: concurrency lies within bounds and all mandatory `PR-11` safety flags hold.
//!   Decision: admits the validated `ResolutionPrefetchPolicy`.
//!   Dependency: none.
//!   Outcome: returns `Ok(ResolutionPrefetchPolicy)`.
//!
//! Branches (`ResolutionHealthProbePolicy::try_new`):
//! - `BRANCH-HEALTH-PROBE-DEADLINE-OUT-OF-BOUNDS`: Condition: `params.probe_deadline_millis < MIN_HEALTH_PROBE_DEADLINE_MILLIS` or `params.probe_deadline_millis > MAX_HEALTH_PROBE_DEADLINE_MILLIS`.
//!   Decision: rejects zero or unbounded active health-probe deadlines (`SI-13`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::HealthProbeDeadlineOutOfBounds { actual_millis, min_millis: MIN_HEALTH_PROBE_DEADLINE_MILLIS, max_millis: MAX_HEALTH_PROBE_DEADLINE_MILLIS })`.
//! - `BRANCH-HEALTH-PROBE-COMPONENTS-EMPTY`: Condition: `params.required_components.is_empty()`.
//!   Decision: refuses readiness policies that probe zero active components (`SI-13`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::EmptyHealthProbeComponents)`.
//! - `BRANCH-HEALTH-PROBE-CACHE-ONLY-REMOTE-COMPONENT`: Condition: `params.operating_mode == ResolutionOperatingMode::CacheOnly` and any component in `params.required_components` fails `component.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)`.
//!   Decision: refuses chain, swarm, seed-host, custody, or idempotency-store probes in `PCN-CACHE-ONLY-MODE` (`SI-20`).
//!   Dependency: `HealthProbeComponent::is_admitted_in_mode`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::CacheOnlyDisallowsRemoteHealthComponent { component })`.
//! - `BRANCH-HEALTH-PROBE-POLICY-VALID`: Condition: deadline and component set satisfy bounds and operating-mode isolation.
//!   Decision: admits the validated `ResolutionHealthProbePolicy`.
//!   Dependency: `HealthProbeComponent::is_admitted_in_mode`.
//!   Outcome: returns `Ok(ResolutionHealthProbePolicy)`.
//!
//! Branches (`ResolutionStagePlanParameters::try_new`):
//! - `BRANCH-PLAN-PARAMS-OPERATION-DISALLOWED-IN-MODE`: Condition: `!params.operation_kind.is_admitted_in_mode(params.operating_mode)`.
//!   Decision: refuses `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, or `PrefetchSetMatch` in `CacheOnly` (`SI-20`).
//!   Dependency: `ResolutionStageOperationKind::is_admitted_in_mode`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OperationDisallowedInOperatingMode { operating_mode: params.operating_mode, operation_kind: params.operation_kind })`.
//! - `BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH`: Condition: any sub-policy (`consent_state`, `hedge_policy`, `health_probe_policy`) disagrees with `params.operating_mode`, or `CacheOnly` carries `Some` in `grant_batch_policy`/`prefetch_policy`, or `DefaultHedged` omits `grant_batch_policy`, `prefetch_policy`, or `admitted_release_set_form`.
//!   Decision: enforces strict operating-mode consistency and `SI-20` zero-request/zero-prefetch isolation.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch { operating_mode: params.operating_mode })`.
//! - `BRANCH-PLAN-PARAMS-OUTAGE-LIMIT-OUT-OF-BOUNDS`: Condition: `params.outage_packument_max_versions == 0` or `params.outage_packument_max_versions > MAX_OUTAGE_PACKUMENT_VERSIONS`.
//!   Decision: refuses zero or unbounded outage packument expansion ceilings (`PR-09`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds { actual_limit: params.outage_packument_max_versions, max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS })`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: mode, operation, sub-policies, release-set presence, and outage version limit all agree.
//!   Decision: admits the validated `ResolutionStagePlanParameters`.
//!   Dependency: `ResolutionStageOperationKind::is_admitted_in_mode`.
//!   Outcome: returns `Ok(ResolutionStagePlanParameters)`.
//!
//! Branches (`ResolutionStageMemberDeclaration::try_new` and `ResolutionStageMemberDeclaration::for_member`):
//! - `BRANCH-DECLARATION-EMPTY-SET-REFUSED`: Condition: any required `BTreeSet` in `params` (`supported_operating_modes`, `supported_operations`, `accepted_input_forms`, `emitted_output_forms`, `required_cross_slot_relations`, `inner_family_slots`, or `supported_finality_modes`) is empty.
//!   Decision: refuses an incomplete static member declaration before fold admission.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet { domain })`.
//! - `BRANCH-DECLARATION-COMPENSABLE-REQUIRED-FOR-POST-EFFECT-REFUSAL`: Condition: `params.performs_irreversible_side_effect`, `params.can_raise_post_admission_refusal`, and `params.refusal_can_follow_own_effect` are all `true`, and `!params.supported_finality_modes.contains(&ResolutionStageFinalityMode::Compensable)`.
//!   Decision: enforces the finality invariant requiring `Compensable` finality whenever an irreversible stage can raise a refusal after its own effect.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::CompensableFinalityRequiredForPostEffectRefusal)`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID`: Condition: all declaration sets are non-empty and finality invariants hold.
//!   Decision: admits the concrete-independent `ResolutionStageMemberDeclaration`.
//!   Dependency: none.
//!   Outcome: returns `Ok(ResolutionStageMemberDeclaration)`.
//! - `BRANCH-DECLARATION-FOR-MEMBER`: Condition: `ResolutionStageMemberDeclaration::for_member(identifier)` is called with `ResolutionStageIdentifier::HedgedResolution`.
//!   Decision: exhaustive `match` constructs the canonical static member declaration for `hedged_resolution` containing `ResolutionOperatingMode::ALL`, `ResolutionStageOperationKind::ALL`, all `134` canonical `accepted_input_forms`, all `90` canonical `emitted_output_forms`, `ResolutionCrossSlotRelation::ALL`, `ResolutionInnerFamilySlot::ALL`, `ResolutionStageFinalityMode::ALL`, `performs_irreversible_side_effect: true`, `crash_repetition_policy: ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse`, `can_raise_post_admission_refusal: true`, and `refusal_can_follow_own_effect: true`.
//!   Dependency: none.
//!   Outcome: returns the canonical static `ResolutionStageMemberDeclaration`.
//!
//! Branches (`ResolutionStageExecutionContext::try_new`):
//! - `BRANCH-EXECUTION-CONTEXT-MISSING-FENCING-TOKEN`: Condition: `params.operation_kind.requires_reconciliation_on_lease_lapse()` is `true` (`EnqueueGrantRequestBatch` or `PrefetchSetMatch`) and `params.fencing_token.is_none()`.
//!   Decision: refuses lease-fenced write-path execution lacking an authoritative `FencingToken` from [`boundary_wrappers::idempotency_primitives`].
//!   Dependency: `ResolutionStageOperationKind::requires_reconciliation_on_lease_lapse`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::MissingFencingTokenForReconcilableOperation { operation_kind: params.operation_kind })`.
//! - `BRANCH-EXECUTION-CONTEXT-VALID`: Condition: `params.fencing_token` is `Some` on reconcilable operations, or either `Some`/`None` on non-reconciled operations.
//!   Decision: admits the validated `ResolutionStageExecutionContext`.
//!   Dependency: `ResolutionStageOperationKind::requires_reconciliation_on_lease_lapse`.
//!   Outcome: returns `Ok(ResolutionStageExecutionContext)`.
//!
//! Branches (`ResolutionStageUnconsumedSingleUseInputs` construction via `empty`/`from_signed_intents`/`from_parts`, inspection, extraction via `into_signed_intents`/`into_parts`, and metadata-only `Debug`/`Display`, plus `ResolutionStageFreshInput::operation_kind`, `input_form`, and `into_unconsumed_single_use_inputs`):
//! - `BRANCH-SINGLE-USE-RECOVERY-EXTRACTION-AND-DISPLAY`: Condition: `ResolutionStageFreshInput` is consumed on `ValueRefusal` or `PreEffectFailure` via `into_unconsumed_single_use_inputs`, or `ResolutionStageUnconsumedSingleUseInputs` is constructed via `empty`/`from_signed_intents`/`from_parts`, inspected, extracted via `into_signed_intents` or `into_parts`, or formatted via `Debug`/`Display`.
//!   Decision: exhaustive `match` moves all unconsumed `SignedIntentProduct` handles out of `EnqueueGrantRequestBatch` (returning empty `ResolutionStageUnconsumedSingleUseInputs` on operations carrying zero single-use inputs), moves intact `SignedIntentProduct` and `SingleUseWrapper` values into `ResolutionStageUnconsumedSingleUseInputsParts`, and formats counts and form descriptors alone without ever printing raw payload or signature bytes.
//!   Dependency: `std::fmt::Formatter::debug_struct` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns owned `ResolutionStageUnconsumedSingleUseInputs` or `ResolutionStageUnconsumedSingleUseInputsParts`, moves intact `SignedIntentProduct`/`SingleUseWrapper` values back to the caller, or writes secret-free metadata-only diagnostic text.
//!
//! Branches (`ResolvedPackageOutput::try_new`):
//! - `BRANCH-RESOLVED-OUTPUT-FORM-MISMATCH`: Condition: `params.output_form.operation_kind() != ResolutionStageOperationKind::ResolvePackage`.
//!   Decision: refuses mismatched output form descriptor on `ResolvedPackageOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OutputFormOperationMismatch { expected_operation: ResolutionStageOperationKind::ResolvePackage, actual_operation })`.
//! - `BRANCH-RESOLVED-OUTPUT-CACHE-ONLY-VIOLATION`: Condition: `params.output_form` is `ResolutionStageOutputForm::ResolvedPackageCacheOnly { .. }` and any of `!params.chosen_stage.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)`, `params.background_grant_request_queued`, `params.background_prefetch_queued`, or `params.marked_deployment_dead.is_some()` holds.
//!   Decision: enforces `SI-20` cache-only isolation prohibiting ciphertext/swarm stages, background grant requests, background prefetch, and chain dead-deployment marks on cache-only outputs.
//!   Dependency: `ResolutionSourceStage::is_admitted_in_mode`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::CacheOnlyOutputViolation)`.
//! - `BRANCH-RESOLVED-OUTPUT-CAS-HIT-NO-DECRYPTION`: Condition: `params.chosen_stage == ResolutionSourceStage::LocalPlaintextCas` and `params.decryption_authorized == true`.
//!   Decision: enforces `PR-06` isolation prohibiting decryption-authorization gating on plaintext CAS hits.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::PlaintextCasHitCannotRequireDecryption)`.
//! - `BRANCH-RESOLVED-OUTPUT-CIPHERTEXT-REQUIRES-AUTH`: Condition: `params.chosen_stage.requires_decryption_authorization()` is `true` and `params.decryption_authorized == false`.
//!   Decision: enforces `PR-07` refusing unauthenticated ciphertext-to-plaintext commit or serve.
//!   Dependency: `ResolutionSourceStage::requires_decryption_authorization`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::CiphertextServeRequiresDecryptionAuthorization { stage: params.chosen_stage })`.
//! - `BRANCH-RESOLVED-OUTPUT-INGEST-NON-BLOCKING`: Condition: `params.chosen_stage == ResolutionSourceStage::IngestSource` and `params.served_without_blocking_background == false`.
//!   Decision: enforces `PR-08` requiring verified upstream bytes to commit and serve without waiting for background bootstrap, grant request, prefetch, or pickup.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::BlockingUpstreamServeForbidden)`.
//! - `BRANCH-RESOLVED-OUTPUT-VALID`: Condition: output form, cache-only isolation, chosen stage, decryption-authorization gate, and non-blocking upstream flag all satisfy `PR-03`, `PR-06`, `PR-07`, `PR-08`, and `SI-20`.
//!   Decision: admits the validated `ResolvedPackageOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`, `ResolutionSourceStage::is_admitted_in_mode`, and `ResolutionSourceStage::requires_decryption_authorization`.
//!   Outcome: returns `Ok(ResolvedPackageOutput)`.
//!
//! Branches (`SynthesizedOutagePackumentOutput::try_new`):
//! - `BRANCH-OUTAGE-OUTPUT-FORM-MISMATCH`: Condition: `params.output_form.operation_kind() != ResolutionStageOperationKind::SynthesizeOutagePackument`.
//!   Decision: refuses mismatched output form descriptor on `SynthesizedOutagePackumentOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OutputFormOperationMismatch { expected_operation: ResolutionStageOperationKind::SynthesizeOutagePackument, actual_operation })`.
//! - `BRANCH-OUTAGE-OUTPUT-DIST-TAGS-BEST-EFFORT-REQUIRED`: Condition: `params.dist_tags_best_effort == false`.
//!   Decision: enforces `PR-09` requiring mutable `dist-tags` to be marked best effort during zero-metadata-store outage synthesis.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::DistTagsMustBeBestEffortOnOutage)`.
//! - `BRANCH-OUTAGE-OUTPUT-COMPETING-ROOTS-BOUNDS-OR-EVIDENCE-MISMATCH`: Condition: `params.competing_roots.len() > usize::from(MAX_COMPETING_ROOTS_REPORTED)`, or `params.evidence_kind.resolves_unambiguously()` disagrees with `params.competing_roots.is_empty()`.
//!   Decision: enforces bounded competing-root reporting and fail-closed alignment with `OutageAliasEvidenceKind` (`PR-09`).
//!   Dependency: `OutageAliasEvidenceKind::resolves_unambiguously`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::CompetingRootsCountExceedsMaximum { actual_count, max_count: usize::from(MAX_COMPETING_ROOTS_REPORTED) })` or `Err(ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch { evidence_kind: params.evidence_kind })`.
//! - `BRANCH-OUTAGE-OUTPUT-VALID`: Condition: output form, best-effort `dist-tags` flag, and competing-root/evidence alignment all hold.
//!   Decision: admits the validated `SynthesizedOutagePackumentOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind` and `OutageAliasEvidenceKind::resolves_unambiguously`.
//!   Outcome: returns `Ok(SynthesizedOutagePackumentOutput)`.
//!
//! Branches (`EnqueuedGrantRequestBatchOutput::try_new` and `PrefetchedSetMatchOutput::try_new`):
//! - `BRANCH-GRANT-BATCH-OUTPUT-FORM-MISMATCH`: Condition: `params.output_form.operation_kind() != ResolutionStageOperationKind::EnqueueGrantRequestBatch`.
//!   Decision: refuses mismatched output form descriptor on `EnqueuedGrantRequestBatchOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OutputFormOperationMismatch { expected_operation: ResolutionStageOperationKind::EnqueueGrantRequestBatch, actual_operation })`.
//! - `BRANCH-GRANT-BATCH-OUTPUT-EXCEEDS-MAX-BATCH`: Condition: `params.submitted_asset_roots.len() > usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)`.
//!   Decision: refuses oversized submitted grant-request batches exceeding `MAX_GRANT_REQUEST_BATCH_SIZE` (`PR-10`, `LC-12`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::SubmittedGrantBatchCountExceedsMaximum { actual_count, max_count: usize::from(MAX_GRANT_REQUEST_BATCH_SIZE) })`.
//! - `BRANCH-GRANT-BATCH-OUTPUT-VALID`: Condition: output form belongs to `EnqueueGrantRequestBatch` and submitted asset count stays within `MAX_GRANT_REQUEST_BATCH_SIZE`.
//!   Decision: admits the validated `EnqueuedGrantRequestBatchOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`.
//!   Outcome: returns `Ok(EnqueuedGrantRequestBatchOutput)`.
//! - `BRANCH-PREFETCH-OUTPUT-FORM-MISMATCH`: Condition: `params.output_form.operation_kind() != ResolutionStageOperationKind::PrefetchSetMatch`.
//!   Decision: refuses mismatched output form descriptor on `PrefetchedSetMatchOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OutputFormOperationMismatch { expected_operation: ResolutionStageOperationKind::PrefetchSetMatch, actual_operation })`.
//! - `BRANCH-PREFETCH-OUTPUT-VALID`: Condition: output form belongs to `PrefetchSetMatch`.
//!   Decision: admits the validated `PrefetchedSetMatchOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`.
//!   Outcome: returns `Ok(PrefetchedSetMatchOutput)`.
//!
//! Branches (`AssetIndependenceReport::try_new` and `EvaluatedIndependenceHealthOutput::try_new`):
//! - `BRANCH-ASSET-INDEPENDENCE-STATE-MISMATCH`: Condition: `state == AssetIndependenceState::Independent` while any of `(plaintext_held, ciphertext_and_sidecar_held, credential_held, set_matched)` is `false` or `!pending_reasons.is_empty()`; or `state == AssetIndependenceState::Pending` while all four flags are `true` or `pending_reasons.is_empty()`; or `state == AssetIndependenceState::CacheOnlyNotApplicable` while `!pending_reasons.is_empty()`.
//!   Decision: enforces `PR-12` exact correspondence between held artifacts, `SET_MATCH` status, and typed pending reasons.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::AssetIndependenceStateMismatch { state: params.state })`.
//! - `BRANCH-ASSET-INDEPENDENCE-VALID`: Condition: held flags, `state`, and `pending_reasons` satisfy `PR-12` invariants.
//!   Decision: admits the validated `AssetIndependenceReport`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AssetIndependenceReport)`.
//! - `BRANCH-HEALTH-OUTPUT-FORM-OR-COUNT-VIOLATION`: Condition: `params.output_form.operation_kind() != ResolutionStageOperationKind::EvaluateIndependenceHealth`, `params.asset_reports.len() > usize::from(MAX_PROJECT_INDEPENDENCE_ASSETS)`, or `params.component_probes.is_empty()`.
//!   Decision: refuses mismatched form descriptor, oversized lockfile report, or empty active probe table (`PR-12`, `SI-13`).
//!   Dependency: `ResolutionStageOutputForm::operation_kind`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::OutputFormOperationMismatch { expected_operation: ResolutionStageOperationKind::EvaluateIndependenceHealth, actual_operation })`, `Err(ResolutionStageDeclarationError::ProjectAssetCountExceedsMaximum { actual_count, max_count: usize::from(MAX_PROJECT_INDEPENDENCE_ASSETS) })`, or `Err(ResolutionStageDeclarationError::EmptyHealthProbeComponents)`.
//! - `BRANCH-HEALTH-OUTPUT-PROJECT-INDEPENDENCE-MISMATCH`: Condition: `params.project_independent` differs from `params.operating_mode == ResolutionOperatingMode::DefaultHedged && !params.asset_reports.is_empty() && params.asset_reports.iter().all(|r| r.state() == AssetIndependenceState::Independent)`.
//!   Decision: enforces `PR-12` per-project independence as every lockfile asset being independent.
//!   Dependency: `AssetIndependenceReport::state`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::ProjectIndependenceFlagMismatch { expected_independent, actual_independent: params.project_independent })`.
//! - `BRANCH-HEALTH-OUTPUT-READINESS-MISMATCH`: Condition: `params.overall_ready` differs from every mode-admitted probed component reporting `ActiveHealthProbeStatus::ReadyActiveProbePassed` (with at least one mode-admitted component actively probed).
//!   Decision: enforces `SI-13` active end-to-end readiness probe semantics refusing passive or bypassed readiness.
//!   Dependency: `HealthProbeComponent::is_admitted_in_mode` and `ActiveHealthProbeStatus::is_ready`.
//!   Outcome: returns `Err(ResolutionStageDeclarationError::ActiveHealthReadinessFlagMismatch { expected_ready, actual_ready: params.overall_ready })`.
//! - `BRANCH-HEALTH-OUTPUT-VALID`: Condition: output form, bounds, per-project independence, and active end-to-end readiness all agree.
//!   Decision: admits the validated `EvaluatedIndependenceHealthOutput`.
//!   Dependency: `ResolutionStageOutputForm::operation_kind`, `AssetIndependenceReport::state`, `HealthProbeComponent::is_admitted_in_mode`, and `ActiveHealthProbeStatus::is_ready`.
//!   Outcome: returns `Ok(EvaluatedIndependenceHealthOutput)`.
//!
//! Branches (`ResolutionStageOutput::operation_kind` and `output_form`, and `ResolutionStageDeclarationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-OUTPUT-PROJECTIONS-AND-ERROR-DISPLAY`: Condition: any `ResolutionStageOutput` variant is queried for `operation_kind` or `output_form`, or any `ResolutionStageDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` projects each output arm to its `ResolutionStageOperationKind` and `ResolutionStageOutputForm`, and formats each declaration error strictly from non-secret domain identifiers, bounds, and counts without reading payload or secret bytes.
//!   Dependency: identifier `name` helpers and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the exact `ResolutionStageOperationKind` / `ResolutionStageOutputForm`, or writes secret-free diagnostic text and returns `std::fmt::Result`.

mod envelopes_and_outputs;
mod error_fmt;
mod forms_and_policies;
mod identifier_projections;
mod identifiers;
mod interface;
mod interface_envelopes;
mod interface_forms_and_policies;
mod interface_outputs_and_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_envelopes;
#[cfg(any(test, feature = "test-support"))]
mod mock_inputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
mod outputs_batch_and_health;
mod plan_and_declaration;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_envelopes;
#[cfg(test)]
mod test_health_and_error;
#[cfg(test)]
mod test_outputs_and_error;
#[cfg(test)]
mod test_plan_and_declaration;
#[cfg(test)]
mod test_policies;
#[cfg(test)]
mod test_projections;

pub use self::interface::{
    ActiveHealthProbeStatus, ActiveHealthProbeStatusAdmissionReturn, AssetIndependenceState,
    AssetIndependenceStateAdmissionReturn, DurableGrantRequestState,
    DurableGrantRequestStateAdmissionReturn, GrantRequestAssetDisposition,
    GrantRequestAssetDispositionAdmissionReturn, HealthProbeComponent,
    HealthProbeComponentAdmissionReturn, IndependencePendingReason,
    IndependencePendingReasonAdmissionReturn, MAX_COMPETING_ROOTS_REPORTED,
    MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS, MAX_HEALTH_PROBE_DEADLINE_MILLIS,
    MAX_HEDGE_DELAY_MILLIS, MAX_OUTAGE_PACKUMENT_VERSIONS, MAX_PREFETCH_CONCURRENCY,
    MAX_PROJECT_INDEPENDENCE_ASSETS, MIN_GRANT_REQUEST_BATCH_SIZE, MIN_GRANT_WAIT_BUDGET_MILLIS,
    MIN_HEALTH_PROBE_DEADLINE_MILLIS, MIN_HEDGE_DELAY_MILLIS, MIN_PREFETCH_CONCURRENCY,
    OutageAliasEvidenceKind, OutageAliasEvidenceKindAdmissionReturn, PrefetchDeferralConstraint,
    PrefetchDeferralConstraintAdmissionReturn, ResolutionCrashRepetitionPolicy,
    ResolutionCrashRepetitionPolicyAdmissionReturn, ResolutionCrossSlotRelation,
    ResolutionCrossSlotRelationAdmissionReturn, ResolutionInnerFamilySlot,
    ResolutionInnerFamilySlotAdmissionReturn, ResolutionOperatingMode,
    ResolutionOperatingModeAdmissionReturn, ResolutionPathReason,
    ResolutionPathReasonAdmissionReturn, ResolutionSourceStage,
    ResolutionSourceStageAdmissionReturn, ResolutionStageDeclarationDomain,
    ResolutionStageDeclarationDomainAdmissionReturn, ResolutionStageFinalityMode,
    ResolutionStageFinalityModeAdmissionReturn, ResolutionStageIdentifier,
    ResolutionStageIdentifierAdmissionReturn, ResolutionStageInputSlot,
    ResolutionStageInputSlotAdmissionReturn, ResolutionStageOperationKind,
    ResolutionStageOperationKindAdmissionReturn, SetMatchStatus, SetMatchStatusAdmissionReturn,
};
pub use self::interface_envelopes::{
    EnqueueGrantRequestBatchInput, EvaluateIndependenceHealthInput, GrantRequestBatchEntry,
    PrefetchSetMatchInput, ResolutionStageCallParams, ResolutionStageExecutionContext,
    ResolutionStageExecutionContextConstructorParams, ResolutionStageExecutionContextTryNewReturn,
    ResolutionStageFreshInput, ResolutionStageInvocationEnvelope, ResolutionStagePayload,
    ResolutionStagePortParams, ResolutionStageResumeInput,
    ResolutionStageUnconsumedSignedIntentsParams, ResolutionStageUnconsumedSingleUseInputs,
    ResolutionStageUnconsumedSingleUseInputsParams, ResolutionStageUnconsumedSingleUseInputsParts,
    ResolvePackageInput, SynthesizeOutagePackumentInput,
};
pub use self::interface_forms_and_policies::{
    ResolutionConsentState, ResolutionConsentStateConstructorParams,
    ResolutionConsentStateTryNewReturn, ResolutionGrantRequestBatchPolicy,
    ResolutionGrantRequestBatchPolicyConstructorParams,
    ResolutionGrantRequestBatchPolicyTryNewReturn, ResolutionHealthProbePolicy,
    ResolutionHealthProbePolicyConstructorParams, ResolutionHealthProbePolicyTryNewReturn,
    ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParams,
    ResolutionHedgeDeadlinePolicyTryNewReturn, ResolutionPrefetchPolicy,
    ResolutionPrefetchPolicyConstructorParams, ResolutionPrefetchPolicyTryNewReturn,
    ResolutionStageInputForm, ResolutionStageMemberDeclaration,
    ResolutionStageMemberDeclarationConstructorParams,
    ResolutionStageMemberDeclarationTryNewReturn, ResolutionStageOutputForm,
    ResolutionStagePlanParameters, ResolutionStagePlanParametersConstructorParams,
    ResolutionStagePlanParametersTryNewReturn,
};
pub use self::interface_outputs_and_error::{
    AssetIndependenceReport, AssetIndependenceReportConstructorParams,
    AssetIndependenceReportTryNewReturn, EnqueuedGrantRequestBatchOutput,
    EnqueuedGrantRequestBatchOutputConstructorParams, EnqueuedGrantRequestBatchOutputTryNewReturn,
    EvaluatedIndependenceHealthOutput, EvaluatedIndependenceHealthOutputConstructorParams,
    EvaluatedIndependenceHealthOutputTryNewReturn, PrefetchedSetMatchOutput,
    PrefetchedSetMatchOutputConstructorParams, PrefetchedSetMatchOutputTryNewReturn,
    ResolutionStageDeclarationError, ResolutionStageOutput, ResolvedPackageOutput,
    ResolvedPackageOutputConstructorParams, ResolvedPackageOutputTryNewReturn,
    SynthesizedOutagePackumentOutput, SynthesizedOutagePackumentOutputConstructorParams,
    SynthesizedOutagePackumentOutputTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ResolutionConsentStateConstructorParamsOverrides,
    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides,
    ResolutionPrefetchPolicyConstructorParamsOverrides,
    ResolutionStageMemberDeclarationConstructorParamsOverrides,
    ResolutionStagePlanParametersConstructorParamsOverrides, build_resolution_consent_state,
    build_resolution_consent_state_constructor_params, build_resolution_grant_request_batch_policy,
    build_resolution_grant_request_batch_policy_constructor_params,
    build_resolution_health_probe_policy, build_resolution_health_probe_policy_constructor_params,
    build_resolution_hedge_deadline_policy,
    build_resolution_hedge_deadline_policy_constructor_params, build_resolution_prefetch_policy,
    build_resolution_prefetch_policy_constructor_params, build_resolution_stage_member_declaration,
    build_resolution_stage_member_declaration_constructor_params,
    build_resolution_stage_plan_parameters,
    build_resolution_stage_plan_parameters_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_envelopes::{
    ResolutionStageCallParamsOverrides, ResolutionStageExecutionContextConstructorParamsOverrides,
    ResolutionStagePayloadOverrides, ResolutionStagePortParamsOverrides,
    ResolutionStageResumeInputOverrides, ResolutionStageUnconsumedSignedIntentsParamsOverrides,
    ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    ResolutionStageUnconsumedSingleUseInputsPartsOverrides, build_resolution_stage_call_params,
    build_resolution_stage_execution_context,
    build_resolution_stage_execution_context_constructor_params, build_resolution_stage_payload,
    build_resolution_stage_port_params, build_resolution_stage_resume_input,
    build_resolution_stage_unconsumed_signed_intents_params,
    build_resolution_stage_unconsumed_single_use_inputs,
    build_resolution_stage_unconsumed_single_use_inputs_params,
    build_resolution_stage_unconsumed_single_use_inputs_parts,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_inputs::{
    EnqueueGrantRequestBatchInputOverrides, EvaluateIndependenceHealthInputOverrides,
    GrantRequestBatchEntryOverrides, PrefetchSetMatchInputOverrides, ResolvePackageInputOverrides,
    SynthesizeOutagePackumentInputOverrides, build_enqueue_grant_request_batch_input,
    build_evaluate_independence_health_input, build_grant_request_batch_entry,
    build_prefetch_set_match_input, build_resolve_package_input,
    build_synthesize_outage_packument_input,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_outputs::{
    AssetIndependenceReportConstructorParamsOverrides,
    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides,
    EvaluatedIndependenceHealthOutputConstructorParamsOverrides,
    PrefetchedSetMatchOutputConstructorParamsOverrides,
    ResolvedPackageOutputConstructorParamsOverrides,
    SynthesizedOutagePackumentOutputConstructorParamsOverrides, build_asset_independence_report,
    build_asset_independence_report_constructor_params, build_enqueued_grant_request_batch_output,
    build_enqueued_grant_request_batch_output_constructor_params,
    build_evaluated_independence_health_output,
    build_evaluated_independence_health_output_constructor_params,
    build_prefetched_set_match_output, build_prefetched_set_match_output_constructor_params,
    build_resolved_package_output, build_resolved_package_output_constructor_params,
    build_synthesized_outage_packument_output,
    build_synthesized_outage_packument_output_constructor_params,
};
