//! Internal (`pub(crate)`) hedged package resolver and zero-metadata-store outage packument synthesizer owning `ResolvePackage` (`SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` zero-remote-traffic bypass versus `DefaultHedged` strict five-stage hedged `PR-03` source order via `clock-port` timers, `PR-06` plaintext CAS isolation, `PR-07` authenticated `consumption-stage-port` decryption gate, `PR-08` non-blocking upstream serve, dead-root marking, and bounded grant-wait fallback when ingest is unavailable) and `SynthesizeOutagePackument` (`PR-09` zero-metadata-store synthesis failing closed on competing alias roots).
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`resolution_stage_port::declaration`], [`resolution_stage_port::error`]
//! - Process and cryptographic inner ports: [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`]
//! - Ledger and storage inner ports: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], [`storage_port::call`]
//! - Swarm inner ports: [`transport_port::declaration`], [`transport_port::error`], [`transport_port::port`], [`transport_port::acceptance`], [`transport_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], [`discovery_port::aggregate`], [`discovery_port::call`]
//! - CAS, ingest, and custody inner ports: [`cas_port::declaration`], [`cas_port::error`], [`cas_port::port`], [`cas_port::acceptance`], [`cas_port::call`], [`ingest_port::declaration`], [`ingest_port::error`], [`ingest_port::port`], [`ingest_port::acceptance`], [`ingest_port::call`], [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`]
//! - Consumption-stage inner port: [`consumption_stage_port::declaration`], [`consumption_stage_port::error`], [`consumption_stage_port::port`], [`consumption_stage_port::acceptance`], [`consumption_stage_port::call`]
//! - Package-host port: [`package_host_port::declaration`]
//!
//! This package-private (`pub(crate)`) helper folder sits inside `concrete-resolution-stage` (an in-process write-path irreversible application plan-stage concrete carrying zero sibling-concrete dependencies and zero peer-stage dependencies; it measures, stores, and reports zero durations).
//! It implements the core `ResolvePackage` and `SynthesizeOutagePackument` execution paths invoked by `concrete-resolution-stage/concrete` exclusively through the cross-referenced inner family call entrypoints (`call_cas`, `call_ingest`, `call_hashing`, `call_storage`, `read_clock`, `wait_clock_retry`, `read_quorum_view`, `call_discovery`, `call_transport`, `call_custody`, and `call_consumption_stage`), holding zero lock guard or borrowed cell across any `.await` point, using zero uninjected operating-system clocks, zero production `Default` implementations, zero wildcard match arms over closed sets, checked integer arithmetic on every production count or bound calculation, and zero raw secret bytes in diagnostics.
//!
//! Requirements:
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `SI-20`
//!
//! Architectural surface and owned types (all `pub(crate)`, omitting production `Default`, carrying zero `Arc`/`Rc` on errors, and formatting metadata and closed descriptors alone in `Debug` without inspecting raw secret bytes):
//! - Mode-isolated collaborator dependency bundles:
//!   - `CacheOnlyResolverDeps<'a>` (`Clone`, `Copy`, custom secret-free `std::fmt::Debug`): holds `pub cas_deps: &'a CasCallDeps` ([`cas_port::call`]), `pub ingest_deps: &'a IngestCallDeps` ([`ingest_port::call`]), `pub hashing_deps: &'a HashingCallDeps` ([`hashing_port::call`]), `pub storage_deps: &'a StorageCallDeps` ([`storage_port::call`]), and `pub clock_deps: &'a CallClockDeps` ([`clock_port::call`]).
//!     Rationale: isolating the `SI-20`-admitted local/ingest collaborator handles (`Cas`, `Ingest`, `Storage`, `Clock`) plus pure in-process `hashing-port` into `CacheOnlyResolverDeps` ensures the `CacheOnly` execution path has zero compile-time access to chain, swarm, custody, or decryption-stage collaborators.
//!   - `HedgedResolverRemoteDeps<'a>` (`Clone`, `Copy`, custom secret-free `std::fmt::Debug`): holds `pub consumption_stage_deps: &'a ConsumptionStageCallDeps` ([`consumption_stage_port::call`]), `pub quorum_view_deps: &'a ReadQuorumViewDeps` ([`chain_port::quorum_view`]), `pub transport_deps: &'a TransportCallDeps` ([`transport_port::call`]), `pub discovery_deps: &'a DiscoveryCallDeps` ([`discovery_port::call`]), and `pub custody_deps: &'a CustodyCallDeps` ([`custody_port::call`]).
//!   - `HedgedResolverDeps<'a>` (`Clone`, `Copy`, custom secret-free `std::fmt::Debug`): holds `pub local_deps: CacheOnlyResolverDeps<'a>` and `pub remote_deps: Option<HedgedResolverRemoteDeps<'a>>` (`None` permitted in `CacheOnly` and never read in `CacheOnly`; `Some(_)` required in `DefaultHedged`).
//! - Inner-port call-configuration records (carrying fold-admitted identifiers and plan parameters for each inner family call without hardcoding concrete or adapter choices):
//!   - `LocalResolutionCallConfig` (`Clone`, `Debug`, `PartialEq`, `Eq`): holds `pub cas_serve_params: CasCallParams`, `pub cas_commit_params: CasCallParams` ([`cas_port::call`]), `pub ingest_fetch_params: IngestCallParams` ([`ingest_port::call`]), `pub hashing_commit_params: HashingCallParams` ([`hashing_port::call`]), `pub storage_dead_root_params: StorageCallParams` ([`storage_port::call`]), `pub clock_read_params: CallClockParams`, and `pub clock_wait_params: CallClockParams` ([`clock_port::call`]).
//!   - `RemoteResolutionCallConfig` (`Clone`, `Debug`, `PartialEq`, `Eq`): holds `pub chain_quorum_params: ReadQuorumViewParams` ([`chain_port::quorum_view`]), `pub discovery_params: DiscoveryCallParams` ([`discovery_port::call`]), `pub transport_acquire_params: TransportCallParams` ([`transport_port::call`]), `pub custody_read_params: CustodyCallParams` ([`custody_port::call`]), `pub consumption_authorize_params: ConsumptionStageCallParams`, and `pub consumption_decrypt_params: ConsumptionStageCallParams` ([`consumption_stage_port::call`]).
//! - Closed per-source outcome and dead-root tracking records (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   - `SourceAttemptOutcome`: closed internal outcome sum (`VerifiedPlaintext(ResolvedPackageOutput)`, `DeadDeploymentRootObserved { deployment_id: DeploymentId }`, `NotHeldOrAbsent { asset_known_on_ledger: bool }`, `UnavailableOrTimedOut`, `AuthorizationRefused { source_stage: CiphertextSourceStage }`) used across hedged stage polling to coordinate non-blocking `IngestSource` fallback, dead-root marking, and bounded grant-wait entry without losing causal `ResolutionPathReason` precision.
//! - Parameter, payload, return, future, and function-pointer types for `resolve_package`:
//!   - `ResolvePackageParams<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`): holds `pub settings: &'a Settings` ([`crate::settings`]), `pub plan_parameters: &'a ResolutionStagePlanParameters` ([`resolution_stage_port::declaration`]), `pub local_config: LocalResolutionCallConfig`, and `pub remote_config: Option<RemoteResolutionCallConfig>`.
//!   - `ResolvePackagePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`): holds `pub execution_context: ResolutionStageExecutionContext` ([`resolution_stage_port::declaration`], carrying `ExecutionStageIdempotencyKey` and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]) and `pub input: ResolvePackageInput` ([`resolution_stage_port::declaration`]).
//!   - `ResolvePackageReturn = Result<ResolvedPackageOutput, HedgedResolutionError>` (over [`resolution_stage_port::declaration`] and [`crate::error`], returning directly with zero per-function return wrapper).
//!   - `ResolvePackageFuture<'a> = Pin<Box<dyn Future<Output = ResolvePackageReturn> + Send + 'a>>`.
//!   - `ResolvePackageFn = for<'a> fn(&'a HedgedResolverDeps<'a>, ResolvePackageParams<'a>, ResolvePackagePayload) -> ResolvePackageFuture<'a>`.
//!   - Primary `pub(crate)` entrypoint: `pub(crate) fn resolve_package<'a>(deps: &'a HedgedResolverDeps<'a>, params: ResolvePackageParams<'a>, payload: ResolvePackagePayload) -> ResolvePackageFuture<'a>`.
//! - Parameter, payload, return, future, and function-pointer types for `synthesize_outage_packument`:
//!   - `SynthesizeOutagePackumentParams<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`): holds `pub settings: &'a Settings` ([`crate::settings`]), `pub plan_parameters: &'a ResolutionStagePlanParameters` ([`resolution_stage_port::declaration`]), `pub local_config: LocalResolutionCallConfig`, and `pub remote_config: Option<RemoteResolutionCallConfig>`.
//!   - `SynthesizeOutagePackumentPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`): holds `pub execution_context: ResolutionStageExecutionContext` and `pub input: SynthesizeOutagePackumentInput` ([`resolution_stage_port::declaration`]).
//!   - `SynthesizeOutagePackumentReturn = Result<SynthesizedOutagePackumentOutput, HedgedResolutionError>` (over [`resolution_stage_port::declaration`] and [`crate::error`], returning directly with zero per-function return wrapper).
//!   - `SynthesizeOutagePackumentFuture<'a> = Pin<Box<dyn Future<Output = SynthesizeOutagePackumentReturn> + Send + 'a>>`.
//!   - `SynthesizeOutagePackumentFn = for<'a> fn(&'a HedgedResolverDeps<'a>, SynthesizeOutagePackumentParams<'a>, SynthesizeOutagePackumentPayload) -> SynthesizeOutagePackumentFuture<'a>`.
//!   - Primary `pub(crate)` entrypoint: `pub(crate) fn synthesize_outage_packument<'a>(deps: &'a HedgedResolverDeps<'a>, params: SynthesizeOutagePackumentParams<'a>, payload: SynthesizeOutagePackumentPayload) -> SynthesizeOutagePackumentFuture<'a>`.
//! - Concurrency, lock-free `.await`, and cancel-safety contract:
//!   - Neither `resolve_package` nor `synthesize_outage_packument` blocks an async worker thread or holds any lock guard or borrowed cell across an `.await` point.
//!   - Hedged source futures in `DefaultHedged` are polled concurrently inside a future-owned stage table via `std::future::poll_fn` driven by cancel-safe `wait_clock_retry` timers from [`clock_port::call`]; as soon as the earliest stage delivers verified plaintext (or on future drop/cancellation), all remaining in-flight inner futures are dropped immediately without leaving leaked background locks.
//! - Behind `#[cfg(test)]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `CacheOnlyResolverDeps` (taking handed port-deps borrows ahead of `overrides`), `HedgedResolverRemoteDeps` (taking handed port-deps borrows ahead of `overrides`), `HedgedResolverDeps`, `LocalResolutionCallConfig`, `RemoteResolutionCallConfig`, `ResolvePackageParams`, `ResolvePackagePayload`, `SynthesizeOutagePackumentParams`, and `SynthesizeOutagePackumentPayload` (reusing upstream `test-support` builders from [`crate::settings`], [`resolution_stage_port::declaration`], and inner ports with zero enum builders on closed sets).
//!   - Standalone function mocks `mock_resolve_package` (`ResolvePackageFn`) and `mock_synthesize_outage_packument` (`SynthesizeOutagePackumentFn`) with identical signatures and zero extra parameters.
//!
//! Branches (`resolve_package` — pre-dispatch validation and mode routing):
//! - `BRANCH-RESOLVE-PLAN-OPERATION-OR-MODE-MISMATCH`: Condition: `params.plan_parameters.operating_mode() != params.settings.operating_mode()` or `params.plan_parameters.operation_kind() != ResolutionStageOperationKind::ResolvePackage`.
//!   Decision: fails closed ahead of any inner family call when plan parameters disagree with admitted `Settings` operating mode or operation kind (`SI-20`, `PR-03`).
//!   Dependency: `Settings::operating_mode` in [`crate::settings`], `ResolutionStagePlanParameters::operating_mode` and `ResolutionStagePlanParameters::operation_kind` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Err(HedgedResolutionError::StageDeclaration(Box::new(ResolutionStageDeclarationError::OperationDisallowedInOperatingMode { operating_mode: params.settings.operating_mode(), operation_kind: params.plan_parameters.operation_kind() })))`.
//! - `BRANCH-RESOLVE-INPUT-FORM-REFUSED`: Condition: plan mode and operation match, and `derive_output_form_for_input(DeriveOutputFormParams { settings: params.settings, input_form: payload.input.input_form })` returns `Err(decl_err)` (mode mismatch between `ResolvePackageCacheOnly` and `ResolvePackageHedged`, or non-`PlaintextPublic` cache-only root form).
//!   Decision: validates input form alignment and computes the inherited `ResolutionStageOutputForm` ahead of payload decoding or inner port dispatch (`SI-20`, `PR-06`).
//!   Dependency: `derive_output_form_for_input` in [`crate::declaration`].
//!   Outcome: resolves to `Err(HedgedResolutionError::Declaration(Box::new(decl_err)))`.
//! - `BRANCH-RESOLVE-DEFAULT-HEDGED-MISSING-REMOTE-DEPS`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::DefaultHedged`, input form is admitted, and `deps.remote_deps.is_none() || params.remote_config.is_none()`.
//!   Decision: refuses `DefaultHedged` execution when required remote inner-family collaborators (`ConsumptionStage`, `Chain`, `Transport`, `Discovery`, `Custody`) or their call configs are absent (`PR-03`, `PR-07`).
//!   Dependency: none.
//!   Outcome: resolves to `Err(HedgedResolutionError::StageDeclaration(Box::new(ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch { operating_mode: ResolutionOperatingMode::DefaultHedged })))`.
//! - `BRANCH-RESOLVE-MISSING-TARGET-ASSET-ROOT-OR-INVALID-RECEIPT`: Condition: mode, form, and collaborator checks pass, and either (a) no `CtMerkle512Root` target can be established (including `payload.input.expected_asset_root` being `None` alongside a missing, malformed, or non-`Public` `payload.input.hash_card`, or `hash_card`/`release_set` supplied under `ResolutionOperatingMode::CacheOnly`), or (b) `asset_root` is already established (e.g., `payload.input.expected_asset_root == Some(asset_root)`) in `DefaultHedged` and a supplied `hash_card` or `release_set` fails `DeploymentHashCardProduct::decode_receipt` / `ReleaseCompatibilitySetProduct::decode_receipt` from [`protocol_products::compatibility_suite`] or its decoded public plaintext root disagrees with `asset_root`.
//!   Decision: fails closed before contacting CAS, ingest, chain, or swarm when no target `CtMerkle512Root` can be established, when `CacheOnly` carries `hash_card`/`release_set`, or when a `DefaultHedged` receipt fails decoding or disagrees with an already-established `asset_root` (`PR-03`, `PR-06`, `SI-20`).
//!   Dependency: `DeploymentHashCardProduct::decode_receipt` and `ReleaseCompatibilitySetProduct::decode_receipt` in [`protocol_products::compatibility_suite`].
//!   Outcome: resolves to `Err(HedgedResolutionError::StageDeclaration(Box::new(ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch { operating_mode: params.settings.operating_mode() })))` in all cases where no `CtMerkle512Root` target can be established (including `expected_asset_root: None` with a malformed or non-`Public` `hash_card`, or `hash_card`/`release_set` supplied under `CacheOnly`), or `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch { asset_root, source_stage: ResolutionSourceStage::LocalPlaintextCas })))` strictly when `asset_root` is already established (e.g., `expected_asset_root: Some(asset_root)`) and a `DefaultHedged` `hash_card`/`release_set` receipt fails decoding or its decoded public plaintext root disagrees with `asset_root`.
//!
//! Branches (`resolve_package` — `SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` zero-remote-traffic path):
//! - `BRANCH-RESOLVE-CACHE-ONLY-PLAINTEXT-CAS-HIT`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly`, `call_cas` (`CasOperationKind::ServeHit`) on `deps.local_deps.cas_deps` succeeds with `CasOutput::ServeHit(hit)` passing `hit.served_tarball.validate_receipt()`, and `hit.served_tarball.verified_root == target_asset_root`.
//!   Decision: serves verified `CT-MERKLE-512-4K-V1` plaintext immediately from `LocalPlaintextCas` with zero ingest, chain, relayer, swarm, custody, or decryption calls (`SI-20`, `PR-06`).
//!   Dependency: `call_cas` in [`cas_port::call`], `CasServedTarball::validate_receipt` in [`cas_port::port`], and `ResolvedPackageOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(ResolvedPackageOutput)` with `output_form: ResolvedPackageCacheOnly`, `chosen_stage: ResolutionSourceStage::LocalPlaintextCas`, `path_reason: ResolutionPathReason::PlaintextCasHit`, `served_without_blocking_background: true`, `decryption_authorized: false`, `marked_deployment_dead: None`, `background_grant_request_queued: false`, and `background_prefetch_queued: false`.
//! - `BRANCH-RESOLVE-CACHE-ONLY-CAS-INTEGRITY-MISMATCH`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly` and `call_cas` (`ServeHit`) returns a `CasServedTarball` failing `validate_receipt()` or whose `verified_root != target_asset_root`.
//!   Decision: refuses unverified or mismatched local plaintext fail-closed without serving corrupt bytes (`PR-06`, `SI-20`).
//!   Dependency: `call_cas` in [`cas_port::call`] and `CasServedTarball::validate_receipt` in [`cas_port::port`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch { asset_root: target_asset_root, source_stage: ResolutionSourceStage::LocalPlaintextCas })))`.
//! - `BRANCH-RESOLVE-CACHE-ONLY-INGEST-FALLBACK-SUCCESS`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly`, `LocalPlaintextCas` misses (`CasRefusalDetail::ArtifactNotFound` on `CasError`), `payload.input.ingest_available == true`, `call_ingest` (`IngestOperationKind::FetchUpstreamTarball`) on `deps.local_deps.ingest_deps` returns verified upstream tarball bytes, `call_hashing` (`CommitMerkle`) on `deps.local_deps.hashing_deps` confirms `CtMerkle512Root == target_asset_root`, and `call_cas` (`CommitArtifact` with `CasCommitProvenanceInput::PublicUpstreamIngest`) commits atomically.
//!   Decision: commits and serves verified upstream plaintext in `CacheOnly` mode with zero chain identity creation, zero grant requests, zero ciphertext prefetch, and zero remote swarm or chain traffic (`SI-20`, `PR-08`).
//!   Dependency: `call_cas` in [`cas_port::call`], `call_ingest` in [`ingest_port::call`], `call_hashing` in [`hashing_port::call`], and `ResolvedPackageOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(ResolvedPackageOutput)` with `output_form: ResolvedPackageCacheOnly`, `chosen_stage: ResolutionSourceStage::IngestSource`, `path_reason: ResolutionPathReason::CacheOnlyUpstreamFallback`, `served_without_blocking_background: true`, `decryption_authorized: false`, `marked_deployment_dead: None`, `background_grant_request_queued: false`, and `background_prefetch_queued: false`.
//! - `BRANCH-RESOLVE-CACHE-ONLY-INGEST-INTEGRITY-MISMATCH`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly`, `LocalPlaintextCas` misses, `payload.input.ingest_available == true`, `call_ingest` returns tarball bytes, and `call_hashing` (`CommitMerkle`) computes a `CtMerkle512Root != target_asset_root`.
//!   Decision: refuses committing or serving upstream bytes whose `CT-MERKLE-512-4K-V1` root disagrees with `target_asset_root` (`PR-08`, `SI-20`).
//!   Dependency: `call_ingest` in [`ingest_port::call`] and `call_hashing` in [`hashing_port::call`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch { asset_root: target_asset_root, source_stage: ResolutionSourceStage::IngestSource })))`.
//! - `BRANCH-RESOLVE-CACHE-ONLY-SOURCES-EXHAUSTED`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly`, `LocalPlaintextCas` misses, and either `payload.input.ingest_available == false` or `call_ingest` fails with a `PreEffectFailure` unavailable error.
//!   Decision: stops strictly after `[LocalPlaintextCas, IngestSource]` without touching chain, relayer, swarm, custody, or decryption ports, building `SourceExhaustionReport::try_new` with `operating_mode: CacheOnly`, `last_attempted_stage: IngestSource`, `hedge_delay_millis: params.settings.hedge_delay_millis()`, `bounded_grant_wait_millis: None`, `request_left_pending: false`, and `acquisition_running: false` (`SI-20`, `PR-03`).
//!   Dependency: `call_cas` in [`cas_port::call`], `call_ingest` in [`ingest_port::call`], and `SourceExhaustionReport::try_new` in [`resolution_stage_port::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(report)))))`.
//! - `BRANCH-RESOLVE-CACHE-ONLY-INNER-PORT-ERROR`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly` and `call_cas` (commit or fatal non-miss error), `call_hashing`, or `call_ingest` (`ValueRefusal`) returns an unrecoverable inner family error.
//!   Decision: confines and propagates the inner family error unchanged inside `HedgedResolutionError` (`Cas`, `Hashing`, or `Ingest`) preserving opaque source downcasting (`SI-20`).
//!   Dependency: `call_cas` in [`cas_port::call`], `call_hashing` in [`hashing_port::call`], `call_ingest` in [`ingest_port::call`], and `From<E> for HedgedResolutionError` in [`crate::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError::Cas(_))`, `Err(HedgedResolutionError::Hashing(_))`, or `Err(HedgedResolutionError::Ingest(_))`.
//!
//! Branches (`resolve_package` — `DefaultHedged` strict five-stage hedged `PR-03` path):
//! - `BRANCH-RESOLVE-HEDGED-PLAINTEXT-CAS-HIT`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::DefaultHedged` and `LocalPlaintextCas` (`call_cas` `ServeHit`) delivers verified `CT-MERKLE-512-4K-V1` plaintext matching `target_asset_root` ahead of any hedged stage completing.
//!   Decision: drops any hedged in-flight inner futures immediately and serves verified local plaintext with zero chain, swarm, entitlement, or decryption authorization (`PR-03`, `PR-06`).
//!   Dependency: `call_cas` in [`cas_port::call`], `CasServedTarball::validate_receipt` in [`cas_port::port`], and `ResolvedPackageOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(ResolvedPackageOutput)` with `output_form: ResolvedPackageHedged`, `chosen_stage: ResolutionSourceStage::LocalPlaintextCas`, `path_reason: ResolutionPathReason::PlaintextCasHit`, `served_without_blocking_background: true`, `decryption_authorized: false`, `marked_deployment_dead: None`, `background_grant_request_queued: false`, and `background_prefetch_queued: false`.
//! - `BRANCH-RESOLVE-HEDGED-CAS-ISOLATION-OR-INTEGRITY-REFUSED`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::DefaultHedged` and the `LocalPlaintextCas` stage observes either an isolation violation (requiring remote authorization on a plaintext hit) or a `CasServedTarball` failing `validate_receipt()` or `verified_root != target_asset_root`.
//!   Decision: fails closed immediately without serving unverified or non-isolated plaintext (`PR-06`).
//!   Dependency: `call_cas` in [`cas_port::call`] and `CasServedTarball::validate_receipt` in [`cas_port::port`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::PlaintextCasIsolationViolation { asset_root: target_asset_root })))` or `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch { asset_root: target_asset_root, source_stage: ResolutionSourceStage::LocalPlaintextCas })))`.
//! - `BRANCH-RESOLVE-HEDGED-LOCAL-CIPHERTEXT-AUTHORIZED`: Condition: `LocalPlaintextCas` misses or lags past `hedge_delay_millis` (timed via `wait_clock_retry`), local ciphertext and a held recipient credential are present via `call_storage` and `call_custody`, `call_consumption_stage` (`AuthorizeAttempt` + `UnwrapCredentialAndDecryptGroup`) authorizes and emits `DecryptedPlaintextOutput::VerifiedPublic { plaintext_root, .. }` with `plaintext_root == target_asset_root` first among active hedged stages, and `call_cas` (`CommitArtifact` with `AuthorizedCiphertextDecryption`) commits verified plaintext.
//!   Decision: enforces the mandatory `PR-07` authenticated `consumption-stage-port` decryption gate, drops remaining in-flight hedged futures cleanly, and serves verified plaintext (`PR-03`, `PR-07`).
//!   Dependency: `wait_clock_retry` in [`clock_port::call`], `call_storage` in [`storage_port::call`], `call_custody` in [`custody_port::call`], `call_consumption_stage` in [`consumption_stage_port::call`], `call_cas` in [`cas_port::call`], and `ResolvedPackageOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(ResolvedPackageOutput)` with `chosen_stage: ResolutionSourceStage::LocalCiphertextHeldCredential`, `path_reason: ResolutionPathReason::LocalCiphertextAuthorized`, `served_without_blocking_background: true`, `decryption_authorized: true`, and `marked_deployment_dead: None`.
//! - `BRANCH-RESOLVE-HEDGED-SWARM-CIPHERTEXT-AUTHORIZED`: Condition: earlier stages miss or lag past `hedge_delay_millis` (timed via `wait_clock_retry`), `call_discovery` (`ConfiguredStageSources`) and `call_transport` (`AcquireVerifiedPieces`) retrieve verified ciphertext and sidecar pieces under a held recipient credential from `call_custody`, `call_consumption_stage` (`AuthorizeAttempt` + `UnwrapCredentialAndDecryptGroup`) authorizes and emits `DecryptedPlaintextOutput::VerifiedPublic { plaintext_root, .. }` with `plaintext_root == target_asset_root` first among active hedged stages, and `call_cas` commits verified plaintext.
//!   Decision: enforces `PR-07` authenticated decryption over swarm ciphertext, drops remaining in-flight hedged futures cleanly, and serves verified plaintext (`PR-03`, `PR-07`).
//!   Dependency: `wait_clock_retry` in [`clock_port::call`], `call_discovery` in [`discovery_port::call`], `call_transport` in [`transport_port::call`], `call_custody` in [`custody_port::call`], `call_consumption_stage` in [`consumption_stage_port::call`], `call_cas` in [`cas_port::call`], and `ResolvedPackageOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(ResolvedPackageOutput)` with `chosen_stage: ResolutionSourceStage::SwarmCiphertextHeldCredential`, `path_reason: ResolutionPathReason::SwarmCiphertextAuthorized`, `served_without_blocking_background: true`, `decryption_authorized: true`, and `marked_deployment_dead: None`.
//! - `BRANCH-RESOLVE-HEDGED-INGEST-NON-BLOCKING-SERVE`: Condition: `payload.input.ingest_available == true`, earlier stages miss, lack a held credential, observe a dead deployment root (marked via `call_storage`), or lag past `hedge_delay_millis` (timed via `wait_clock_retry`), `call_ingest` (`FetchUpstreamTarball`) delivers upstream bytes whose `call_hashing` (`CommitMerkle`) root equals `target_asset_root` first among active stages, and `call_cas` (`CommitArtifact` with `PublicUpstreamIngest`) commits atomically.
//!   Decision: serves verified upstream plaintext immediately without blocking on First Finder bootstrap, grant-request batch submission, or ciphertext prefetch (`PR-03`, `PR-08`), selecting `IngestServedAfterDeadDeploymentRoot` when a dead deployment root was marked, `IngestServedUnheldAsset` when the asset is ledger-known without a held credential, `IngestServedAbsentAsset` when absent from the ledger, or `IngestWonHedgeRace` when racing active held-credential stages, and recording `background_grant_request_queued` and `background_prefetch_queued` strictly from `Settings::consent_state` (`SI-20`).
//!   Dependency: `wait_clock_retry` in [`clock_port::call`], `call_ingest` in [`ingest_port::call`], `call_hashing` in [`hashing_port::call`], `call_cas` in [`cas_port::call`], `call_storage` in [`storage_port::call`], and `ResolvedPackageOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(ResolvedPackageOutput)` with `chosen_stage: ResolutionSourceStage::IngestSource`, `served_without_blocking_background: true`, `decryption_authorized: false`, `marked_deployment_dead`, and the exact `ResolutionPathReason`.
//! - `BRANCH-RESOLVE-HEDGED-DEAD-ROOT-MARKED-AND-REFUSED`: Condition: `LocalCiphertextHeldCredential`, `SwarmCiphertextHeldCredential`, or `SwarmCiphertextBoundedWaitGrant` decrypts a ledger deployment `deployment_id` whose plaintext `CtMerkle512Root != target_asset_root`, `call_storage` persists the dead-root marker for `deployment_id`, and `IngestSource` is unavailable or unable to serve the asset.
//!   Decision: marks `deployment_id` dead so subsequent resolutions and grant batches exclude it and refuses serving mismatched decrypted bytes fail-closed (`PR-03`, `PR-07`, `PR-08`).
//!   Dependency: `call_consumption_stage` in [`consumption_stage_port::call`] and `call_storage` in [`storage_port::call`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::DeadDeploymentRootDetected { asset_root: target_asset_root, deployment_id })))`.
//! - `BRANCH-RESOLVE-HEDGED-BOUNDED-WAIT-GRANT-FULFILLED`: Condition: `payload.input.ingest_available == false` (so `IngestSource` is unavailable and `SwarmCiphertextBoundedWaitGrant` is admitted under `PR-03`), earlier stages fail to deliver, and within `params.settings.bounded_grant_wait_millis()` (bounded via `read_clock` and `wait_clock_retry` in [`clock_port::call`]) `read_quorum_view` ([`chain_port::quorum_view`]) and `call_custody` observe grant fulfillment, `call_discovery` and `call_transport` acquire verified ciphertext and sidecar pieces, `call_consumption_stage` (`AuthorizeAttempt` + `UnwrapCredentialAndDecryptGroup`) authorizes and verifies `DecryptedPlaintextOutput::VerifiedPublic` matching `target_asset_root`, and `call_cas` commits verified plaintext.
//!   Decision: executes the bounded-wait grant fallback strictly during `IngestSource` outage and gates decryption through `consumption-stage-port` before serving plaintext (`PR-03`, `PR-07`).
//!   Dependency: `read_clock` and `wait_clock_retry` in [`clock_port::call`], `read_quorum_view` in [`chain_port::quorum_view`], `call_custody` in [`custody_port::call`], `call_discovery` in [`discovery_port::call`], `call_transport` in [`transport_port::call`], `call_consumption_stage` in [`consumption_stage_port::call`], `call_cas` in [`cas_port::call`], and `ResolvedPackageOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(ResolvedPackageOutput)` with `chosen_stage: ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant`, `path_reason: ResolutionPathReason::BoundedWaitGrantFulfilledDuringOutage`, `served_without_blocking_background: true`, and `decryption_authorized: true`.
//! - `BRANCH-RESOLVE-HEDGED-CIPHERTEXT-AUTHORIZATION-REQUIRED`: Condition: `payload.input.ingest_available == false` (or `IngestSource` cannot serve), a ciphertext stage (`LocalCiphertextHeldCredential`, `SwarmCiphertextHeldCredential`, or `SwarmCiphertextBoundedWaitGrant`) obtains ciphertext, and `call_consumption_stage` refuses authorization (`AttemptDenied`, `QuorumViewRejection`, `DeviceAuthorizationRejection`, or `PendingSettlementRetryExhausted`) with zero other stage delivering verified plaintext.
//!   Decision: fails closed with `CiphertextAuthorizationRequired` carrying the narrowed `CiphertextSourceStage`, never bypassing `consumption-stage-port` decryption authorization (`PR-07`).
//!   Dependency: `call_consumption_stage` in [`consumption_stage_port::call`] and `CiphertextSourceStage` in [`resolution_stage_port::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::CiphertextAuthorizationRequired { asset_root: target_asset_root, source_stage })))`.
//! - `BRANCH-RESOLVE-HEDGED-ALL-SOURCES-EXHAUSTED`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::DefaultHedged`, all five `PR-03` stages fail to deliver verified plaintext within `hedge_delay_millis` and `bounded_grant_wait_millis`, and no terminal integrity, dead-root, or authorization refusal preempted exhaustion.
//!   Decision: constructs `SourceExhaustionReport::try_new` with `operating_mode: DefaultHedged`, `last_attempted_stage: ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant`, `hedge_delay_millis: params.settings.hedge_delay_millis()`, `bounded_grant_wait_millis: Some(params.settings.bounded_grant_wait_millis())`, `request_left_pending: true`, and `acquisition_running: true` so the request remains pending while background acquisition continues (`PR-03`).
//!   Dependency: `SourceExhaustionReport::try_new` in [`resolution_stage_port::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(report)))))`.
//! - `BRANCH-RESOLVE-HEDGED-INNER-PORT-ERROR`: Condition: any inner family call (`call_cas`, `call_ingest`, `call_hashing`, `call_storage`, `read_clock`, `wait_clock_retry`, `read_quorum_view`, `call_discovery`, `call_transport`, `call_custody`, or `call_consumption_stage`) returns an unrecoverable family error (including `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, or configuration/contract `ValueRefusal`) that cannot be masked by a sibling stage.
//!   Decision: confines and surfaces the inner family error unchanged inside its corresponding `HedgedResolutionError` variant so `ResolutionStageError` preserves opaque member-source downcasting (`PR-03`, `PR-07`, `PR-08`).
//!   Dependency: `From<E> for HedgedResolutionError` in [`crate::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError)` carrying the exact inner family error unchanged.
//!
//! Branches (`synthesize_outage_packument` — `PR-09` zero-metadata-store outage packument synthesis):
//! - `BRANCH-OUTAGE-CACHE-ONLY-FORBIDDEN`: Condition: `params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly` or `params.plan_parameters.operating_mode() == ResolutionOperatingMode::CacheOnly`.
//!   Decision: refuses `SynthesizeOutagePackument` in `CacheOnly` mode ahead of any inner family call (`SI-20`, `PR-09`).
//!   Dependency: `Settings::operating_mode` in [`crate::settings`] and `DefaultHedgedOnlyOperation::SynthesizeOutagePackument` in [`resolution_stage_port::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::CacheOnlyModeViolation { forbidden_operation: DefaultHedgedOnlyOperation::SynthesizeOutagePackument })))`.
//! - `BRANCH-OUTAGE-PLAN-FORM-OR-DEPS-INVALID`: Condition: `DefaultHedged` mode holds, and either `params.plan_parameters.operation_kind() != ResolutionStageOperationKind::SynthesizeOutagePackument`, `derive_output_form_for_input` rejects `payload.input.input_form`, or `deps.remote_deps.is_none() || params.remote_config.is_none()`.
//!   Decision: fails closed ahead of any ledger or swarm call on plan-operation mismatch, unaccepted `SynthesizeOutagePackument` form descriptor, or missing remote inner-family collaborators (`PR-09`).
//!   Dependency: `derive_output_form_for_input` in [`crate::declaration`].
//!   Outcome: resolves to `Err(HedgedResolutionError::Declaration(_))` or `Err(HedgedResolutionError::StageDeclaration(_))`.
//! - `BRANCH-OUTAGE-VERSION-LIMIT-OUT-OF-BOUNDS`: Condition: `payload.input.candidate_roots.is_empty()` or `payload.input.candidate_roots.len() > usize::from(params.settings.outage_packument_max_versions())` (with `outage_packument_max_versions <= MAX_OUTAGE_PACKUMENT_VERSIONS`).
//!   Decision: refuses empty or over-ceiling candidate version lists before querying ledger views or decoding hash cards (`PR-09`).
//!   Dependency: `Settings::outage_packument_max_versions` in [`crate::settings`].
//!   Outcome: resolves to `Err(HedgedResolutionError::StageDeclaration(Box::new(ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds { actual_limit, max_limit: params.settings.outage_packument_max_versions() })))`.
//! - `BRANCH-OUTAGE-COMPETING-ALIAS-ROOTS-REFUSED`: Condition: `payload.input.evidence_kind == OutageAliasEvidenceKind::CompetingRootsNoClientEvidence` and deduplicating `payload.input.candidate_roots` via `BTreeSet<CtMerkle512Root>` in client alias presentation order yields `>= MIN_COMPETING_ROOTS_REPORTED` (`2`) distinct roots (capped at `MAX_COMPETING_ROOTS_REPORTED` = `32`).
//!   Decision: constructs `CompetingRootsReport::try_new` over the distinct competing roots and fails closed without guessing or consulting any private package metadata store (`PR-09`).
//!   Dependency: `CompetingRootsReport::try_new` in [`resolution_stage_port::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError::ProtocolRefusal(Box::new(HedgedResolutionProtocolRefusal::CompetingAliasRoots(Box::new(report)))))`.
//! - `BRANCH-OUTAGE-COMPETING-EVIDENCE-SINGLE-ROOT-MISMATCH`: Condition: `payload.input.evidence_kind == OutageAliasEvidenceKind::CompetingRootsNoClientEvidence` and deduplicating `payload.input.candidate_roots` yields fewer than `MIN_COMPETING_ROOTS_REPORTED` (`2`) distinct roots.
//!   Decision: refuses an invalid competing-roots claim with fewer than two distinct roots (`PR-09`).
//!   Dependency: none.
//!   Outcome: resolves to `Err(HedgedResolutionError::StageDeclaration(Box::new(ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch { evidence_kind: OutageAliasEvidenceKind::CompetingRootsNoClientEvidence })))`.
//! - `BRANCH-OUTAGE-SYNTHESIS-SUCCEEDS`: Condition: `payload.input.evidence_kind` is `SignedStatementMatchingIntegrity` or `DecryptedTarballIntegrityMatch`, `1 <= payload.input.candidate_roots.len() <= usize::from(params.settings.outage_packument_max_versions())`, supplied `decrypted_hash_cards` pass `DeploymentHashCardProduct::decode_receipt` ([`protocol_products::compatibility_suite`]), and ledger alias resolution via `read_quorum_view` ([`chain_port::quorum_view`]) (with optional authenticated decryption via `call_discovery`, `call_transport`, and `call_consumption_stage` where tarball metadata is required) confirms the candidate roots with zero private metadata store.
//!   Decision: emits `SynthesizedOutagePackumentOutput::try_new` carrying the resolved candidate roots in deterministic client alias order, `payload.input.evidence_kind`, `dist_tags_best_effort: true`, and empty `competing_roots` (`PR-09`).
//!   Dependency: `read_quorum_view` in [`chain_port::quorum_view`], `call_discovery` in [`discovery_port::call`], `call_transport` in [`transport_port::call`], `call_consumption_stage` in [`consumption_stage_port::call`], `DeploymentHashCardProduct::decode_receipt` in [`protocol_products::compatibility_suite`], and `SynthesizedOutagePackumentOutput::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: resolves to `Ok(SynthesizedOutagePackumentOutput)` with `output_form: SynthesizedOutagePackument { commitment_scheme, dist_tags_best_effort: true }` and `dist_tags_best_effort() == true`.
//! - `BRANCH-OUTAGE-INNER-PORT-OR-RECEIPT-ERROR`: Condition: `read_quorum_view`, `call_discovery`, `call_transport`, `call_consumption_stage`, or `DeploymentHashCardProduct::decode_receipt` fails while resolving candidate alias roots during outage packument synthesis.
//!   Decision: confines and surfaces the inner family error (`QuorumView`, `Discovery`, `Transport`, or `ConsumptionStage`) unchanged inside `HedgedResolutionError`, or maps malformed hash-card receipts to `HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch` (`PR-09`).
//!   Dependency: `From<E> for HedgedResolutionError` in [`crate::error`].
//!   Outcome: resolves to `Err(HedgedResolutionError)` preserving opaque inner-error downcasting and secret-free diagnostics.
//!
//! Branches (`CacheOnlyResolverDeps::fmt`, `HedgedResolverRemoteDeps::fmt`, and `HedgedResolverDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-RESOLVER-DEPS-DEBUG-SECRET-FREE`: Condition: `CacheOnlyResolverDeps`, `HedgedResolverRemoteDeps`, or `HedgedResolverDeps` is formatted via `std::fmt::Debug`.
//!   Decision: delegates exclusively to each inner port `CallDeps` and `ReadQuorumViewDeps` secret-free `Debug` formatter (rendering only registered closed-set identifier metadata and presence of `remote_deps`) without reading or printing raw secret bytes.
//!   Dependency: inner `CallDeps::fmt` and `ReadQuorumViewDeps::fmt` implementations and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.

mod cache_only;
mod consumption_defaults;
mod consumption_payloads;
mod hedged_poll;
mod hedged_stages;
mod hedged_stages_decrypt;
mod interface;
#[cfg(test)]
mod mock;
mod outage_packument;
mod remote_payloads;
mod storage_custody_payloads;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cache_only;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_local;
#[cfg(test)]
mod test_harness_remote;
#[cfg(test)]
mod test_hedged;
#[cfg(test)]
mod test_hedged_fallback;
#[cfg(test)]
mod test_outage;
mod validation;

use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError,
};

use crate::error::HedgedResolutionError;

use self::cache_only::execute_cache_only_resolve;
use self::hedged_poll::execute_default_hedged_resolve;
use self::hedged_stages::HedgedStageContext;
use self::validation::validate_resolve_pre_dispatch;

pub(crate) use self::interface::{
    CacheOnlyResolverDeps, HedgedResolverDeps, HedgedResolverRemoteDeps, LocalResolutionCallConfig,
    RemoteResolutionCallConfig, ResolvePackageFuture, ResolvePackageParams, ResolvePackagePayload,
    SynthesizeOutagePackumentParams, SynthesizeOutagePackumentPayload,
};
#[cfg(test)]
pub(crate) use self::interface::{
    ResolvePackageFn, ResolvePackageReturn, SourceAttemptOutcome, SynthesizeOutagePackumentFn,
    SynthesizeOutagePackumentFuture, SynthesizeOutagePackumentReturn,
};
#[cfg(test)]
pub(crate) use self::mock::{
    CacheOnlyResolverDepsOverrides, HedgedResolverDepsOverrides, HedgedResolverRemoteDepsOverrides,
    LocalResolutionCallConfigOverrides, RemoteResolutionCallConfigOverrides,
    ResolvePackageParamsOverrides, ResolvePackagePayloadOverrides,
    SynthesizeOutagePackumentParamsOverrides, SynthesizeOutagePackumentPayloadOverrides,
    build_cache_only_resolver_deps, build_hedged_resolver_deps, build_hedged_resolver_remote_deps,
    build_local_resolution_call_config, build_remote_resolution_call_config,
    build_resolve_package_params, build_resolve_package_payload,
    build_synthesize_outage_packument_params, build_synthesize_outage_packument_payload,
    mock_resolve_package, mock_synthesize_outage_packument,
};
pub(crate) use self::outage_packument::synthesize_outage_packument;

/// Primary package-private (`pub(crate)`) `ResolvePackage` entrypoint routing `SI-20` `CacheOnly` strictly to local/ingest collaborators and `DefaultHedged` through the lock-free five-stage `PR-03` hedged runner.
pub(crate) fn resolve_package<'a>(
    deps: &'a HedgedResolverDeps<'a>,
    params: ResolvePackageParams<'a>,
    payload: ResolvePackagePayload,
) -> ResolvePackageFuture<'a> {
    Box::pin(async move {
        let validated = validate_resolve_pre_dispatch(deps, &params, &payload)?;
        match params.settings.operating_mode() {
            ResolutionOperatingMode::CacheOnly => {
                execute_cache_only_resolve(
                    &deps.local_deps,
                    params.settings,
                    params.local_config,
                    validated,
                    payload.input.ingest_available,
                )
                .await
            }
            ResolutionOperatingMode::DefaultHedged => {
                let (Some(remote_deps), Some(remote_config)) =
                    (deps.remote_deps, params.remote_config)
                else {
                    return Err(HedgedResolutionError::StageDeclaration(Box::new(
                        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                            operating_mode: ResolutionOperatingMode::DefaultHedged,
                        },
                    )));
                };
                let stage_ctx = HedgedStageContext {
                    output_form: validated.output_form,
                    target_asset_root: validated.target_asset_root,
                    deployment_id: validated.deployment_id,
                    hash_card: payload.input.hash_card,
                    release_set: payload.input.release_set,
                    execution_key: payload.execution_context.idempotency_key(),
                    idempotency_key: validated.idempotency_key,
                    input_fingerprint: payload.execution_context.input_fingerprint(),
                    ingest_available: payload.input.ingest_available,
                };
                execute_default_hedged_resolve(
                    deps.local_deps,
                    remote_deps,
                    params.settings,
                    params.local_config,
                    remote_config,
                    stage_ctx,
                )
                .await
            }
        }
    })
}
