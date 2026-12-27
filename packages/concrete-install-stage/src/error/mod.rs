//! Uniquely owned thread-safe secret-free `InstallCoordinatorError` confining inner errors across all `32` declared inner families and projecting into `InstallStageError` with by-move `UnconsumedInstallStageInputs` recovery.
//!
//! Cross-references:
//! - Intra-package: [`crate::declaration`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`], [`install_stage_port::error`], [`install_stage_port::acceptance`]
//! - Process & custody inner ports: [`entropy_port::declaration`], [`entropy_port::error`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`kdf_port::declaration`], [`kdf_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`envelope_port::declaration`], [`envelope_port::error`]
//! - Ledger & swarm inner ports: [`chain_port::declaration`], [`chain_port::error`], [`storage_port::declaration`], [`storage_port::error`], [`transport_port::declaration`], [`transport_port::error`], [`discovery_port::declaration`], [`discovery_port::error`], [`seed_host_port::declaration`], [`seed_host_port::error`]
//! - Platform boundary inner ports: [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`ipc_port::declaration`], [`ipc_port::error`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`]
//! - Host service & redirect inner ports: [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`firewall_port::declaration`], [`firewall_port::error`], [`redirect_port::declaration`], [`redirect_port::error`]
//! - CAS, package-host & ingest inner ports: [`cas_port::declaration`], [`cas_port::error`], [`package_host_port::declaration`], [`package_host_port::error`], [`ingest_port::declaration`], [`ingest_port::error`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`wallet_port::declaration`], [`wallet_port::error`], [`identity_port::declaration`], [`identity_port::error`]
//! - Settlement & claim inner ports: [`payment_port::declaration`], [`payment_port::error`], [`submission_port::declaration`], [`submission_port::error`], [`publisher_proof_port::declaration`], [`publisher_proof_port::error`], [`claim_verifier_port::declaration`], [`claim_verifier_port::error`]
//!
//! This folder of `concrete-install-stage` carries zero process-boundary dependencies, zero sibling-concrete or peer-stage dependencies, zero `tracing` or `telemetry-capture` dependencies, zero `Arc` or `Rc` shared ownership, zero raw secret bytes, and zero production `Default` implementations.
//! It owns the concrete member error `InstallCoordinatorError` for `InstallStageIdentifier::Coordinator` (`SI-01`–`SI-20`, `IC-01`–`IC-08`, `XA-04`): confining every inner family error across all `32` `InstallStageInnerFamilyKind::ALL` ports unchanged behind uniquely owned `Box<...>` indirection with exact reference downcasting, classifying coordinator-local declaration, composition, host-provisioning, and checkpoint-custody refusals, rendering secret-free `XA-04` diagnostics with bypass-free `InstallStageRecoveryAction` guidance, and projecting into `InstallStageError` from [`install_stage_port::error`] with by-move `UnconsumedInstallStageInputs` recovery on `ValueRefusal` and `PreEffectFailure` while dropping and zeroizing unconsumed wrappers on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!
//! Requirements:
//! - `SI-01`
//! - `SI-02`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-09`
//! - `SI-10`
//! - `SI-11`
//! - `SI-12`
//! - `SI-13`
//! - `SI-14`
//! - `SI-15`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `IC-01`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-05`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Closed-set diagnostic identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `InstallCoordinatorFailureDomain` (`ALL: [Self; 4]`):
//!     - Variants: `DeclarationAndAdmission` (`"declaration_and_admission"`), `HostProvisioning` (`"host_provisioning"`), `CheckpointCustody` (`"checkpoint_custody"`), and `InnerFamilyCall` (`"inner_family_call"`).
//!     - Classifies every coordinator error by subsystem responsibility for secret-free `XA-04` diagnostics without holding domain names as arbitrary text.
//!   - `InstallCoordinatorRefusalKind` (`ALL: [Self; 10]`):
//!     - Variants: `Declaration` (`"declaration"`), `Composition` (`"composition"`), `InstallTimeScriptForbidden` (`"install_time_script_forbidden"`), `ArtifactCeilingExceeded` (`"artifact_ceiling_exceeded"`), `StoreRootNonCoincidenceViolated` (`"store_root_non_coincidence_violated"`), `RedirectBackupMissing` (`"redirect_backup_missing"`), `HealthNotReady` (`"health_not_ready"`), `CheckpointSequenceViolation` (`"checkpoint_sequence_violation"`), `CacheOnlyIsolationBreach` (`"cache_only_isolation_breach"`), and `UninstallRemovalUnconfirmed` (`"uninstall_removal_unconfirmed"`).
//!     - Exposes `const fn failure_domain(self) -> InstallCoordinatorFailureDomain`, mapping `Declaration`, `Composition`, and `InstallTimeScriptForbidden` to `DeclarationAndAdmission`; `ArtifactCeilingExceeded`, `StoreRootNonCoincidenceViolated`, `RedirectBackupMissing`, `HealthNotReady`, and `UninstallRemovalUnconfirmed` to `HostProvisioning`; and `CheckpointSequenceViolation` and `CacheOnlyIsolationBreach` to `CheckpointCustody`.
//! - Coordinator-local refusal payload `InstallCoordinatorRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secrets):
//!   - `Declaration(Box<CoordinatorDeclarationError>)` carrying `CoordinatorDeclarationError` from [`crate::declaration`] unchanged (boxed to keep enum width compact across variants).
//!   - `Composition(Box<InstallStageCompositionRefusal>)` carrying `InstallStageCompositionRefusal` from [`install_stage_port::acceptance`] unchanged (covering form-descriptor and cross-slot refusals over [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`]).
//!   - `InstallTimeScriptForbidden { entry_surface: OnboardingEntrySurface }` (`SI-02`, `IC-01`).
//!   - `ArtifactCeilingExceeded { actual_bytes: u64, max_bytes: u64 }` (`SI-04`, `IC-02`).
//!   - `StoreRootNonCoincidenceViolated { first_root: InstallStoreRootKind, second_root: Option<InstallStoreRootKind> }` (`Some(second_root)` when two logical store roots collide on disk; `None` when a store root collides with the local IPC endpoint, `SI-05`, `SI-14`).
//!   - `RedirectBackupMissing { scope: RedirectScopeKind }` (`SI-07`, `SI-08`, `IC-06`).
//!   - `HealthNotReady { observed_state: InstallHealthState, control_surface: InstallControlSurface }` (`SI-13`, `IC-08`).
//!   - `CheckpointSequenceViolation { expected_checkpoint: InstallCheckpointKind, observed_checkpoint: Option<InstallCheckpointKind> }` (`SI-15`, `SI-16`, `SI-17`, `IC-07`).
//!   - `CacheOnlyIsolationBreach { attempted_family: InstallStageInnerFamilyKind }` (`SI-19`, `SI-20`).
//!   - `UninstallRemovalUnconfirmed { policy: UninstallPreservationPolicy }` (`SI-18`).
//!   - Exposes `const fn kind(&self) -> InstallCoordinatorRefusalKind`, `const fn failure_domain(&self) -> InstallCoordinatorFailureDomain`, `const fn default_disposition(&self) -> InstallStageDisposition` (`PreEffectFailure` for `HealthNotReady` and `CheckpointSequenceViolation`; `ValueRefusal` for the remaining eight variants), and `fn inner_source(&self) -> Option<&(dyn std::error::Error + 'static)>` (`Some(err.as_ref())` on `Declaration` and `Composition`; `None` on direct refusal variants).
//! - Inner-family error confinement sum `InstallCoordinatorInnerError` (move-only `!Clone`, `!Copy`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secrets):
//!   - Confines every one of the `32` declared `InstallStageInnerFamilyKind::ALL` inner family errors unchanged inside uniquely owned `Box<...>` indirection (keeping enum size pointer-sized plus tag and preserving exact error-trait downcasting), ordered in exact `InstallStageInnerFamilyKind::ALL` declaration order:
//!     - Platform boundary (`3`): `PlatformPaths(Box<PlatformPathsError>)` ([`platform_paths_port::error`]), `Ipc(Box<IpcError>)` ([`ipc_port::error`]), and `ArtifactVerifier(Box<ArtifactVerifierError>)` ([`artifact_verifier_port::error`]).
//!     - Host service & redirect (`4`): `Lifecycle(Box<LifecycleError>)` ([`lifecycle_port::error`]), `CredentialStore(Box<CredentialStoreError>)` ([`credential_store_port::error`]), `Firewall(Box<FirewallError>)` ([`firewall_port::error`]), and `Redirect(Box<RedirectError>)` ([`redirect_port::error`]).
//!     - CAS, package-host & ingest (`3`): `Cas(Box<CasError>)` ([`cas_port::error`]), `PackageHost(Box<PackageHostError>)` ([`package_host_port::error`]), and `Ingest(Box<IngestError>)` ([`ingest_port::error`]).
//!     - Custody & identity (`4`): `Custody(Box<CustodyError>)` ([`custody_port::error`]), `PairingStage(Box<PairingStageError>)` ([`pairing_stage_port::error`]), `Wallet(Box<WalletError>)` ([`wallet_port::error`]), and `Identity(Box<IdentityError>)` ([`identity_port::error`]).
//!     - Settlement & claim (`4`): `Payment(Box<PaymentError>)` ([`payment_port::error`]), `Submission(Box<SubmissionError>)` ([`submission_port::error`]), `PublisherProof(Box<PublisherProofError>)` ([`publisher_proof_port::error`]), and `ClaimVerifier(Box<ClaimVerifierError>)` ([`claim_verifier_port::error`]).
//!     - Ledger & swarm (`5`): `Chain(Box<ChainError>)` ([`chain_port::error`]), `Storage(Box<StorageError>)` ([`storage_port::error`]), `Transport(Box<TransportError>)` ([`transport_port::error`]), `Discovery(Box<DiscoveryError>)` ([`discovery_port::error`]), and `SeedHost(Box<SeedHostError>)` ([`seed_host_port::error`]).
//!     - Cryptographic (`5`): `Hashing(Box<HashingError>)` ([`hashing_port::error`]), `Kdf(Box<KdfError>)` ([`kdf_port::error`]), `Signature(Box<SignatureError>)` ([`signature_port::error`]), `ChainForms(Box<ChainFormsError>)` ([`chain_forms_port::error`]), and `Envelope(Box<EnvelopeError>)` ([`envelope_port::error`]).
//!     - Process & custody (`4`): `Entropy(Box<EntropyError>)` ([`entropy_port::error`]), `Filesystem(Box<FilesystemError>)` ([`filesystem_port::error`]), `IdempotencyStore(Box<IdempotencyStoreError>)` ([`idempotency_store_port::error`]), and `AtRestCipher(Box<AtRestCipherError>)` ([`at_rest_cipher_port::error`]).
//!   - Implements `From<E> for InstallCoordinatorInnerError` for every one of the `32` inner family error types.
//!   - Exposes `const fn inner_family(&self) -> InstallStageInnerFamilyKind`, `fn disposition(&self) -> InstallStageDisposition` (projecting each inner family's four-arm `<Family>Disposition` onto the matching `InstallStageDisposition` variant), `fn as_std_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static)`, and `fn downcast_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, with `std::error::Error::source` returning `Some(self.as_std_error())`.
//!   - Rationale for omitting unconditional `PartialEq` on `InstallCoordinatorInnerError` and `InstallCoordinatorError`: several confined inner family errors (`ChainFormsError`, `IpcError`, `CredentialStoreError`, `RedirectError`, `CustodyError`, `ClaimVerifierError`) restrict `PartialEq` to `#[cfg(any(test, feature = "test-support"))]` because they hold secret-bearing single-use wrappers; callers and tests inspect `InstallCoordinatorError` via its closed-set metadata accessors, `InstallCoordinatorRefusal` equality, and typed `downcast_inner_error_ref` recovery.
//! - Coordinator error cause, named constructor parameters, and uniquely owned pointer-sized `InstallCoordinatorError` (`!Clone`, `!Copy`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secrets):
//!   - `InstallCoordinatorCause` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `Refusal(InstallCoordinatorRefusal)` and `InnerFamily(InstallCoordinatorInnerError)`.
//!   - `InstallCoordinatorRefusalErrorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub refusal: InstallCoordinatorRefusal, pub disposition_override: Option<InstallStageDisposition>, pub operation: Option<InstallOperationKind>, pub checkpoint: Option<InstallCheckpointKind> }`.
//!   - `InstallCoordinatorInnerErrorParams` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `{ pub inner: InstallCoordinatorInnerError, pub disposition_override: Option<InstallStageDisposition>, pub operation: Option<InstallOperationKind>, pub checkpoint: Option<InstallCheckpointKind> }`.
//!   - `InstallCoordinatorError`:
//!     - Boxes its private `InstallCoordinatorErrorInner` (`disposition: InstallStageDisposition`, `operation: Option<InstallOperationKind>`, `checkpoint: Option<InstallCheckpointKind>`, `cause: InstallCoordinatorCause`) behind uniquely owned `Box<InstallCoordinatorErrorInner>` so `std::mem::size_of::<InstallCoordinatorError>() == std::mem::size_of::<usize>()` stays pointer-sized (`< 128` bytes) across every `Result<_, InstallCoordinatorError>` return in `concrete-install-stage` without `Arc`/`Rc` sharing.
//!     - Constructed infallibly via `InstallCoordinatorError::from_refusal(params: InstallCoordinatorRefusalErrorParams) -> Self` and `InstallCoordinatorError::from_inner_error(params: InstallCoordinatorInnerErrorParams) -> Self`.
//!     - Exposes `const fn disposition(&self) -> InstallStageDisposition`, `const fn operation(&self) -> Option<InstallOperationKind>`, `const fn checkpoint(&self) -> Option<InstallCheckpointKind>`, `fn failure_domain(&self) -> InstallCoordinatorFailureDomain`, `fn inner_family(&self) -> Option<InstallStageInnerFamilyKind>`, `fn refusal(&self) -> Option<&InstallCoordinatorRefusal>`, `fn inner_error(&self) -> Option<&InstallCoordinatorInnerError>`, `fn downcast_inner_error_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, and `const fn safe_recovery_action(&self) -> InstallStageRecoveryAction`.
//!     - Exposes consuming family-error projection `pub fn into_install_stage_error(self, unconsumed_inputs: UnconsumedInstallStageInputs) -> InstallStageError` over [`install_stage_port::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], moving `unconsumed_inputs` intact into `InstallStageError` on `ValueRefusal` and `PreEffectFailure` while dropping and zeroizing `unconsumed_inputs` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `InstallCoordinatorRefusalErrorParamsOverrides` (`#[derive(Default)]`), `build_install_coordinator_refusal_error_params`, `InstallCoordinatorInnerErrorParamsOverrides` (`#[derive(Default)]`), `build_install_coordinator_inner_error_params`, `build_install_coordinator_error`, and `build_inner_install_coordinator_error` (with zero `Default` bounds on generic parameters and zero `port_substitute`).
//!
//! Branches (`InstallCoordinatorFailureDomain` and `InstallCoordinatorRefusalKind` canonical `Ord`, `ALL`, `name`, and `failure_domain`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `InstallCoordinatorFailureDomain::ALL` and `InstallCoordinatorRefusalKind::ALL` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every variant in strictly ascending `ALL` order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any variant of `InstallCoordinatorFailureDomain` or `InstallCoordinatorRefusalKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-REFUSAL-KIND-DOMAIN`: Condition: any variant of `InstallCoordinatorRefusalKind` is queried via `failure_domain(self)`.
//!   Decision: exhaustive `match` maps `Declaration`, `Composition`, and `InstallTimeScriptForbidden` to `DeclarationAndAdmission`; `ArtifactCeilingExceeded`, `StoreRootNonCoincidenceViolated`, `RedirectBackupMissing`, `HealthNotReady`, and `UninstallRemovalUnconfirmed` to `HostProvisioning`; and `CheckpointSequenceViolation` and `CacheOnlyIsolationBreach` to `CheckpointCustody`.
//!   Dependency: none.
//!   Outcome: returns the owning `InstallCoordinatorFailureDomain` (`InnerFamilyCall` is reserved exclusively for confined inner family errors).
//!
//! Branches (`InstallCoordinatorRefusal` projections, `inner_source`, and `Display`):
//! - `BRANCH-REFUSAL-PROJECTIONS`: Condition: any `InstallCoordinatorRefusal` variant is queried via `kind(&self)` or `failure_domain(&self)`.
//!   Decision: exhaustive `match` maps each payload variant 1-to-1 to its `InstallCoordinatorRefusalKind` and delegates `failure_domain` to `self.kind().failure_domain()`.
//!   Dependency: `InstallCoordinatorRefusalKind::failure_domain`.
//!   Outcome: returns the matching `InstallCoordinatorRefusalKind` or `InstallCoordinatorFailureDomain`.
//! - `BRANCH-REFUSAL-DEFAULT-DISPOSITION-PRE-EFFECT`: Condition: `default_disposition(&self)` is called on `InstallCoordinatorRefusal::HealthNotReady` or `InstallCoordinatorRefusal::CheckpointSequenceViolation`.
//!   Decision: exhaustive `match` classifies active-probe non-readiness (`SI-13`, `IC-08`) and checkpoint sequencing failures (`SI-15`, `IC-07`) as `InstallStageDisposition::PreEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `InstallStageDisposition::PreEffectFailure`.
//! - `BRANCH-REFUSAL-DEFAULT-DISPOSITION-VALUE`: Condition: `default_disposition(&self)` is called on `Declaration`, `Composition`, `InstallTimeScriptForbidden`, `ArtifactCeilingExceeded`, `StoreRootNonCoincidenceViolated`, `RedirectBackupMissing`, `CacheOnlyIsolationBreach`, or `UninstallRemovalUnconfirmed`.
//!   Decision: exhaustive `match` classifies declaration, composition, script, ceiling, store-coincidence, backup-precondition, `CacheOnly` isolation, and unconfirmed-uninstall refusals as `InstallStageDisposition::ValueRefusal` (`SI-01`–`SI-20`, `IC-01`–`IC-08`).
//!   Dependency: none.
//!   Outcome: returns `InstallStageDisposition::ValueRefusal`.
//! - `BRANCH-REFUSAL-INNER-SOURCE-NESTED`: Condition: `inner_source(&self)` is called on `InstallCoordinatorRefusal::Declaration(err)` or `InstallCoordinatorRefusal::Composition(err)`.
//!   Decision: surfaces the underlying `CoordinatorDeclarationError` or `InstallStageCompositionRefusal` unchanged as `&(dyn std::error::Error + 'static)`.
//!   Dependency: none.
//!   Outcome: returns `Some(err.as_ref())`.
//! - `BRANCH-REFUSAL-INNER-SOURCE-DIRECT`: Condition: `inner_source(&self)` is called on any of the eight direct coordinator refusal variants (`InstallTimeScriptForbidden` through `UninstallRemovalUnconfirmed`).
//!   Decision: reports no nested `std::error::Error` source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-REFUSAL-DISPLAY-REDACTED`: Condition: any `InstallCoordinatorRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: writes a concise secret-free diagnostic using closed identifier `name()` spellings (`InstallCoordinatorRefusalKind::name`, `OnboardingEntrySurface::name`, `InstallStoreRootKind::name`, `RedirectScopeKind::name`, `InstallHealthState::name`, `InstallControlSurface::name`, `InstallCheckpointKind::name`, `InstallStageInnerFamilyKind::name`, `UninstallPreservationPolicy::name`) or delegated `CoordinatorDeclarationError::fmt` / `InstallStageCompositionRefusal::fmt` without emitting raw secrets or bypass guidance (`XA-04`).
//!   Dependency: closed identifier `name()` methods, `CoordinatorDeclarationError::fmt`, `InstallStageCompositionRefusal::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes redacted diagnostic text and returns `std::fmt::Result`.
//!
//! Branches (`InstallCoordinatorInnerError` `From` conversions, `inner_family`, `disposition`, `as_std_error`, `downcast_ref`, `source`, and `Display`):
//! - `BRANCH-INNER-ERROR-FAMILY-MAPPING`: Condition: any of the `32` `InstallCoordinatorInnerError` variants (constructed via `From<InnerError>` or direct variant wrapping) is queried via `inner_family(&self)`.
//!   Decision: exhaustive `match` maps each of the `32` inner error variants 1-to-1 onto its declared `InstallStageInnerFamilyKind` in `InstallStageInnerFamilyKind::ALL` (`SI-01`–`SI-20`, `IC-01`–`IC-08`).
//!   Dependency: none.
//!   Outcome: returns the exact `InstallStageInnerFamilyKind`.
//! - `BRANCH-INNER-ERROR-DISPOSITION-PROJECTION`: Condition: any of the `32` `InstallCoordinatorInnerError` variants is queried via `disposition(&self)`.
//!   Decision: exhaustive `match` inspects the confined inner family error's `.disposition()` and maps each inner `<Family>Disposition::{ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure}` onto the identical `InstallStageDisposition` arm (`XA-04`).
//!   Dependency: each inner family error's `disposition(&self)` method across all `32` inner port error modules.
//!   Outcome: returns the matching concrete-independent `InstallStageDisposition`.
//! - `BRANCH-INNER-ERROR-DOWNCAST-MATCH`: Condition: `downcast_ref::<E>(&self)` is called with `E` matching the concrete inner family error type confined in `self`.
//!   Decision: delegates to `self.as_std_error().downcast_ref::<E>()` without moving or altering the confined inner error (`XA-04`).
//!   Dependency: `InstallCoordinatorInnerError::as_std_error` and `std::error::Error::downcast_ref`.
//!   Outcome: returns `Some(&inner_error)`.
//! - `BRANCH-INNER-ERROR-DOWNCAST-MISMATCH`: Condition: `downcast_ref::<E>(&self)` is called with `E` differing from the confined inner family error type.
//!   Decision: delegates to `self.as_std_error().downcast_ref::<E>()` and fails closed on type mismatch.
//!   Dependency: `InstallCoordinatorInnerError::as_std_error` and `std::error::Error::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-INNER-ERROR-SOURCE-AND-DISPLAY`: Condition: `std::error::Error::source(&self)` or `std::fmt::Display::fmt` is called on any `InstallCoordinatorInnerError` variant.
//!   Decision: `source` returns `Some(self.as_std_error())` preserving the inner family error unchanged; `Display` writes `self.inner_family().name()` and delegates to the confined inner error's secret-free `Display` without reading raw secret bytes (`XA-04`).
//!   Dependency: `InstallCoordinatorInnerError::inner_family`, `InstallStageInnerFamilyKind::name`, `InstallCoordinatorInnerError::as_std_error`, and inner `std::fmt::Display::fmt`.
//!   Outcome: returns `Some(inner)` from `source` or writes redacted inner-family diagnostic text from `Display`.
//!
//! Branches (`InstallCoordinatorError::from_refusal` and `InstallCoordinatorError::from_inner_error`):
//! - `BRANCH-COORDINATOR-ERROR-FROM-REFUSAL`: Condition: `InstallCoordinatorError::from_refusal(params)` is invoked with a coordinator-local `InstallCoordinatorRefusal`, optional `disposition_override`, optional `operation`, and optional `checkpoint`.
//!   Decision: selects `params.disposition_override.unwrap_or_else(|| params.refusal.default_disposition())` and seals `(disposition, params.operation, params.checkpoint, InstallCoordinatorCause::Refusal(params.refusal))` inside uniquely owned `Box<InstallCoordinatorErrorInner>`.
//!   Dependency: `InstallCoordinatorRefusal::default_disposition`.
//!   Outcome: returns pointer-sized `InstallCoordinatorError`.
//! - `BRANCH-COORDINATOR-ERROR-FROM-INNER`: Condition: `InstallCoordinatorError::from_inner_error(params)` is invoked with a confined `InstallCoordinatorInnerError`, optional `disposition_override`, optional `operation`, and optional `checkpoint`.
//!   Decision: selects `params.disposition_override.unwrap_or_else(|| params.inner.disposition())` and seals `(disposition, params.operation, params.checkpoint, InstallCoordinatorCause::InnerFamily(params.inner))` inside uniquely owned `Box<InstallCoordinatorErrorInner>`.
//!   Dependency: `InstallCoordinatorInnerError::disposition`.
//!   Outcome: returns pointer-sized `InstallCoordinatorError` confining the inner family error unchanged.
//!
//! Branches (`InstallCoordinatorError` accessors, `downcast_inner_error_ref`, and `safe_recovery_action`):
//! - `BRANCH-COORDINATOR-ERROR-METADATA-ACCESSORS`: Condition: `disposition`, `operation`, `checkpoint`, `failure_domain`, `inner_family`, `refusal`, or `inner_error` is called on `&InstallCoordinatorError`.
//!   Decision: reads the stored private fields in `self.inner` without mutation, returning `refusal.failure_domain()` and `None` inner family/error on `Refusal`, or `InstallCoordinatorFailureDomain::InnerFamilyCall`, `Some(inner.inner_family())`, `None` refusal, and `Some(inner)` on `InnerFamily`.
//!   Dependency: `InstallCoordinatorRefusal::failure_domain` and `InstallCoordinatorInnerError::inner_family`.
//!   Outcome: returns the exact stored secret-free coordinator error metadata.
//! - `BRANCH-COORDINATOR-ERROR-DOWNCAST-INNER`: Condition: `downcast_inner_error_ref::<E>(&self)` is called on `&InstallCoordinatorError`.
//!   Decision: delegates to `inner.downcast_ref::<E>()` when `self.inner.cause` is `InstallCoordinatorCause::InnerFamily(inner)`, and returns `None` when `self.inner.cause` is `InstallCoordinatorCause::Refusal(_)`.
//!   Dependency: `InstallCoordinatorInnerError::downcast_ref`.
//!   Outcome: returns `Some(&E)` iff `self` confines an inner family error of type `E`, and `None` otherwise.
//! - `BRANCH-COORDINATOR-ERROR-SAFE-RECOVERY-ACTION`: Condition: `safe_recovery_action(&self)` is called on any `InstallCoordinatorError` (`XA-04`).
//!   Decision: exhaustive `match` over `self.disposition()` maps `ValueRefusal` to `CorrectPlanOrInputs`, `PreEffectFailure` to `RetryWithRecoveredInputs`, `SettledPostEffectFailure` to `InspectSettledOutcomeOrCompensate`, and `AmbiguousInFlightFailure` to `WaitOrReconcileActiveLease`, matching [`install_stage_port::error`] member-source recovery classification with zero insecure bypasses.
//!   Dependency: none.
//!   Outcome: returns the deterministic safe `InstallStageRecoveryAction`.
//!
//! Branches (`InstallCoordinatorError::into_install_stage_error`):
//! - `BRANCH-PROJECT-VALUE-REFUSAL`: Condition: `self.disposition() == InstallStageDisposition::ValueRefusal`.
//!   Decision: moves `self` as uniquely owned `Box::new(self)` alongside `(operation, checkpoint)` and moved `unconsumed_inputs` into `InstallStageError::value_refusal_member` (`SI-11`, `IC-04`, `XA-04`).
//!   Dependency: `InstallStageError::value_refusal_member` from [`install_stage_port::error`].
//!   Outcome: returns `InstallStageError` (`ValueRefusal`, opaque `InstallCoordinatorError` source recoverable by reference, intact `unconsumed_inputs` recoverable by move).
//! - `BRANCH-PROJECT-PRE-EFFECT`: Condition: `self.disposition() == InstallStageDisposition::PreEffectFailure`.
//!   Decision: moves `self` as uniquely owned `Box::new(self)` alongside `(operation, checkpoint)` and moved `unconsumed_inputs` into `InstallStageError::pre_effect_member` (`SI-11`, `SI-15`, `IC-07`, `XA-04`).
//!   Dependency: `InstallStageError::pre_effect_member` from [`install_stage_port::error`].
//!   Outcome: returns `InstallStageError` (`PreEffectFailure`, opaque `InstallCoordinatorError` source recoverable by reference, intact `unconsumed_inputs` recoverable by move).
//! - `BRANCH-PROJECT-SETTLED-POST-EFFECT`: Condition: `self.disposition() == InstallStageDisposition::SettledPostEffectFailure`.
//!   Decision: drops `unconsumed_inputs` (triggering zeroize-on-drop on any secret-backed `SingleUseWrapper`) and moves `Box::new(self)` alongside `(operation, checkpoint)` into `InstallStageError::settled_post_effect_member` so post-effect errors carry zero unconsumed inputs (`SI-15`, `IC-07`, `XA-04`).
//!   Dependency: `InstallStageError::settled_post_effect_member` from [`install_stage_port::error`].
//!   Outcome: returns `InstallStageError` (`SettledPostEffectFailure`, opaque `InstallCoordinatorError` source recoverable by reference, empty `UnconsumedInstallStageInputs`).
//! - `BRANCH-PROJECT-AMBIGUOUS-IN-FLIGHT`: Condition: `self.disposition() == InstallStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: drops `unconsumed_inputs` (triggering zeroize-on-drop on any secret-backed `SingleUseWrapper`) and moves `Box::new(self)` alongside `(operation, checkpoint)` into `InstallStageError::ambiguous_in_flight_member` so unsettled in-flight errors carry zero unconsumed inputs (`SI-15`, `IC-07`, `XA-04`).
//!   Dependency: `InstallStageError::ambiguous_in_flight_member` from [`install_stage_port::error`].
//!   Outcome: returns `InstallStageError` (`AmbiguousInFlightFailure`, opaque `InstallCoordinatorError` source recoverable by reference, empty `UnconsumedInstallStageInputs`).
//!
//! Branches (`InstallCoordinatorError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-COORDINATOR-ERROR-DISPLAY-REDACTED`: Condition: any `InstallCoordinatorError` is formatted via `std::fmt::Display`.
//!   Decision: formats `InstallStageIdentifier::Coordinator.name()`, `disposition.name()`, `failure_domain().name()`, optional `operation.name()` and `checkpoint.name()`, `safe_recovery_action().name()`, and either the redacted `InstallCoordinatorRefusal` or `InstallCoordinatorInnerError` display summary without reading raw secret bytes or suggesting insecure bypasses (`SI-11`, `IC-04`, `XA-04`).
//!   Dependency: `InstallStageIdentifier::name`, `InstallStageDisposition::name`, `InstallCoordinatorFailureDomain::name`, `InstallOperationKind::name`, `InstallCheckpointKind::name`, `InstallStageRecoveryAction::name`, `InstallCoordinatorRefusal::fmt`, and `InstallCoordinatorInnerError::fmt`.
//!   Outcome: writes secret-free actionable diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-COORDINATOR-ERROR-SOURCE-INNER`: Condition: `std::error::Error::source(&self)` is called when `self.inner.cause` is `InstallCoordinatorCause::InnerFamily(inner)`.
//!   Decision: returns `Some(inner.as_std_error())` so standard error-chain traversal reaches the confined inner family error unchanged.
//!   Dependency: `InstallCoordinatorInnerError::as_std_error`.
//!   Outcome: returns `Some(inner_std_error)`.
//! - `BRANCH-COORDINATOR-ERROR-SOURCE-REFUSAL`: Condition: `std::error::Error::source(&self)` is called when `self.inner.cause` is `InstallCoordinatorCause::Refusal(refusal)`.
//!   Decision: delegates to `refusal.inner_source()` returning `Some(err)` on `Declaration` and `Composition` and `None` on direct coordinator refusals.
//!   Dependency: `InstallCoordinatorRefusal::inner_source`.
//!   Outcome: returns `Some(nested_error)` or `None`.

mod coordinator_error;
mod identifiers_and_refusal;
mod inner_error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_coordinator_error;
#[cfg(test)]
mod test_inner_errors;

pub use self::interface::{
    InstallCoordinatorCause, InstallCoordinatorError, InstallCoordinatorFailureDomain,
    InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams, InstallCoordinatorRefusal,
    InstallCoordinatorRefusalErrorParams, InstallCoordinatorRefusalKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    InstallCoordinatorInnerErrorParamsOverrides, InstallCoordinatorRefusalErrorParamsOverrides,
    build_inner_install_coordinator_error, build_install_coordinator_error,
    build_install_coordinator_inner_error_params, build_install_coordinator_refusal_error_params,
};
