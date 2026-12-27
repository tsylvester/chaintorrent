//! Persistent keyring custody process-boundary adapter implementing `Send`-future `ICustodyPort::invoke` (`Fresh` and `ResumeByKey`) for `CustodyIdentifier::Keyring` (`CustodyBlobVersion::V1`) with `DeviceRole::Root` confinement, `IW-02`/`IW-04` re-derived public-key and held-envelope decryption checks before retiring old blobs and wrapping keys, `IW-05` `RecoverRootFromHolderSeed` and non-breaking `E-UX-05` backup-export presence enforcement on `ReadCustodiedMaterial` (`9_u8`) with zero `custody-port` API churn (`R-PORT-COMPAT`), untrusted custody blob framing admission (`fuzz/fuzz_targets/adapter.rs`), and secret-free direct `tracing` spans and events with zero measured durations verified in `#[cfg(test)]` via `telemetry-capture/capture`.
//!
//! Cross-references:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::credential_forms`]
//! - [`protocol_products::envelope_and_pop_forms`]
//! - [`entropy_port::declaration`]
//! - [`entropy_port::error`]
//! - [`entropy_port::port`]
//! - [`entropy_port::call`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//! - [`filesystem_port::call`]
//! - [`filesystem_port::reconcile`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`idempotency_store_port::port`]
//! - [`idempotency_store_port::call`]
//! - [`at_rest_cipher_port::declaration`]
//! - [`at_rest_cipher_port::error`]
//! - [`at_rest_cipher_port::port`]
//! - [`at_rest_cipher_port::call`]
//! - [`kdf_port::declaration`]
//! - [`kdf_port::error`]
//! - [`kdf_port::port`]
//! - [`kdf_port::call`]
//! - [`signature_port::declaration`]
//! - [`signature_port::error`]
//! - [`signature_port::port`]
//! - [`signature_port::call`]
//! - [`chain_port::ledger_views`]
//! - [`chain_port::declaration`]
//! - [`chain_port::error`]
//! - [`chain_port::port`]
//! - [`chain_port::call`]
//! - [`chain_port::quorum_view`]
//! - [`credential_store_port::declaration`]
//! - [`credential_store_port::error`]
//! - [`credential_store_port::port`]
//! - [`credential_store_port::call`]
//! - [`credential_store_port::reconcile`]
//! - [`custody_port::declaration`]
//! - [`custody_port::error`]
//! - [`custody_port::port`]
//! - [`custody_port::acceptance`]
//! - [`custody_port::call`]
//! - [`custody_port::reconcile`]
//!
//! This terminal adapter folder sits at the top of `adapter-custody-keyring` directly above [`crate::settings`], [`crate::declaration`], [`crate::error`], [`custody_port::port`], and the eight declared inner family-port call and reconciliation surfaces (`credential-store-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `entropy-port`, `kdf-port`, `signature-port`, and `chain-port`), with zero production edges to sibling concretes or adapters and composition-root-only production imports.
//! All production types omit `Default` so composition roots construct validated `KeyringCustodySettings`, holder-scoped inner family-port `CallDeps`, and the OS-mediated `XA-02` backup-export presence verifier explicitly, while `#[derive(Default)]` appears strictly on `#[cfg(any(test, feature = "test-support"))]` `*Overrides` structs.
//! Every secret-bearing input and output stays inside `SecretWrapper` ([`boundary_wrappers::secret_wrapper`]), move-only `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]), move-only `IssuanceSecretProduct` ([`protocol_products::credential_forms`]), or `EnvelopeSecretKeyProduct` ([`protocol_products::envelope_and_pop_forms`]), scrubbing transient buffers with `zeroize` on drop, holding zero lock guard or borrowed cell across `.await`, refusing `SecretCustodyClass::MemoryOnly` secrets (`DecryptedCredential`, `PieceGroupKey`, un-erased `C12-MP` setup `R_Z`, `Q17g` `dk_pair` and coin `m`) and `Q17g` pairwise sync algebras fail-closed, and recovering all unconsumed wrappers by move on pre-custody refusals (`CR-07@v4`, `XA-04`).
//! Under the concluded `IW-05` fresh-profile `Root` recovery architecture (`R-PORT-COMPAT`), the user-facing `.ctrecovery.json` (`v1`), `Argon2id`, offline kit, and fail-closed `S0`–`S9` restore workflow lives in `apps/daemon` and `concrete-identity-stage` above committed `ICustodyPort::invoke`, while this adapter implements `RecoverRootFromHolderSeed` (`7_u8`) over already-materialized `holder_seed: SecretWrapper` and `CustodyRecoveryMode` and enforces the non-breaking `E-UX-05` check requiring `DeviceRole::Root` plus `XA-02` local presence on `ReadCustodiedMaterial` (`9_u8`) for backup export of `HolderSeed` and `PublisherDerivationSeed`.
//!
//! Requirements:
//! - `IW-02@v4`
//! - `IW-04@v4`
//! - `IW-05@v4`
//! - `CR-05@v3`
//! - `CR-07@v4`
//! - `SI-05@v3`
//! - `PR-04@v3`
//! - `XA-03@v3`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05`
//!
//! Architectural surface and owned types (strictly data-only boundary structs and single-class adapter surface, zero production `Default`, zero `unsafe`, zero leaked OS keystore, filesystem, or vendor handles, zero measured durations):
//! - Custody blob framing constants and untrusted blob-frame boundary codec (`IW-02@v4`, `CR-07@v4`):
//!   - `CUSTODY_BLOB_FRAME_LENGTH_PREFIX_BYTES` (`4_usize`, big-endian `u32` ciphertext-length field following the fixed `CUSTODY_BLOB_HEADER_WIRE_BYTES` = `152`-byte header from [`custody_port::declaration`]), `CUSTODY_BLOB_FRAME_PREFIX_BYTES` (`156_usize`, exact header plus length-prefix width), and `MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES` (`16_usize`, minimum authenticated ciphertext width rejecting truncated or tagless frames).
//!   - `CustodyBlobFrame` (`Clone`, metadata-only `std::fmt::Debug` rendering `header` and ciphertext byte length without echoing raw bytes, `PartialEq`, `Eq`, omitting production `Default`), exposing private `header: CustodyBlobHeader` and `ciphertext_bytes: Vec<u8>` with read-only getters `const fn header(&self) -> &CustodyBlobHeader` and `fn ciphertext_bytes(&self) -> &[u8]`, constructed in production exclusively through `encode_custody_blob_frame` and `decode_custody_blob_frame`.
//!   - Standalone four-slot untrusted blob-frame decoder `decode_custody_blob_frame(deps: &DecodeCustodyBlobFrameDeps, params: DecodeCustodyBlobFrameParams, payload: &[u8]) -> DecodeCustodyBlobFrameReturn` (`Result<CustodyBlobFrame, KeyringCustodyError>`, `DecodeCustodyBlobFrameFn`, fieldless `DecodeCustodyBlobFrameDeps {}`, `DecodeCustodyBlobFrameParams { pub max_custody_blob_bytes: usize, pub expected_device_role: DeviceRole, pub readable_blob_versions: BTreeSet<CustodyBlobVersion>, pub expected_record_kind: Option<CustodyRecordKind> }`).
//!   - Standalone four-slot blob-frame encoder `encode_custody_blob_frame(deps: &EncodeCustodyBlobFrameDeps, params: EncodeCustodyBlobFrameParams, payload: EncodeCustodyBlobFramePayload) -> EncodeCustodyBlobFrameReturn` (`Result<Vec<u8>, KeyringCustodyError>`, `EncodeCustodyBlobFrameFn`, fieldless `EncodeCustodyBlobFrameDeps {}`, `EncodeCustodyBlobFrameParams { pub max_custody_blob_bytes: usize }`, `EncodeCustodyBlobFramePayload { pub header: CustodyBlobHeader, pub ciphertext_bytes: Vec<u8> }`).
//!   - Rationale: exposing bounded `decode_custody_blob_frame` on the adapter's public surface allows `fuzz/fuzz_targets/adapter.rs` to fuzz untrusted on-disk custody blob framing through the public and `test-support` surface alone (`XA-01`, `IW-02@v4`, `CR-07@v4`) while keeping filesystem and keystore internals private.
//! - Non-breaking `E-UX-05` OS-mediated `XA-02` backup-export local-presence collaborator trait (preserving zero `custody-port` API churn `R-PORT-COMPAT`):
//!   - `BackupExportPresenceParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub device_role: DeviceRole, pub record_kind: CustodyRecordKind, pub user_presence_mode: CustodyUserPresenceMode, pub prompt_deadline_millis: u64 }`) and fieldless `BackupExportPresencePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `BackupExportPresenceReturn = Result<(), KeyringBackupExportPresenceReason>` (over `KeyringBackupExportPresenceReason` from [`crate::error`]), `BackupExportPresenceFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = BackupExportPresenceReturn> + Send + 'a>>`, and `SharedBackupExportPresenceVerifier = std::sync::Arc<dyn IBackupExportPresenceVerifier>`.
//!   - `IBackupExportPresenceVerifier: Send + Sync` (cohesive `dyn`-compatible 3-arity trait declaring `fn verify_backup_export_presence<'a>(&'a self, params: BackupExportPresenceParams, payload: BackupExportPresencePayload) -> BackupExportPresenceFuture<'a>`).
//!   - Rationale: injecting `IBackupExportPresenceVerifier` at composition time enforces `E-UX-05` (`DeviceRole::Root` plus `XA-02` local presence on `ReadCustodiedMaterial` `9_u8` for `HolderSeed` and `PublisherDerivationSeed` backup export) without adding any field, variant, or method to committed `custody-port` (`R-PORT-COMPAT`).
//! - Adapter dependency bundle, constructor parameters, and single-class adapter `KeyringCustodyAdapter` (omitting production `Default`, holding zero `HashMap`/`HashSet` and zero lock guards across `.await`):
//!   - `KeyringCustodyInnerPortSelectors` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) naming the selected inner family-port identifiers and holder-scoped plan parameters wired by the composition root across `CredentialStoreIdentifier`, `FilesystemIdentifier`, `IdempotencyStoreIdentifier`, `AtRestCipherIdentifier`, `EntropyIdentifier`, `KdfIdentifier`, `SignatureIdentifier`, and optional `ChainIdentifier`.
//!   - `SharedFilesystemPort = std::sync::Arc<dyn IFilesystemPort>` (used strictly for the injected holder-scoped filesystem port collaborator handle, never for errors, `SecretWrapper`, or `SingleUseWrapper`) and `KeyringCustodyAdapterDeps` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`), holding strictly the eight declared inner family-port dependencies (`CredentialStoreCallDeps`, owned holder-scoped `SharedFilesystemPort` handle and `FilesystemDeclaration` constructing `CallFilesystemDeps<'port>` per call, `IdempotencyStoreCallDeps`, `AtRestCipherCallDeps`, `EntropyCallDeps`, `KdfCallDeps`, `SignatureCallDeps`, optional `ChainCallDeps`) plus `backup_export_presence: SharedBackupExportPresenceVerifier`.
//!   - `KeyringCustodyAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `{ pub settings: KeyringCustodySettings, pub selectors: KeyringCustodyInnerPortSelectors }` over [`crate::settings`]).
//!   - `KeyringCustodyAdapterTryNewReturn = Result<KeyringCustodyAdapter, KeyringCustodyError>` and `KeyringCustodyAdapter` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`), constructed via `KeyringCustodyAdapter::try_new(deps: KeyringCustodyAdapterDeps, params: KeyringCustodyAdapterParams) -> KeyringCustodyAdapterTryNewReturn`, exposing `fn declaration(&self) -> &CustodyMemberDeclaration` (projected via `declare_keyring_custody_member` from [`crate::declaration`]) and `fn settings(&self) -> &KeyringCustodySettings`, and implementing `ICustodyPort` from [`custody_port::port`].
//! - Direct secret-free `tracing` instrumentation (`RO-04`, `RO-05`):
//!   - Target `"adapter_custody_keyring::adapter"`; every `ICustodyPort::invoke` runs inside span `custody_keyring_invoke` carrying closed identifiers (`member_identifier`, `operation_kind`, `device_role`, `envelope_mode`, `idempotency_key_scope`), and every inner port call runs inside child span `custody_keyring_inner_port` carrying `inner_port_family` and `operation_kind`.
//!   - Every outcome emits a structured `tracing` event inside its span; error events record `disposition`, `failed_capability`, `recovery_action`, `failure_category`, and closed refusal/cause identifiers rendered strictly via `name()` and closed form descriptors with zero raw secret bytes and zero raw blob payloads.
//!   - Every elapsed call deadline (`KeyringDeadlineTarget`), reached operational ceiling (`max_custody_blob_bytes`, `max_entitlement_envelopes_per_holder`, `max_upgrade_held_envelope_suites`, `max_upgrade_entitlement_envelopes_per_run`, `max_recovery_envelopes_per_call`), and lapsed lease emits a structured `tracing` event naming the governing `KeyringCustodySettingsField::name` setting and configured limit, with zero measured, stored, or reported durations (`std::time::Instant::now()`, `.elapsed()`, `duration_millis`, `duration_micros`, or telemetry-only `MonotonicSample` forbidden).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for `DecodeCustodyBlobFrameDeps`, `DecodeCustodyBlobFrameParams`, `EncodeCustodyBlobFrameDeps`, `EncodeCustodyBlobFrameParams`, `EncodeCustodyBlobFramePayload`, `BackupExportPresenceParams`, `BackupExportPresencePayload`, `KeyringCustodyInnerPortSelectors`, `KeyringCustodyAdapterDeps` (taking handed inner call deps ahead of overrides), `KeyringCustodyAdapterParams`, and `CustodyBlobFrameRegressionCase`.
//!   - Standalone function mocks `mock_decode_custody_blob_frame` and `mock_encode_custody_blob_frame` matching their `*Fn` signatures with zero extra parameters.
//!   - Configurable `IBackupExportPresenceVerifier` test substitute (`StubBackupExportPresenceVerifier`) admitting deterministic approval or any `KeyringBackupExportPresenceReason` refusal without OS dialogs.
//!   - Named `proptest` strategy alias `CustodyBlobFrameBytesStrategy` and shrinking malformed-blob-frame generator `arb_malformed_custody_blob_frame_bytes` (composing empty slices, truncated `< 156`-byte frames, oversized `> max_custody_blob_bytes` frames, unrecognized `CustodyBlobVersion` tags, invalid header wire codes, `Reader` headers carrying `Root`-only records or derivation branches, mismatched ciphertext-length prefixes, tagless `< 16`-byte ciphertexts, and trailing garbage bytes) paired with persisted `CustodyBlobFrameRegressionCase` replay in unit tests.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/adapter.rs` in `packages/adapter-custody-keyring/fuzz` exercising `decode_custody_blob_frame` strictly through the public and `test-support` surface, seeded from `arb_malformed_custody_blob_frame_bytes` with reduced failing inputs persisted as `CustodyBlobFrameRegressionCase` fixtures replayed by unit tests.
//! - Contract runners and instrumentation verification in `#[cfg(test)]`:
//!   - Executes `run_custody_producer_contract` and `run_custody_consumer_contract` from [`custody_port::call`] and `run_custody_port_contract` from `custody-port/port_substitute` (via a `KeyringCustodyContractSubjectFactory` implementing `ICustodyPortContractSubjectFactory` and `ICustodyPortContractFaultController` over inner `port_substitute`s and real declared inner in-process concretes `concrete-kdf-{kmac256,blake3-keyed}` and `concrete-signature-{ml-dsa-87,ml-dsa-65,p256,secp256k1}` wired strictly in `[dev-dependencies]`).
//!   - Captures and asserts secret-free `tracing` spans, outcome events, deadline/bound/lapsed-lease setting-named events, and absence of duration fields exclusively via `telemetry-capture/capture` declared strictly in `[dev-dependencies]` (zero production dependency, zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`).
//!
//! Branches (`decode_custody_blob_frame` and `encode_custody_blob_frame`):
//! - `BRANCH-BLOB-FRAME-ENCODE-VALID-OR-REFUSED`:
//!   Condition: `encode_custody_blob_frame` receives a `CustodyBlobHeader` and `ciphertext_bytes` within `MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES` and `params.max_custody_blob_bytes` (or outside those bounds).
//!   Decision: enforces `ciphertext_bytes.len() >= MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES` and checked `CUSTODY_BLOB_FRAME_PREFIX_BYTES + ciphertext_bytes.len() <= params.max_custody_blob_bytes` via `usize::checked_add` and `u32::try_from`; emits `[header.encode_wire() || be_u32(ciphertext_len) || ciphertext_bytes]` on valid input or fails closed with `KeyringBlobFramingReason::{CiphertextLengthInvalid, OversizedPayload}` (`IW-02@v4`, `CR-07@v4`).
//!   Dependency: `CustodyBlobHeader::encode_wire` from [`custody_port::declaration`] and `KeyringCustodyError::new` from [`crate::error`].
//!   Outcome: returns `Ok(Vec<u8>)` or `Err(KeyringCustodyError)` (`ValueRefusal`, `KeyringCustodyCause::BlobFraming`, empty `CustodyUnconsumedInputs`).
//! - `BRANCH-BLOB-FRAME-DECODE-TRUNCATED-OR-OVERSIZED`:
//!   Condition: `payload.len() < CUSTODY_BLOB_FRAME_PREFIX_BYTES` or `payload.len() > params.max_custody_blob_bytes`.
//!   Decision: rejects empty, truncated, or oversized untrusted on-disk frames before decoding header bytes or allocating payload buffers (`IW-02@v4`, `CR-07@v4`).
//!   Dependency: `KeyringCustodyError::new` from [`crate::error`].
//!   Outcome: returns `Err(KeyringCustodyError)` (`ValueRefusal`, `KeyringBlobFramingReason::TruncatedFrame` or `OversizedPayload`, empty `CustodyUnconsumedInputs`).
//! - `BRANCH-BLOB-FRAME-DECODE-HEADER-VERSION-OR-ROLE-MISMATCH`:
//!   Condition: frame length is within bounds, and `CustodyBlobHeader::decode_wire(&payload[..CUSTODY_BLOB_HEADER_WIRE_BYTES])` fails, `header.blob_version()` is absent from `params.readable_blob_versions`, `header.device_role() != params.expected_device_role`, or `params.expected_record_kind` disagrees with `header.record_kind()`.
//!   Decision: refuses malformed headers, unreadable blob versions, role-mismatched headers, or record-kind spoofing ahead of ciphertext inspection (`IW-02@v4`, `IW-04@v4`, `CR-07@v4`).
//!   Dependency: `CustodyBlobHeader::decode_wire` from [`custody_port::declaration`] and `KeyringCustodyError::new` from [`crate::error`].
//!   Outcome: returns `Err(KeyringCustodyError)` (`ValueRefusal`, `KeyringCustodyCause::Declaration` or `BlobFraming` with `VersionHeaderMismatch` / `AuthenticatedDataConflict`).
//! - `BRANCH-BLOB-FRAME-DECODE-CIPHERTEXT-LENGTH-MISMATCH`:
//!   Condition: header passes validation, and the big-endian `u32` length prefix is `< MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES` or disagrees with `payload.len() - CUSTODY_BLOB_FRAME_PREFIX_BYTES`.
//!   Decision: refuses truncated, tagless, or trailing-byte frames fail-closed without passing corrupt slices to `at-rest-cipher-port` (`IW-02@v4`, `CR-07@v4`).
//!   Dependency: `KeyringCustodyError::new` from [`crate::error`].
//!   Outcome: returns `Err(KeyringCustodyError)` (`ValueRefusal`, `KeyringBlobFramingReason::CiphertextLengthInvalid`).
//! - `BRANCH-BLOB-FRAME-DECODE-VALID`:
//!   Condition: frame length, header wire decoding, readable version, device role, optional expected record kind, and ciphertext length prefix all hold.
//!   Decision: constructs `CustodyBlobFrame` preserving the decoded `CustodyBlobHeader` and authenticated ciphertext bytes for `at-rest-cipher-port` `Open` (`IW-02@v4`, `CR-07@v4`).
//!   Dependency: `CustodyBlobHeader::decode_wire` from [`custody_port::declaration`].
//!   Outcome: returns `Ok(CustodyBlobFrame)`.
//!
//! Branches (`KeyringCustodyAdapter::try_new`, `declaration`, and `settings`):
//! - `BRANCH-ADAPTER-TRY-NEW-MISSING-INNER-PORT-SELECTION`:
//!   Condition: any required map-backed inner family-port identifier named in `params.selectors` (`credential_store`, `idempotency_store`, `at_rest_cipher`, `entropy`, `kdf`, `signature`, or configured optional `chain`) is absent from its corresponding `CallDeps` map in `deps`, or `deps.filesystem_declaration.identifier() != params.selectors.filesystem`.
//!   Decision: fails closed ahead of returning an adapter handle so missing or mismatched composition-root wiring surfaces immediately with zero partial state (`IW-02@v4`, `XA-04`).
//!   Dependency: `BTreeMap::contains_key`, `FilesystemDeclaration::identifier` from [`filesystem_port::declaration`], `ChainCallDeps::has_chain` from [`chain_port::call`], and `KeyringCustodyError::new` from [`crate::error`].
//!   Outcome: returns `Err(KeyringCustodyError)` (`PreEffectFailure`, `KeyringCustodyCause::Declaration` or inner-port wiring refusal).
//! - `BRANCH-ADAPTER-TRY-NEW-VALID`:
//!   Condition: all required map-backed inner family-port identifiers in `params.selectors` are registered in `deps` and `deps.filesystem_declaration.identifier() == params.selectors.filesystem`.
//!   Decision: projects `CustodyMemberDeclaration` via `declare_keyring_custody_member` over `&params.settings`, stores immutable validated settings, declaration, selectors, inner family-port dependencies (`CallDeps`, `SharedFilesystemPort`, and `FilesystemDeclaration`), and `backup_export_presence`, and exposes read-only `declaration(&self)` and `settings(&self)` accessors (`IW-02@v4`, `IW-04@v4`, `IW-05@v4`, `CR-07@v4`).
//!   Dependency: `declare_keyring_custody_member` from [`crate::declaration`].
//!   Outcome: returns `Ok(KeyringCustodyAdapter)`.
//!
//! Branches (`ICustodyPort::invoke` on `KeyringCustodyAdapter` — pre-custody admission, key-scope, and deadline/telemetry guards):
//! - `BRANCH-INVOKE-REFUSE-KEY-SCOPE-OR-READ-ONLY-RESUME`:
//!   Condition: `payload.idempotency_key.scope_kind()` disagrees with `params.plan_params.execution_scope()` (including `IdempotencyScopeKind::SagaRun`), or `payload.envelope` is `CustodyInvocationEnvelope::ResumeByKey` on read-only `ReadCustodiedMaterial` (`9_u8`).
//!   Decision: refuses invalid key scope or read-only key resume before touching any inner port, records a secret-free refusal event in span `custody_keyring_invoke`, and recovers all unconsumed wrappers from `payload` by move (`IW-02@v4`, `CR-07@v4`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `CustodyPortPayload::into_unconsumed_inputs` from [`custody_port::port`] and `CustodyError::new` from [`custody_port::error`].
//!   Outcome: resolves to `Err(CustodyError)` (`ValueRefusal`, `InvalidExecutionIdempotencyKey` or `MissingInFlightResumeRecord`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-REFUSE-PRE-DECODE-ACCEPTANCE-OR-RECEIPT`:
//!   Condition: `payload.envelope` is `CustodyInvocationEnvelope::Fresh(input)`, and `input.project_input_form(...)` fails, `accept_custody(&CustodyAcceptanceDeps, ...)` against `self.declaration()` fails (including `SecretCustodyClass::MemoryOnly`, OS `WrappingKey`, `Q17g` pairwise algebras, or `Reader` `Root`-only attempts), or any inbound product wrapper fails borrow-only `decode_receipt` / `inspect_for_receipt` (including `PersistEntitlementEnvelope` `parameter_set_digest` mismatch or `StoreErasedRzIssuanceSecret` `expected_parameter_set_digest` mismatch).
//!   Decision: fails closed before acquiring a lease or invoking inner ports, emits a secret-free refusal event in span `custody_keyring_invoke`, and returns all unconsumed `SecretWrapper`, `EnvelopeSecretKeyProduct`, `IssuanceSecretProduct`, and `SingleUseWrapper` inputs intact by move (`IW-02@v4`, `IW-04@v4`, `IW-05@v4`, `CR-07@v4`, `XA-04`, `RO-04`, `RO-05`).
//!   Dependency: `CustodyFamilyInput::project_input_form` from [`custody_port::port`], `accept_custody` from [`custody_port::acceptance`], product `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`], and `CustodyError::new` from [`custody_port::error`].
//!   Outcome: resolves to `Err(CustodyError)` (`ValueRefusal`, intact `CustodyRefusalDetail`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-LEASE-CONFLICT-KEY-MISMATCH-OR-REPLAY`:
//!   Condition: on an irreversible operation, `call_idempotency_store` (`AcquireStageLease` on `Fresh` or `ResumeStageByKey` on `ResumeByKey`) returns `LiveLeaseConflict`, `KeyPayloadMismatch`, `ReplayedFailure`, or `SettledReplay` matching the request `InputFingerprint`.
//!   Decision: refuses active lease contention or payload mismatch with moved unconsumed inputs on `Fresh`, surfaces `ReplayedFailure` with empty unconsumed inputs, or returns the settled `CustodyFamilyOutput` on matching `SettledReplay` without repeating custody mutations; emits a structured `tracing` event naming `lease_ttl_millis` on lapsed-lease reclamation (`XA-03@v3`, `IW-02@v4`, `RO-04`, `RO-05`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `KeyringCustodyError::new` from [`crate::error`], and `CustodyError::new` from [`custody_port::error`].
//!   Outcome: resolves to `Ok(CustodyFamilyOutput)` on matching settled replay or `Err(CustodyError)` (`PreEffectFailure` on `LiveLeaseConflict`, `ValueRefusal` on `KeyPayloadMismatch` or `ReplayedFailure`).
//! - `BRANCH-INVOKE-INNER-PORT-ERROR-OR-DEADLINE-EXPIRED`:
//!   Condition: any inner family-port call (`credential-store-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `entropy-port`, `kdf-port`, `signature-port`, or `chain-port`) returns a family error or exceeds its configured `*_call_deadline_millis` ceiling under `tokio::time::timeout`.
//!   Decision: wraps the inner family error unchanged inside `KeyringCustodyCause::{CredentialStore, Filesystem, IdempotencyStore, AtRestCipher, Entropy, Kdf, Signature, Chain}` or constructs `KeyringCustodyCause::CallDeadlineExpired { target, deadline_millis }`, emits a secret-free structured event naming the governing `KeyringCustodySettingsField::name` deadline setting (zero measured elapsed duration), maps pre-custody failures to `PreEffectFailure` with moved `CustodyUnconsumedInputs` and in-flight failures to `AmbiguousInFlightFailure` with empty `CustodyUnconsumedInputs`, and converts via `KeyringCustodyError::into_custody_error` (`IW-02@v4`, `CR-05@v3`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `XA-04`, `RO-04`, `RO-05`).
//!   Dependency: `tokio::time::timeout`, inner family `call_*` entrypoints, and `KeyringCustodyError::into_custody_error` from [`crate::error`].
//!   Outcome: resolves to `Err(CustodyError)` carrying opaque `KeyringCustodyError` preserving the exact inner family error or deadline ceiling unchanged.
//!
//! Branches (`ICustodyPort::invoke` on `KeyringCustodyAdapter` — provisioning, issuance, and entitlement custody operations):
//! - `BRANCH-INVOKE-PROVISION-ROOT-AUTHORITY`:
//!   Condition: `Fresh` `ProvisionRootAuthority` (`1_u8`) on `DeviceRole::Root` passes validation and acquires its fenced lease.
//!   Decision: obtains or creates the active OS keystore wrapping key via `call_credential_store` (`StoreWrappingKey` / `LoadWrappingKey`) and fresh salts via `call_entropy`, derives deterministic root signing, Day-1 `ML-DSA-87` PQ-anchor, and optional publisher-seed keys via `call_kdf` and `call_signature`, seals each `CustodyBlobVersion::V1` blob via `call_at_rest_cipher` (`Seal`) bound to its `152`-byte `CustodyBlobHeader` AAD, persists encoded frames atomically via `call_filesystem` under `blob_store_relative_subdir`, settles the lease via `call_idempotency_store`, scrubs transient buffers, and emits a secret-free outcome event (`IW-02@v4`, `IW-04@v4`, `IW-05@v4`, `CR-05@v3`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_credential_store`, `call_entropy`, `call_kdf`, `call_signature`, `call_at_rest_cipher`, `call_filesystem`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::ProvisionRootAuthority(..))`.
//! - `BRANCH-INVOKE-PROVISION-DEVICE-AND-ENVELOPE-SECRETS`:
//!   Condition: `Fresh` `ProvisionDeviceAndEnvelopeSecrets` (`2_u8`) on `DeviceRole::Root` or `DeviceRole::Reader` passes validation and acquires its fenced lease.
//!   Decision: provisions the per-device `ML-DSA-87` signer (`DeviceMlDsa87SignerKey`) and every supplied non-pairwise `RecipientEnvelopeAlgebra` secret key (`primary_envelope_secret` plus `additional_envelope_secrets`), sealing each blob via `call_at_rest_cipher` and persisting atomically via `call_filesystem` without exposing or copying raw secrets into logs, then settles the lease via `call_idempotency_store` (`IW-02@v4`, `IW-04@v4`, `IW-05@v4`, `CR-05@v3`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_credential_store`, `call_entropy`, `call_kdf`, `call_signature`, `call_at_rest_cipher`, `call_filesystem`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(..))`.
//! - `BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-SECRET`:
//!   Condition: `Fresh` `StoreErasedRzIssuanceSecret` (`3_u8`) on `DeviceRole::Root` passes validation, `expected_parameter_set_digest` parity, and lease acquisition.
//!   Decision: seals the custody-protected `R_Z`-erased `IssuanceSecretProduct` via `call_at_rest_cipher` under the active wrapping key, persists the encoded frame atomically via `call_filesystem`, commits `erased_rz_issuance_secret` (and optional `accompanying_single_use`) via `SingleUseCommitMode::DurableStoreCustody` to obtain `SingleUseCommitReceipt` only after durable persistence succeeds, and settles the lease via `call_idempotency_store` (`IW-02@v4`, `IW-04@v4`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_credential_store`, `call_entropy`, `call_at_rest_cipher`, `call_filesystem`, `call_idempotency_store`, `IssuanceSecretProduct::commit` from [`protocol_products::credential_forms`], and `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::StoreErasedRzIssuanceSecret(..))`.
//! - `BRANCH-INVOKE-PERSIST-ENTITLEMENT-ENVELOPE-OR-CEILING`:
//!   Condition: `Fresh` `PersistEntitlementEnvelope` (`4_u8`) on `DeviceRole::Root` or `DeviceRole::Reader` passes validation and lease acquisition, with current stored entitlement count `< settings.max_entitlement_envelopes_per_holder()` (or at ceiling for a new `EntitlementId`).
//!   Decision: when a new entitlement would exceed `settings.max_entitlement_envelopes_per_holder()`, emits a setting-named bound event (`max_entitlement_envelopes_per_holder`) and refuses with `ValueRefusal` and moved `presence_confirmation_nonce`; otherwise persists the encrypted `EntitlementEnvelopeRecord` blob (never storing `DecryptedCredential` or `PieceGroupKey`), commits optional `presence_confirmation_nonce` via `SingleUseCommitMode::DurableStoreCustody`, and settles the lease via `call_idempotency_store` (`IW-04@v4`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_credential_store`, `call_at_rest_cipher`, `call_filesystem`, `call_idempotency_store`, and `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::PersistEntitlementEnvelope(..))` or `Err(CustodyError)` (`ValueRefusal`, moved `CustodyUnconsumedInputs`).
//!
//! Branches (`ICustodyPort::invoke` on `KeyringCustodyAdapter` — `IW-02`/`IW-04` in-place upgrade staging and finalization):
//! - `BRANCH-INVOKE-VERIFY-UPGRADE-CEILING-IDENTITY-OR-DECRYPTION-REFUSED`:
//!   Condition: `VerifyAndStageInPlaceUpgrade` (`5_u8`) exceeds `settings.max_upgrade_held_envelope_suites()` or `settings.max_upgrade_entitlement_envelopes_per_run()`, or re-derived `(principal_id, handshake_commitment, pq_anchor_commitment, recipient_envelope_public_keys)` disagrees with `expected_*` bindings, or any `HeldEnvelopeUpgradeTarget` fails transient memory-only decryption verification against active recipient keys and suites.
//!   Decision: stages zero upgraded blobs and leaves all active blobs and the active wrapping-key generation untouched (`IW-02@v4`, `IW-04@v4`), scrubbing transient decrypted buffers immediately; emits a secret-free refusal event (naming `max_upgrade_held_envelope_suites` or `max_upgrade_entitlement_envelopes_per_run` on ceiling refusals); returns `ValueRefusal` (`UpgradeIdentityBindingMismatch`, `HeldEnvelopeUpgradeVerificationFailed`, or opaque `KeyringCustodyCause::UpgradeVerification`) with moved `presence_confirmation_nonce` on `Fresh`, or settles `RevertedOnServiceState` and returns `SettledPostEffectFailure` on `ResumeByKey` (`XA-03@v3`, `XA-04`, `RO-04`, `RO-05`).
//!   Dependency: `call_credential_store`, `call_filesystem`, `call_at_rest_cipher`, `call_kdf`, `call_signature`, `call_idempotency_store`, and `KeyringCustodyError::into_custody_error` from [`crate::error`].
//!   Outcome: resolves to `Err(CustodyError)` with active blobs and wrapping keys unretired.
//! - `BRANCH-INVOKE-VERIFY-AND-STAGE-UPGRADE-SUCCESS`:
//!   Condition: `VerifyAndStageInPlaceUpgrade` (`5_u8`) passes suite and envelope ceilings, re-derived public-key binding parity, and transient memory-only decryption verification of every `HeldEnvelopeUpgradeTarget`.
//!   Decision: rotates a staged wrapping key via `call_credential_store` (`RotateWrappingKey`), re-seals all retained blobs at `target_blob_version` and checked `wrapping_key_generation + 1` via `call_at_rest_cipher`, writes staged blob frames atomically via `call_filesystem` while leaving every active blob and old wrapping key unretired, commits optional `presence_confirmation_nonce`, and settles the lease via `call_idempotency_store` (`IW-02@v4`, `IW-04@v4`, `CR-05@v3`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_credential_store`, `call_entropy`, `call_kdf`, `call_signature`, `call_at_rest_cipher`, `call_filesystem`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(..))`.
//! - `BRANCH-INVOKE-FINALIZE-VERIFIED-UPGRADE-UNVERIFIED-OR-SUCCESS`:
//!   Condition: `FinalizeVerifiedUpgrade` (`6_u8`) references unstaged or unverified `staged_blob_headers` (or `superseded_blob_headers` mismatching active blobs), or references verified staged headers from a completed `VerifyAndStageInPlaceUpgrade`.
//!   Decision: refuses unstaged/unverified headers with `KeyringUpgradeVerificationReason::StagedBlobUnverified` without retiring any active blob or wrapping key; when verified, atomically activates staged blob frames via `call_filesystem`, retires superseded blobs and the previous wrapping key generation via `call_credential_store` (`RetireWrappingKey`), erases retired ciphertexts via `call_at_rest_cipher` (`Erase`), and settles the lease via `call_idempotency_store` (`IW-02@v4`, `IW-04@v4`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_filesystem`, `call_credential_store`, `call_at_rest_cipher`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::FinalizeVerifiedUpgrade(..))` or `Err(CustodyError)` (`ValueRefusal` with moved `presence_confirmation_nonce` on `Fresh`).
//!
//! Branches (`ICustodyPort::invoke` on `KeyringCustodyAdapter` — `IW-05` `RecoverRootFromHolderSeed`, `PurgeRevokedDeviceCustody`, and `E-UX-05` `ReadCustodiedMaterial`):
//! - `BRANCH-INVOKE-RECOVER-ROOT-VERIFICATION-REFUSED`:
//!   Condition: `RecoverRootFromHolderSeed` (`7_u8`) on `DeviceRole::Root` receives `chain_recovered_envelopes.len() > settings.max_recovery_envelopes_per_call()`, finds an active populated `Root` profile not yet purged (`PopulatedProfileConflict`), requests `CustodyRecoveryMode::ExplicitRotation` without `SignatureSchemeId::MlDsa87` and `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` (`ExplicitRotationRequiresMlDsa87`), or re-derives a `PrincipalId`, `HandshakeKeyCommitment`, or `PqKeyCommitment` disagreeing with `expected_*` (`PrincipalMismatch`, `HandshakeCommitmentMismatch`, `PqAnchorCommitmentMismatch`; never silently creating a different principal).
//!   Decision: writes zero blobs, scrubs transient derived key buffers immediately, emits a secret-free refusal event (naming `max_recovery_envelopes_per_call` on ceiling refusal), and surfaces `CustodyRefusalDetail::RootRecoveryBindingMismatch` or opaque `KeyringCustodyCause::RecoveryVerification` under `ValueRefusal` returning `holder_seed` and optional `publisher_derivation_seed` intact by move on `Fresh` (or `SettledPostEffectFailure` on `ResumeByKey`) (`IW-05@v4`, `CR-07@v4`, `XA-04`, `RO-04`, `RO-05`).
//!   Dependency: `call_kdf`, `call_signature`, optional `call_chain`, `KeyringCustodyError::into_custody_error` from [`crate::error`], and `CustodyError::new` from [`custody_port::error`].
//!   Outcome: resolves to `Err(CustodyError)` with zero custody mutations and unconsumed seed wrappers recovered by move on `Fresh`.
//! - `BRANCH-INVOKE-RECOVER-ROOT-FROM-HOLDER-SEED-SUCCESS`:
//!   Condition: `RecoverRootFromHolderSeed` (`7_u8`) on a clean `DeviceRole::Root` profile satisfies `chain_recovered_envelopes.len() <= settings.max_recovery_envelopes_per_call()`, `CustodyRecoveryMode` rotation-guard rules, and re-derived `(principal_id, handshake_commitment, pq_anchor_commitment)` parity.
//!   Decision: obtains a fresh OS keystore wrapping key via `call_credential_store`, derives and seals `holder_seed`, root identity signing key, Day-1 or rotated `ML-DSA-87` PQ-anchor key, optional `publisher_derivation_seed`, `target_envelope_algebras` recipient keys, and all `chain_recovered_envelopes` via `call_kdf`, `call_signature`, `call_at_rest_cipher`, and atomic `call_filesystem`, scrubs transient seed buffers immediately, and settles the lease via `call_idempotency_store` (`IW-05@v4`, `IW-02@v4`, `CR-05@v3`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_credential_store`, `call_entropy`, `call_kdf`, `call_signature`, `call_at_rest_cipher`, `call_filesystem`, and `call_idempotency_store`.
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::RecoverRootFromHolderSeed(..))`.
//! - `BRANCH-INVOKE-PURGE-REVOKED-DEVICE-CUSTODY`:
//!   Condition: `PurgeRevokedDeviceCustody` (`8_u8`) on `DeviceRole::Root` or `DeviceRole::Reader` passes validation and acquires its fenced lease.
//!   Decision: erases matching custody blobs (all active blobs when `entitlement_scope_filter` is `None`, or strictly the targeted entitlement envelope when `Some(entitlement_id)`) via `call_at_rest_cipher` (`Erase`) and atomic `call_filesystem` deletion, retires the active wrapping key via `call_credential_store` (`RetireWrappingKey`) on full device purge (`wrapping_key_retired == true`), commits optional `presence_confirmation_nonce`, and settles the lease via `call_idempotency_store` (`IW-05@v4`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `XA-03@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_at_rest_cipher`, `call_filesystem`, `call_credential_store`, `call_idempotency_store`, and `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::PurgeRevokedDeviceCustody(..))`.
//! - `BRANCH-INVOKE-READ-BACKUP-EXPORT-PRESENCE-E-UX-05-REFUSED`:
//!   Condition: `ReadCustodiedMaterial` (`9_u8`) queries `CustodyReadQuery::HolderSeed` or `CustodyReadQuery::PublisherDerivationSeed` for backup export (`E-UX-05`), and either `params.plan_params.device_role() != DeviceRole::Root` (`RootRoleRequired`) or `IBackupExportPresenceVerifier::verify_backup_export_presence` (bounded by `settings.user_presence_prompt_deadline_millis()`) refuses with `ApprovalMissing`, `ApprovalDenied`, `NonceExpired`, or `PromptTimedOut` (or times out under `tokio::time::timeout`).
//!   Decision: enforces non-breaking `E-UX-05` `DeviceRole::Root` plus OS-mediated `XA-02` local presence ahead of reading or decrypting any custody blob, emits a secret-free refusal event (naming `user_presence_prompt_deadline_millis` on timeout, zero measured elapsed duration) without suggesting presence bypasses (`XA-04`), and maps the refusal via `KeyringCustodyCause::BackupExportPresence` and `KeyringCustodyError::into_custody_error` (`IW-05@v4`, `CR-07@v4`, `XA-04`, `RO-04`, `RO-05`).
//!   Dependency: `IBackupExportPresenceVerifier::verify_backup_export_presence`, `tokio::time::timeout`, and `KeyringCustodyError::into_custody_error` from [`crate::error`].
//!   Outcome: resolves to `Err(CustodyError)` (`PreEffectFailure` with opaque `KeyringCustodyError` carrying `KeyringCustodyCause::BackupExportPresence`, empty `CustodyUnconsumedInputs`).
//! - `BRANCH-INVOKE-READ-CUSTODIED-MATERIAL-SUCCESS-OR-MISSING`:
//!   Condition: `ReadCustodiedMaterial` (`9_u8`) passes role confinement and (for `HolderSeed` and `PublisherDerivationSeed`) `E-UX-05` `XA-02` local presence, and reads the target blob frame from `call_filesystem` for `decode_custody_blob_frame` and `call_at_rest_cipher` (`Open`).
//!   Decision: returns `CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope` (`ValueRefusal`) when an `EntitlementEnvelopeRecord` is absent or mismatches `expected_interval` so callers recover it from chain history (`IW-05@v4`), refuses corrupt framing or AEAD mismatches via `KeyringCustodyCause::BlobFraming`, and on valid decryption returns `CustodiedMaterialView` strictly within `CustodyProtected` wrappers with zero `DecryptedCredential`, `PieceGroupKey`, or `Q17g` pairwise material (`IW-02@v4`, `IW-04@v4`, `IW-05@v4`, `CR-07@v4`, `SI-05@v3`, `PR-04@v3`, `RO-04`, `RO-05`).
//!   Dependency: `call_filesystem`, `decode_custody_blob_frame`, `call_credential_store`, `call_at_rest_cipher`, and `CustodyError::new` from [`custody_port::error`].
//!   Outcome: resolves to `Ok(CustodyFamilyOutput::ReadCustodiedMaterial(..))` or `Err(CustodyError)` (`ValueRefusal` on missing entitlement or corrupt framing).

mod blob_frame;
mod inner_calls;
mod interface;
mod invoke_dispatch;
mod invoke_provision_store;
mod invoke_read;
mod invoke_receipts;
mod invoke_recovery_purge_read;
mod invoke_store;
mod invoke_upgrade;
mod invoke_validation;
mod key_derivation;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod product_codec;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_invoke_ops;
#[cfg(test)]
mod test_telemetry_and_deadlines;

use std::sync::{Arc, Mutex};

use custody_port::declaration::CustodyMemberDeclaration;
use custody_port::error::{CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition};

use crate::declaration::{
    KeyringDeclarationDeps, KeyringDeclarationParams, KeyringDeclarationPayload,
    declare_keyring_custody_member,
};
use crate::error::{
    KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyError, KeyringCustodyErrorOutcome,
    KeyringCustodyErrorParams,
};
use crate::settings::KeyringCustodySettings;

use self::inner_calls::{build_call_filesystem_deps, empty_unconsumed};
use self::interface::AdapterStateInner;

pub use self::blob_frame::{decode_custody_blob_frame, encode_custody_blob_frame};
pub use self::interface::{
    BackupExportPresenceFuture, BackupExportPresenceParams, BackupExportPresencePayload,
    BackupExportPresenceReturn, CUSTODY_BLOB_FRAME_LENGTH_PREFIX_BYTES,
    CUSTODY_BLOB_FRAME_PREFIX_BYTES, CustodyBlobFrame, DecodeCustodyBlobFrameDeps,
    DecodeCustodyBlobFrameFn, DecodeCustodyBlobFrameParams, DecodeCustodyBlobFrameReturn,
    EncodeCustodyBlobFrameDeps, EncodeCustodyBlobFrameFn, EncodeCustodyBlobFrameParams,
    EncodeCustodyBlobFramePayload, EncodeCustodyBlobFrameReturn, IBackupExportPresenceVerifier,
    KeyringCustodyAdapter, KeyringCustodyAdapterDeps, KeyringCustodyAdapterParams,
    KeyringCustodyAdapterTryNewReturn, KeyringCustodyInnerPortSelectors,
    MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES, SharedBackupExportPresenceVerifier, SharedFilesystemPort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{CustodyBlobFrameBytesStrategy, CustodyBlobFrameRegressionCase};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BackupExportPresenceParamsOverrides, BackupExportPresencePayloadOverrides,
    CustodyBlobFrameRegressionCaseOverrides, DecodeCustodyBlobFrameDepsOverrides,
    DecodeCustodyBlobFrameParamsOverrides, EncodeCustodyBlobFrameDepsOverrides,
    EncodeCustodyBlobFrameParamsOverrides, EncodeCustodyBlobFramePayloadOverrides,
    KeyringCustodyAdapterDepsOverrides, KeyringCustodyAdapterParamsOverrides,
    KeyringCustodyInnerPortSelectorsOverrides, StubBackupExportPresenceMode,
    StubBackupExportPresenceVerifier, arb_malformed_custody_blob_frame_bytes,
    build_backup_export_presence_params, build_backup_export_presence_payload,
    build_custody_blob_frame_regression_case, build_decode_custody_blob_frame_deps,
    build_decode_custody_blob_frame_params, build_encode_custody_blob_frame_deps,
    build_encode_custody_blob_frame_params, build_encode_custody_blob_frame_payload,
    build_keyring_custody_adapter_deps, build_keyring_custody_adapter_params,
    build_keyring_custody_inner_port_selectors, mock_decode_custody_blob_frame,
    mock_encode_custody_blob_frame, persisted_custody_blob_frame_regression_cases,
};

impl std::fmt::Debug for KeyringCustodyAdapterDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringCustodyAdapterDeps")
            .field(
                "filesystem_identifier",
                &self.filesystem_declaration.identifier(),
            )
            .field("has_chain", &self.chain.is_some())
            .finish()
    }
}

impl std::fmt::Debug for KeyringCustodyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringCustodyAdapter")
            .field("identifier", &self.declaration.identifier())
            .field("device_role", &self.settings.device_role())
            .field("selectors", &self.selectors)
            .finish()
    }
}

fn missing_inner_port_error() -> KeyringCustodyError {
    KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: None,
        failed_capability: CustodyFailedCapability::MemberSelection,
        recovery_action: CustodyRecoveryAction::CorrectInputFormOrSelection,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BlobFraming {
            reason: KeyringBlobFramingReason::AuthenticatedDataConflict,
            blob_version: None,
            record_kind: None,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::PreEffectFailure,
            unconsumed_inputs: empty_unconsumed(),
        },
    })
}

impl KeyringCustodyAdapter {
    /// Constructs a validated [`KeyringCustodyAdapter`] after verifying that every selected inner family-port identifier is registered in `deps` and `deps.filesystem_declaration.identifier() == params.selectors.filesystem` (`IW-02`, `XA-04`).
    pub fn try_new(
        deps: KeyringCustodyAdapterDeps,
        params: KeyringCustodyAdapterParams,
    ) -> KeyringCustodyAdapterTryNewReturn {
        let sel = &params.selectors;
        let fs_deps = build_call_filesystem_deps(&deps, sel.filesystem);
        let all_wired = deps
            .credential_store
            .members
            .contains_key(&sel.credential_store)
            && deps.filesystem_declaration.identifier() == sel.filesystem
            && fs_deps.members.contains_key(&sel.filesystem)
            && deps
                .idempotency_store
                .members
                .contains_key(&sel.idempotency_store)
            && deps
                .at_rest_cipher
                .members
                .contains_key(&sel.at_rest_cipher)
            && deps.entropy.members.contains_key(&sel.entropy)
            && deps.kdf.members.contains_key(&sel.kdf)
            && deps.signature.members.contains_key(&sel.signature)
            && match sel.chain {
                None => true,
                Some(chain_id) => deps.chain.as_ref().is_some_and(|c| c.has_chain(chain_id)),
            };
        if !all_wired {
            return Err(missing_inner_port_error());
        }
        let declaration = declare_keyring_custody_member(
            &KeyringDeclarationDeps {},
            KeyringDeclarationParams {},
            KeyringDeclarationPayload {
                settings: &params.settings,
            },
        );
        Ok(Self {
            deps,
            settings: params.settings,
            selectors: params.selectors,
            declaration,
            state: Arc::new(Mutex::new(AdapterStateInner::new_initial())),
        })
    }

    /// Borrows the projected [`CustodyMemberDeclaration`] for this adapter instance.
    #[must_use]
    pub const fn declaration(&self) -> &CustodyMemberDeclaration {
        &self.declaration
    }

    /// Borrows the validated [`KeyringCustodySettings`] governing this adapter instance.
    #[must_use]
    pub const fn settings(&self) -> &KeyringCustodySettings {
        &self.settings
    }
}
