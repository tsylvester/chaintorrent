//! Idempotency-store member identifier, holder-scoped namespace settings, retention and lease-duration bounds, keyed-digest input fingerprint slots, encrypted single-use custody slots, service deduplication identities, and additive-versioned data-only settlement outcome-record and saga-progress declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This leaf family-port folder sits at the root of `idempotency-store-port` with zero process-boundary, concrete, adapter, or vendor dependencies and defines the closed identifiers, holder-scoped namespace bounds, monotonic fencing-lease and retention windows, input-fingerprint slot descriptors, move-only and at-rest-encrypted single-use custody slot contracts, explicit-nonce and artifact-root service deduplication identities, additive-versioned data-only settlement outcome records, run-level saga progress records, operation form descriptors, holder plan parameters, and member declarations consumed across sibling `idempotency-store-port` folders, irreversible family `reconcile` entrypoints, `adapter-idempotency-store-redb`, and `plan-orchestrator`.
//!
//! Requirements:
//! - `XA-03`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across every closed enum's variants):
//! - Namespace, lease, retention, slot-count, ciphertext, and bounded-scan constants:
//!   - Holder-namespace bounds: `MIN_NAMESPACE_BYTE_LENGTH` (`1`, refusing empty namespace prefixes that would collapse least-authority holder isolation) and `MAX_NAMESPACE_BYTE_LENGTH` (`128`, accommodating hierarchical `<surface>.<holder>.<stage>` ASCII identifiers while bounding embedded B-tree key-prefix overhead).
//!   - Lease and retention millisecond bounds (uniform `u64` Unix-epoch millisecond units matching `StageIdempotencyKey::issued_at_unix_millis` and `SettlementOutcomeEnvelope::settled_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`] so deadline arithmetic uses `u64::checked_add` with zero unit-conversion truncation):
//!     `MIN_LEASE_DURATION_MILLIS` (`100`, refusing zero-width or sub-scheduling-quantum leases that would lapse before an adapter call begins), `MAX_LEASE_DURATION_MILLIS` (`3_600_000`, bounding worst-case crashed-holder lease hold time to one hour before background reconciliation can reclaim the record), `MIN_RETENTION_DURATION_MILLIS` (`1_000`, refusing sub-second retention windows that would evict settled outcome records ahead of immediate caller retries), and `MAX_RETENTION_DURATION_MILLIS` (`31_536_000_000`, bounding durable retention to `365` days within checked `u64` timestamp addition).
//!   - Slot, ciphertext, deduplication-label, saga-stage, and scan-batch ceilings:
//!     - Fingerprint and single-use custody slot ceilings: `MAX_INPUT_FINGERPRINT_SLOTS` (`16`, aligning per-record input slot metadata with `MAX_SETTLED_OUTPUT_SLOTS = 16` from [`boundary_wrappers::idempotency_primitives`] within `MAX_FINGERPRINT_SECRET_DIGEST_COUNT = 64`) and `MAX_SINGLE_USE_CUSTODY_SLOTS` (`16`, aligning per-record single-use input and claim-once output custody capacity with `MAX_SETTLED_OUTPUT_SLOTS`).
//!     - At-rest custody ciphertext bounds: `MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES` (`17`, `1` payload byte plus `16`-byte `128`-bit AEAD authentication tag floor refusing unauthenticated or empty ciphertexts) and `MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES` (`16_777_216`, matching `MAX_OUTCOME_PAYLOAD_BYTE_LENGTH` to enclose `MAX_SINGLE_USE_BYTE_LENGTH = 8_388_608` from [`boundary_wrappers::single_use_wrapper`] plus authenticated header, nonce, and tag bytes).
//!     - Deduplication, saga-checkpoint, and scan-batch bounds: `MIN_LOCAL_DEDUPLICATION_LABEL_BYTES` (`1`) and `MAX_LOCAL_DEDUPLICATION_LABEL_BYTES` (`512`, bounding host-scoped filesystem or OS service deduplication labels), `MAX_SAGA_STAGE_PROGRESS_ENTRIES` (`64`, bounding ordered compensable stage checkpoints per `saga_runs` record), and `MAX_SCAN_BATCH_RECORDS` (`1_024_u16`, bounding per-call `ListLapsedRecords` and `PurgeExpiredRecords` batches).
//! - Closed domain, member, table, store-operation, and saga-state identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized or scrubbed buffers never alias a valid identifier), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` alias (`Result<<Identifier>, IdempotencyStoreDeclarationError>`):
//!   - `IdempotencyStoreDomain` (`IdempotencyStoreDomainAdmissionReturn`; `Domain`, `MemberIdentifier`, `RecordTable`, `StoreOperation`, `FingerprintSlotSource`, `CustodySlotKind`, `DeduplicationKind`, `SagaStageState`, `SagaLifecycle`, `SagaEscalation`, spellings `"domain"` through `"saga_escalation"`, wire codes `1_u8..=10_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as raw text.
//!   - `IdempotencyStoreIdentifier` (`IdempotencyStoreIdentifierAdmissionReturn`; `Redb`, spelling `"redb"`, wire code `1_u8` under `IdempotencyStoreDomain::MemberIdentifier`) identifying the family's selectable durable store adapter member and keying member maps without text keys.
//!   - `IdempotencyRecordTableKind` (`IdempotencyRecordTableKindAdmissionReturn`; `StageLeasesAndOutcomes`, `SagaRuns`, spellings `"stage_leases_and_outcomes"` and `"saga_runs"`, wire codes `1_u8` and `2_u8`), exposing `const fn admits_scope_kind(self, scope_kind: IdempotencyScopeKind) -> bool` over `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] (admitting `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer` solely in `StageLeasesAndOutcomes`, and admitting `SagaRun` solely in `SagaRuns` so stage keys and enclosing run-level saga keys occupy disjoint durable namespaces).
//!   - `IdempotencyStoreOperationKind` (`IdempotencyStoreOperationKindAdmissionReturn`; `AcquireStageLease`, `ResumeStageByKey`, `RenewStageLease`, `SettleStageOutcome`, `ClaimSingleUseOutputs`, `CheckpointSagaRun`, `ListLapsedRecords`, `PurgeExpiredRecords`, spellings `"acquire_stage_lease"`, `"resume_stage_by_key"`, `"renew_stage_lease"`, `"settle_stage_outcome"`, `"claim_single_use_outputs"`, `"checkpoint_saga_run"`, `"list_lapsed_records"`, and `"purge_expired_records"`, wire codes `1_u8..=8_u8`), exposing `const fn fixed_table_kind(self) -> Option<IdempotencyRecordTableKind>` returning `Some(StageLeasesAndOutcomes)` for `AcquireStageLease`..=`ClaimSingleUseOutputs`, `Some(SagaRuns)` for `CheckpointSagaRun`, and `None` for table-parameterized `ListLapsedRecords` and `PurgeExpiredRecords`.
//!   - `SagaStageProgressState` (`SagaStageProgressStateAdmissionReturn`; `ProvisionallyCommitted`, `CompensationInFlight`, `Compensated`, `FinalizerInFlight`, `Finalized`, `CompensationUnresolvable`, spellings `"provisionally_committed"` through `"compensation_unresolvable"`, wire codes `1_u8..=6_u8`), `SagaRunLifecycleState` (`SagaRunLifecycleStateAdmissionReturn`; `ExecutingForward`, `CompensatingReverse`, `Finalizing`, `Completed`, `CompensatedAborted`, `EscalatedUnresolvable`, spellings `"executing_forward"` through `"escalated_unresolvable"`, wire codes `1_u8..=6_u8`), and `SagaEscalationState` (`SagaEscalationStateAdmissionReturn`; `Clear`, `PendingOperatorAlert`, `AlertDispatched`, spellings `"clear"`, `"pending_operator_alert"`, `"alert_dispatched"`, wire codes `1_u8..=3_u8`).
//! - Holder-scoped namespace settings and checked retention/lease-duration timing bounds:
//!   - `IdempotencyNamespace` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private `namespace: String`), constructed exclusively via `IdempotencyNamespace::try_new(params: IdempotencyNamespaceConstructorParams) -> IdempotencyNamespaceReturn` (`Result<IdempotencyNamespace, IdempotencyStoreDeclarationError>`):
//!     Enforces `MIN_NAMESPACE_BYTE_LENGTH..=MAX_NAMESPACE_BYTE_LENGTH` (`1..=128` bytes), canonical lowercase ASCII `[a-z0-9_.-]`, leading and trailing `[a-z0-9]` characters, and zero `".."` consecutive dot segments so holder-scoped handles cannot widen authority, collide across delimiter boundaries, or inject path-traversal segments, exposing `as_str(&self) -> &str`.
//!   - `LeaseDurationBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `min_millis: u64`, `max_millis: u64`, constructed via `LeaseDurationBounds::try_new(params: LeaseDurationBoundsConstructorParams) -> LeaseDurationBoundsReturn` enforcing `MIN_LEASE_DURATION_MILLIS <= min_millis <= max_millis <= MAX_LEASE_DURATION_MILLIS`, exposing `const fn min_millis(self) -> u64`, `const fn max_millis(self) -> u64`, and `const fn admits(self, lease_duration_millis: u64) -> bool`).
//!   - `RetentionBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `min_millis: u64`, `max_millis: u64`, constructed via `RetentionBounds::try_new(params: RetentionBoundsConstructorParams) -> RetentionBoundsReturn` enforcing `MIN_RETENTION_DURATION_MILLIS <= min_millis <= max_millis <= MAX_RETENTION_DURATION_MILLIS`, exposing `const fn min_millis(self) -> u64`, `const fn max_millis(self) -> u64`, and `const fn admits(self, retention_duration_millis: u64) -> bool`).
//!   - `RetentionAndLeasePolicy` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `lease_duration_millis: u64`, `retention_duration_millis: u64`), constructed via `RetentionAndLeasePolicy::try_new(params: RetentionAndLeasePolicyConstructorParams) -> RetentionAndLeasePolicyReturn`:
//!     - Enforces global lease and retention ceilings plus `retention_duration_millis >= lease_duration_millis` (preventing retention expiry from evicting a record or its single-use custody while its in-flight fencing lease remains live), exposing `const fn lease_duration_millis(self) -> u64`, `const fn retention_duration_millis(self) -> u64`, and `const` `RetentionAndLeasePolicy::validate_against_bounds(self, lease_bounds: LeaseDurationBounds, retention_bounds: RetentionBounds) -> RetentionAndLeasePolicyReturn`.
//!     - Computes checked expiry deadlines via `const fn lease_expires_at_unix_millis(self, granted_at_unix_millis: u64) -> TimestampDeadlineReturn` and `const fn retention_expires_at_unix_millis(self, settled_at_unix_millis: u64) -> TimestampDeadlineReturn` (`Result<u64, IdempotencyStoreDeclarationError>`, refusing timestamps below `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`] and computing deadlines via `u64::checked_add`).
//! - Keyed-digest input fingerprint slot declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`]:
//!   - Closed slot-source form descriptor `InputFingerprintSlotForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `PublicProductEncoding { declared_max_encoded_bytes: usize }` (bounded to `1..=MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`), `SecretWrapperDigest { secret_form: SecretFormDescriptor }` (over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], fingerprinted via `SecretWrapper::keyed_digest` without exposing raw secret bytes), and `SingleUseWrapperDigest { single_use_form: SingleUseFormDescriptor }` (over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], fingerprinted via borrow-only `SingleUseWrapper::keyed_digest` without consuming custody), exposing `validate_bounds(self) -> FingerprintSlotFormValidationReturn` (`Result<InputFingerprintSlotForm, IdempotencyStoreDeclarationError>`).
//!   - Validated slot entry `InputFingerprintSlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; private `slot_index: u16`, `slot_form: InputFingerprintSlotForm`, `slot_digest: KeyedDigest`), constructed via `InputFingerprintSlot::try_new(params: InputFingerprintSlotConstructorParams) -> InputFingerprintSlotReturn` refusing out-of-bounds `slot_form` descriptors and all-zero `[0_u8; KEYED_DIGEST_BYTE_LENGTH]` digests, and aggregate `InputFingerprintRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `composite_fingerprint: InputFingerprint`, `slots: Vec<InputFingerprintSlot>`), constructed via `InputFingerprintRecord::try_new(params: InputFingerprintRecordConstructorParams) -> InputFingerprintRecordReturn` enforcing `1..=MAX_INPUT_FINGERPRINT_SLOTS` in strictly ascending `slot_index` order and exposing `composite_fingerprint`, `slots`, and `slot_forms`.
//! - Encrypted and move-only single-use custody slot declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`]:
//!   - Closed custody-slot form descriptor `SingleUseCustodySlotForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `RawWrapper(SingleUseFormDescriptor)`, `DeploymentAllocation(DeploymentIdFormDescriptor)`, `IssuanceSecret(IssuanceSecretFormDescriptor)`, `SignedIntent(SignedIntentFormDescriptor)`, and `ClaimVoucher(ClaimVoucherFormDescriptor)`:
//!     Exposes `validate_custody_eligibility(self) -> CustodySlotFormValidationReturn` (`Result<SingleUseCustodySlotForm, IdempotencyStoreDeclarationError>`, refusing `SecretCustodyClass::MemoryOnly` `SecretFormDescriptor` variants such as `DecryptedCredential`, `PieceGroupKey`, and `ProtocolWitness` alongside out-of-bounds byte lengths so memory-only runtime secrets can never enter durable store custody), `const fn requires_at_rest_encryption(self) -> bool` (`true` for `IssuanceSecret(_)` and `SingleUsePayloadKind::Secret` `RawWrapper` forms; `false` for public single-use artifacts), and `const fn single_use_scope(self) -> SingleUseScope` (mapping `IssuanceSecret` through `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`]).
//!   - Move-only live custody payload `SingleUseCustodyValue` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`) enumerating `RawWrapper(SingleUseWrapper)`, `DeploymentAllocation(SingleUseDeploymentId)`, `IssuanceSecret(IssuanceSecretProduct)`, `SignedIntent(SignedIntentProduct)`, and `ClaimVoucher(ClaimVoucherProduct)` with `const fn slot_form(&self) -> SingleUseCustodySlotForm`.
//!   - Move-only indexed custody slot `SingleUseCustodySlot` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`; private `slot_index: u16`, `slot_form: SingleUseCustodySlotForm`, `value: SingleUseCustodyValue`), constructed via `SingleUseCustodySlot::try_new(params: SingleUseCustodySlotConstructorParams) -> SingleUseCustodySlotReturn` (`Result<SingleUseCustodySlot, SingleUseCustodySlotRejectedError>`), exposing `slot_index`, `slot_form`, `borrow_value`, and consuming `into_value(self) -> SingleUseCustodyValue`:
//!     - Move-only `SingleUseCustodySlotConstructorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; `pub slot_index: u16`, `pub slot_form: SingleUseCustodySlotForm`, `pub value: SingleUseCustodyValue`).
//!     - Move-only `SingleUseCustodySlotRejectedError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) carries private `reason: IdempotencyStoreDeclarationError` and `unconsumed: Box<SingleUseCustodyValue>` and exposes `reason(&self) -> &IdempotencyStoreDeclarationError` and consuming `into_unconsumed(self) -> SingleUseCustodyValue` so pre-custody validation failures recover unconsumed single-use inputs by move.
//!   - Persisted custody record declaration `CustodyStorageEnvelope` (`AtRestEncryptedCiphertext { ciphertext_bytes: Vec<u8> }`, `CanonicalPublicBytes { encoded_bytes: Vec<u8> }`) and `EncryptedCustodySlotRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `slot_index: u16`, `slot_form: SingleUseCustodySlotForm`, `payload_digest: KeyedDigest`, `storage_envelope: CustodyStorageEnvelope`), constructed via `EncryptedCustodySlotRecord::try_new(params: EncryptedCustodySlotRecordConstructorParams) -> EncryptedCustodySlotRecordReturn` requiring `AtRestEncryptedCiphertext` bounded to `MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES..=MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES` whenever `slot_form.requires_at_rest_encryption()` is `true` and `CanonicalPublicBytes` bounded to `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH` otherwise (making unencrypted persistence of secret-bearing custody slots unrepresentable).
//! - Signature-byte-independent service deduplication identities over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`]:
//!   - Closed form descriptor `ServiceDeduplicationForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `ChainIntentNonce { principal_form: PrincipalIdFormDescriptor }`, `ClaimVoucherIdentifier`, `KeyRotationCounter { principal_form: PrincipalIdFormDescriptor, pq_commitment_form: PqKeyCommitmentFormDescriptor, signer_scheme: SignatureSchemeId }`, `RegistryDeploymentAllocation { deployment_id_form: DeploymentIdFormDescriptor, minimum_tier: SettlementTierIdentifier }`, `MerkleArtifactRoot { commitment_scheme: CommitmentSchemeId }`, and `HostScopedLabel`, exposing `validate_authority(self) -> DeduplicationFormValidationReturn` (refusing `KeyRotationCounter` unless `signer_scheme.has_pq_rotation_and_migration_authority()` is `true`).
//!   - Six-variant candidate enum `ServiceDeduplicationIdentityConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) consumed by `ServiceDeduplicationIdentity::try_new(params: ServiceDeduplicationIdentityConstructorParams) -> ServiceDeduplicationIdentityReturn` to construct validated `ServiceDeduplicationIdentity` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, exposing `const fn form_descriptor(&self) -> ServiceDeduplicationForm` and `const fn replay_keying_mode(&self) -> Option<ReplayKeyingModeIdentifier>`), both enumerating:
//!     - Chain-scoped explicit-nonce and rotation variants: `ChainIntent { chain_id: Caip2ChainId, acting_principal: PrincipalId, action_kind: IntentActionKind, intent_nonce: IntentNonce }`, `ClaimVoucher { chain_id: Caip2ChainId, verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES], voucher_nonce: VoucherNonce }`, and `KeyRotation { acting_principal: PrincipalId, pq_commitment_form: PqKeyCommitmentFormDescriptor, signer_scheme: SignatureSchemeId, replay_mode: ReplayKeyingModeIdentifier, rotation_counter: u64 }`.
//!     - Settlement-registry, content-addressed Merkle, and host-scoped variants: `RegistryDeployment { deployment_id: DeploymentId, entitlement_id: Option<EntitlementId>, interval_index: Option<IntervalIndex>, minimum_tier: SettlementTierIdentifier }`, `MerkleArtifact { artifact_root: MerkleRoot }`, and `HostResource { resource_label: String }`.
//! - Additive-versioned data-only settlement outcome-record and run-level `saga_runs` progress declarations over [`boundary_wrappers::idempotency_primitives`]:
//!   - `OutcomeOutputSlotDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `slot_index: u16`, `custody_mode: OutputSlotCustodyMode`, `single_use_custody_form: Option<SingleUseCustodySlotForm>`), constructed via `OutcomeOutputSlotDeclaration::try_new(params: OutcomeOutputSlotDeclarationConstructorParams) -> OutcomeOutputSlotDeclarationReturn` requiring `Some(form)` with `form.validate_custody_eligibility()` and `custody_mode.is_encrypted_at_rest() == form.requires_at_rest_encryption()` whenever `custody_mode.is_single_use()` is `true`, and requiring `None` whenever `custody_mode.is_single_use()` is `false`.
//!   - Closed arm schema `IdempotencyOutcomeArmForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `OutputProducts { output_slots: Vec<OutcomeOutputSlotDeclaration> }` — ordered sequence indexed by strictly ascending `slot_index` where identical `OutcomeOutputSlotDeclaration` custody/form pairings may repeat across distinct `slot_index` positions — and `ObservedSettlement { allowed_fact_kind: Option<ObservedSettlementFactKind> }`) and `IdempotencyOutcomeRecordForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `minimum_record_version: SettlementOutcomeRecordVersion`, `arm_form: IdempotencyOutcomeArmForm`), constructed via `IdempotencyOutcomeRecordForm::try_new(params: IdempotencyOutcomeRecordFormConstructorParams) -> IdempotencyOutcomeRecordFormReturn` enforcing `1..=MAX_SETTLED_OUTPUT_SLOTS` in strictly ascending `slot_index` order on `OutputProducts`.
//!   - Strictly data-only `IdempotencyOutcomeRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `stage_key: StageIdempotencyKey`, `input_fingerprint: InputFingerprint`, `deduplication_identity: Option<ServiceDeduplicationIdentity>`, `envelope: SettlementOutcomeEnvelope`, `output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>`), constructed exclusively via `IdempotencyOutcomeRecord::try_new(params: IdempotencyOutcomeRecordConstructorParams) -> IdempotencyOutcomeRecordReturn`:
//!     Holds output product encodings or observed outside-service settlement facts alone (carrying zero stored error objects, zero error strings, zero error codes, and zero raw secret bytes), verifies `StageLeasesAndOutcomes.admits_scope_kind(stage_key.scope_kind())`, `envelope.settled_at_unix_millis() >= stage_key.issued_at_unix_millis()`, `MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES` on encrypted output slots, and exact element-by-element `(slot_index, custody_mode)` alignment between `envelope.payload()` and `output_slot_declarations`, and exposes `namespace`, `stage_key`, `input_fingerprint`, `deduplication_identity`, `envelope`, `output_slot_declarations`, `record_version`, `outcome_kind`, `fencing_token`, `settled_at_unix_millis`, and `matches_form(&self, expected_form: &IdempotencyOutcomeRecordForm) -> bool`.
//!   - Run-level saga checkpoint records over [`boundary_wrappers::idempotency_primitives`]:
//!     - `SagaStageProgressEntry` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; private `topological_index: u16`, `stage_key: StageIdempotencyKey`, `compensation_key: Option<StageIdempotencyKey>`, `finalizer_key: Option<StageIdempotencyKey>`, `progress_state: SagaStageProgressState`), constructed via `SagaStageProgressEntry::try_new(params: SagaStageProgressEntryConstructorParams) -> SagaStageProgressEntryReturn`.
//!     - `SagaRunProgressRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `record_version: SettlementOutcomeRecordVersion`, `namespace: IdempotencyNamespace`, `run_key: StageIdempotencyKey`, `fencing_token: FencingToken`, `updated_at_unix_millis: u64`, `lifecycle_state: SagaRunLifecycleState`, `escalation_state: SagaEscalationState`, `compensable_stages: Vec<SagaStageProgressEntry>`), constructed via `SagaRunProgressRecord::try_new(params: SagaRunProgressRecordConstructorParams) -> SagaRunProgressRecordReturn`.
//! - Store operation form descriptors, holder plan parameters, member declaration, typed error, and `test-support` builders/generators:
//!   - Closed input form descriptor `IdempotencyStoreInputForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `const fn operation_kind(&self) -> IdempotencyStoreOperationKind` and `const fn target_table_kind(&self) -> IdempotencyRecordTableKind` so family `acceptance` classifies each operation without reading payload bytes (each `Vec<InputFingerprintSlotForm>` and `Vec<SingleUseCustodySlotForm>` field is an ordered `0..slot_count` positional slot sequence where identical slot-form descriptors may repeat across distinct positional slots):
//!     - Stage-lease and replay variants: `AcquireStageLease { scope_kind: IdempotencyScopeKind, fingerprint_slots: Vec<InputFingerprintSlotForm>, custody_slots: Vec<SingleUseCustodySlotForm>, deduplication_form: Option<ServiceDeduplicationForm>, expected_outcome_form: IdempotencyOutcomeRecordForm }`, `ResumeStageByKey { scope_kind: IdempotencyScopeKind, custodied_input_slots: Vec<SingleUseCustodySlotForm>, expected_outcome_form: IdempotencyOutcomeRecordForm }`, and `RenewStageLease { scope_kind: IdempotencyScopeKind }`.
//!     - Stage-settlement and output-claim variants: `SettleStageOutcome { scope_kind: IdempotencyScopeKind, record_version: SettlementOutcomeRecordVersion, outcome_form: IdempotencyOutcomeRecordForm, observed_fact_kind: Option<ObservedSettlementFactKind> }` and `ClaimSingleUseOutputs { scope_kind: IdempotencyScopeKind, claimed_output_slots: Vec<SingleUseCustodySlotForm> }`.
//!     - Saga-checkpoint and bounded-scan variants: `CheckpointSagaRun { scope_kind: IdempotencyScopeKind, record_version: SettlementOutcomeRecordVersion, compensable_stage_count: u16 }`, `ListLapsedRecords { table_kind: IdempotencyRecordTableKind, max_records: u16 }`, and `PurgeExpiredRecords { table_kind: IdempotencyRecordTableKind, max_records: u16 }`.
//!   - Closed output form descriptor `IdempotencyStoreOutputForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `const fn operation_kind(&self) -> IdempotencyStoreOperationKind` and `const fn namespace(&self) -> &IdempotencyNamespace` so family `acceptance` computes output forms from declarations, plan parameters, and input descriptors alone without reading payload bytes (each `Vec<SingleUseCustodySlotForm>` field is an ordered `0..slot_count` positional slot sequence where identical slot-form descriptors may repeat across distinct positional slots):
//!     - Stage-lease and replay variants: `StageLeaseOrReplay { namespace: IdempotencyNamespace, scope_kind: IdempotencyScopeKind, custody_slots: Vec<SingleUseCustodySlotForm>, expected_outcome_form: IdempotencyOutcomeRecordForm }`, `StageResumedOrReplay { namespace: IdempotencyNamespace, scope_kind: IdempotencyScopeKind, custodied_input_slots: Vec<SingleUseCustodySlotForm>, expected_outcome_form: IdempotencyOutcomeRecordForm }`, and `StageLeaseRenewed { namespace: IdempotencyNamespace, scope_kind: IdempotencyScopeKind }`.
//!     - Stage-settlement and output-claim variants: `StageOutcomeSettled { namespace: IdempotencyNamespace, scope_kind: IdempotencyScopeKind, record_version: SettlementOutcomeRecordVersion, outcome_form: IdempotencyOutcomeRecordForm }` and `SingleUseOutputsClaimed { namespace: IdempotencyNamespace, scope_kind: IdempotencyScopeKind, claimed_output_slots: Vec<SingleUseCustodySlotForm> }`.
//!     - Saga-checkpoint and bounded-scan variants: `SagaRunCheckpointed { namespace: IdempotencyNamespace, scope_kind: IdempotencyScopeKind, record_version: SettlementOutcomeRecordVersion, compensable_stage_count: u16 }`, `LapsedRecordsListed { namespace: IdempotencyNamespace, table_kind: IdempotencyRecordTableKind, max_records: u16 }`, and `ExpiredRecordsPurged { namespace: IdempotencyNamespace, table_kind: IdempotencyRecordTableKind, max_records: u16 }`.
//!   - Holder plan parameters `IdempotencyStorePlanParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `namespace: IdempotencyNamespace`, `timing_policy: RetentionAndLeasePolicy`, `admitted_tables: BTreeSet<IdempotencyRecordTableKind>`, `admitted_operations: BTreeSet<IdempotencyStoreOperationKind>`), constructed via `IdempotencyStorePlanParams::try_new(params: IdempotencyStorePlanParamsConstructorParams) -> IdempotencyStorePlanParamsReturn` enforcing non-empty `BTreeSet` sets and verifying every `admitted_operations` entry with a `fixed_table_kind` is covered by `admitted_tables`.
//!   - Adapter member declaration `IdempotencyStoreDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `identifier: IdempotencyStoreIdentifier`, `supported_tables: BTreeSet<IdempotencyRecordTableKind>`, `supported_operations: BTreeSet<IdempotencyStoreOperationKind>`, `supported_record_versions: BTreeSet<SettlementOutcomeRecordVersion>`, `lease_duration_bounds: LeaseDurationBounds`, `retention_bounds: RetentionBounds`, `max_fingerprint_slots: usize`, `max_single_use_custody_slots: usize`, `max_saga_compensable_stages: u16`, `max_scan_batch_records: u16`, `enforces_at_rest_secret_encryption: bool`, `can_raise_post_admission_failure: bool`), constructed via `IdempotencyStoreDeclaration::try_new(params: IdempotencyStoreDeclarationConstructorParams) -> IdempotencyStoreDeclarationReturn`.
//!   - Uniquely owned secret-free thread-safe error `IdempotencyStoreDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `From<IdempotencyPrimitiveError> for IdempotencyStoreDeclarationError`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles and zero raw secret bytes, delegating `std::error::Error::source` solely on `IdempotencyPrimitive(IdempotencyPrimitiveError)`):
//!     - Upstream callee, identifier-boundary, namespace, and timing variants: `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `UnknownIdentifierName { domain, unrecognized_name }`, `UnknownWireCode { domain, wire_code }`, `NamespaceLengthOutOfBounds { min_bytes, max_bytes, actual_bytes }`, `InvalidNamespaceSyntax`, `LeaseBoundsInvalid { min_millis, max_millis }`, `RetentionBoundsInvalid { min_millis, max_millis }`, `LeaseDurationOutOfBounds { min_millis, max_millis, actual_millis }`, `RetentionDurationOutOfBounds { min_millis, max_millis, actual_millis }`, `RetentionShorterThanLease { lease_duration_millis, retention_duration_millis }`, `ZeroGrantOrSettlementTimestamp`, and `TimestampDeadlineOverflow { base_unix_millis, duration_millis }`.
//!     - Fingerprint-slot and single-use custody-slot variants: `PublicFingerprintByteCeilingOutOfBounds { actual_bytes, max_bytes }`, `ZeroSlotKeyedDigest`, `EmptyFingerprintSlotList`, `FingerprintSlotCountExceedsMaximum { actual_count, max_count }`, `NonAscendingSlotIndex { previous_slot_index, offending_slot_index }`, `MemoryOnlyCustodyForbidden { material_kind }`, `SingleUseByteLengthOutOfBounds { min_bytes, max_bytes, actual_bytes }`, `CustodySlotFormMismatch { expected_form, actual_form }`, `SecretCustodyRequiresAtRestCiphertext`, `PublicCustodyRejectsCiphertextEnvelope`, and `EncryptedCiphertextLengthOutOfBounds { min_bytes, max_bytes, actual_bytes }`.
//!     - Service-deduplication and settlement outcome-record variants: `Caip2PrincipalFormMismatch { namespace, principal_form }`, `ZeroVerifierKeyIdentifier`, `NonAuthoritativeRotationScheme { signer_scheme }`, `InvalidReplayKeyingMode { expected_mode, actual_mode }`, `ZeroRotationCounter`, `InvalidHostDeduplicationLabel`, `SingleUseOutputRequiresCustodyForm`, `MultiUseOutputRejectsSingleUseCustodyForm`, `OutputEncryptionModeMismatch`, `EmptyOutcomeOutputSlots`, `OutcomeOutputSlotCountExceedsMaximum { actual_count, max_count }`, `ScopeNotAdmittedByTable { table_kind, scope_kind }`, `SettlementPrecedesKeyIssue { issued_at_unix_millis, settled_at_unix_millis }`, and `OutcomeSlotDeclarationMismatch`.
//!     - Saga-progress, holder-plan, and member-declaration variants: `SagaStageCountExceedsMaximum { actual_count, max_count }`, `SagaCorrelationMismatch`, `MissingSagaTransitionChildKey`, `UnresolvableSagaRequiresEscalation`, `EmptyAdmittedSet`, `OperationTableNotAdmitted { operation_kind, required_table }`, `ScanBatchExceedsMaximum { actual_records, max_records }`, and `AtRestSecretEncryptionMandatory`.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!     - Builders: `<Type>ConstructorParamsOverrides` structs paired with `<Type>Overrides` aliases, `build_<type>_constructor_params`, and `build_<type>` for every fallibly constructed value, custody slot, deduplication identity, outcome record, saga progress record, plan-params struct, and member declaration, alongside direct builders `SingleUseCustodyValueOverrides` / `build_single_use_custody_value`, `SingleUseCustodySlotRejectedErrorOverrides` / `build_single_use_custody_slot_rejected_error`, `IdempotencyStoreInputFormOverrides` / `build_idempotency_store_input_form`, and `IdempotencyStoreOutputFormOverrides` / `build_idempotency_store_output_form`.
//!     - Multi-sample seeded `proptest` form and record strategies: `arb_idempotency_namespace`, `arb_retention_and_lease_policy`, `arb_input_fingerprint_slot_form`, `arb_input_fingerprint_record`, `arb_single_use_custody_slot_form`, `arb_encrypted_custody_slot_record`, `arb_service_deduplication_form`, `arb_service_deduplication_identity`, `arb_idempotency_outcome_record_form`, `arb_idempotency_outcome_record`, `arb_saga_run_progress_record`, `arb_idempotency_store_input_form`, `arb_idempotency_store_plan_params`, and `arb_idempotency_store_declaration`.
//!
//! Branches (`IdempotencyStoreDomain`, `IdempotencyStoreIdentifier`, `IdempotencyRecordTableKind`, `IdempotencyStoreOperationKind`, `SagaStageProgressState`, `SagaRunLifecycleState`, and `SagaEscalationState` `name` and `wire_code`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `IdempotencyStoreDomain`, `IdempotencyStoreIdentifier` (`Redb` -> `"redb"`, `1_u8`), `IdempotencyRecordTableKind`, `IdempotencyStoreOperationKind`, `SagaStageProgressState`, `SagaRunLifecycleState`, or `SagaEscalationState` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling and nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`IdempotencyStoreDomain::try_from_name`, `IdempotencyStoreIdentifier::try_from_name`, `IdempotencyRecordTableKind::try_from_name`, `IdempotencyStoreOperationKind::try_from_name`, `SagaStageProgressState::try_from_name`, `SagaRunLifecycleState::try_from_name`, `SagaEscalationState::try_from_name`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`IdempotencyStoreDomain::try_from_wire_code`, `IdempotencyStoreIdentifier::try_from_wire_code`, `IdempotencyRecordTableKind::try_from_wire_code`, `IdempotencyStoreOperationKind::try_from_wire_code`, `SagaStageProgressState::try_from_wire_code`, `SagaRunLifecycleState::try_from_wire_code`, `SagaEscalationState::try_from_wire_code`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive check maps `wire_code` to its owning closed variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check fails closed at the boundary.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`IdempotencyRecordTableKind::admits_scope_kind` and `IdempotencyStoreOperationKind::fixed_table_kind`):
//! - `BRANCH-TABLE-ADMITS-STAGE-SCOPE`: Condition: `self == IdempotencyRecordTableKind::StageLeasesAndOutcomes` and `scope_kind` is `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, or `SagaFinalizer`.
//!   Decision: exhaustive `(self, scope_kind)` match admits stage, inner-call, compensation, and finalizer scopes into `stage_leases_and_outcomes`.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-TABLE-ADMITS-SAGA-RUN-SCOPE`: Condition: `self == IdempotencyRecordTableKind::SagaRuns` and `scope_kind == IdempotencyScopeKind::SagaRun`.
//!   Decision: exhaustive `(self, scope_kind)` match admits run-level saga keys into `saga_runs`.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-TABLE-REFUSES-DISJOINT-SCOPE`: Condition: `(StageLeasesAndOutcomes, SagaRun)` or `(SagaRuns, StageExecution | InnerFamilyCall | SagaCompensation | SagaFinalizer)`.
//!   Decision: exhaustive `(self, scope_kind)` match rejects cross-table scope mixing.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-OPERATION-FIXED-OR-PARAMETERIZED-TABLE`: Condition: any `IdempotencyStoreOperationKind` variant queried via `fixed_table_kind(self)`.
//!   Decision: exhaustive `match` maps `AcquireStageLease`, `ResumeStageByKey`, `RenewStageLease`, `SettleStageOutcome`, and `ClaimSingleUseOutputs` to `Some(StageLeasesAndOutcomes)`, `CheckpointSagaRun` to `Some(SagaRuns)`, and `ListLapsedRecords` and `PurgeExpiredRecords` to `None`.
//!   Dependency: none.
//!   Outcome: returns `Option<IdempotencyRecordTableKind>`.
//!
//! Branches (`IdempotencyNamespace::try_new`, `IdempotencyNamespace::as_str`, and `IdempotencyNamespace::fmt`):
//! - `BRANCH-NAMESPACE-LENGTH-OUT-OF-BOUNDS`: Condition: `params.namespace.len() < MIN_NAMESPACE_BYTE_LENGTH` (`1`) or `params.namespace.len() > MAX_NAMESPACE_BYTE_LENGTH` (`128`).
//!   Decision: rejects empty or oversized namespace string before character scanning.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::NamespaceLengthOutOfBounds { min_bytes: MIN_NAMESPACE_BYTE_LENGTH, max_bytes: MAX_NAMESPACE_BYTE_LENGTH, actual_bytes: params.namespace.len() })`.
//! - `BRANCH-NAMESPACE-INVALID-SYNTAX`: Condition: `params.namespace.len()` lies within `[MIN_NAMESPACE_BYTE_LENGTH, MAX_NAMESPACE_BYTE_LENGTH]`, and any byte lies outside `[a-z0-9_.-]`, the leading or trailing byte lies outside `[a-z0-9]`, or `params.namespace.contains("..")`.
//!   Decision: rejects non-canonical, delimiter-ambiguous, or traversal-capable namespace text.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)`.
//! - `BRANCH-NAMESPACE-VALID`: Condition: `params.namespace.len()` lies within `[MIN_NAMESPACE_BYTE_LENGTH, MAX_NAMESPACE_BYTE_LENGTH]`, every byte lies in `[a-z0-9_.-]`, leading and trailing bytes lie in `[a-z0-9]`, and zero `".."` segments appear.
//!   Decision: admits canonical holder-scoped namespace string (`as_str` and `Display::fmt` borrow and write the validated string verbatim).
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns `Ok(IdempotencyNamespace)`.
//!
//! Branches (`LeaseDurationBounds::try_new`, `LeaseDurationBounds::admits`, `RetentionBounds::try_new`, `RetentionBounds::admits`, `RetentionAndLeasePolicy::try_new`, `RetentionAndLeasePolicy::validate_against_bounds`, `RetentionAndLeasePolicy::lease_expires_at_unix_millis`, and `RetentionAndLeasePolicy::retention_expires_at_unix_millis`):
//! - `BRANCH-LEASE-BOUNDS-INVALID`: Condition: `params.min_millis < MIN_LEASE_DURATION_MILLIS`, `params.max_millis > MAX_LEASE_DURATION_MILLIS`, or `params.min_millis > params.max_millis`.
//!   Decision: rejects inverted or out-of-ceiling lease duration window.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::LeaseBoundsInvalid { min_millis: params.min_millis, max_millis: params.max_millis })`.
//! - `BRANCH-LEASE-BOUNDS-VALID`: Condition: `MIN_LEASE_DURATION_MILLIS <= params.min_millis <= params.max_millis <= MAX_LEASE_DURATION_MILLIS`.
//!   Decision: constructs `LeaseDurationBounds` (`admits` returns `self.min_millis <= lease_duration_millis && lease_duration_millis <= self.max_millis`).
//!   Dependency: none.
//!   Outcome: returns `Ok(LeaseDurationBounds)`.
//! - `BRANCH-RETENTION-BOUNDS-INVALID`: Condition: `params.min_millis < MIN_RETENTION_DURATION_MILLIS`, `params.max_millis > MAX_RETENTION_DURATION_MILLIS`, or `params.min_millis > params.max_millis`.
//!   Decision: rejects inverted or out-of-ceiling retention duration window.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::RetentionBoundsInvalid { min_millis: params.min_millis, max_millis: params.max_millis })`.
//! - `BRANCH-RETENTION-BOUNDS-VALID`: Condition: `MIN_RETENTION_DURATION_MILLIS <= params.min_millis <= params.max_millis <= MAX_RETENTION_DURATION_MILLIS`.
//!   Decision: constructs `RetentionBounds` (`admits` returns `self.min_millis <= retention_duration_millis && retention_duration_millis <= self.max_millis`).
//!   Dependency: none.
//!   Outcome: returns `Ok(RetentionBounds)`.
//! - `BRANCH-TIMING-POLICY-LEASE-OUT-OF-BOUNDS`: Condition: `lease_duration_millis` lies outside `[MIN_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS]` in `try_new`, or outside `lease_bounds` in `validate_against_bounds`.
//!   Decision: refuses lease duration violating global or member-declared bounds.
//!   Dependency: `LeaseDurationBounds::admits`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds { min_millis, max_millis, actual_millis: lease_duration_millis })`.
//! - `BRANCH-TIMING-POLICY-RETENTION-OUT-OF-BOUNDS`: Condition: `lease_duration_millis` is in bounds and `retention_duration_millis` lies outside `[MIN_RETENTION_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS]` in `try_new`, or outside `retention_bounds` in `validate_against_bounds`.
//!   Decision: refuses retention duration violating global or member-declared bounds.
//!   Dependency: `RetentionBounds::admits`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::RetentionDurationOutOfBounds { min_millis, max_millis, actual_millis: retention_duration_millis })`.
//! - `BRANCH-TIMING-POLICY-RETENTION-SHORTER-THAN-LEASE`: Condition: both `lease_duration_millis` and `retention_duration_millis` lie within their respective bounds, and `retention_duration_millis < lease_duration_millis`.
//!   Decision: refuses policy whose retention window expires before its in-flight lease lapses.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::RetentionShorterThanLease { lease_duration_millis, retention_duration_millis })`.
//! - `BRANCH-TIMING-POLICY-VALID`: Condition: `lease_duration_millis` and `retention_duration_millis` lie within global (and member-declared) bounds and `retention_duration_millis >= lease_duration_millis`.
//!   Decision: admits timing policy.
//!   Dependency: `LeaseDurationBounds::admits` and `RetentionBounds::admits`.
//!   Outcome: returns `Ok(RetentionAndLeasePolicy)`.
//! - `BRANCH-DEADLINE-ZERO-BASE-TIMESTAMP`: Condition: `granted_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` or `settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: rejects zero timestamp prior to deadline addition.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp)`.
//! - `BRANCH-DEADLINE-OVERFLOW`: Condition: base timestamp `>= MIN_ISSUED_AT_UNIX_MILLIS` and `base_unix_millis.checked_add(duration_millis)` returns `None`.
//!   Decision: detects `u64` millisecond deadline overflow via checked integer addition.
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::TimestampDeadlineOverflow { base_unix_millis, duration_millis })`.
//! - `BRANCH-DEADLINE-CHECKED-ADD-SUCCESS`: Condition: base timestamp `>= MIN_ISSUED_AT_UNIX_MILLIS` and `base_unix_millis.checked_add(duration_millis)` returns `Some(deadline_unix_millis)`.
//!   Decision: computes exact expiry timestamp without bare integer operators.
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Ok(deadline_unix_millis)`.
//!
//! Branches (`InputFingerprintSlotForm::validate_bounds`, `InputFingerprintSlot::try_new`, `InputFingerprintRecord::try_new`, and `InputFingerprintRecord::slot_forms`):
//! - `BRANCH-FINGERPRINT-FORM-PUBLIC-CEILING-OUT-OF-BOUNDS`: Condition: `self` is `PublicProductEncoding { declared_max_encoded_bytes }` with `declared_max_encoded_bytes == 0` or `declared_max_encoded_bytes > MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`.
//!   Decision: rejects empty or oversized public product encoding ceiling.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::PublicFingerprintByteCeilingOutOfBounds { actual_bytes: declared_max_encoded_bytes, max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH })`.
//! - `BRANCH-FINGERPRINT-FORM-SECRET-LENGTH-OUT-OF-BOUNDS`: Condition: `self` is `SecretWrapperDigest { secret_form }` and `secret_form.declared_byte_length()` lies outside `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
//!   Decision: rejects out-of-bounds `SecretFormDescriptor` byte length.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds { min_bytes: MIN_SECRET_BYTE_LENGTH, max_bytes: MAX_SECRET_BYTE_LENGTH, actual_bytes: secret_form.declared_byte_length() })`.
//! - `BRANCH-FINGERPRINT-FORM-SINGLE-USE-LENGTH-OUT-OF-BOUNDS`: Condition: `self` is `SingleUseWrapperDigest { single_use_form }` and `single_use_form.declared_byte_length()` lies outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: rejects out-of-bounds `SingleUseFormDescriptor` byte length.
//!   Dependency: `SingleUseFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds { min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes: MAX_SINGLE_USE_BYTE_LENGTH, actual_bytes: single_use_form.declared_byte_length() })`.
//! - `BRANCH-FINGERPRINT-FORM-VALID`: Condition: `self` carries an in-bounds `PublicProductEncoding`, `SecretWrapperDigest`, or `SingleUseWrapperDigest` descriptor.
//!   Decision: admits fingerprint slot form descriptor.
//!   Dependency: `SecretFormDescriptor::declared_byte_length` or `SingleUseFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Ok(self)`.
//! - `BRANCH-FINGERPRINT-SLOT-ZERO-DIGEST`: Condition: `params.slot_form.validate_bounds()` succeeds and `params.slot_digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH]`.
//!   Decision: refuses all-zero uninitialized `KeyedDigest` bytes.
//!   Dependency: `InputFingerprintSlotForm::validate_bounds`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ZeroSlotKeyedDigest)`.
//! - `BRANCH-FINGERPRINT-SLOT-VALID`: Condition: `params.slot_form.validate_bounds()` succeeds and `params.slot_digest.bytes != [0_u8; KEYED_DIGEST_BYTE_LENGTH]`.
//!   Decision: constructs validated `InputFingerprintSlot` (propagating any `validate_bounds` error unchanged).
//!   Dependency: `InputFingerprintSlotForm::validate_bounds`.
//!   Outcome: returns `Ok(InputFingerprintSlot)`.
//! - `BRANCH-FINGERPRINT-RECORD-EMPTY-SLOTS`: Condition: `params.slots.is_empty()`.
//!   Decision: refuses fingerprint record declaring zero input slots.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::EmptyFingerprintSlotList)`.
//! - `BRANCH-FINGERPRINT-RECORD-COUNT-EXCEEDS-MAXIMUM`: Condition: `params.slots.len() > MAX_INPUT_FINGERPRINT_SLOTS` (`16`).
//!   Decision: refuses slot vector exceeding `MAX_INPUT_FINGERPRINT_SLOTS`.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::FingerprintSlotCountExceedsMaximum { actual_count: params.slots.len(), max_count: MAX_INPUT_FINGERPRINT_SLOTS })`.
//! - `BRANCH-FINGERPRINT-RECORD-NON-ASCENDING-INDEX`: Condition: `params.slots.len()` lies within `1..=MAX_INPUT_FINGERPRINT_SLOTS` and any adjacent pair satisfies `current.slot_index() <= previous.slot_index()`.
//!   Decision: rejects duplicate or out-of-order slot indices.
//!   Dependency: `InputFingerprintSlot::slot_index`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex { previous_slot_index, offending_slot_index })`.
//! - `BRANCH-FINGERPRINT-RECORD-VALID`: Condition: `params.slots.len()` lies within `1..=MAX_INPUT_FINGERPRINT_SLOTS` in strictly ascending `slot_index` order.
//!   Decision: admits `InputFingerprintRecord` (`slot_forms` projects each slot's `InputFingerprintSlotForm` in order).
//!   Dependency: `InputFingerprintSlot::slot_index` and `InputFingerprintSlot::slot_form`.
//!   Outcome: returns `Ok(InputFingerprintRecord)`.
//!
//! Branches (`SingleUseCustodySlotForm::validate_custody_eligibility`, `SingleUseCustodySlotForm::requires_at_rest_encryption`, `SingleUseCustodySlotForm::single_use_scope`, `SingleUseCustodyValue::slot_form`, `SingleUseCustodySlot::try_new`, `SingleUseCustodySlotRejectedError::into_unconsumed`, and `EncryptedCustodySlotRecord::try_new`):
//! - `BRANCH-CUSTODY-FORM-MEMORY-ONLY-REFUSED`: Condition: `self` is `SingleUseCustodySlotForm::RawWrapper(form)` with `form.custody_class() == Some(SecretCustodyClass::MemoryOnly)` and `form.material_kind() == Some(material_kind)`.
//!   Decision: refuses durable custody admission for memory-only runtime secrets (such as `DecryptedCredential`, `PieceGroupKey`, and `ProtocolWitness`).
//!   Dependency: `SingleUseFormDescriptor::custody_class` and `SingleUseFormDescriptor::material_kind`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden { material_kind })`.
//! - `BRANCH-CUSTODY-FORM-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: `self` is `RawWrapper(form)` with eligible custody class and `form.declared_byte_length()` outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: rejects zero-width or oversized `SingleUseFormDescriptor` byte length.
//!   Dependency: `SingleUseFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds { min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes: MAX_SINGLE_USE_BYTE_LENGTH, actual_bytes: form.declared_byte_length() })`.
//! - `BRANCH-CUSTODY-FORM-ADMITTED-AND-PROJECTIONS`: Condition: `self` is `DeploymentAllocation(_)`, `IssuanceSecret(_)`, `SignedIntent(_)`, `ClaimVoucher(_)`, or `RawWrapper(form)` with `PublicUnscoped` or `CustodyProtected` custody class and in-bounds byte length.
//!   Decision: admits custody slot form; `requires_at_rest_encryption` returns `true` on `IssuanceSecret(_)` and `SingleUsePayloadKind::Secret` `RawWrapper` variants and `false` otherwise; `single_use_scope` maps `IssuanceSecret(desc)` via `desc.identity_scope().to_single_use_scope()`, `RawWrapper(form)` via `form.scope()`, and public protocol single-use forms to `SingleUseScope::Unscoped`.
//!   Dependency: `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::scope`, `IssuanceSecretFormDescriptor::identity_scope`, and `IdentityScope::to_single_use_scope`.
//!   Outcome: returns `Ok(self)` (and the projected `bool` or `SingleUseScope`).
//! - `BRANCH-CUSTODY-VALUE-FORM-DESCRIPTOR-AND-SAFE-FORMAT`: Condition: any `SingleUseCustodyValue` variant inspected via `slot_form(&self)` or formatted via `Debug` / `Display`.
//!   Decision: exhaustive `match` projects the wrapped value's `SingleUseCustodySlotForm` and renders form-descriptor metadata alone without reading or exposing secret or canonical payload bytes.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseDeploymentId::form_descriptor`, `IssuanceSecretProduct::form_descriptor`, `SignedIntentProduct::form_descriptor`, and `ClaimVoucherProduct::form_descriptor`.
//!   Outcome: returns `SingleUseCustodySlotForm` or `std::fmt::Result`.
//! - `BRANCH-CUSTODY-SLOT-FORM-MISMATCH-RECOVERED`: Condition: `params.value.slot_form() != params.slot_form` in `SingleUseCustodySlot::try_new`.
//!   Decision: refuses mismatched custody slot descriptor before consuming custody and moves `params.value` intact into `SingleUseCustodySlotRejectedError` (`into_unconsumed` recovers the unconsumed `SingleUseCustodyValue` by move).
//!   Dependency: `SingleUseCustodyValue::slot_form`.
//!   Outcome: returns `Err(SingleUseCustodySlotRejectedError)` with `reason == CustodySlotFormMismatch { expected_form: params.slot_form, actual_form }` and unconsumed `SingleUseCustodyValue`.
//! - `BRANCH-CUSTODY-SLOT-INELIGIBLE-FORM-RECOVERED`: Condition: `params.value.slot_form() == params.slot_form` and `params.slot_form.validate_custody_eligibility()` returns `Err(reason)`.
//!   Decision: refuses ineligible (`MemoryOnly` or out-of-bounds) custody slot before consuming custody and returns `params.value` unconsumed by move inside `SingleUseCustodySlotRejectedError`.
//!   Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Err(SingleUseCustodySlotRejectedError)` carrying `reason` and unconsumed `SingleUseCustodyValue`.
//! - `BRANCH-CUSTODY-SLOT-VALID-AND-CONSUME`: Condition: `params.value.slot_form() == params.slot_form` and `params.slot_form.validate_custody_eligibility()` returns `Ok(_)`.
//!   Decision: encapsulates move-only `SingleUseCustodyValue` at `params.slot_index` (`into_value` transfers ownership out by move once).
//!   Dependency: `SingleUseCustodyValue::slot_form` and `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Ok(SingleUseCustodySlot)`.
//! - `BRANCH-ENCRYPTED-CUSTODY-RECORD-ZERO-DIGEST`: Condition: `params.slot_form.validate_custody_eligibility()` succeeds and `params.payload_digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH]`.
//!   Decision: refuses all-zero custody payload digest.
//!   Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ZeroSlotKeyedDigest)`.
//! - `BRANCH-ENCRYPTED-CUSTODY-RECORD-SECRET-PLAINTEXT-REFUSED`: Condition: `params.slot_form.requires_at_rest_encryption()` is `true` and `params.storage_envelope` is `CanonicalPublicBytes { .. }`.
//!   Decision: refuses unencrypted persistence of secret-bearing custody material.
//!   Dependency: `SingleUseCustodySlotForm::requires_at_rest_encryption`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SecretCustodyRequiresAtRestCiphertext)`.
//! - `BRANCH-ENCRYPTED-CUSTODY-RECORD-PUBLIC-CIPHERTEXT-REFUSED`: Condition: `params.slot_form.requires_at_rest_encryption()` is `false` and `params.storage_envelope` is `AtRestEncryptedCiphertext { .. }`.
//!   Decision: refuses ciphertext envelope on a declared non-secret `PublicUnscoped` custody slot.
//!   Dependency: `SingleUseCustodySlotForm::requires_at_rest_encryption`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::PublicCustodyRejectsCiphertextEnvelope)`.
//! - `BRANCH-ENCRYPTED-CUSTODY-RECORD-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: envelope kind matches `requires_at_rest_encryption()`, and `ciphertext_bytes.len()` lies outside `[MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES]` or `encoded_bytes.len()` lies outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: rejects empty, unauthenticated-short, or oversized persisted custody bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::EncryptedCiphertextLengthOutOfBounds { .. })` or `Err(IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds { .. })`.
//! - `BRANCH-ENCRYPTED-CUSTODY-RECORD-VALID`: Condition: `slot_form` is custody-eligible, `payload_digest` is non-zero, envelope kind matches `requires_at_rest_encryption()`, and byte length lies within its declared bounds.
//!   Decision: constructs `EncryptedCustodySlotRecord`.
//!   Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility` and `SingleUseCustodySlotForm::requires_at_rest_encryption`.
//!   Outcome: returns `Ok(EncryptedCustodySlotRecord)`.
//!
//! Branches (`ServiceDeduplicationForm::validate_authority`, `ServiceDeduplicationIdentity::try_new`, `ServiceDeduplicationIdentity::form_descriptor`, and `ServiceDeduplicationIdentity::replay_keying_mode`):
//! - `BRANCH-DEDUP-CAIP2-PRINCIPAL-FORM-MISMATCH`: Condition: `ChainIntent { chain_id, acting_principal, .. }` presents `(Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::ProtocolBytes64)` or `(Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::EvmBytes20)`.
//!   Decision: rejects cross-namespace `CAIP-2` chain ID and principal width combination.
//!   Dependency: `Caip2ChainId::namespace` and `PrincipalId::form_descriptor`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::Caip2PrincipalFormMismatch { namespace: chain_id.namespace(), principal_form: acting_principal.form_descriptor() })`.
//! - `BRANCH-DEDUP-ZERO-VERIFIER-KEY-ID`: Condition: `ClaimVoucher { verifier_key_id, .. }` has `verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`.
//!   Decision: refuses all-zero claim-verifier key identifier.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ZeroVerifierKeyIdentifier)`.
//! - `BRANCH-DEDUP-NON-AUTHORITATIVE-ROTATION-SCHEME`: Condition: `KeyRotationCounter { signer_scheme, .. }` in `validate_authority` or `KeyRotation { signer_scheme, .. }` in `try_new` has `!signer_scheme.has_pq_rotation_and_migration_authority()`.
//!   Decision: refuses non-`ML-DSA-87` signature scheme (including `Secp256k1`) for post-quantum key-commitment rotation deduplication.
//!   Dependency: `SignatureSchemeId::has_pq_rotation_and_migration_authority`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::NonAuthoritativeRotationScheme { signer_scheme })`.
//! - `BRANCH-DEDUP-INVALID-REPLAY-KEYING-MODE`: Condition: `KeyRotation { replay_mode, .. }` has `replay_mode != ReplayKeyingModeIdentifier::RotationCounter` (with `signer_scheme` authoritative).
//!   Decision: refuses non-rotation replay-keying mode on a rotation counter deduplication identity.
//!   Dependency: `IntentNonce::replay_mode` or `VoucherNonce::replay_mode`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::InvalidReplayKeyingMode { expected_mode: ReplayKeyingModeIdentifier::RotationCounter, actual_mode: replay_mode })`.
//! - `BRANCH-DEDUP-ZERO-ROTATION-COUNTER`: Condition: `KeyRotation { rotation_counter: 0, .. }` with authoritative `signer_scheme` and `RotationCounter` replay mode.
//!   Decision: refuses zero rotation sequence counter.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ZeroRotationCounter)`.
//! - `BRANCH-DEDUP-INVALID-HOST-LABEL`: Condition: `HostResource { resource_label }` has byte length outside `[MIN_LOCAL_DEDUPLICATION_LABEL_BYTES, MAX_LOCAL_DEDUPLICATION_LABEL_BYTES]`, leading or trailing ASCII whitespace, or any ASCII control / NUL byte.
//!   Decision: refuses empty, oversized, padded, or control-byte host resource deduplication label.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::InvalidHostDeduplicationLabel)`.
//! - `BRANCH-DEDUP-VALID-AND-PROJECTIONS`: Condition: `ChainIntent`, `ClaimVoucher`, `KeyRotation`, `RegistryDeployment`, `MerkleArtifact`, or `HostResource` satisfies all namespace, non-zero identifier, rotation-authority, counter, and label invariants.
//!   Decision: constructs `ServiceDeduplicationIdentity`, projecting `ServiceDeduplicationForm` via `form_descriptor` (using `MerkleRoot::scheme_id` on `MerkleArtifact`) and `Option<ReplayKeyingModeIdentifier>` via `replay_keying_mode` (`Some(IntentCounter)`, `Some(VoucherIdentifier)`, `Some(RotationCounter)`, or `None`).
//!   Dependency: `Caip2ChainId::namespace`, `PrincipalId::form_descriptor`, `DeploymentId::form_descriptor`, `MerkleRoot::scheme_id`, `IntentNonce::replay_mode`, and `VoucherNonce::replay_mode`.
//!   Outcome: returns `Ok(ServiceDeduplicationIdentity)`.
//!
//! Branches (`OutcomeOutputSlotDeclaration::try_new`, `IdempotencyOutcomeRecordForm::try_new`, `IdempotencyOutcomeRecord::try_new`, and `IdempotencyOutcomeRecord::matches_form`):
//! - `BRANCH-OUTCOME-SLOT-MISSING-SINGLE-USE-FORM`: Condition: `params.custody_mode.is_single_use()` is `true` and `params.single_use_custody_form.is_none()`.
//!   Decision: refuses claim-once single-use output slot lacking its `SingleUseCustodySlotForm`.
//!   Dependency: `OutputSlotCustodyMode::is_single_use`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SingleUseOutputRequiresCustodyForm)`.
//! - `BRANCH-OUTCOME-SLOT-UNEXPECTED-SINGLE-USE-FORM`: Condition: `params.custody_mode.is_single_use()` is `false` and `params.single_use_custody_form.is_some()`.
//!   Decision: refuses multi-use output slot carrying a single-use custody form descriptor.
//!   Dependency: `OutputSlotCustodyMode::is_single_use`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::MultiUseOutputRejectsSingleUseCustodyForm)`.
//! - `BRANCH-OUTCOME-SLOT-ENCRYPTION-MISMATCH`: Condition: `params.custody_mode.is_single_use()` is `true` with custody-eligible `Some(form)`, and `params.custody_mode.is_encrypted_at_rest() != form.requires_at_rest_encryption()`.
//!   Decision: refuses single-use output slot whose `OutputSlotCustodyMode` disagrees with `form.requires_at_rest_encryption()`.
//!   Dependency: `SingleUseCustodySlotForm::validate_custody_eligibility`, `OutputSlotCustodyMode::is_encrypted_at_rest`, and `SingleUseCustodySlotForm::requires_at_rest_encryption`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::OutputEncryptionModeMismatch)`.
//! - `BRANCH-OUTCOME-SLOT-VALID`: Condition: multi-use `custody_mode` pairs with `None`, or single-use `custody_mode` pairs with custody-eligible `Some(form)` matching `is_encrypted_at_rest()`.
//!   Decision: constructs `OutcomeOutputSlotDeclaration` (propagating any `validate_custody_eligibility` error unchanged).
//!   Dependency: `OutputSlotCustodyMode::is_single_use`, `OutputSlotCustodyMode::is_encrypted_at_rest`, `SingleUseCustodySlotForm::validate_custody_eligibility`, and `SingleUseCustodySlotForm::requires_at_rest_encryption`.
//!   Outcome: returns `Ok(OutcomeOutputSlotDeclaration)`.
//! - `BRANCH-OUTCOME-FORM-EMPTY-OR-OVERSIZED-SLOTS`: Condition: `params.arm_form` is `IdempotencyOutcomeArmForm::OutputProducts { output_slots }` with `output_slots.is_empty()` or `output_slots.len() > MAX_SETTLED_OUTPUT_SLOTS`.
//!   Decision: refuses empty or oversized output-product slot declaration list.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::EmptyOutcomeOutputSlots)` or `Err(IdempotencyStoreDeclarationError::OutcomeOutputSlotCountExceedsMaximum { actual_count: output_slots.len(), max_count: MAX_SETTLED_OUTPUT_SLOTS })`.
//! - `BRANCH-OUTCOME-FORM-NON-ASCENDING-SLOTS`: Condition: `OutputProducts { output_slots }` has `1..=MAX_SETTLED_OUTPUT_SLOTS` entries and any adjacent pair satisfies `current.slot_index() <= previous.slot_index()`.
//!   Decision: rejects duplicate or out-of-order output slot indices.
//!   Dependency: `OutcomeOutputSlotDeclaration::slot_index`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex { previous_slot_index, offending_slot_index })`.
//! - `BRANCH-OUTCOME-FORM-VALID`: Condition: `params.arm_form` is `ObservedSettlement { .. }`, or `OutputProducts { output_slots }` with `1..=MAX_SETTLED_OUTPUT_SLOTS` strictly ascending entries.
//!   Decision: constructs `IdempotencyOutcomeRecordForm`.
//!   Dependency: `OutcomeOutputSlotDeclaration::slot_index`.
//!   Outcome: returns `Ok(IdempotencyOutcomeRecordForm)`.
//! - `BRANCH-OUTCOME-RECORD-INVALID-STAGE-SCOPE`: Condition: `!IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(params.stage_key.scope_kind())`.
//!   Decision: refuses `SagaRun` key inside a stage settlement outcome record.
//!   Dependency: `StageIdempotencyKey::scope_kind` and `IdempotencyRecordTableKind::admits_scope_kind`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable { table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes, scope_kind: params.stage_key.scope_kind() })`.
//! - `BRANCH-OUTCOME-RECORD-SETTLEMENT-PRECEDES-ISSUE`: Condition: `stage_key` has an admitted stage scope and `params.envelope.settled_at_unix_millis() < params.stage_key.issued_at_unix_millis()`.
//!   Decision: refuses outcome envelope whose settlement timestamp precedes its key's issue timestamp.
//!   Dependency: `SettlementOutcomeEnvelope::settled_at_unix_millis` and `StageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue { issued_at_unix_millis: params.stage_key.issued_at_unix_millis(), settled_at_unix_millis: params.envelope.settled_at_unix_millis() })`.
//! - `BRANCH-OUTCOME-RECORD-SLOT-DECLARATION-MISMATCH`: Condition: `ObservedSettlement` carries non-empty `output_slot_declarations`, or `OutputProducts { slots }` differs in count, `slot_index`, or `custody_mode` from `output_slot_declarations`.
//!   Decision: refuses outcome record whose slot declarations diverge from its `SettlementOutcomePayload`.
//!   Dependency: `SettlementOutcomeEnvelope::payload`, `SettledOutputSlot::slot_index`, and `SettledOutputSlot::custody_mode`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch)`.
//! - `BRANCH-OUTCOME-RECORD-SHORT-CIPHERTEXT`: Condition: `OutputProducts { slots }` aligns with `output_slot_declarations`, and any slot with `custody_mode.is_encrypted_at_rest()` has `encoded_bytes().len() < MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES`.
//!   Decision: refuses encrypted settled output slot shorter than the authenticated AEAD ciphertext floor.
//!   Dependency: `OutputSlotCustodyMode::is_encrypted_at_rest` and `SettledOutputSlot::encoded_bytes`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::EncryptedCiphertextLengthOutOfBounds { min_bytes: MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, max_bytes: MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, actual_bytes })`.
//! - `BRANCH-OUTCOME-RECORD-VALID-AND-FORM-MATCH`: Condition: stage scope, causal settlement timestamp, element-by-element slot declarations, and encrypted payload floors all hold.
//!   Decision: constructs data-only `IdempotencyOutcomeRecord`; `matches_form` checks `self.record_version() >= expected_form.minimum_record_version()` and exact `OutputProducts` slot-declaration equality or `ObservedSettlement` `allowed_fact_kind` compatibility.
//!   Dependency: `SettlementOutcomeEnvelope::record_version`, `SettlementOutcomeEnvelope::outcome_kind`, `SettlementOutcomeEnvelope::fencing_token`, and `ObservedServiceSettlement::fact_kind`.
//!   Outcome: returns `Ok(IdempotencyOutcomeRecord)` (and `bool` on `matches_form`).
//!
//! Branches (`SagaStageProgressEntry::try_new` and `SagaRunProgressRecord::try_new`):
//! - `BRANCH-SAGA-ENTRY-INVALID-KEY-SCOPES-OR-CORRELATION`: Condition: `params.stage_key.scope_kind() != IdempotencyScopeKind::StageExecution`, `params.compensation_key` does not have `SagaCompensation` scope and matching `correlation_id`, or `params.finalizer_key` does not have `SagaFinalizer` scope and matching `correlation_id`.
//!   Decision: refuses saga stage entry with wrong child key scope or cross-run `correlation_id`.
//!   Dependency: `StageIdempotencyKey::scope_kind` and `StageIdempotencyKey::correlation_id`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable { .. })` or `Err(IdempotencyStoreDeclarationError::SagaCorrelationMismatch)`.
//! - `BRANCH-SAGA-ENTRY-MISSING-TRANSITION-CHILD-KEY`: Condition: `progress_state` is `CompensationInFlight`, `Compensated`, or `CompensationUnresolvable` with `compensation_key.is_none()`, or `FinalizerInFlight` / `Finalized` with `finalizer_key.is_none()`.
//!   Decision: refuses compensation or finalizer state lacking its derived child `StageIdempotencyKey`.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::MissingSagaTransitionChildKey)`.
//! - `BRANCH-SAGA-ENTRY-VALID`: Condition: `stage_key` and optional child keys carry valid scopes, identical `correlation_id`, and required transition keys.
//!   Decision: constructs `SagaStageProgressEntry`.
//!   Dependency: `StageIdempotencyKey::scope_kind` and `StageIdempotencyKey::correlation_id`.
//!   Outcome: returns `Ok(SagaStageProgressEntry)`.
//! - `BRANCH-SAGA-RECORD-INVALID-RUN-SCOPE-OR-TIMESTAMP`: Condition: `!IdempotencyRecordTableKind::SagaRuns.admits_scope_kind(params.run_key.scope_kind())` or `params.updated_at_unix_millis < params.run_key.issued_at_unix_millis()`.
//!   Decision: refuses non-`SagaRun` key or causal timestamp regression on a `saga_runs` checkpoint.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, and `StageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable { table_kind: IdempotencyRecordTableKind::SagaRuns, scope_kind: params.run_key.scope_kind() })` or `Err(IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue { .. })`.
//! - `BRANCH-SAGA-RECORD-STAGE-COUNT-OR-ORDER-INVALID`: Condition: `params.compensable_stages.len() > MAX_SAGA_STAGE_PROGRESS_ENTRIES` or `topological_index` values are not strictly ascending.
//!   Decision: refuses oversized or out-of-order compensable stage progress list.
//!   Dependency: `SagaStageProgressEntry::topological_index`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SagaStageCountExceedsMaximum { actual_count: params.compensable_stages.len(), max_count: MAX_SAGA_STAGE_PROGRESS_ENTRIES })` or `Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex { .. })`.
//! - `BRANCH-SAGA-RECORD-CORRELATION-OR-ESCALATION-INVALID`: Condition: any stage entry's `correlation_id` differs from `run_key.correlation_id()`, or `lifecycle_state == EscalatedUnresolvable` (or any entry is `CompensationUnresolvable`) while `escalation_state == SagaEscalationState::Clear`.
//!   Decision: refuses cross-run stage correlation or unescalated unresolvable saga failure.
//!   Dependency: `StageIdempotencyKey::correlation_id`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::SagaCorrelationMismatch)` or `Err(IdempotencyStoreDeclarationError::UnresolvableSagaRequiresEscalation)`.
//! - `BRANCH-SAGA-RECORD-VALID`: Condition: `SagaRun` scope, causal timestamp, bounded ascending stage entries, matching `correlation_id`, and consistent escalation state all hold.
//!   Decision: constructs `SagaRunProgressRecord`.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::correlation_id`, and `StageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: returns `Ok(SagaRunProgressRecord)`.
//!
//! Branches (`IdempotencyStoreInputForm::operation_kind`, `IdempotencyStoreInputForm::target_table_kind`, `IdempotencyStoreOutputForm::operation_kind`, `IdempotencyStoreOutputForm::namespace`, `IdempotencyStorePlanParams::try_new`, and `IdempotencyStoreDeclaration::try_new`):
//! - `BRANCH-INPUT-AND-OUTPUT-FORM-PROJECTIONS`: Condition: any `IdempotencyStoreInputForm` or `IdempotencyStoreOutputForm` variant is queried for its `operation_kind`, `target_table_kind`, or `namespace`.
//!   Decision: exhaustive `match` maps each form variant to its corresponding `IdempotencyStoreOperationKind`, `IdempotencyRecordTableKind`, or `&IdempotencyNamespace`.
//!   Dependency: none.
//!   Outcome: returns `IdempotencyStoreOperationKind`, `IdempotencyRecordTableKind`, or `&IdempotencyNamespace`.
//! - `BRANCH-PLAN-PARAMS-EMPTY-ADMITTED-SET`: Condition: `params.admitted_tables.is_empty()` or `params.admitted_operations.is_empty()`.
//!   Decision: refuses empty holder capability `BTreeSet`s (`BTreeSet` makes duplicate and non-canonical identifier orderings unrepresentable by type).
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::EmptyAdmittedSet)`.
//! - `BRANCH-PLAN-PARAMS-OPERATION-TABLE-UNADMITTED`: Condition: `admitted_tables` and `admitted_operations` are non-empty, and an `operation_kind` in `admitted_operations` has `fixed_table_kind() == Some(required_table)` absent from `admitted_tables`.
//!   Decision: refuses holder plan parameters granting an operation over a table outside the holder's admitted tables.
//!   Dependency: `IdempotencyStoreOperationKind::fixed_table_kind`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::OperationTableNotAdmitted { operation_kind, required_table })`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: `admitted_tables` and `admitted_operations` are non-empty and table-consistent.
//!   Decision: constructs least-authority `IdempotencyStorePlanParams`.
//!   Dependency: `IdempotencyStoreOperationKind::fixed_table_kind`.
//!   Outcome: returns `Ok(IdempotencyStorePlanParams)`.
//! - `BRANCH-DECLARATION-EMPTY-OR-INCONSISTENT-CAPABILITY-SETS`: Condition: `supported_tables`, `supported_operations`, or `supported_record_versions` is empty, or a supported operation's `fixed_table_kind()` is absent from `supported_tables`.
//!   Decision: refuses member declaration with empty or table-inconsistent `BTreeSet` capability sets.
//!   Dependency: `IdempotencyStoreOperationKind::fixed_table_kind`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::EmptyAdmittedSet)` or `Err(IdempotencyStoreDeclarationError::OperationTableNotAdmitted { .. })`.
//! - `BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID`: Condition: `retention_bounds.max_millis() < lease_duration_bounds.min_millis()`, `max_fingerprint_slots` outside `1..=MAX_INPUT_FINGERPRINT_SLOTS`, `max_single_use_custody_slots` outside `1..=MAX_SINGLE_USE_CUSTODY_SLOTS`, `max_saga_compensable_stages` outside `1..=64`, or `max_scan_batch_records` outside `1..=MAX_SCAN_BATCH_RECORDS`.
//!   Decision: refuses member declaration whose retention window cannot enclose its minimum lease or whose slot/stage/scan ceilings are zero or exceed family bounds.
//!   Dependency: `RetentionBounds::max_millis` and `LeaseDurationBounds::min_millis`.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::RetentionShorterThanLease { .. })`, `Err(IdempotencyStoreDeclarationError::FingerprintSlotCountExceedsMaximum { .. })`, `Err(IdempotencyStoreDeclarationError::OutcomeOutputSlotCountExceedsMaximum { .. })`, `Err(IdempotencyStoreDeclarationError::SagaStageCountExceedsMaximum { .. })`, or `Err(IdempotencyStoreDeclarationError::ScanBatchExceedsMaximum { .. })`.
//! - `BRANCH-DECLARATION-AT-REST-ENCRYPTION-DISABLED`: Condition: capability sets and bounds are valid, and `!params.enforces_at_rest_secret_encryption`.
//!   Decision: refuses any durable idempotency store member declaration that disables at-rest encryption for secret-bearing custody slots.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreDeclarationError::AtRestSecretEncryptionMandatory)`.
//! - `BRANCH-DECLARATION-VALID`: Condition: capability `BTreeSet`s are non-empty and table-consistent, timing and slot/scan bounds hold, and `params.enforces_at_rest_secret_encryption` is `true`.
//!   Decision: constructs `IdempotencyStoreDeclaration`.
//!   Dependency: `IdempotencyStoreOperationKind::fixed_table_kind`, `RetentionBounds::max_millis`, and `LeaseDurationBounds::min_millis`.
//!   Outcome: returns `Ok(IdempotencyStoreDeclaration)`.
//!
//! Branches (canonical closed-set ordering across `IdempotencyStoreDomain`, `IdempotencyStoreIdentifier`, `IdempotencyRecordTableKind`, `IdempotencyStoreOperationKind`, `SagaStageProgressState`, `SagaRunLifecycleState`, `SagaEscalationState`, `InputFingerprintSlotForm`, `SingleUseCustodySlotForm`, `ServiceDeduplicationForm`, `IdempotencyStoreInputForm`, and `IdempotencyStoreOutputForm`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod custody;
mod deduplication;
mod error;
mod forms_and_declaration;
mod identifiers;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_records_and_error;
mod interface_slots_and_dedup;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_records;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_saga_and_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock_records;
#[cfg(any(test, feature = "test-support"))]
mod mock_saga_and_forms;
mod outcomes_and_saga;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_custody_and_dedup;
#[cfg(test)]
mod test_deduplication;
#[cfg(test)]
mod test_forms_and_declaration;
#[cfg(test)]
mod test_outcomes_and_saga;
#[cfg(test)]
mod test_saga;
#[cfg(test)]
mod test_timing_and_fingerprint;
mod timing_and_fingerprint;

pub use self::interface::{
    CustodySlotFormValidationReturn, CustodyStorageEnvelope, DeduplicationFormValidationReturn,
    EncryptedCustodySlotRecord, EncryptedCustodySlotRecordConstructorParams,
    EncryptedCustodySlotRecordReturn, FingerprintSlotFormValidationReturn, IdempotencyNamespace,
    IdempotencyNamespaceConstructorParams, IdempotencyNamespaceReturn, IdempotencyOutcomeArmForm,
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyOutcomeRecordFormReturn, IdempotencyOutcomeRecordReturn, IdempotencyRecordTableKind,
    IdempotencyRecordTableKindAdmissionReturn, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreDeclarationError,
    IdempotencyStoreDeclarationReturn, IdempotencyStoreDomain,
    IdempotencyStoreDomainAdmissionReturn, IdempotencyStoreIdentifier,
    IdempotencyStoreIdentifierAdmissionReturn, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, IdempotencyStoreOperationKindAdmissionReturn,
    IdempotencyStoreOutputForm, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, IdempotencyStorePlanParamsReturn,
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintRecordReturn,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    InputFingerprintSlotReturn, LeaseDurationBounds, LeaseDurationBoundsConstructorParams,
    LeaseDurationBoundsReturn, MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, MAX_INPUT_FINGERPRINT_SLOTS,
    MAX_LEASE_DURATION_MILLIS, MAX_LOCAL_DEDUPLICATION_LABEL_BYTES, MAX_NAMESPACE_BYTE_LENGTH,
    MAX_RETENTION_DURATION_MILLIS, MAX_SAGA_STAGE_PROGRESS_ENTRIES, MAX_SCAN_BATCH_RECORDS,
    MAX_SINGLE_USE_CUSTODY_SLOTS, MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
    MIN_LEASE_DURATION_MILLIS, MIN_LOCAL_DEDUPLICATION_LABEL_BYTES, MIN_NAMESPACE_BYTE_LENGTH,
    MIN_RETENTION_DURATION_MILLIS, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, OutcomeOutputSlotDeclarationReturn,
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
    RetentionAndLeasePolicyReturn, RetentionBounds, RetentionBoundsConstructorParams,
    RetentionBoundsReturn, SagaEscalationState, SagaEscalationStateAdmissionReturn,
    SagaRunLifecycleState, SagaRunLifecycleStateAdmissionReturn, SagaRunProgressRecord,
    SagaRunProgressRecordConstructorParams, SagaRunProgressRecordReturn, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressEntryReturn, SagaStageProgressState,
    SagaStageProgressStateAdmissionReturn, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, ServiceDeduplicationIdentityReturn,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodySlotRejectedError, SingleUseCustodySlotReturn, SingleUseCustodyValue,
    TimestampDeadlineReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EncryptedCustodySlotRecordConstructorParamsOverrides, EncryptedCustodySlotRecordOverrides,
    IdempotencyNamespaceConstructorParamsOverrides, IdempotencyNamespaceOverrides,
    InputFingerprintRecordConstructorParamsOverrides, InputFingerprintRecordOverrides,
    InputFingerprintSlotConstructorParamsOverrides, InputFingerprintSlotOverrides,
    LeaseDurationBoundsConstructorParamsOverrides, LeaseDurationBoundsOverrides,
    RetentionAndLeasePolicyConstructorParamsOverrides, RetentionAndLeasePolicyOverrides,
    RetentionBoundsConstructorParamsOverrides, RetentionBoundsOverrides,
    SingleUseCustodySlotConstructorParamsOverrides, SingleUseCustodySlotOverrides,
    SingleUseCustodySlotRejectedErrorOverrides, SingleUseCustodyValueOverrides,
    build_encrypted_custody_slot_record, build_encrypted_custody_slot_record_constructor_params,
    build_idempotency_namespace, build_idempotency_namespace_constructor_params,
    build_input_fingerprint_record, build_input_fingerprint_record_constructor_params,
    build_input_fingerprint_slot, build_input_fingerprint_slot_constructor_params,
    build_lease_duration_bounds, build_lease_duration_bounds_constructor_params,
    build_retention_and_lease_policy, build_retention_and_lease_policy_constructor_params,
    build_retention_bounds, build_retention_bounds_constructor_params,
    build_single_use_custody_slot, build_single_use_custody_slot_constructor_params,
    build_single_use_custody_slot_rejected_error, build_single_use_custody_value,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_encrypted_custody_slot_record, arb_idempotency_namespace, arb_input_fingerprint_record,
    arb_input_fingerprint_slot_form, arb_retention_and_lease_policy,
    arb_service_deduplication_form, arb_single_use_custody_slot_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_records::{
    arb_idempotency_outcome_record, arb_idempotency_outcome_record_form,
    arb_service_deduplication_identity,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_saga_and_forms::{
    arb_idempotency_store_declaration, arb_idempotency_store_input_form,
    arb_idempotency_store_plan_params, arb_saga_run_progress_record,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_records::{
    IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordFormConstructorParamsOverrides, IdempotencyOutcomeRecordFormOverrides,
    IdempotencyOutcomeRecordOverrides, OutcomeOutputSlotDeclarationConstructorParamsOverrides,
    OutcomeOutputSlotDeclarationOverrides, ServiceDeduplicationIdentityConstructorParamsOverrides,
    ServiceDeduplicationIdentityOverrides, build_idempotency_outcome_record,
    build_idempotency_outcome_record_constructor_params, build_idempotency_outcome_record_form,
    build_idempotency_outcome_record_form_constructor_params,
    build_outcome_output_slot_declaration,
    build_outcome_output_slot_declaration_constructor_params, build_service_deduplication_identity,
    build_service_deduplication_identity_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_saga_and_forms::{
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreDeclarationOverrides,
    IdempotencyStoreInputFormOverrides, IdempotencyStoreOutputFormOverrides,
    IdempotencyStorePlanParamsConstructorParamsOverrides, IdempotencyStorePlanParamsOverrides,
    SagaRunProgressRecordConstructorParamsOverrides, SagaRunProgressRecordOverrides,
    SagaStageProgressEntryConstructorParamsOverrides, SagaStageProgressEntryOverrides,
    build_idempotency_store_declaration, build_idempotency_store_declaration_constructor_params,
    build_idempotency_store_input_form, build_idempotency_store_output_form,
    build_idempotency_store_plan_params, build_idempotency_store_plan_params_constructor_params,
    build_saga_run_progress_record, build_saga_run_progress_record_constructor_params,
    build_saga_stage_progress_entry, build_saga_stage_progress_entry_constructor_params,
};
