//! Dynamically dispatchable `Send`-future plaintext CAS port (`ICasPort`) for verified atomic `CT-MERKLE-512-4K-V1` commit, immediate hit serve, live-project pinning, quota and eviction checks, and zero-symlink enforcement over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This family-port folder sits above [`crate::declaration`] and [`crate::error`] with zero concrete, adapter, or OS process-boundary dependencies and owns the cohesive, dynamically dispatchable `ICasPort` trait, the `CasCallFuture` and `CasCallReturn` outcome aliases, the runtime call parameters (`CasPortParams`), execution payload (`CasCallPayload`), fresh-or-resume invocation envelope (`CasInvocationEnvelope`), per-operation boundary inputs (`CasInput`) with pre-decode receipt checks, domain-separated `NIST SP 800-185` `KMAC256` payload fingerprinting, and single-use input move extraction, and per-operation boundary outputs (`CasOutput`) with receipt-conformance validation consumed across sibling `cas-port` folders (`call`, `reconcile`, and `port_substitute`), `adapter-cas-filesystem`, stage concretes, and composition roots.
//! Every `ICasPort` invocation enforces universal Option C1 unkeyed `64`-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `PlaintextPublic` content addressing, contiguous verified slice streaming, atomic provisional-or-finalized commit visibility, zero symlinks, and secret/ciphertext exclusion (`PR-04`), reports capacity, live-project pinning, quota headroom, LRU eviction counts, non-re-authorizable eviction warnings, integer basis-point hit rate, and cross-project reuse while isolating plaintext retention from `seed-host-port` ciphertext obligations (`PR-05`), and serves retained local tarball hits with zero swarm access, zero chain access, zero entitlement acquisition, and zero decryption authorization (`PR-06`).
//!
//! Requirements:
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//!
//! Architectural surface and owned types:
//! - Bounds, transcript-framing, and deterministic ratio-scale constants:
//!   - `MAX_CAS_COMMIT_SLICE_COUNT` (`262_144`, `MAX_CAS_TARBALL_BYTE_LENGTH / CT_MERKLE_512_4K_LEAF_BYTES` = `1_073_741_824 / 4_096`, bounding untrusted `Vec<MerkleVerifiedSliceProduct>` intake on `CommitArtifact` and `ServeHit` ahead of decoding while accommodating single-leaf `4 KiB` slices up to the `1 GiB` `MAX_CAS_TARBALL_BYTE_LENGTH` ceiling from [`crate::declaration`], `1 MiB` `MAX_VERIFIED_SLICE_BYTES` chunks from [`protocol_products::merkle_commitment`], and single root-leaf `0`-byte empty tarballs).
//!   - `MAX_CAS_EVICTION_WARNING_RECORDS` (`4_096`, bounding per-call `Vec<CasEvictionWarningRecord>` allocation inside `CasCachePolicyReport` so a single quota-eviction or commit pass cannot grow an unbounded warning vector in memory while accommodating multi-thousand-artifact LRU eviction batches).
//!   - `CAS_PORT_FINGERPRINT_FRAME_VERSION_V1` (`1_u8`, nonzero leading transcript version tag reserving `0_u8` so zero-initialized buffers never alias a valid runtime payload-fingerprint frame).
//!   - `MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES` (`32_768`, `32 KiB`, matching `MAX_CAS_FINGERPRINT_CONTEXT_BYTES` from [`crate::declaration`] and `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` from [`protocol_products::deployment_identity`] so caller context fits strictly inside `CasStagePlanParams::input_fingerprint`, `DeploymentId::keyed_digest`, `SingleUseWrapper::keyed_digest`, and `SecretWrapper::keyed_digest`).
//!   - `MAX_CAS_PORT_DIGEST_CHUNK_BYTES` (`32_768`, `32 KiB`, bounding each chained sponge-chunk `SecretWrapper::keyed_digest` call over variable-length outboard, slice-proof, boundary-witness, and tarball-slice byte buffers to `32_845` context bytes, strictly below `MAX_DIGEST_CONTEXT_BYTE_LENGTH` (`65_536`) from [`boundary_wrappers::secret_wrapper`] across tarballs up to `1 GiB`).
//!   - `CAS_PORT_PAYLOAD_DIGEST_CUSTOMIZATION` (`b"chaintorrent.cas-port.port.payload.v1"`, `37` bytes) and `CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION` (`b"chaintorrent.cas-port.port.slice-chain.v1"`, `41` bytes), non-empty `NIST SP 800-185` `KMAC256` customization strings within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`) from [`boundary_wrappers::secret_wrapper`], domain-separated from `CAS_DECLARATION_DIGEST_CUSTOMIZATION` in [`crate::declaration`] and from each other so plan-descriptor fingerprints, chunk-chain intermediates, and final payload `InputFingerprint` digests never collide.
//!   - `CAS_HIT_RATE_BASIS_POINTS_SCALE` (`10_000_u16`, integer basis-point scale `0..=10_000` expressing `PR-05` CAS hit-rate ratios deterministically without floating-point rounding drift across targets).
//! - Unit closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so cleared or uninitialized bytes never alias a valid variant), boundary text admission `try_from_name(name: &str) -> <Type>AdmissionReturn` (`Result<<Type>, CasPortValidationError>`, delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Type>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `CasPortDomain` (`CasPortDomainAdmissionReturn`; `Domain`, `CommitVisibility`, `CompensationOutcomeKind`, `InvocationEnvelopeKind`; spellings `"domain"`, `"commit_visibility"`, `"compensation_outcome_kind"`, `"invocation_envelope_kind"`, wire codes `1_u8..=4_u8`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set names as text.
//!   - `CasCommitVisibility` (`CasCommitVisibilityAdmissionReturn`; `ServeableFinalized`, `ProvisionalAwaitingFinalizer`; spellings `"serveable_finalized"`, `"provisional_awaiting_finalizer"`, wire codes `1_u8`, `2_u8`) distinguishing finalized serveable tarballs from `Compensable` provisional commits awaiting `FinalizeCommit` or `CompensateCommit` (`PR-04`).
//!   - `CasCompensationOutcomeKind` (`CasCompensationOutcomeKindAdmissionReturn`; `ProvisionalRemoved`, `AlreadyAbsentOrCompensated`; spellings `"provisional_removed"`, `"already_absent_or_compensated"`, wire codes `1_u8`, `2_u8`) classifying `CompensateCommit` settlement between active provisional rollback and idempotent already-compensated or absent replay.
//!   - `CasInvocationEnvelopeKind` (`CasInvocationEnvelopeKindAdmissionReturn`; `Fresh`, `ResumeByKey`; spellings `"fresh"`, `"resume_by_key"`, wire codes `1_u8`, `2_u8`) classifying `CasInvocationEnvelope` without storing envelope-arm names as text.
//! - Boundary input, invocation-envelope, call-parameter, and execution-payload surface:
//!   - `CasProjectPinSlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub pin_form: CasPinFormDescriptor, pub project_pin_id: Option<CasProjectPinId> }` over [`crate::declaration`]), exposing `const fn satisfies_project_id_relation(self) -> bool` enforcing `CasCrossSlotRelation::LiveProjectPinCarriesNonZeroProjectId` (`project_pin_id.is_none()` on `Unpinned` and `project_pin_id.is_some()` on `LiveProjectPinned` and `LiveProjectUnpin`).
//!   - `CasCommitProvenanceInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `PublicUpstreamIngest` and `AuthorizedCiphertextDecryption { deployment_id: DeploymentId, reauthorizable_after_eviction: bool }` over `DeploymentId` from [`protocol_products::deployment_identity`]), exposing `form(&self) -> CasCommitProvenanceForm` (over [`crate::declaration`]), `deployment_id(&self) -> Option<&DeploymentId>`, and `const fn requires_non_reauthorizable_eviction_warning(&self) -> bool` (`true` exclusively on `AuthorizedCiphertextDecryption { reauthorizable_after_eviction: false, .. }`).
//!   - Per-operation boundary input structs (carrying `MerkleRootProduct`, `MerkleOutboardProduct`, and `MerkleVerifiedSliceProduct` wrappers from [`protocol_products::merkle_commitment`] so unaccepted forms and malformed canonical encodings cross `ICasPort::invoke` to be refused on receipt with unconsumed single-use recovery):
//!     - `CasCommitArtifactInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub target_root: MerkleRootProduct, pub tarball_outboard: MerkleOutboardProduct, pub tarball_slices: Vec<MerkleVerifiedSliceProduct>, pub commit_provenance: CasCommitProvenanceInput, pub pin_slot: CasProjectPinSlot }`), exposing `projected_verified_slice_form(&self) -> Option<MerkleVerifiedSliceForm>` (`None` when `tarball_slices` is empty; otherwise returning the first slice form differing from `MerkleVerifiedSliceForm::PlaintextPublic { codec_kind: self.target_root.form().codec_kind() }` if any exists, else that uniform `PlaintextPublic` form, so heterogeneous slice vectors never mask an offending slice form behind a valid leading element).
//!     - `CasFinalizeCommitInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub target_root: MerkleRootProduct }`), `CasCompensateCommitInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub target_root: MerkleRootProduct }`), and `CasServeHitInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub target_root: MerkleRootProduct }`).
//!     - `CasPinProjectInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub target_root: MerkleRootProduct, pub pin_slot: CasProjectPinSlot }`) and `CasUnpinProjectInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub target_root: MerkleRootProduct, pub pin_slot: CasProjectPinSlot }`).
//!     - `CasEnforceQuotaEvictionInput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub required_headroom_bytes: u64 }`) and `CasInspectCachePolicyInput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{}`).
//!   - Closed eight-arm operation input union `CasOperationInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `CommitArtifact(CasCommitArtifactInput)`, `FinalizeCommit(CasFinalizeCommitInput)`, `CompensateCommit(CasCompensateCommitInput)`, `ServeHit(CasServeHitInput)`, `PinProject(CasPinProjectInput)`, `UnpinProject(CasUnpinProjectInput)`, `EnforceQuotaEviction(CasEnforceQuotaEvictionInput)`, `InspectCachePolicy(CasInspectCachePolicyInput)`), exposing `const fn operation_kind(&self) -> CasOperationKind` via exhaustive eight-arm `match`.
//!   - Move-only family boundary input `CasInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`; `{ pub operation_input: CasOperationInput, pub single_use_ticket: Option<SingleUseWrapper> }` over `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`], plus `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq`):
//!     - Projections and move extractor: `const fn operation_kind(&self) -> CasOperationKind`, `single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`, `input_slot_forms(&self) -> CasInputSlotForms` (populating the exact six-slot `CasInputSlotForms` bundle from [`crate::declaration`]), and consuming `into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>`.
//!     - Pre-decode receipt check `verify_pre_decode_receipt(&self, params: CasVerifyPreDecodeReceiptParams) -> CasPreDecodeReceiptCheckReturn` (`Result<CasInputSlotForms, Box<CasTicketEligibleRefusalDetail>>` over `CasVerifyPreDecodeReceiptParams { pub expected_operation: CasOperationKind }` and `CasTicketEligibleRefusalDetail` from [`crate::error`]) validating operation-arm alignment, non-secret `SingleUseWrapper` confidentiality (`PR-04`), non-empty `1..=MAX_CAS_COMMIT_SLICE_COUNT` slice count on `CommitArtifact`, and per-operation `CasProjectPinSlot` invariants (`PR-05`) without consuming `self`.
//!     - Domain-separated `NIST SP 800-185` `KMAC256` runtime payload fingerprinting `input_fingerprint(&self, params: CasInputFingerprintParams<'_>) -> CasInputFingerprintReturn` (`Result<InputFingerprint, CasPortValidationError>` over `CasInputFingerprintParams<'a> { pub plan_params: &'a CasStagePlanParams, pub secret_key: &'a SecretWrapper, pub digest_key: &'a [u8], pub caller_context: &'a [u8] }`):
//!       Combines `CasStagePlanParams::input_fingerprint` from [`crate::declaration`], decoded `PlaintextPublic` commitment views from [`protocol_products::merkle_commitment`], `<= MAX_CAS_PORT_DIGEST_CHUNK_BYTES` chained sponge digests via `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], optional `DeploymentId::keyed_digest` from [`protocol_products::deployment_identity`], and optional `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`] into a `64`-byte `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`] without copying or exposing raw secret bytes.
//!   - Move-only invocation envelope `CasInvocationEnvelope` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq`; `Fresh(Box<CasInput>)` and `ResumeByKey`), exposing `const fn kind(&self) -> CasInvocationEnvelopeKind`, `as_fresh(&self) -> Option<&CasInput>`, and consuming `into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>`.
//!   - Port call parameters `CasPortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub plan_params: CasStagePlanParams }` over [`crate::declaration`]) and move-only execution payload `CasCallPayload` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq`; `{ pub idempotency_key: StageIdempotencyKey, pub recovery_fencing_token: Option<FencingToken>, pub envelope: CasInvocationEnvelope }` over [`boundary_wrappers::idempotency_primitives`]):
//!     - Exposes consuming `into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>` and pre-effect execution-context validator `validate_execution_context(&self, params: CasValidateExecutionContextParams<'_>) -> CasExecutionContextCheckReturn` (`Result<ExecutionStageIdempotencyKey, Box<CasPreEffectContextRefusal>>` over `CasValidateExecutionContextParams<'a> { pub operation_declaration: &'a CasOperationDeclaration }`), where closed `CasPreEffectContextRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `TicketEligible(CasTicketEligibleRefusalDetail)` and `ReadOnlyResume { operation: CasReadOnlyOperationKind }`) narrows `StageIdempotencyKey` to an admitted `ExecutionStageIdempotencyKey` and refuses `ResumeByKey` or `Some(FencingToken)` on read-only CAS operations.
//! - Boundary output surface, receipt-conformance validation, `CasPortValidationError`, and `ICasPort` trait:
//!   - `CasCommittedArtifact` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub committed_root: MerkleRootProduct, pub verified_root: CtMerkle512Root, pub root_form: CasRootFormDescriptor, pub tarball_byte_length: u64, pub commit_visibility: CasCommitVisibility, pub deduplicated_existing: bool, pub active_pin_count: u64 }`), exposing `validate_receipt(&self) -> CasPortUnitValidationReturn` (`Result<(), CasPortValidationError>`) checking `tarball_byte_length <= MAX_CAS_TARBALL_BYTE_LENGTH`, `committed_root.form() == root_form.into_merkle_root_form()`, and `committed_root.decode_receipt(...)` equality with `verified_root` (`PR-04`).
//!   - `CasServedTarball` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub committed_root: MerkleRootProduct, pub verified_root: CtMerkle512Root, pub root_form: CasRootFormDescriptor, pub tarball_outboard: MerkleOutboardProduct, pub tarball_slices: Vec<MerkleVerifiedSliceProduct>, pub tarball_byte_length: u64, pub hit_access_boundary: CasLocalHitBoundaryGuarantee, pub symlink_policy: CasZeroSymlinkGuarantee }` over single-variant guarantee closed sets from [`crate::declaration`] so remote/authorization coupling and symlink allowance on a served hit are unrepresentable by construction):
//!     Exposes `const fn form_descriptor(&self) -> CasServedArtifactFormDescriptor` and `validate_receipt(&self) -> CasPortUnitValidationReturn` proving non-empty `1..=MAX_CAS_COMMIT_SLICE_COUNT` bounds, `tarball_byte_length <= MAX_CAS_TARBALL_BYTE_LENGTH`, root/outboard/slice `PlaintextPublic` form and `verified_root` agreement, and contiguous zero-gap `[0, tarball_byte_length)` byte coverage (`PR-04`, `PR-06`).
//!   - `CasEvictionWarningRecord` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub evicted_root: CtMerkle512Root, pub evicted_bytes: u64, pub warning_kind: CasEvictionWarningKind }`) and `CasCachePolicyReport` (`Clone`, `Debug`, `PartialEq`, `Eq`) exposing all seven `PR-05` cache-policy dimensions without touching obligated ciphertext:
//!     - Holds `pub quota_form: CasQuotaFormDescriptor`, `pub eviction_form: CasEvictionFormDescriptor`, `pub symlink_policy: CasZeroSymlinkGuarantee`, `pub ciphertext_isolation: CasIndependentCiphertextGuarantee`, `pub exposes_eviction_warnings: bool`, `pub retained_artifact_count: u64`, `pub retained_plaintext_bytes: u64`, `pub available_quota_headroom_bytes: Option<u64>`, `pub pinned_artifact_count: u64`, `pub pinned_plaintext_bytes: u64`, `pub unpinned_evictable_bytes: u64`, `pub active_project_pin_count: u64`, `pub evicted_artifact_count: u64`, `pub evicted_plaintext_bytes: u64`, `pub hit_count: u64`, `pub miss_count: u64`, `pub cross_project_shared_artifact_count: u64`, `pub cross_project_reuse_count: u64`, and `pub eviction_warnings: Vec<CasEvictionWarningRecord>`.
//!     - Exposes `const fn form_descriptor(&self) -> CasCachePolicyReportFormDescriptor`, overflow-free integer basis-point projection `hit_rate_basis_points(&self) -> Option<u16>` (`None` when `hit_count == 0 && miss_count == 0`, else checked `u128` `(hit_count * 10_000) / (hit_count + miss_count)` in `0..=CAS_HIT_RATE_BASIS_POINTS_SCALE`), and `validate(&self) -> CasPortUnitValidationReturn` enforcing `MAX_CAS_EVICTION_WARNING_RECORDS`, warning-flag and evicted-count consistency, pin-count inequalities, checked `pinned_plaintext_bytes.checked_add(unpinned_evictable_bytes) == Some(retained_plaintext_bytes)`, and `available_quota_headroom_bytes` alignment with `quota_form`.
//!   - Per-operation boundary output structs (pairing each mutating outcome with its authoritative `settled_fencing_token: FencingToken` from [`boundary_wrappers::idempotency_primitives`] while keeping read-only `ServeHit` and `InspectCachePolicy` outcomes strictly token-free):
//!     - `CasCommitArtifactOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub committed_artifact: CasCommittedArtifact, pub cache_policy_report: CasCachePolicyReport, pub settled_fencing_token: FencingToken }`), `CasFinalizeCommitOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub committed_artifact: CasCommittedArtifact, pub settled_fencing_token: FencingToken }`), and `CasCompensateCommitOutput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub compensated_root: CtMerkle512Root, pub disposition: CasCompensationOutcomeKind, pub settled_fencing_token: FencingToken }`).
//!     - `CasServeHitOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub served_tarball: CasServedTarball }`).
//!     - `CasPinProjectOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub committed_root: MerkleRootProduct, pub verified_root: CtMerkle512Root, pub root_form: CasRootFormDescriptor, pub project_pin_id: CasProjectPinId, pub resolving_projects: BTreeSet<CasProjectPinId>, pub settled_fencing_token: FencingToken }`, exposing `const fn pin_outcome_form(&self) -> CasPinOutcomeFormDescriptor` fixing `CasPinFormDescriptor::LiveProjectPinned`) and `CasUnpinProjectOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; identical fields fixing `CasPinFormDescriptor::LiveProjectUnpin` via `const fn pin_outcome_form(&self) -> CasPinOutcomeFormDescriptor`).
//!     - `CasEnforceQuotaEvictionOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub cache_policy_report: CasCachePolicyReport, pub settled_fencing_token: FencingToken }`) and `CasInspectCachePolicyOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub cache_policy_report: CasCachePolicyReport }`).
//!   - Closed eight-arm family boundary output `CasOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `CommitArtifact(CasCommitArtifactOutput)`, `FinalizeCommit(CasFinalizeCommitOutput)`, `CompensateCommit(CasCompensateCommitOutput)`, `ServeHit(CasServeHitOutput)`, `PinProject(CasPinProjectOutput)`, `UnpinProject(CasUnpinProjectOutput)`, `EnforceQuotaEviction(CasEnforceQuotaEvictionOutput)`, `InspectCachePolicy(CasInspectCachePolicyOutput)`), exposing `const fn operation_kind(&self) -> CasOperationKind`, `const fn settled_fencing_token(&self) -> Option<FencingToken>`, infallible `output_slot_forms(&self) -> CasOutputSlotForms` (delegating to `CasOutputSlotForms::from_admitted` from [`crate::declaration`]), and `validate_receipt(&self) -> CasPortUnitValidationReturn`.
//!   - Secret-free uniquely owned validation error `CasPortValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero closed-set names as text):
//!     - Upstream error arms carried unchanged: `Declaration(CasDeclarationError)`, `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, and `MerkleCommitment(MerkleCommitmentError)`.
//!     - Boundary and transcript arms: `UnknownBoundarySpelling { domain: CasPortDomain }`, `UnknownWireCode { domain: CasPortDomain, wire_code: u8 }`, `OperationKindMismatch { expected_operation: CasOperationKind, actual_operation: CasOperationKind }`, `FingerprintContextExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `TranscriptLengthOverflow`, `SliceCountExceedsMaximum { actual_count: usize, max_count: usize }`, and `TarballByteLengthExceedsMaximum { actual_bytes: u64, max_bytes: u64 }`.
//!     - Commitment and slice-stream receipt-conformance arms: `CommittedRootFormMismatch { expected_form: MerkleRootForm, actual_form: MerkleRootForm }`, `OutboardFormMismatch { expected_form: MerkleOutboardForm, actual_form: MerkleOutboardForm }`, `VerifiedSliceFormMismatch { slice_index: usize, expected_form: MerkleVerifiedSliceForm, actual_form: MerkleVerifiedSliceForm }`, `DecodedRootDoesNotMatchVerifiedRoot { expected_root: Box<CtMerkle512Root>, actual_root: Box<MerkleRoot> }`, `EmptyServedSliceStream`, `OutboardTotalLengthMismatch { expected_total_bytes: u64, actual_total_bytes: u64 }`, `SliceTotalLengthMismatch { slice_index: usize, expected_total_bytes: u64, actual_total_bytes: u64 }`, `NonContiguousSliceOffset { slice_index: usize, expected_offset: u64, actual_offset: u64 }`, and `IncompleteServedSliceStream { declared_total_bytes: u64, covered_bytes: u64 }`.
//!     - Finality, pin-set, and cache-policy receipt-conformance arms: `FinalizedCommitRemainsProvisional`, `PinnedProjectMissingFromResolvingSet { project_pin_id: CasProjectPinId }`, `UnpinnedProjectStillPresentInResolvingSet { project_pin_id: CasProjectPinId }`, `EvictionWarningCountExceedsMaximum { actual_count: usize, max_count: usize }`, `EvictionWarningsDisabledWithActiveWarnings`, `EvictionWarningCountExceedsEvictedCount { warning_count: u64, evicted_artifact_count: u64 }`, `InvalidCachePolicyPinAccounting`, `CachePolicyBytePartitionMismatch { retained_bytes: u64, pinned_bytes: u64, unpinned_bytes: u64 }`, and `QuotaHeadroomMismatch`.
//!   - Cohesive dynamically dispatchable port trait `ICasPort: Send + Sync` (requiring zero `Sized` bound, zero associated constants, zero associated types, zero generic methods, zero `async fn`, and zero `impl Trait` return type, naming zero concrete, vendor, or OS path types):
//!     Declares `pub type CasCallReturn = Result<CasOutput, CasError>` (over `CasError` from [`crate::error`], with zero per-function return wrapper), `pub type CasCallFuture<'a> = Pin<Box<dyn Future<Output = CasCallReturn> + Send + 'a>>`, and fixed three-arity `fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` and `build_<type>` builders for every owned struct and method-params struct, with zero builders on closed-set or sum enums:
//!   - Input, parameter, and payload builders: `CasProjectPinSlot`, `CasCommitArtifactInput`, `CasFinalizeCommitInput`, `CasCompensateCommitInput`, `CasServeHitInput`, `CasPinProjectInput`, `CasUnpinProjectInput`, `CasEnforceQuotaEvictionInput`, `CasInspectCachePolicyInput`, `CasInput` (`CasInputOverrides` carrying `single_use_ticket: Option<Option<SingleUseWrapper>>`), `CasVerifyPreDecodeReceiptParams`, `CasInputFingerprintParams` (taking handed `&'a CasStagePlanParams` and `&'a SecretWrapper` ahead of `CasInputFingerprintParamsOverrides<'a>`), `CasPortParams`, `CasCallPayload`, and `CasValidateExecutionContextParams` (taking handed `&'a CasOperationDeclaration` ahead of `CasValidateExecutionContextParamsOverrides`).
//!   - Output builders: `CasCommittedArtifact`, `CasServedTarball`, `CasEvictionWarningRecord`, `CasCachePolicyReport`, `CasCommitArtifactOutput`, `CasFinalizeCommitOutput`, `CasCompensateCommitOutput`, `CasServeHitOutput`, `CasPinProjectOutput`, `CasUnpinProjectOutput`, `CasEnforceQuotaEvictionOutput`, and `CasInspectCachePolicyOutput`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering across unit closed sets and ordered port records):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every boundary-admitted unit closed-set identifier (`CasPortDomain`, `CasCommitVisibility`, `CasCompensationOutcomeKind`, `CasInvocationEnvelopeKind`) is compared across adjacent pairs and `BTreeSet` insertion, and ordered records and closed sums (`CasProjectPinSlot`, `CasEnforceQuotaEvictionInput`, `CasInspectCachePolicyInput`, `CasPortParams`, `CasPreEffectContextRefusal`, `CasEvictionWarningRecord`, `CasCompensateCommitOutput`) are compared across distinct variants and carried fields.
//!   Decision: derived `Ord` ranks every `ALL` slice in strictly ascending order matching ascending `wire_code` (`1_u8..=N_u8`) and orders parameterized records and closed sums deterministically by variant discriminant then declared fields.
//!   Dependency: `Ord::cmp` and each unit closed set's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (unit closed-set `name`, `wire_code`, `try_from_name` / `TryFrom<&str>`, and `try_from_wire_code` / `TryFrom<u8>`):
//! - `BRANCH-CLOSED-IDENTIFIER-SPELLING`: Condition: any variant of `CasPortDomain`, `CasCommitVisibility`, `CasCompensationOutcomeKind`, or `CasInvocationEnvelopeKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling (including `"domain"` on `CasPortDomain::Domain` and `"serveable_finalized"` on `CasCommitVisibility::ServeableFinalized`).
//! - `BRANCH-CLOSED-IDENTIFIER-WIRE-CODE`: Condition: any variant of `CasPortDomain`, `CasCommitVisibility`, `CasCompensationOutcomeKind`, or `CasInvocationEnvelopeKind` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct nonzero `u8` wire code in `1_u8..=N_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant's `name()` spelling in the target unit closed set's `ALL` slice.
//!   Decision: compares `name` against `<Type>::name` across `<Type>::ALL`.
//!   Dependency: `<Type>::name`.
//!   Outcome: returns `Ok(variant)` for the unique matched member.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target unit closed set's `ALL` slice.
//!   Decision: exhausts `<Type>::ALL` without a match and identifies the rejecting closed set via its typed `CasPortDomain` variant without storing text.
//!   Dependency: `<Type>::name`.
//!   Outcome: returns `Err(CasPortValidationError::UnknownBoundarySpelling { domain })`.
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target unit closed set's `ALL` slice.
//!   Decision: compares `wire_code` against `<Type>::wire_code` across `<Type>::ALL`.
//!   Dependency: `<Type>::wire_code`.
//!   Outcome: returns `Ok(variant)` for the unique matched member.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds the target unit closed set's declared maximum wire code.
//!   Decision: exhausts `<Type>::ALL` without a match.
//!   Dependency: `<Type>::wire_code`.
//!   Outcome: returns `Err(CasPortValidationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`CasProjectPinSlot::satisfies_project_id_relation` and `CasCommitProvenanceInput` projections):
//! - `BRANCH-PIN-SLOT-RELATION-VALID`: Condition: `self` is `(CasPinFormDescriptor::Unpinned, None)` or `(CasPinFormDescriptor::LiveProjectPinned | CasPinFormDescriptor::LiveProjectUnpin, Some(_))`.
//!   Decision: exhaustive `match` on `self.pin_form` confirms `project_pin_id` is absent on `Unpinned` and present on live-project pin and unpin forms (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-PIN-SLOT-RELATION-MISMATCH`: Condition: `self` is `(CasPinFormDescriptor::Unpinned, Some(_))` or `(CasPinFormDescriptor::LiveProjectPinned | CasPinFormDescriptor::LiveProjectUnpin, None)`.
//!   Decision: exhaustive `match` on `self.pin_form` detects contradiction with `CasCrossSlotRelation::LiveProjectPinCarriesNonZeroProjectId` (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-PROVENANCE-INPUT-UPSTREAM`: Condition: `self` is `CasCommitProvenanceInput::PublicUpstreamIngest`.
//!   Decision: exhaustive `match` projects upstream ingest provenance with absent `DeploymentId` and zero non-re-authorizable eviction warning (`PR-05`, `PR-06`).
//!   Dependency: none.
//!   Outcome: `form()` returns `CasCommitProvenanceForm::PublicUpstreamIngest`, `deployment_id()` returns `None`, and `requires_non_reauthorizable_eviction_warning()` returns `false`.
//! - `BRANCH-PROVENANCE-INPUT-AUTHORIZED-DECRYPTION`: Condition: `self` is `CasCommitProvenanceInput::AuthorizedCiphertextDecryption { deployment_id, reauthorizable_after_eviction }`.
//!   Decision: exhaustive `match` reads `deployment_id.form_descriptor()` from [`protocol_products::deployment_identity`], borrows `Some(deployment_id)`, and maps `reauthorizable_after_eviction` to `!reauthorizable_after_eviction` for warning classification (`PR-05`).
//!   Dependency: `DeploymentId::form_descriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: `form()` returns `CasCommitProvenanceForm::AuthorizedCiphertextDecryption { deployment_id_form, reauthorizable_after_eviction }`, `deployment_id()` returns `Some(deployment_id)`, and `requires_non_reauthorizable_eviction_warning()` returns `!reauthorizable_after_eviction`.
//!
//! Branches (`CasCommitArtifactInput::projected_verified_slice_form`, `CasOperationInput::operation_kind`, and `CasInput` slot-form projections):
//! - `BRANCH-COMMIT-SLICE-FORM-EMPTY`: Condition: `self.tarball_slices.is_empty()`.
//!   Decision: reports absent `TarballVerifiedSlice` slot form so receipt acceptance fails closed on empty commit slice vectors (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-COMMIT-SLICE-FORM-UNIFORM`: Condition: `self.tarball_slices` is non-empty and every slice's `form()` equals `MerkleVerifiedSliceForm::PlaintextPublic { codec_kind: self.target_root.form().codec_kind() }`.
//!   Decision: scans `self.tarball_slices` comparing each `MerkleVerifiedSliceProduct::form` against the `PlaintextPublic` form matching `self.target_root.form().codec_kind()` and finds zero offending slice forms.
//!   Dependency: `MerkleRootProduct::form`, `MerkleRootForm::codec_kind`, and `MerkleVerifiedSliceProduct::form` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Some(MerkleVerifiedSliceForm::PlaintextPublic { codec_kind: self.target_root.form().codec_kind() })`.
//! - `BRANCH-COMMIT-SLICE-FORM-HETEROGENEOUS-SURFACES-OFFENDING`: Condition: `self.tarball_slices` contains at least one slice whose `form()` differs from `MerkleVerifiedSliceForm::PlaintextPublic { codec_kind: self.target_root.form().codec_kind() }`.
//!   Decision: selects the first slice form disagreeing with `PlaintextPublic { codec_kind: self.target_root.form().codec_kind() }` so a valid leading slice never masks a subsequent non-`PlaintextPublic` or wrong-codec slice (`PR-04`).
//!   Dependency: `MerkleRootProduct::form`, `MerkleRootForm::codec_kind`, and `MerkleVerifiedSliceProduct::form` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Some(offending_form)` where `offending_form != MerkleVerifiedSliceForm::PlaintextPublic { codec_kind: self.target_root.form().codec_kind() }`.
//! - `BRANCH-INPUT-SLOT-FORMS-PROJECTION`: Condition: `CasInput` holding any of the eight `CasOperationInput` variants and optional `SingleUseWrapper` is queried via `operation_kind`, `single_use_ticket_form`, and `input_slot_forms`.
//!   Decision: exhaustive eight-arm `match` maps `operation_input` onto its `CasOperationKind` and populates the exact active slots of `CasInputSlotForms` from [`crate::declaration`] alongside `self.single_use_ticket.as_ref().map(SingleUseWrapper::form_descriptor)` without decoding product encodings or consuming `self`.
//!   Dependency: `MerkleRootProduct::form`, `MerkleOutboardProduct::form`, `CasCommitArtifactInput::projected_verified_slice_form`, `CasCommitProvenanceInput::form`, and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the arm's `CasOperationKind`, `Option<SingleUseFormDescriptor>`, and six-field `CasInputSlotForms`.
//!
//! Branches (`CasInput::verify_pre_decode_receipt`):
//! - `BRANCH-PRE-DECODE-OPERATION-MISMATCH`: Condition: `self.operation_kind() != params.expected_operation`.
//!   Decision: maps `params.expected_operation` via exhaustive `match` to its discriminating `CasInputSlotName` (`TargetRoot` on `CommitArtifact`, `FinalizeCommit`, `CompensateCommit`, `ServeHit`; `ProjectPin` on `PinProject`, `UnpinProject`; `SingleUseTicket` on `EnforceQuotaEviction`, `InspectCachePolicy`) and refuses mismatched payload before decode without consuming `self`.
//!   Dependency: `CasInput::operation_kind`.
//!   Outcome: returns `Err(Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal { expected_slot }))`.
//! - `BRANCH-PRE-DECODE-SECRET-SINGLE-USE-FORBIDDEN`: Condition: `self.operation_kind() == params.expected_operation` and `self.single_use_ticket_form()` returns `Some(ticket_form)` whose `ticket_form.secret_form()` is `Some(secret_form)`.
//!   Decision: refuses secret-backed `SingleUseWrapper` material (`Unscoped`, `AssetScoped`, or `EntitlementScoped`) in the plaintext CAS before decode (`PR-04`).
//!   Dependency: `CasInput::single_use_ticket_form` and `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(Box::new(CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas { secret_form }))`.
//! - `BRANCH-PRE-DECODE-COMMIT-SLICE-COUNT-OUT-OF-BOUNDS`: Condition: `self.operation_input` is `CasOperationInput::CommitArtifact(commit)` matching `params.expected_operation` with non-secret `single_use_ticket`, and `commit.tarball_slices.is_empty()` or `commit.tarball_slices.len() > MAX_CAS_COMMIT_SLICE_COUNT`.
//!   Decision: refuses empty or over-limit `Vec<MerkleVerifiedSliceProduct>` ahead of slice decoding (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal { expected_slot: CasInputSlotName::TarballVerifiedSlice }))`.
//! - `BRANCH-PRE-DECODE-PIN-SLOT-INVALID`: Condition: `self.operation_input` matches `params.expected_operation` with non-secret `single_use_ticket` and in-bounds commit slices, and either `CommitArtifact` carries `!pin_slot.satisfies_project_id_relation()` or `LiveProjectUnpin`, `PinProject` carries `!pin_slot.satisfies_project_id_relation()` or `pin_form != LiveProjectPinned`, or `UnpinProject` carries `!pin_slot.satisfies_project_id_relation()` or `pin_form != LiveProjectUnpin`.
//!   Decision: refuses malformed or wrong-operation `CasProjectPinSlot` ahead of product decoding (`PR-05`).
//!   Dependency: `CasProjectPinSlot::satisfies_project_id_relation`.
//!   Outcome: returns `Err(Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal { expected_slot: CasInputSlotName::ProjectPin }))`.
//! - `BRANCH-PRE-DECODE-VALID`: Condition: `self.operation_kind() == params.expected_operation`, any `single_use_ticket` is `PublicUnscoped`, any `CommitArtifact` slice count lies in `1..=MAX_CAS_COMMIT_SLICE_COUNT`, and any `CasProjectPinSlot` satisfies its operation's pin-form and project-id invariant.
//!   Decision: projects `self.input_slot_forms()` for downstream `cas-port/acceptance` checking without consuming `self`.
//!   Dependency: `CasInput::input_slot_forms`.
//!   Outcome: returns `Ok(CasInputSlotForms)`.
//!
//! Branches (`CasInput::input_fingerprint`):
//! - `BRANCH-INPUT-FINGERPRINT-CONTEXT-EXCEEDS-MAXIMUM`: Condition: `params.caller_context.len() > MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES` (`32_768`).
//!   Decision: refuses oversized caller context ahead of sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(CasPortValidationError::FingerprintContextExceedsMaximum { actual_byte_length: params.caller_context.len(), max_byte_length: MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES })`.
//! - `BRANCH-INPUT-FINGERPRINT-OPERATION-MISMATCH`: Condition: `params.caller_context.len() <= MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES` and `self.operation_kind() != params.plan_params.operation`.
//!   Decision: refuses fingerprinting an operation input under mismatched `CasStagePlanParams.operation`.
//!   Dependency: `CasInput::operation_kind`.
//!   Outcome: returns `Err(CasPortValidationError::OperationKindMismatch { expected_operation: params.plan_params.operation, actual_operation: self.operation_kind() })`.
//! - `BRANCH-INPUT-FINGERPRINT-PLAN-FINGERPRINT-ERROR`: Condition: `params.caller_context` and operation alignment pass, and `params.plan_params.input_fingerprint(...)` returns `Err(error)` (secret-bearing `single_use_ticket_form` or invalid `digest_key`).
//!   Decision: propagates `CasDeclarationError` unchanged without exposing secret bytes.
//!   Dependency: `CasInput::input_slot_forms` and `CasStagePlanParams::input_fingerprint` from [`crate::declaration`].
//!   Outcome: returns `Err(CasPortValidationError::Declaration(error))`.
//! - `BRANCH-INPUT-FINGERPRINT-SLICE-COUNT-EXCEEDS-MAXIMUM`: Condition: `self.operation_input` is `CasOperationInput::CommitArtifact(commit)` and `commit.tarball_slices.len() > MAX_CAS_COMMIT_SLICE_COUNT`.
//!   Decision: refuses over-limit slice vector ahead of slice receipt decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(CasPortValidationError::SliceCountExceedsMaximum { actual_count: commit.tarball_slices.len(), max_count: MAX_CAS_COMMIT_SLICE_COUNT })`.
//! - `BRANCH-INPUT-FINGERPRINT-PRODUCT-OR-WRAPPER-ERROR`: Condition: `CasRootFormDescriptor::try_from_merkle_root_form`, `MerkleRootProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `DeploymentId::keyed_digest`, `SingleUseWrapper::keyed_digest`, or `SecretWrapper::keyed_digest` returns `Err`.
//!   Decision: surfaces the originating `CasDeclarationError`, `MerkleCommitmentError`, `DeploymentIdentityError`, `SingleUseWrapperError`, or `SecretWrapperError` unchanged without exposing secret bytes.
//!   Dependency: `CasRootFormDescriptor::try_from_merkle_root_form` from [`crate::declaration`], receipt decoders from [`protocol_products::merkle_commitment`], `DeploymentId::keyed_digest` from [`protocol_products::deployment_identity`], `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`], and `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(CasPortValidationError)` carrying the exact upstream error variant.
//! - `BRANCH-INPUT-FINGERPRINT-SUCCESS`: Condition: `params` and every carried boundary product and optional `PublicUnscoped` `SingleUseWrapper` pass validation and bounds checks.
//!   Decision: chains variable-length outboard, proof, boundary-witness, and slice byte buffers in `<= MAX_CAS_PORT_DIGEST_CHUNK_BYTES` chunks under `CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION`, feeds the injective `CAS_PORT_FINGERPRINT_FRAME_VERSION_V1`-prefixed transcript (`plan_fingerprint`, `operation_kind.wire_code()`, decoded commitment/pin/headroom fields, stream digests, optional `DeploymentId` `KeyedDigest`, and optional `SingleUseWrapper` `KeyedDigest`, sized via checked `checked_add` and `u32::try_from` returning `TranscriptLengthOverflow` on overflow) into `SecretWrapper::keyed_digest` under `CAS_PORT_PAYLOAD_DIGEST_CUSTOMIZATION`, and wraps the `64`-byte digest via `InputFingerprint::try_new`.
//!   Dependency: `CasStagePlanParams::input_fingerprint` from [`crate::declaration`], receipt decoders from [`protocol_products::merkle_commitment`], `DeploymentId::keyed_digest` from [`protocol_products::deployment_identity`], `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`], `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], and `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)` without copying or exposing raw secret bytes.
//!
//! Branches (`CasInvocationEnvelope` inspection and consuming single-use move extractors across `CasInput`, `CasInvocationEnvelope`, and `CasCallPayload`):
//! - `BRANCH-ENVELOPE-FRESH-INSPECT-AND-EXTRACT`: Condition: `CasInvocationEnvelope::Fresh(input)` (alone or inside `CasCallPayload`) is inspected via `kind(&self)` and `as_fresh(&self)` or consumed via `into_unconsumed_single_use_ticket(self)`.
//!   Decision: `kind` returns `CasInvocationEnvelopeKind::Fresh`, `as_fresh` borrows `Some(&input)`, and `into_unconsumed_single_use_ticket` delegates to `CasInput::into_unconsumed_single_use_ticket` moving `input.single_use_ticket` out by value without cloning or exposing wrapped bytes.
//!   Dependency: none.
//!   Outcome: returns `CasInvocationEnvelopeKind::Fresh`, `Some(&CasInput)`, or moved `Option<SingleUseWrapper>`.
//! - `BRANCH-ENVELOPE-RESUME-INSPECT-AND-EXTRACT`: Condition: `CasInvocationEnvelope::ResumeByKey` (alone or inside `CasCallPayload`) is inspected via `kind(&self)` and `as_fresh(&self)` or consumed via `into_unconsumed_single_use_ticket(self)`.
//!   Decision: `kind` returns `CasInvocationEnvelopeKind::ResumeByKey`, `as_fresh` returns `None`, and `into_unconsumed_single_use_ticket` returns `None` because single-use custody already transferred to durable store custody prior to crash or retry.
//!   Dependency: none.
//!   Outcome: returns `CasInvocationEnvelopeKind::ResumeByKey`, `None` for `as_fresh`, and `None` for `Option<SingleUseWrapper>`.
//!
//! Branches (`CasCallPayload::validate_execution_context`):
//! - `BRANCH-EXECUTION-CONTEXT-REFUSE-SAGA-RUN-SCOPE`: Condition: `self.idempotency_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::SagaRun(saga_key)`.
//!   Decision: refuses run-level `IdempotencyScopeKind::SagaRun` keys on individual CAS port calls without consuming `self`.
//!   Dependency: `StageIdempotencyKey::into_narrowing` and `StageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(Box::new(CasPreEffectContextRefusal::TicketEligible(CasTicketEligibleRefusalDetail::InvalidIdempotencyScope { actual_scope: IdempotencyScopeKind::SagaRun })))`.
//! - `BRANCH-EXECUTION-CONTEXT-REFUSE-UNADMITTED-EXECUTION-SCOPE`: Condition: `self.idempotency_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::Execution(exec_key)`, and exhaustive `match` on `params.operation_declaration.operation()` finds either a read-only operation (`ServeHit`, `InspectCachePolicy`) paired with `SagaCompensation` or `SagaFinalizer`, or a mutating operation whose `admitted_execution_scopes()` omits `exec_key.execution_scope_kind()`.
//!   Decision: refuses execution scopes outside the operation's admitted `ExecutionIdempotencyScopeKind` set without consuming `self`.
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`] and `CasOperationDeclaration::operation` / `CasOperationDeclaration::admitted_execution_scopes` from [`crate::declaration`].
//!   Outcome: returns `Err(Box::new(CasPreEffectContextRefusal::TicketEligible(CasTicketEligibleRefusalDetail::InvalidIdempotencyScope { actual_scope: exec_key.scope_kind() })))`.
//! - `BRANCH-EXECUTION-CONTEXT-REFUSE-READ-ONLY-RESUME`: Condition: `self.idempotency_key` narrows to an admitted read-only execution scope (`StageExecution` or `InnerFamilyCall`), exhaustive `match` on `params.operation_declaration.operation()` selects `ServeHit` or `InspectCachePolicy` (`CasReadOnlyOperationKind`), and `self.envelope.kind()` equals `CasInvocationEnvelopeKind::ResumeByKey`.
//!   Decision: refuses key-only saga resume on side-effect-free read-only CAS operations (`PR-05`, `PR-06`).
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`], `CasOperationDeclaration::operation` from [`crate::declaration`], and `CasInvocationEnvelope::kind`.
//!   Outcome: returns `Err(Box::new(CasPreEffectContextRefusal::ReadOnlyResume { operation }))` carrying the exact `CasReadOnlyOperationKind`.
//! - `BRANCH-EXECUTION-CONTEXT-REFUSE-READ-ONLY-FENCING-TOKEN`: Condition: `self.idempotency_key` narrows to an admitted read-only execution scope on `ServeHit` or `InspectCachePolicy` with `CasInvocationEnvelopeKind::Fresh`, and `self.recovery_fencing_token.is_some()`.
//!   Decision: refuses durable lease fencing tokens on lease-free read-only CAS operations without consuming `self`.
//!   Dependency: `StageIdempotencyKey::into_narrowing` and `ExecutionStageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], and `CasOperationDeclaration::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(Box::new(CasPreEffectContextRefusal::TicketEligible(CasTicketEligibleRefusalDetail::InvalidIdempotencyScope { actual_scope: exec_key.scope_kind() })))`.
//! - `BRANCH-EXECUTION-CONTEXT-VALID`: Condition: `self.idempotency_key` narrows to `StageIdempotencyKeyNarrowing::Execution(exec_key)` within the operation's admitted scopes, and on read-only operations `self.envelope.kind()` is `Fresh` with `self.recovery_fencing_token.is_none()`.
//!   Decision: admits the narrowed `ExecutionStageIdempotencyKey` for execution or durable store lease lookup.
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`] and `CasOperationDeclaration::operation` / `CasOperationDeclaration::admitted_execution_scopes` from [`crate::declaration`].
//!   Outcome: returns `Ok(ExecutionStageIdempotencyKey)`.
//!
//! Branches (`CasCachePolicyReport::form_descriptor`, `CasCachePolicyReport::hit_rate_basis_points`, and `CasCachePolicyReport::validate`):
//! - `BRANCH-HIT-RATE-EMPTY-TRAFFIC`: Condition: `self.hit_count == 0` and `self.miss_count == 0` when `hit_rate_basis_points(&self)` is called.
//!   Decision: returns absent hit-rate ratio rather than dividing by zero or inventing a synthetic default (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-HIT-RATE-BASIS-POINTS-COMPUTED`: Condition: `self.hit_count > 0` or `self.miss_count > 0` when `hit_rate_basis_points(&self)` is called.
//!   Decision: computes overflow-free integer basis points via checked `u128` `checked_add`, `checked_mul(u128::from(CAS_HIT_RATE_BASIS_POINTS_SCALE))`, `checked_div`, and `u16::try_from` without floating-point arithmetic (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `Some(u16)` in `0..=CAS_HIT_RATE_BASIS_POINTS_SCALE` (`10_000`).
//! - `BRANCH-CACHE-POLICY-VALIDATE-WARNING-BOUNDS-OR-FLAG`: Condition: `self.eviction_warnings.len() > MAX_CAS_EVICTION_WARNING_RECORDS`, `!self.exposes_eviction_warnings` while `!self.eviction_warnings.is_empty()` or `self.eviction_form == CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning`, or `self.eviction_warnings.len()` exceeds `self.evicted_artifact_count`.
//!   Decision: refuses over-limit warning vectors, suppressed non-re-authorizable eviction warning disclosure, or warning counts exceeding evicted artifacts (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `Err` carrying `EvictionWarningCountExceedsMaximum`, `EvictionWarningsDisabledWithActiveWarnings`, or `EvictionWarningCountExceedsEvictedCount`.
//! - `BRANCH-CACHE-POLICY-VALIDATE-PIN-OR-BYTE-PARTITION`: Condition: warning checks pass, and either `self.pinned_artifact_count > self.retained_artifact_count`, `self.cross_project_shared_artifact_count > self.retained_artifact_count`, `self.pinned_artifact_count > 0 && self.active_project_pin_count < self.pinned_artifact_count`, or `self.pinned_plaintext_bytes.checked_add(self.unpinned_evictable_bytes) != Some(self.retained_plaintext_bytes)`.
//!   Decision: refuses inconsistent live-project pin counts or non-conserving pinned-plus-unpinned byte partitions (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasPortValidationError::InvalidCachePolicyPinAccounting)` or `Err(CasPortValidationError::CachePolicyBytePartitionMismatch { retained_bytes, pinned_bytes, unpinned_bytes })`.
//! - `BRANCH-CACHE-POLICY-VALIDATE-QUOTA-HEADROOM`: Condition: warning, pin-count, and byte-partition checks pass, and under `UnboundedRetention` `self.available_quota_headroom_bytes.is_some()` or under `BoundedBytes { max_retained_bytes }` `self.retained_plaintext_bytes > max_retained_bytes.get()` or `self.available_quota_headroom_bytes != max_retained_bytes.get().checked_sub(self.retained_plaintext_bytes)`.
//!   Decision: refuses quota-headroom reporting that disagrees with `self.quota_form` (`PR-05`).
//!   Dependency: `CasQuotaBytes::get` from [`crate::declaration`].
//!   Outcome: returns `Err(CasPortValidationError::QuotaHeadroomMismatch)`.
//! - `BRANCH-CACHE-POLICY-VALIDATE-VALID`: Condition: `self` satisfies all warning-bound, warning-disclosure, pin-count, checked byte-partition, and quota-headroom invariants, and `form_descriptor(&self)` is projected.
//!   Decision: `form_descriptor` projects `CasCachePolicyReportFormDescriptor` with `ZeroSymlinks` and `IndependentFromSeedHostObligations`, and `validate` admits the report (`PR-04`, `PR-05`).
//!   Dependency: `CasQuotaFormDescriptor::mode` and `CasQuotaBytes::get` from [`crate::declaration`].
//!   Outcome: `form_descriptor()` returns `CasCachePolicyReportFormDescriptor` and `validate()` returns `Ok(())`.
//!
//! Branches (`CasCommittedArtifact::validate_receipt`, `CasServedTarball` receipt conformance, and `CasOutput` projections and `validate_receipt`):
//! - `BRANCH-COMMITTED-ARTIFACT-REJECT-TARBALL-LENGTH-OR-ROOT`: Condition: `self.tarball_byte_length > MAX_CAS_TARBALL_BYTE_LENGTH`, `self.committed_root.form() != self.root_form.into_merkle_root_form()`, `self.committed_root.decode_receipt(...)` fails, or the decoded root differs from `self.verified_root.into_merkle_root()`.
//!   Decision: refuses oversized tarball metadata, mismatched root form, malformed root canonical encoding, or root digest disagreement (`PR-04`).
//!   Dependency: `CasRootFormDescriptor::into_merkle_root_form` from [`crate::declaration`] and `MerkleRootProduct::form` / `MerkleRootProduct::decode_receipt` / `CtMerkle512Root::into_merkle_root` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err` carrying `TarballByteLengthExceedsMaximum`, `CommittedRootFormMismatch`, `MerkleCommitment`, or `DecodedRootDoesNotMatchVerifiedRoot`.
//! - `BRANCH-COMMITTED-ARTIFACT-VALID`: Condition: `self.tarball_byte_length <= MAX_CAS_TARBALL_BYTE_LENGTH`, `self.committed_root.form() == self.root_form.into_merkle_root_form()`, and `self.committed_root.decode_receipt(...)` decodes `MerkleRootView::PlaintextPublic { root }` equal to `self.verified_root.into_merkle_root()`.
//!   Decision: admits the verified `CT-MERKLE-512-4K-V1` committed artifact record (`PR-04`).
//!   Dependency: `CasRootFormDescriptor::into_merkle_root_form` from [`crate::declaration`] and `MerkleRootProduct::decode_receipt` / `CtMerkle512Root::into_merkle_root` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(())`.
//! - `BRANCH-SERVED-TARBALL-REJECT-BOUNDS-OR-COMMITMENTS`: Condition: on `CasServedTarball::validate_receipt`, `tarball_byte_length > MAX_CAS_TARBALL_BYTE_LENGTH`, `tarball_slices` is empty or exceeds `MAX_CAS_COMMIT_SLICE_COUNT`, or `committed_root`, `tarball_outboard`, or any `MerkleVerifiedSliceProduct` disagrees in form, fails `decode_receipt`, disagrees with `verified_root`, or disagrees with `tarball_byte_length`.
//!   Decision: refuses incomplete, oversized, wrong-form, malformed, or root/length-mismatched served tarball bundles (`PR-04`, `PR-06`).
//!   Dependency: `CasRootFormDescriptor` projections from [`crate::declaration`] and `MerkleRootProduct` / `MerkleOutboardProduct` / `MerkleVerifiedSliceProduct` receipt decoders from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err` carrying `TarballByteLengthExceedsMaximum`, `EmptyServedSliceStream`, `SliceCountExceedsMaximum`, `CommittedRootFormMismatch`, `OutboardFormMismatch`, `VerifiedSliceFormMismatch`, `MerkleCommitment`, `DecodedRootDoesNotMatchVerifiedRoot`, `OutboardTotalLengthMismatch`, or `SliceTotalLengthMismatch`.
//! - `BRANCH-SERVED-TARBALL-REJECT-NON-CONTIGUOUS-OR-INCOMPLETE-STREAM`: Condition: all `CasServedTarball` products decode with matching `verified_root` and `tarball_byte_length`, and either a slice's `slice_start` differs from `expected_next_offset`, a non-empty tarball carries an empty slice (or a `0`-byte tarball carries more than `1` root-leaf slice), checked offset addition overflows, or final `expected_next_offset != self.tarball_byte_length`.
//!   Decision: refuses gapped, overlapping, trailing-truncated, or non-minimal `0`-byte slice streams so incomplete artifacts never pass as serveable hits (`PR-04`, `PR-06`).
//!   Dependency: `MerkleVerifiedSliceProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err` carrying `NonContiguousSliceOffset`, `TranscriptLengthOverflow`, or `IncompleteServedSliceStream`.
//! - `BRANCH-SERVED-TARBALL-VALID`: Condition: `CasServedTarball` passes all byte-ceiling, slice-count, `PlaintextPublic` commitment-form, `decode_receipt`, `verified_root`, and contiguous `[0, tarball_byte_length)` coverage checks, and `form_descriptor(&self)` is projected.
//!   Decision: `form_descriptor` embeds `LocalRetainedZeroRemoteZeroAuth` and `ZeroSymlinks`, and `validate_receipt` admits the complete verified tarball (`PR-04`, `PR-06`).
//!   Dependency: `CasRootFormDescriptor` projections from [`crate::declaration`] and `MerkleRootProduct` / `MerkleOutboardProduct` / `MerkleVerifiedSliceProduct` receipt decoders from [`protocol_products::merkle_commitment`].
//!   Outcome: `form_descriptor()` returns `CasServedArtifactFormDescriptor` and `validate_receipt()` returns `Ok(())`.
//! - `BRANCH-OUTPUT-PROJECTIONS-AND-SLOT-FORMS`: Condition: any of the eight `CasOutput` arms is queried via `operation_kind`, `settled_fencing_token`, and `output_slot_forms` (including `CasPinProjectOutput::pin_outcome_form` and `CasUnpinProjectOutput::pin_outcome_form`).
//!   Decision: exhaustive eight-arm `match` returns the arm's `CasOperationKind`, returns `Some(FencingToken)` on the six mutating arms and `None` on `ServeHit` and `InspectCachePolicy`, and constructs `CasOutputSlotForms` infallibly via `CasOutputSlotForms::from_admitted` from [`crate::declaration`].
//!   Dependency: `CasOutputSlotForms::from_admitted` from [`crate::declaration`].
//!   Outcome: returns the exact `CasOperationKind`, `Option<FencingToken>`, and canonical `CasOutputSlotForms`.
//! - `BRANCH-OUTPUT-VALIDATE-FINALIZE-PROVISIONAL-REFUSED`: Condition: `self` is `CasOutput::FinalizeCommit(out)` whose `out.committed_artifact` passes `validate_receipt()` with `commit_visibility == CasCommitVisibility::ProvisionalAwaitingFinalizer`.
//!   Decision: refuses a finalized commit outcome that still marks the artifact provisional (`PR-04`).
//!   Dependency: `CasCommittedArtifact::validate_receipt`.
//!   Outcome: returns `Err(CasPortValidationError::FinalizedCommitRemainsProvisional)`.
//! - `BRANCH-OUTPUT-VALIDATE-PIN-SET-MISMATCH`: Condition: `self` is `CasOutput::PinProject(out)` whose `committed_root` passes validation while `!out.resolving_projects.contains(&out.project_pin_id)`, or `CasOutput::UnpinProject(out)` whose `committed_root` passes validation while `out.resolving_projects.contains(&out.project_pin_id)`.
//!   Decision: refuses pin or unpin outcomes whose `resolving_projects` set contradicts the settled pin transition (`PR-05`).
//!   Dependency: `CasRootFormDescriptor::into_merkle_root_form` from [`crate::declaration`] and `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(CasPortValidationError::PinnedProjectMissingFromResolvingSet { project_pin_id })` or `Err(CasPortValidationError::UnpinnedProjectStillPresentInResolvingSet { project_pin_id })`.
//! - `BRANCH-OUTPUT-VALIDATE-VALID`: Condition: `self` is any of the eight `CasOutput` arms satisfying all commitment, contiguous slice-stream, `ServeableFinalized` finalizer visibility, pin-set membership, and cache-policy accounting invariants.
//!   Decision: exhaustive eight-arm `match` delegates to `CasCommittedArtifact::validate_receipt`, `CasServedTarball::validate_receipt`, `CasCachePolicyReport::validate`, and pin-root/set checks.
//!   Dependency: `CasCommittedArtifact::validate_receipt`, `CasServedTarball::validate_receipt`, `CasCachePolicyReport::validate`, and `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`ICasPort::invoke` dynamic dispatch, secret-free `Debug` / `Display` / `Error::source`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-PORT-DYN-DISPATCH-SUCCESS-AND-ERROR-RECOVERY`: Condition: a `Send + Sync` implementer is invoked behind `&dyn ICasPort` or `Box<dyn ICasPort>` via `ICasPort::invoke(params, payload)` across success and pre-effect refusal outcomes.
//!   Decision: dynamically dispatches the three-arity port call without `Sized` or concrete-type coupling and resolves `CasCallFuture` directly to `Ok(CasOutput)` or `Err(CasError)` preserving opaque member sources and moved `Option<SingleUseWrapper>` recovery (`PR-04`, `PR-05`, `PR-06`).
//!   Dependency: `ICasPort::invoke` and `CasError` from [`crate::error`].
//!   Outcome: resolves `CasCallReturn` (`Result<CasOutput, CasError>`) directly with zero per-function return wrapper.
//! - `BRANCH-PORT-ERROR-AND-DEBUG-SECRET-FREE`: Condition: `CasPortValidationError` is formatted via `std::fmt::Debug` or `std::fmt::Display` or queried via `std::error::Error::source`, or move-only `CasInput`, `CasInvocationEnvelope`, or `CasCallPayload` carrying `Some(SingleUseWrapper)` is formatted via `std::fmt::Debug`.
//!   Decision: exhaustive `match` formats `CasPortValidationError` from numeric bounds, form descriptors, and canonical closed-set `.name()` spellings alone, returns `Some(inner)` from `Error::source` on the six wrapped upstream error variants and `None` on local variants, and renders `SingleUseWrapper` exclusively through its form-descriptor-only `Debug` (`PR-04`).
//!   Dependency: `CasPortDomain::name`, closed-set `.name()` methods from [`crate::declaration`], upstream `Display`/`Error::source` implementations, and `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: emits secret-free diagnostics and exact underlying error sources with zero raw secret bytes.
//! - `BRANCH-TEST-SINGLE-USE-PAYLOAD-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `CasInput`, `CasInvocationEnvelope`, or `CasCallPayload` values are compared via `PartialEq::eq` across matching and differing operation payloads, idempotency keys, fencing tokens, and `Option<SingleUseWrapper>` tickets.
//!   Decision: compares outer fields structurally and delegates `Option<SingleUseWrapper>` comparison to constant-time `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true` exclusively when all fields and constant-time single-use wrapper descriptors and payload bytes match, and `false` otherwise.

mod diagnostics_and_equality;
mod fingerprint;
mod identifiers;
mod inputs;
mod interface;
mod interface_error;
mod interface_inputs;
mod interface_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
mod outputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_dispatch_and_diagnostics;
#[cfg(test)]
mod test_execution_context;
#[cfg(test)]
mod test_fingerprint_and_context;
#[cfg(test)]
mod test_outputs;
#[cfg(test)]
mod test_pre_decode;
#[cfg(test)]
mod test_served_and_cas_output;

pub use self::interface::{
    CAS_HIT_RATE_BASIS_POINTS_SCALE, CAS_PORT_FINGERPRINT_FRAME_VERSION_V1,
    CAS_PORT_PAYLOAD_DIGEST_CUSTOMIZATION, CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION,
    CasCachePolicyReport, CasCallFuture, CasCallPayload, CasCallReturn, CasCommitArtifactInput,
    CasCommitArtifactOutput, CasCommitProvenanceInput, CasCommitVisibility,
    CasCommitVisibilityAdmissionReturn, CasCommittedArtifact, CasCompensateCommitInput,
    CasCompensateCommitOutput, CasCompensationOutcomeKind,
    CasCompensationOutcomeKindAdmissionReturn, CasEnforceQuotaEvictionInput,
    CasEnforceQuotaEvictionOutput, CasEvictionWarningRecord, CasExecutionContextCheckReturn,
    CasFinalizeCommitInput, CasFinalizeCommitOutput, CasInput, CasInputFingerprintParams,
    CasInputFingerprintReturn, CasInspectCachePolicyInput, CasInspectCachePolicyOutput,
    CasInvocationEnvelope, CasInvocationEnvelopeKind, CasInvocationEnvelopeKindAdmissionReturn,
    CasOperationInput, CasOutput, CasPinProjectInput, CasPinProjectOutput, CasPortDomain,
    CasPortDomainAdmissionReturn, CasPortParams, CasPortUnitValidationReturn,
    CasPortValidationError, CasPreDecodeReceiptCheckReturn, CasPreEffectContextRefusal,
    CasProjectPinSlot, CasServeHitInput, CasServeHitOutput, CasServedTarball, CasUnpinProjectInput,
    CasUnpinProjectOutput, CasValidateExecutionContextParams, CasVerifyPreDecodeReceiptParams,
    ICasPort, MAX_CAS_COMMIT_SLICE_COUNT, MAX_CAS_EVICTION_WARNING_RECORDS,
    MAX_CAS_PORT_DIGEST_CHUNK_BYTES, MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CasCachePolicyReportOverrides, CasCallPayloadOverrides, CasCommitArtifactInputOverrides,
    CasCommitArtifactOutputOverrides, CasCommittedArtifactOverrides,
    CasCompensateCommitInputOverrides, CasCompensateCommitOutputOverrides,
    CasEnforceQuotaEvictionInputOverrides, CasEnforceQuotaEvictionOutputOverrides,
    CasEvictionWarningRecordOverrides, CasFinalizeCommitInputOverrides,
    CasFinalizeCommitOutputOverrides, CasInputFingerprintParamsOverrides, CasInputOverrides,
    CasInspectCachePolicyInputOverrides, CasInspectCachePolicyOutputOverrides,
    CasPinProjectInputOverrides, CasPinProjectOutputOverrides, CasPortParamsOverrides,
    CasProjectPinSlotOverrides, CasServeHitInputOverrides, CasServeHitOutputOverrides,
    CasServedTarballOverrides, CasUnpinProjectInputOverrides, CasUnpinProjectOutputOverrides,
    CasValidateExecutionContextParamsOverrides, CasVerifyPreDecodeReceiptParamsOverrides,
    build_cas_cache_policy_report, build_cas_call_payload, build_cas_commit_artifact_input,
    build_cas_commit_artifact_output, build_cas_committed_artifact,
    build_cas_compensate_commit_input, build_cas_compensate_commit_output,
    build_cas_enforce_quota_eviction_input, build_cas_enforce_quota_eviction_output,
    build_cas_eviction_warning_record, build_cas_finalize_commit_input,
    build_cas_finalize_commit_output, build_cas_input, build_cas_input_fingerprint_params,
    build_cas_inspect_cache_policy_input, build_cas_inspect_cache_policy_output,
    build_cas_pin_project_input, build_cas_pin_project_output, build_cas_port_params,
    build_cas_project_pin_slot, build_cas_serve_hit_input, build_cas_serve_hit_output,
    build_cas_served_tarball, build_cas_unpin_project_input, build_cas_unpin_project_output,
    build_cas_validate_execution_context_params, build_cas_verify_pre_decode_receipt_params,
};
