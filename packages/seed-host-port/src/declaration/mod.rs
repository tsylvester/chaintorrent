//! Seed-host member identifier, obligated and voluntary ciphertext holding-reason bounds, random verified-streaming Merkle custody-challenge forms, and compensable or resumable finality declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This leaf family-port folder sits at the root of `seed-host-port` with zero process-boundary, concrete, or adapter dependencies. It owns the `seed-host-port` member identifier (`owned`, `rqbit`), `bytes64`-root-keyed ciphertext and header-sidecar holding-reason (`obligated`, `voluntary`), voluntary-retention, quota, and eviction identifiers, holder-scoped least-authority capability bounds, stage plan parameters, closed input and output form descriptors with explicit named-slot inheritance, `compensable` and `resumable` finality declarations, move-only public single-use stage tickets, boundary request and archive records, and pre-effect `NIST SP 800-185` `KMAC256` input-fingerprint and `bytes64` deduplication-identity derivations consumed across sibling `seed-host-port` folders, `settings-catalogue`, `plan-orchestrator`, `adapter-seed-host-owned`, `adapter-seed-host-rqbit`, and composition roots.
//!
//! Requirements:
//! - `SW-03@v2`
//! - `SW-04@v2`
//! - `SW-05`
//! - `SW-07`
//! - `PR-05`
//!
//! Coupled: `protocol_products::merkle_commitment`, `hashing_port::call`, `transport_port::declaration`, `transport_port::port`, `transport_port::call`, `transport_port::port_substitute`, `seed_host_port::call`
//!
//! Architectural surface and owned types:
//! - Width, collection-bound, and domain-customization constants:
//!   - `MIN_BOUNDED_QUOTA_BYTES` (`1_u64`, requiring a strictly positive byte ceiling whenever bounded quota mode is selected so zero-initialized quota values fail closed rather than aliasing voluntary retention suppression).
//!   - `MAX_OBJECT_SWARM_LOCATORS` (`16_usize`, bounding multi-homed `SwarmLocatorProduct` entries attached to a single `bytes64`-root-keyed holding so untrusted or misconfigured locator vectors cannot trigger unbounded per-object allocation while accommodating multi-transport locators).
//!   - `MAX_PIN_VERIFIED_SLICES` (`256_usize`, bounding `MerkleVerifiedSliceProduct` chunks carried in a single `PinCustody` call to at most `256 MiB` at `MAX_VERIFIED_SLICE_BYTES` while keeping reduced `64`-byte chunk digests well inside `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `MAX_EVICTED_ROOTS_PER_CALL` (`4_096_usize`, bounding `MerkleRootProduct` entries reported in a single voluntary eviction receipt so single-call eviction outcomes remain bounded in memory).
//!   - `MAX_ARCHIVE_HOLDING_RECORDS` (`65_536_usize`, bounding `SeedHostHoldingRecord` entries carried in a single `SeedHostOutput` archive snapshot so control-surface IPC and delegated HTTP archive responses cannot allocate without bound).
//!   - `SEED_HOST_DEDUPLICATION_ID_BYTES` (`64_usize`, matching `BYTES64_IDENTIFIER_BYTES` from [`protocol_products::deployment_identity`] so pre-effect external service deduplication identities preserve full `512`-bit collision resistance).
//!   - Non-empty `NIST SP 800-185` `KMAC256` customization tags (each within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`], isolating `seed-host-port` transcripts from every other family port):
//!     `SEED_HOST_TICKET_DIGEST_CUSTOMIZATION` (`b"chaintorrent.seed-host-port.ticket.v1"`), `SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION` (`b"chaintorrent.seed-host-port.chunk.v1"`), `SEED_HOST_FINGERPRINT_CUSTOMIZATION` (`b"chaintorrent.seed-host-port.input.v1"`), and `SEED_HOST_DEDUP_CUSTOMIZATION` (`b"chaintorrent.seed-host-port.dedup.v1"`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved outside `ALL` so zero-initialized or cleared bytes fail closed), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<<Identifier>, SeedHostDeclarationError>`):
//!   - `SeedHostDomain` (`SeedHostDomainAdmissionReturn`; `Domain`, `Member`, `HoldingKind`, `VoluntaryPolicy`, `SeedingDirective`, `QuotaMode`, `EvictionPolicy`, `ObjectRole`, `CustodyState`, `CustodyAuditStatus`, `OperationKind`, `FinalityMode`, `CrashRepetition`, `InnerFamily`, `InputSlot`, `OutputSlot`, spellings `"domain"`, `"member"`, `"holding_kind"`, `"voluntary_policy"`, `"seeding_directive"`, `"quota_mode"`, `"eviction_policy"`, `"object_role"`, `"custody_state"`, `"custody_audit_status"`, `"operation_kind"`, `"finality_mode"`, `"crash_repetition"`, `"inner_family"`, `"input_slot"`, `"output_slot"`, wire codes `1_u8..=16_u8`, typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as text).
//!   - `SeedHostIdentifier` (`SeedHostIdentifierAdmissionReturn`; `Owned`, `Rqbit`, spellings `"owned"`, `"rqbit"`, wire codes `1_u8`, `2_u8`, carrying zero `Mock` variant so test substitutes never enter production selections, plus `const fn is_delegated(self) -> bool` returning `false` on `Owned` and `true` on `Rqbit`).
//!   - `SeedHostHoldingKind` (`SeedHostHoldingKindAdmissionReturn`; `Obligated`, `Voluntary`, spellings `"obligated"`, `"voluntary"`, wire codes `1_u8`, `2_u8`, exposing `const fn admits_eviction(self) -> bool` returning `false` on `Obligated` and `true` on `Voluntary`, and `const fn merge_retention(self, incoming: SeedHostHoldingKind) -> SeedHostHoldingKind` returning `Obligated` whenever either operand is `Obligated` so a voluntary prefetch never downgrades an obligated holding on the same `bytes64` root).
//!   - `VoluntaryHoldingPolicy` (`VoluntaryHoldingPolicyAdmissionReturn`; `OwnClosure`, `EverythingFetched`, `NothingBeyondObligation`, spellings `"keep_own_closure"`, `"keep_everything_fetched"`, `"keep_nothing_beyond_obligation"`, wire codes `1_u8..=3_u8`, exposing `const fn retains_voluntary_after_use(self) -> bool`).
//!   - `ObjectSeedingDirective` (`ObjectSeedingDirectiveAdmissionReturn`; `Seed`, `DoNotSeed`, spellings `"seed"`, `"do_not_seed"`, wire codes `1_u8`, `2_u8`).
//!   - `SeedHostQuotaMode` (`SeedHostQuotaModeAdmissionReturn`; `Unbounded`, `BoundedBytes`, spellings `"unbounded"`, `"bounded_bytes"`, wire codes `1_u8`, `2_u8`) and `SeedHostEvictionPolicy` (`SeedHostEvictionPolicyAdmissionReturn`; `EvictVoluntaryLru`, `RefuseOverQuota`, spellings `"evict_voluntary_lru"`, `"refuse_over_quota"`, wire codes `1_u8`, `2_u8`).
//!   - `SeedHostObjectRole` (`SeedHostObjectRoleAdmissionReturn`, `SeedHostObjectRoleFromMerkleReturn`; `Ciphertext`, `Sidecar`, spellings `"ciphertext"`, `"sidecar"`, wire codes `1_u8`, `2_u8`, exposing `const fn to_merkle_object_role(self) -> MerkleObjectRole` and `try_from_merkle_object_role(role: MerkleObjectRole) -> SeedHostObjectRoleFromMerkleReturn` admitting `Ciphertext` and `Sidecar` while refusing `MerkleObjectRole::Plaintext` and `MerkleObjectRole::ClaimSet` from [`protocol_products::merkle_commitment`] because plaintext and claim-set artifacts are excluded from the ciphertext store).
//!   - `SeedHostCustodyState` (`SeedHostCustodyStateAdmissionReturn`; `Provisional`, `ResumingTransfer`, `VerifiedSeeding`, `VerifiedPaused`, spellings `"provisional"`, `"resuming_transfer"`, `"verified_seeding"`, `"verified_paused"`, wire codes `1_u8..=4_u8`, exposing `const fn is_visible_in_archive(self) -> bool` returning `false` on `Provisional` and `ResumingTransfer` and `true` on `VerifiedSeeding` and `VerifiedPaused` so unfinalized provisional saga custody and unauthenticated incomplete transfers never appear in visible seeding archive views).
//!   - `SeedHostCustodyAuditStatus` (`SeedHostCustodyAuditStatusAdmissionReturn`; `LocalOutboard`, `DelegatedChallenge`, spellings `"local_outboard_verified"`, `"delegated_challenge_verified"`, wire codes `1_u8`, `2_u8`).
//!   - `SeedHostOperationKind` (`SeedHostOperationKindAdmissionReturn`; `PinCustody`, `FinalizeCustody`, `CompensateCustody`, `UpdateHoldingPolicy`, `EvictVoluntary`, `ChallengeCustody`, `InspectArchive`, spellings `"pin_custody"`, `"finalize_custody"`, `"compensate_custody"`, `"update_holding_policy"`, `"evict_voluntary"`, `"challenge_custody"`, `"inspect_archive"`, wire codes `1_u8..=7_u8`, exposing `const fn is_irreversible(self) -> bool` and `const fn is_saga_settlement_step(self) -> bool`).
//!   - `SeedHostFinalityMode` (`SeedHostFinalityModeAdmissionReturn`; `Compensable`, `Resumable`, spellings `"compensable"`, `"resumable"`, wire codes `1_u8`, `2_u8`, omitting `terminal` because seed-host custody mutations are always either provisional-compensable or idempotently resumable under a stage key) and `SeedHostCrashRepetitionBehavior` (`SeedHostCrashRepetitionBehaviorAdmissionReturn`; `DeduplicatedByIdentity`, `MayRepeatAfterCrash`, spellings `"deduplicated_by_identity"`, `"may_repeat_after_crash"`, wire codes `1_u8`, `2_u8`).
//!   - `SeedHostInnerFamilyKind` (`SeedHostInnerFamilyKindAdmissionReturn`; `Filesystem`, `Storage`, `Transport`, `Hashing`, `Entropy`, `IdempotencyStore`, spellings `"filesystem"`, `"storage"`, `"transport"`, `"hashing"`, `"entropy"`, `"idempotency_store"`, wire codes `1_u8..=6_u8`, declaring inner family roles required by an adapter without coupling `seed-host-port` to peer family-port packages).
//!   - `SeedHostInputSlot` (`SeedHostInputSlotAdmissionReturn`; `TargetRoot`, `DeploymentId`, `ParameterSetDigest`, `PieceGeometry`, `Outboard`, `VerifiedSlice`, `Locator`, `ChallengeRequest`, `SingleUseTicket`, spellings `"target_root"`, `"deployment_id"`, `"parameter_set_digest"`, `"piece_geometry"`, `"outboard"`, `"verified_slice"`, `"locator"`, `"challenge_request"`, `"single_use_ticket"`, wire codes `1_u8..=9_u8`) and `SeedHostOutputSlot` (`SeedHostOutputSlotAdmissionReturn`; `Root`, `DeploymentId`, `Locator`, `AuditPacket`, spellings `"emitted_root"`, `"emitted_deployment_id"`, `"emitted_locator"`, `"emitted_audit_packet"`, wire codes `1_u8..=4_u8`).
//! - Quota, holder-scoped least-authority capability bounds, plan parameters, closed form descriptors, and member declarations (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `SeedHostCapacityQuota` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `SeedHostCapacityQuota::try_new(params: SeedHostCapacityQuotaConstructorParams) -> SeedHostCapacityQuotaTryNewReturn` (`Result<SeedHostCapacityQuota, SeedHostDeclarationError>` over `{ pub mode: SeedHostQuotaMode, pub max_bytes: Option<u64> }`):
//!     Refuses `Some(_)` under `Unbounded` and refuses `None` or `< MIN_BOUNDED_QUOTA_BYTES` under `BoundedBytes`, exposing `mode(self) -> SeedHostQuotaMode`, `max_bytes(self) -> Option<u64>`, `fits_within(self, ceiling: SeedHostCapacityQuota) -> bool` (refusing `Unbounded` under a `BoundedBytes` ceiling), and overflow-checked `admits_additional_bytes(self, params: SeedHostQuotaAdditionParams) -> SeedHostQuotaAdditionReturn` (`Result<bool, SeedHostDeclarationError>` over `SeedHostQuotaAdditionParams { pub current_total_bytes: u64, pub additional_bytes: u64 }` via `u64::checked_add`).
//!   - `SeedHostAuthorityScope` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `SeedHostAuthorityScope::try_new(params: SeedHostAuthorityScopeConstructorParams) -> SeedHostAuthorityScopeTryNewReturn` (`Result<SeedHostAuthorityScope, SeedHostDeclarationError>`):
//!     Holds private non-empty `admitted_operations: BTreeSet<SeedHostOperationKind>`, non-empty `admitted_object_roles: BTreeSet<SeedHostObjectRole>`, `admitted_holding_kinds: BTreeSet<SeedHostHoldingKind>` (required to be non-empty whenever `PinCustody`, `UpdateHoldingPolicy`, or `EvictVoluntary` is admitted, and required to include `Voluntary` whenever `EvictVoluntary` is admitted because `Obligated` holdings are never evictable), non-empty `admitted_commitment_schemes: BTreeSet<CommitmentSchemeId>`, and `max_capacity_quota: SeedHostCapacityQuota`, exposing borrow/copy accessors alongside `admits_subscope(&self, requested: &SeedHostAuthorityScope) -> bool` and `admits_plan_params(&self, plan_params: &SeedHostPlanParams) -> bool` so holder handles never widen their granted scope.
//!   - `SeedHostPlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `SeedHostPlanParams::try_new(params: SeedHostPlanParamsConstructorParams) -> SeedHostPlanParamsTryNewReturn` (`Result<SeedHostPlanParams, SeedHostDeclarationError>`):
//!     Fixes `operation: SeedHostOperationKind`, `object_role: Option<SeedHostObjectRole>`, `commitment_scheme_id: CommitmentSchemeId`, `merkle_codec_kind: MerkleCodecKind`, `swarm_codec_kind: SwarmCodecKind`, `emitted_locator_kind: SwarmLocatorKind`, `holding_kind: Option<SeedHostHoldingKind>`, `voluntary_policy: VoluntaryHoldingPolicy`, `capacity_quota: SeedHostCapacityQuota`, `eviction_policy: SeedHostEvictionPolicy`, `requested_finality: Option<SeedHostFinalityMode>`, and `admits_crash_repetition: bool` ahead of execution without runtime payload inspection, enforcing per-operation role, holding-kind (refusing `Obligated` on `EvictVoluntary`), finality (`Resumable` on `FinalizeCustody`/`CompensateCustody`, `Compensable` or `Resumable` on custody mutations, `None` on read-only `ChallengeCustody`/`InspectArchive`), and crash-repetition invariants.
//!   - `SeedHostInputForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `SeedHostInputForm::try_new(params: SeedHostInputFormConstructorParams) -> SeedHostInputFormTryNewReturn` (`Result<SeedHostInputForm, SeedHostDeclarationError>`):
//!     Describes the form descriptors occupying each named `SeedHostInputSlot` (`target_root_form: Option<MerkleRootForm>`, `deployment_id_form: Option<DeploymentIdFormDescriptor>`, `parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>`, `piece_geometry_form: Option<PieceGeometryForm>`, `outboard_form: Option<MerkleOutboardForm>`, `verified_slice_form: Option<MerkleVerifiedSliceForm>`, `locator_form: Option<SwarmLocatorForm>`, `challenge_request_form: Option<MerkleCustodyChallengeForm>`, `single_use_ticket_form: Option<SingleUseFormDescriptor>`) with zero runtime payload values.
//!     Refuses `Plaintext` or `ClaimSet` Merkle forms, `AuditPacket` forms in `challenge_request_form`, secret-backed or non-`DeploymentId`/`PresenceConfirmationNonce` forms in `single_use_ticket_form`, and simultaneous `deployment_id_form` plus `DeploymentId` single-use allocation slots, and exposes `compute_output_form(&self, plan_params: &SeedHostPlanParams) -> SeedHostComputedOutputFormReturn` (`Result<SeedHostOutputForm, SeedHostDeclarationError>`).
//!   - `SeedHostSlotInheritance { pub output_slot: SeedHostOutputSlot, pub inherited_from: SeedHostInputSlot }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and `SeedHostOutputForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `SeedHostOutputForm::try_new(params: SeedHostOutputFormConstructorParams) -> SeedHostOutputFormTryNewReturn` (`Result<SeedHostOutputForm, SeedHostDeclarationError>`):
//!     Records `operation: SeedHostOperationKind`, `emitted_root_form: Option<MerkleRootForm>`, `emitted_deployment_id_form: Option<DeploymentIdFormDescriptor>`, `emitted_locator_form: Option<SwarmLocatorForm>`, `emitted_audit_packet_form: Option<MerkleCustodyChallengeForm>` (admitting `AuditPacket` forms only), `effective_holding_kind: Option<SeedHostHoldingKind>`, `effective_finality: Option<SeedHostFinalityMode>`, `provisional_on_return: bool`, and `inherited_slots: BTreeSet<SeedHostSlotInheritance>` naming every `SeedHostInputSlot` from which an emitted output slot inherits properties.
//!   - `SeedHostFinalityDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `SeedHostFinalityDeclaration::try_new(params: SeedHostFinalityDeclarationConstructorParams) -> SeedHostFinalityDeclarationTryNewReturn` (`Result<SeedHostFinalityDeclaration, SeedHostDeclarationError>`):
//!     Holds non-empty `admitted_custody_finality_modes: BTreeSet<SeedHostFinalityMode>`, `crash_repetition: SeedHostCrashRepetitionBehavior`, `can_refuse_after_admission: bool`, and `can_refuse_after_own_effect: bool` (requiring `can_refuse_after_admission == true` and `admitted_custody_finality_modes.contains(&SeedHostFinalityMode::Compensable)` whenever `can_refuse_after_own_effect` is `true` so post-effect refusals always run inside a compensable saga).
//!   - `SeedHostDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `SeedHostDeclaration::try_new(params: SeedHostDeclarationConstructorParams) -> SeedHostDeclarationTryNewReturn` (`Result<SeedHostDeclaration, SeedHostDeclarationError>`):
//!     Binds `member_id: SeedHostIdentifier`, `authority_scope: SeedHostAuthorityScope`, non-empty `accepted_merkle_codecs: BTreeSet<MerkleCodecKind>`, non-empty `accepted_swarm_codecs: BTreeSet<SwarmCodecKind>`, non-empty `accepted_locator_kinds: BTreeSet<SwarmLocatorKind>`, `accepted_piece_geometry_forms: BTreeSet<PieceGeometryForm>` (non-empty whenever `Ciphertext` `PinCustody` is admitted by `authority_scope`), public-only `admitted_single_use_ticket_forms: BTreeSet<SingleUseFormDescriptor>`, `requires_delegated_custody_challenge: bool` (required to be `true` whenever `member_id.is_delegated()` is `true` so delegated external custody never trusts unverified possession reports), `declared_inner_families: BTreeSet<SeedHostInnerFamilyKind>`, and `finality: SeedHostFinalityDeclaration`.
//! - Move-only public single-use stage tickets, holding and archive records, invocation envelopes, pre-effect fingerprinting, and errors:
//!   - `SeedHostSingleUseTicket` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!     - Constructed exclusively via `SeedHostSingleUseTicket::try_new(params: SeedHostSingleUseTicketConstructorParams) -> SeedHostSingleUseTicketTryNewReturn` (`Result<SeedHostSingleUseTicket, SeedHostSingleUseTicketError>` over `SeedHostSingleUseTicketPayload::DeploymentAllocation(SingleUseDeploymentId)` from [`protocol_products::deployment_identity`] or `SeedHostSingleUseTicketPayload::PresenceConfirmation(SingleUseWrapper)` from [`boundary_wrappers::single_use_wrapper`]), refusing secret-backed or non-`PresenceConfirmationNonce` `SingleUseWrapper` values while returning the unconsumed `SingleUseWrapper` by move inside move-only `SeedHostSingleUseTicketError` (`reason(&self) -> &SeedHostDeclarationError`, `into_unconsumed_wrapper(self) -> Option<SingleUseWrapper>`).
//!     - Exposes `single_use_form_descriptor(&self) -> SingleUseFormDescriptor`, borrow-only `keyed_digest(&self, params: SeedHostTicketDigestParams<'_>) -> SeedHostTicketKeyedDigestReturn` (`Result<KeyedDigest, SeedHostDeclarationError>` over `SeedHostTicketDigestParams<'a> { pub secret: &'a SecretWrapper, pub digest_key: &'a [u8], pub context: &'a [u8] }`), and consuming `commit_for_custody_or_emission(self, params: SingleUseCommitParams) -> SeedHostTicketCommitReturn` (`Result<SeedHostCommittedTicket, SeedHostTicketCommitError>` returning `SeedHostCommittedTicket { pub commit_receipt: SingleUseCommitReceipt, pub emitted_deployment_id: Option<DeploymentId> }` or move-only `SeedHostTicketCommitError` with `reason(&self) -> &SeedHostDeclarationError` and `into_unconsumed(self) -> SeedHostSingleUseTicket`).
//!   - `SeedHostMoveRecoveryError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `std::error::Error` delegating `source` to `Some(&self.reason)`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) pairing `reason: SeedHostDeclarationError` with `unconsumed_ticket: Option<SeedHostSingleUseTicket>` (`reason(&self) -> &SeedHostDeclarationError`, `into_unconsumed_ticket(self) -> Option<SeedHostSingleUseTicket>`, `into_parts(self) -> SeedHostMoveRecoveryParts`) so failed pre-effect request construction never drops a handed single-use ticket.
//!   - `SeedHostHoldingRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed via `SeedHostHoldingRecord::try_new(params: SeedHostHoldingRecordConstructorParams) -> SeedHostHoldingRecordTryNewReturn`) binding `object_role: SeedHostObjectRole`, `object_root: MerkleRootProduct`, `deployment_id: Option<DeploymentId>`, `parameter_set_digest: Option<ParameterSetDigest>`, `piece_geometry: Option<PieceGeometryProduct>`, `total_byte_length: u64`, `holding_kind: SeedHostHoldingKind`, `seeding_directive: ObjectSeedingDirective`, `custody_state: SeedHostCustodyState`, `audit_status: Option<SeedHostCustodyAuditStatus>` (required to be `Some` on `VerifiedSeeding`/`VerifiedPaused` and `None` on `Provisional`/`ResumingTransfer`), and `locators: Vec<SwarmLocatorProduct>` (`0..=MAX_OBJECT_SWARM_LOCATORS`).
//!   - `SeedHostCapacitySnapshot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, constructed via `SeedHostCapacitySnapshot::try_new(params: SeedHostCapacitySnapshotConstructorParams) -> SeedHostCapacitySnapshotTryNewReturn`) verifying `obligated_bytes.checked_add(voluntary_bytes) == Some(total_held_bytes)` alongside `capacity_quota`, `eviction_policy`, `voluntary_policy`, `obligated_object_count`, and `voluntary_object_count`.
//!   - `SeedHostDeduplicationIdentity` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, constructed via `SeedHostDeduplicationIdentity::try_new(params: SeedHostDeduplicationIdentityConstructorParams) -> SeedHostDeduplicationIdentityTryNewReturn` refusing `[0_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]`, exposing `as_bytes(&self) -> &[u8; SEED_HOST_DEDUPLICATION_ID_BYTES]`).
//!   - Per-operation validated request types and move-only family input envelopes:
//!     - Operation requests: `SeedHostPinCustodyRequest` (`SeedHostPinCustodyRequestTryNewReturn`), `SeedHostSettlementRequest` (`SeedHostSettlementRequestTryNewReturn`), `SeedHostUpdatePolicyRequest` (`SeedHostUpdatePolicyRequestTryNewReturn`), `SeedHostEvictVoluntaryRequest` (`SeedHostEvictVoluntaryRequestTryNewReturn`), `SeedHostChallengeCustodyRequest` (`SeedHostChallengeCustodyRequestTryNewReturn`), and `SeedHostInspectArchiveRequest` (`SeedHostInspectArchiveRequestTryNewReturn`).
//!     - Input and invocation envelopes: `SeedHostOperationPayload`, move-only `SeedHostInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `SeedHostInput::try_new(params: SeedHostInputConstructorParams) -> SeedHostInputTryNewReturn`, `operation_kind`, `payload`, `input_form`, `into_single_use_ticket`, `compute_input_fingerprint(&self, params: SeedHostFingerprintParams<'_>) -> SeedHostInputFingerprintReturn`, `derive_deduplication_identity(&self, params: SeedHostDeduplicationParams<'_>) -> SeedHostDeduplicationIdentityReturn`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`/`Eq`), and move-only `SeedHostInvocationEnvelope` (`Fresh(SeedHostInput)`, `ResumeByKey`).
//!   - `SeedHostOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed via `SeedHostOutput::try_new(params: SeedHostOutputConstructorParams) -> SeedHostOutputTryNewReturn` over closed `SeedHostOutputPayload` variants `CustodyPinned`, `CustodyFinalized`, `CustodyCompensated`, `HoldingPolicyUpdated`, `VoluntaryEvicted`, `CustodyChallengeVerified`, and `ArchiveSnapshot`), enforcing `MAX_EVICTED_ROOTS_PER_CALL`, `MAX_ARCHIVE_HOLDING_RECORDS`, `Voluntary`-only evicted holding semantics, `AuditPacket` form and verified `audit_status` on `CustodyChallengeVerified`, non-`Provisional` holding state on `CustodyFinalized`, and `is_visible_in_archive() == true` across all `ArchiveSnapshot` entries.
//!   - Secret-free uniquely owned thread-safe error `SeedHostDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero shared variant prefix or suffix):
//!     - Upstream wrapper and product variants surfaced unchanged via `std::error::Error::source`: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, `PieceGeometry(PieceGeometryError)`, `MerkleCommitment(MerkleCommitmentError)`, and `SwarmLocators(SwarmLocatorsError)`.
//!     - Identifier, quota, scope, and declaration variants: `UnknownIdentifierName { domain: SeedHostDomain, unrecognized_name: String }`, `UnknownWireCode { domain: SeedHostDomain, wire_code: u8 }`, `ForbiddenMerkleObjectRole { role: MerkleObjectRole }`, `UnboundedQuotaCarriesByteLimit { unexpected_max_bytes: u64 }`, `BoundedQuotaMissingOrZeroByteLimit`, `CapacityByteArithmeticOverflow { current_total_bytes: u64, additional_bytes: u64 }`, `EmptyAdmittedOperations`, `EmptyAdmittedObjectRoles`, `EmptyAdmittedCommitmentSchemes`, `CustodyMutationRequiresAdmittedHoldingKind`, `VoluntaryEvictionRequiresVoluntaryHoldingAuthority`, `EmptyAdmittedFinalityModes`, `RefusalAfterOwnEffectRequiresPostAdmissionRefusalFlag`, `RefusalAfterOwnEffectRequiresCompensableFinality`, `EmptyAcceptedMerkleCodecs`, `EmptyAcceptedSwarmCodecs`, `EmptyAcceptedLocatorKinds`, `CiphertextPinRequiresAcceptedPieceGeometryForms`, and `DelegatedMemberRequiresCustodyChallenge { member_id: SeedHostIdentifier }`.
//!     - Plan and form-descriptor variants: `MissingObjectRoleForOperation { operation: SeedHostOperationKind }`, `MissingHoldingKindForOperation { operation: SeedHostOperationKind }`, `UnexpectedHoldingKindForOperation { operation: SeedHostOperationKind }`, `ObligatedHoldingEvictionForbidden`, `MissingFinalityForIrreversibleOperation { operation: SeedHostOperationKind }`, `SagaSettlementRequiresResumableFinality { operation: SeedHostOperationKind }`, `UnexpectedFinalityForReadOnlyOperation { operation: SeedHostOperationKind }`, `UnexpectedCrashRepetitionForReadOnlyOperation { operation: SeedHostOperationKind }`, `ChallengeRequestSlotCarriesAuditPacketForm`, `AuditPacketOutputCarriesRequestForm`, and `ConflictingDeploymentIdAndSingleUseAllocationSlots`.
//!     - Cross-slot alignment and inheritance variants: `MissingRequiredInputSlot { operation: SeedHostOperationKind, slot: SeedHostInputSlot }`, `UnexpectedInputSlotForOperation { operation: SeedHostOperationKind, slot: SeedHostInputSlot }`, `ObjectRoleMismatch { expected_role: SeedHostObjectRole, actual_role: SeedHostObjectRole }`, `CommitmentSchemeMismatch { expected_scheme_id: CommitmentSchemeId, actual_scheme_id: CommitmentSchemeId }`, `MerkleCodecMismatch { expected_codec: MerkleCodecKind, actual_codec: MerkleCodecKind }`, `SwarmCodecMismatch { expected_codec: SwarmCodecKind, actual_codec: SwarmCodecKind }`, `LocatorScopeMismatch { expected_scope: SwarmLocatorScope, actual_scope: SwarmLocatorScope }`, `InvalidOutputFormInheritance`, and `ProvisionalFlagFinalityMismatch { operation: SeedHostOperationKind, effective_finality: Option<SeedHostFinalityMode>, provisional_on_return: bool }`.
//!     - Ticket, deduplication, and bound variants: `SecretSingleUseTicketForbidden`, `UnsupportedSingleUseTicketMaterial { material_kind: PublicSingleUseMaterialKind }`, `UnsupportedSingleUseCommitMode { mode: SingleUseCommitMode }`, `ZeroDeduplicationIdentity`, `MissingOutboardAndVerifiedSlices`, `VerifiedSliceCountExceedsMaximum { actual_count: usize, max_count: usize }`, `LocatorCountExceedsMaximum { actual_count: usize, max_count: usize }`, `EvictedRootCountExceedsMaximum { actual_count: usize, max_count: usize }`, and `ArchiveRecordCountExceedsMaximum { actual_count: usize, max_count: usize }`.
//!     - Record, settlement, and archive invariants: `CiphertextGeometryTotalBytesMismatch { geometry_total_bytes: u128, merkle_total_bytes: u64 }`, `AuditStatusInconsistentWithCustodyState { custody_state: SeedHostCustodyState, has_audit_status: bool }`, `TotalHeldBytesMismatch { obligated_bytes: u64, voluntary_bytes: u64, declared_total_bytes: u64 }`, `InvalidSettlementOperation { operation: SeedHostOperationKind }`, `FinalizedHoldingRemainsProvisional`, and `HiddenHoldingInArchiveSnapshot { custody_state: SeedHostCustodyState }`.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` and `build_<type>` builders for every owned parameter, quota, authority-scope, plan-parameter, form, declaration, ticket, holding-record, capacity-snapshot, deduplication-identity, operation-request, input, invocation-envelope, move-recovery, and output type (taking handed `&'a StageIdempotencyKey` and `&'a SecretWrapper` borrows as leading parameters ahead of `overrides`).
//!
//! Branches (`name` and `std::fmt::Display` on `SeedHostDomain`, `SeedHostIdentifier`, `SeedHostHoldingKind`, `VoluntaryHoldingPolicy`, `ObjectSeedingDirective`, `SeedHostQuotaMode`, `SeedHostEvictionPolicy`, `SeedHostObjectRole`, `SeedHostCustodyState`, `SeedHostCustodyAuditStatus`, `SeedHostOperationKind`, `SeedHostFinalityMode`, `SeedHostCrashRepetitionBehavior`, `SeedHostInnerFamilyKind`, `SeedHostInputSlot`, and `SeedHostOutputSlot`):
//! - `BRANCH-IDENTIFIER-CANONICAL-NAME`: Condition: any closed variant of an owned identifier enum is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"owned"` and `"rqbit"` on `SeedHostIdentifier`, `"obligated"` and `"voluntary"` on `SeedHostHoldingKind`, and each declared spelling across all remaining closed sets), and `Display::fmt` writes `self.name()` for diagnostic rendering alone.
//!   Dependency: `std::fmt::Formatter::write_str` (on `Display`).
//!   Outcome: returns the variant's distinct `&'static str` spelling from `name`, or `std::fmt::Result` from `Display::fmt`.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on `SeedHostDomain`, `SeedHostIdentifier`, `SeedHostHoldingKind`, `VoluntaryHoldingPolicy`, `ObjectSeedingDirective`, `SeedHostQuotaMode`, `SeedHostEvictionPolicy`, `SeedHostObjectRole`, `SeedHostCustodyState`, `SeedHostCustodyAuditStatus`, `SeedHostOperationKind`, `SeedHostFinalityMode`, `SeedHostCrashRepetitionBehavior`, `SeedHostInnerFamilyKind`, `SeedHostInputSlot`, and `SeedHostOutputSlot`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one of the canonical spellings in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` selects the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no canonical spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed under the target identifier's `SeedHostDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(SeedHostDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` on `SeedHostDomain`, `SeedHostIdentifier`, `SeedHostHoldingKind`, `VoluntaryHoldingPolicy`, `ObjectSeedingDirective`, `SeedHostQuotaMode`, `SeedHostEvictionPolicy`, `SeedHostObjectRole`, `SeedHostCustodyState`, `SeedHostCustodyAuditStatus`, `SeedHostOperationKind`, `SeedHostFinalityMode`, `SeedHostCrashRepetitionBehavior`, `SeedHostInnerFamilyKind`, `SeedHostInputSlot`, and `SeedHostOutputSlot`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL` so zero-initialized bytes never alias a valid closed variant).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code guard fails closed under the target identifier's `SeedHostDomain`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(SeedHostDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`SeedHostIdentifier::is_delegated`, `SeedHostHoldingKind::admits_eviction`, `SeedHostHoldingKind::merge_retention`, `VoluntaryHoldingPolicy::retains_voluntary_after_use`, `SeedHostCustodyState::is_visible_in_archive`, `SeedHostOperationKind::is_irreversible`, and `SeedHostOperationKind::is_saga_settlement_step`):
//! - `BRANCH-MEMBER-DELEGATION-CLASSIFICATION`: Condition: `SeedHostIdentifier::is_delegated(self)` inspects `Owned` or `Rqbit`.
//!   Decision: exhaustive `match` classifies `Owned` as local daemon custody (`false`) and `Rqbit` as delegated external custody requiring Option C1 streaming Merkle challenges (`true`).
//!   Dependency: none.
//!   Outcome: returns `false` on `Owned` and `true` on `Rqbit`.
//! - `BRANCH-HOLDING-KIND-EVICTION-AND-RETENTION`: Condition: `SeedHostHoldingKind` is evaluated via `admits_eviction(self)` or `merge_retention(self, incoming)`, or `VoluntaryHoldingPolicy` is evaluated via `retains_voluntary_after_use(self)`.
//!   Decision: exhaustive `match` marks `Obligated` non-evictable (`false`) and `Voluntary` evictable (`true`), merges `(self, incoming)` to `Obligated` whenever either operand is `Obligated` and `Voluntary` only when both are `Voluntary`, and classifies `OwnClosure` and `EverythingFetched` as `true` and `NothingBeyondObligation` as `false`.
//!   Dependency: none.
//!   Outcome: returns the boolean predicate or merged `SeedHostHoldingKind`.
//! - `BRANCH-CUSTODY-STATE-AND-OPERATION-CLASSIFICATION`: Condition: `SeedHostCustodyState::is_visible_in_archive(self)` or `SeedHostOperationKind` (`is_irreversible(self)`, `is_saga_settlement_step(self)`) is evaluated.
//!   Decision: exhaustive matches mark `VerifiedSeeding` and `VerifiedPaused` visible (`true`) while hiding `Provisional` and `ResumingTransfer` (`false`), classify `PinCustody`, `FinalizeCustody`, `CompensateCustody`, `UpdateHoldingPolicy`, and `EvictVoluntary` as irreversible (`true`) and `ChallengeCustody` and `InspectArchive` as non-irreversible (`false`), and classify `FinalizeCustody` and `CompensateCustody` as saga settlement steps (`true`).
//!   Dependency: none.
//!   Outcome: returns the boolean classification.
//!
//! Branches (`SeedHostObjectRole::to_merkle_object_role` and `SeedHostObjectRole::try_from_merkle_object_role`):
//! - `BRANCH-OBJECT-ROLE-TO-MERKLE`: Condition: `SeedHostObjectRole::to_merkle_object_role(self)` inspects `Ciphertext` or `Sidecar`.
//!   Decision: exhaustive `match` maps `Ciphertext` to `MerkleObjectRole::Ciphertext` and `Sidecar` to `MerkleObjectRole::Sidecar`.
//!   Dependency: none.
//!   Outcome: returns `MerkleObjectRole` from [`protocol_products::merkle_commitment`].
//! - `BRANCH-OBJECT-ROLE-ADMIT-CIPHERTEXT-OR-SIDECAR`: Condition: `role` is `MerkleObjectRole::Ciphertext` or `MerkleObjectRole::Sidecar`.
//!   Decision: exhaustive `match` admits ciphertext and header-sidecar Merkle object roles into `SeedHostObjectRole`.
//!   Dependency: none.
//!   Outcome: returns `Ok(SeedHostObjectRole::Ciphertext)` or `Ok(SeedHostObjectRole::Sidecar)`.
//! - `BRANCH-OBJECT-ROLE-REFUSE-PLAINTEXT-OR-CLAIM-SET`: Condition: `role` is `MerkleObjectRole::Plaintext` or `MerkleObjectRole::ClaimSet`.
//!   Decision: exhaustive `match` refuses plaintext and claim-set Merkle object roles so neither plaintext nor claim-set artifacts can enter the ciphertext store.
//!   Dependency: none.
//!   Outcome: returns `Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole { role })`.
//!
//! Branches (`SeedHostCapacityQuota::try_new`, `mode`, `max_bytes`, `fits_within`, and `admits_additional_bytes`):
//! - `BRANCH-QUOTA-UNBOUNDED-WITH-LIMIT-REFUSED`: Condition: `params.mode == SeedHostQuotaMode::Unbounded` and `params.max_bytes` is `Some(unexpected_max_bytes)`.
//!   Decision: rejects contradictory byte limit attached to `Unbounded` quota mode.
//!   Dependency: none.
//!   Outcome: returns `Err(SeedHostDeclarationError::UnboundedQuotaCarriesByteLimit { unexpected_max_bytes })`.
//! - `BRANCH-QUOTA-BOUNDED-MISSING-OR-ZERO-REFUSED`: Condition: `params.mode == SeedHostQuotaMode::BoundedBytes` and `params.max_bytes` is `None` or `Some(limit)` with `limit < MIN_BOUNDED_QUOTA_BYTES` (`1`).
//!   Decision: rejects absent or zero byte ceiling under `BoundedBytes`.
//!   Dependency: none.
//!   Outcome: returns `Err(SeedHostDeclarationError::BoundedQuotaMissingOrZeroByteLimit)`.
//! - `BRANCH-QUOTA-TRY-NEW-VALID`: Condition: `params.mode == SeedHostQuotaMode::Unbounded` with `params.max_bytes.is_none()`, or `params.mode == SeedHostQuotaMode::BoundedBytes` with `params.max_bytes == Some(limit)` and `limit >= MIN_BOUNDED_QUOTA_BYTES`.
//!   Decision: admits the quota descriptor and exposes `mode(self)` and `max_bytes(self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(SeedHostCapacityQuota)`.
//! - `BRANCH-QUOTA-FITS-WITHIN`: Condition: `self.fits_within(ceiling)` compares a requested quota against a holder-scope ceiling.
//!   Decision: admits any quota when `ceiling` is `Unbounded`, refuses `Unbounded` when `ceiling` is `BoundedBytes`, and compares `requested_bytes <= ceiling_bytes` when both are `BoundedBytes`.
//!   Dependency: none.
//!   Outcome: returns `bool`.
//! - `BRANCH-QUOTA-ADDITION-OVERFLOW`: Condition: `params.current_total_bytes.checked_add(params.additional_bytes)` returns `None`.
//!   Decision: refuses `u64` byte-accounting wrap-around via checked addition.
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Err(SeedHostDeclarationError::CapacityByteArithmeticOverflow { current_total_bytes: params.current_total_bytes, additional_bytes: params.additional_bytes })`.
//! - `BRANCH-QUOTA-ADDITION-EVALUATED`: Condition: `params.current_total_bytes.checked_add(params.additional_bytes)` returns `Some(projected_total)`.
//!   Decision: admits any `projected_total` under `Unbounded` and evaluates `projected_total <= limit` under `BoundedBytes(limit)`.
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Ok(bool)`.
//!
//! Branches (`SeedHostAuthorityScope::try_new`, accessors, `admits_subscope`, and `admits_plan_params`):
//! - `BRANCH-SCOPE-EMPTY-REQUIRED-SET-REFUSED`: Condition: `params.admitted_operations.is_empty()`, `params.admitted_object_roles.is_empty()`, or `params.admitted_commitment_schemes.is_empty()`.
//!   Decision: rejects vacuous holder scope carrying zero admitted operations, zero object roles, or zero commitment schemes.
//!   Dependency: none.
//!   Outcome: returns `Err(EmptyAdmittedOperations)`, `Err(EmptyAdmittedObjectRoles)`, or `Err(EmptyAdmittedCommitmentSchemes)`.
//! - `BRANCH-SCOPE-HOLDING-AUTHORITY-REFUSED`: Condition: required sets are non-empty, and either `params.admitted_operations` contains `PinCustody`, `UpdateHoldingPolicy`, or `EvictVoluntary` with `params.admitted_holding_kinds.is_empty()`, or `params.admitted_operations` contains `EvictVoluntary` without `SeedHostHoldingKind::Voluntary` in `params.admitted_holding_kinds`.
//!   Decision: enforces non-empty holding-kind authority on custody mutations and mandatory `Voluntary` authority on voluntary eviction because `Obligated` holdings are non-evictable.
//!   Dependency: none.
//!   Outcome: returns `Err(CustodyMutationRequiresAdmittedHoldingKind)` or `Err(VoluntaryEvictionRequiresVoluntaryHoldingAuthority)`.
//! - `BRANCH-SCOPE-TRY-NEW-VALID-AND-CONTAINMENT`: Condition: all required sets and holding-kind rules hold, and the resulting `SeedHostAuthorityScope` is inspected or checked via `admits_subscope(&self, requested)` or `admits_plan_params(&self, plan_params)`.
//!   Decision: stores private scope fields and verifies subset containment across operations, object roles, holding kinds, commitment schemes, and `SeedHostCapacityQuota::fits_within`.
//!   Dependency: `SeedHostCapacityQuota::fits_within`.
//!   Outcome: returns `Ok(SeedHostAuthorityScope)` from `try_new`, or `bool` from `admits_subscope` and `admits_plan_params`.
//!
//! Branches (`SeedHostPlanParams::try_new` and accessors):
//! - `BRANCH-PLAN-PARAMS-ROLE-REFUSED`: Condition: `params.operation` is `PinCustody`, `FinalizeCustody`, `CompensateCustody`, `UpdateHoldingPolicy`, or `ChallengeCustody` and `params.object_role.is_none()`.
//!   Decision: refuses single-object stage parameters lacking an explicit `SeedHostObjectRole`.
//!   Dependency: none.
//!   Outcome: returns `Err(SeedHostDeclarationError::MissingObjectRoleForOperation { operation: params.operation })`.
//! - `BRANCH-PLAN-PARAMS-HOLDING-KIND-REFUSED`: Condition: `object_role` is valid, and `params.holding_kind` is `None` on `PinCustody`, `UpdateHoldingPolicy`, or `EvictVoluntary`, `Some(SeedHostHoldingKind::Obligated)` on `EvictVoluntary`, or `Some(_)` on `FinalizeCustody`, `CompensateCustody`, or `ChallengeCustody`.
//!   Decision: refuses missing holding reasons on custody mutations, forbids `Obligated` eviction at plan construction, and rejects unexpected holding kinds on settlement or challenge stages.
//!   Dependency: none.
//!   Outcome: returns `Err(MissingHoldingKindForOperation { operation })`, `Err(ObligatedHoldingEvictionForbidden)`, or `Err(UnexpectedHoldingKindForOperation { operation })`.
//! - `BRANCH-PLAN-PARAMS-FINALITY-OR-REPETITION-REFUSED`: Condition: role and holding-kind checks pass, and `params.requested_finality` is `None` when `operation.is_irreversible()`, not `Some(Resumable)` when `operation.is_saga_settlement_step()`, or `Some(_)` when `!operation.is_irreversible()`, or `params.admits_crash_repetition` is `true` when `!operation.is_irreversible()`.
//!   Decision: enforces finality presence on irreversible operations, `Resumable` finality on saga settlement steps, and zero finality or crash-repetition flags on read-only operations.
//!   Dependency: `SeedHostOperationKind::is_irreversible`, `SeedHostOperationKind::is_saga_settlement_step`.
//!   Outcome: returns `Err(MissingFinalityForIrreversibleOperation { operation })`, `Err(SagaSettlementRequiresResumableFinality { operation })`, `Err(UnexpectedFinalityForReadOnlyOperation { operation })`, or `Err(UnexpectedCrashRepetitionForReadOnlyOperation { operation })`.
//! - `BRANCH-PLAN-PARAMS-TRY-NEW-VALID`: Condition: all operation, role, holding-kind, finality, and crash-repetition checks hold.
//!   Decision: admits the stage plan parameters into private fields and exposes copy getters.
//!   Dependency: `SeedHostOperationKind::is_irreversible`, `SeedHostOperationKind::is_saga_settlement_step`.
//!   Outcome: returns `Ok(SeedHostPlanParams)`.
//!
//! Branches (`SeedHostInputForm::try_new`, accessors, and `SeedHostInputForm::compute_output_form`):
//! - `BRANCH-INPUT-FORM-FORBIDDEN-MERKLE-ROLE-OR-AUDIT-SLOT`: Condition: `target_root_form`, `outboard_form`, or `verified_slice_form` carries a `Plaintext` or `ClaimSet` `MerkleObjectRole`, or `challenge_request_form` carries an `AuditPacket` `MerkleCustodyChallengeForm`.
//!   Decision: rejects plaintext or claim-set Merkle forms via `SeedHostObjectRole::try_from_merkle_object_role` and rejects response `AuditPacket` descriptors in the challenge-request input slot.
//!   Dependency: `SeedHostObjectRole::try_from_merkle_object_role`, `MerkleRootForm::role`, `MerkleOutboardForm::role`, `MerkleVerifiedSliceForm::role`, `MerkleCustodyChallengeForm::is_audit_packet` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(ForbiddenMerkleObjectRole { role })` or `Err(ChallengeRequestSlotCarriesAuditPacketForm)`.
//! - `BRANCH-INPUT-FORM-INVALID-TICKET-OR-DUPLICATE-DEPLOYMENT`: Condition: Merkle and challenge-request slot checks pass, and `single_use_ticket_form` carries `SingleUsePayloadKind::Secret`, carries a public material kind other than `DeploymentId` or `PresenceConfirmationNonce`, or carries `DeploymentId` alongside `deployment_id_form.is_some()`.
//!   Decision: rejects secret-backed or unsupported single-use ticket descriptors and refuses simultaneous multi-use `DeploymentId` and single-use `DeploymentId` allocation slots.
//!   Dependency: `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::public_material_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SecretSingleUseTicketForbidden)`, `Err(UnsupportedSingleUseTicketMaterial { material_kind })`, or `Err(ConflictingDeploymentIdAndSingleUseAllocationSlots)`.
//! - `BRANCH-INPUT-FORM-TRY-NEW-VALID`: Condition: all populated slot descriptors satisfy Merkle object-role, challenge-request, and public single-use ticket rules.
//!   Decision: constructs `SeedHostInputForm` and exposes slot getters.
//!   Dependency: `SeedHostObjectRole::try_from_merkle_object_role`.
//!   Outcome: returns `Ok(SeedHostInputForm)`.
//! - `BRANCH-COMPUTE-OUTPUT-FORM-SLOT-PRESENCE-REFUSED`: Condition: `self.compute_output_form(plan_params)` finds a missing required slot (`TargetRoot` on single-object operations; `PieceGeometry` on `Ciphertext` `PinCustody`; deployment identity plus `ParameterSetDigest` on `Sidecar` `PinCustody`; `Outboard` or `VerifiedSlice` on `PinCustody`; `ChallengeRequest` on `ChallengeCustody`) or an unexpected populated slot for `plan_params.operation()`.
//!   Decision: checks operation-specific slot cardinality strictly from `SeedHostInputForm` and `SeedHostPlanParams` without runtime payload values.
//!   Dependency: none.
//!   Outcome: returns `Err(MissingRequiredInputSlot { operation, slot })` or `Err(UnexpectedInputSlotForOperation { operation, slot })`.
//! - `BRANCH-COMPUTE-OUTPUT-FORM-DESCRIPTOR-MISMATCH`: Condition: slot presence matches `plan_params.operation()`, and any populated slot disagrees with `plan_params` or sibling slots on `SeedHostObjectRole`, `CommitmentSchemeId`, `MerkleCodecKind`, `SwarmCodecKind`, or expected `SwarmLocatorScope`.
//!   Decision: compares every present descriptor's role, commitment scheme, codec kind, and deployment/sidecar locator scope against `plan_params` and sibling slots.
//!   Dependency: `SeedHostObjectRole::try_from_merkle_object_role`, `SwarmLocatorForm::scope`, `SwarmLocatorForm::scheme_id`, `SwarmLocatorForm::codec_kind` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(ObjectRoleMismatch { .. })`, `Err(CommitmentSchemeMismatch { .. })`, `Err(MerkleCodecMismatch { .. })`, `Err(SwarmCodecMismatch { .. })`, or `Err(LocatorScopeMismatch { .. })`.
//! - `BRANCH-COMPUTE-OUTPUT-FORM-VALID`: Condition: all per-operation slot presence and cross-slot descriptor alignments hold.
//!   Decision: derives `SeedHostOutputForm` with `provisional_on_return` true solely when `operation` is `PinCustody`, `UpdateHoldingPolicy`, or `EvictVoluntary` under `Some(SeedHostFinalityMode::Compensable)`, and records each populated `SeedHostOutputSlot`'s provenance `SeedHostInputSlot` in `inherited_slots`.
//!   Dependency: `SeedHostOutputForm::try_new`.
//!   Outcome: returns `Ok(SeedHostOutputForm)`.
//!
//! Branches (`SeedHostOutputForm::try_new`, `SeedHostFinalityDeclaration::try_new`, and `SeedHostDeclaration::try_new`):
//! - `BRANCH-OUTPUT-FORM-TRY-NEW`: Condition: `SeedHostOutputForm::try_new(params)` evaluates `emitted_audit_packet_form`, `provisional_on_return`, and `inherited_slots`.
//!   Decision: refuses non-`AuditPacket` descriptors in `emitted_audit_packet_form`, refuses `provisional_on_return` disagreeing with `(operation, effective_finality)`, and refuses duplicate or unpopulated `output_slot` entries in `inherited_slots`, admitting coherent output descriptors.
//!   Dependency: `MerkleCustodyChallengeForm::is_audit_packet` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(SeedHostOutputForm)` or `Err(AuditPacketOutputCarriesRequestForm | ProvisionalFlagFinalityMismatch { .. } | InvalidOutputFormInheritance)`.
//! - `BRANCH-FINALITY-DECLARATION-TRY-NEW`: Condition: `SeedHostFinalityDeclaration::try_new(params)` evaluates `admitted_custody_finality_modes`, `can_refuse_after_admission`, and `can_refuse_after_own_effect`.
//!   Decision: refuses empty `admitted_custody_finality_modes`, refuses `can_refuse_after_own_effect && !can_refuse_after_admission`, and refuses `can_refuse_after_own_effect` when `Compensable` is absent from `admitted_custody_finality_modes`, admitting consistent finality declarations.
//!   Dependency: none.
//!   Outcome: returns `Ok(SeedHostFinalityDeclaration)` or `Err(EmptyAdmittedFinalityModes | RefusalAfterOwnEffectRequiresPostAdmissionRefusalFlag | RefusalAfterOwnEffectRequiresCompensableFinality)`.
//! - `BRANCH-DECLARATION-TRY-NEW`: Condition: `SeedHostDeclaration::try_new(params)` evaluates `member_id`, `authority_scope`, accepted codec/locator/geometry sets, `admitted_single_use_ticket_forms`, and `requires_delegated_custody_challenge`.
//!   Decision: refuses empty Merkle/swarm codec or locator-kind sets, refuses empty `accepted_piece_geometry_forms` when `authority_scope` admits `Ciphertext` `PinCustody`, refuses secret-backed or unsupported forms in `admitted_single_use_ticket_forms`, and refuses `member_id.is_delegated() && !requires_delegated_custody_challenge`.
//!   Dependency: `SeedHostIdentifier::is_delegated`, `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::public_material_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SeedHostDeclaration)` or the matching `Err(SeedHostDeclarationError)`.
//!
//! Branches (`SeedHostSingleUseTicket::try_new`, `single_use_form_descriptor`, `keyed_digest`, `commit_for_custody_or_emission`, `Debug`/`Display`, test-configuration equality, and move-recovery errors):
//! - `BRANCH-TICKET-TRY-NEW-REFUSED-WRAPPER`: Condition: `params.payload` is `SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper)` whose `wrapper.form_descriptor()` carries `SingleUsePayloadKind::Secret` or a public material kind other than `PublicSingleUseMaterialKind::PresenceConfirmationNonce`.
//!   Decision: refuses secret-backed or unsupported single-use wrappers without consuming `wrapper`, preserving `Some(wrapper)` inside `SeedHostSingleUseTicketError`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::public_material_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SeedHostSingleUseTicketError)` carrying `SecretSingleUseTicketForbidden` or `UnsupportedSingleUseTicketMaterial { material_kind }` and the unconsumed `SingleUseWrapper`.
//! - `BRANCH-TICKET-TRY-NEW-VALID`: Condition: `params.payload` is `DeploymentAllocation(single_use_deployment_id)` or `PresenceConfirmation(wrapper)` with `PublicSingleUseMaterialKind::PresenceConfirmationNonce`.
//!   Decision: wraps the move-only public single-use token inside `SeedHostSingleUseTicket`, rendering form-descriptor metadata alone in `Debug`/`Display` and delegating `#[cfg(any(test, feature = "test-support"))]` equality to `SingleUseDeploymentId` and `SingleUseWrapper`.
//!   Dependency: `SingleUseDeploymentId::single_use_form_descriptor` from [`protocol_products::deployment_identity`], `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SeedHostSingleUseTicket)`.
//! - `BRANCH-TICKET-KEYED-DIGEST`: Condition: `self.keyed_digest(params)` fingerprints a borrowed `SeedHostSingleUseTicket` over `SeedHostTicketDigestParams`.
//!   Decision: delegates `DeploymentAllocation` to `SingleUseDeploymentId::keyed_digest` (over `ProductKeyedDigestParams`) and `PresenceConfirmation` to `SingleUseWrapper::keyed_digest` (over `KeyedDigestParams` with `SEED_HOST_TICKET_DIGEST_CUSTOMIZATION`), propagating any bound refusal unchanged.
//!   Dependency: `SingleUseDeploymentId::keyed_digest` from [`protocol_products::deployment_identity`], `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`], `KeyedDigestParams` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(SeedHostDeclarationError::DeploymentIdentity(_) | SeedHostDeclarationError::SingleUseWrapper(_))`.
//! - `BRANCH-TICKET-COMMIT-REFUSED-MODE`: Condition: `params.mode == SingleUseCommitMode::HolderAssistedGrantEmission`.
//!   Decision: refuses holder-assisted grant commit mode on seed-host stage tickets prior to consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(SeedHostTicketCommitError)` carrying `UnsupportedSingleUseCommitMode { mode: params.mode }` and the unconsumed `SeedHostSingleUseTicket`.
//! - `BRANCH-TICKET-COMMIT-SUCCESS`: Condition: `params.mode` is `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`.
//!   Decision: consumes `DeploymentAllocation` via `SingleUseDeploymentId::commit` (yielding `emitted_deployment_id: Some(deployment_id)`) or `PresenceConfirmation` via `SingleUseWrapper::commit` (yielding `emitted_deployment_id: None`), recovering `SeedHostSingleUseTicket` inside `SeedHostTicketCommitError` if inner commit refuses.
//!   Dependency: `SingleUseDeploymentId::commit` from [`protocol_products::deployment_identity`], `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SeedHostCommittedTicket)` or `Err(SeedHostTicketCommitError)`.
//! - `BRANCH-MOVE-RECOVERY-ERROR-EXTRACTION`: Condition: `SeedHostMoveRecoveryError`, `SeedHostSingleUseTicketError`, or `SeedHostTicketCommitError` is inspected via `reason`, `std::error::Error::source`, `Debug`/`Display`, or consumed via `into_unconsumed_ticket`, `into_parts`, `into_unconsumed_wrapper`, or `into_unconsumed`.
//!   Decision: formats form-descriptor-only diagnostics without payload bytes, delegates `Error::source` to `Some(&self.reason)`, and returns the unconsumed move-only ticket or wrapper by value.
//!   Dependency: `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `&SeedHostDeclarationError`, `Some(&dyn std::error::Error)`, `std::fmt::Result`, or the recovered move-only single-use value.
//!
//! Branches (`SeedHostHoldingRecord::try_new`, `SeedHostCapacitySnapshot::try_new`, and `SeedHostDeduplicationIdentity::try_new`):
//! - `BRANCH-HOLDING-RECORD-VALIDATION-REFUSED`: Condition: `SeedHostHoldingRecord::try_new(params)` encounters a `Plaintext`/`ClaimSet` or mismatched `object_root` role, `parameter_set_digest` on `Ciphertext`, `piece_geometry` on `Sidecar`, `locators.len() > MAX_OBJECT_SWARM_LOCATORS`, mismatched locator scheme or scope, `PieceGeometry` decode failure or `total_bytes != u128::from(total_byte_length)`, or `audit_status.is_some() != custody_state.is_visible_in_archive()`.
//!   Decision: validates object role, `PieceGeometryProduct::decode_receipt` byte parity, bounded locator count and descriptor alignment, and verified-versus-hidden `audit_status` consistency.
//!   Dependency: `SeedHostObjectRole::try_from_merkle_object_role`, `SeedHostCustodyState::is_visible_in_archive`, `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`], `SwarmLocatorProduct::form` from [`protocol_products::swarm_locators`].
//!   Outcome: returns the matching `Err(SeedHostDeclarationError)`.
//! - `BRANCH-HOLDING-RECORD-TRY-NEW-VALID`: Condition: all object-role, Merkle-root, geometry-extent, locator, and `audit_status`/`custody_state` invariants hold.
//!   Decision: stores private holding-record fields and exposes borrow/copy accessors.
//!   Dependency: `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Ok(SeedHostHoldingRecord)`.
//! - `BRANCH-CAPACITY-SNAPSHOT-TRY-NEW`: Condition: `SeedHostCapacitySnapshot::try_new(params)` evaluates `params.obligated_bytes.checked_add(params.voluntary_bytes)` against `params.total_held_bytes`.
//!   Decision: refuses checked-addition overflow with `CapacityByteArithmeticOverflow` and byte-sum disagreement with `TotalHeldBytesMismatch`, admitting exact capacity snapshots.
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Ok(SeedHostCapacitySnapshot)` or `Err(CapacityByteArithmeticOverflow { .. } | TotalHeldBytesMismatch { .. })`.
//! - `BRANCH-DEDUPLICATION-IDENTITY-TRY-NEW`: Condition: `SeedHostDeduplicationIdentity::try_new(params)` evaluates `params.bytes`.
//!   Decision: refuses `[0_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]` and admits non-zero `64`-byte deduplication digests exposing `as_bytes(&self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(SeedHostDeduplicationIdentity)` or `Err(SeedHostDeclarationError::ZeroDeduplicationIdentity)`.
//!
//! Branches (`SeedHostPinCustodyRequest::try_new`, `SeedHostSettlementRequest::try_new`, `SeedHostUpdatePolicyRequest::try_new`, `SeedHostEvictVoluntaryRequest::try_new`, `SeedHostChallengeCustodyRequest::try_new`, and `SeedHostInspectArchiveRequest::try_new`):
//! - `BRANCH-PIN-OR-UPDATE-REQUEST-REFUSED-WITH-TICKET-RECOVERY@v2`: Condition: `SeedHostPinCustodyRequest::try_new(params)` or `SeedHostUpdatePolicyRequest::try_new(params)` encounters a forbidden or mismatched Merkle role, missing required `PieceGeometryProduct` or `ParameterSetDigest`, unexpected `PieceGeometryProduct` or `ParameterSetDigest`, `outboard.is_none() && verified_slices.is_empty()` on `PinCustody`, `verified_slices.len() > MAX_PIN_VERIFIED_SLICES`, a `MerkleVerifiedSliceProduct::decode_receipt` refusal (including `V1`/`V2` version, proof geometry, or boundary-leaf witness byte-length mismatch), `locators.len() > MAX_OBJECT_SWARM_LOCATORS`, simultaneous `deployment_id` and `DeploymentId` single-use ticket, or scheme/scope mismatch.
//!   Decision: rejects the malformed custody-mutation request prior to any effect while moving `params.single_use_ticket` intact into `SeedHostMoveRecoveryError`.
//!   Dependency: `SeedHostObjectRole::try_from_merkle_object_role`, `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`], `MerkleOutboardProduct::decode_receipt` and `MerkleVerifiedSliceProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(SeedHostMoveRecoveryError)` carrying the typed `SeedHostDeclarationError` reason and unconsumed `Option<SeedHostSingleUseTicket>`.
//! - `BRANCH-EVICT-REQUEST-REFUSED-OR-ADMITTED`: Condition: `SeedHostEvictVoluntaryRequest::try_new(params)` evaluates `params.target_root` and `params.single_use_ticket`.
//!   Decision: refuses `Plaintext` or `ClaimSet` forms in `target_root` (preserving `params.single_use_ticket` inside `SeedHostMoveRecoveryError`) and admits `None` or `Ciphertext`/`Sidecar` `target_root` into `SeedHostEvictVoluntaryRequest`.
//!   Dependency: `SeedHostObjectRole::try_from_merkle_object_role`.
//!   Outcome: returns `Ok(SeedHostEvictVoluntaryRequest)` or `Err(SeedHostMoveRecoveryError)`.
//! - `BRANCH-SETTLEMENT-CHALLENGE-AND-ARCHIVE-REQUESTS`: Condition: `SeedHostSettlementRequest::try_new`, `SeedHostChallengeCustodyRequest::try_new`, or `SeedHostInspectArchiveRequest::try_new` validates its parameters.
//!   Decision: refuses non-settlement operations on `SeedHostSettlementRequest` (`InvalidSettlementOperation`), refuses `Plaintext`/`ClaimSet` or mismatched Merkle roles across all three requests, refuses `locators.len() > MAX_OBJECT_SWARM_LOCATORS`, `AuditPacket` forms (`ChallengeRequestSlotCarriesAuditPacketForm`), or scheme/scope mismatches on `SeedHostChallengeCustodyRequest`, and admits valid requests.
//!   Dependency: `SeedHostOperationKind::is_saga_settlement_step`, `SeedHostObjectRole::try_from_merkle_object_role`, `MerkleCustodyChallengeForm::is_audit_packet` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(request)` or the matching `Err(SeedHostDeclarationError)`.
//! - `BRANCH-PIN-AND-UPDATE-REQUESTS-VALID@v2`: Condition: all object-role, slot, slice-count, `MerkleVerifiedSliceProduct::decode_receipt` (including boundary-leaf witness prefix and suffix invariants), locator-count, geometry-extent, and scheme/scope checks hold on `SeedHostPinCustodyRequest::try_new` or `SeedHostUpdatePolicyRequest::try_new`.
//!   Decision: constructs the move-only request holding any `SeedHostSingleUseTicket` in private custody.
//!   Dependency: `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`], `MerkleOutboardProduct::decode_receipt` and `MerkleVerifiedSliceProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(SeedHostPinCustodyRequest)` or `Ok(SeedHostUpdatePolicyRequest)`.
//!
//! Branches (`SeedHostInput::try_new`, `operation_kind`, `input_form`, `into_single_use_ticket`, `compute_input_fingerprint`, `derive_deduplication_identity`, test-configuration equality, and `SeedHostInvocationEnvelope`):
//! - `BRANCH-INPUT-CONSTRUCTION-PROJECTION-AND-RECOVERY`: Condition: `SeedHostInput::try_new(params)` wraps a `SeedHostOperationPayload`, or `SeedHostInput` / `SeedHostInvocationEnvelope` is queried via `operation_kind`, `input_form`, `is_resume_by_key`, or `into_single_use_ticket`.
//!   Decision: derives `SeedHostInputForm` strictly from product wrapper form descriptors without reading payload bytes (returning `Err(SeedHostMoveRecoveryError)` preserving any ticket if `SeedHostInputForm::try_new` fails), reports `is_resume_by_key == true` and `None` ticket on `ResumeByKey`, and extracts any `SeedHostSingleUseTicket` by move on `Fresh`.
//!   Dependency: `SeedHostInputForm::try_new`.
//!   Outcome: returns `Ok(SeedHostInput)` or `Err(SeedHostMoveRecoveryError)`, `SeedHostOperationKind`, `SeedHostInputForm`, `bool`, or `Option<SeedHostSingleUseTicket>`.
//! - `BRANCH-INPUT-FINGERPRINT-REFUSAL`: Condition: `self.compute_input_fingerprint(params)` encounters a receipt-decode refusal on a carried `protocol-products` wrapper, a `SeedHostSingleUseTicket::keyed_digest` refusal, or an `InputFingerprint::from_components` key or bound refusal.
//!   Decision: halts fingerprint derivation and propagates the upstream wrapper or product refusal unchanged inside `SeedHostDeclarationError` without exposing raw secret bytes.
//!   Dependency: `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`], `MerkleRootProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt` from [`protocol_products::merkle_commitment`], `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `SeedHostSingleUseTicket::keyed_digest`, `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(SeedHostDeclarationError)`.
//! - `BRANCH-INPUT-FINGERPRINT-SUCCESS@v2`: Condition: all carried product wrappers decode cleanly, `params.digest_key` lies within `1..=MAX_DIGEST_KEY_BYTE_LENGTH`, and any `SeedHostSingleUseTicket::keyed_digest` succeeds.
//!   Decision: frames stage-key metadata and receipt-decoded scalar, root, geometry, locator, and challenge fields, reduces each non-empty `<= MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` chunk of `outboard_bytes`, `proof_bytes`, `slice_bytes`, `leading_leaf_prefix_bytes`, and `trailing_leaf_suffix_bytes` via `InputFingerprint::from_components` under `SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION` into `64`-byte chunk digests inside the bounded public transcript, collects `0` or `1` ticket `KeyedDigest`, and computes the composite `InputFingerprint` under `SEED_HOST_FINGERPRINT_CUSTOMIZATION`.
//!   Dependency: `SeedHostSingleUseTicket::keyed_digest`, `InputFingerprint::from_components`, `CompositeInputFingerprintParams` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)`.
//! - `BRANCH-INPUT-DEDUPLICATION-IDENTITY`: Condition: `self.derive_deduplication_identity(params)` derives the pre-effect external deduplication identity from `params.stage_key`.
//!   Decision: invokes `params.stage_key.derive_child` with `IdempotencyScopeKind::InnerFamilyCall`, `SEED_HOST_DEDUP_CUSTOMIZATION`, and `params.stage_key.issued_at_unix_millis()`, then wraps the derived non-zero `64`-byte `stage_identity_digest` via `SeedHostDeduplicationIdentity::try_new`.
//!   Dependency: `StageIdempotencyKey::derive_child`, `StageIdempotencyKey::stage_identity_digest`, `StageIdempotencyKey::issued_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`], `SeedHostDeduplicationIdentity::try_new`.
//!   Outcome: returns `Ok(SeedHostDeduplicationIdentity)` or `Err(SeedHostDeclarationError::IdempotencyPrimitive(_) | SeedHostDeclarationError::ZeroDeduplicationIdentity)`.
//!
//! Branches (`SeedHostOutput::try_new`, accessors, and `SeedHostDeclarationError` `Display` and `std::error::Error::source`):
//! - `BRANCH-OUTPUT-TRY-NEW-REFUSED`: Condition: `SeedHostOutput::try_new(params)` encounters `evicted_voluntary_roots.len() > MAX_EVICTED_ROOTS_PER_CALL`, a `Plaintext` or `ClaimSet` root in `evicted_voluntary_roots` or `compensated_root`, `Provisional` holding state on `CustodyFinalized`, non-`AuditPacket` form or `None` `audit_status` on `CustodyChallengeVerified`, `holdings.len() > MAX_ARCHIVE_HOLDING_RECORDS` on `ArchiveSnapshot`, or any `ArchiveSnapshot` entry with `!holding.custody_state().is_visible_in_archive()`.
//!   Decision: rejects out-of-bounds eviction or archive vectors, unfinalized provisional records on `CustodyFinalized`, unverified or request-shaped custody-challenge outputs, and hidden `Provisional` or `ResumingTransfer` records in visible `ArchiveSnapshot` outputs.
//!   Dependency: `SeedHostObjectRole::try_from_merkle_object_role`, `SeedHostCustodyState::is_visible_in_archive`, `MerkleCustodyChallengeForm::is_audit_packet` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns the matching `Err(SeedHostDeclarationError)`.
//! - `BRANCH-OUTPUT-TRY-NEW-VALID`: Condition: all per-variant bounds, audit-packet, finalization, and archive-visibility invariants hold.
//!   Decision: constructs `SeedHostOutput` and exposes `operation_kind(&self)`, `payload(&self)`, and `capacity_snapshot(&self)`.
//!   Dependency: `SeedHostCustodyState::is_visible_in_archive`.
//!   Outcome: returns `Ok(SeedHostOutput)`.
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any `SeedHostDeclarationError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics using canonical identifier `name()` spellings and numeric bounds alone, returning `Some(inner)` from `Error::source` on `SecretWrapper`, `SingleUseWrapper`, `IdempotencyPrimitive`, `DeploymentIdentity`, `PieceGeometry`, `MerkleCommitment`, and `SwarmLocators` and `None` on all variants originating in `seed-host-port/declaration`.
//!   Dependency: `<Identifier>::name` and upstream `std::fmt::Display` / `std::error::Error` implementations.
//!   Outcome: writes the diagnostic message and returns `std::fmt::Result`, or returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (canonical closed-set ordering across all sixteen identifier enums, `SeedHostCapacityQuota`, `SeedHostAuthorityScope`, `SeedHostPlanParams`, `SeedHostInputForm`, `SeedHostSlotInheritance`, `SeedHostOutputForm`, `SeedHostFinalityDeclaration`, and `SeedHostDeclaration`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice. Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod declarations;
mod error;
mod fingerprint_and_output;
mod fingerprint_framing;
mod forms;
mod identifiers;
mod identifiers_operations_and_slots;
mod input_form;
mod input_form_compute;
mod interface;
mod interface_error;
mod interface_forms;
mod interface_identifiers;
mod interface_tickets_and_records;
mod output;
mod records;
mod requests;
mod requests_readonly_and_settlement;
mod tickets_and_records;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_declarations;
#[cfg(any(test, feature = "test-support"))]
mod mock_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock_io;
#[cfg(any(test, feature = "test-support"))]
mod mock_records;
#[cfg(any(test, feature = "test-support"))]
mod mock_tickets_and_records;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_forms_and_declarations;
#[cfg(test)]
mod test_identifiers_and_ordering;
#[cfg(test)]
mod test_output_and_errors;
#[cfg(test)]
mod test_quota_scope_and_plan;
#[cfg(test)]
mod test_requests_io_and_errors;
#[cfg(test)]
mod test_tickets_and_records;

pub use interface::{
    MAX_ARCHIVE_HOLDING_RECORDS, MAX_EVICTED_ROOTS_PER_CALL, MAX_OBJECT_SWARM_LOCATORS,
    MAX_PIN_VERIFIED_SLICES, MIN_BOUNDED_QUOTA_BYTES, ObjectSeedingDirective,
    ObjectSeedingDirectiveAdmissionReturn, SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION,
    SEED_HOST_DEDUP_CUSTOMIZATION, SEED_HOST_DEDUPLICATION_ID_BYTES,
    SEED_HOST_FINGERPRINT_CUSTOMIZATION, SEED_HOST_TICKET_DIGEST_CUSTOMIZATION,
    SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams,
    SeedHostAuthorityScopeTryNewReturn, SeedHostCapacityQuota,
    SeedHostCapacityQuotaConstructorParams, SeedHostCapacityQuotaTryNewReturn,
    SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams,
    SeedHostCapacitySnapshotTryNewReturn, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParams, SeedHostChallengeCustodyRequestTryNewReturn,
    SeedHostCommittedTicket, SeedHostComputedOutputFormReturn, SeedHostCrashRepetitionBehavior,
    SeedHostCrashRepetitionBehaviorAdmissionReturn, SeedHostCustodyAuditStatus,
    SeedHostCustodyAuditStatusAdmissionReturn, SeedHostCustodyState,
    SeedHostCustodyStateAdmissionReturn, SeedHostDeclaration, SeedHostDeclarationConstructorParams,
    SeedHostDeclarationError, SeedHostDeclarationTryNewReturn, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityConstructorParams, SeedHostDeduplicationIdentityReturn,
    SeedHostDeduplicationIdentityTryNewReturn, SeedHostDeduplicationParams, SeedHostDomain,
    SeedHostDomainAdmissionReturn, SeedHostEvictVoluntaryRequest,
    SeedHostEvictVoluntaryRequestConstructorParams, SeedHostEvictVoluntaryRequestTryNewReturn,
    SeedHostEvictionPolicy, SeedHostEvictionPolicyAdmissionReturn, SeedHostFinalityDeclaration,
    SeedHostFinalityDeclarationConstructorParams, SeedHostFinalityDeclarationTryNewReturn,
    SeedHostFinalityMode, SeedHostFinalityModeAdmissionReturn, SeedHostFingerprintParams,
    SeedHostHoldingKind, SeedHostHoldingKindAdmissionReturn, SeedHostHoldingRecord,
    SeedHostHoldingRecordConstructorParams, SeedHostHoldingRecordTryNewReturn, SeedHostIdentifier,
    SeedHostIdentifierAdmissionReturn, SeedHostInnerFamilyKind,
    SeedHostInnerFamilyKindAdmissionReturn, SeedHostInput, SeedHostInputConstructorParams,
    SeedHostInputFingerprintReturn, SeedHostInputForm, SeedHostInputFormConstructorParams,
    SeedHostInputFormTryNewReturn, SeedHostInputSlot, SeedHostInputSlotAdmissionReturn,
    SeedHostInputTryNewReturn, SeedHostInspectArchiveRequest,
    SeedHostInspectArchiveRequestConstructorParams, SeedHostInspectArchiveRequestTryNewReturn,
    SeedHostInvocationEnvelope, SeedHostMoveRecoveryError, SeedHostMoveRecoveryParts,
    SeedHostObjectRole, SeedHostObjectRoleAdmissionReturn, SeedHostObjectRoleFromMerkleReturn,
    SeedHostOperationKind, SeedHostOperationKindAdmissionReturn, SeedHostOperationPayload,
    SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputForm,
    SeedHostOutputFormConstructorParams, SeedHostOutputFormTryNewReturn, SeedHostOutputPayload,
    SeedHostOutputSlot, SeedHostOutputSlotAdmissionReturn, SeedHostOutputTryNewReturn,
    SeedHostPinCustodyRequest, SeedHostPinCustodyRequestConstructorParams,
    SeedHostPinCustodyRequestTryNewReturn, SeedHostPlanParams, SeedHostPlanParamsConstructorParams,
    SeedHostPlanParamsTryNewReturn, SeedHostQuotaAdditionParams, SeedHostQuotaAdditionReturn,
    SeedHostQuotaMode, SeedHostQuotaModeAdmissionReturn, SeedHostSettlementRequest,
    SeedHostSettlementRequestConstructorParams, SeedHostSettlementRequestTryNewReturn,
    SeedHostSingleUseTicket, SeedHostSingleUseTicketConstructorParams,
    SeedHostSingleUseTicketError, SeedHostSingleUseTicketPayload,
    SeedHostSingleUseTicketTryNewReturn, SeedHostSlotInheritance, SeedHostTicketCommitError,
    SeedHostTicketCommitReturn, SeedHostTicketDigestParams, SeedHostTicketKeyedDigestReturn,
    SeedHostUpdatePolicyRequest, SeedHostUpdatePolicyRequestConstructorParams,
    SeedHostUpdatePolicyRequestTryNewReturn, VoluntaryHoldingPolicy,
    VoluntaryHoldingPolicyAdmissionReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    SeedHostAuthorityScopeConstructorParamsOverrides, SeedHostAuthorityScopeOverrides,
    SeedHostCapacityQuotaConstructorParamsOverrides, SeedHostCapacityQuotaOverrides,
    SeedHostCapacitySnapshotConstructorParamsOverrides, SeedHostCapacitySnapshotOverrides,
    SeedHostChallengeCustodyRequestConstructorParamsOverrides,
    SeedHostChallengeCustodyRequestOverrides, SeedHostCommittedTicketOverrides,
    SeedHostDeclarationConstructorParamsOverrides, SeedHostDeclarationOverrides,
    SeedHostDeduplicationIdentityConstructorParamsOverrides,
    SeedHostDeduplicationIdentityOverrides, SeedHostDeduplicationParamsOverrides,
    SeedHostEvictVoluntaryRequestConstructorParamsOverrides,
    SeedHostEvictVoluntaryRequestOverrides, SeedHostFinalityDeclarationConstructorParamsOverrides,
    SeedHostFinalityDeclarationOverrides, SeedHostFingerprintParamsOverrides,
    SeedHostHoldingRecordConstructorParamsOverrides, SeedHostHoldingRecordOverrides,
    SeedHostInputConstructorParamsOverrides, SeedHostInputFormConstructorParamsOverrides,
    SeedHostInputFormOverrides, SeedHostInputOverrides,
    SeedHostInspectArchiveRequestConstructorParamsOverrides,
    SeedHostInspectArchiveRequestOverrides, SeedHostInvocationEnvelopeOverrides,
    SeedHostMoveRecoveryErrorOverrides, SeedHostMoveRecoveryPartsOverrides,
    SeedHostOutputConstructorParamsOverrides, SeedHostOutputFormConstructorParamsOverrides,
    SeedHostOutputFormOverrides, SeedHostOutputOverrides,
    SeedHostPinCustodyRequestConstructorParamsOverrides, SeedHostPinCustodyRequestOverrides,
    SeedHostPlanParamsConstructorParamsOverrides, SeedHostPlanParamsOverrides,
    SeedHostQuotaAdditionParamsOverrides, SeedHostSettlementRequestConstructorParamsOverrides,
    SeedHostSettlementRequestOverrides, SeedHostSingleUseTicketConstructorParamsOverrides,
    SeedHostSingleUseTicketErrorOverrides, SeedHostSingleUseTicketOverrides,
    SeedHostSlotInheritanceOverrides, SeedHostTicketCommitErrorOverrides,
    SeedHostTicketDigestParamsOverrides, SeedHostUpdatePolicyRequestConstructorParamsOverrides,
    SeedHostUpdatePolicyRequestOverrides, build_seed_host_authority_scope,
    build_seed_host_authority_scope_constructor_params, build_seed_host_capacity_quota,
    build_seed_host_capacity_quota_constructor_params, build_seed_host_capacity_snapshot,
    build_seed_host_capacity_snapshot_constructor_params,
    build_seed_host_challenge_custody_request,
    build_seed_host_challenge_custody_request_constructor_params, build_seed_host_committed_ticket,
    build_seed_host_declaration, build_seed_host_declaration_constructor_params,
    build_seed_host_deduplication_identity,
    build_seed_host_deduplication_identity_constructor_params,
    build_seed_host_deduplication_params, build_seed_host_evict_voluntary_request,
    build_seed_host_evict_voluntary_request_constructor_params,
    build_seed_host_finality_declaration, build_seed_host_finality_declaration_constructor_params,
    build_seed_host_fingerprint_params, build_seed_host_holding_record,
    build_seed_host_holding_record_constructor_params, build_seed_host_input,
    build_seed_host_input_constructor_params, build_seed_host_input_form,
    build_seed_host_input_form_constructor_params, build_seed_host_inspect_archive_request,
    build_seed_host_inspect_archive_request_constructor_params,
    build_seed_host_invocation_envelope, build_seed_host_move_recovery_error,
    build_seed_host_move_recovery_parts, build_seed_host_output,
    build_seed_host_output_constructor_params, build_seed_host_output_form,
    build_seed_host_output_form_constructor_params, build_seed_host_pin_custody_request,
    build_seed_host_pin_custody_request_constructor_params, build_seed_host_plan_params,
    build_seed_host_plan_params_constructor_params, build_seed_host_quota_addition_params,
    build_seed_host_settlement_request, build_seed_host_settlement_request_constructor_params,
    build_seed_host_single_use_ticket, build_seed_host_single_use_ticket_constructor_params,
    build_seed_host_single_use_ticket_error, build_seed_host_slot_inheritance,
    build_seed_host_ticket_commit_error, build_seed_host_ticket_digest_params,
    build_seed_host_update_policy_request,
    build_seed_host_update_policy_request_constructor_params,
};
