//! Static `TransportDeclaration` (`TransportIdentifier::Rqbit`, `TransportPieceVerificationAuthority::StreamingMerkleRootOnly`, `TransportFinalityProfile::NonIrreversible`) and fixed inner `hashing-port` verification selection over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::piece_geometry`], [`protocol_products::swarm_locators`], [`hashing_port::declaration`], and [`transport_port::declaration`].
//!
//! This declaration folder binds admitted holder settings from [`crate::settings`] to `TransportDeclaration` from [`transport_port::declaration`] for `TransportIdentifier::Rqbit` with zero network I/O, zero `librqbit` vendor linkage or runtime engine handles, zero shared handle with peer discovery, and zero production `Default` implementations.
//! It declares `SwarmLocatorKind::BitTorrentV1` as the sole admitted swarm locator kind while reserving `SwarmLocatorKind::MerkleStreamNative` for V2 (`SW-01@v3`), binds `StreamingMerkleRootOnly` verification authority, `NonIrreversible` finality, and `IdempotentRetryableByPieceWindow` crash repetition (`SW-06@v2`, `EC-02@v3`), declares the adapter's fixed inner `hashing-port` selection (`HashingIdentifier::CtMerkle` and `HashingIdentifier::Blake3Bao` for `HashingOperationKind::VerifySliceProof` over `Ciphertext` and `Sidecar` roles) for pre-fold declaration-graph cycle checks, enforces monotonic holder-scope least-authority narrowing, and admits stage `TransportStagePlanParams` ahead of adapter construction.
//!
//! Requirements:
//! - `SW-01@v3`
//! - `SW-06@v2`
//! - `EC-02@v3`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero `librqbit` vendor types, zero raw secret bytes, and zero shared word prefix or suffix across any closed enum's variants):
//! - Static transport identity, finality, verification, capability-cardinality, and inner-hashing constants over [`transport_port::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::piece_geometry`], [`protocol_products::swarm_locators`], and [`hashing_port::declaration`]:
//!   - `RQBIT_TRANSPORT_IDENTIFIER: TransportIdentifier = TransportIdentifier::Rqbit`.
//!   - `RQBIT_TRANSPORT_VERIFICATION_AUTHORITY: TransportPieceVerificationAuthority = TransportPieceVerificationAuthority::StreamingMerkleRootOnly` (recording that BitTorrent v1 SHA-1 piece hashes are wire compatibility framing only and every piece or `0`-byte `EmptyObjectRootLeaf` verifies against its authenticated `bytes64` `MerkleRoot` before storage or emission; `SW-01@v3`, `EC-02@v3`).
//!   - `RQBIT_TRANSPORT_FINALITY_PROFILE: TransportFinalityProfile = TransportFinalityProfile::NonIrreversible` (holding zero durable single-use input custody over [`boundary_wrappers::single_use_wrapper`] because durable holding-reason custody resides in `seed-host-port`).
//!   - `RQBIT_TRANSPORT_CRASH_REPETITION_POLICY: TransportCrashRepetitionPolicy = TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow` (resuming interrupted transfers over bounded missing-piece windows under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]; `SW-06@v2`).
//!   - `RQBIT_TRANSPORT_POST_ADMISSION_REFUSAL: TransportPostAdmissionRefusalCapability = TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure`.
//!   - `RQBIT_SUPPORTED_OPERATIONS_COUNT: usize = 3` (`TransportOperationKind::ALL.len()` covering cohesive `TranslateRootToLocator`, `AcquireVerifiedPieces`, and `StageVerifiedObjectForSeeding`).
//!   - `RQBIT_ACCEPTED_OBJECT_KINDS_COUNT: usize = 3` (`TransportObjectKind::ALL.len()` covering `DeploymentCiphertext`, `HeaderSidecar` bound to `DeploymentIdFormDescriptor::CanonicalBytes64` and `ParameterSetDigestFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`], and `RootScopedCiphertext`).
//!   - `RQBIT_ACCEPTED_COMMITMENT_SCHEMES_COUNT: usize = 2` (`CommitmentSchemeId::ALL.len()` covering Option C1 `CtMerkle512_4kV1` and classical `Blake3Bao1k` from [`protocol_products::merkle_commitment`]).
//!   - `RQBIT_ACCEPTED_LOCATOR_KINDS_COUNT: usize = 1` (admitting strictly `SwarmLocatorKind::BitTorrentV1` from [`protocol_products::swarm_locators`] while reserving `SwarmLocatorKind::MerkleStreamNative` for V2 so native-stream requests fail at the pre-fold DAG fold rather than at runtime; `SW-01@v3`).
//!   - `RQBIT_ACCEPTED_MERKLE_CODECS_COUNT: usize = 2` (`MerkleCodecKind::ALL.len()` covering `FieldFrame` and `EvmAbi`).
//!   - `RQBIT_ACCEPTED_SWARM_CODECS_COUNT: usize = 2` (`SwarmCodecKind::ALL.len()` covering `FieldFrame` and `EvmAbi`).
//!   - `RQBIT_ACCEPTED_GEOMETRY_FORMS_COUNT: usize = 8` (`PieceGeometryForm::ALL.len()` from [`protocol_products::piece_geometry`]).
//!   - `RQBIT_ACCEPTED_PEER_DIAL_POLICIES_COUNT: usize = 2` (`TransportPeerDialPolicy::ALL.len()` covering bogon-filtered `LocalNetworkAdmitted` and `GlobalUnicastAdmitted` while excluding `CandidatePeerPolicy::ObservedUnfiltered`).
//!   - `RQBIT_REQUIRED_SLOT_RELATIONS_COUNT: usize = 5` (`TransportSlotRelation::ALL.len()`, enforcing all mandatory cross-slot root, extent, identity, locator, candidate-peer, and piece-span invariants).
//!   - `RQBIT_INNER_HASHING_MEMBERS_COUNT: usize = 2` (`HashingIdentifier::ALL.len()` covering `CtMerkle` and `Blake3Bao` from [`hashing_port::declaration`]) and `RQBIT_INNER_HASHING_OBJECT_ROLES_COUNT: usize = 2` (`[MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar].len()`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`), each declaring `ALL` in declaration and strictly ascending nonzero `wire_code` order (`1_u8..=N`, reserving `0_u8` outside `ALL` so zero-initialized memory never aliases a valid variant), total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias:
//!   - `RqbitTransportDeclarationDomain` (`Domain`, `ScopeKind`, `InnerFamily`, `BoundField`; spellings `"domain"`, `"scope_kind"`, `"inner_family"`, `"bound_field"`, wire codes `1_u8..=4_u8`, alias `RqbitTransportDeclarationDomainAdmissionReturn`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as raw text.
//!   - `RqbitTransportDeclarationScopeKind` (`StaticFullCapability`, `HolderScoped`; spellings `"static_full_capability"`, `"holder_scoped"`, wire codes `1_u8`, `2_u8`, domain `RqbitTransportDeclarationDomain::ScopeKind`, alias `RqbitTransportDeclarationScopeKindAdmissionReturn`) distinguishing unnarrowed static catalog capability ceilings from holder-narrowed least-authority adapter declarations.
//!   - `RqbitTransportInnerFamilyKind` (`Hashing`; spelling `"hashing_port"`, wire code `1_u8`, domain `RqbitTransportDeclarationDomain::InnerFamily`, alias `RqbitTransportInnerFamilyKindAdmissionReturn`) naming the adapter's fixed inner verification family for pre-fold declaration-graph cycle checks.
//!   - `RqbitDeclarationBoundField` (`PerObjectPeerLimit`, `TotalPeerLimit`, `CallDeadline`, `RetryBackoffCeiling`, `RetryAttempts`, `PeerLimitOrdering`, `BackoffDeadlineOrdering`; spellings `"per_object_peer_limit"`, `"total_peer_limit"`, `"call_deadline"`, `"retry_backoff_ceiling"`, `"retry_attempts"`, `"peer_limit_ordering"`, `"backoff_deadline_ordering"`, wire codes `1_u8..=7_u8`, domain `RqbitTransportDeclarationDomain::BoundField`, alias `RqbitDeclarationBoundFieldAdmissionReturn`) typing operational bound and widening refusals without raw field-name strings.
//! - Fixed inner `hashing-port` verification selection value object (`RqbitInnerHashingSelection`, `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`):
//!   - Holds private `inner_family: RqbitTransportInnerFamilyKind` (`Hashing`), `required_operations: BTreeSet<HashingOperationKind>` (`{ HashingOperationKind::VerifySliceProof }`), `supported_hashing_members: BTreeSet<HashingIdentifier>` (`{ HashingIdentifier::CtMerkle, HashingIdentifier::Blake3Bao }`), `accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>` (`{ CommitmentSchemeId::CtMerkle512_4kV1, CommitmentSchemeId::Blake3Bao1k }`), `accepted_object_roles: BTreeSet<MerkleObjectRole>` (`{ MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar }`), `accepted_merkle_codecs: BTreeSet<MerkleCodecKind>` (`{ MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi }`), and `min_verified_slice_bytes: usize` (`MAX_VERIFIED_SLICE_BYTES`, `1_048_576`).
//!   - Constructed infallibly via `RqbitInnerHashingSelection::fixed_v1() -> RqbitInnerHashingSelection` and exposes read-only accessors (`inner_family`, `required_operations`, `supported_hashing_members`, `accepted_commitment_schemes`, `accepted_object_roles`, `accepted_merkle_codecs`, `min_verified_slice_bytes`).
//!   - Exposes `accepts_hashing_member(&self, member: &HashingMemberDeclaration) -> RqbitInnerHashingCompatibilityReturn` (`Result<(), RqbitTransportDeclarationError>`) verifying that a wired `HashingMemberDeclaration` from [`hashing_port::declaration`] aligns its `HashingIdentifier` with its `CommitmentSchemeId` (`CtMerkle` with `CtMerkle512_4kV1`, `Blake3Bao` with `Blake3Bao1k`), accepts both `Ciphertext` and `Sidecar` object roles, accepts both `FieldFrame` and `EvmAbi` codecs, and supports `max_verified_slice_bytes() >= MAX_VERIFIED_SLICE_BYTES` (`SW-01@v3`, `EC-02@v3`).
//! - Adapter member declaration and monotonic authority-narrowing value object (`RqbitTransportDeclaration`, `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`):
//!   - Holds private `scope_kind: RqbitTransportDeclarationScopeKind`, `member_declaration: TransportDeclaration`, `holder_scope: TransportHolderScope`, `inner_hashing_selection: RqbitInnerHashingSelection`, `max_peer_connections_per_object: u16`, `max_total_peer_connections: u16`, `call_deadline_millis: u64`, `retry_backoff_ceiling_millis: u64`, and `max_retry_attempts: u8`, ensuring valid instances exist strictly as outputs of `try_new`, `declare_rqbit_transport`, or `narrow_for_holder_settings`.
//!   - Rationale for pairing static full `member_declaration` with holder-narrowed `holder_scope`: `TransportDeclaration` in [`transport_port::declaration`] requires cohesive `TransportOperationKind::ALL` and a non-empty `accepted_peer_dial_policies` set, whereas a `TranslationOnly` `TransportHolderScope` (permitting solely `TranslateRootToLocator`) mandates an empty `allowed_peer_dial_policies` set; carrying `member_declaration` at the adapter's static full capability while narrowing `holder_scope` monotonically preserves `TranslationOnly` least-authority scopes without violating `TransportDeclaration` invariants.
//!   - `StaticFullCapability` binds the full `TransportIdentifier::Rqbit` `TransportDeclaration` (`TransportOperationKind::ALL`, `TransportObjectKind::ALL`, `CommitmentSchemeId::ALL`, `[SwarmLocatorKind::BitTorrentV1]`, `MerkleCodecKind::ALL`, `SwarmCodecKind::ALL`, `PieceGeometryForm::ALL`, `TransportPeerDialPolicy::ALL`, `TransportSlotRelation::ALL`, `StreamingMerkleRootOnly`, `NonIrreversible`, `IdempotentRetryableByPieceWindow`, `CanRaiseValueOrPreEffectFailure`), full `BitTorrentV1`-only `TransportHolderScope`, `RqbitInnerHashingSelection::fixed_v1()`, and the ceiling operational bounds from [`crate::settings`] (`MAX_PEER_CONNECTIONS_PER_OBJECT`, `MAX_TOTAL_PEER_CONNECTIONS`, `MAX_CALL_DEADLINE_MILLIS`, `MAX_RETRY_BACKOFF_CEILING_MILLIS`, `MAX_RETRY_ATTEMPTS`).
//!   - `HolderScoped` binds the identical static `member_declaration`, `holder_scope: settings.holder_scope().clone()`, `RqbitInnerHashingSelection::fixed_v1()`, and the admitted operational bounds from `RqbitTransportSettings` ([`crate::settings`]).
//!   - Constructed at boundaries via `RqbitTransportDeclaration::try_new(params: RqbitTransportDeclarationConstructorParams) -> RqbitTransportDeclarationReturn` (`Result<RqbitTransportDeclaration, RqbitTransportDeclarationError>`) over `RqbitTransportDeclarationConstructorParams { pub scope_kind: RqbitTransportDeclarationScopeKind, pub member_declaration: TransportDeclaration, pub holder_scope: TransportHolderScope, pub max_peer_connections_per_object: u16, pub max_total_peer_connections: u16, pub call_deadline_millis: u64, pub retry_backoff_ceiling_millis: u64, pub max_retry_attempts: u8 }` (`Clone`, `Debug`, `PartialEq`, `Eq`), or infallibly through `declare_rqbit_transport`.
//!   - Exposes read-only accessors (`scope_kind`, `member_id`, `member_declaration`, `holder_scope`, `inner_hashing_selection`, `declared_inner_families(&self) -> BTreeSet<RqbitTransportInnerFamilyKind>` returning `{ RqbitTransportInnerFamilyKind::Hashing }`, `max_peer_connections_per_object`, `max_total_peer_connections`, `call_deadline_millis`, `retry_backoff_ceiling_millis`, `max_retry_attempts`), monotonic authority narrowing `narrow_for_holder_settings(&self, settings: &RqbitTransportSettings) -> RqbitTransportDeclarationReturn`, and pre-fold stage plan admission `admits_stage_plan_params(&self, plan_params: &TransportStagePlanParams, execution_scope: IdempotencyScopeKind) -> RqbitTransportPlanAdmissionReturn` (`Result<(), RqbitTransportDeclarationError>`).
//! - Primary standalone four-slot declaration-producer function surface (total and infallible because admitted `RqbitTransportSettings` already enforces `SwarmLocatorKind::BitTorrentV1`-only holder scope and all operational bounds, and `TransportDeclaration::from_admitted` and `TransportHolderScope::from_admitted` enforce all port invariants by construction):
//!   - `DeclareRqbitTransportDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default`): fieldless struct; pure pre-fold declaration production invokes zero injected ports.
//!   - `DeclareRqbitTransportParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default`): fieldless struct; scope and optional admitted holder settings travel inside the closed payload sum.
//!   - Closed payload sum `DeclareRqbitTransportPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default`): `StaticFullCapability` and `HolderScoped(RqbitTransportSettings)`.
//!   - `DeclareRqbitTransportReturn = RqbitTransportDeclaration` and `DeclareRqbitTransportFn = fn(&DeclareRqbitTransportDeps, DeclareRqbitTransportParams, DeclareRqbitTransportPayload) -> DeclareRqbitTransportReturn`.
//!   - `pub fn declare_rqbit_transport(deps: &DeclareRqbitTransportDeps, params: DeclareRqbitTransportParams, payload: DeclareRqbitTransportPayload) -> DeclareRqbitTransportReturn`.
//! - Distinct pre-fold declaration refusal `RqbitTransportDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes per [`boundary_wrappers::secret_wrapper`], zero `librqbit` vendor types, zero production `Default`, separate from `TransportError`, `RqbitTransportSettingsError`, and runtime value refusals):
//!   - Identifier, capability, and boundary-construction variants: `UnknownIdentifierName { domain: RqbitTransportDeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: RqbitTransportDeclarationDomain, wire_code: u8 }`, `UnsupportedLocatorKind { locator_kind: SwarmLocatorKind }`, `IncompleteCapabilitySet { capability_field: TransportCapabilityField }`, `ScopeSettingsMismatch { scope_kind: RqbitTransportDeclarationScopeKind }`, and `BoundViolation { field: RqbitDeclarationBoundField, actual: u64, limit: u64 }`.
//!   - Monotonic narrowing and stage-plan admission variants: `HolderScopeWidening`, `OperationalLimitWidening { field: RqbitDeclarationBoundField, parent_limit: u64, requested_limit: u64 }`, `ExecutionScopeDisallowed { execution_scope: IdempotencyScopeKind }`, `PlanLocatorUnsupported { locator_kind: SwarmLocatorKind }`, and `PlanScopeRefused { operation_kind: TransportOperationKind, object_kind: TransportObjectKind, locator_kind: SwarmLocatorKind, peer_dial_policy: Option<CandidatePeerPolicy> }`.
//!   - Inner `hashing-port` compatibility variants: `HashingSchemeMismatch { identifier: HashingIdentifier, commitment_scheme_id: CommitmentSchemeId }`, `HashingRoleMissing { missing_role: MerkleObjectRole }`, `HashingCodecMissing { missing_codec: MerkleCodecKind }`, and `HashingSliceCeilingTooSmall { required_min_bytes: usize, actual_max_bytes: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for `DeclareRqbitTransportDeps`, `DeclareRqbitTransportParams`, `RqbitTransportDeclarationConstructorParams`, and `RqbitTransportDeclaration`, plus `mock_declare_rqbit_transport` conforming to `DeclareRqbitTransportFn`.
//!   - Deterministic seeded `proptest` strategy `arb_rqbit_transport_declaration` generating both `StaticFullCapability` and `HolderScoped` `RqbitTransportDeclaration` values across valid `BitTorrentV1`-only `TranslationOnly` and `Dialing` `TransportHolderScope` combinations and admitted operational bounds.
//!
//! Branches (closed identifier projections: `name` and `wire_code` across `RqbitTransportDeclarationDomain`, `RqbitTransportDeclarationScopeKind`, `RqbitTransportInnerFamilyKind`, and `RqbitDeclarationBoundField`):
//! - `BRANCH-DECL-IDENTIFIER-SPELLING`: Condition: any closed variant of `RqbitTransportDeclarationDomain`, `RqbitTransportDeclarationScopeKind`, `RqbitTransportInnerFamilyKind`, or `RqbitDeclarationBoundField` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's static spelling.
//! - `BRANCH-DECL-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of the four closed identifier enums in `declaration` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`). Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//!
//! Branches (`try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across `RqbitTransportDeclarationDomain`, `RqbitTransportDeclarationScopeKind`, `RqbitTransportInnerFamilyKind`, and `RqbitDeclarationBoundField`):
//! - `BRANCH-DECL-IDENTIFIER-ADMIT-NAME`: Condition: boundary `name` matches a spelling in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` compares `name` against each variant's `name()`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-DECL-IDENTIFIER-REFUSE-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: total scan exhausts `ALL` without a match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RqbitTransportDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-DECL-IDENTIFIER-ADMIT-WIRE-CODE`: Condition: boundary `wire_code` equals the nonzero `u8` wire code of a variant in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` selects the owning variant. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-DECL-IDENTIFIER-REFUSE-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code scan fails closed at the boundary. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(RqbitTransportDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (canonical closed-set ordering across `RqbitTransportDeclarationDomain`, `RqbitTransportDeclarationScopeKind`, `RqbitTransportInnerFamilyKind`, `RqbitDeclarationBoundField`, `RqbitInnerHashingSelection`, `DeclareRqbitTransportDeps`, `DeclareRqbitTransportParams`, `DeclareRqbitTransportPayload`, and `RqbitTransportDeclaration`):
//! - `BRANCH-DECL-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`ALL` slices) or declaration records are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed identifier strictly in declaration and ascending `wire_code` order matching its `ALL` slice, and orders composite declaration records deterministically by variant and declared fields. Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`RqbitInnerHashingSelection::fixed_v1`, accessors, and `RqbitInnerHashingSelection::accepts_hashing_member`):
//! - `BRANCH-INNER-HASHING-FIXED-V1`: Condition: `RqbitInnerHashingSelection::fixed_v1()` is called (or any read-only accessor is queried).
//!   Decision: constructs the fixed inner `hashing-port` verification selection binding `RqbitTransportInnerFamilyKind::Hashing`, `{ HashingOperationKind::VerifySliceProof }`, `{ HashingIdentifier::CtMerkle, HashingIdentifier::Blake3Bao }`, `{ CommitmentSchemeId::CtMerkle512_4kV1, CommitmentSchemeId::Blake3Bao1k }`, `{ MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar }`, `{ MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi }`, and `MAX_VERIFIED_SLICE_BYTES`. Dependency: none.
//!   Outcome: returns `RqbitInnerHashingSelection` (or the requested read-only field reference/value).
//! - `BRANCH-INNER-HASHING-SCHEME-MISMATCH`: Condition: `member.identifier()` is `HashingIdentifier::CtMerkle` with `member.commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`, or `HashingIdentifier::Blake3Bao` with `member.commitment_scheme_id() != CommitmentSchemeId::Blake3Bao1k`.
//!   Decision: enforces exact `(HashingIdentifier, CommitmentSchemeId)` pairing for post-SHA-1 Option C1 and classical `BLAKE3`/`Bao` piece verification (`SW-01@v3`, `EC-02@v3`). Dependency: `HashingMemberDeclaration::{identifier, commitment_scheme_id}` from [`hashing_port::declaration`].
//!   Outcome: returns `Err(RqbitTransportDeclarationError::HashingSchemeMismatch { identifier, commitment_scheme_id })`.
//! - `BRANCH-INNER-HASHING-CAPABILITY-OR-CEILING-REFUSED`: Condition: `member` satisfies `(identifier, commitment_scheme_id)` alignment, and `member.accepted_object_roles()` omits `Ciphertext` or `Sidecar`, `member.accepted_codec_kinds()` omits `FieldFrame` or `EvmAbi`, or `member.max_verified_slice_bytes() < self.min_verified_slice_bytes`.
//!   Decision: verifies the inner `hashing-port` member covers both swarm object roles, both wire codecs, and the full `MAX_VERIFIED_SLICE_BYTES` streaming slice ceiling (`SW-01@v3`, `EC-02@v3`). Dependency: `HashingMemberDeclaration::{accepted_object_roles, accepted_codec_kinds, max_verified_slice_bytes}` from [`hashing_port::declaration`].
//!   Outcome: returns `Err(RqbitTransportDeclarationError::HashingRoleMissing { missing_role })`, `Err(RqbitTransportDeclarationError::HashingCodecMissing { missing_codec })`, or `Err(RqbitTransportDeclarationError::HashingSliceCeilingTooSmall { required_min_bytes, actual_max_bytes })`.
//! - `BRANCH-INNER-HASHING-MEMBER-ACCEPTED`: Condition: `member` aligns `(identifier, commitment_scheme_id)`, accepts both `Ciphertext` and `Sidecar` roles, accepts both `FieldFrame` and `EvmAbi` codecs, and supports `max_verified_slice_bytes() >= self.min_verified_slice_bytes`.
//!   Decision: confirms `member` satisfies every inner `hashing-port` verification obligation of `adapter-transport-rqbit`. Dependency: `HashingMemberDeclaration` accessors from [`hashing_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`RqbitTransportDeclaration::try_new` and read-only accessors):
//! - `BRANCH-DECL-TRY-NEW-LOCATOR-OR-CAPABILITY-REFUSED`: Condition: `params.member_declaration.accepted_locator_kinds()` or `params.holder_scope.allowed_locator_kinds()` contains `SwarmLocatorKind::MerkleStreamNative`, or `params.member_declaration` omits any required variant of `TransportObjectKind::ALL`, `CommitmentSchemeId::ALL`, `MerkleCodecKind::ALL`, `SwarmCodecKind::ALL`, `PieceGeometryForm::ALL`, or `TransportPeerDialPolicy::ALL`.
//!   Decision: enforces `SwarmLocatorKind::BitTorrentV1`-only locator admission (`MerkleStreamNative` reserved for V2; `SW-01@v3`) and full static capability coverage on `member_declaration` (`SW-06@v2`, `EC-02@v3`). Dependency: `TransportDeclaration` and `TransportHolderScope` accessors from [`transport_port::declaration`].
//!   Outcome: returns `Err(RqbitTransportDeclarationError::UnsupportedLocatorKind { locator_kind: SwarmLocatorKind::MerkleStreamNative })` or `Err(RqbitTransportDeclarationError::IncompleteCapabilitySet { capability_field })`.
//! - `BRANCH-DECL-TRY-NEW-BOUNDS-OR-SCOPE-REFUSED`: Condition: any operational bound lies outside its declared [`crate::settings`] min/max range (`max_peer_connections_per_object`, `max_total_peer_connections`, `call_deadline_millis`, `retry_backoff_ceiling_millis`, `max_retry_attempts`), `max_total_peer_connections < max_peer_connections_per_object`, `retry_backoff_ceiling_millis > call_deadline_millis`, or `params.scope_kind == StaticFullCapability` while `params.holder_scope` or any operational bound is narrowed below the full static capability ceilings.
//!   Decision: enforces admitted operational bounds, cross-field ordering, and exact agreement between `StaticFullCapability` and unnarrowed ceilings. Dependency: `TransportHolderScope::eq` from [`transport_port::declaration`].
//!   Outcome: returns `Err(RqbitTransportDeclarationError::BoundViolation { field, actual, limit })` or `Err(RqbitTransportDeclarationError::ScopeSettingsMismatch { scope_kind })`.
//! - `BRANCH-DECL-TRY-NEW-VALID`: Condition: `params` satisfies all `BitTorrentV1`-only locator, full member capability, operational bound, cross-field ordering, and scope-consistency invariants.
//!   Decision: constructs immutable `RqbitTransportDeclaration` with `RqbitInnerHashingSelection::fixed_v1()` and exposes all read-only accessors (`scope_kind`, `member_id`, `member_declaration`, `holder_scope`, `inner_hashing_selection`, `declared_inner_families`, and operational bounds). Dependency: `RqbitInnerHashingSelection::fixed_v1`.
//!   Outcome: returns `Ok(RqbitTransportDeclaration)` (and `declared_inner_families()` returns `{ RqbitTransportInnerFamilyKind::Hashing }`).
//!
//! Branches (`RqbitTransportDeclaration::narrow_for_holder_settings`):
//! - `BRANCH-DECL-NARROW-WIDENING-REFUSED`: Condition: `!settings.holder_scope().is_narrower_or_equal_to(&self.holder_scope)`, `settings.max_peer_connections_per_object() > self.max_peer_connections_per_object`, `settings.max_total_peer_connections() > self.max_total_peer_connections`, `settings.call_deadline_millis() > self.call_deadline_millis`, `settings.retry_backoff_ceiling_millis() > self.retry_backoff_ceiling_millis`, or `settings.max_retry_attempts() > self.max_retry_attempts`.
//!   Decision: enforces monotonic holder-scope least-authority narrowing, refusing any capability or operational-bound widening relative to `self`. Dependency: `RqbitTransportSettings` accessors from [`crate::settings`], `TransportHolderScope::is_narrower_or_equal_to` from [`transport_port::declaration`].
//!   Outcome: returns `Err(RqbitTransportDeclarationError::HolderScopeWidening)` or `Err(RqbitTransportDeclarationError::OperationalLimitWidening { field, parent_limit, requested_limit })`.
//! - `BRANCH-DECL-NARROW-VALID`: Condition: `settings.holder_scope().is_narrower_or_equal_to(&self.holder_scope)` and every operational bound in `settings` is less than or equal to the corresponding bound in `self`.
//!   Decision: preserves `self.member_declaration` and `self.inner_hashing_selection` while narrowing `holder_scope` and operational bounds into a `HolderScoped` `RqbitTransportDeclaration`. Dependency: `RqbitTransportSettings` accessors from [`crate::settings`].
//!   Outcome: returns `Ok(RqbitTransportDeclaration)` with `scope_kind() == RqbitTransportDeclarationScopeKind::HolderScoped`.
//!
//! Branches (`RqbitTransportDeclaration::admits_stage_plan_params`):
//! - `BRANCH-DECL-PLAN-SCOPE-OR-LOCATOR-REFUSED`: Condition: `execution_scope` is `IdempotencyScopeKind::SagaRun`, `IdempotencyScopeKind::SagaCompensation`, or `IdempotencyScopeKind::SagaFinalizer`, or `plan_params.locator_kind() == SwarmLocatorKind::MerkleStreamNative`.
//!   Decision: refuses irreversible saga scopes under `TransportFinalityProfile::NonIrreversible` and refuses V2-reserved `SwarmLocatorKind::MerkleStreamNative` before adapter construction (`SW-01@v3`, `SW-06@v2`). Dependency: `TransportStagePlanParams::locator_kind` from [`transport_port::declaration`].
//!   Outcome: returns `Err(RqbitTransportDeclarationError::ExecutionScopeDisallowed { execution_scope })` or `Err(RqbitTransportDeclarationError::PlanLocatorUnsupported { locator_kind })`.
//! - `BRANCH-DECL-PLAN-HOLDER-SCOPE-REFUSED`: Condition: `execution_scope` is `StageExecution` or `InnerFamilyCall`, `plan_params.locator_kind()` is `SwarmLocatorKind::BitTorrentV1`, and `!self.holder_scope.permits_stage_plan_params(*plan_params)`.
//!   Decision: enforces holder-scoped least-authority admission across operation kind, object kind, locator kind, and peer dial policy. Dependency: `TransportHolderScope::permits_stage_plan_params`, `TransportStagePlanParams::{operation_kind, target_form, locator_kind, peer_dial_policy}` from [`transport_port::declaration`].
//!   Outcome: returns `Err(RqbitTransportDeclarationError::PlanScopeRefused { operation_kind, object_kind, locator_kind, peer_dial_policy })`.
//! - `BRANCH-DECL-PLAN-ADMITTED`: Condition: `execution_scope` is `StageExecution` or `InnerFamilyCall`, `plan_params.locator_kind()` is `SwarmLocatorKind::BitTorrentV1`, and `self.holder_scope.permits_stage_plan_params(*plan_params)` returns `true`.
//!   Decision: confirms the stage plan lies strictly inside this declaration's admitted capability and holder-scope envelope (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`). Dependency: `TransportHolderScope::permits_stage_plan_params` from [`transport_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`declare_rqbit_transport`):
//! - `BRANCH-DECLARE-STATIC-FULL-CAPABILITY`: Condition: `payload` is `DeclareRqbitTransportPayload::StaticFullCapability`.
//!   Decision: constructs the unnarrowed `TransportDeclaration` via `TransportDeclaration::from_admitted`, full `BitTorrentV1`-only `TransportHolderScope` via `TransportHolderScope::from_admitted`, and `RqbitInnerHashingSelection::fixed_v1()` with ceiling operational bounds from [`crate::settings`]. Dependency: `TransportDeclaration::from_admitted`, `TransportHolderScope::from_admitted` from [`transport_port::declaration`], `RqbitInnerHashingSelection::fixed_v1`.
//!   Outcome: returns `RqbitTransportDeclaration` with `scope_kind() == RqbitTransportDeclarationScopeKind::StaticFullCapability`, `member_id() == TransportIdentifier::Rqbit`, and `declared_inner_families() == { RqbitTransportInnerFamilyKind::Hashing }`.
//! - `BRANCH-DECLARE-HOLDER-SCOPED`: Condition: `payload` is `DeclareRqbitTransportPayload::HolderScoped(settings)`.
//!   Decision: constructs the static full-capability `TransportDeclaration` via `TransportDeclaration::from_admitted` and `RqbitInnerHashingSelection::fixed_v1()` and binds `settings.holder_scope().clone()` alongside the admitted operational bounds from `settings` (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`). Dependency: `TransportDeclaration::from_admitted` from [`transport_port::declaration`], `RqbitTransportSettings` accessors from [`crate::settings`], `RqbitInnerHashingSelection::fixed_v1`.
//!   Outcome: returns `RqbitTransportDeclaration` with `scope_kind() == RqbitTransportDeclarationScopeKind::HolderScoped`, `holder_scope() == settings.holder_scope()`, and operational bounds matching `settings`.
//!
//! Branches (`RqbitTransportDeclarationError::fmt` for `std::fmt::Display` and `RqbitTransportDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECL-ERROR-DISPLAY-SECRET-FREE`: Condition: any `RqbitTransportDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret bounds, wire codes, and canonical identifier spellings (`<Identifier>::name`) with zero raw secret bytes and zero vendor error strings. Dependency: `<Identifier>::name` across local identifiers, [`boundary_wrappers::idempotency_primitives`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`hashing_port::declaration`], and [`transport_port::declaration`].
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECL-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source` is queried on any `RqbitTransportDeclarationError` variant.
//!   Decision: exhaustive `match` confirms every declaration refusal originates locally in `declaration` with zero wrapped upstream error. Dependency: none.
//!   Outcome: returns `None`.

mod identifiers;
mod impl_declaration;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration;
#[cfg(test)]
mod test_errors;
#[cfg(test)]
mod test_narrow_and_plan;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_TOTAL_PEER_CONNECTIONS,
};

use self::impl_declaration::{build_static_full_holder_scope, build_static_member_declaration};

/// Primary four-slot declaration producer for `adapter-transport-rqbit`, infallibly emitting
/// either the unnarrowed static catalog capability ceiling or a holder-scoped declaration bound to
/// admitted [`crate::settings::RqbitTransportSettings`].
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED, BRANCH-DECL-NARROW-VALID, BRANCH-DECL-PLAN-ADMITTED
/// // Contract: declare_rqbit_transport produces StaticFullCapability and HolderScoped declarations, narrows monotonically, and admits BitTorrentV1 StageExecution plans inside holder_scope.
/// // Arrange: fieldless deps/params, admitted default settings from "{}", and a BitTorrentV1 AcquireVerifiedPieces stage plan.
/// // Act: produce StaticFullCapability declaration, narrow it to admitted settings, and check admits_stage_plan_params.
/// // Assert: narrowed declaration equals HolderScoped declaration, declares inner Hashing family, and admits the stage plan.
/// use adapter_transport_rqbit::declaration::{
///     DeclareRqbitTransportDeps, DeclareRqbitTransportParams, DeclareRqbitTransportPayload,
///     RqbitTransportDeclarationError, RqbitTransportDeclarationScopeKind,
///     RqbitTransportInnerFamilyKind, declare_rqbit_transport,
/// };
/// use adapter_transport_rqbit::settings::admit_rqbit_transport_settings_json_bytes;
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use transport_port::declaration::{
///     AdmittedTransportStagePlanParams, TransportDialingOperationKind, TransportIdentifier,
///     TransportObjectKind, TransportObjectTargetForm, TransportPeerDialPolicy,
///     TransportStageOperationPlan, TransportStagePlanParams,
/// };
///
/// // Arrange
/// let deps = DeclareRqbitTransportDeps {};
/// let params = DeclareRqbitTransportParams {};
/// let settings = admit_rqbit_transport_settings_json_bytes(b"{}")
///     .expect("empty JSON object must admit defaults");
/// let plan_params = TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
///     operation_plan: TransportStageOperationPlan::Dialing {
///         operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
///         peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
///     },
///     target_form: TransportObjectTargetForm {
///         object_kind: TransportObjectKind::DeploymentCiphertext,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         merkle_codec_kind: MerkleCodecKind::FieldFrame,
///         geometry_form: PieceGeometryForm::FieldFrame {
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             extent_width: ExtentWireWidth::SixtyFour,
///         },
///     },
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
/// });
///
/// // Act
/// let static_decl = declare_rqbit_transport(
///     &deps,
///     params,
///     DeclareRqbitTransportPayload::StaticFullCapability,
/// );
/// let narrowed = static_decl.narrow_for_holder_settings(&settings)?;
/// let direct_holder = declare_rqbit_transport(
///     &deps,
///     params,
///     DeclareRqbitTransportPayload::HolderScoped(settings),
/// );
/// let plan_admission =
///     narrowed.admits_stage_plan_params(&plan_params, IdempotencyScopeKind::StageExecution);
///
/// // Assert
/// assert_eq!(static_decl.member_id(), TransportIdentifier::Rqbit);
/// assert_eq!(
///     static_decl.scope_kind(),
///     RqbitTransportDeclarationScopeKind::StaticFullCapability
/// );
/// assert_eq!(narrowed, direct_holder);
/// assert!(narrowed.declared_inner_families().contains(&RqbitTransportInnerFamilyKind::Hashing));
/// assert_eq!(plan_admission, Ok(()));
/// # Ok::<(), RqbitTransportDeclarationError>(())
/// ```
#[must_use]
pub fn declare_rqbit_transport(
    deps: &DeclareRqbitTransportDeps,
    params: DeclareRqbitTransportParams,
    payload: DeclareRqbitTransportPayload,
) -> DeclareRqbitTransportReturn {
    let DeclareRqbitTransportDeps {} = *deps;
    let DeclareRqbitTransportParams {} = params;

    let member_declaration = build_static_member_declaration();
    let inner_hashing_selection = RqbitInnerHashingSelection::fixed_v1();

    match payload {
        DeclareRqbitTransportPayload::StaticFullCapability => RqbitTransportDeclaration {
            scope_kind: RqbitTransportDeclarationScopeKind::StaticFullCapability,
            member_declaration,
            holder_scope: build_static_full_holder_scope(),
            inner_hashing_selection,
            max_peer_connections_per_object: MAX_PEER_CONNECTIONS_PER_OBJECT,
            max_total_peer_connections: MAX_TOTAL_PEER_CONNECTIONS,
            call_deadline_millis: MAX_CALL_DEADLINE_MILLIS,
            retry_backoff_ceiling_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            max_retry_attempts: MAX_RETRY_ATTEMPTS,
        },
        DeclareRqbitTransportPayload::HolderScoped(settings) => RqbitTransportDeclaration {
            scope_kind: RqbitTransportDeclarationScopeKind::HolderScoped,
            member_declaration,
            holder_scope: settings.holder_scope().clone(),
            inner_hashing_selection,
            max_peer_connections_per_object: settings.max_peer_connections_per_object(),
            max_total_peer_connections: settings.max_total_peer_connections(),
            call_deadline_millis: settings.call_deadline_millis(),
            retry_backoff_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_retry_attempts: settings.max_retry_attempts(),
        },
    }
}
