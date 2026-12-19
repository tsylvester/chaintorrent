//! Swarm transport member identifier, root-to-locator translation products, independent ciphertext and per-parameter-set header-sidecar swarm transfer envelopes, streaming-Merkle-verified piece output products, and transport member declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This leaf folder sits at the root of `transport-port` with zero process-boundary dependencies and zero leaked vendor or torrent-engine handles.
//! It defines the closed member, operation, object-kind, cross-slot relation, verification-authority, finality, and crash-repetition identifiers, closed bounded form descriptors with explicit input-slot inheritance projections, `bytes64`-root-to-locator translation products, independent ciphertext and per-live-parameter-set header-sidecar transfer envelopes, streaming-Merkle-verified piece output products, holder-scoped least-authority capabilities, static member declarations, and `test-support` multi-sample seeded `proptest` form builders plus shrinking malformed and out-of-bound generators with persisted regression replay exchanged across `transport-port` and its adapters (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`), passing strictly typed data objects across family boundaries without sharing any engine handle with peer discovery.
//!
//! Requirements:
//! - `SW-01@v3`
//! - `SW-06@v2`
//! - `EC-02@v3`
//!
//! Coupled: `protocol_products::merkle_commitment`, `hashing_port::call`, `transport_port::port`, `transport_port::call`, `transport_port::port_substitute`, `seed_host_port::declaration`, `seed_host_port::call`
//!
//! Architectural surface and owned types:
//! - Bounds and domain-customization constants:
//!   - `MAX_TRANSPORT_LOCATOR_SET_COUNT` (`8`, bounding multi-homed compatible `SwarmLocatorProduct` entries attached to one swarm object transfer envelope so multi-homed `BitTorrentV1` and reserved `MerkleStreamNative` locators compose for one `bytes64` object root without unbounded locator-list allocation).
//!   - `MAX_TRANSPORT_CANDIDATE_PEERS` (`256`, bounding source-tagged Layer-2 `CandidatePeerProduct` endpoints injected into one transfer envelope so concurrent multi-source discovery batches stay memory-bounded ahead of dialing).
//!   - `MAX_TRANSPORT_PIECE_BATCH_COUNT` (`1_024`, bounding requested or verified pieces per transfer or translation batch — `16 MiB` at `16 KiB` minimum piece width or four `4 MiB` post-quantum piece groups — so outside-fed piece vectors stay bounded and larger transfers window across resumable batch calls).
//!   - `MAX_VERIFIED_SLICES_PER_PIECE` (`16`, bounding contiguous `MerkleVerifiedSliceProduct` frames composing one `VerifiedTransportPiece` so CAN pieces exceeding `MAX_VERIFIED_SLICE_BYTES` (`1 MiB`) from [`protocol_products::merkle_commitment`] up to `16 MiB` decompose into `1 MiB`-capped verified streaming slices without unbounded slice vectors).
//!   - `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES` (`16_777_216`, `16 MiB`, exact product `MAX_VERIFIED_SLICES_PER_PIECE * MAX_VERIFIED_SLICE_BYTES`, capping single-piece verified byte buffering and matching `MAX_OUTCOME_PAYLOAD_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION` (`b"chaintorrent.transport-port.envelope.v1"`, non-empty `39`-byte `NIST SP 800-185` `KMAC256` customization label within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`) from [`boundary_wrappers::secret_wrapper`] isolating `transport-port` envelope fingerprints from all other family ports).
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (reserving `0_u8` outside `ALL` so zero-initialized memory never aliases a valid closed variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `TransportDomain` (`Domain`, `MemberIdentifier`, `ObjectKind`, `OperationKind`, `InputSlot`, `SlotRelation`, `VerificationAuthority`, `FinalityProfile`, `CrashRepetitionPolicy`, `PostAdmissionRefusalCapability`, `CapabilityField`, `PeerDialPolicy`, `DialingOperationKind`; spellings `"domain"`, `"member_identifier"`, `"object_kind"`, `"operation_kind"`, `"input_slot"`, `"slot_relation"`, `"verification_authority"`, `"finality_profile"`, `"crash_repetition_policy"`, `"post_admission_refusal_capability"`, `"capability_field"`, `"peer_dial_policy"`, `"dialing_operation_kind"`, wire codes `1_u8..=13_u8`) typing unknown-spelling and unknown-wire-code boundary refusals without holding closed-set domain names as raw text.
//!   - `TransportIdentifier` (`Rqbit`, spelling `"rqbit"`, wire code `1_u8`; enumerating solely real shipped `transport-port` adapter members with zero mock or unshipped placeholder variants so every composition-root exhaustive `match` wires a cohesive `ITransportPort` package, while `SwarmLocatorKind::MerkleStreamNative` from [`protocol_products::swarm_locators`] reserves native Merkle-streaming locator forms on form descriptors and declarations without future port-surface breakage).
//!   - `TransportObjectKind` (`DeploymentCiphertext`, `HeaderSidecar`, `RootScopedCiphertext`; spellings `"deployment_ciphertext"`, `"header_sidecar"`, `"root_scoped_ciphertext"`, wire codes `1_u8..=3_u8`, with `const fn merkle_object_role(self) -> MerkleObjectRole` mapping `DeploymentCiphertext` and `RootScopedCiphertext` to `MerkleObjectRole::Ciphertext` and `HeaderSidecar` to `MerkleObjectRole::Sidecar`, and `const fn locator_scope(self) -> SwarmLocatorScope` mapping onto `DeploymentCiphertext`, `DeploymentSidecar`, and `RootOnly`; restricting swarm transport strictly to opaque ciphertext and independent per-live-parameter-set header-sidecar objects so unencrypted plaintext or claim-set roots never cross `transport-port`).
//!   - `TransportOperationKind` (`TranslateRootToLocator`, `AcquireVerifiedPieces`, `StageVerifiedObjectForSeeding`; spellings `"translate_root_to_locator"`, `"acquire_verified_pieces"`, `"stage_verified_object_for_seeding"`, wire codes `1_u8..=3_u8`, naming the cohesive capabilities every `ITransportPort` implementer provides whole, with `const fn uses_network_peers(self) -> bool` returning `false` on `TranslateRootToLocator` and `true` on `AcquireVerifiedPieces` and `StageVerifiedObjectForSeeding`).
//!   - `TransportInputSlot` (`ObjectTarget`, `Outboard`, `VerifiedPieces`, `SwarmLocators`, `CandidatePeers`; spellings `"object_target"`, `"outboard"`, `"verified_pieces"`, `"swarm_locators"`, `"candidate_peers"`, wire codes `1_u8..=5_u8`, naming the input slots from which output form descriptors inherit properties).
//!   - `TransportSlotRelation` (`TargetAndOutboardShareSchemeAndRoot`, `TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent`, `TargetAndLocatorsShareScopeIdentitiesAndRoot`, `TargetAndCandidatePeersShareSchemeAndRoot`, `VerifiedPiecesCoverRequestedGeometrySpans`; spellings `"target_and_outboard_share_scheme_and_root"`, `"target_and_verified_slices_share_role_scheme_root_and_extent"`, `"target_and_locators_share_scope_identities_and_root"`, `"target_and_candidate_peers_share_scheme_and_root"`, `"verified_pieces_cover_requested_geometry_spans"`, wire codes `1_u8..=5_u8`, naming the mandatory cross-slot invariants declared on `TransportDeclaration` and enforced across fold provenance and receipt validation).
//!   - `TransportPieceVerificationAuthority` (`StreamingMerkleRootOnly`, spelling `"streaming_merkle_root_only"`, wire code `1_u8`, recording that legacy transport-layer piece hashes such as BitTorrent v1 SHA-1 are compatibility framing only and every piece must verify against its authenticated `bytes64` `MerkleRoot` under `CommitmentSchemeId` before emission).
//!   - `TransportFinalityProfile` (`NonIrreversible`, spelling `"non_irreversible"`, wire code `1_u8`, with `const fn performs_irreversible_side_effect(self) -> bool` returning `false` because durable holding-reason pin/evict custody and lease reconciliation reside in `seed-host-port`, while `transport-port` performs non-irreversible swarm transfer and root-to-locator translation).
//!   - `TransportCrashRepetitionPolicy` (`IdempotentRetryableByPieceWindow`, spelling `"idempotent_retryable_by_piece_window"`, wire code `1_u8`, recording that interrupted transfers repeat safely across bounded missing-piece windows without durable single-use input custody).
//!   - `TransportPostAdmissionRefusalCapability` (`CanRaiseValueOrPreEffectFailure`, spelling `"can_raise_value_or_pre_effect_failure"`, wire code `1_u8`, with `const fn can_raise_post_admission_refusal(self) -> bool` returning `true` because untrusted remote peers can serve corrupted pieces or disconnect after plan admission, raising `ValueRefusal` or `PreEffectFailure` with zero unauthenticated partial data exposed).
//!   - `TransportCapabilityField` (`AllowedOperations`, `AllowedObjectKinds`, `AllowedLocatorKinds`, `AllowedPeerDialPolicies`, `SupportedOperations`, `AcceptedObjectKinds`, `AcceptedCommitmentSchemes`, `AcceptedLocatorKinds`, `AcceptedMerkleCodecs`, `AcceptedSwarmCodecs`, `AcceptedGeometryForms`, `AcceptedPeerDialPolicies`, `RequiredSlotRelations`):
//!     Carries spellings `"allowed_operations"`, `"allowed_object_kinds"`, `"allowed_locator_kinds"`, `"allowed_peer_dial_policies"`, `"supported_operations"`, `"accepted_object_kinds"`, `"accepted_commitment_schemes"`, `"accepted_locator_kinds"`, `"accepted_merkle_codecs"`, `"accepted_swarm_codecs"`, `"accepted_geometry_forms"`, `"accepted_peer_dial_policies"`, and `"required_slot_relations"` with wire codes `1_u8..=13_u8`, naming the holder-scope and member-declaration capability-set fields as a closed identifier.
//!   - `TransportPeerDialPolicy` (`LocalNetworkAdmitted`, `GlobalUnicastAdmitted`; spellings `"local_network_admitted"`, `"global_unicast_admitted"`, wire codes `1_u8`, `2_u8`, domain `TransportDomain::PeerDialPolicy`, with `const fn into_candidate_peer_policy(self) -> CandidatePeerPolicy` mapping infallibly onto bogon-filtered `CandidatePeerPolicy` variants from [`protocol_products::swarm_locators`] so `CandidatePeerPolicy::ObservedUnfiltered` is unrepresentable in typed stage-plan, holder-scope, and member-declaration constructors).
//!   - `TransportDialingOperationKind` (`AcquireVerifiedPieces`, `StageVerifiedObjectForSeeding`; spellings `"acquire_verified_pieces"`, `"stage_verified_object_for_seeding"`, wire codes `1_u8`, `2_u8`, domain `TransportDomain::DialingOperationKind`, with `const fn into_operation_kind(self) -> TransportOperationKind` and total consuming narrowing `const fn narrow(operation_kind: TransportOperationKind) -> TransportDialingOperationNarrowing` over closed sum `TransportDialingOperationNarrowing` — `TranslationOnly(TransportOperationKind)` on `TranslateRootToLocator` and `Dialing(TransportDialingOperationKind)` on `AcquireVerifiedPieces` and `StageVerifiedObjectForSeeding`).
//!   - Public named two-arm admission return aliases (`Result<<Identifier>, TransportDeclarationError>`): `TransportDomainAdmissionReturn`, `TransportIdentifierAdmissionReturn`, `TransportObjectKindAdmissionReturn`, `TransportOperationKindAdmissionReturn`, `TransportInputSlotAdmissionReturn`, `TransportSlotRelationAdmissionReturn`, `TransportPieceVerificationAuthorityAdmissionReturn`, `TransportFinalityProfileAdmissionReturn`, `TransportCrashRepetitionPolicyAdmissionReturn`, `TransportPostAdmissionRefusalCapabilityAdmissionReturn`, `TransportCapabilityFieldAdmissionReturn`, `TransportPeerDialPolicyAdmissionReturn`, and `TransportDialingOperationKindAdmissionReturn`.
//! - Closed bounded form descriptors and explicit input-slot inheritance projections (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from member declarations and `TransportStagePlanParams` with zero runtime payload values:
//!   - `TransportFieldOrigin` (`InputSlot(TransportInputSlot)`, `StagePlanParams`, `MemberDeclaration`) and `TransportOutputFieldInheritance { pub object_kind_origin: TransportFieldOrigin, pub commitment_scheme_origin: TransportFieldOrigin, pub merkle_codec_origin: TransportFieldOrigin, pub geometry_form_origin: TransportFieldOrigin, pub locator_kind_origin: TransportFieldOrigin, pub swarm_codec_origin: TransportFieldOrigin }` recording per output form which input slot (`TransportInputSlot::ObjectTarget` or `TransportInputSlot::SwarmLocators`) or plan parameter fixes each output form property.
//!   - `TransportObjectTargetForm { pub object_kind: TransportObjectKind, pub commitment_scheme_id: CommitmentSchemeId, pub merkle_codec_kind: MerkleCodecKind, pub geometry_form: PieceGeometryForm }` (`ALL` of `96` closed combinations across [`protocol_products::piece_geometry`] and [`protocol_products::merkle_commitment`]) exposing deterministic slot-form projections:
//!     `const fn deployment_id_form(self) -> Option<DeploymentIdFormDescriptor>` (`Some(CanonicalBytes64)` on `DeploymentCiphertext` and `HeaderSidecar`, `None` on `RootScopedCiphertext`), `const fn parameter_set_digest_form(self) -> Option<ParameterSetDigestFormDescriptor>` (`Some(CanonicalBytes64)` strictly on `HeaderSidecar`, `None` otherwise), `const fn merkle_root_form(self) -> MerkleRootForm` (`Ciphertext` or `Sidecar`), `const fn merkle_outboard_form(self) -> MerkleOutboardForm` (`Ciphertext` or `Sidecar`), `const fn merkle_verified_slice_form(self) -> MerkleVerifiedSliceForm` (`Ciphertext` or `Sidecar`), and `const fn expected_swarm_locator_form(self, locator_kind: SwarmLocatorKind, swarm_codec_kind: SwarmCodecKind) -> SwarmLocatorForm`.
//!   - `TransportLocatorTranslationForm { pub target_form: TransportObjectTargetForm, pub locator_kind: SwarmLocatorKind, pub swarm_codec_kind: SwarmCodecKind }` (`ALL` of `384` closed combinations) exposing `const fn swarm_locator_form(self) -> SwarmLocatorForm` and `const fn field_inheritance(self) -> TransportOutputFieldInheritance` (inheriting `target_form` fields from `TransportInputSlot::ObjectTarget` and `locator_kind`/`swarm_codec_kind` from `TransportFieldOrigin::StagePlanParams`).
//!   - `TransportTransferEnvelopeForm` (`TranslateRootToLocator { target_form: TransportObjectTargetForm, emitted_locator_kind: SwarmLocatorKind, emitted_swarm_codec_kind: SwarmCodecKind }`, `AcquireVerifiedPieces { target_form: TransportObjectTargetForm, accepted_locator_kind: SwarmLocatorKind, swarm_codec_kind: SwarmCodecKind, candidate_peer_policy: CandidatePeerPolicy }`, `StageVerifiedObjectForSeeding { target_form: TransportObjectTargetForm, locator_kind: SwarmLocatorKind, swarm_codec_kind: SwarmCodecKind, candidate_peer_policy: CandidatePeerPolicy }`):
//!     Exposes `const fn operation_kind(self) -> TransportOperationKind`, `const fn target_form(self) -> TransportObjectTargetForm`, `const fn locator_form(self) -> SwarmLocatorForm`, and `const fn candidate_peer_form(self) -> Option<CandidatePeerForm>`.
//!   - `TransportVerifiedOutputForm` (`LocatorTranslation(TransportLocatorTranslationForm)`, `VerifiedPieceBatch { target_form: TransportObjectTargetForm, locator_kind: SwarmLocatorKind, swarm_codec_kind: SwarmCodecKind }`, `StagedSeedReceipt { target_form: TransportObjectTargetForm, locator_kind: SwarmLocatorKind, swarm_codec_kind: SwarmCodecKind }`; `ALL` of `1_152` closed combinations):
//!     Exposes `const fn operation_kind(self) -> TransportOperationKind`, `const fn target_form(self) -> TransportObjectTargetForm`, `const fn locator_form(self) -> SwarmLocatorForm`, and `const fn field_inheritance(self) -> TransportOutputFieldInheritance` (inheriting `locator_kind` and `swarm_codec_kind` from `TransportInputSlot::SwarmLocators` on `VerifiedPieceBatch` and `StagedSeedReceipt`).
//! - Owned swarm object targets, root-to-locator translation products, and streaming-Merkle-verified piece products (`Clone`, `Debug`, `PartialEq`, `Eq`), keeping validated fields private and delegating canonical wire conformance exclusively to [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`] without reimplementing wire framing:
//!   - `SwarmObjectIdentity` (`DeploymentCiphertext { deployment_id: DeploymentId }`, `HeaderSidecar { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest }`, `RootScopedCiphertext`, exposing `const fn object_kind(&self) -> TransportObjectKind`) and `SwarmObjectTarget`:
//!     - Separates deployment ciphertext from each live parameter set's independent header-sidecar swarm object (`FF-04` registry-assigned `DeploymentId` and per-set `ParameterSetDigest` from [`protocol_products::deployment_identity`]) while admitting content-root-only ciphertext addressing (`RootScopedCiphertext`) for root-keyed multi-homed swarm transfers (`SW-01`, `EC-02`).
//!     - Constructed exclusively via `SwarmObjectTarget::try_new(params: SwarmObjectTargetConstructorParams) -> SwarmObjectTargetTryNewReturn` (`Result<SwarmObjectTarget, TransportDeclarationError>`) and validated on receipt via `SwarmObjectTarget::validate_receipt(&self, params: ValidateSwarmObjectTargetParams) -> ValidateSwarmObjectTargetReturn` (`Result<SwarmObjectTargetView, TransportDeclarationError>`), exposing `form(&self) -> TransportObjectTargetForm`, `identity(&self) -> &SwarmObjectIdentity`, `object_root_product(&self) -> &MerkleRootProduct`, `piece_geometry_product(&self) -> &PieceGeometryProduct`, `decoded_root(&self) -> MerkleRoot`, `total_byte_length(&self) -> u64`, `piece_size_bytes(&self) -> u32`, and `piece_count(&self) -> u64`.
//!     - Enforces `u64` streaming extent ceiling (`AddressableExtent::total_bytes_u64()` returning `Some(total_byte_length)`, refusing `ExtentWireWidth::TwoFiftySix` extents above `u64::MAX` because `MerkleOutboardView` and `MerkleVerifiedSliceView` in [`protocol_products::merkle_commitment`] frame tree byte lengths in `64`-bit `u64le` prefixes) and `piece_size.bytes() <= MAX_TRANSPORT_PIECE_PAYLOAD_BYTES` (`16 MiB`, bounding per-piece buffering ahead of verification).
//!   - `VerifiedTransportPiece` and closed two-arm `VerifiedPieceBatchPayload` (`EmptyObjectRootLeaf { root_leaf_slice: MerkleVerifiedSliceProduct }`, `Pieces { pieces: Vec<VerifiedTransportPiece> }`):
//!     - `VerifiedTransportPiece` pairs a validated `PieceIndex` (`piece_index < piece_count` via `PieceGeometry::resolve_piece` from [`protocol_products::piece_geometry`], refusing out-of-range piece indices at the transport boundary rather than resolving offsets) with `1..=MAX_VERIFIED_SLICES_PER_PIECE` contiguous, non-overlapping `MerkleVerifiedSliceProduct` frames from [`protocol_products::merkle_commitment`] whose decoded `MerkleVerifiedSliceView` ranges cover the exact `PieceSpan` `[piece_byte_offset .. piece_byte_offset + piece_byte_length)` under the deployment's Option C1 `CommitmentSchemeId` (`CtMerkle512_4kV1` or `Blake3Bao1k`) within `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`.
//!     - Constructed exclusively via `VerifiedTransportPiece::try_new(params: VerifiedTransportPieceConstructorParams) -> VerifiedTransportPieceTryNewReturn` (`Result<VerifiedTransportPiece, TransportDeclarationError>`), exposing `target_form(&self) -> TransportObjectTargetForm`, `object_root(&self) -> MerkleRoot`, `piece_index(&self) -> PieceIndex`, `piece_byte_offset(&self) -> u64`, `piece_byte_length(&self) -> u32`, `verified_slices(&self) -> &[MerkleVerifiedSliceProduct]`, `validate_receipt(&self, params: ValidateVerifiedTransportPieceParams<'_>) -> ValidateVerifiedTransportPieceReturn` (`Result<VerifiedTransportPieceView, TransportDeclarationError>`), and `reassemble_verified_bytes(&self) -> ReassembleVerifiedPieceReturn` (`Result<Vec<u8>, TransportDeclarationError>`).
//!     - `VerifiedPieceBatchPayload` separates `0`-byte swarm objects (`total_byte_length == 0` and `piece_count == 0`, authenticated by a single `0`-byte `EmptyObjectRootLeaf` `MerkleVerifiedSliceProduct` `EC-02`) from non-empty swarm objects (`total_byte_length >= 1` and `piece_count >= 1`, carrying `1..=MAX_TRANSPORT_PIECE_BATCH_COUNT` `VerifiedTransportPiece` entries in strictly ascending non-duplicate `PieceIndex` order), validated via `VerifiedPieceBatchPayload::validate_for_target(&self, params: ValidateVerifiedPieceBatchParams<'_>) -> ValidateVerifiedPieceBatchReturn` (`Result<VerifiedPieceBatchPayloadView, TransportDeclarationError>`).
//!   - `TransportLocatorTranslationProduct`:
//!     - Pairs a validated `SwarmObjectTarget` with its adapter-translated `SwarmLocatorProduct` from [`protocol_products::swarm_locators`] under `TransportLocatorTranslationForm`, constructed exclusively via `TransportLocatorTranslationProduct::try_new(params: TransportLocatorTranslationConstructorParams) -> TransportLocatorTranslationTryNewReturn` (`Result<TransportLocatorTranslationProduct, TransportDeclarationError>`) and validated via `TransportLocatorTranslationProduct::validate_receipt(&self, params: ValidateTransportLocatorTranslationParams) -> ValidateTransportLocatorTranslationReturn` (`Result<TransportLocatorTranslationView, TransportDeclarationError>`).
//!     - Enforces exact `(SwarmLocatorScope, DeploymentId, ParameterSetDigest, MerkleRoot)` agreement between `SwarmObjectTarget` and `SwarmLocatorView::target` so a ciphertext locator or another parameter set's sidecar locator can never bind to the wrong `SwarmObjectTarget` (`SW-01`, `EC-02`), exposing `form(&self) -> TransportLocatorTranslationForm`, `target(&self) -> &SwarmObjectTarget`, and `locator(&self) -> &SwarmLocatorProduct`.
//! - Per-object swarm transfer input envelopes and verified output products (`Clone`, `Debug`, `PartialEq`, `Eq`), each addressing one independent ciphertext or per-live-parameter-set header-sidecar swarm object (`SW-01`, `SW-06`, `EC-02`):
//!   - `RootToLocatorTranslationEnvelope` (`RootToLocatorTranslationEnvelopeConstructorParams`, `ValidateRootToLocatorEnvelopeParams`, `RootToLocatorTranslationEnvelopeView`, `RootToLocatorTranslationEnvelopeTryNewReturn`, `ValidateRootToLocatorEnvelopeReturn`):
//!     Pairs `target: SwarmObjectTarget`, `outboard: MerkleOutboardProduct`, complete `verified_payload: VerifiedPieceBatchPayload` covering every piece `0..target.piece_count()` (or `EmptyObjectRootLeaf` when `total_byte_length == 0`), and `relay_hint_uri: Option<String>` (refused on `SwarmLocatorKind::BitTorrentV1` so no unused hint field is silently ignored, and validated on `SwarmLocatorKind::MerkleStreamNative` via `SwarmLocatorProduct::try_new` from [`protocol_products::swarm_locators`] enforcing `MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES` and DNS-only relay authority with zero raw `ip:port` literals), enabling adapter-owned translation from authenticated `bytes64` object bytes into a transport-specific `SwarmLocatorProduct`.
//!   - `PieceAcquisitionSelection` (`EmptyObjectRootLeaf`, `MissingPieces { piece_indices: Vec<PieceIndex> }`) and `PieceAcquisitionTransferEnvelope` (`PieceAcquisitionEnvelopeConstructorParams`, `ValidatePieceAcquisitionEnvelopeParams`, `PieceAcquisitionEnvelopeView`, `PieceAcquisitionEnvelopeTryNewReturn`, `ValidatePieceAcquisitionEnvelopeReturn`):
//!     - Pairs `target: SwarmObjectTarget`, non-empty deduplicated `locators: Vec<SwarmLocatorProduct>` (`1..=MAX_TRANSPORT_LOCATOR_SET_COUNT`, all matching `accepted_locator_form` and `target` so multi-homed locators share one swarm object `EC-02`), resumable `selection: PieceAcquisitionSelection` (`EmptyObjectRootLeaf` when `piece_count == 0`, or `1..=MAX_TRANSPORT_PIECE_BATCH_COUNT` strictly ascending `PieceIndex`es `< piece_count` so interrupted transfers resume only still-missing pieces `SW-06`), and `candidate_peers: Vec<CandidatePeerProduct>` (`0..=MAX_TRANSPORT_CANDIDATE_PEERS` deduplicated by `CandidatePeerDeduplicationKey`, matching `target.decoded_root()` and `candidate_peer_policy` in `{LocalNetworkAdmitted, GlobalUnicastAdmitted}`).
//!     - Refuses `CandidatePeerPolicy::ObservedUnfiltered` so raw bogon-bearing discovery observations must pass peer-admission filtering before reaching a dialing transport adapter.
//!   - `ObjectSeedingTransferEnvelope` (`ObjectSeedingEnvelopeConstructorParams`, `ValidateObjectSeedingEnvelopeParams`, `ObjectSeedingEnvelopeView`, `ObjectSeedingEnvelopeTryNewReturn`, `ValidateObjectSeedingEnvelopeReturn`):
//!     Pairs `target: SwarmObjectTarget`, deduplicated `locators: Vec<SwarmLocatorProduct>` (`1..=MAX_TRANSPORT_LOCATOR_SET_COUNT`), `outboard: MerkleOutboardProduct` matching `target`, `verified_payload: VerifiedPieceBatchPayload` (full or resumed incremental verified piece batch `SW-06`), and `candidate_peers: Vec<CandidatePeerProduct>` (`0..=MAX_TRANSPORT_CANDIDATE_PEERS` under `{LocalNetworkAdmitted, GlobalUnicastAdmitted}`).
//!   - Unified input envelope `TransportTransferEnvelope` (`TranslateRootToLocator(RootToLocatorTranslationEnvelope)`, `AcquireVerifiedPieces(PieceAcquisitionTransferEnvelope)`, `StageVerifiedObjectForSeeding(ObjectSeedingTransferEnvelope)`):
//!     - Exposes `form(&self) -> TransportTransferEnvelopeForm`, `operation_kind(&self) -> TransportOperationKind`, `target(&self) -> &SwarmObjectTarget`, and `validate_receipt(&self, params: ValidateTransportTransferEnvelopeParams) -> ValidateTransportTransferEnvelopeReturn` (`Result<TransportTransferEnvelopeView, TransportDeclarationError>`).
//!     - Exposes `compute_envelope_fingerprint(&self, params: TransportFingerprintParams<'_>) -> TransportFingerprintReturn` (`Result<InputFingerprint, TransportDeclarationError>` over `TransportFingerprintParams<'a> { pub digest_key: &'a [u8], pub secret_context: Option<&'a SecretWrapper> }`), delegating optional secret binding to `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] and finalizing `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`] under `TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION`.
//!   - `VerifiedPieceAcquisitionOutput` (`VerifiedPieceAcquisitionOutputConstructorParams`, `ValidateVerifiedPieceAcquisitionOutputParams`, `ValidateAcquisitionOutputAgainstRequestParams<'a>`, `VerifiedPieceAcquisitionOutputView`, `VerifiedPieceAcquisitionOutputTryNewReturn`, `ValidateVerifiedPieceAcquisitionOutputReturn`):
//!     Holds `form: TransportVerifiedOutputForm` (`VerifiedPieceBatch`), `target: SwarmObjectTarget`, `active_locator: SwarmLocatorProduct`, `verified_payload: VerifiedPieceBatchPayload`, and `remaining_unfetched_piece_count: u64` (`<= target.piece_count().checked_sub(delivered_piece_count)`), with `validate_against_request` verifying that `target` matches `request.target()`, `request.locators()` contains `active_locator`, and `verified_payload` delivers the exact requested `PieceAcquisitionSelection` with zero unauthenticated partial bytes (`SW-01`, `SW-06`, `EC-02`).
//!   - `VerifiedSeedStagingOutput` (`VerifiedSeedStagingOutputConstructorParams`, `ValidateVerifiedSeedStagingOutputParams`, `ValidateSeedStagingOutputAgainstRequestParams<'a>`, `VerifiedSeedStagingOutputView`, `VerifiedSeedStagingOutputTryNewReturn`, `ValidateVerifiedSeedStagingOutputReturn`):
//!     Holds `form: TransportVerifiedOutputForm` (`StagedSeedReceipt`), `target: SwarmObjectTarget`, deduplicated `registered_locators: Vec<SwarmLocatorProduct>` (`1..=MAX_TRANSPORT_LOCATOR_SET_COUNT`), `staged_piece_count: u64` (`<= target.piece_count()`), and `complete_object_staged: bool` (`staged_piece_count == target.piece_count()`), with `validate_against_request` confirming `target` and `registered_locators` match `request` and `staged_piece_count` is at least the batch's staged piece count.
//!   - Unified family output `TransportFamilyOutput` (`LocatorTranslated(TransportLocatorTranslationProduct)`, `VerifiedPiecesAcquired(VerifiedPieceAcquisitionOutput)`, `ObjectStagedForSeeding(VerifiedSeedStagingOutput)`) exposing `form(&self) -> TransportVerifiedOutputForm`, `operation_kind(&self) -> TransportOperationKind`, and `validate_receipt(&self, params: ValidateTransportFamilyOutputParams) -> ValidateTransportFamilyOutputReturn` (`Result<TransportFamilyOutputView, TransportDeclarationError>`).
//! - Stage plan parameters, per-call execution context, holder-scoped least-authority capabilities, and static member declaration (exposing both fallible boundary `try_new` constructors and compile-time-valid infallible typed-state constructors with zero runtime checks, `unwrap`, `expect`, or `panic!`):
//!   - `TransportStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; boundary `TransportStagePlanParams::try_new(params: TransportStagePlanParamsConstructorParams) -> TransportStagePlanParamsTryNewReturn` and infallible `const fn TransportStagePlanParams::from_operation_plan(params: AdmittedTransportStagePlanParams) -> TransportStagePlanParams`):
//!     Accepts `AdmittedTransportStagePlanParams { pub operation_plan: TransportStageOperationPlan, pub target_form: TransportObjectTargetForm, pub locator_kind: SwarmLocatorKind, pub swarm_codec_kind: SwarmCodecKind }` over closed sum `TransportStageOperationPlan` (`TranslateRootToLocator` and `Dialing { operation_kind: TransportDialingOperationKind, peer_dial_policy: TransportPeerDialPolicy }`), holding private `operation_kind`, `target_form`, `locator_kind`, `swarm_codec_kind`, and `peer_dial_policy` (`None` on `TranslateRootToLocator`, `Some(LocalNetworkAdmitted | GlobalUnicastAdmitted)` on dialing operations) and projecting `expected_input_form(self) -> TransportTransferEnvelopeForm` and `computed_output_form(self) -> TransportVerifiedOutputForm`.
//!   - `TransportExecutionContext { pub idempotency_key: StageIdempotencyKey }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying the caller-issued `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`].
//!   - `TransportHolderScope` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; boundary `TransportHolderScope::try_new(params: TransportHolderScopeConstructorParams) -> TransportHolderScopeTryNewReturn` and infallible `TransportHolderScope::from_admitted(params: AdmittedTransportHolderScopeParams) -> TransportHolderScope` over `AdmittedTransportHolderScopeParams { pub operation_scope: TransportHolderOperationScope, pub first_object_kind: TransportObjectKind, pub additional_object_kinds: BTreeSet<TransportObjectKind>, pub first_locator_kind: SwarmLocatorKind, pub additional_locator_kinds: BTreeSet<SwarmLocatorKind> }` and closed sum `TransportHolderOperationScope` — `TranslationOnly` and `Dialing { first_dialing_operation: TransportDialingOperationKind, additional_operations: BTreeSet<TransportOperationKind>, first_peer_dial_policy: TransportPeerDialPolicy, additional_peer_dial_policies: BTreeSet<TransportPeerDialPolicy> }`):
//!     Scopes each constructed adapter handle to a holder's non-empty `allowed_operations: BTreeSet<TransportOperationKind>`, `allowed_object_kinds: BTreeSet<TransportObjectKind>`, `allowed_locator_kinds: BTreeSet<SwarmLocatorKind>`, and `allowed_peer_dial_policies: BTreeSet<CandidatePeerPolicy>` (required empty when `allowed_operations` contains solely `TranslateRootToLocator`, required non-empty within `{LocalNetworkAdmitted, GlobalUnicastAdmitted}` when network operations are permitted), exposing `permits_operation`, `permits_stage_plan_params`, and `is_narrower_or_equal_to(&self, parent: &TransportHolderScope) -> bool` so holders never widen their handle's authority.
//!   - `TransportDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; boundary `TransportDeclaration::try_new(params: TransportDeclarationConstructorParams) -> TransportDeclarationTryNewReturn` and infallible `TransportDeclaration::from_admitted(params: AdmittedTransportDeclarationParams) -> TransportDeclaration` over `AdmittedTransportDeclarationParams` pairing `identifier`, non-empty `(first_*, additional_*)` `BTreeSet`s for object kinds, commitment schemes, locator kinds, Merkle codecs, swarm codecs, geometry forms, and `TransportPeerDialPolicy` policies, and execution-profile identifiers while deriving `supported_operations` from `TransportOperationKind::ALL` and `required_slot_relations` from `TransportSlotRelation::ALL`):
//!     Declares `identifier: TransportIdentifier`, cohesive `supported_operations: BTreeSet<TransportOperationKind>` (requiring all of `TransportOperationKind::ALL`), non-empty `accepted_object_kinds: BTreeSet<TransportObjectKind>`, `accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>`, `accepted_locator_kinds: BTreeSet<SwarmLocatorKind>`, `accepted_merkle_codecs: BTreeSet<MerkleCodecKind>`, `accepted_swarm_codecs: BTreeSet<SwarmCodecKind>`, `accepted_geometry_forms: BTreeSet<PieceGeometryForm>`, and `accepted_peer_dial_policies: BTreeSet<CandidatePeerPolicy>` (within `{LocalNetworkAdmitted, GlobalUnicastAdmitted}`),
//!     all mandatory `required_slot_relations: BTreeSet<TransportSlotRelation>` (`TransportSlotRelation::ALL`), `verification_authority: TransportPieceVerificationAuthority` (`StreamingMerkleRootOnly`), `finality_profile: TransportFinalityProfile` (`NonIrreversible`), `crash_repetition_policy: TransportCrashRepetitionPolicy` (`IdempotentRetryableByPieceWindow`), and `post_admission_refusal_capability: TransportPostAdmissionRefusalCapability` (`CanRaiseValueOrPreEffectFailure`).
//! - Uniquely owned thread-safe error `TransportDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero shared variant prefix or suffix):
//!   - Upstream dependency, identifier, and arithmetic variants: `SecretWrapper(SecretWrapperError)`, `IdempotencyPrimitives(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, `PieceGeometry(PieceGeometryError)`, `MerkleCommitment(MerkleCommitmentError)`, `SwarmLocators(SwarmLocatorsError)` (each surfaced unchanged via `std::error::Error::source`), `UnknownIdentifierName { domain: TransportDomain, unrecognized_name: String }`, `UnknownWireCode { domain: TransportDomain, wire_code: u8 }`, and `CheckedArithmeticOverflow`.
//!   - Target variants: `TargetFormMismatch { expected_form: TransportObjectTargetForm, actual_form: TransportObjectTargetForm }`, `ObjectIdentityKindMismatch { expected_kind: TransportObjectKind, actual_kind: TransportObjectKind }`, `ExtentExceedsStreamingU64Ceiling { total_bytes: u128 }`, and `PieceSizeExceedsTransportCeiling { piece_size_bytes: u32, max_piece_payload_bytes: usize }`.
//!   - Verified-piece and batch variants: `EmptyVerifiedSliceList`, `VerifiedSliceCountExceedsMaximum { actual_count: usize, max_count: usize }`, `VerifiedPiecePayloadExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `VerifiedSliceRootOrExtentDisagreement { expected_total_bytes: u64, actual_total_bytes: u64 }`, `NonContiguousVerifiedSliceWindow { expected_slice_start: u64, actual_slice_start: u64 }`, `IncompleteVerifiedPieceSpan { expected_piece_bytes: u32, actual_verified_bytes: u32 }`, `EmptyObjectRequiresRootLeafPayload { actual_piece_count: u64 }`, `NonEmptyObjectRequiresPieceBatch`, `NonZeroPayloadOnEmptyObjectRootLeaf { actual_bytes: usize }`, `EmptyPieceBatch`, `PieceBatchCountExceedsMaximum { actual_count: usize, max_count: usize }`, and `NonAscendingPieceBatchOrder { previous_piece_index: u64, offending_piece_index: u64 }`.
//!   - Translation and locator-set variants: `LocatorTranslationFormMismatch { expected_form: TransportLocatorTranslationForm, actual_form: TransportLocatorTranslationForm }`, `LocatorTargetBindingDisagreement`, `TransferEnvelopeFormMismatch { expected_form: TransportTransferEnvelopeForm, actual_form: TransportTransferEnvelopeForm }`, `OutboardRootOrExtentDisagreement { expected_total_bytes: u64, actual_total_bytes: u64 }`, `TranslationRequiresCompleteObjectPieces { expected_piece_count: u64, actual_piece_count: usize }`, `RelayHintForbiddenOnBitTorrentLocator`, `EmptyLocatorSet`, `LocatorSetExceedsMaximum { actual_count: usize, max_count: usize }`, and `DuplicateSwarmLocatorInSet`.
//!   - Selection and peer-policy variants: `EmptyMissingPieceSelection`, `MissingPieceSelectionExceedsMaximum { actual_count: usize, max_count: usize }`, `NonAscendingMissingPieceSelection { previous_piece_index: u64, offending_piece_index: u64 }`, `UnfilteredCandidatePeerPolicyForbidden`, `PeerDialPolicyForbiddenOnTranslation`, `MissingPeerDialPolicyForNetworkOperation { operation_kind: TransportOperationKind }`, `CandidatePeerCountExceedsMaximum { actual_count: usize, max_count: usize }`, `CandidatePeerRootDisagreement`, and `DuplicateCandidatePeerEndpoint`.
//!   - Output validation variants: `VerifiedOutputFormMismatch { expected_form: TransportVerifiedOutputForm, actual_form: TransportVerifiedOutputForm }`, `OutputTargetMismatch`, `ActiveLocatorAbsentFromRequest`, `DeliveredPiecesDoNotMatchRequestedSelection`, `RemainingUnfetchedPieceCountInvalid { piece_count: u64, delivered_count: u64, reported_remaining: u64 }`, `RegisteredLocatorsMismatch`, `StagedPieceCountExceedsObjectPieceCount { piece_count: u64, staged_piece_count: u64 }`, `CompleteObjectStagedFlagInconsistent { piece_count: u64, staged_piece_count: u64, complete_object_staged: bool }`, and `StagedPieceCountBelowDelivered { staged_piece_count: u32, delivered_piece_count: u32 }`.
//!   - Holder-scope and declaration variants: `EmptyDeclaredCapabilitySet { field: TransportCapabilityField }`, `NonCohesiveOperationSet { missing_operation: TransportOperationKind }`, `IncompleteDeclaredSlotRelations { missing_relation: TransportSlotRelation }`, `PeerDialPoliciesRequiredWhenNetworkOperationsPermitted`, and `PeerDialPoliciesForbiddenOnTranslationOnlyScope`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned struct, boundary `try_new` constructor-params struct, infallible `Admitted*Params` struct (`AdmittedTransportStagePlanParams`, `AdmittedTransportHolderScopeParams`, `AdmittedTransportDeclarationParams`), receipt-validation params struct (taking handed borrows such as `&'a SwarmObjectTarget`, `&'a PieceAcquisitionTransferEnvelope`, `&'a ObjectSeedingTransferEnvelope`, `&'a [u8]`, and `Option<&'a SecretWrapper>` ahead of `overrides`), view struct, `TransportStagePlanParams`, `TransportExecutionContext`, `TransportHolderScope`, `TransportDeclaration`, `TransportFormSampleParams { pub seed: [u8; 32], pub samples_per_form: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, with `TransportFormSampleParamsOverrides` and `build_transport_form_sample_params`), plus single-instance `build_transport_transfer_envelope` and `build_transport_family_output`.
//!   - Multi-sample deterministic seeded `proptest` form builders and boundary-sample batch emitters (`arb_swarm_object_target_for_form`, `arb_swarm_object_target`, `arb_transport_transfer_envelope_for_form`, `arb_transport_transfer_envelope`, `arb_transport_family_output_for_form`, `arb_transport_family_output`, `arb_transport_family_output_for_envelope`, `build_transport_transfer_envelope_form_samples`, and `build_transport_family_output_form_samples`):
//!     Cover all closed `TransportObjectTargetForm`, admitted `TransportTransferEnvelopeForm` (`CandidatePeerPolicy` in `{LocalNetworkAdmitted, GlobalUnicastAdmitted}`), and `TransportVerifiedOutputForm` variants, exact declared bounds (`0`-byte `EmptyObjectRootLeaf`, single-piece, `MAX_TRANSPORT_LOCATOR_SET_COUNT`, `MAX_TRANSPORT_CANDIDATE_PEERS`, `MAX_TRANSPORT_PIECE_BATCH_COUNT`, `MAX_VERIFIED_SLICES_PER_PIECE`, and `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES` within the `u64` streaming extent ceiling), and seeded interior ranges, with `arb_transport_family_output_for_envelope` emitting request-consistent outputs for relational output checks.
//!   - Shrinking malformed and out-of-bound `proptest` generators (`arb_malformed_swarm_object_target_for_form`, `arb_malformed_transport_transfer_envelope_for_form`, `arb_malformed_transport_transfer_envelope`, `arb_malformed_transport_family_output_for_form`, `arb_malformed_transport_family_output`, and `arb_mismatched_transport_output_for_envelope`) paired with deterministic persisted minimal regression fixtures (`malformed_transport_transfer_envelope_regression_fixtures` and `malformed_transport_family_output_regression_fixtures`) replayed ahead of seeded generation with `FileFailurePersistence`:
//!     Wrap malformed upstream product wrappers (`arb_malformed_deployment_id` and `arb_malformed_parameter_set_digest` from [`protocol_products::deployment_identity`], `arb_malformed_piece_geometry_product` from [`protocol_products::piece_geometry`], `arb_malformed_merkle_root_product`, `arb_malformed_merkle_outboard_product`, and `arb_malformed_merkle_verified_slice_product` from [`protocol_products::merkle_commitment`], and `arb_malformed_swarm_locator_product_for_form` and `arb_malformed_candidate_peer_product_for_form` from [`protocol_products::swarm_locators`]),
//!     `ExtentWireWidth::TwoFiftySix` extents exceeding `u64::MAX`, cross-slot root/extent/identity/locator/peer disagreements, `CandidatePeerPolicy::ObservedUnfiltered`, non-ascending or duplicate `PieceIndex` orders, forbidden or invalid relay hints, and counts just outside declared bounds (`0` or `MAX_TRANSPORT_LOCATOR_SET_COUNT + 1` locators, `MAX_TRANSPORT_CANDIDATE_PEERS + 1` peers, `0` or `MAX_TRANSPORT_PIECE_BATCH_COUNT + 1` pieces, `0` or `MAX_VERIFIED_SLICES_PER_PIECE + 1` slices, and per-piece payloads exceeding `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`) under valid `TransportObjectTargetForm`, `TransportTransferEnvelopeForm`, and `TransportVerifiedOutputForm` descriptors.
//!
//! Branches (closed identifier projections and narrowings: `name`, `wire_code`, `merkle_object_role`, `locator_scope`, `uses_network_peers`, `performs_irreversible_side_effect`, `can_raise_post_admission_refusal`, `into_candidate_peer_policy`, `into_operation_kind`, and `TransportDialingOperationKind::narrow`):
//! - `BRANCH-IDENTIFIER-SPELLING@v2`: Condition: any closed variant of `TransportDomain`, `TransportIdentifier`, `TransportObjectKind`, `TransportOperationKind`, `TransportInputSlot`, `TransportSlotRelation`, `TransportPieceVerificationAuthority`, `TransportFinalityProfile`, `TransportCrashRepetitionPolicy`, `TransportPostAdmissionRefusalCapability`, `TransportCapabilityField`, `TransportPeerDialPolicy`, or `TransportDialingOperationKind` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's canonical static spelling.
//! - `BRANCH-IDENTIFIER-WIRE-CODE@v2`: Condition: any closed variant of the thirteen closed identifier enums in `declaration` is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-DOMAIN-PROJECTION@v2`: Condition: `TransportObjectKind` is queried for `merkle_object_role` or `locator_scope`, `TransportOperationKind` for `uses_network_peers`, `TransportFinalityProfile` for `performs_irreversible_side_effect`, `TransportPostAdmissionRefusalCapability` for `can_raise_post_admission_refusal`, `TransportPeerDialPolicy` for `into_candidate_peer_policy`, or `TransportDialingOperationKind` for `into_operation_kind`.
//!   Decision: exhaustive `match` projects `TransportObjectKind` onto `MerkleObjectRole` (`Ciphertext` or `Sidecar`) and `SwarmLocatorScope` (`DeploymentCiphertext`, `DeploymentSidecar`, or `RootOnly`), maps `TranslateRootToLocator` to `false` and network operations to `true`, maps `NonIrreversible` to `false`, maps `CanRaiseValueOrPreEffectFailure` to `true`, maps `TransportPeerDialPolicy` onto bogon-filtered `CandidatePeerPolicy`, and maps `TransportDialingOperationKind` onto network `TransportOperationKind`. Dependency: none. Outcome: returns the projected `MerkleObjectRole`, `SwarmLocatorScope`, `bool`, `CandidatePeerPolicy`, or `TransportOperationKind`.
//! - `BRANCH-DIALING-OPERATION-NARROWING`: Condition: `TransportDialingOperationKind::narrow(operation_kind)` consumes any `TransportOperationKind`. Decision: single exhaustive `match` partitions `TranslateRootToLocator` into `TransportDialingOperationNarrowing::TranslationOnly(TransportOperationKind::TranslateRootToLocator)` and `AcquireVerifiedPieces` / `StageVerifiedObjectForSeeding` into `TransportDialingOperationNarrowing::Dialing(TransportDialingOperationKind)` with zero runtime re-checks. Dependency: none. Outcome: returns `TransportDialingOperationNarrowing`.
//!
//! Branches (`try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across all thirteen closed identifier enums in `declaration`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2`: Condition: boundary `name` equals a spelling in the target identifier's `ALL` slice. Decision: total spelling comparison across `ALL` locates the unique variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice. Decision: spelling scan exhausts `ALL` without a match. Dependency: `<Identifier>::name`. Outcome: returns `Err(TransportDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice. Decision: total wire-code comparison across `ALL` selects the owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: wire-code check refuses unrecognized code fail-closed at the boundary. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(TransportDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (form-descriptor projections and input-slot inheritance on `TransportObjectTargetForm`, `TransportLocatorTranslationForm`, `TransportTransferEnvelopeForm`, `TransportVerifiedOutputForm`, and `SwarmObjectIdentity::object_kind`):
//! - `BRANCH-FORM-DESCRIPTOR-SLOT-PROJECTION`: Condition: any closed `TransportObjectTargetForm`, `TransportLocatorTranslationForm`, `TransportTransferEnvelopeForm`, `TransportVerifiedOutputForm`, or `SwarmObjectIdentity` value is queried for its projected slot form descriptors or operation/object kind.
//!   Decision: exhaustive `match` deterministically projects `DeploymentIdFormDescriptor`, `ParameterSetDigestFormDescriptor`, `MerkleRootForm`, `MerkleOutboardForm`, `MerkleVerifiedSliceForm`, `SwarmLocatorForm`, `Option<CandidatePeerForm>`, `TransportOperationKind`, or `TransportObjectKind` without reading runtime payload values.
//!   Dependency: `TransportObjectKind::locator_scope`, `TransportObjectTargetForm::expected_swarm_locator_form`.
//!   Outcome: returns the exact projected closed form descriptor or identifier.
//! - `BRANCH-OUTPUT-FORM-INHERITANCE`: Condition: `TransportLocatorTranslationForm::field_inheritance` or `TransportVerifiedOutputForm::field_inheritance` is queried during fold or acceptance analysis.
//!   Decision: binds `object_kind_origin`, `commitment_scheme_origin`, `merkle_codec_origin`, and `geometry_form_origin` to `TransportFieldOrigin::InputSlot(TransportInputSlot::ObjectTarget)`, and binds `locator_kind_origin` and `swarm_codec_origin` to `TransportFieldOrigin::StagePlanParams` on `LocatorTranslation` or `TransportFieldOrigin::InputSlot(TransportInputSlot::SwarmLocators)` on `VerifiedPieceBatch` and `StagedSeedReceipt`.
//!   Dependency: none.
//!   Outcome: returns `TransportOutputFieldInheritance`.
//!
//! Branches (`SwarmObjectTarget::try_new`, `SwarmObjectTarget::validate_receipt`, and metadata accessors):
//! - `BRANCH-TARGET-FORM-MISMATCH`: Condition: on `validate_receipt`, `self.form != params.accepted_form`.
//!   Decision: refuses target whose `TransportObjectTargetForm` disagrees with `params.accepted_form` ahead of product receipt decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(TransportDeclarationError::TargetFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-TARGET-IDENTITY-KIND-MISMATCH`: Condition: `identity.object_kind() != form.object_kind`.
//!   Decision: refuses mismatched `(form.object_kind, identity)` pairing ahead of receipt decoding.
//!   Dependency: `SwarmObjectIdentity::object_kind`.
//!   Outcome: returns `Err(TransportDeclarationError::ObjectIdentityKindMismatch { expected_kind: form.object_kind, actual_kind: identity.object_kind() })`.
//! - `BRANCH-TARGET-IDENTITY-PRODUCT-REFUSAL`: Condition: `identity` is `DeploymentCiphertext` or `HeaderSidecar` and `DeploymentId::decode_receipt` or `ParameterSetDigest::decode_receipt` under `CanonicalBytes64` returns `Err(error)`.
//!   Decision: delegates `bytes64` deployment and parameter-set identity conformance to [`protocol_products::deployment_identity`] and propagates any refusal unchanged.
//!   Dependency: `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(TransportDeclarationError::DeploymentIdentity(error))`.
//! - `BRANCH-TARGET-MERKLE-ROOT-REFUSAL`: Condition: `object_root.decode_receipt` under `form.merkle_root_form()` (`Ciphertext` or `Sidecar`) returns `Err(error)`.
//!   Decision: delegates authenticated `bytes64` root conformance and `MerkleObjectRole` enforcement to [`protocol_products::merkle_commitment`].
//!   Dependency: `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(TransportDeclarationError::MerkleCommitment(error))`.
//! - `BRANCH-TARGET-GEOMETRY-DECODE-REFUSAL`: Condition: `piece_geometry.decode_receipt` under `form.geometry_form` returns `Err(error)`.
//!   Decision: delegates CAN piece, piece-group, counter-layout, and extent conformance to [`protocol_products::piece_geometry`].
//!   Dependency: `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(TransportDeclarationError::PieceGeometry(error))`.
//! - `BRANCH-TARGET-EXTENT-EXCEEDS-U64`: Condition: decoded `geometry.addressable_extent().total_bytes_u64()` returns `None` (`total_bytes > u128::from(u64::MAX)`).
//!   Decision: refuses extents exceeding `u64::MAX` because `MerkleOutboardView` and `MerkleVerifiedSliceView` frame streaming tree lengths in `64`-bit `u64le` headers.
//!   Dependency: `AddressableExtent::total_bytes_u64` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(TransportDeclarationError::ExtentExceedsStreamingU64Ceiling { total_bytes })`.
//! - `BRANCH-TARGET-PIECE-SIZE-EXCEEDS-CEILING`: Condition: `usize::try_from(geometry.piece_size().bytes())` overflows or exceeds `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES` (`16_777_216`).
//!   Decision: refuses oversized piece widths exceeding the transport per-piece payload ceiling ahead of untrusted peer buffering.
//!   Dependency: `PieceSize::bytes` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(TransportDeclarationError::PieceSizeExceedsTransportCeiling { piece_size_bytes: geometry.piece_size().bytes(), max_piece_payload_bytes: MAX_TRANSPORT_PIECE_PAYLOAD_BYTES })`.
//! - `BRANCH-TARGET-VALID`: Condition: `identity` matches `form.object_kind`, all constituent `DeploymentId`, `ParameterSetDigest`, `MerkleRootProduct`, and `PieceGeometryProduct` wrappers pass receipt decoding, `total_bytes <= u128::from(u64::MAX)`, and `piece_size_bytes <= MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`.
//!   Decision: records validated private fields on `SwarmObjectTarget` (`form`, `identity`, `object_root_product`, `piece_geometry_product`, `decoded_root`, `total_byte_length`, `piece_size_bytes`, `piece_count`) and projects `SwarmObjectTargetView`.
//!   Dependency: `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `MerkleRootProduct::decode_receipt`, `PieceGeometryProduct::decode_receipt`.
//!   Outcome: `try_new` returns `Ok(SwarmObjectTarget)` and `validate_receipt` returns `Ok(SwarmObjectTargetView)`.
//!
//! Branches (`VerifiedTransportPiece::try_new`, `validate_receipt`, `reassemble_verified_bytes`, and `VerifiedPieceBatchPayload::validate_for_target`):
//! - `BRANCH-PIECE-TARGET-OR-INDEX-REFUSAL`: Condition: `target` fails `SwarmObjectTarget::validate_receipt` under `expected_target_form`, or `geometry.resolve_piece(ResolvePieceSpanParams { piece_index })` fails (including `piece_index >= piece_count` or `piece_count == 0`).
//!   Decision: refuses invalid targets and out-of-range piece indices at the transport boundary rather than computing unchecked offsets.
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `PieceGeometry::resolve_piece` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(TransportDeclarationError)` or `Err(TransportDeclarationError::PieceGeometry(error))` unchanged.
//! - `BRANCH-PIECE-SLICE-COUNT-OUT-OF-BOUNDS`: Condition: `verified_slices.is_empty()` or `verified_slices.len() > MAX_VERIFIED_SLICES_PER_PIECE` (`16`).
//!   Decision: rejects empty or unbounded verified-slice vectors before slice decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(TransportDeclarationError::EmptyVerifiedSliceList)` or `Err(TransportDeclarationError::VerifiedSliceCountExceedsMaximum { actual_count: verified_slices.len(), max_count: MAX_VERIFIED_SLICES_PER_PIECE })`.
//! - `BRANCH-PIECE-SLICE-DECODE-OR-ROOT-REFUSAL@v2`: Condition: any `MerkleVerifiedSliceProduct` in `verified_slices` fails `decode_receipt` under `target_form.merkle_verified_slice_form()` (including `V1`/`V2` encoding-version, proof geometry, or boundary-leaf witness byte-length mismatches), or decodes to `root != target.decoded_root()` or `total_byte_length != target.total_byte_length()`.
//!   Decision: delegates streaming Merkle slice framing, proof geometry, and boundary-leaf witness checks to [`protocol_products::merkle_commitment`] and enforces exact `(MerkleRoot, total_byte_length)` binding to `target`.
//!   Dependency: `MerkleVerifiedSliceProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(TransportDeclarationError::MerkleCommitment(error))` unchanged or `Err(TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement { expected_total_bytes: target.total_byte_length(), actual_total_bytes })`.
//! - `BRANCH-PIECE-SLICE-WINDOW-OR-SPAN-REFUSAL`: Condition: decoded slices pass root/extent checks, and checked byte accumulation exceeds `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`, overflows `u64`/`u32`/`usize`, has `slice_view.slice_start != expected_running_offset` (gap, overlap, or wrong starting offset relative to `piece_span.byte_offset`), or totals `actual_verified_bytes != piece_span.byte_length`.
//!   Decision: enforces contiguous gap-free `PieceSpan` coverage using `u64::try_from`, `u32::try_from`, and `checked_add` with zero bare arithmetic operators.
//!   Dependency: `MerkleVerifiedSliceProduct::decode_receipt`.
//!   Outcome: returns `Err(TransportDeclarationError::VerifiedPiecePayloadExceedsMaximum { .. })`, `Err(TransportDeclarationError::NonContiguousVerifiedSliceWindow { .. })`, `Err(TransportDeclarationError::IncompleteVerifiedPieceSpan { .. })`, or `Err(TransportDeclarationError::CheckedArithmeticOverflow)`.
//! - `BRANCH-PIECE-VALID-AND-REASSEMBLE@v2`: Condition: `piece_index < piece_count` and `1..=MAX_VERIFIED_SLICES_PER_PIECE` slices decode under `target_form.merkle_verified_slice_form()` with matching `(MerkleRoot, total_byte_length)` and exact contiguous `PieceSpan` coverage within `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`.
//!   Decision: stores validated private piece fields (`try_new`), projects `VerifiedTransportPieceView` (`validate_receipt`), or concatenates verified `view.slice_bytes` only in order into an exact `piece_byte_length`-byte buffer (`reassemble_verified_bytes`), excluding `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` boundary-leaf witness bytes.
//!   Dependency: `PieceGeometry::resolve_piece`, `MerkleVerifiedSliceProduct::decode_receipt`.
//!   Outcome: returns `Ok(VerifiedTransportPiece)`, `Ok(VerifiedTransportPieceView)`, or `Ok(Vec<u8>)`.
//! - `BRANCH-BATCH-EMPTY-OBJECT-MISMATCH-OR-SLICE-REFUSAL`: Condition: `EmptyObjectRootLeaf` is paired with a target where `piece_count > 0`, `Pieces` is paired with a target where `piece_count == 0`, or `root_leaf_slice` fails `decode_receipt`, disagrees with `(target.decoded_root(), 0_u64)`, or carries non-empty `slice_bytes`.
//!   Decision: enforces exact `0`-byte root-leaf versus non-empty piece-batch partitioning (`EC-02`).
//!   Dependency: `MerkleVerifiedSliceProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(TransportDeclarationError::EmptyObjectRequiresRootLeafPayload { .. })`, `Err(TransportDeclarationError::NonEmptyObjectRequiresPieceBatch)`, `Err(TransportDeclarationError::MerkleCommitment(error))`, `Err(TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement { .. })`, or `Err(TransportDeclarationError::NonZeroPayloadOnEmptyObjectRootLeaf { .. })`.
//! - `BRANCH-BATCH-PIECES-BOUNDS-OR-ORDER-REFUSAL`: Condition: `Pieces` on a non-empty target has `pieces.is_empty()`, `pieces.len() > MAX_TRANSPORT_PIECE_BATCH_COUNT` (`1_024`), any element failing `VerifiedTransportPiece::validate_receipt`, or any adjacent pair satisfying `previous.piece_index().index() >= current.piece_index().index()`.
//!   Decision: enforces bounded batch size, per-piece streaming Merkle conformance, and strictly ascending non-duplicate `PieceIndex` ordering.
//!   Dependency: `VerifiedTransportPiece::validate_receipt`, `PieceIndex::index` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(TransportDeclarationError::EmptyPieceBatch)`, `Err(TransportDeclarationError::PieceBatchCountExceedsMaximum { .. })`, element `Err(error)`, or `Err(TransportDeclarationError::NonAscendingPieceBatchOrder { .. })`.
//! - `BRANCH-BATCH-PAYLOAD-VALID`: Condition: `EmptyObjectRootLeaf` validates against a `0`-byte `SwarmObjectTarget`, or `Pieces` validates `1..=MAX_TRANSPORT_PIECE_BATCH_COUNT` strictly ascending `VerifiedTransportPiece` entries against a non-empty `SwarmObjectTarget`.
//!   Decision: projects the authenticated batch into `VerifiedPieceBatchPayloadView`.
//!   Dependency: `MerkleVerifiedSliceProduct::decode_receipt`, `VerifiedTransportPiece::validate_receipt`.
//!   Outcome: returns `Ok(VerifiedPieceBatchPayloadView)`.
//!
//! Branches (`TransportLocatorTranslationProduct::try_new` and `TransportLocatorTranslationProduct::validate_receipt`):
//! - `BRANCH-TRANSLATION-FORM-OR-DEPENDENCY-REFUSAL`: Condition: on `validate_receipt`, `self.form != params.accepted_form`, or during `try_new` / `validate_receipt` `target` fails `SwarmObjectTarget::validate_receipt` under `form.target_form` or `locator` fails `SwarmLocatorProduct::decode_receipt` under `form.swarm_locator_form()`.
//!   Decision: refuses mismatched translation form descriptor before decoding and propagates target or [`protocol_products::swarm_locators`] receipt refusals unchanged.
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(TransportDeclarationError::LocatorTranslationFormMismatch { .. })`, target `Err(error)`, or `Err(TransportDeclarationError::SwarmLocators(error))`.
//! - `BRANCH-TRANSLATION-TARGET-BINDING-DISAGREEMENT`: Condition: `target` and `locator` both decode cleanly, and `locator_view.target` disagrees with `target` on `SwarmLocatorScope`, `MerkleRoot`, `DeploymentIdView` bytes, or `ParameterSetDigestView` bytes.
//!   Decision: refuses cross-object, cross-deployment, or cross-parameter-set locator bindings (`SW-01`, `EC-02`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`.
//!   Outcome: returns `Err(TransportDeclarationError::LocatorTargetBindingDisagreement)`.
//! - `BRANCH-TRANSLATION-PRODUCT-VALID`: Condition: `form` matches, `target` and `locator` decode cleanly, and `locator_view.target` binds the identical scope, identities, and `bytes64` `MerkleRoot`.
//!   Decision: constructs `TransportLocatorTranslationProduct` (`try_new`) or projects `TransportLocatorTranslationView` (`validate_receipt`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`.
//!   Outcome: returns `Ok(TransportLocatorTranslationProduct)` or `Ok(TransportLocatorTranslationView)`.
//!
//! Branches (`RootToLocatorTranslationEnvelope::try_new` and `RootToLocatorTranslationEnvelope::validate_receipt`):
//! - `BRANCH-TRANSLATION-ENVELOPE-FORM-OR-OUTBOARD-REFUSAL`: Condition: on `validate_receipt`, `self.form != params.accepted_form`, or `target` fails `SwarmObjectTarget::validate_receipt`, `outboard` fails `MerkleOutboardProduct::decode_receipt` under `target_form.merkle_outboard_form()`, or decoded `outboard_view` disagrees with `(target.decoded_root(), target.total_byte_length())`.
//!   Decision: enforces envelope form equality, delegates target and outboard receipt checks, and refuses root or extent disagreement between `target` and `outboard`.
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `MerkleOutboardProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(TransportDeclarationError::TransferEnvelopeFormMismatch { .. })`, target `Err(error)`, `Err(TransportDeclarationError::MerkleCommitment(error))`, or `Err(TransportDeclarationError::OutboardRootOrExtentDisagreement { .. })`.
//! - `BRANCH-TRANSLATION-ENVELOPE-INCOMPLETE-OR-HINT-REFUSAL`: Condition: `emitted_locator_kind == SwarmLocatorKind::BitTorrentV1` with `relay_hint_uri.is_some()`, `emitted_locator_kind == SwarmLocatorKind::MerkleStreamNative` with `relay_hint_uri` failing `SwarmLocatorProduct::try_new` validation (`MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES` and DNS-only relay authority with zero raw `ip:port` literals), `verified_payload` fails `validate_for_target`, or on a non-empty target `pieces.len()` differs from `usize::try_from(target.piece_count())` (omitting one or more pieces in `0..piece_count`).
//!   Decision: forbids unused relay hints on `BitTorrentV1` translations, validates `MerkleStreamNative` `relay_hint_uri` via `SwarmLocatorProduct::try_new` from [`protocol_products::swarm_locators`], and requires complete verified object coverage before an adapter computes a transport locator (`SW-01`).
//!   Dependency: `SwarmLocatorProduct::try_new` from [`protocol_products::swarm_locators`], `VerifiedPieceBatchPayload::validate_for_target`.
//!   Outcome: returns `Err(TransportDeclarationError::RelayHintForbiddenOnBitTorrentLocator)`, `Err(TransportDeclarationError::SwarmLocators(error))`, batch `Err(error)`, or `Err(TransportDeclarationError::TranslationRequiresCompleteObjectPieces { .. })`.
//! - `BRANCH-TRANSLATION-ENVELOPE-VALID`: Condition: `form` matches, `target` and `outboard` agree on `(MerkleRoot, total_byte_length)`, `relay_hint_uri` is `None` on `SwarmLocatorKind::BitTorrentV1` or passes `SwarmLocatorProduct::try_new` on `SwarmLocatorKind::MerkleStreamNative`, and `verified_payload` covers the complete authenticated object extent.
//!   Decision: constructs `RootToLocatorTranslationEnvelope` (`try_new`) or projects `RootToLocatorTranslationEnvelopeView` (`validate_receipt`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `MerkleOutboardProduct::decode_receipt`, `SwarmLocatorProduct::try_new`, `VerifiedPieceBatchPayload::validate_for_target`.
//!   Outcome: returns `Ok(RootToLocatorTranslationEnvelope)` or `Ok(RootToLocatorTranslationEnvelopeView)`.
//!
//! Branches (`PieceAcquisitionTransferEnvelope::try_new` and `PieceAcquisitionTransferEnvelope::validate_receipt`):
//! - `BRANCH-ACQUIRE-ENVELOPE-FORM-OR-POLICY-REFUSAL`: Condition: on `validate_receipt`, `self.form != params.accepted_form`, or `candidate_peer_policy == CandidatePeerPolicy::ObservedUnfiltered`, or `target` fails `SwarmObjectTarget::validate_receipt`.
//!   Decision: refuses mismatched envelope forms, forbids bogon-permissive `ObservedUnfiltered` peer policies at the transport dialing boundary, and validates `target`.
//!   Dependency: `SwarmObjectTarget::validate_receipt`.
//!   Outcome: returns `Err(TransportDeclarationError::TransferEnvelopeFormMismatch { .. })`, `Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)`, or target `Err(error)`.
//! - `BRANCH-ACQUIRE-ENVELOPE-LOCATOR-SET-REFUSAL`: Condition: `locators.is_empty()`, `locators.len() > MAX_TRANSPORT_LOCATOR_SET_COUNT` (`8`), `locators` contains duplicate `SwarmLocatorProduct` entries, any locator fails `SwarmLocatorProduct::decode_receipt` under `form.locator_form()`, or any decoded locator target disagrees with `target`.
//!   Decision: enforces bounded, deduplicated, target-bound multi-homed locator sets (`EC-02`, `SW-01`).
//!   Dependency: `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(TransportDeclarationError::EmptyLocatorSet)`, `Err(TransportDeclarationError::LocatorSetExceedsMaximum { .. })`, `Err(TransportDeclarationError::DuplicateSwarmLocatorInSet)`, `Err(TransportDeclarationError::SwarmLocators(error))`, or `Err(TransportDeclarationError::LocatorTargetBindingDisagreement)`.
//! - `BRANCH-ACQUIRE-ENVELOPE-SELECTION-REFUSAL`: Condition: `EmptyObjectRootLeaf` is paired with `piece_count > 0`, `MissingPieces` is paired with `piece_count == 0`, `piece_indices.is_empty()`, `piece_indices.len() > MAX_TRANSPORT_PIECE_BATCH_COUNT` (`1_024`), any `piece_index` fails `geometry.resolve_piece`, or any adjacent pair satisfies `previous.index() >= current.index()`.
//!   Decision: enforces bounded, strictly ascending, in-range missing-piece selection for resumable acquisition (`SW-06`).
//!   Dependency: `PieceGeometry::resolve_piece`, `PieceIndex::index` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(TransportDeclarationError::EmptyObjectRequiresRootLeafPayload { .. })`, `Err(TransportDeclarationError::NonEmptyObjectRequiresPieceBatch)`, `Err(TransportDeclarationError::EmptyMissingPieceSelection)`, `Err(TransportDeclarationError::MissingPieceSelectionExceedsMaximum { .. })`, `Err(TransportDeclarationError::PieceGeometry(error))`, or `Err(TransportDeclarationError::NonAscendingMissingPieceSelection { .. })`.
//! - `BRANCH-ACQUIRE-ENVELOPE-PEER-SET-REFUSAL`: Condition: `candidate_peers.len() > MAX_TRANSPORT_CANDIDATE_PEERS` (`256`), any peer fails `CandidatePeerProduct::decode_receipt` under `candidate_peer_form`, any decoded peer has `object_root != target.decoded_root()`, or two peers share the same `CandidatePeerDeduplicationKey`.
//!   Decision: enforces bounded, policy-admitted, root-matched, deduplicated peer-address data products with zero shared engine handle.
//!   Dependency: `CandidatePeerProduct::decode_receipt`, `CandidatePeerView::deduplication_key` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(TransportDeclarationError::CandidatePeerCountExceedsMaximum { .. })`, `Err(TransportDeclarationError::SwarmLocators(error))`, `Err(TransportDeclarationError::CandidatePeerRootDisagreement)`, or `Err(TransportDeclarationError::DuplicateCandidatePeerEndpoint)`.
//! - `BRANCH-ACQUIRE-ENVELOPE-VALID`: Condition: `form` and `candidate_peer_policy` are admitted, and `target`, `locators`, `selection`, and `candidate_peers` pass all receipt, range, ordering, and deduplication checks.
//!   Decision: constructs `PieceAcquisitionTransferEnvelope` (`try_new`) or projects `PieceAcquisitionEnvelopeView` (`validate_receipt`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`, `PieceGeometry::resolve_piece`, `CandidatePeerProduct::decode_receipt`.
//!   Outcome: returns `Ok(PieceAcquisitionTransferEnvelope)` or `Ok(PieceAcquisitionEnvelopeView)`.
//!
//! Branches (`ObjectSeedingTransferEnvelope::try_new` and `ObjectSeedingTransferEnvelope::validate_receipt`):
//! - `BRANCH-SEED-ENVELOPE-REFUSAL`: Condition: on `validate_receipt`, `self.form != params.accepted_form`, or `candidate_peer_policy == CandidatePeerPolicy::ObservedUnfiltered`, `target` fails `SwarmObjectTarget::validate_receipt`, `locators` fail `1..=MAX_TRANSPORT_LOCATOR_SET_COUNT` deduplication/decode/binding checks, `outboard` fails `MerkleOutboardProduct::decode_receipt` or `(MerkleRoot, total_byte_length)` parity, `verified_payload` fails `validate_for_target`, or `candidate_peers` fail `0..=MAX_TRANSPORT_CANDIDATE_PEERS` decode/root/deduplication checks.
//!   Decision: refuses any unauthenticated, out-of-policy, or mismatched seeding input before staging (`SW-01`, `SW-06`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `VerifiedPieceBatchPayload::validate_for_target`, `CandidatePeerProduct::decode_receipt`.
//!   Outcome: returns the specific `Err(TransportDeclarationError)` variant.
//! - `BRANCH-SEED-ENVELOPE-VALID`: Condition: `form`, `candidate_peer_policy`, `target`, `locators`, `outboard`, `verified_payload`, and `candidate_peers` pass all checks.
//!   Decision: constructs `ObjectSeedingTransferEnvelope` (`try_new`) or projects `ObjectSeedingEnvelopeView` (`validate_receipt`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `VerifiedPieceBatchPayload::validate_for_target`, `CandidatePeerProduct::decode_receipt`.
//!   Outcome: returns `Ok(ObjectSeedingTransferEnvelope)` or `Ok(ObjectSeedingEnvelopeView)`.
//!
//! Branches (`TransportTransferEnvelope::validate_receipt`, projections, and `TransportTransferEnvelope::compute_envelope_fingerprint`):
//! - `BRANCH-UNIFIED-ENVELOPE-VALIDATE-MISMATCH`: Condition: `self.form() != params.accepted_form`.
//!   Decision: refuses mismatched envelope form descriptor before inner receipt validation.
//!   Dependency: `TransportTransferEnvelope::form`.
//!   Outcome: returns `Err(TransportDeclarationError::TransferEnvelopeFormMismatch { expected_form: params.accepted_form, actual_form: self.form() })`.
//! - `BRANCH-UNIFIED-ENVELOPE-VALIDATE-DELEGATE`: Condition: `self.form() == params.accepted_form`.
//!   Decision: exhaustive `match` delegates across `TranslateRootToLocator`, `AcquireVerifiedPieces`, and `StageVerifiedObjectForSeeding` to the inner envelope's `validate_receipt`.
//!   Dependency: `RootToLocatorTranslationEnvelope::validate_receipt`, `PieceAcquisitionTransferEnvelope::validate_receipt`, `ObjectSeedingTransferEnvelope::validate_receipt`.
//!   Outcome: returns `Ok(TransportTransferEnvelopeView)` or propagates `Err(TransportDeclarationError)` unchanged.
//! - `BRANCH-ENVELOPE-FINGERPRINT-SECRET-ERROR`: Condition: `params.secret_context` is `Some(secret)` and `secret.keyed_digest(KeyedDigestParams { digest_key: params.digest_key, customization: TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION, context: &public_transcript })` returns `Err(error)`.
//!   Decision: propagates `SecretWrapperError` unchanged without copying or exposing raw secret bytes.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(TransportDeclarationError::SecretWrapper(error))`.
//! - `BRANCH-ENVELOPE-FINGERPRINT-PRIMITIVE-OR-SUCCESS@v2`: Condition: length-prefixed non-secret public transcript over the envelope's validated form wire codes, target identities/root/geometry, outboard and verified-slice commitments (framing `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` alongside `proof_bytes`, `slice_bytes`, and slice geometry coordinates), `relay_hint_uri`, locators, piece indices, and candidate peer keys is assembled within `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` (and any `Some(secret)` yields `KeyedDigest`), and `InputFingerprint::from_components` runs under `TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION`.
//!   Decision: computes deterministic `64`-byte `KMAC256` `InputFingerprint` via [`boundary_wrappers::idempotency_primitives`] (propagating `IdempotencyPrimitiveError` or `CheckedArithmeticOverflow` on bound or checked-length failure).
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)`, `Err(TransportDeclarationError::IdempotencyPrimitives(error))`, or `Err(TransportDeclarationError::CheckedArithmeticOverflow)`.
//!
//! Branches (`VerifiedPieceAcquisitionOutput`, `VerifiedSeedStagingOutput`, and `TransportFamilyOutput::validate_receipt`):
//! - `BRANCH-ACQUISITION-OUTPUT-REFUSAL`: Condition: `form` is not `VerifiedPieceBatch` (or `self.form != params.accepted_form`), `target`, `active_locator`, or `verified_payload` fails receipt/binding validation, `remaining_unfetched_piece_count` exceeds checked `target.piece_count().checked_sub(delivered_count)`, or on `validate_against_request` `target != *request.target()`, `!request.locators().contains(&active_locator)`, or delivered pieces differ from `request.selection()`.
//!   Decision: refuses unverified, unrequested, or out-of-bounds piece acquisition outputs so partial unauthenticated data never crosses `transport-port` (`SW-01`, `SW-06`, `EC-02`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`, `VerifiedPieceBatchPayload::validate_for_target`.
//!   Outcome: returns `Err(TransportDeclarationError::VerifiedOutputFormMismatch { .. })`, `Err(TransportDeclarationError::SwarmLocators(error))`, `Err(TransportDeclarationError::LocatorTargetBindingDisagreement)`, `Err(TransportDeclarationError::RemainingUnfetchedPieceCountInvalid { .. })`, `Err(TransportDeclarationError::OutputTargetMismatch)`, `Err(TransportDeclarationError::ActiveLocatorAbsentFromRequest)`, `Err(TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection)`, `Err(TransportDeclarationError::CheckedArithmeticOverflow)`, or propagated `SwarmObjectTarget::validate_receipt` or `VerifiedPieceBatchPayload::validate_for_target` `Err(error)`.
//! - `BRANCH-ACQUISITION-OUTPUT-VALID`: Condition: `form`, `target`, `active_locator`, `verified_payload`, `remaining_unfetched_piece_count`, and any supplied `request` relation checks succeed.
//!   Decision: constructs `VerifiedPieceAcquisitionOutput` (`try_new`) or projects `VerifiedPieceAcquisitionOutputView` (`validate_receipt` / `validate_against_request`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`, `VerifiedPieceBatchPayload::validate_for_target`.
//!   Outcome: returns `Ok(VerifiedPieceAcquisitionOutput)` or `Ok(VerifiedPieceAcquisitionOutputView)`.
//! - `BRANCH-SEED-STAGING-OUTPUT-REFUSAL`: Condition: `form` is not `StagedSeedReceipt` (or `self.form != params.accepted_form`), `target` or `registered_locators` fail receipt/deduplication/binding checks, `staged_piece_count > target.piece_count()`, `complete_object_staged != (staged_piece_count == target.piece_count())`, or on `validate_against_request` `target` or `registered_locators` disagree with `request` or `staged_piece_count` is smaller than `request`'s delivered piece count.
//!   Decision: enforces consistent verified seed-staging progress accounting across resumed seeding calls (`SW-06`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`.
//!   Outcome: returns `Err(TransportDeclarationError::VerifiedOutputFormMismatch { .. })`, `Err(TransportDeclarationError::EmptyLocatorSet)`, `Err(TransportDeclarationError::LocatorSetExceedsMaximum { .. })`, `Err(TransportDeclarationError::DuplicateSwarmLocatorInSet)`, `Err(TransportDeclarationError::SwarmLocators(error))`, `Err(TransportDeclarationError::LocatorTargetBindingDisagreement)`, `Err(TransportDeclarationError::StagedPieceCountExceedsObjectPieceCount { .. })`, `Err(TransportDeclarationError::CompleteObjectStagedFlagInconsistent { .. })`, `Err(TransportDeclarationError::OutputTargetMismatch)`, `Err(TransportDeclarationError::RegisteredLocatorsMismatch)`, `Err(TransportDeclarationError::StagedPieceCountBelowDelivered { .. })`, `Err(TransportDeclarationError::CheckedArithmeticOverflow)`, or propagated `SwarmObjectTarget::validate_receipt` `Err(error)`.
//! - `BRANCH-SEED-STAGING-OUTPUT-VALID`: Condition: `form`, `target`, `registered_locators`, `staged_piece_count`, `complete_object_staged`, and any supplied `request` relation checks succeed.
//!   Decision: constructs `VerifiedSeedStagingOutput` (`try_new`) or projects `VerifiedSeedStagingOutputView` (`validate_receipt` / `validate_against_request`).
//!   Dependency: `SwarmObjectTarget::validate_receipt`, `SwarmLocatorProduct::decode_receipt`.
//!   Outcome: returns `Ok(VerifiedSeedStagingOutput)` or `Ok(VerifiedSeedStagingOutputView)`.
//! - `BRANCH-FAMILY-OUTPUT-VALIDATE`: Condition: `TransportFamilyOutput::validate_receipt` compares `self.form()` against `params.accepted_form` and inspects the output variant.
//!   Decision: returns `VerifiedOutputFormMismatch` when `self.form() != params.accepted_form`, and otherwise delegates exhaustively across `LocatorTranslated`, `VerifiedPiecesAcquired`, and `ObjectStagedForSeeding`.
//!   Dependency: `TransportLocatorTranslationProduct::validate_receipt`, `VerifiedPieceAcquisitionOutput::validate_receipt`, `VerifiedSeedStagingOutput::validate_receipt`.
//!   Outcome: returns `Ok(TransportFamilyOutputView)` or propagates `Err(TransportDeclarationError)`.
//!
//! Branches (`TransportStagePlanParams::try_new`, `TransportStagePlanParams::from_operation_plan`, `expected_input_form`, and `computed_output_form`):
//! - `BRANCH-PLAN-PARAMS-POLICY-REFUSAL`: Condition: `peer_dial_policy == Some(CandidatePeerPolicy::ObservedUnfiltered)`, `operation_kind == TransportOperationKind::TranslateRootToLocator` with `peer_dial_policy.is_some()`, or `operation_kind.uses_network_peers()` with `peer_dial_policy.is_none()`. Decision: enforces operation-matched, bogon-filtered peer dial policy configuration before fold admission. Dependency: `TransportOperationKind::uses_network_peers`. Outcome: returns `Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)`, `Err(TransportDeclarationError::PeerDialPolicyForbiddenOnTranslation)`, or `Err(TransportDeclarationError::MissingPeerDialPolicyForNetworkOperation { operation_kind })`.
//! - `BRANCH-PLAN-PARAMS-VALID-AND-PROJECTIONS`: Condition: `peer_dial_policy` is `None` on `TranslateRootToLocator` or `Some(LocalNetworkAdmitted | GlobalUnicastAdmitted)` on network operations. Decision: constructs `TransportStagePlanParams` and deterministically computes `TransportTransferEnvelopeForm` (`expected_input_form`) and `TransportVerifiedOutputForm` (`computed_output_form`) without runtime payload values. Dependency: `TransportOperationKind::uses_network_peers`. Outcome: returns `Ok(TransportStagePlanParams)`, `TransportTransferEnvelopeForm`, or `TransportVerifiedOutputForm`.
//! - `BRANCH-PLAN-PARAMS-INFALLIBLE`: Condition: `TransportStagePlanParams::from_operation_plan` receives `AdmittedTransportStagePlanParams` carrying `TransportStageOperationPlan::TranslateRootToLocator` or `TransportStageOperationPlan::Dialing { operation_kind, peer_dial_policy }`. Decision: exhaustive `match` maps `operation_plan` onto `operation_kind`, `peer_dial_policy`, and `input_form` by construction with zero runtime checks, `unwrap`, `expect`, or `panic!`. Dependency: `TransportDialingOperationKind::into_operation_kind`, `TransportPeerDialPolicy::into_candidate_peer_policy`. Outcome: returns `TransportStagePlanParams`.
//!
//! Branches (`TransportHolderScope::try_new`, `TransportHolderScope::from_admitted`, `permits_operation`, `permits_stage_plan_params`, and `is_narrower_or_equal_to`):
//! - `BRANCH-HOLDER-SCOPE-TRY-NEW-REFUSAL`: Condition: `allowed_operations`, `allowed_object_kinds`, or `allowed_locator_kinds` is empty, `allowed_peer_dial_policies` contains `CandidatePeerPolicy::ObservedUnfiltered`, network operations are permitted while `allowed_peer_dial_policies.is_empty()`, or only `TranslateRootToLocator` is permitted while `!allowed_peer_dial_policies.is_empty()`. Decision: refuses empty, unfiltered, or inconsistent holder authority `BTreeSet` scopes at settings/construction time. Dependency: `TransportOperationKind::uses_network_peers`. Outcome: returns `Err(TransportDeclarationError::EmptyDeclaredCapabilitySet { .. })`, `Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)`, `Err(TransportDeclarationError::PeerDialPoliciesRequiredWhenNetworkOperationsPermitted)`, or `Err(TransportDeclarationError::PeerDialPoliciesForbiddenOnTranslationOnlyScope)`.
//! - `BRANCH-HOLDER-SCOPE-VALID-AND-CHECKS`: Condition: all capability `BTreeSet`s are valid. Decision: constructs `TransportHolderScope`; `permits_operation` and `permits_stage_plan_params` test exact `BTreeSet` membership across allowed operations, object kinds, locator kinds, and peer dial policies; `is_narrower_or_equal_to` verifies every capability set in `self` is a `BTreeSet::is_subset` of `parent` so holders never widen authority. Dependency: none. Outcome: returns `Ok(TransportHolderScope)` or `bool`.
//! - `BRANCH-HOLDER-SCOPE-INFALLIBLE`: Condition: `TransportHolderScope::from_admitted` receives `AdmittedTransportHolderScopeParams` carrying `TransportHolderOperationScope::TranslationOnly` or `TransportHolderOperationScope::Dialing` alongside non-empty `(first_*, additional_*)` object-kind and locator-kind capabilities. Decision: exhaustive `match` builds non-empty, bogon-filtered, operation-consistent capability `BTreeSet`s by construction with zero runtime checks, `unwrap`, `expect`, or `panic!`. Dependency: `TransportDialingOperationKind::into_operation_kind`, `TransportPeerDialPolicy::into_candidate_peer_policy`. Outcome: returns `TransportHolderScope`.
//!
//! Branches (`TransportDeclaration::try_new`, `TransportDeclaration::from_admitted`, and capability accessors):
//! - `BRANCH-DECLARATION-TRY-NEW-REFUSAL`: Condition: any declared capability `BTreeSet` is empty, `accepted_peer_dial_policies` contains `CandidatePeerPolicy::ObservedUnfiltered`, `supported_operations` omits any variant in `TransportOperationKind::ALL`, or `required_slot_relations` omits any variant in `TransportSlotRelation::ALL`. Decision: enforces cohesive full-trait implementation (`TransportOperationKind::ALL`), complete cross-slot relation coverage (`TransportSlotRelation::ALL`), and non-empty `BTreeSet` form capabilities with `ObservedUnfiltered` excluded. Dependency: none. Outcome: returns `Err(TransportDeclarationError::EmptyDeclaredCapabilitySet { .. })`, `Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)`, `Err(TransportDeclarationError::NonCohesiveOperationSet { .. })`, or `Err(TransportDeclarationError::IncompleteDeclaredSlotRelations { .. })`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID`: Condition: `supported_operations` covers `TransportOperationKind::ALL`, `required_slot_relations` covers `TransportSlotRelation::ALL`, and all accepted object-kind, commitment-scheme, locator-kind, codec, geometry-form, and peer-dial-policy `BTreeSet`s are non-empty and free of `ObservedUnfiltered`. Decision: constructs `TransportDeclaration` exposing `identifier`, accepted slot-form `BTreeSet`s, `required_slot_relations`, `verification_authority`, `finality_profile`, `crash_repetition_policy`, and `post_admission_refusal_capability`. Dependency: none. Outcome: returns `Ok(TransportDeclaration)`.
//! - `BRANCH-DECLARATION-INFALLIBLE`: Condition: `TransportDeclaration::from_admitted` receives `AdmittedTransportDeclarationParams`. Decision: populates `supported_operations` from `TransportOperationKind::ALL`, `required_slot_relations` from `TransportSlotRelation::ALL`, and non-empty bogon-filtered capability `BTreeSet`s from `(first_*, additional_*)` fields with zero runtime checks, `unwrap`, `expect`, or `panic!`. Dependency: `TransportPeerDialPolicy::into_candidate_peer_policy`. Outcome: returns `TransportDeclaration`.
//!
//! Branches (`TransportDeclarationError::fmt` for `std::fmt::Display` and `TransportDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `TransportDeclarationError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` formats non-secret bounds, counts, indices, wire codes, canonical identifier spellings (`<Identifier>::name`), or inner dependency diagnostics with zero raw secret bytes. Dependency: `<Identifier>::name`, `SecretWrapperError::fmt`, `IdempotencyPrimitiveError::fmt`, `DeploymentIdentityError::fmt`, `PieceGeometryError::fmt`, `MerkleCommitmentError::fmt`, `SwarmLocatorsError::fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `SecretWrapper(inner)`, `IdempotencyPrimitives(inner)`, `DeploymentIdentity(inner)`, `PieceGeometry(inner)`, `MerkleCommitment(inner)`, or `SwarmLocators(inner)`. Decision: exhaustive `match` exposes the wrapped upstream error reference unchanged as `std::error::Error::source`. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-LOCAL`: Condition: `self` is any identifier, arithmetic, target, piece, batch, translation, envelope, output, holder-scope, or declaration variant originating in `declaration`. Decision: exhaustive `match` reports zero nested error cause. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across all thirteen identifier enums, `TransportDialingOperationNarrowing`, `TransportFieldOrigin`, `TransportOutputFieldInheritance`, `TransportObjectTargetForm`, `TransportLocatorTranslationForm`, `TransportTransferEnvelopeForm`, `TransportVerifiedOutputForm`, `TransportStageOperationPlan`, `AdmittedTransportStagePlanParams`, `TransportStagePlanParams`, `TransportHolderOperationScope`, `AdmittedTransportHolderScopeParams`, `TransportHolderScope`, `AdmittedTransportDeclarationParams`, and `TransportDeclaration`):
//! - `BRANCH-CLOSED-SET-ORDER@v2`: Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice. Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` multi-sample seeded form builders, boundary-sample batch emitters, persisted regression fixtures, and shrinking malformed or out-of-bound generators):
//! - `BRANCH-DECLARATION-FORM-SAMPLES-PASS-RECEIPT@v2`: Condition: `arb_swarm_object_target_for_form`, `arb_swarm_object_target`, `arb_transport_transfer_envelope_for_form`, `arb_transport_transfer_envelope`, `arb_transport_family_output_for_form`, `arb_transport_family_output`, `arb_transport_family_output_for_envelope`, `build_transport_transfer_envelope_form_samples`, or `build_transport_family_output_form_samples` emits target, transfer-envelope, or family-output samples across closed form descriptors, exact declared bounds (`0`-byte `EmptyObjectRootLeaf`, single-piece, `MAX_TRANSPORT_LOCATOR_SET_COUNT`, `MAX_TRANSPORT_CANDIDATE_PEERS`, `MAX_TRANSPORT_PIECE_BATCH_COUNT`, `MAX_VERIFIED_SLICES_PER_PIECE`, and `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`), and seeded interior ranges (populating exact `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` boundary-leaf witnesses across piece slices).
//!   Decision: encodes every constituent `protocol-products` wrapper and constructs every target, envelope, and output through its validated constructor under its declared form descriptor (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`).
//!   Dependency: `arb_deployment_id`, `arb_parameter_set_digest` from [`protocol_products::deployment_identity`], `arb_piece_geometry_product` from [`protocol_products::piece_geometry`], `arb_merkle_root_product`, `arb_merkle_outboard_product`, `arb_merkle_verified_slice_product` from [`protocol_products::merkle_commitment`], `arb_swarm_locator_product_for_form`, `arb_candidate_peer_product_for_form` from [`protocol_products::swarm_locators`], `SwarmObjectTarget::validate_receipt`, `TransportTransferEnvelope::validate_receipt`, `TransportFamilyOutput::validate_receipt`, `VerifiedPieceAcquisitionOutput::validate_against_request`, `VerifiedSeedStagingOutput::validate_against_request`.
//!   Outcome: every emitted sample passes `validate_receipt` under its `form()` (and every relational output from `arb_transport_family_output_for_envelope` passes `validate_against_request`).
//! - `BRANCH-DECLARATION-MALFORMED-SAMPLES-FAIL-RECEIPT`: Condition: persisted minimal regression fixtures (`malformed_transport_transfer_envelope_regression_fixtures` and `malformed_transport_family_output_regression_fixtures`, replayed ahead of seeded generation) or shrinking malformed and out-of-bound generators (`arb_malformed_swarm_object_target_for_form`, `arb_malformed_transport_transfer_envelope_for_form`, `arb_malformed_transport_transfer_envelope`, `arb_malformed_transport_family_output_for_form`, `arb_malformed_transport_family_output`, and `arb_mismatched_transport_output_for_envelope`) emit corrupted product wrappers, cross-slot disagreements, `CandidatePeerPolicy::ObservedUnfiltered`, non-ascending piece indices, or counts just outside declared bounds under a valid outer form descriptor.
//!   Decision: constructs private-field malformed or out-of-bound targets, envelopes, and outputs under valid `TransportObjectTargetForm`, `TransportTransferEnvelopeForm`, and `TransportVerifiedOutputForm` descriptors with `FileFailurePersistence` shrinking so receipt conformance checks reject malformed wire encodings, bound violations, and request-output mismatches fail-closed (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`).
//!   Dependency: `arb_malformed_deployment_id`, `arb_malformed_parameter_set_digest` from [`protocol_products::deployment_identity`], `arb_malformed_piece_geometry_product` from [`protocol_products::piece_geometry`], `arb_malformed_merkle_root_product`, `arb_malformed_merkle_outboard_product`, `arb_malformed_merkle_verified_slice_product` from [`protocol_products::merkle_commitment`], `arb_malformed_swarm_locator_product_for_form`, `arb_malformed_candidate_peer_product_for_form` from [`protocol_products::swarm_locators`], `SwarmObjectTarget::validate_receipt`, `TransportTransferEnvelope::validate_receipt`, `TransportFamilyOutput::validate_receipt`, `VerifiedPieceAcquisitionOutput::validate_against_request`, `VerifiedSeedStagingOutput::validate_against_request`.
//!   Outcome: every emitted sample returns `Err(TransportDeclarationError)` from `validate_receipt` (or from `validate_against_request` for `arb_mismatched_transport_output_for_envelope`).

mod batches_and_translation;
mod envelopes_and_outputs;
mod error_fmt;
mod forms;
mod identifiers_and_forms;
mod interface;
mod interface_declaration;
mod interface_envelopes;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock_envelopes;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_envelopes;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_pieces_and_translation;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_envelopes;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_samples;
#[cfg(any(test, feature = "test-support"))]
mod mock_regressions;
#[cfg(any(test, feature = "test-support"))]
mod mock_seeding_and_fingerprint;
mod outputs_and_fingerprint;
mod plan_and_error;
mod seeding_envelope;
mod targets_and_pieces;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acquisition_and_seeding;
#[cfg(test)]
mod test_batches_and_translation;
#[cfg(test)]
mod test_declaration_and_error;
#[cfg(test)]
mod test_envelopes_and_outputs;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_form_conformance;
#[cfg(test)]
mod test_forms_and_order;
#[cfg(test)]
mod test_outputs_and_fingerprint;
#[cfg(test)]
mod test_pieces;
#[cfg(test)]
mod test_targets_and_pieces;
mod verified_outputs;

pub use self::interface::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
    MAX_VERIFIED_SLICES_PER_PIECE, TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
    TransportCapabilityField, TransportCapabilityFieldAdmissionReturn,
    TransportCrashRepetitionPolicy, TransportCrashRepetitionPolicyAdmissionReturn,
    TransportDialingOperationKind, TransportDialingOperationKindAdmissionReturn,
    TransportDialingOperationNarrowing, TransportDomain, TransportDomainAdmissionReturn,
    TransportFieldOrigin, TransportFinalityProfile, TransportFinalityProfileAdmissionReturn,
    TransportIdentifier, TransportIdentifierAdmissionReturn, TransportInputSlot,
    TransportInputSlotAdmissionReturn, TransportLocatorTranslationForm, TransportObjectKind,
    TransportObjectKindAdmissionReturn, TransportObjectTargetForm, TransportOperationKind,
    TransportOperationKindAdmissionReturn, TransportOutputFieldInheritance,
    TransportPeerDialPolicy, TransportPeerDialPolicyAdmissionReturn,
    TransportPieceVerificationAuthority, TransportPieceVerificationAuthorityAdmissionReturn,
    TransportPostAdmissionRefusalCapability,
    TransportPostAdmissionRefusalCapabilityAdmissionReturn, TransportSlotRelation,
    TransportSlotRelationAdmissionReturn, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm,
};
pub use self::interface_declaration::{
    AdmittedTransportDeclarationParams, AdmittedTransportHolderScopeParams,
    AdmittedTransportStagePlanParams, TransportDeclaration, TransportDeclarationConstructorParams,
    TransportDeclarationError, TransportDeclarationTryNewReturn, TransportExecutionContext,
    TransportHolderOperationScope, TransportHolderScope, TransportHolderScopeConstructorParams,
    TransportHolderScopeTryNewReturn, TransportStageOperationPlan, TransportStagePlanParams,
    TransportStagePlanParamsConstructorParams, TransportStagePlanParamsTryNewReturn,
};
pub use self::interface_envelopes::{
    ObjectSeedingEnvelopeConstructorParams, ObjectSeedingEnvelopeTryNewReturn,
    ObjectSeedingEnvelopeView, ObjectSeedingTransferEnvelope,
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionEnvelopeTryNewReturn,
    PieceAcquisitionEnvelopeView, PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope,
    RootToLocatorTranslationEnvelope, RootToLocatorTranslationEnvelopeConstructorParams,
    RootToLocatorTranslationEnvelopeTryNewReturn, RootToLocatorTranslationEnvelopeView,
    TransportFamilyOutput, TransportFamilyOutputView, TransportFingerprintParams,
    TransportFingerprintReturn, TransportTransferEnvelope, TransportTransferEnvelopeView,
    ValidateAcquisitionOutputAgainstRequestParams, ValidateObjectSeedingEnvelopeParams,
    ValidateObjectSeedingEnvelopeReturn, ValidatePieceAcquisitionEnvelopeParams,
    ValidatePieceAcquisitionEnvelopeReturn, ValidateRootToLocatorEnvelopeParams,
    ValidateRootToLocatorEnvelopeReturn, ValidateSeedStagingOutputAgainstRequestParams,
    ValidateTransportFamilyOutputParams, ValidateTransportFamilyOutputReturn,
    ValidateTransportTransferEnvelopeParams, ValidateTransportTransferEnvelopeReturn,
    ValidateVerifiedPieceAcquisitionOutputParams, ValidateVerifiedPieceAcquisitionOutputReturn,
    ValidateVerifiedSeedStagingOutputParams, ValidateVerifiedSeedStagingOutputReturn,
    VerifiedPieceAcquisitionOutput, VerifiedPieceAcquisitionOutputConstructorParams,
    VerifiedPieceAcquisitionOutputTryNewReturn, VerifiedPieceAcquisitionOutputView,
    VerifiedSeedStagingOutput, VerifiedSeedStagingOutputConstructorParams,
    VerifiedSeedStagingOutputTryNewReturn, VerifiedSeedStagingOutputView,
};
pub use self::interface_products::{
    ReassembleVerifiedPieceReturn, SwarmObjectIdentity, SwarmObjectTarget,
    SwarmObjectTargetConstructorParams, SwarmObjectTargetTryNewReturn, SwarmObjectTargetView,
    TransportLocatorTranslationConstructorParams, TransportLocatorTranslationProduct,
    TransportLocatorTranslationTryNewReturn, TransportLocatorTranslationView,
    ValidateSwarmObjectTargetParams, ValidateSwarmObjectTargetReturn,
    ValidateTransportLocatorTranslationParams, ValidateTransportLocatorTranslationReturn,
    ValidateVerifiedPieceBatchParams, ValidateVerifiedPieceBatchReturn,
    ValidateVerifiedTransportPieceParams, ValidateVerifiedTransportPieceReturn,
    VerifiedPieceBatchPayload, VerifiedPieceBatchPayloadView, VerifiedTransportPiece,
    VerifiedTransportPieceConstructorParams, VerifiedTransportPieceTryNewReturn,
    VerifiedTransportPieceView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SwarmObjectTargetConstructorParamsOverrides, SwarmObjectTargetOverrides,
    SwarmObjectTargetViewOverrides, TransportLocatorTranslationFormOverrides,
    TransportObjectTargetFormOverrides, TransportOutputFieldInheritanceOverrides,
    ValidateSwarmObjectTargetParamsOverrides, build_swarm_object_target,
    build_swarm_object_target_constructor_params, build_swarm_object_target_view,
    build_transport_locator_translation_form, build_transport_object_target_form,
    build_transport_output_field_inheritance, build_validate_swarm_object_target_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_declaration::{
    AdmittedTransportDeclarationParamsOverrides, AdmittedTransportHolderScopeParamsOverrides,
    AdmittedTransportStagePlanParamsOverrides, TransportDeclarationConstructorParamsOverrides,
    TransportDeclarationOverrides, TransportExecutionContextOverrides,
    TransportHolderScopeConstructorParamsOverrides, TransportHolderScopeOverrides,
    TransportStagePlanParamsConstructorParamsOverrides, TransportStagePlanParamsOverrides,
    build_admitted_transport_declaration_params, build_admitted_transport_holder_scope_params,
    build_admitted_transport_stage_plan_params, build_transport_declaration,
    build_transport_declaration_constructor_params, build_transport_execution_context,
    build_transport_holder_scope, build_transport_holder_scope_constructor_params,
    build_transport_stage_plan_params, build_transport_stage_plan_params_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_envelopes::{
    PieceAcquisitionEnvelopeConstructorParamsOverrides, PieceAcquisitionEnvelopeViewOverrides,
    PieceAcquisitionTransferEnvelopeOverrides,
    RootToLocatorTranslationEnvelopeConstructorParamsOverrides,
    RootToLocatorTranslationEnvelopeOverrides, RootToLocatorTranslationEnvelopeViewOverrides,
    ValidatePieceAcquisitionEnvelopeParamsOverrides, ValidateRootToLocatorEnvelopeParamsOverrides,
    build_piece_acquisition_envelope_constructor_params, build_piece_acquisition_envelope_view,
    build_piece_acquisition_transfer_envelope, build_root_to_locator_translation_envelope,
    build_root_to_locator_translation_envelope_constructor_params,
    build_root_to_locator_translation_envelope_view,
    build_validate_piece_acquisition_envelope_params,
    build_validate_root_to_locator_envelope_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_swarm_object_target_for_form, arb_malformed_transport_transfer_envelope,
    arb_malformed_transport_transfer_envelope_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_outputs::{
    arb_malformed_transport_family_output, arb_malformed_transport_family_output_for_form,
    arb_mismatched_transport_output_for_envelope,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_outputs::{
    ValidateAcquisitionOutputAgainstRequestParamsOverrides,
    ValidateSeedStagingOutputAgainstRequestParamsOverrides,
    ValidateTransportFamilyOutputParamsOverrides,
    ValidateVerifiedPieceAcquisitionOutputParamsOverrides,
    ValidateVerifiedSeedStagingOutputParamsOverrides,
    VerifiedPieceAcquisitionOutputConstructorParamsOverrides,
    VerifiedPieceAcquisitionOutputOverrides, VerifiedPieceAcquisitionOutputViewOverrides,
    VerifiedSeedStagingOutputConstructorParamsOverrides, VerifiedSeedStagingOutputOverrides,
    VerifiedSeedStagingOutputViewOverrides,
    build_validate_acquisition_output_against_request_params,
    build_validate_seed_staging_output_against_request_params,
    build_validate_transport_family_output_params,
    build_validate_verified_piece_acquisition_output_params,
    build_validate_verified_seed_staging_output_params, build_verified_piece_acquisition_output,
    build_verified_piece_acquisition_output_constructor_params,
    build_verified_piece_acquisition_output_view, build_verified_seed_staging_output,
    build_verified_seed_staging_output_constructor_params, build_verified_seed_staging_output_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_pieces_and_translation::{
    TransportLocatorTranslationConstructorParamsOverrides,
    TransportLocatorTranslationProductOverrides, TransportLocatorTranslationViewOverrides,
    ValidateTransportLocatorTranslationParamsOverrides, ValidateVerifiedPieceBatchParamsOverrides,
    ValidateVerifiedTransportPieceParamsOverrides,
    VerifiedTransportPieceConstructorParamsOverrides, VerifiedTransportPieceOverrides,
    VerifiedTransportPieceViewOverrides, build_transport_locator_translation_constructor_params,
    build_transport_locator_translation_product, build_transport_locator_translation_view,
    build_validate_transport_locator_translation_params,
    build_validate_verified_piece_batch_params, build_validate_verified_transport_piece_params,
    build_verified_transport_piece, build_verified_transport_piece_constructor_params,
    build_verified_transport_piece_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    TransportFamilyOutputOverrides, TransportFormSampleParams, TransportFormSampleParamsOverrides,
    TransportTransferEnvelopeOverrides, arb_swarm_object_target, arb_swarm_object_target_for_form,
    arb_transport_transfer_envelope, arb_transport_transfer_envelope_for_form,
    build_transport_family_output, build_transport_form_sample_params,
    build_transport_transfer_envelope, build_transport_transfer_envelope_form_samples,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_outputs::{
    arb_transport_family_output, arb_transport_family_output_for_envelope,
    arb_transport_family_output_for_form, build_transport_family_output_form_samples,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_regressions::{
    malformed_transport_family_output_regression_fixtures,
    malformed_transport_transfer_envelope_regression_fixtures,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_seeding_and_fingerprint::{
    ObjectSeedingEnvelopeConstructorParamsOverrides, ObjectSeedingEnvelopeViewOverrides,
    ObjectSeedingTransferEnvelopeOverrides, TransportFingerprintParamsOverrides,
    ValidateObjectSeedingEnvelopeParamsOverrides, ValidateTransportTransferEnvelopeParamsOverrides,
    build_object_seeding_envelope_constructor_params, build_object_seeding_envelope_view,
    build_object_seeding_transfer_envelope, build_transport_fingerprint_params,
    build_validate_object_seeding_envelope_params,
    build_validate_transport_transfer_envelope_params,
};
