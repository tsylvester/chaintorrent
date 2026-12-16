//! Pre-run fold and on-receipt hashing slot-form, commitment-scheme, and plaintext-root disclosure-mode acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::merkle_commitment`].
//!
//! Checks stage plan parameters, member declarations, and input form descriptors from [`crate::declaration`], secret and single-use form bounds from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], and Option C1 universal `CT-MERKLE-512-4K-V1` vs deployment-scheme commitment, verified-streaming slice, custody-challenge, and plaintext-root disclosure-mode rules from [`protocol_products::merkle_commitment`] to compute output form descriptors or return a distinct composition refusal before decode.
//! Both the pre-run DAG fold (`plan-orchestrator/fold`) and concrete on-receipt validation invoke this pure deterministic function prior to receipt decoding, computing `HashingOutputForm` from declarations, stage plan parameters, and closed form descriptors alone without inspecting runtime payload bytes.
//!
//! Requirements:
//! - `IC-05`
//! - `CR-02`
//!
//! Architectural surface and owned types:
//! - Four-slot family acceptance entrypoint and named signature types (returning `HashingOutputForm` from [`crate::declaration`] or `HashingCompositionRefusal` directly with zero per-function return wrapper struct):
//!   - `HashingAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq` — fieldless collaborator struct supplying the required `deps` slot while holding zero port handles because form acceptance performs pure in-memory descriptor validation).
//!   - `HashingAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) carrying `member_declaration: HashingMemberDeclaration` and `stage_params: HashingStagePlanParams` from [`crate::declaration`].
//!   - `HashingAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) carrying `input_form: HashingInputForm` from [`crate::declaration`].
//!   - `HashingAcceptanceReturn = Result<HashingOutputForm, HashingCompositionRefusal>` and `HashingAcceptanceFn = fn(&HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload) -> HashingAcceptanceReturn`.
//!   - `accept_hashing_forms(deps: &HashingAcceptanceDeps, params: HashingAcceptanceParams, payload: HashingAcceptancePayload) -> HashingAcceptanceReturn`.
//! - Distinct pre-run and pre-decode composition refusal `HashingCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, separate from `HashingError` and `HashingDeclarationError`, carrying zero secret or single-use payload bytes and zero shared prefix or suffix across variants):
//!   - Operation, Option C1, scheme, and security-tier refusals:
//!     - `OperationKindMismatch { expected_operation: HashingOperationKind, actual_operation: HashingOperationKind }`
//!     - `OptionC1RequiresCtMerkle512 { role: MerkleObjectRole, disclosure_mode: Option<PlaintextRootDisclosureMode>, member_scheme_id: CommitmentSchemeId }`
//!     - `CommitmentSchemeMismatch { slot: Option<HashingInputSlot>, expected_scheme_id: CommitmentSchemeId, actual_scheme_id: CommitmentSchemeId }`
//!     - `SecurityTierMismatch { expected_security_tier: HashingSecurityTier, member_security_tier: HashingSecurityTier }`
//!   - Member capability-slice, role-alignment, cross-slot-declaration, and byte-bound refusals:
//!     - `UnacceptedObjectRole { role: MerkleObjectRole }`
//!     - `UnacceptedDisclosureMode { disclosure_mode: PlaintextRootDisclosureMode }`
//!     - `UnacceptedCodecKind { slot: Option<HashingInputSlot>, codec_kind: MerkleCodecKind }`
//!     - `UnacceptedByteInputRole { slot: HashingInputSlot, input_role: HashingByteInputRole }`
//!     - `ByteInputRoleMismatch { slot: HashingInputSlot, expected_object_role: Option<MerkleObjectRole>, actual_input_role: HashingByteInputRole }`
//!     - `UnacceptedCustomizationMode { customization_mode: HashingCustomizationMode }`
//!     - `MissingRequiredCrossSlotRelation { required_relation: HashingCrossSlotRelation }`
//!     - `FormBoundOutOfRange { slot: Option<HashingInputSlot>, field: HashingBoundedField, min_bytes: usize, max_bytes: usize, actual_bytes: usize }`
//!     - `SliceRangeExceedsStageLimit { stage_max_slice_bytes: u32, range_max_slice_bytes: u32 }`
//!   - Merkle root-form, verification-secret, slice, custody-challenge, and confidential-digest/XOF refusals:
//!     - `OutboardUnsupportedForRootForm { target_root_form: MerkleRootForm }`
//!     - `UnsupportedRootFormForSliceVerification { expected_root_form: MerkleRootForm }`
//!     - `MissingVerificationSecretForKeyedPlaintext { scheme_id: CommitmentSchemeId }`
//!     - `UnexpectedVerificationSecret { actual_secret_form: MerkleVerificationSecretForm }`
//!     - `ExpectedRootSliceMismatch { expected_root_form: MerkleRootForm, candidate_slice_form: MerkleVerifiedSliceForm }`
//!     - `InvalidCustodyChallengeSlotPhase { slot: HashingInputSlot, actual_form: MerkleCustodyChallengeForm }`
//!     - `NoUnkeyedCustodyAuditRoleDeclared { scheme_id: CommitmentSchemeId }`
//!     - `ConfidentialSourceRequiresSecretOutput { operation: HashingOperationKind }`
//!     - `PublicSourceCannotEmitSecretOutput { operation: HashingOperationKind }`
//!     - `SecretDigestWidthMismatch { expected_bytes: usize, actual_bytes: usize }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-struct builders `HashingAcceptanceDepsOverrides`, `build_hashing_acceptance_deps`, `HashingAcceptanceParamsOverrides`, `build_hashing_acceptance_params`, `HashingAcceptancePayloadOverrides`, `build_hashing_acceptance_payload`, and production-typed standalone function mock `mock_accept_hashing_forms` implementing `HashingAcceptanceFn`.
//!
//! Branches (`accept_hashing_forms`):
//! - `BRANCH-OPERATION-KIND-MISMATCH`: Condition: `params.stage_params.operation_kind() != payload.input_form.operation_kind()`.
//!   Decision: compares the closed `HashingOperationKind` projected by `HashingStagePlanParams::operation_kind` against `HashingInputForm::operation_kind` and refuses mismatched stage plan parameters and input form envelopes ahead of per-operation slot checks.
//!   Dependency: `HashingStagePlanParams::operation_kind`, `HashingInputForm::operation_kind`.
//!   Outcome: returns `Err(HashingCompositionRefusal::OperationKindMismatch { expected_operation: params.stage_params.operation_kind(), actual_operation: payload.input_form.operation_kind() })`.
//! - `BRANCH-OPTION-C1-REQUIRES-CT-MERKLE-512`: Condition: `params.stage_params` and `payload.input_form` share a Merkle operation (`CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, or `AnswerCustodyChallenge`), `params.member_declaration.commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`, and the stage or input form targets universal `CT-MERKLE-512-4K-V1` identity (`MerkleRootForm::PlaintextPublic` or `MerkleRootForm::ClaimSet` on `CommitMerkle`, `MerkleOutboardForm::PlaintextPublic` on `ExtractVerifiedSlice` or `AnswerCustodyChallenge`, `MerkleRootForm::PlaintextPublic` or `MerkleVerifiedSliceForm::PlaintextPublic` on `VerifySliceProof`, or unkeyed `HashingByteInputRole::AsServedPlaintext` with `outboard: None` and `verification_secret: None` on `AnswerCustodyChallenge`).
//!   Decision: enforces Option C1 universal `CtMerkle512_4kV1` ownership over `Public` `asset_root`, local CAS, and `ClaimSet` commitments ahead of `accepted_object_roles` and `accepted_disclosure_modes` checks (so non-`CtMerkle512_4kV1` declarations whose capability slices exclude `Public` and `ClaimSet` surface the specific Option C1 refusal rather than a generic capability-slice refusal).
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `MerkleRootForm::role`, `MerkleRootForm::disclosure_mode`, `MerkleOutboardForm::role`, `MerkleOutboardForm::disclosure_mode`, `MerkleVerifiedSliceForm::role`, `MerkleVerifiedSliceForm::disclosure_mode`.
//!   Outcome: returns `Err(HashingCompositionRefusal::OptionC1RequiresCtMerkle512 { role, disclosure_mode, member_scheme_id: params.member_declaration.commitment_scheme_id() })`.
//! - `BRANCH-COMMITMENT-SCHEME-MISMATCH`: Condition: on `CommitMerkle` (`PlaintextKeyed`, `Ciphertext`, or `Sidecar`), `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, or `AuditCustodyResponse`, a scheme-bearing target or input slot form (`target_root_form`, `outboard`, `expected_root`, `candidate_slice`, `challenge_request`, `audit_packet`, or `verification_secret`) carries a `CommitmentSchemeId` unequal to `params.member_declaration.commitment_scheme_id()`.
//!   Decision: enforces exact `CommitmentSchemeId` agreement between `params.member_declaration.commitment_scheme_id()` and every scheme-parameterized target (`slot: None`) or input slot (`slot: Some(HashingInputSlot)`).
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `MerkleRootForm::scheme_id`, `MerkleOutboardForm::scheme_id`, `MerkleVerifiedSliceForm::scheme_id`, `MerkleCustodyChallengeForm::scheme_id`.
//!   Outcome: returns `Err(HashingCompositionRefusal::CommitmentSchemeMismatch { slot, expected_scheme_id: params.member_declaration.commitment_scheme_id(), actual_scheme_id })`.
//! - `BRANCH-OUTBOARD-UNSUPPORTED-FOR-ROOT-FORM`: Condition: `params.stage_params` is `HashingStagePlanParams::CommitMerkle { target_root_form, emit_outboard: true }` and `target_root_form` is `MerkleRootForm::PlaintextAbsent { .. }` or `MerkleRootForm::ClaimSet { .. }`.
//!   Decision: exhaustive `match` over `MerkleRootForm` refuses outboard emission when `PlaintextAbsent` omits the plaintext Merkle tree or `ClaimSet` commits an on-chain claim set lacking a `MerkleOutboardForm` counterpart, evaluated before capability-slice checks so structural outboard incompatibility is always reported directly.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingCompositionRefusal::OutboardUnsupportedForRootForm { target_root_form })`.
//! - `BRANCH-MERKLE-ROLE-DISCLOSURE-OR-CODEC-REFUSAL`: Condition: on `CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, or `AuditCustodyResponse`, the required `MerkleObjectRole` is absent from `params.member_declaration.accepted_object_roles()`, a required `PlaintextRootDisclosureMode` (`Public`, `Keyed`, or `Absent`) is absent from `params.member_declaration.accepted_disclosure_modes()`, or a stage/slot `MerkleCodecKind` (`target_root_form`, `output_codec_kind`, `outboard`, `expected_root`, `candidate_slice`, `challenge_request`, `audit_packet`, or `verification_secret`) is absent from `params.member_declaration.accepted_codec_kinds()`.
//!   Decision: checks membership of each required `MerkleObjectRole`, `PlaintextRootDisclosureMode`, and `MerkleCodecKind` against `params.member_declaration`'s capability slices (`slot: None` on stage-plan `target_root_form` and `output_codec_kind`; `slot: Some(HashingInputSlot)` on input slots).
//!   Dependency: `HashingMemberDeclaration::accepted_object_roles`, `HashingMemberDeclaration::accepted_disclosure_modes`, `HashingMemberDeclaration::accepted_codec_kinds`, `MerkleRootForm::role`, `MerkleRootForm::disclosure_mode`, `MerkleRootForm::codec_kind`, `MerkleOutboardForm::role`, `MerkleOutboardForm::disclosure_mode`, `MerkleOutboardForm::codec_kind`, `MerkleVerifiedSliceForm::codec_kind`, `MerkleCustodyChallengeForm::codec_kind`.
//!   Outcome: returns `Err(HashingCompositionRefusal::UnacceptedObjectRole { role })`, `Err(HashingCompositionRefusal::UnacceptedDisclosureMode { disclosure_mode })`, or `Err(HashingCompositionRefusal::UnacceptedCodecKind { slot, codec_kind })`.
//! - `BRANCH-BYTE-INPUT-SLOT-REFUSAL`: Condition: a `HashingByteInputForm` on `PayloadBytes` (`CommitMerkle`), `ObjectBytes` (`ExtractVerifiedSlice` or `AnswerCustodyChallenge`), `PublicPrefix` (`DigestBytes64` or `ExpandXof`), or `DigestSource` (`HashingDigestSourceForm::PublicBytes` on `DigestBytes64` or `ExpandXof`) carries an `input_role` absent from `params.member_declaration.accepted_byte_input_roles()`, has `usize::try_from(max_payload_bytes)` failing or exceeding `params.member_declaration.max_public_input_bytes().min(MAX_HASHING_PUBLIC_INPUT_BYTES)`, or on Merkle object slots disagrees with the required `MerkleObjectRole` (`Plaintext` requiring `AsServedPlaintext`, `Ciphertext` requiring `EncryptedPayload`, `Sidecar` requiring `HeaderSidecar`, `ClaimSet` requiring `ClaimSetTranscript`, and `AnswerCustodyChallenge` refusing non-streamable `ClaimSetTranscript` and `DomainMessage`).
//!   Decision: validates `accepted_byte_input_roles` membership first, checks `max_payload_bytes` against `0..=params.member_declaration.max_public_input_bytes().min(MAX_HASHING_PUBLIC_INPUT_BYTES)` on `HashingBoundedField::ByteInputMaxPayloadBytes`, and on Merkle slots exhaustively matches `HashingByteInputRole` against the target or outboard `MerkleObjectRole` (or streamable leaf-challenged roles on `AnswerCustodyChallenge` when `outboard` is `None`).
//!   Dependency: `HashingMemberDeclaration::accepted_byte_input_roles`, `HashingMemberDeclaration::max_public_input_bytes`.
//!   Outcome: returns `Err(HashingCompositionRefusal::UnacceptedByteInputRole { slot, input_role })`, `Err(HashingCompositionRefusal::FormBoundOutOfRange { slot: Some(slot), field: HashingBoundedField::ByteInputMaxPayloadBytes, min_bytes: 0, max_bytes, actual_bytes })`, or `Err(HashingCompositionRefusal::ByteInputRoleMismatch { slot, expected_object_role, actual_input_role })`.
//! - `BRANCH-VERIFICATION-SECRET-SLOT-REFUSAL`: Condition: on `CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, or `AuditCustodyResponse`, either an unkeyed or `Absent` operation (`PlaintextPublic`, `PlaintextAbsent`, `Ciphertext`, `Sidecar`, or `ClaimSet`) supplies `verification_secret: Some(actual_secret_form)`, or a `PlaintextRootDisclosureMode::Keyed` operation runs when `params.member_declaration.cross_slot_relations()` omits `HashingCrossSlotRelation::KeyedPlaintextRequiresMatchingVerificationSecret`, `verification_secret` is `None`, or `VERIFICATION_SECRET_BYTE_LENGTH` (`32`) exceeds `params.member_declaration.max_secret_input_bytes().min(MAX_HASHING_SECRET_INPUT_BYTES)`.
//!   Decision: refuses unexpected `verification_secret` on non-`Keyed` commitments so supplied secrets are never silently ignored, and on `Keyed` plaintext operations requires declared `KeyedPlaintextRequiresMatchingVerificationSecret`, present `Some(secret_form)` (whose `scheme_id` and `codec_kind` pass `CommitmentSchemeMismatch` and `UnacceptedCodecKind` on `Some(HashingInputSlot::VerificationSecret)`), and `VERIFICATION_SECRET_BYTE_LENGTH` within `MIN_SECRET_BYTE_LENGTH..=params.member_declaration.max_secret_input_bytes().min(MAX_HASHING_SECRET_INPUT_BYTES)` (`HashingBoundedField::SecretInputDeclaredBytes`).
//!   Dependency: `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_secret_input_bytes`.
//!   Outcome: returns `Err(HashingCompositionRefusal::UnexpectedVerificationSecret { actual_secret_form })`, `Err(HashingCompositionRefusal::MissingRequiredCrossSlotRelation { required_relation: HashingCrossSlotRelation::KeyedPlaintextRequiresMatchingVerificationSecret })`, `Err(HashingCompositionRefusal::MissingVerificationSecretForKeyedPlaintext { scheme_id })`, or `Err(HashingCompositionRefusal::FormBoundOutOfRange { slot: Some(HashingInputSlot::VerificationSecret), field: HashingBoundedField::SecretInputDeclaredBytes, min_bytes: MIN_SECRET_BYTE_LENGTH, max_bytes, actual_bytes: VERIFICATION_SECRET_BYTE_LENGTH })`.
//! - `BRANCH-COMMIT-MERKLE-ACCEPTED`: Condition: `params.stage_params` is `HashingStagePlanParams::CommitMerkle { target_root_form, emit_outboard }` and `payload.input_form` is `HashingInputForm::CommitMerkle { payload_bytes, verification_secret }` satisfying Option C1, commitment-scheme, outboard-support, capability-slice, `payload_bytes`, and `verification_secret` rules.
//!   Decision: exhaustive `match` over `(target_root_form, emit_outboard)` computes `outboard: None` when `emit_outboard` is `false` and `Some(MerkleOutboardForm)` (`PlaintextPublic`, `PlaintextKeyed`, `Ciphertext`, or `Sidecar` preserving `target_root_form.codec_kind()` and `scheme_id`) when `emit_outboard` is `true`.
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `HashingMemberDeclaration::accepted_object_roles`, `HashingMemberDeclaration::accepted_disclosure_modes`, `HashingMemberDeclaration::accepted_codec_kinds`, `HashingMemberDeclaration::accepted_byte_input_roles`, `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_public_input_bytes`, `HashingMemberDeclaration::max_secret_input_bytes`, `MerkleRootForm::role`, `MerkleRootForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `MerkleRootForm::codec_kind`.
//!   Outcome: returns `Ok(HashingOutputForm::CommitMerkle { root: target_root_form, outboard })`.
//! - `BRANCH-SLICE-MAX-BYTES-OR-RANGE-REFUSAL`: Condition: on `ExtractVerifiedSlice` or `VerifySliceProof`, `usize::try_from(max_slice_bytes)` on `params.stage_params` fails or exceeds `params.member_declaration.max_verified_slice_bytes().min(MAX_VERIFIED_SLICE_BYTES)` (`slot: None`), or on `ExtractVerifiedSlice` `usize::try_from(slice_range.max_slice_bytes)` fails or exceeds `params.member_declaration.max_verified_slice_bytes().min(MAX_VERIFIED_SLICE_BYTES)` (`slot: Some(HashingInputSlot::SliceRange)`), or `slice_range.max_slice_bytes > max_slice_bytes`.
//!   Decision: checks stage and `SliceRange` byte ceilings (`0..=params.member_declaration.max_verified_slice_bytes().min(MAX_VERIFIED_SLICE_BYTES)`, admitting `0` for `0`-byte root-leaf slice verification) on `HashingBoundedField::SliceMaxBytes`, then verifies `slice_range.max_slice_bytes <= max_slice_bytes` so an input range form cannot authorize slices wider than the stage ceiling.
//!   Dependency: `HashingMemberDeclaration::max_verified_slice_bytes`.
//!   Outcome: returns `Err(HashingCompositionRefusal::FormBoundOutOfRange { slot, field: HashingBoundedField::SliceMaxBytes, min_bytes: 0, max_bytes, actual_bytes })` or `Err(HashingCompositionRefusal::SliceRangeExceedsStageLimit { stage_max_slice_bytes: max_slice_bytes, range_max_slice_bytes: slice_range.max_slice_bytes })`.
//! - `BRANCH-EXTRACT-VERIFIED-SLICE-ACCEPTED`: Condition: `params.stage_params` is `HashingStagePlanParams::ExtractVerifiedSlice { max_slice_bytes }` and `payload.input_form` is `HashingInputForm::ExtractVerifiedSlice { object_bytes, outboard, slice_range, verification_secret }` satisfying slice-bound, Option C1, commitment-scheme, capability-slice, `object_bytes`, and `verification_secret` rules.
//!   Decision: exhaustive `match` over `outboard` (`MerkleOutboardForm`) inherits `(ObjectRole, CommitmentScheme, DisclosureMode, CodecKind)` from `HashingInputSlot::Outboard` into `MerkleVerifiedSliceForm` (`PlaintextPublic`, `PlaintextKeyed`, `Ciphertext`, or `Sidecar`).
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `HashingMemberDeclaration::accepted_object_roles`, `HashingMemberDeclaration::accepted_disclosure_modes`, `HashingMemberDeclaration::accepted_codec_kinds`, `HashingMemberDeclaration::accepted_byte_input_roles`, `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_public_input_bytes`, `HashingMemberDeclaration::max_secret_input_bytes`, `HashingMemberDeclaration::max_verified_slice_bytes`, `MerkleOutboardForm::role`, `MerkleOutboardForm::scheme_id`, `MerkleOutboardForm::disclosure_mode`, `MerkleOutboardForm::codec_kind`.
//!   Outcome: returns `Ok(HashingOutputForm::ExtractVerifiedSlice { verified_slice })`.
//! - `BRANCH-VERIFY-SLICE-UNSUPPORTED-EXPECTED-ROOT`: Condition: `params.stage_params` is `HashingStagePlanParams::VerifySliceProof { max_slice_bytes }` within `SliceMaxBytes`, `payload.input_form` is `HashingInputForm::VerifySliceProof { expected_root, .. }`, and `expected_root` is `MerkleRootForm::PlaintextAbsent { .. }` or `MerkleRootForm::ClaimSet { .. }`.
//!   Decision: exhaustive `match` over `MerkleRootForm` refuses `PlaintextAbsent` (which publishes no Merkle root and lapses plaintext slice verification) and `ClaimSet` (which has no `MerkleVerifiedSliceForm` or `HashingVerifiedBytesForm` counterpart) ahead of Option C1 and capability-slice checks.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingCompositionRefusal::UnsupportedRootFormForSliceVerification { expected_root_form: expected_root })`.
//! - `BRANCH-VERIFY-SLICE-CROSS-SLOT-REFUSAL`: Condition: on `VerifySliceProof` (after `SliceMaxBytes`, `UnsupportedRootFormForSliceVerification`, and Option C1 checks), `params.member_declaration.cross_slot_relations()` omits `HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice`, or `(expected_root.role(), expected_root.scheme_id(), expected_root.disclosure_mode())` differs from `(candidate_slice.role(), Some(candidate_slice.scheme_id()), candidate_slice.disclosure_mode())`.
//!   Decision: requires declared `ExpectedRootMatchesCandidateSlice` and enforces exact `(MerkleObjectRole, CommitmentSchemeId, PlaintextRootDisclosureMode)` agreement across `HashingInputSlot::ExpectedRoot` and `HashingInputSlot::CandidateSlice` while allowing each slot's `MerkleCodecKind` to vary independently when both lie in `accepted_codec_kinds` (so an `EvmAbi` chain-record root verifies a `FieldFrame` swarm slice without re-encoding).
//!   Dependency: `HashingMemberDeclaration::cross_slot_relations`, `MerkleRootForm::role`, `MerkleRootForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `MerkleVerifiedSliceForm::role`, `MerkleVerifiedSliceForm::scheme_id`, `MerkleVerifiedSliceForm::disclosure_mode`.
//!   Outcome: returns `Err(HashingCompositionRefusal::MissingRequiredCrossSlotRelation { required_relation: HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice })` or `Err(HashingCompositionRefusal::ExpectedRootSliceMismatch { expected_root_form: expected_root, candidate_slice_form: candidate_slice })`.
//! - `BRANCH-VERIFY-SLICE-PROOF-ACCEPTED`: Condition: `params.stage_params` is `HashingStagePlanParams::VerifySliceProof { max_slice_bytes }` and `payload.input_form` is `HashingInputForm::VerifySliceProof { expected_root, candidate_slice, verification_secret }` satisfying slice-bound, root-support, Option C1, `ExpectedRootMatchesCandidateSlice`, commitment-scheme, capability-slice (across both `expected_root.codec_kind()` and `candidate_slice.codec_kind()`), and `verification_secret` rules.
//!   Decision: exhaustive `match` over `expected_root` inherits `(ObjectRole, CommitmentScheme, DisclosureMode)` from `HashingInputSlot::ExpectedRoot` paired with `max_slice_bytes` into `HashingVerifiedBytesForm` (`PlaintextPublic`, `PlaintextKeyed`, `Ciphertext`, or `Sidecar`).
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `HashingMemberDeclaration::accepted_object_roles`, `HashingMemberDeclaration::accepted_disclosure_modes`, `HashingMemberDeclaration::accepted_codec_kinds`, `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_secret_input_bytes`, `HashingMemberDeclaration::max_verified_slice_bytes`, `MerkleRootForm::role`, `MerkleRootForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `MerkleRootForm::codec_kind`, `MerkleVerifiedSliceForm::role`, `MerkleVerifiedSliceForm::scheme_id`, `MerkleVerifiedSliceForm::disclosure_mode`, `MerkleVerifiedSliceForm::codec_kind`.
//!   Outcome: returns `Ok(HashingOutputForm::VerifySliceProof { verified_bytes })`.
//! - `BRANCH-CUSTODY-CHALLENGE-RELATION-OR-PHASE-REFUSAL`: Condition: on `AnswerCustodyChallenge` or `AuditCustodyResponse`, `params.member_declaration.cross_slot_relations()` omits `HashingCrossSlotRelation::CustodyChallengeMatchesScheme`, `challenge_request.is_audit_packet()` is `true` (`MerkleCustodyChallengeForm::AuditPacket` supplied on `HashingInputSlot::ChallengeRequest`), or on `AuditCustodyResponse` `audit_packet.is_audit_packet()` is `false` (`MerkleCustodyChallengeForm::Request` supplied on `HashingInputSlot::AuditPacket`).
//!   Decision: requires declared `CustodyChallengeMatchesScheme` and checks `MerkleCustodyChallengeForm::is_audit_packet` on `ChallengeRequest` (`false` required) and `AuditPacket` (`true` required) ahead of scheme, codec, and role/disclosure checks.
//!   Dependency: `HashingMemberDeclaration::cross_slot_relations`, `MerkleCustodyChallengeForm::is_audit_packet`.
//!   Outcome: returns `Err(HashingCompositionRefusal::MissingRequiredCrossSlotRelation { required_relation: HashingCrossSlotRelation::CustodyChallengeMatchesScheme })` or `Err(HashingCompositionRefusal::InvalidCustodyChallengeSlotPhase { slot, actual_form })`.
//! - `BRANCH-ANSWER-CUSTODY-CHALLENGE-ACCEPTED`: Condition: `params.stage_params` is `HashingStagePlanParams::AnswerCustodyChallenge { output_codec_kind }` and `payload.input_form` is `HashingInputForm::AnswerCustodyChallenge { object_bytes, outboard, challenge_request, verification_secret }` satisfying `CustodyChallengeMatchesScheme`, `Request` slot phase, `CommitmentSchemeId` and `MerkleCodecKind` checks across `challenge_request`, `output_codec_kind`, and any `Some(outboard_form)`, streamable `object_bytes` role (`AsServedPlaintext`, `EncryptedPayload`, or `HeaderSidecar` matching `outboard_form.role()` when `Some`) and byte ceiling, Option C1 universal `CtMerkle512_4kV1` on unkeyed `Plaintext`, capability-slice membership, and `verification_secret` rules (`Keyed` when `outboard` is `Some(PlaintextKeyed)` or when `outboard` is `None` with `AsServedPlaintext` and `Some(verification_secret)`; unkeyed otherwise).
//!   Decision: inherits `CommitmentScheme` (`challenge_request.scheme_id()`) from `HashingInputSlot::ChallengeRequest` and pairs it with `output_codec_kind` to construct `MerkleCustodyChallengeForm::AuditPacket`.
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `HashingMemberDeclaration::accepted_object_roles`, `HashingMemberDeclaration::accepted_disclosure_modes`, `HashingMemberDeclaration::accepted_codec_kinds`, `HashingMemberDeclaration::accepted_byte_input_roles`, `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_public_input_bytes`, `HashingMemberDeclaration::max_secret_input_bytes`, `MerkleCustodyChallengeForm::is_audit_packet`, `MerkleCustodyChallengeForm::scheme_id`, `MerkleCustodyChallengeForm::codec_kind`, `MerkleOutboardForm::role`, `MerkleOutboardForm::scheme_id`, `MerkleOutboardForm::disclosure_mode`, `MerkleOutboardForm::codec_kind`.
//!   Outcome: returns `Ok(HashingOutputForm::AnswerCustodyChallenge { audit_packet: MerkleCustodyChallengeForm::AuditPacket { scheme_id: challenge_request.scheme_id(), codec_kind: output_codec_kind } })`.
//! - `BRANCH-AUDIT-CUSTODY-NO-UNKEYED-ROLE-REFUSAL`: Condition: on `AuditCustodyResponse` with `verification_secret: None` (after `CustodyChallengeMatchesScheme`, `Request`/`AuditPacket` slot-phase, `CommitmentSchemeId`, and `MerkleCodecKind` checks pass), `params.member_declaration.accepted_object_roles()` contains neither `MerkleObjectRole::Ciphertext`, `MerkleObjectRole::Sidecar`, nor (`MerkleObjectRole::Plaintext` with `params.member_declaration.commitment_scheme_id() == CommitmentSchemeId::CtMerkle512_4kV1` and `PlaintextRootDisclosureMode::Public` in `params.member_declaration.accepted_disclosure_modes()`).
//!   Decision: refuses unkeyed custody-audit verification when the member declaration admits zero unkeyed leaf-challenged object role under its declared `CommitmentSchemeId` (because `ClaimSet` is non-streamable and `Plaintext` without `CtMerkle512_4kV1` `Public` disclosure cannot be audited unkeyed).
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `HashingMemberDeclaration::accepted_object_roles`, `HashingMemberDeclaration::accepted_disclosure_modes`.
//!   Outcome: returns `Err(HashingCompositionRefusal::NoUnkeyedCustodyAuditRoleDeclared { scheme_id: params.member_declaration.commitment_scheme_id() })`.
//! - `BRANCH-AUDIT-CUSTODY-RESPONSE-ACCEPTED`: Condition: `params.stage_params` is `HashingStagePlanParams::AuditCustodyResponse` and `payload.input_form` is `HashingInputForm::AuditCustodyResponse { challenge_request, audit_packet, verification_secret }` satisfying `CustodyChallengeMatchesScheme`, `Request` and `AuditPacket` phases, `CommitmentSchemeId` and `MerkleCodecKind` checks across both slots, and either unkeyed role admissibility (`verification_secret: None`) or `Plaintext` + `Keyed` capability slices and `Keyed` `verification_secret` checks (`verification_secret: Some(secret_form)`).
//!   Decision: inherits `CommitmentScheme` (`challenge_request.scheme_id()`) from `HashingInputSlot::ChallengeRequest` into `HashingCustodyAuditOutcomeForm`.
//!   Dependency: `HashingMemberDeclaration::commitment_scheme_id`, `HashingMemberDeclaration::accepted_object_roles`, `HashingMemberDeclaration::accepted_disclosure_modes`, `HashingMemberDeclaration::accepted_codec_kinds`, `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_secret_input_bytes`, `MerkleCustodyChallengeForm::is_audit_packet`, `MerkleCustodyChallengeForm::scheme_id`, `MerkleCustodyChallengeForm::codec_kind`.
//!   Outcome: returns `Ok(HashingOutputForm::AuditCustodyResponse { outcome: HashingCustodyAuditOutcomeForm { scheme_id: challenge_request.scheme_id() } })`.
//! - `BRANCH-DIGEST-OR-XOF-SECURITY-OR-DOMAIN-REFUSAL`: Condition: on `DigestBytes64` or `ExpandXof`, `expected_security_tier != params.member_declaration.security_tier()`, `domain_tag.customization_mode()` is absent from `params.member_declaration.accepted_customization_modes()`, or `domain_tag.as_bytes().len() > params.member_declaration.max_domain_tag_bytes().min(MAX_HASHING_DOMAIN_TAG_BYTES)`.
//!   Decision: checks closed `HashingSecurityTier` equality against `params.member_declaration.security_tier()` first, then checks `HashingCustomizationMode` membership in `accepted_customization_modes` and `domain_tag.as_bytes().len()` against `0..=params.member_declaration.max_domain_tag_bytes().min(MAX_HASHING_DOMAIN_TAG_BYTES)` on `HashingBoundedField::MaxDomainTagBytes` (`slot: None`).
//!   Dependency: `HashingMemberDeclaration::security_tier`, `HashingMemberDeclaration::accepted_customization_modes`, `HashingMemberDeclaration::max_domain_tag_bytes`, `HashingDomainTag::customization_mode`, `HashingDomainTag::as_bytes`.
//!   Outcome: returns `Err(HashingCompositionRefusal::SecurityTierMismatch { expected_security_tier, member_security_tier: params.member_declaration.security_tier() })`, `Err(HashingCompositionRefusal::UnacceptedCustomizationMode { customization_mode: domain_tag.customization_mode() })`, or `Err(HashingCompositionRefusal::FormBoundOutOfRange { slot: None, field: HashingBoundedField::MaxDomainTagBytes, min_bytes: 0, max_bytes, actual_bytes: domain_tag.as_bytes().len() })`.
//! - `BRANCH-DIGEST-SOURCE-SECRET-OR-SINGLE-USE-BOUND-REFUSAL`: Condition: on `DigestBytes64` or `ExpandXof` (after security-tier, domain-tag, and any `Some(public_prefix)` byte-input checks pass), `source` is `HashingDigestSourceForm::SecretMaterial(HashingSecretInputForm { secret_form })` whose `secret_form.declared_byte_length()` lies outside `MIN_SECRET_BYTE_LENGTH..=params.member_declaration.max_secret_input_bytes().min(MAX_HASHING_SECRET_INPUT_BYTES).min(MAX_SECRET_BYTE_LENGTH)`, or `HashingDigestSourceForm::SingleUseMaterial(HashingSingleUseInputForm { single_use_form })` whose `single_use_form.declared_byte_length()` lies outside `MIN_SINGLE_USE_BYTE_LENGTH..=params.member_declaration.max_single_use_input_bytes().min(MAX_HASHING_SINGLE_USE_INPUT_BYTES).min(MAX_SINGLE_USE_BYTE_LENGTH)`.
//!   Decision: enforces non-zero `SecretWrapper` and `SingleUseWrapper` byte-length bounds from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`] intersected with the member's `max_secret_input_bytes` and `max_single_use_input_bytes` ceilings on `Some(HashingInputSlot::DigestSource)`.
//!   Dependency: `HashingMemberDeclaration::max_secret_input_bytes`, `HashingMemberDeclaration::max_single_use_input_bytes`, `SecretFormDescriptor::declared_byte_length`, `SingleUseFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(HashingCompositionRefusal::FormBoundOutOfRange { slot: Some(HashingInputSlot::DigestSource), field, min_bytes, max_bytes, actual_bytes })` with `field = HashingBoundedField::SecretInputDeclaredBytes` or `HashingBoundedField::SingleUseDeclaredBytes`.
//! - `BRANCH-CONFIDENTIAL-OR-PUBLIC-OUTPUT-MISMATCH`: Condition: on `DigestBytes64` or `ExpandXof` (after `PublicPrefix` and `DigestSource` slot bounds pass), either a confidential `source` (`SecretMaterial` or `SingleUseMaterial` with `SingleUsePayloadKind::Secret`) targets a public output (`secret_output_form: None` on `DigestBytes64` or `HashingXofOutputTarget::PublicBytes` on `ExpandXof`) or runs under a `member_declaration` omitting `HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput`, or a non-confidential `source` (`PublicBytes` or `SingleUseMaterial` with `SingleUsePayloadKind::Public`) targets a secret output (`secret_output_form: Some(_)` on `DigestBytes64` or `HashingXofOutputTarget::SecretMaterial` on `ExpandXof`).
//!   Decision: exhaustively matches `SingleUseFormDescriptor::payload_kind` (`Secret` vs `Public`) and source/target confidentiality so confidential inputs never emit unwrapped public bytes and public-only unkeyed inputs never fabricate zero-entropy `SecretWrapper` outputs.
//!   Dependency: `HashingMemberDeclaration::cross_slot_relations`, `SingleUseFormDescriptor::payload_kind`.
//!   Outcome: returns `Err(HashingCompositionRefusal::ConfidentialSourceRequiresSecretOutput { operation })`, `Err(HashingCompositionRefusal::MissingRequiredCrossSlotRelation { required_relation: HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput })`, or `Err(HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput { operation })`.
//! - `BRANCH-DIGEST-OR-XOF-OUTPUT-WIDTH-REFUSAL`: Condition: on `DigestBytes64` or `ExpandXof` (after confidentiality alignment passes), either a secret-targeted output (`secret_output_form: Some(output_secret_form)` or `HashingXofOutputTarget::SecretMaterial { output_secret_form }`) carries `output_secret_form.declared_byte_length()` outside `MIN_SECRET_BYTE_LENGTH..=params.member_declaration.max_secret_xof_output_bytes().min(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES).min(MAX_SECRET_BYTE_LENGTH)`, `DigestBytes64` carries `output_secret_form.declared_byte_length() != BYTES64_DIGEST_BYTE_LENGTH` (`64`), or `ExpandXof` specifies `HashingXofOutputTarget::PublicBytes { output_byte_length }` with `usize::try_from(output_byte_length)` failing or outside `1..=params.member_declaration.max_xof_output_bytes().min(MAX_HASHING_XOF_OUTPUT_BYTES)`.
//!   Decision: checks `SecretXofDeclaredBytes` against `MIN_SECRET_BYTE_LENGTH..=max_bytes` first (followed on `DigestBytes64` by exact `BYTES64_DIGEST_BYTE_LENGTH` equality), or checks `XofOutputByteLength` against `1..=max_bytes` (`slot: None`).
//!   Dependency: `HashingMemberDeclaration::max_xof_output_bytes`, `HashingMemberDeclaration::max_secret_xof_output_bytes`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(HashingCompositionRefusal::FormBoundOutOfRange { slot: None, field, min_bytes: 1, max_bytes, actual_bytes })` (`SecretXofDeclaredBytes` or `XofOutputByteLength`) or `Err(HashingCompositionRefusal::SecretDigestWidthMismatch { expected_bytes: BYTES64_DIGEST_BYTE_LENGTH, actual_bytes })`.
//! - `BRANCH-DIGEST-BYTES64-ACCEPTED`: Condition: `params.stage_params` is `HashingStagePlanParams::DigestBytes64 { expected_security_tier, domain_tag, secret_output_form }` and `payload.input_form` is `HashingInputForm::DigestBytes64 { public_prefix, source }` satisfying security-tier, domain-tag, `public_prefix`, `source`, confidentiality, and `BYTES64_DIGEST_BYTE_LENGTH` width rules.
//!   Decision: maps `secret_output_form: None` onto `HashingDigestOutputForm::PublicDigest(HashingBytes64DigestForm { security_tier: expected_security_tier, customization_mode: domain_tag.customization_mode() })` and `secret_output_form: Some(output_secret_form)` onto `HashingDigestOutputForm::SecretDigest(HashingSecretXofOutputForm { security_tier: expected_security_tier, customization_mode: domain_tag.customization_mode(), output_secret_form })`.
//!   Dependency: `HashingMemberDeclaration::security_tier`, `HashingMemberDeclaration::accepted_customization_modes`, `HashingMemberDeclaration::accepted_byte_input_roles`, `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_domain_tag_bytes`, `HashingMemberDeclaration::max_public_input_bytes`, `HashingMemberDeclaration::max_secret_input_bytes`, `HashingMemberDeclaration::max_single_use_input_bytes`, `HashingMemberDeclaration::max_secret_xof_output_bytes`, `HashingDomainTag::customization_mode`, `HashingDomainTag::as_bytes`, `SingleUseFormDescriptor::payload_kind`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Ok(HashingOutputForm::DigestBytes64 { digest })`.
//! - `BRANCH-EXPAND-XOF-ACCEPTED`: Condition: `params.stage_params` is `HashingStagePlanParams::ExpandXof { expected_security_tier, domain_tag, output_target }` and `payload.input_form` is `HashingInputForm::ExpandXof { public_prefix, source }` satisfying security-tier, domain-tag, `public_prefix`, `source`, confidentiality, and output byte-length rules.
//!   Decision: exhaustive `match` over `output_target` maps `HashingXofOutputTarget::PublicBytes { output_byte_length }` onto `HashingXofOutputEnvelopeForm::PublicStream(HashingXofOutputForm { security_tier: expected_security_tier, customization_mode: domain_tag.customization_mode(), output_byte_length })` and `HashingXofOutputTarget::SecretMaterial { output_secret_form }` onto `HashingXofOutputEnvelopeForm::SecretStream(HashingSecretXofOutputForm { security_tier: expected_security_tier, customization_mode: domain_tag.customization_mode(), output_secret_form })`.
//!   Dependency: `HashingMemberDeclaration::security_tier`, `HashingMemberDeclaration::accepted_customization_modes`, `HashingMemberDeclaration::accepted_byte_input_roles`, `HashingMemberDeclaration::cross_slot_relations`, `HashingMemberDeclaration::max_domain_tag_bytes`, `HashingMemberDeclaration::max_public_input_bytes`, `HashingMemberDeclaration::max_secret_input_bytes`, `HashingMemberDeclaration::max_single_use_input_bytes`, `HashingMemberDeclaration::max_xof_output_bytes`, `HashingMemberDeclaration::max_secret_xof_output_bytes`, `HashingDomainTag::customization_mode`, `HashingDomainTag::as_bytes`, `SingleUseFormDescriptor::payload_kind`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Ok(HashingOutputForm::ExpandXof { xof_output })`.
//!
//! Branches (`HashingCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `HashingCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` across every `HashingCompositionRefusal` variant renders canonical identifier spellings (`name`), optional slot names, and non-secret byte bounds without reading or exposing secret or single-use payload bytes.
//!   Dependency: `HashingOperationKind::name`, `MerkleObjectRole::name`, `PlaintextRootDisclosureMode::name`, `CommitmentSchemeId::name`, `HashingSecurityTier::name`, `MerkleCodecKind::name`, `HashingByteInputRole::name`, `HashingCustomizationMode::name`, `HashingCrossSlotRelation::name`, `HashingInputSlot::name`, `HashingBoundedField::name`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free composition-refusal diagnostic message and returns `std::fmt::Result`.

mod custody_operations;
mod digest_operations;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod operations;
mod refusal_display;
mod slice_operations;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_commit_and_extract_slice;
#[cfg(test)]
mod test_custody_and_digest;
#[cfg(test)]
mod test_digest_outputs_and_display;
#[cfg(test)]
mod test_digest_source_refusals;
#[cfg(test)]
mod test_merkle_slot_refusals;
#[cfg(test)]
mod test_refusal_display;
#[cfg(test)]
mod test_verify_slice_proof;

use crate::declaration::{HashingInputForm, HashingStagePlanParams};

use self::custody_operations::{accept_answer_custody_challenge, accept_audit_custody_response};
use self::digest_operations::{accept_digest_bytes64, accept_expand_xof};
pub use self::interface::{
    HashingAcceptanceDeps, HashingAcceptanceFn, HashingAcceptanceParams, HashingAcceptancePayload,
    HashingAcceptanceReturn, HashingCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    HashingAcceptanceDepsOverrides, HashingAcceptanceParamsOverrides,
    HashingAcceptancePayloadOverrides, build_hashing_acceptance_deps,
    build_hashing_acceptance_params, build_hashing_acceptance_payload, mock_accept_hashing_forms,
};
use self::operations::accept_commit_merkle;
use self::slice_operations::{accept_extract_verified_slice, accept_verify_slice_proof};

/// Pure deterministic pre-run DAG fold and pre-decode on-receipt hashing slot-form, commitment-scheme, Option C1, and
/// confidentiality acceptance entrypoint.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-02, BRANCH-COMMIT-MERKLE-ACCEPTED, BRANCH-VERIFY-SLICE-PROOF-ACCEPTED
/// // Contract: accept_hashing_forms computes CommitMerkle and cross-codec VerifySliceProof output forms from declarations, stage parameters, and input slot forms alone.
/// // Arrange: CtMerkle512_4kV1 member declaration, CommitMerkle PlaintextPublic stage, and EvmAbi-root vs FieldFrame-slice VerifySliceProof stage.
/// // Act: evaluate accept_hashing_forms on both (params, payload) pairs.
/// // Assert: CommitMerkle emits root + outboard forms and VerifySliceProof inherits PlaintextPublic verified-bytes form.
/// use hashing_port::acceptance::{
///     HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload,
///     accept_hashing_forms,
/// };
/// use hashing_port::declaration::{
///     HashingByteInputForm, HashingByteInputRole, HashingCrossSlotRelation,
///     HashingCustomizationMode, HashingIdentifier, HashingInputForm, HashingMemberDeclaration,
///     HashingMemberDeclarationConstructorParams, HashingOutputForm, HashingSecurityTier,
///     HashingStagePlanParams, HashingVerifiedBytesForm, MAX_HASHING_DOMAIN_TAG_BYTES,
///     MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
///     MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
///     MAX_HASHING_XOF_OUTPUT_BYTES,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
///     MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
/// };
/// use std::collections::BTreeSet;
///
/// // Arrange
/// let declaration = HashingMemberDeclaration::try_new(
///     HashingMemberDeclarationConstructorParams {
///         identifier: HashingIdentifier::CtMerkle,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         security_tier: HashingSecurityTier::PostQuantumCategory5,
///         accepted_object_roles: BTreeSet::from(MerkleObjectRole::ALL),
///         accepted_disclosure_modes: BTreeSet::from(PlaintextRootDisclosureMode::ALL),
///         accepted_codec_kinds: BTreeSet::from(MerkleCodecKind::ALL),
///         accepted_byte_input_roles: BTreeSet::from(HashingByteInputRole::ALL),
///         accepted_customization_modes: BTreeSet::from(HashingCustomizationMode::ALL),
///         cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
///         max_public_input_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
///         max_secret_input_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
///         max_single_use_input_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
///         max_verified_slice_bytes: MAX_VERIFIED_SLICE_BYTES,
///         max_domain_tag_bytes: MAX_HASHING_DOMAIN_TAG_BYTES,
///         max_xof_output_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
///         max_secret_xof_output_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
///     },
/// )?;
/// let deps = HashingAcceptanceDeps;
///
/// // Act
/// let commit_out = accept_hashing_forms(
///     &deps,
///     HashingAcceptanceParams {
///         member_declaration: declaration.clone(),
///         stage_params: HashingStagePlanParams::CommitMerkle {
///             target_root_form: MerkleRootForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::EvmAbi,
///             },
///             emit_outboard: true,
///         },
///     },
///     HashingAcceptancePayload {
///         input_form: HashingInputForm::CommitMerkle {
///             payload_bytes: HashingByteInputForm {
///                 input_role: HashingByteInputRole::AsServedPlaintext,
///                 max_payload_bytes: 4_096,
///             },
///             verification_secret: None,
///         },
///     },
/// )?;
/// let verify_out = accept_hashing_forms(
///     &deps,
///     HashingAcceptanceParams {
///         member_declaration: declaration,
///         stage_params: HashingStagePlanParams::VerifySliceProof {
///             max_slice_bytes: 4_096,
///         },
///     },
///     HashingAcceptancePayload {
///         input_form: HashingInputForm::VerifySliceProof {
///             expected_root: MerkleRootForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::EvmAbi,
///             },
///             candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///             verification_secret: None,
///         },
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     commit_out,
///     HashingOutputForm::CommitMerkle {
///         root: MerkleRootForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         outboard: Some(MerkleOutboardForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::EvmAbi,
///         }),
///     }
/// );
/// assert_eq!(
///     verify_out,
///     HashingOutputForm::VerifySliceProof {
///         verified_bytes: HashingVerifiedBytesForm::PlaintextPublic {
///             max_slice_bytes: 4_096,
///         },
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_hashing_forms(
    _deps: &HashingAcceptanceDeps,
    params: HashingAcceptanceParams,
    payload: HashingAcceptancePayload,
) -> HashingAcceptanceReturn {
    let expected_operation = params.stage_params.operation_kind();
    let actual_operation = payload.input_form.operation_kind();
    if expected_operation != actual_operation {
        return Err(HashingCompositionRefusal::OperationKindMismatch {
            expected_operation,
            actual_operation,
        });
    }

    let decl = &params.member_declaration;
    match (params.stage_params, payload.input_form) {
        (
            HashingStagePlanParams::CommitMerkle {
                target_root_form,
                emit_outboard,
            },
            HashingInputForm::CommitMerkle {
                payload_bytes,
                verification_secret,
            },
        ) => accept_commit_merkle(
            decl,
            target_root_form,
            emit_outboard,
            payload_bytes,
            verification_secret,
        ),
        (
            HashingStagePlanParams::ExtractVerifiedSlice { max_slice_bytes },
            HashingInputForm::ExtractVerifiedSlice {
                object_bytes,
                outboard,
                slice_range,
                verification_secret,
            },
        ) => accept_extract_verified_slice(
            decl,
            max_slice_bytes,
            object_bytes,
            outboard,
            slice_range,
            verification_secret,
        ),
        (
            HashingStagePlanParams::VerifySliceProof { max_slice_bytes },
            HashingInputForm::VerifySliceProof {
                expected_root,
                candidate_slice,
                verification_secret,
            },
        ) => accept_verify_slice_proof(
            decl,
            max_slice_bytes,
            expected_root,
            candidate_slice,
            verification_secret,
        ),
        (
            HashingStagePlanParams::AnswerCustodyChallenge { output_codec_kind },
            HashingInputForm::AnswerCustodyChallenge {
                object_bytes,
                outboard,
                challenge_request,
                verification_secret,
            },
        ) => accept_answer_custody_challenge(
            decl,
            output_codec_kind,
            object_bytes,
            outboard,
            challenge_request,
            verification_secret,
        ),
        (
            HashingStagePlanParams::AuditCustodyResponse,
            HashingInputForm::AuditCustodyResponse {
                challenge_request,
                audit_packet,
                verification_secret,
            },
        ) => accept_audit_custody_response(
            decl,
            challenge_request,
            audit_packet,
            verification_secret,
        ),
        (
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier,
                domain_tag,
                secret_output_form,
            },
            HashingInputForm::DigestBytes64 {
                public_prefix,
                source,
            },
        ) => accept_digest_bytes64(
            decl,
            expected_security_tier,
            &domain_tag,
            secret_output_form,
            public_prefix,
            source,
        ),
        (
            HashingStagePlanParams::ExpandXof {
                expected_security_tier,
                domain_tag,
                output_target,
            },
            HashingInputForm::ExpandXof {
                public_prefix,
                source,
            },
        ) => accept_expand_xof(
            decl,
            expected_security_tier,
            &domain_tag,
            output_target,
            public_prefix,
            source,
        ),
        (
            HashingStagePlanParams::CommitMerkle { .. },
            HashingInputForm::ExtractVerifiedSlice { .. }
            | HashingInputForm::VerifySliceProof { .. }
            | HashingInputForm::AnswerCustodyChallenge { .. }
            | HashingInputForm::AuditCustodyResponse { .. }
            | HashingInputForm::DigestBytes64 { .. }
            | HashingInputForm::ExpandXof { .. },
        )
        | (
            HashingStagePlanParams::ExtractVerifiedSlice { .. },
            HashingInputForm::CommitMerkle { .. }
            | HashingInputForm::VerifySliceProof { .. }
            | HashingInputForm::AnswerCustodyChallenge { .. }
            | HashingInputForm::AuditCustodyResponse { .. }
            | HashingInputForm::DigestBytes64 { .. }
            | HashingInputForm::ExpandXof { .. },
        )
        | (
            HashingStagePlanParams::VerifySliceProof { .. },
            HashingInputForm::CommitMerkle { .. }
            | HashingInputForm::ExtractVerifiedSlice { .. }
            | HashingInputForm::AnswerCustodyChallenge { .. }
            | HashingInputForm::AuditCustodyResponse { .. }
            | HashingInputForm::DigestBytes64 { .. }
            | HashingInputForm::ExpandXof { .. },
        )
        | (
            HashingStagePlanParams::AnswerCustodyChallenge { .. },
            HashingInputForm::CommitMerkle { .. }
            | HashingInputForm::ExtractVerifiedSlice { .. }
            | HashingInputForm::VerifySliceProof { .. }
            | HashingInputForm::AuditCustodyResponse { .. }
            | HashingInputForm::DigestBytes64 { .. }
            | HashingInputForm::ExpandXof { .. },
        )
        | (
            HashingStagePlanParams::AuditCustodyResponse,
            HashingInputForm::CommitMerkle { .. }
            | HashingInputForm::ExtractVerifiedSlice { .. }
            | HashingInputForm::VerifySliceProof { .. }
            | HashingInputForm::AnswerCustodyChallenge { .. }
            | HashingInputForm::DigestBytes64 { .. }
            | HashingInputForm::ExpandXof { .. },
        )
        | (
            HashingStagePlanParams::DigestBytes64 { .. },
            HashingInputForm::CommitMerkle { .. }
            | HashingInputForm::ExtractVerifiedSlice { .. }
            | HashingInputForm::VerifySliceProof { .. }
            | HashingInputForm::AnswerCustodyChallenge { .. }
            | HashingInputForm::AuditCustodyResponse { .. }
            | HashingInputForm::ExpandXof { .. },
        )
        | (
            HashingStagePlanParams::ExpandXof { .. },
            HashingInputForm::CommitMerkle { .. }
            | HashingInputForm::ExtractVerifiedSlice { .. }
            | HashingInputForm::VerifySliceProof { .. }
            | HashingInputForm::AnswerCustodyChallenge { .. }
            | HashingInputForm::AuditCustodyResponse { .. }
            | HashingInputForm::DigestBytes64 { .. },
        ) => Err(HashingCompositionRefusal::OperationKindMismatch {
            expected_operation,
            actual_operation,
        }),
    }
}
