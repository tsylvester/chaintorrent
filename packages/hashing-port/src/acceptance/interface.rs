//! Four-slot acceptance signature types and secret-free pre-run and pre-decode [`HashingCompositionRefusal`] error
//! surface for [`super`].

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
    MerkleRootForm, MerkleVerificationSecretForm, MerkleVerifiedSliceForm,
    PlaintextRootDisclosureMode,
};

use crate::declaration::{
    HashingBoundedField, HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode,
    HashingInputForm, HashingInputSlot, HashingMemberDeclaration, HashingOperationKind,
    HashingOutputForm, HashingSecurityTier, HashingStagePlanParams,
};

/// Fieldless collaborator slot for [`super::accept_hashing_forms`], holding zero port handles because form acceptance
/// performs pure deterministic descriptor validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashingAcceptanceDeps;

/// Static declaration and stage plan parameters slot for [`super::accept_hashing_forms`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingAcceptanceParams {
    /// Static capability declaration of the selected `hashing-port` concrete member.
    pub member_declaration: HashingMemberDeclaration,
    /// Admitted stage plan parameters fixing pre-run output forms or mode selectors.
    pub stage_params: HashingStagePlanParams,
}

/// Input form-descriptor payload slot for [`super::accept_hashing_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashingAcceptancePayload {
    /// Closed input slot form descriptors projected from upstream stage declarations or received boundary envelopes.
    pub input_form: HashingInputForm,
}

/// Distinct pre-run DAG fold and pre-decode on-receipt composition refusal for `hashing-port` stages, carrying zero
/// secret or single-use payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-02, BRANCH-OPTION-C1-REQUIRES-CT-MERKLE-512, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE
/// // Contract: HashingCompositionRefusal surfaces Option C1 universal CtMerkle512_4kV1 violations on non-CtMerkle512_4kV1 declarations and formats canonical snake-case identifiers via Display.
/// // Arrange: Blake3Bao1k member declaration and CommitMerkle stage targeting MerkleRootForm::PlaintextPublic.
/// // Act: invoke accept_hashing_forms and format the returned HashingCompositionRefusal via Display.
/// // Assert: returns OptionC1RequiresCtMerkle512 for (Plaintext, Some(Public), Blake3Bao1k) and Display contains canonical identifier spellings.
/// use hashing_port::acceptance::{
///     HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload,
///     HashingCompositionRefusal, accept_hashing_forms,
/// };
/// use hashing_port::declaration::{
///     HashingByteInputForm, HashingByteInputRole, HashingCrossSlotRelation,
///     HashingCustomizationMode, HashingIdentifier, HashingInputForm, HashingMemberDeclaration,
///     HashingMemberDeclarationConstructorParams, HashingSecurityTier, HashingStagePlanParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
///     PlaintextRootDisclosureMode,
/// };
/// use std::collections::BTreeSet;
///
/// // Arrange
/// let member_declaration = HashingMemberDeclaration::try_new(
///     HashingMemberDeclarationConstructorParams {
///         identifier: HashingIdentifier::Blake3Bao,
///         commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         security_tier: HashingSecurityTier::Classical128,
///         accepted_object_roles: BTreeSet::from([MerkleObjectRole::Plaintext]),
///         accepted_disclosure_modes: BTreeSet::from([PlaintextRootDisclosureMode::Keyed]),
///         accepted_codec_kinds: BTreeSet::from([MerkleCodecKind::FieldFrame]),
///         accepted_byte_input_roles: BTreeSet::from([HashingByteInputRole::AsServedPlaintext]),
///         accepted_customization_modes: BTreeSet::from([HashingCustomizationMode::Uncustomized]),
///         cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
///         max_public_input_bytes: 4_096,
///         max_secret_input_bytes: 64,
///         max_single_use_input_bytes: 64,
///         max_verified_slice_bytes: 4_096,
///         max_domain_tag_bytes: 64,
///         max_xof_output_bytes: 64,
///         max_secret_xof_output_bytes: 64,
///     },
/// )?;
/// let params = HashingAcceptanceParams {
///     member_declaration,
///     stage_params: HashingStagePlanParams::CommitMerkle {
///         target_root_form: MerkleRootForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::FieldFrame,
///         },
///         emit_outboard: false,
///     },
/// };
/// let payload = HashingAcceptancePayload {
///     input_form: HashingInputForm::CommitMerkle {
///         payload_bytes: HashingByteInputForm {
///             input_role: HashingByteInputRole::AsServedPlaintext,
///             max_payload_bytes: 1_024,
///         },
///         verification_secret: None,
///     },
/// };
///
/// // Act
/// let outcome = accept_hashing_forms(&HashingAcceptanceDeps, params, payload);
///
/// // Assert
/// let expected = HashingCompositionRefusal::OptionC1RequiresCtMerkle512 {
///     role: MerkleObjectRole::Plaintext,
///     disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
///     member_scheme_id: CommitmentSchemeId::Blake3Bao1k,
/// };
/// assert_eq!(outcome, Err(expected));
/// assert!(expected.to_string().contains("blake3_bao_1k"));
/// assert!(expected.to_string().contains("public"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashingCompositionRefusal {
    /// Stage plan parameters and input form envelope selected different [`HashingOperationKind`] values.
    OperationKindMismatch {
        /// Operation kind projected by [`HashingStagePlanParams::operation_kind`].
        expected_operation: HashingOperationKind,
        /// Operation kind projected by [`HashingInputForm::operation_kind`].
        actual_operation: HashingOperationKind,
    },
    /// Option C1 universal `CT-MERKLE-512-4K-V1` commitment target or input was paired with a non-`CtMerkle512_4kV1`
    /// member declaration.
    OptionC1RequiresCtMerkle512 {
        /// Target or input [`MerkleObjectRole`] governed by Option C1.
        role: MerkleObjectRole,
        /// Optional plaintext disclosure mode (`Some(Public)` on public plaintext; `None` on `ClaimSet`).
        disclosure_mode: Option<PlaintextRootDisclosureMode>,
        /// Non-`CtMerkle512_4kV1` scheme declared by the selected member.
        member_scheme_id: CommitmentSchemeId,
    },
    /// Target or input slot form carried a [`CommitmentSchemeId`] unequal to the member's declared scheme.
    CommitmentSchemeMismatch {
        /// `None` on stage-plan `target_root_form`; `Some(HashingInputSlot)` on an input slot.
        slot: Option<HashingInputSlot>,
        /// Commitment scheme declared by the selected member.
        expected_scheme_id: CommitmentSchemeId,
        /// Mismatched commitment scheme carried by the target or input slot form.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// `DigestBytes64` or `ExpandXof` stage required a [`HashingSecurityTier`] unequal to the member's declared tier.
    SecurityTierMismatch {
        /// Security tier required by stage plan parameters.
        expected_security_tier: HashingSecurityTier,
        /// Security tier declared by the selected member.
        member_security_tier: HashingSecurityTier,
    },
    /// Required [`MerkleObjectRole`] is absent from `accepted_object_roles`.
    UnacceptedObjectRole {
        /// Unaccepted Merkle object role.
        role: MerkleObjectRole,
    },
    /// Required [`PlaintextRootDisclosureMode`] is absent from `accepted_disclosure_modes`.
    UnacceptedDisclosureMode {
        /// Unaccepted plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Stage or input slot [`MerkleCodecKind`] is absent from `accepted_codec_kinds`.
    UnacceptedCodecKind {
        /// `None` on stage-plan `target_root_form` or `output_codec_kind`; `Some(HashingInputSlot)` on an input slot.
        slot: Option<HashingInputSlot>,
        /// Unaccepted canonical wire framing codec kind.
        codec_kind: MerkleCodecKind,
    },
    /// Byte-input slot [`HashingByteInputRole`] is absent from `accepted_byte_input_roles`.
    UnacceptedByteInputRole {
        /// Input slot carrying the unaccepted byte-input role.
        slot: HashingInputSlot,
        /// Unaccepted byte-only payload role.
        input_role: HashingByteInputRole,
    },
    /// Byte-input slot [`HashingByteInputRole`] disagreed with the required [`MerkleObjectRole`] or streamable custody
    /// roles.
    ByteInputRoleMismatch {
        /// Merkle byte-input slot carrying the mismatched role.
        slot: HashingInputSlot,
        /// Expected [`MerkleObjectRole`], or `None` on `AnswerCustodyChallenge` with `outboard: None` when a
        /// non-streamable role was supplied.
        expected_object_role: Option<MerkleObjectRole>,
        /// Actual byte-input role carried by `slot`.
        actual_input_role: HashingByteInputRole,
    },
    /// Stage domain tag [`HashingCustomizationMode`] is absent from `accepted_customization_modes`.
    UnacceptedCustomizationMode {
        /// Unaccepted domain-customization mode.
        customization_mode: HashingCustomizationMode,
    },
    /// Member declaration omitted a [`HashingCrossSlotRelation`] required by the operation's disclosure or
    /// confidentiality mode.
    MissingRequiredCrossSlotRelation {
        /// Required cross-slot relation absent from `cross_slot_relations`.
        required_relation: HashingCrossSlotRelation,
    },
    /// Stage parameter or input slot byte bound fell outside `[min_bytes, max_bytes]`.
    FormBoundOutOfRange {
        /// `None` on stage parameters; `Some(HashingInputSlot)` on an input slot.
        slot: Option<HashingInputSlot>,
        /// Closed identifier naming the out-of-range bounded field.
        field: HashingBoundedField,
        /// Minimum admissible byte length.
        min_bytes: usize,
        /// Maximum admissible byte length.
        max_bytes: usize,
        /// Rejected byte length.
        actual_bytes: usize,
    },
    /// `ExtractVerifiedSlice` `slice_range.max_slice_bytes` exceeded stage `max_slice_bytes`.
    SliceRangeExceedsStageLimit {
        /// Stage `max_slice_bytes` ceiling.
        stage_max_slice_bytes: u32,
        /// Input `slice_range.max_slice_bytes` ceiling exceeding `stage_max_slice_bytes`.
        range_max_slice_bytes: u32,
    },
    /// `CommitMerkle` enabled `emit_outboard: true` on `PlaintextAbsent` or `ClaimSet`.
    OutboardUnsupportedForRootForm {
        /// Target root form lacking a pre-order Bao [`protocol_products::merkle_commitment::MerkleOutboardForm`]
        /// counterpart.
        target_root_form: MerkleRootForm,
    },
    /// `VerifySliceProof` received `PlaintextAbsent` or `ClaimSet` on `HashingInputSlot::ExpectedRoot`.
    UnsupportedRootFormForSliceVerification {
        /// Expected root form lacking a verified-slice verification counterpart.
        expected_root_form: MerkleRootForm,
    },
    /// Keyed-disclosure plaintext operation received `verification_secret: None`.
    MissingVerificationSecretForKeyedPlaintext {
        /// Active commitment scheme requiring a matching verification secret.
        scheme_id: CommitmentSchemeId,
    },
    /// Non-keyed operation received `verification_secret: Some(actual_secret_form)`.
    UnexpectedVerificationSecret {
        /// Unexpected verification-secret form supplied to a non-keyed operation.
        actual_secret_form: MerkleVerificationSecretForm,
    },
    /// `VerifySliceProof` `expected_root` and `candidate_slice` disagreed in role, scheme, or disclosure mode.
    ExpectedRootSliceMismatch {
        /// Expected Merkle root commitment form.
        expected_root_form: MerkleRootForm,
        /// Mismatched candidate verified slice proof form.
        candidate_slice_form: MerkleVerifiedSliceForm,
    },
    /// Custody-challenge slot carried `AuditPacket` where `Request` was required or `Request` where `AuditPacket` was
    /// required.
    InvalidCustodyChallengeSlotPhase {
        /// Custody-challenge input slot (`ChallengeRequest` or `AuditPacket`).
        slot: HashingInputSlot,
        /// Custody-challenge form carrying the invalid phase.
        actual_form: MerkleCustodyChallengeForm,
    },
    /// Unkeyed `AuditCustodyResponse` ran under a member declaration admitting zero unkeyed leaf-challenged object
    /// role.
    NoUnkeyedCustodyAuditRoleDeclared {
        /// Member declaration commitment scheme admitting zero unkeyed leaf-challenged role.
        scheme_id: CommitmentSchemeId,
    },
    /// Confidential `DigestBytes64` or `ExpandXof` input source targeted a non-secret public output.
    ConfidentialSourceRequiresSecretOutput {
        /// Digest or XOF operation kind violating confidential output custody.
        operation: HashingOperationKind,
    },
    /// Non-confidential public `DigestBytes64` or `ExpandXof` input source targeted a secret-wrapped output.
    PublicSourceCannotEmitSecretOutput {
        /// Digest or XOF operation kind refusing fabricated secret output custody.
        operation: HashingOperationKind,
    },
    /// Secret-targeted `DigestBytes64` `output_secret_form` carried `declared_byte_length != 64`.
    SecretDigestWidthMismatch {
        /// Required `64`-byte digest width ([`crate::declaration::BYTES64_DIGEST_BYTE_LENGTH`]).
        expected_bytes: usize,
        /// Rejected non-`64` secret output byte length.
        actual_bytes: usize,
    },
}

/// Direct two-arm acceptance return yielding computed [`HashingOutputForm`] or [`HashingCompositionRefusal`].
pub type HashingAcceptanceReturn = Result<HashingOutputForm, HashingCompositionRefusal>;

/// Named four-slot function-pointer signature for [`super::accept_hashing_forms`].
pub type HashingAcceptanceFn = fn(
    &HashingAcceptanceDeps,
    HashingAcceptanceParams,
    HashingAcceptancePayload,
) -> HashingAcceptanceReturn;
