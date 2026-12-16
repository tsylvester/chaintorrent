//! Closed domain, encoding-version, member, operation, custody, slot, relation, inherited-property, posture, and invariant-violation identifier enums and admission return aliases for [`super`].

use super::interface_error::CipherDeclarationError;

/// Closed identifier naming every closed identifier and form-descriptor domain in [`super`] (`1_u8..=19_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Additive private canonical encoding-version set (`"encoding_version"`, wire code `2`).
    EncodingVersion,
    /// Payload-cipher member identifier set (`"member"`, wire code `3`).
    Member,
    /// Payload-cipher operation set (`"operation"`, wire code `4`).
    Operation,
    /// Initialization-vector custody mode set (`"iv_custody_mode"`, wire code `5`).
    IvCustodyMode,
    /// Piece-group key custody mode set (`"key_custody_mode"`, wire code `6`).
    KeyCustodyMode,
    /// Slice payload confidentiality kind set (`"slice_payload_kind"`, wire code `7`).
    SlicePayloadKind,
    /// Named input slot set (`"input_slot"`, wire code `8`).
    InputSlot,
    /// Named output slot set (`"output_slot"`, wire code `9`).
    OutputSlot,
    /// Cross-slot relation rule set (`"cross_slot_relation"`, wire code `10`).
    CrossSlotRelation,
    /// Output inherited-property set (`"inherited_property"`, wire code `11`).
    InheritedProperty,
    /// Inner family selection policy set (`"inner_selection_policy"`, wire code `12`).
    InnerSelectionPolicy,
    /// Irreversible-effect posture set (`"effect_posture"`, wire code `13`).
    EffectPosture,
    /// Crash-repetition behavior set (`"crash_repetition"`, wire code `14`).
    CrashRepetition,
    /// Member-declaration invariant violation set (`"invariant_violation"`, wire code `15`).
    InvariantViolation,
    /// Initialization-vector product form-descriptor set (`"iv_form"`, wire code `16`).
    IvForm,
    /// Initialization-vector slot form-descriptor set (`"iv_slot_form"`, wire code `17`).
    IvSlotForm,
    /// Piece-group key slot form-descriptor set (`"key_slot_form"`, wire code `18`).
    KeySlotForm,
    /// Piece-group slice form-descriptor set (`"slice_form"`, wire code `19`).
    SliceForm,
}

/// Two-arm boundary admission return type for [`CipherDeclarationDomain`].
pub type CipherDeclarationDomainAdmissionReturn =
    Result<CipherDeclarationDomain, CipherDeclarationError>;

/// Closed additive private canonical byte encoding version prepended ahead of [`super::CipherIvProduct`], [`super::SingleUseCipherIvProduct`], and [`super::CipherSliceProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherEncodingVersion {
    /// Initial `1`-byte versioned canonical wire frame (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`CipherEncodingVersion`].
pub type CipherEncodingVersionAdmissionReturn =
    Result<CipherEncodingVersion, CipherDeclarationError>;

/// Closed payload stream-cipher member identifier (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-MEMBER-DECLARATION-VALID-AND-ADMITS
/// // Contract: CipherIdentifier::Aes256Ctr exposes canonical spelling "aes_256_ctr", wire code 1_u8, and static 64/64 2^68-byte CipherMemberDeclaration, and round-trips through try_from_name and try_from_wire_code.
/// // Arrange: select CipherIdentifier::Aes256Ctr and its canonical spelling and wire code.
/// // Act: query name(), wire_code(), suite_payload_cipher(), declaration(), try_from_name(), and try_from_wire_code().
/// // Assert: spelling is "aes_256_ctr", wire code is 1_u8, suite cipher is Aes256Ctr, admissions return Ok(Aes256Ctr), and declaration enforces 32B key, 16B block, SixtyFourIvSixtyFour, u64::MAX max_counter_value, 2^68 max_addressable_bytes, and SingleUseSixtyFourIvSixtyFour admitted on Encrypt and refused on Decrypt.
/// use cipher_port::declaration::{
///     AES_256_KEY_BYTES, AES_CTR_64_64_MAX_COUNTER_VALUE, CIPHER_BLOCK_BYTES, CipherIdentifier,
///     CipherIvSlotFormDescriptor, CipherOperation,
/// };
/// use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;
/// use protocol_products::piece_geometry::{
///     AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, CounterLayout,
/// };
///
/// // Arrange
/// let member = CipherIdentifier::Aes256Ctr;
///
/// // Act
/// let declaration = member.declaration();
/// let by_name = CipherIdentifier::try_from_name("aes_256_ctr")?;
/// let by_code = CipherIdentifier::try_from_wire_code(1_u8)?;
///
/// // Assert
/// assert_eq!(member.name(), "aes_256_ctr");
/// assert_eq!(member.wire_code(), 1_u8);
/// assert_eq!(member.suite_payload_cipher(), SuitePayloadCipherIdentifier::Aes256Ctr);
/// assert_eq!(by_name, member);
/// assert_eq!(by_code, member);
/// assert_eq!(declaration.key_byte_length(), AES_256_KEY_BYTES);
/// assert_eq!(declaration.block_byte_length(), CIPHER_BLOCK_BYTES);
/// assert_eq!(declaration.counter_layout(), CounterLayout::SixtyFourIvSixtyFour);
/// assert_eq!(declaration.max_counter_value(), AES_CTR_64_64_MAX_COUNTER_VALUE);
/// assert_eq!(declaration.max_addressable_bytes(), AES_CTR_64_64_MAX_ADDRESSABLE_BYTES);
/// assert!(declaration.admits_iv_slot_form(
///     CipherOperation::Encrypt,
///     CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
/// ));
/// assert!(!declaration.admits_iv_slot_form(
///     CipherOperation::Decrypt,
///     CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
/// ));
/// # Ok::<(), cipher_port::declaration::CipherDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherIdentifier {
    /// `AES-256-CTR` under `64`-bit deployment IV ‖ `64`-bit checked-overflow block counter (`"aes_256_ctr"`, wire code `1`).
    Aes256Ctr,
}

/// Two-arm boundary admission return type for [`CipherIdentifier`].
pub type CipherIdentifierAdmissionReturn = Result<CipherIdentifier, CipherDeclarationError>;

/// Closed payload stream-cipher stage operation (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherOperation {
    /// Transforms `Plaintext` aligned piece-group slices into `Ciphertext` (`"encrypt"`, wire code `1`).
    Encrypt,
    /// Transforms `Ciphertext` aligned piece-group slices into `Plaintext` (`"decrypt"`, wire code `2`).
    Decrypt,
}

/// Two-arm boundary admission return type for [`CipherOperation`].
pub type CipherOperationAdmissionReturn = Result<CipherOperation, CipherDeclarationError>;

/// Closed initialization-vector custody classification governing DAG fold and stage receipt expectations (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherIvCustodyMode {
    /// Reusable `Clone` [`super::CipherIvProduct`] deployment-stream IV custody (`"multi_use_deployment"`, wire code `1`).
    MultiUseDeployment,
    /// Move-only `!Clone` [`super::SingleUseCipherIvProduct`] initial encryption IV allocation custody (`"single_use_allocation"`, wire code `2`).
    SingleUseAllocation,
}

/// Two-arm boundary admission return type for [`CipherIvCustodyMode`].
pub type CipherIvCustodyModeAdmissionReturn = Result<CipherIvCustodyMode, CipherDeclarationError>;

/// Closed piece-group key custody classification governing DAG fold and stage receipt expectations (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherKeyCustodyMode {
    /// Multi-use in-memory `PieceGroupKeyProduct` custody (`"multi_use_in_memory"`, wire code `1`).
    MultiUseInMemory,
    /// Move-only `!Clone` `SingleUsePieceGroupKeyProduct` single-consumption custody (`"single_use_move_only"`, wire code `2`).
    SingleUseMoveOnly,
}

/// Two-arm boundary admission return type for [`CipherKeyCustodyMode`].
pub type CipherKeyCustodyModeAdmissionReturn = Result<CipherKeyCustodyMode, CipherDeclarationError>;

/// Closed slice payload confidentiality classification (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherSlicePayloadKind {
    /// Unencrypted tarball slice payload (`"plaintext"`, wire code `1`).
    Plaintext,
    /// Encrypted stream slice payload (`"ciphertext"`, wire code `2`).
    Ciphertext,
}

/// Two-arm boundary admission return type for [`CipherSlicePayloadKind`].
pub type CipherSlicePayloadKindAdmissionReturn =
    Result<CipherSlicePayloadKind, CipherDeclarationError>;

/// Closed input-slot identifier for `cipher-port` stage invocations (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherInputSlot {
    /// Manifest piece and piece-group geometry slot (`"piece_geometry"`, wire code `1`).
    PieceGeometry,
    /// Deployment initialization-vector slot (`"initialization_vector"`, wire code `2`).
    InitializationVector,
    /// Symmetric `256`-bit piece-group key slot (`"piece_group_key"`, wire code `3`).
    PieceGroupKey,
    /// Aligned piece-group input slice slot (`"input_slice"`, wire code `4`).
    InputSlice,
}

/// Two-arm boundary admission return type for [`CipherInputSlot`].
pub type CipherInputSlotAdmissionReturn = Result<CipherInputSlot, CipherDeclarationError>;

/// Closed output-slot identifier for `cipher-port` stage invocations (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherOutputSlot {
    /// Transformed aligned piece-group output slice slot (`"output_slice"`, wire code `1`).
    OutputSlice,
    /// Reusable [`super::CipherIvProduct`] emitted upon committing a single-use encryption IV allocation (`"committed_initialization_vector"`, wire code `2`).
    CommittedInitializationVector,
}

/// Two-arm boundary admission return type for [`CipherOutputSlot`].
pub type CipherOutputSlotAdmissionReturn = Result<CipherOutputSlot, CipherDeclarationError>;

/// Closed cross-slot invariant identifier declared by every `cipher-port` member (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherCrossSlotRelation {
    /// All four input slots agree on one `CounterLayout` (`"uniform_counter_layout"`, wire code `1`).
    UniformCounterLayout,
    /// Initialization-vector custody matches `plan_params` and `operation` (`"iv_custody_matches_plan_and_operation"`, wire code `2`).
    IvCustodyMatchesPlanAndOperation,
    /// Piece-group key custody matches `plan_params.key_custody_mode` (`"key_custody_matches_plan"`, wire code `3`).
    KeyCustodyMatchesPlan,
    /// Input slice payload kind matches `operation.input_slice_kind()` (`"input_slice_kind_matches_operation"`, wire code `4`).
    InputSliceKindMatchesOperation,
    /// Initialization vector, piece-group key, and input slice share one non-zero `DeploymentId` (`"matching_deployment_identity"`, wire code `5`).
    MatchingDeploymentIdentity,
    /// Piece-group key and input slice target the same `GroupIndex` (`"matching_piece_group_index"`, wire code `6`).
    MatchingPieceGroupIndex,
    /// Input slice is `16`-byte-aligned within its group span and non-wrapping `2^68` counter ceiling (`"slice_within_group_and_extent_bounds"`, wire code `7`).
    SliceWithinGroupAndExtentBounds,
}

/// Two-arm boundary admission return type for [`CipherCrossSlotRelation`].
pub type CipherCrossSlotRelationAdmissionReturn =
    Result<CipherCrossSlotRelation, CipherDeclarationError>;

/// Closed property identifier inherited by an output slot from a named input slot (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherInheritedProperty {
    /// Cipher counter layout inherited from input (`"counter_layout"`, wire code `1`).
    CounterLayout,
    /// Deployment stream identity inherited from input (`"deployment_identity"`, wire code `2`).
    DeploymentIdentity,
    /// Group index, intra-group offset, block index, and slice byte span inherited from `InputSlice` (`"group_slice_span"`, wire code `3`).
    GroupSliceSpan,
}

/// Two-arm boundary admission return type for [`CipherInheritedProperty`].
pub type CipherInheritedPropertyAdmissionReturn =
    Result<CipherInheritedProperty, CipherDeclarationError>;

/// Closed inner family selection policy identifier for `cipher-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherInnerSelectionPolicy {
    /// Member makes zero inner family calls (`"none"`, wire code `1`).
    None,
}

/// Two-arm boundary admission return type for [`CipherInnerSelectionPolicy`].
pub type CipherInnerSelectionPolicyAdmissionReturn =
    Result<CipherInnerSelectionPolicy, CipherDeclarationError>;

/// Closed side-effect posture identifier for `cipher-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherEffectPosture {
    /// Deterministic pure in-process byte transform performing zero irreversible side effects (`"pure_in_process_transform"`, wire code `1`).
    PureInProcessTransform,
}

/// Two-arm boundary admission return type for [`CipherEffectPosture`].
pub type CipherEffectPostureAdmissionReturn = Result<CipherEffectPosture, CipherDeclarationError>;

/// Closed crash-repetition behavior identifier for `cipher-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherCrashRepetitionBehavior {
    /// Re-executing with identical key, IV, and slice reproduces identical output bytes (`"deterministic_idempotent_recomputation"`, wire code `1`).
    DeterministicIdempotentRecomputation,
}

/// Two-arm boundary admission return type for [`CipherCrashRepetitionBehavior`].
pub type CipherCrashRepetitionBehaviorAdmissionReturn =
    Result<CipherCrashRepetitionBehavior, CipherDeclarationError>;

/// Closed static declaration invariant violation identifier (`1_u8..=13_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherDeclarationInvariantViolation {
    /// `suite_payload_cipher` disagreed with `identifier.suite_payload_cipher()` (`"suite_cipher_mismatch"`, wire code `1`).
    SuiteCipherMismatch,
    /// `key_byte_length` disagreed with [`super::AES_256_KEY_BYTES`] (`"key_length_mismatch"`, wire code `2`).
    KeyLengthMismatch,
    /// `block_byte_length` disagreed with [`super::CIPHER_BLOCK_BYTES`] (`"block_length_mismatch"`, wire code `3`).
    BlockLengthMismatch,
    /// `max_blocks` disagreed with `counter_layout.max_blocks()` (`"max_blocks_mismatch"`, wire code `4`).
    MaxBlocksMismatch,
    /// `max_counter_value` disagreed with `counter_layout` (`"max_counter_mismatch"`, wire code `5`).
    MaxCounterMismatch,
    /// `max_addressable_bytes` disagreed with `counter_layout.max_addressable_bytes()` (`"max_addressable_bytes_mismatch"`, wire code `6`).
    MaxAddressableBytesMismatch,
    /// `max_slice_payload_bytes` lay outside `CIPHER_BLOCK_BYTES..=MAX_CIPHER_SLICE_BYTES` (`"slice_ceiling_out_of_bounds"`, wire code `7`).
    SliceCeilingOutOfBounds,
    /// At least one accepted slot-form `BTreeSet` was empty (`"empty_accepted_forms"`, wire code `8`).
    EmptyAcceptedForms,
    /// An accepted form disagreed with `counter_layout` or operation slice payload kind (`"accepted_form_layout_mismatch"`, wire code `9`).
    AcceptedFormLayoutMismatch,
    /// An accepted IV slot form violated [`CipherOperation::admits_iv_custody_mode`] (`"invalid_operation_iv_custody_admission"`, wire code `10`).
    InvalidOperationIvCustodyAdmission,
    /// `required_cross_slot_relations` omitted a required relation (`"missing_required_cross_slot_relation"`, wire code `11`).
    MissingRequiredCrossSlotRelation,
    /// `output_inheritance_rules` omitted or altered a required inheritance mapping (`"missing_required_output_inheritance"`, wire code `12`).
    MissingRequiredOutputInheritance,
    /// `effect_posture` or `can_raise_post_admission_refusal` contradicted pure-transform checked-overflow invariants (`"inconsistent_effect_posture"`, wire code `13`).
    InconsistentEffectPosture,
}

/// Two-arm boundary admission return type for [`CipherDeclarationInvariantViolation`].
pub type CipherDeclarationInvariantViolationAdmissionReturn =
    Result<CipherDeclarationInvariantViolation, CipherDeclarationError>;
