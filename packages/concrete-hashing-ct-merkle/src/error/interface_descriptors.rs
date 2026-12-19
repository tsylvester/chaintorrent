//! Closed failure-classification and challenge-field descriptors and move-only single-use input recovery carriers for
//! [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hashing_port::declaration::{
    HashingDigestSourceInput, HashingInput, HashingSingleUseInputProduct,
};

use super::interface::CtMerkleError;

/// Closed refusal-target identifier naming which `concrete-hashing-ct-merkle` error descriptor set failed boundary
/// text admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleErrorIdentifierSet {
    /// [`CtMerkleFailureCategory`] boundary spelling admission (`"failure_category"`).
    FailureCategory,
    /// [`CtMerkleChallengeField`] boundary spelling admission (`"challenge_field"`).
    ChallengeField,
}

/// Closed failure-category classification partitioning [`CtMerkleError`] variants across declaration, input/disclosure,
/// outboard, verified-slice, custody-challenge, and sponge/XOF refusal domains.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v3, EC-02@v2, BRANCH-CLOSED-SET-SPELLING-AND-ORDER, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: CtMerkleFailureCategory and CtMerkleErrorIdentifierSet expose distinct canonical spellings in strictly ascending Ord order, admit every canonical spelling, and fail closed on unrecognized names.
/// // Arrange: CtMerkleErrorIdentifierSet::ALL, CtMerkleFailureCategory::ALL, and unrecognized boundary text "network_timeout".
/// // Act: project canonical spellings, round-trip every category via try_from_name, and attempt try_from_name("network_timeout").
/// // Assert: spellings match canonical snake-case literals, ALL slices ascend strictly under Ord, round-trips equal ALL, and "network_timeout" returns UnrecognizedIdentifierName(FailureCategory).
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleError, CtMerkleErrorIdentifierSet, CtMerkleFailureCategory,
/// };
///
/// // Arrange
/// let sets = CtMerkleErrorIdentifierSet::ALL;
/// let categories = CtMerkleFailureCategory::ALL;
///
/// // Act
/// let set_spellings = sets.map(CtMerkleErrorIdentifierSet::name);
/// let category_spellings = categories.map(CtMerkleFailureCategory::name);
/// let round_tripped = category_spellings
///     .into_iter()
///     .map(CtMerkleFailureCategory::try_from_name)
///     .collect::<Result<Vec<CtMerkleFailureCategory>, CtMerkleError>>()?;
/// let refusal = CtMerkleFailureCategory::try_from_name("network_timeout");
///
/// // Assert
/// assert_eq!(set_spellings, ["failure_category", "challenge_field"]);
/// assert!(sets[0] < sets[1]);
/// assert_eq!(
///     category_spellings,
///     [
///         "declaration",
///         "input_or_disclosure",
///         "outboard",
///         "verified_slice",
///         "custody_challenge",
///         "sponge_or_xof",
///     ]
/// );
/// assert!(categories.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(round_tripped, categories);
/// assert_eq!(
///     refusal,
///     Err(CtMerkleError::UnrecognizedIdentifierName {
///         identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
///         unrecognized_name: String::from("network_timeout"),
///     })
/// );
/// # Ok::<(), CtMerkleError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleFailureCategory {
    /// Upstream declaration, product-frame, or boundary-identifier admission refusal (`"declaration"`).
    Declaration,
    /// Stage operation-kind, cross-slot, slot-capacity, verification-secret, or Option C1 disclosure refusal
    /// (`"input_or_disclosure"`).
    InputOrDisclosure,
    /// Root commitment or `3.125%` `128`-byte-parent pre-order Bao outboard refusal (`"outboard"`).
    Outboard,
    /// Streaming `4 KiB`-leaf verified-slice extraction or proof-verification refusal (`"verified_slice"`).
    VerifiedSlice,
    /// Random custody-challenge answer or `5,256 B` single-leaf audit-packet verification refusal
    /// (`"custody_challenge"`).
    CustodyChallenge,
    /// Sponge domain-customization or `SHAKE256` / `cSHAKE256` extendable-output (`XOF`) refusal (`"sponge_or_xof"`).
    SpongeOrXof,
}

/// Two-arm return alias for [`CtMerkleFailureCategory::try_from_name`] and `TryFrom<&str>`.
pub type CtMerkleFailureCategoryAdmitReturn = Result<CtMerkleFailureCategory, CtMerkleError>;

/// Closed custody-challenge packet header or coordinate field identifier reported by
/// [`CtMerkleError::ChallengePacketMismatch`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v3, EC-02@v2, BRANCH-CLOSED-SET-SPELLING-AND-ORDER, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: CtMerkleChallengeField maps all six audit-packet coordinates to canonical spellings in ascending Ord order, admits known names via TryFrom<&str>, and refuses unknown names.
/// // Arrange: CtMerkleChallengeField::ALL and unrecognized field spelling "sibling_digest".
/// // Act: project canonical spellings, admit each via TryFrom<&str>, and attempt TryFrom::try_from("sibling_digest").
/// // Assert: spellings and ascending Ord match ALL, admitted variants equal ALL, and "sibling_digest" returns UnrecognizedIdentifierName(ChallengeField).
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleChallengeField, CtMerkleError, CtMerkleErrorIdentifierSet,
/// };
///
/// // Arrange
/// let fields = CtMerkleChallengeField::ALL;
///
/// // Act
/// let spellings = fields.map(CtMerkleChallengeField::name);
/// let admitted = spellings
///     .into_iter()
///     .map(CtMerkleChallengeField::try_from)
///     .collect::<Result<Vec<CtMerkleChallengeField>, CtMerkleError>>()?;
/// let refusal = CtMerkleChallengeField::try_from("sibling_digest");
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "packet_kind",
///         "commitment_scheme",
///         "challenge_nonce",
///         "target_root",
///         "total_byte_length",
///         "challenged_leaf_index",
///     ]
/// );
/// assert!(fields.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(admitted, fields);
/// assert_eq!(
///     refusal,
///     Err(CtMerkleError::UnrecognizedIdentifierName {
///         identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
///         unrecognized_name: String::from("sibling_digest"),
///     })
/// );
/// # Ok::<(), CtMerkleError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleChallengeField {
    /// Custody-challenge packet phase/kind (`Request` vs `AuditPacket`, `"packet_kind"`).
    PacketKind,
    /// Active Merkle commitment scheme identifier (`"commitment_scheme"`).
    CommitmentScheme,
    /// `32`-byte custody-challenge nonce (`"challenge_nonce"`).
    ChallengeNonce,
    /// Target `64`-byte Merkle root commitment (`"target_root"`).
    TargetRoot,
    /// Committed total object byte length (`"total_byte_length"`).
    TotalByteLength,
    /// Zero-based challenged `4 KiB` leaf index (`"challenged_leaf_index"`).
    ChallengedLeafIndex,
}

/// Two-arm return alias for [`CtMerkleChallengeField::try_from_name`] and `TryFrom<&str>`.
pub type CtMerkleChallengeFieldAdmitReturn = Result<CtMerkleChallengeField, CtMerkleError>;

/// Move-only pre-effect single-use input recovery carrier supplying unconsumed
/// [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] custody to [`CtMerkleError::into_hashing_error`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v3, EC-02@v2, BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2
/// // Contract: CtMerkleError::into_hashing_error moves unconsumed SingleUseWrapper custody out of CtMerkleSingleUseRecovery::SingleUseProduct and CtMerkleSingleUseRecovery::UnconsumedWrapper into HashingError without copying or committing its payload.
/// // Arrange: 4-byte Unscoped EntropyDraw SingleUseWrapper instances carried via HashingSingleUseInputProduct and directly via CtMerkleSingleUseRecovery::UnconsumedWrapper alongside an InvalidSpongeCustomization refusal.
/// // Act: lift the refusal into HashingError with SingleUseProduct and UnconsumedWrapper, downcast each opaque member source, and extract each unconsumed SingleUseWrapper by move.
/// // Assert: both outer HashingError values equal expected PreEffectMember ValueRefusal errors for HashingIdentifier::CtMerkle, downcast_member_source recovers the exact CtMerkleError, and each recovered SingleUseWrapper commits cleanly once.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::declaration::CtMerkleSpongeMode;
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleError, CtMerkleHashingErrorParams, CtMerkleSingleUseRecovery,
/// };
/// use hashing_port::declaration::{
///     HashingIdentifier, HashingSingleUseInputForm, HashingSingleUseInputProduct,
///     HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
/// };
/// use hashing_port::error::{
///     HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
///     HashingRecoverableDisposition,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 4,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0x11, 0x22, 0x33, 0x44],
///         },
///     )?),
/// })?;
/// let expected_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0x11, 0x22, 0x33, 0x44],
///         },
///     )?),
/// })?;
/// let bare_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0x55, 0x66, 0x77, 0x88],
///         },
///     )?),
/// })?;
/// let expected_bare_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0x55, 0x66, 0x77, 0x88],
///         },
///     )?),
/// })?;
/// let product = HashingSingleUseInputProduct::try_new(
///     HashingSingleUseInputProductConstructorParams {
///         form: HashingSingleUseInputForm { single_use_form },
///         view: HashingSingleUseInputView {
///             single_use_input: wrapper,
///         },
///     },
/// )
/// .map_err(|err| err.reason)?;
/// let expected_member_error = CtMerkleError::InvalidSpongeCustomization {
///     sponge_mode: CtMerkleSpongeMode::UncustomizedShake256,
///     domain_tag_bytes: 8,
///     max_domain_tag_bytes: 256,
/// };
/// let expected_hashing_error = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(expected_member_error.clone()),
///         unconsumed_single_use_inputs: vec![expected_wrapper],
///     },
/// });
/// let expected_bare_hashing_error = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(expected_member_error.clone()),
///         unconsumed_single_use_inputs: vec![expected_bare_wrapper],
///     },
/// });
///
/// // Act
/// let hashing_error = expected_member_error.clone().into_hashing_error(
///     CtMerkleHashingErrorParams {
///         recovery: CtMerkleSingleUseRecovery::SingleUseProduct(product),
///     },
/// );
/// let bare_hashing_error = expected_member_error.clone().into_hashing_error(
///     CtMerkleHashingErrorParams {
///         recovery: CtMerkleSingleUseRecovery::UnconsumedWrapper(bare_wrapper),
///     },
/// );
///
/// // Assert
/// assert_eq!(hashing_error, expected_hashing_error);
/// assert_eq!(hashing_error.disposition(), HashingDisposition::ValueRefusal);
/// assert_eq!(hashing_error.member_identifier(), Some(HashingIdentifier::CtMerkle));
/// assert_eq!(
///     hashing_error.downcast_member_source::<CtMerkleError>(),
///     Some(&expected_member_error)
/// );
/// let mut recovered = hashing_error.into_unconsumed_single_use_inputs();
/// assert_eq!(recovered.len(), 1);
/// if let Some(unconsumed) = recovered.pop() {
///     let receipt = unconsumed
///         .commit(SingleUseCommitParams {
///             mode: SingleUseCommitMode::OutputEmission,
///         })
///         .map_err(|err| err.reason)?;
///     assert_eq!(receipt.form_descriptor, single_use_form);
/// }
/// assert_eq!(bare_hashing_error, expected_bare_hashing_error);
/// assert_eq!(bare_hashing_error.disposition(), HashingDisposition::ValueRefusal);
/// assert_eq!(
///     bare_hashing_error.member_identifier(),
///     Some(HashingIdentifier::CtMerkle)
/// );
/// assert_eq!(
///     bare_hashing_error.downcast_member_source::<CtMerkleError>(),
///     Some(&expected_member_error)
/// );
/// let mut bare_recovered = bare_hashing_error.into_unconsumed_single_use_inputs();
/// assert_eq!(bare_recovered.len(), 1);
/// if let Some(unconsumed) = bare_recovered.pop() {
///     let receipt = unconsumed
///         .commit(SingleUseCommitParams {
///             mode: SingleUseCommitMode::OutputEmission,
///         })
///         .map_err(|err| err.reason)?;
///     assert_eq!(receipt.form_descriptor, single_use_form);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CtMerkleSingleUseRecovery {
    /// No move-only single-use input envelope or product was held when the refusal occurred.
    Empty,
    /// Full move-aware [`HashingInput`] stage envelope whose unconsumed single-use input (if any) is preserved by move.
    StageInput(HashingInput),
    /// Move-aware [`HashingDigestSourceInput`] primary digest/XOF source slot whose unconsumed single-use input (if
    /// any) is preserved by move.
    DigestSource(HashingDigestSourceInput),
    /// Move-only [`HashingSingleUseInputProduct`] whose unconsumed single-use wrapper is preserved by move.
    SingleUseProduct(HashingSingleUseInputProduct),
    /// Bare unconsumed [`SingleUseWrapper`] recovered directly (for example from
    /// `SingleUseCommitError::into_unconsumed`) and preserved by move.
    UnconsumedWrapper(SingleUseWrapper),
}

/// Move-only conversion parameters required by [`CtMerkleError::into_hashing_error`] so `IHashingPort` entrypoints
/// explicitly account for single-use input recovery instead of implicitly discarding custody via `?`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleHashingErrorParams {
    /// Pre-effect move-only single-use input recovery custody carried into [`hashing_port::error::HashingError`].
    pub recovery: CtMerkleSingleUseRecovery,
}
