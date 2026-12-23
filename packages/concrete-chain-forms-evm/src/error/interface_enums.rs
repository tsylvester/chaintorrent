//! Closed Stage-1 `Base` EVM error-classification, framing-defect, private-codec-stage, `EIP-712` intent-defect, and single-use recovery-slot enums for [`super`] (`CR-09`, `LC-13`, `BS33`, `X33`).

/// Closed Stage-1 `Base` EVM chain-forms error-kind classifier exposing canonical lowercase snake-case spellings for structured `tracing` events and programmatic checks (`CR-09`, `LC-13`, `BS33`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BS33, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-SLOT-PROJECTION
/// // Contract: EvmChainFormsErrorKind::ALL strictly ascends under Ord and maps every variant to its distinct canonical lowercase snake-case spelling.
/// // Arrange: EvmChainFormsErrorKind::ALL.
/// // Act: inspect adjacent Ord order and name() across all twelve variants.
/// // Assert: ALL strictly ascends and spellings match all twelve declared lowercase snake-case names.
/// use concrete_chain_forms_evm::error::EvmChainFormsErrorKind;
///
/// // Arrange
/// let all = EvmChainFormsErrorKind::ALL;
///
/// // Act
/// let names = all.map(EvmChainFormsErrorKind::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "declaration_refusal",
///         "port_declaration_failure",
///         "receipt_acceptance_refusal",
///         "single_use_custody_failure",
///         "secret_digest_failure",
///         "word_alignment_violation",
///         "wire_length_violation",
///         "principal_derivation_violation",
///         "statement_transcript_violation",
///         "eip712_intent_violation",
///         "signer_authority_violation",
///         "private_codec_refusal",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmChainFormsErrorKind {
    /// Upstream [`crate::declaration::EvmChainFormsDeclarationError`] refusal (`"declaration_refusal"`).
    DeclarationRefusal,
    /// Upstream [`chain_forms_port::declaration::ChainFormsDeclarationError`] failure (`"port_declaration_failure"`).
    PortDeclarationFailure,
    /// Upstream [`chain_forms_port::acceptance::ChainFormsCompositionRefusal`] receipt-acceptance failure (`"receipt_acceptance_refusal"`).
    ReceiptAcceptanceRefusal,
    /// Upstream [`boundary_wrappers::single_use_wrapper::SingleUseWrapperError`] custody failure (`"single_use_custody_failure"`).
    SingleUseCustodyFailure,
    /// Upstream [`boundary_wrappers::secret_wrapper::SecretWrapperError`] keyed-digest failure (`"secret_digest_failure"`).
    SecretDigestFailure,
    /// `256`-bit `EvmWords256` word-alignment framing violation (`"word_alignment_violation"`, `BS33`).
    WordAlignmentViolation,
    /// Wire payload length outside declared bounds (`"wire_length_violation"`, `CR-09`, `BS33`).
    WireLengthViolation,
    /// `20`-byte `EvmBytes20` principal derivation length or width violation (`"principal_derivation_violation"`, `LC-13`, `X33`).
    PrincipalDerivationViolation,
    /// Stage-1 `Base` EVM delivery or recipient PoP statement-transcript framing violation (`"statement_transcript_violation"`, `CR-09`, `BS33`).
    StatementTranscriptViolation,
    /// `CAIP-2` `eip155:<chain_id>` explicit-`IntentNonce` `EIP-712` intent violation (`"eip712_intent_violation"`, `LC-13`, `BS33`, `X33`).
    Eip712IntentViolation,
    /// Intent signer-authority or `ML-DSA-87`-only rotation-guard violation (`"signer_authority_violation"`, `LC-13`, `X33`).
    SignerAuthorityViolation,
    /// Confined private EVM ABI or `EIP-712` codec refusal carrying zero vendor types (`"private_codec_refusal"`).
    PrivateCodecRefusal,
}

/// Closed `BS33` `256`-bit `EvmWords256` canonical wire-framing defect identifier replacing unstructured text (`BS33`).
///
/// # Examples
///
/// ```
/// // Covers: BS33, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-SLOT-PROJECTION
/// // Contract: EvmCanonicalFramingDefect::ALL strictly ascends under Ord and maps each variant to its canonical lowercase snake-case spelling.
/// // Arrange: EvmCanonicalFramingDefect::ALL.
/// // Act: inspect adjacent Ord order and name() across all four variants.
/// // Assert: ALL strictly ascends and spellings equal ["unaligned_word_boundary", "non_canonical_padding", "trailing_bytes_present", "malformed_dynamic_offset"].
/// use concrete_chain_forms_evm::error::EvmCanonicalFramingDefect;
///
/// // Arrange
/// let all = EvmCanonicalFramingDefect::ALL;
///
/// // Act
/// let names = all.map(EvmCanonicalFramingDefect::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "unaligned_word_boundary",
///         "non_canonical_padding",
///         "trailing_bytes_present",
///         "malformed_dynamic_offset",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmCanonicalFramingDefect {
    /// Byte length is not an exact multiple of `32`-byte `EvmWords256` word width (`"unaligned_word_boundary"`).
    UnalignedWordBoundary,
    /// Fixed-width ABI word carries non-zero canonical padding bytes (`"non_canonical_padding"`).
    NonCanonicalPadding,
    /// Trailing unconsumed bytes follow the canonical ABI payload (`"trailing_bytes_present"`).
    TrailingBytesPresent,
    /// Dynamic ABI offset violates canonical monotonic head/tail layout (`"malformed_dynamic_offset"`).
    MalformedDynamicOffset,
}

/// Closed stage identifier locating confined private EVM ABI and `EIP-712` codec refusals without exposing vendor types (`CR-09`, `LC-13`, `BS33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BS33, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-SLOT-PROJECTION
/// // Contract: EvmCodecStage::ALL strictly ascends under Ord and maps each variant to its canonical lowercase snake-case spelling.
/// // Arrange: EvmCodecStage::ALL.
/// // Act: inspect adjacent Ord order and name() across all five variants.
/// // Assert: ALL strictly ascends and spellings match all five declared stage names.
/// use concrete_chain_forms_evm::error::EvmCodecStage;
///
/// // Arrange
/// let all = EvmCodecStage::ALL;
///
/// // Act
/// let names = all.map(EvmCodecStage::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "principal_address_encoding",
///         "delivery_transcript_encoding",
///         "pop_transcript_encoding",
///         "eip712_struct_digest",
///         "signed_intent_assembly",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmCodecStage {
    /// `20`-byte `EvmBytes20` principal address ABI encoding stage (`"principal_address_encoding"`).
    PrincipalAddressEncoding,
    /// Verifiable-delivery statement ABI transcript encoding stage (`"delivery_transcript_encoding"`).
    DeliveryTranscriptEncoding,
    /// On-chain recipient PoP statement ABI transcript encoding stage (`"pop_transcript_encoding"`).
    PopTranscriptEncoding,
    /// `EIP-712` domain separator and struct-hash digest stage (`"eip712_struct_digest"`).
    Eip712StructDigest,
    /// Move-only signed-intent assembly or extraction stage (`"signed_intent_assembly"`).
    SignedIntentAssembly,
}

/// Closed defect identifier typing `LC-13` and `X33` explicit-`IntentNonce`, `CAIP-2` `eip155`, and `ML-DSA-87`-only rotation-guard refusals (`LC-13`, `BS33`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, BS33, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-SLOT-PROJECTION
/// // Contract: EvmIntentFieldDefect::ALL strictly ascends under Ord and maps each variant to its canonical lowercase snake-case spelling.
/// // Arrange: EvmIntentFieldDefect::ALL.
/// // Act: inspect adjacent Ord order and name() across all six variants.
/// // Assert: ALL strictly ascends and spellings match all six declared intent-defect names.
/// use concrete_chain_forms_evm::error::EvmIntentFieldDefect;
///
/// // Arrange
/// let all = EvmIntentFieldDefect::ALL;
///
/// // Act
/// let names = all.map(EvmIntentFieldDefect::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "invalid_caip2_chain_reference",
///         "zero_or_invalid_intent_nonce",
///         "invalid_expiry_timestamp",
///         "signature_dependent_txid_attempt",
///         "transcript_binding_mismatch",
///         "unauthorized_rotation_signer",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmIntentFieldDefect {
    /// Non-`eip155` or zero `CAIP-2` chain reference (`"invalid_caip2_chain_reference"`).
    InvalidCaip2ChainReference,
    /// Zero or non-canonical explicit `IntentNonce` (`"zero_or_invalid_intent_nonce"`).
    ZeroOrInvalidIntentNonce,
    /// Zero or invalid intent expiry Unix timestamp (`"invalid_expiry_timestamp"`).
    InvalidExpiryTimestamp,
    /// Attempt to derive an `unsigned_txid` from signature bytes (`"signature_dependent_txid_attempt"`, `X33`).
    SignatureDependentTxidAttempt,
    /// Signed intent transcript binding disagreed with the unsigned `EIP-712` transcript (`"transcript_binding_mismatch"`).
    TranscriptBindingMismatch,
    /// Non-`ML-DSA-87` signer attempted `RotatePqKeyCommitment` rotation (`"unauthorized_rotation_signer"`, `X33`).
    UnauthorizedRotationSigner,
}

/// Closed Stage-1 `Base` EVM single-use input recovery slot classifying move-only public deployment-allocation, signed-intent, and claim-voucher inputs (`CR-09`, `LC-13`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-SLOT-PROJECTION, BRANCH-RECOVERY-SLOT-ADMIT-BOUNDARY-PUBLIC-WRAPPER, BRANCH-RECOVERY-SLOT-REJECT-SECRET-OR-UNRELATED-WRAPPER
/// // Contract: EvmSingleUseRecoverySlot bijectively projects public material kinds and input slots, admits PublicUnscoped DeploymentId/SignedIntent/ClaimVoucher wrappers, and rejects secret-backed wrappers.
/// // Arrange: a PublicUnscoped DeploymentId SingleUseWrapper and a secret-backed Unscoped SingleUseWrapper wrapped in ChainFormsSingleUseInput.
/// // Act: project ALL spellings/kinds/slots and classify both single-use inputs via from_single_use_input().
/// // Assert: ALL strictly ascends, names, public_material_kind, and input_slot match the declared Deployment/SignedIntent/ClaimVoucher tables, DeploymentId maps to Some(DeploymentAllocation), and the secret-backed wrapper returns None.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use chain_forms_port::error::{ChainFormsInputSlot, ChainFormsSingleUseInput};
/// use concrete_chain_forms_evm::error::EvmSingleUseRecoverySlot;
///
/// // Arrange
/// let all = EvmSingleUseRecoverySlot::ALL;
/// let deployment_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::DeploymentId,
///         declared_byte_length: 4,
///     },
///     material: SingleUseMaterial::Public(vec![0x11, 0x22, 0x33, 0x44]),
/// })?;
/// let secret_form = SecretFormDescriptor::IdentitySigningKey {
///     declared_byte_length: 4,
/// };
/// let secret_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
///         },
///     )?),
/// })?;
/// let public_input = ChainFormsSingleUseInput::BoundaryWrapper(deployment_wrapper);
/// let secret_input = ChainFormsSingleUseInput::BoundaryWrapper(secret_wrapper);
///
/// // Act
/// let names = all.map(EvmSingleUseRecoverySlot::name);
/// let material_kinds = all.map(EvmSingleUseRecoverySlot::public_material_kind);
/// let input_slots = all.map(EvmSingleUseRecoverySlot::input_slot);
/// let admitted = EvmSingleUseRecoverySlot::from_single_use_input(&public_input);
/// let rejected = EvmSingleUseRecoverySlot::from_single_use_input(&secret_input);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(names, ["deployment_allocation", "signed_intent", "claim_voucher"]);
/// assert_eq!(
///     material_kinds,
///     [
///         PublicSingleUseMaterialKind::DeploymentId,
///         PublicSingleUseMaterialKind::SignedIntent,
///         PublicSingleUseMaterialKind::ClaimVoucher,
///     ],
/// );
/// assert_eq!(
///     input_slots,
///     [
///         ChainFormsInputSlot::DeploymentAllocation,
///         ChainFormsInputSlot::SignedIntent,
///         ChainFormsInputSlot::ClaimVoucher,
///     ],
/// );
/// assert_eq!(admitted, Some(EvmSingleUseRecoverySlot::DeploymentAllocation));
/// assert_eq!(rejected, None);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmSingleUseRecoverySlot {
    /// Single-use deployment-allocation wrapper (`"deployment_allocation"`).
    DeploymentAllocation,
    /// Move-only signed-intent wrapper or product (`"signed_intent"`).
    SignedIntent,
    /// Move-only claim-voucher wrapper or product (`"claim_voucher"`).
    ClaimVoucher,
}
