//! Public closed error-classification and refusal identifiers, secret-free [`ElgamalBls12_381RefusalDetail`], move-only [`ElgamalBls12_381ArkworksErrorCause`], constructor parameters, decomposition parts, and uniquely owned thread-safe [`ElgamalBls12_381ArkworksError`] for [`super`].

use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::EntropyError;
use envelope_port::declaration::{EnvelopeInputSlot, EnvelopeOperation, EnvelopeOutputSlot};
use envelope_port::error::EnvelopeUnconsumedSingleUseInputs;
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::HashingError;

/// Closed failure-classification identifier partitioning every [`ElgamalBls12_381ArkworksErrorCause`] arm without `Debug` formatting (`CR-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-ERROR-KIND-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: ElgamalBls12_381ErrorKind::ALL enumerates all five closed kinds in strictly ascending derived Ord order with distinct canonical snake-case spellings.
/// // Arrange: ElgamalBls12_381ErrorKind::ALL and a BTreeSet collected in reverse order.
/// // Act: project canonical spellings via name() and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["entropy", "entropy_declaration", "hashing", "hashing_declaration", "concrete_refusal"], ALL is strictly ascending, and BTreeSet iteration matches ALL.
/// use std::collections::BTreeSet;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::error::ElgamalBls12_381ErrorKind;
///
/// // Arrange
/// let all = ElgamalBls12_381ErrorKind::ALL;
///
/// // Act
/// let spellings = all.map(ElgamalBls12_381ErrorKind::name);
/// let ordered: Vec<ElgamalBls12_381ErrorKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<ElgamalBls12_381ErrorKind>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "entropy",
///         "entropy_declaration",
///         "hashing",
///         "hashing_declaration",
///         "concrete_refusal",
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElgamalBls12_381ErrorKind {
    /// Inner `entropy-port` family failure (`"entropy"`).
    Entropy,
    /// Inner `entropy-port` declaration failure (`"entropy_declaration"`).
    EntropyDeclaration,
    /// Inner `hashing-port` family failure (`"hashing"`).
    Hashing,
    /// Inner `hashing-port` declaration failure (`"hashing_declaration"`).
    HashingDeclaration,
    /// Concrete-originated `BLS12-381` ElGamal or Schnorr proof-of-possession refusal (`"concrete_refusal"`).
    ConcreteRefusal,
}

/// Closed concrete-refusal classification identifier partitioning every [`ElgamalBls12_381RefusalDetail`] variant without `Debug` formatting (`CR-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-REFUSAL-KIND-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: ElgamalBls12_381RefusalKind::ALL enumerates all twelve closed refusal kinds in strictly ascending derived Ord order with distinct canonical snake-case spellings.
/// // Arrange: ElgamalBls12_381RefusalKind::ALL and a BTreeSet collected in reverse order.
/// // Act: project canonical spellings via name() and collect reversed ALL into a BTreeSet.
/// // Assert: all twelve spellings match their canonical lowercase snake-case literals, ALL is strictly ascending, and BTreeSet iteration matches ALL.
/// use std::collections::BTreeSet;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::error::ElgamalBls12_381RefusalKind;
///
/// // Arrange
/// let all = ElgamalBls12_381RefusalKind::ALL;
///
/// // Act
/// let spellings = all.map(ElgamalBls12_381RefusalKind::name);
/// let ordered: Vec<ElgamalBls12_381RefusalKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<ElgamalBls12_381RefusalKind>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "input_receipt_decode",
///         "output_product_encode",
///         "seed_width_out_of_bounds",
///         "degenerate_key_material",
///         "malformed_group_element",
///         "identity_group_element",
///         "invalid_schnorr_pop",
///         "degenerate_wrap_coins",
///         "trivial_target_element",
///         "key_pair_mismatch",
///         "malformed_ciphertext",
///         "hash_to_scalar_failed",
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElgamalBls12_381RefusalKind {
    /// Input-slot product receipt decode refusal (`"input_receipt_decode"`).
    InputReceiptDecode,
    /// Output-slot product canonical encoding refusal (`"output_product_encode"`).
    OutputProductEncode,
    /// Key-generation seed width outside admitted `[32, 64]`-byte bounds (`"seed_width_out_of_bounds"`).
    SeedWidthOutOfBounds,
    /// Degenerate or zero recipient key material refused prior to emission (`"degenerate_key_material"`).
    DegenerateKeyMaterial,
    /// Non-canonical or off-curve group element encoding on an input slot (`"malformed_group_element"`).
    MalformedGroupElement,
    /// Subgroup identity element rejected on a non-trivial input slot (`"identity_group_element"`).
    IdentityGroupElement,
    /// Schnorr proof-of-possession verification equation failed (`"invalid_schnorr_pop"`).
    InvalidSchnorrPop,
    /// Degenerate or zero wrap-coins randomness refused before encryption (`"degenerate_wrap_coins"`).
    DegenerateWrapCoins,
    /// Trivial target-group element refused during wrapping or unwrapping (`"trivial_target_element"`).
    TrivialTargetElement,
    /// Recipient secret key disagreed with the accompanying public key or envelope binding (`"key_pair_mismatch"`).
    KeyPairMismatch,
    /// Malformed dual-secret ElGamal ciphertext rejected during unwrap (`"malformed_ciphertext"`).
    MalformedCiphertext,
    /// `Keccak256` hash-to-scalar derivation failed (`"hash_to_scalar_failed"`).
    HashToScalarFailed,
}

/// Closed secret-free concrete refusal detail for `concrete-envelope-elgamal-bls12-381-arkworks`, carrying typed [`EnvelopeInputSlot`] and [`EnvelopeOutputSlot`] identifiers with zero raw secret bytes and zero vendor or algebraic-capability types (`CR-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, CR-07, BRANCH-REFUSAL-DETAIL-PROJECTIONS, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE
/// // Contract: ElgamalBls12_381RefusalDetail projects its closed ElgamalBls12_381RefusalKind and optional typed input/output slots and formats secret-free canonical Display diagnostics without Debug formatting.
/// // Arrange: InputReceiptDecode on RecipientPublicKey, OutputProductEncode on WrappedEnvelope, and SeedWidthOutOfBounds with actual 16 and bounds [32, 64].
/// // Act: inspect kind(), input_slot(), output_slot(), and Display formatting across all three details.
/// // Assert: slot projections return Some on matching slot variants and None elsewhere, and Display text renders canonical kind, slot names, and integer bounds.
/// use concrete_envelope_elgamal_bls12_381_arkworks::error::{
///     ElgamalBls12_381RefusalDetail, ElgamalBls12_381RefusalKind,
/// };
/// use envelope_port::declaration::{EnvelopeInputSlot, EnvelopeOutputSlot};
///
/// // Arrange
/// let input_refusal = ElgamalBls12_381RefusalDetail::InputReceiptDecode {
///     slot: EnvelopeInputSlot::RecipientPublicKey,
/// };
/// let output_refusal = ElgamalBls12_381RefusalDetail::OutputProductEncode {
///     slot: EnvelopeOutputSlot::WrappedEnvelope,
/// };
/// let width_refusal = ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds {
///     actual_byte_length: 16,
///     min_byte_length: 32,
///     max_byte_length: 64,
/// };
///
/// // Act
/// let input_text = input_refusal.to_string();
/// let output_text = output_refusal.to_string();
/// let width_text = width_refusal.to_string();
///
/// // Assert
/// assert_eq!(input_refusal.kind(), ElgamalBls12_381RefusalKind::InputReceiptDecode);
/// assert_eq!(input_refusal.input_slot(), Some(EnvelopeInputSlot::RecipientPublicKey));
/// assert_eq!(input_refusal.output_slot(), None);
/// assert_eq!(output_refusal.kind(), ElgamalBls12_381RefusalKind::OutputProductEncode);
/// assert_eq!(output_refusal.input_slot(), None);
/// assert_eq!(output_refusal.output_slot(), Some(EnvelopeOutputSlot::WrappedEnvelope));
/// assert_eq!(width_refusal.kind(), ElgamalBls12_381RefusalKind::SeedWidthOutOfBounds);
/// assert_eq!(width_refusal.input_slot(), None);
/// assert_eq!(width_refusal.output_slot(), None);
/// assert!(input_text.contains(ElgamalBls12_381RefusalKind::InputReceiptDecode.name()));
/// assert!(input_text.contains(EnvelopeInputSlot::RecipientPublicKey.name()));
/// assert!(output_text.contains(ElgamalBls12_381RefusalKind::OutputProductEncode.name()));
/// assert!(output_text.contains(EnvelopeOutputSlot::WrappedEnvelope.name()));
/// assert!(width_text.contains(ElgamalBls12_381RefusalKind::SeedWidthOutOfBounds.name()));
/// assert!(width_text.contains("16"));
/// assert!(width_text.contains("32"));
/// assert!(width_text.contains("64"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElgamalBls12_381RefusalDetail {
    /// Input-slot boundary receipt decode failure (`EnvelopeDisposition::ValueRefusal`).
    InputReceiptDecode {
        /// Typed input slot whose product receipt failed decode.
        slot: EnvelopeInputSlot,
    },
    /// Output-slot canonical product encoding failure (`EnvelopeDisposition::PreEffectFailure`).
    OutputProductEncode {
        /// Typed output slot whose product encoding failed.
        slot: EnvelopeOutputSlot,
    },
    /// Key-generation seed width fell outside the concrete's `[32, 64]`-byte bounds (`EnvelopeDisposition::ValueRefusal`).
    SeedWidthOutOfBounds {
        /// Observed seed byte length.
        actual_byte_length: usize,
        /// Inclusive minimum admitted seed byte length.
        min_byte_length: usize,
        /// Inclusive maximum admitted seed byte length.
        max_byte_length: usize,
    },
    /// Derived or supplied key material was algebraically degenerate (`EnvelopeDisposition::ValueRefusal`).
    DegenerateKeyMaterial,
    /// Input slot held a non-canonical or off-curve `BLS12-381` group element encoding (`EnvelopeDisposition::ValueRefusal`).
    MalformedGroupElement {
        /// Typed input slot carrying the malformed group element.
        slot: EnvelopeInputSlot,
    },
    /// Input slot held the additive or multiplicative identity group element (`EnvelopeDisposition::ValueRefusal`).
    IdentityGroupElement {
        /// Typed input slot carrying the identity group element.
        slot: EnvelopeInputSlot,
    },
    /// Schnorr proof-of-possession check failed against the bound registration context (`EnvelopeDisposition::ValueRefusal`).
    InvalidSchnorrPop,
    /// Single-use wrap-coins scalars were zero or degenerate (`EnvelopeDisposition::ValueRefusal`).
    DegenerateWrapCoins,
    /// Target-group `Gt` credential element was trivial (`EnvelopeDisposition::ValueRefusal`).
    TrivialTargetElement,
    /// Recipient secret key did not match the expected public key or envelope binding (`EnvelopeDisposition::ValueRefusal`).
    KeyPairMismatch,
    /// Wrapped dual-secret `BLS12-381` ElGamal ciphertext was malformed (`EnvelopeDisposition::ValueRefusal`).
    MalformedCiphertext,
    /// `Keccak256` hash-to-scalar derivation failed (`EnvelopeDisposition::ValueRefusal`).
    HashToScalarFailed,
}

/// Move-only failure cause preserving inner `entropy-port` and `hashing-port` errors unchanged alongside [`ElgamalBls12_381RefusalDetail`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `CR-04`, `CR-07`).
#[derive(Debug)]
pub enum ElgamalBls12_381ArkworksErrorCause {
    /// Inner `entropy-port` runtime failure preserved unchanged by value.
    Entropy(EntropyError),
    /// Inner `entropy-port` declaration failure preserved unchanged by value.
    EntropyDeclaration(EntropyDeclarationError),
    /// Inner `hashing-port` runtime failure preserved unchanged by value.
    Hashing(HashingError),
    /// Inner `hashing-port` declaration failure preserved unchanged by value.
    HashingDeclaration(HashingDeclarationError),
    /// Concrete-originated `BLS12-381` ElGamal or Schnorr proof-of-possession refusal detail.
    ConcreteRefusal(ElgamalBls12_381RefusalDetail),
}

/// Move-only constructor parameter struct moving operation, cause, and unconsumed single-use inputs into [`ElgamalBls12_381ArkworksError::new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
pub struct ElgamalBls12_381ArkworksErrorConstructorParams {
    /// Cohesive `IEnvelopePort` operation during which the failure occurred.
    pub operation: EnvelopeOperation,
    /// Uniquely owned inner dependency failure or concrete refusal cause.
    pub cause: ElgamalBls12_381ArkworksErrorCause,
    /// Move-only unconsumed single-use wrap-coins recovery bundle returned intact to the caller.
    pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
}

/// Move-only owned decomposition returned by [`ElgamalBls12_381ArkworksError::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct ElgamalBls12_381ArkworksErrorParts {
    /// Cohesive `IEnvelopePort` operation during which the failure occurred.
    pub operation: EnvelopeOperation,
    /// Uniquely owned inner dependency failure or concrete refusal cause.
    pub cause: ElgamalBls12_381ArkworksErrorCause,
    /// Move-only unconsumed single-use wrap-coins recovery bundle returned intact to the caller.
    pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs,
}

/// Uniquely owned, secret-safe, thread-safe member error for `concrete-envelope-elgamal-bls12-381-arkworks` (`!Clone`, `!Copy`, `Send + Sync + 'static`, pointer-sized via boxed private inner state, `CR-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, CR-07, BRANCH-CAUSE-CONCRETE-REFUSAL, BRANCH-ERROR-NEW-FROM-PARAMS, BRANCH-ERROR-INSPECT-AND-DOWNCAST, BRANCH-ERROR-STD-SOURCE-NONE-ON-CONCRETE-REFUSAL, BRANCH-ERROR-INTO-ENVELOPE-ERROR-VALUE-REFUSAL, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: ElgamalBls12_381ArkworksError::new moves operation, cause, and unconsumed WrapCoinsProduct into private custody, renders secret-free Debug/Display diagnostics, and lifts losslessly into EnvelopeError with recoverable member source and single-use WrapCoinsProduct.
/// // Arrange: a BonehBoyenBls12_381AssetElGamal WrapCoinsProduct carrying ASCII secret marker "BLS12_381_RHO_SECRET_MARKER_32B!" and a DegenerateWrapCoins concrete refusal during EnvelopeOperation::Wrap.
/// // Act: construct ElgamalBls12_381ArkworksError via new(), inspect accessors, Debug/Display text, and Error::source(), lift into EnvelopeError via into_envelope_error(), recover &ElgamalBls12_381ArkworksError by reference, and extract the unconsumed WrapCoinsProduct by move.
/// // Assert: member_identifier is ElgamalBls12_381Arkworks, kind is ConcreteRefusal, disposition is ValueRefusal, Error::source() is None, Debug and Display omit the secret marker, EnvelopeError downcasts to the retained member error with empty single-use inputs, and the recovered WrapCoinsProduct commits cleanly under OutputEmission.
/// use std::error::Error;
///
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use concrete_envelope_elgamal_bls12_381_arkworks::error::{
///     ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
///     ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381ErrorKind,
///     ElgamalBls12_381RefusalDetail,
/// };
/// use envelope_port::declaration::{EnvelopeIdentifier, EnvelopeOperation};
/// use envelope_port::error::{EnvelopeDisposition, EnvelopeUnconsumedSingleUseInputs};
/// use protocol_products::credential_forms::{CredentialForm, PAIRING_SCALAR_BYTES};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     ElGamalWrapCoinsView, WrapCoinsFormDescriptor, WrapCoinsProduct,
///     WrapCoinsProductConstructorParams, WrapCoinsView,
/// };
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView {
///         bytes: [0x24_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let coin_rho = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::ProtocolWitness {
///         declared_byte_length: PAIRING_SCALAR_BYTES,
///     },
///     secret_bytes: b"BLS12_381_RHO_SECRET_MARKER_32B!".to_vec(),
/// })?;
/// let coin_sigma = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::ProtocolWitness {
///         declared_byte_length: PAIRING_SCALAR_BYTES,
///     },
///     secret_bytes: b"BLS12_381_SIGMA_SECRET_MARKER32!".to_vec(),
/// })?;
/// let wrap_coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///     form_descriptor: WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
///     view: WrapCoinsView::BonehBoyenBls12_381AssetElGamal(ElGamalWrapCoinsView {
///         credential_form: CredentialForm::BonehBoyenBls12_381Asset,
///         parameter_set_digest: digest,
///         coin_rho,
///         coin_sigma,
///     }),
/// })?;
/// let error = ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
///     operation: EnvelopeOperation::Wrap,
///     cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
///         ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
///     ),
///     unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(wrap_coins),
/// });
///
/// // Act
/// let debug_text = format!("{error:?}");
/// let display_text = error.to_string();
/// let source_is_none = error.source().is_none();
/// let member = error.member_identifier();
/// let kind = error.kind();
/// let disposition = error.envelope_disposition();
/// let envelope_error = error.into_envelope_error();
/// let recovered_member = envelope_error
///     .downcast_member_source_ref::<ElgamalBls12_381ArkworksError>();
///
/// // Assert
/// assert_eq!(member, EnvelopeIdentifier::ElgamalBls12_381Arkworks);
/// assert_eq!(kind, ElgamalBls12_381ErrorKind::ConcreteRefusal);
/// assert_eq!(disposition, EnvelopeDisposition::ValueRefusal);
/// assert!(source_is_none);
/// assert!(!debug_text.contains("BLS12_381_RHO_SECRET_MARKER_32B!"));
/// assert!(!display_text.contains("BLS12_381_RHO_SECRET_MARKER_32B!"));
/// assert_eq!(envelope_error.disposition(), EnvelopeDisposition::ValueRefusal);
/// let expected_retained =
///     ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
///         operation: EnvelopeOperation::Wrap,
///         cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
///             ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
///         ),
///         unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
///     });
/// assert_eq!(recovered_member, Some(&expected_retained));
/// let recovered_coins = envelope_error
///     .into_unconsumed_wrap_coins()
///     .ok_or("expected unconsumed wrap coins")?;
/// let commit_receipt = recovered_coins.commit(SingleUseCommitParams {
///     mode: SingleUseCommitMode::OutputEmission,
/// })?;
/// assert_eq!(commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ElgamalBls12_381ArkworksError {
    pub(super) inner: Box<ElgamalBls12_381ArkworksErrorParts>,
}
