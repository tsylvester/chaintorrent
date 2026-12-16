//! Public width, word-layout, domain-separation, and byte-ceiling constants, closed identifiers, closed bounded form descriptors, and internal return aliases for [`super`].

#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EntitlementId, IntervalIndex,
    ParameterSetDigest, PrincipalId,
};
use protocol_products::key_commitment::PqKeyCommitment;
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface_error::ChainFormsDeclarationError;

/// Canonical `256`-bit big-endian EVM word width in bytes on `Base` (`32`, `BS33`).
pub const EVM_WORD_BYTES: usize = 32;

/// Canonical `512`-bit big-endian `QRVM` stack/ABI word width in bytes on `Chain_PQ` (`64`, `BS33`, `LC04`).
pub const PQ_QRVM_WORD_BYTES: usize = 64;

/// Canonical `256`-bit `keccak256` transcript, `EIP-712` signing, and `evm` `unsigned_txid` digest width in bytes (`32`, `BS33`, `X33`).
pub const EVM_TRANSCRIPT_DIGEST_BYTES: usize = 32;

/// Canonical `512`-bit `cSHAKE256-512` transcript, `Chain_PQ` `unsigned_intent_digest`, `pq` `unsigned_txid`, and `Alternative D` `shared_t3_context_digest` width in bytes (`64`, `BS33`, `LC04`, `S32`, `X33`).
pub const PQ_TRANSCRIPT_DIGEST_BYTES: usize = 64;

/// `24`-byte domain-separation prefix isolating delivery and recipient PoP statement transcripts (`b"CT-CHAIN-STATEMENT-TR-V1"`).
pub const CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG: &[u8] = b"CT-CHAIN-STATEMENT-TR-V1";

/// `21`-byte domain-separation prefix isolating unsigned intent signing and `X33` `txid` transcripts (`b"CT-CHAIN-INTENT-TR-V1"`).
pub const CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG: &[u8] = b"CT-CHAIN-INTENT-TR-V1";

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` folding `32_768`-byte slices of public chain-forms encodings.
pub const CHAIN_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.chain-forms.encoding-chunk.v1";

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to [`boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest`].
pub const CHAIN_FORMS_KEYED_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.chain-forms.digest.v1";

/// Inclusive minimum byte length of a canonical statement transcript wire payload (`64`).
pub const MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES: usize = 64;

/// Inclusive maximum byte length of a canonical statement transcript wire payload (`524_288`, 512 KiB).
pub const MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES: usize = 524_288;

/// Inclusive maximum `1`-byte-versioned encoded byte ceiling for [`super::ChainStatementTranscriptProduct`] (`526_336`).
pub const MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES: usize = 526_336;

/// Inclusive minimum byte length of a canonical unsigned intent transcript wire payload (`64`).
pub const MIN_INTENT_TRANSCRIPT_WIRE_BYTES: usize = 64;

/// Inclusive maximum byte length of a canonical unsigned intent transcript wire payload (`1_573_504`).
pub const MAX_INTENT_TRANSCRIPT_WIRE_BYTES: usize = 1_573_504;

/// Inclusive maximum `1`-byte-versioned encoded byte ceiling for [`super::ChainIntentTranscriptProduct`] (`3_148_416`).
pub const MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES: usize = 3_148_416;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublicDigestTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) outer_transcript_capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublicDigestChunkDimensions {
    pub(super) chunk_index_u32: u32,
    pub(super) chunk_capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ExtractedInitialPqAnchorWire {
    pub(super) scheme_code: u16,
    pub(super) commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) type InternalAdmissionReturn<T> = Result<T, ChainFormsDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), ChainFormsDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, ChainFormsDeclarationError>;
pub(super) type InternalSliceReturn<'a> = Result<&'a [u8], ChainFormsDeclarationError>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], ChainFormsDeclarationError>;
pub(super) type InternalFixedBytesReturn<const N: usize> =
    Result<[u8; N], ChainFormsDeclarationError>;
pub(super) type InternalU8Return = Result<u8, ChainFormsDeclarationError>;
pub(super) type InternalU16Return = Result<u16, ChainFormsDeclarationError>;
pub(super) type InternalU32Return = Result<u32, ChainFormsDeclarationError>;
pub(super) type InternalU64Return = Result<u64, ChainFormsDeclarationError>;
pub(super) type InternalUsizeReturn = Result<usize, ChainFormsDeclarationError>;
pub(super) type InternalSuiteIdReturn = Result<CompatibilitySuiteId, ChainFormsDeclarationError>;
pub(super) type InternalPrincipalIdReturn = Result<PrincipalId, ChainFormsDeclarationError>;
pub(super) type InternalEntitlementIdReturn = Result<EntitlementId, ChainFormsDeclarationError>;
pub(super) type InternalIntervalIndexReturn = Result<IntervalIndex, ChainFormsDeclarationError>;
pub(super) type InternalMerkleRootReturn = Result<MerkleRoot, ChainFormsDeclarationError>;
pub(super) type InternalParamDigestReturn = Result<ParameterSetDigest, ChainFormsDeclarationError>;
pub(super) type InternalPqCommitmentReturn = Result<PqKeyCommitment, ChainFormsDeclarationError>;
pub(super) type InternalExtractedPqAnchorReturn =
    Result<ExtractedInitialPqAnchorWire, ChainFormsDeclarationError>;
pub(super) type InternalPublicTranscriptDimensionsReturn =
    Result<PublicDigestTranscriptDimensions, ChainFormsDeclarationError>;
pub(super) type InternalPublicChunkDimensionsReturn =
    Result<PublicDigestChunkDimensions, ChainFormsDeclarationError>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AdmittedDeliveryStatementPurpose {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) purpose: DeliveryPurpose,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type RawBytesStrategy = BoxedStrategy<Vec<u8>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type FixedBytesStrategy<const N: usize> = BoxedStrategy<[u8; N]>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals (`1_u8..=11_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsDomain {
    /// Domain of [`ChainFormsDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`ChainFormsEncodingVersion`] (`"encoding_version"`, wire code `2_u8`).
    EncodingVersion,
    /// Domain of [`ChainFormsIdentifier`] (`"chain_forms_identifier"`, wire code `3_u8`).
    MemberIdentifier,
    /// Domain of [`ChainWordLayout`] (`"chain_word_layout"`, wire code `4_u8`).
    WordLayout,
    /// Domain of [`ChainIdentityFormDescriptor`] (`"chain_identity_form"`, wire code `5_u8`).
    IdentityForm,
    /// Domain of [`StatementTranscriptKind`] (`"statement_transcript_kind"`, wire code `6_u8`).
    StatementTranscriptKind,
    /// Domain of [`ChainDeliveryTranscriptFormDescriptor`] (`"chain_delivery_transcript_form"`, wire code `7_u8`).
    DeliveryTranscriptForm,
    /// Domain of [`ChainPopTranscriptFormDescriptor`] (`"chain_pop_transcript_form"`, wire code `8_u8`).
    PopTranscriptForm,
    /// Domain of [`ChainStatementTranscriptFormDescriptor`] (`"chain_statement_transcript_form"`, wire code `9_u8`).
    StatementTranscriptForm,
    /// Domain of [`ChainIntentTranscriptFormDescriptor`] (`"chain_intent_transcript_form"`, wire code `10_u8`).
    IntentTranscriptForm,
    /// Domain of [`ChainFormsOperationKind`] (`"chain_forms_operation_kind"`, wire code `11_u8`).
    OperationKind,
}

/// Two-arm boundary admission return type for [`ChainFormsDomain`].
pub type ChainFormsDomainAdmissionReturn = Result<ChainFormsDomain, ChainFormsDeclarationError>;

/// Closed additive private canonical encoding-version identifier prepended ahead of [`super::ChainStatementTranscriptProduct`] and [`super::ChainIntentTranscriptProduct`] frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsEncodingVersion {
    /// Initial `1`-byte versioned big-endian canonical frame (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`ChainFormsEncodingVersion`].
pub type ChainFormsEncodingVersionAdmissionReturn =
    Result<ChainFormsEncodingVersion, ChainFormsDeclarationError>;

/// Closed member identifier selecting Stage-1 classical-launch `Base` `evm` or Stage-2 post-quantum `Chain_PQ` `pq`.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, LC04, BS32, X33, BRANCH-MEMBER-IDENTIFIER-SUITE-AND-FORM-PROJECTIONS, BRANCH-MEMBER-IDENTIFIER-SIGNER-SCHEME-ROTATION-OR-PQ-GUARD
/// // Contract: ChainFormsIdentifier projects 20B/32B Base evm versus 64B/64B Chain_PQ pq addressing and restricts RotatePqKeyCommitment and Chain_PQ signer authority strictly to MlDsa87.
/// // Arrange: ChainFormsIdentifier::Evm and ChainFormsIdentifier::Pq.
/// // Act: inspect principal_form, caip2_namespace, and admits_intent_signer_scheme for Secp256k1 and MlDsa87.
/// // Assert: Evm projects EvmBytes20/Eip155 and refuses Secp256k1 on RotatePqKeyCommitment, while Pq projects ProtocolBytes64/ChainPq and admits MlDsa87 alone.
/// use chain_forms_port::declaration::ChainFormsIdentifier;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let evm = ChainFormsIdentifier::Evm;
/// let pq = ChainFormsIdentifier::Pq;
///
/// // Act
/// let evm_rot_secp = evm.admits_intent_signer_scheme(
///     SignatureSchemeId::Secp256k1,
///     IntentActionKind::RotatePqKeyCommitment,
/// );
/// let pq_lock_mldsa = pq.admits_intent_signer_scheme(
///     SignatureSchemeId::MlDsa87,
///     IntentActionKind::Lock,
/// );
///
/// // Assert
/// assert_eq!(evm.principal_form(), PrincipalIdFormDescriptor::EvmBytes20);
/// assert_eq!(evm.caip2_namespace(), Caip2ChainNamespace::Eip155);
/// assert!(!evm_rot_secp);
/// assert_eq!(pq.principal_form(), PrincipalIdFormDescriptor::ProtocolBytes64);
/// assert_eq!(pq.caip2_namespace(), Caip2ChainNamespace::ChainPq);
/// assert!(pq_lock_mldsa);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsIdentifier {
    /// Stage-1 `Base` EVM chain-forms member (`"evm"`, wire code `1_u8`).
    Evm,
    /// Stage-2 `Chain_PQ` post-quantum `QRVM` chain-forms member (`"pq"`, wire code `2_u8`).
    Pq,
}

/// Two-arm boundary admission return type for [`ChainFormsIdentifier`].
pub type ChainFormsIdentifierAdmissionReturn =
    Result<ChainFormsIdentifier, ChainFormsDeclarationError>;

/// Closed canonical word-layout identifier distinguishing `256`-bit `Base` EVM words from `512`-bit `Chain_PQ` `QRVM` words (`BS33`).
///
/// # Examples
///
/// ```
/// // Covers: BS33, BRANCH-WORD-LAYOUT-WIDTH-PROJECTIONS, BRANCH-WORD-LAYOUT-ALIGNMENT-CHECK
/// // Contract: ChainWordLayout::is_word_aligned admits positive 32-byte multiples on EvmWords256 and positive 64-byte multiples on PqWords512 via checked_rem.
/// // Arrange: ChainWordLayout::EvmWords256 and ChainWordLayout::PqWords512.
/// // Act: evaluate word_bytes() and is_word_aligned(0), is_word_aligned(32), and is_word_aligned(64).
/// // Assert: 32 bytes passes EvmWords256 only, 64 bytes passes both, and 0 passes neither.
/// use chain_forms_port::declaration::ChainWordLayout;
///
/// // Arrange
/// let evm_words = ChainWordLayout::EvmWords256;
/// let pq_words = ChainWordLayout::PqWords512;
///
/// // Act
/// let evm_32 = evm_words.is_word_aligned(32);
/// let pq_32 = pq_words.is_word_aligned(32);
/// let pq_64 = pq_words.is_word_aligned(64);
///
/// // Assert
/// assert_eq!(evm_words.word_bytes(), 32);
/// assert_eq!(pq_words.word_bytes(), 64);
/// assert!(!evm_words.is_word_aligned(0));
/// assert!(evm_32);
/// assert!(!pq_32);
/// assert!(pq_64);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainWordLayout {
    /// `256`-bit (`32`-byte) canonical EVM word layout (`"evm_words_256"`, wire code `1_u8`).
    EvmWords256,
    /// `512`-bit (`64`-byte) canonical `Chain_PQ` `QRVM` word layout (`"pq_words_512"`, wire code `2_u8`).
    PqWords512,
}

/// Two-arm boundary admission return type for [`ChainWordLayout`].
pub type ChainWordLayoutAdmissionReturn = Result<ChainWordLayout, ChainFormsDeclarationError>;

/// Closed statement-transcript purpose classification distinguishing verifiable-delivery settlement from recipient PoP registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatementTranscriptKind {
    /// Verifiable-delivery settlement statement transcript (`"delivery_settlement"`, wire code `1_u8`).
    DeliverySettlement,
    /// On-chain recipient envelope-key PoP registration transcript (`"recipient_pop_registration"`, wire code `2_u8`).
    RecipientPopRegistration,
}

/// Two-arm boundary admission return type for [`StatementTranscriptKind`].
pub type StatementTranscriptKindAdmissionReturn =
    Result<StatementTranscriptKind, ChainFormsDeclarationError>;

/// Closed operation selector across `IChainFormsPort` (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsOperationKind {
    /// Deterministic account principal derivation (`"derive_principal"`, wire code `1_u8`).
    DerivePrincipal,
    /// Canonical delivery or recipient PoP statement transcript encoding (`"encode_statement_transcript"`, wire code `2_u8`).
    EncodeStatementTranscript,
    /// Signature-free explicit-`IntentNonce` unsigned intent transcript encoding (`"encode_unsigned_intent_transcript"`, wire code `3_u8`).
    EncodeUnsignedIntentTranscript,
    /// Move-only single-use `SignedIntentProduct` assembly (`"assemble_signed_intent"`, wire code `4_u8`).
    AssembleSignedIntent,
    /// Non-consuming unsigned intent transcript extraction from a borrowed `SignedIntentProduct` (`"extract_signed_intent_transcript"`, wire code `5_u8`).
    ExtractSignedIntentTranscript,
}

/// Two-arm boundary admission return type for [`ChainFormsOperationKind`].
pub type ChainFormsOperationKindAdmissionReturn =
    Result<ChainFormsOperationKind, ChainFormsDeclarationError>;

/// Closed bounded form descriptor for on-chain account principal derivation (`LC04`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainIdentityFormDescriptor {
    /// Stage-1 `Base` EVM `bytes20` account derivation form (`"chain_identity_evm_bytes20_account"`, wire code `1_u8`).
    EvmBytes20,
    /// Stage-2 `Chain_PQ` native `bytes64` account derivation form (`"chain_identity_pq_bytes64_native_account"`, wire code `2_u8`).
    PqBytes64Native,
}

/// Two-arm boundary admission return type for [`ChainIdentityFormDescriptor`].
pub type ChainIdentityFormDescriptorAdmissionReturn =
    Result<ChainIdentityFormDescriptor, ChainFormsDeclarationError>;

/// Closed bounded form descriptor for delivery-statement settlement transcripts (`1_u8..=5_u8`, omitting standalone classical `Pq` Schnorr per `CR-09`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, S32, BRANCH-DELIVERY-TRANSCRIPT-FORM-RESOLVE-ADMITTED, BRANCH-DELIVERY-TRANSCRIPT-FORM-RESOLVE-CLASSICAL-ON-PQ-REFUSED
/// // Contract: ChainDeliveryTranscriptFormDescriptor::resolve admits AlternativeDConjunctive on Chain_PQ (carrying shared_t3_context_digest) and refuses standalone classical ChainedSchnorr on Chain_PQ.
/// // Arrange: AlternativeDConjunctiveRegimeBMint and ChainedSchnorrBls12_381AssetMint paired with ChainFormsIdentifier::Pq.
/// // Act: invoke ChainDeliveryTranscriptFormDescriptor::resolve on both pairs.
/// // Assert: Alternative D resolves to PqAlternativeDConjunctive with carries_shared_t3_context_digest() == true while classical Schnorr fails with UnsupportedStatementFormForChain.
/// use chain_forms_port::declaration::{
///     ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclarationError, ChainFormsIdentifier,
/// };
/// use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
///
/// // Arrange
/// let alt_d = DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint;
/// let classical = DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint;
///
/// // Act
/// let resolved = ChainDeliveryTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Pq, alt_d)?;
/// let refused = ChainDeliveryTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Pq, classical);
///
/// // Assert
/// assert_eq!(resolved, ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive);
/// assert!(resolved.carries_shared_t3_context_digest());
/// assert_eq!(
///     refused,
///     Err(ChainFormsDeclarationError::UnsupportedStatementFormForChain {
///         chain_forms: ChainFormsIdentifier::Pq,
///         statement_form: classical,
///     })
/// );
/// # Ok::<(), ChainFormsDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainDeliveryTranscriptFormDescriptor {
    /// `Base` EVM chained Schnorr pairing delivery transcript (`"delivery_transcript_evm_chained_schnorr"`, wire code `1_u8`).
    EvmChainedSchnorr,
    /// `Base` EVM unchained `LNP22` lattice delivery transcript (`"delivery_transcript_evm_unchained_lnp22"`, wire code `2_u8`).
    EvmUnchainedLnp22,
    /// `Base` EVM `Alternative D` conjunctive delivery transcript (`"delivery_transcript_evm_alternative_d_conjunctive"`, wire code `3_u8`).
    EvmAlternativeDConjunctive,
    /// `Chain_PQ` `QRVM` unchained `LNP22` lattice delivery transcript (`"delivery_transcript_pq_unchained_lnp22"`, wire code `4_u8`).
    PqUnchainedLnp22,
    /// `Chain_PQ` `QRVM` `Alternative D` conjunctive delivery transcript (`"delivery_transcript_pq_alternative_d_conjunctive"`, wire code `5_u8`).
    PqAlternativeDConjunctive,
}

/// Two-arm boundary admission return type for [`ChainDeliveryTranscriptFormDescriptor`].
pub type ChainDeliveryTranscriptFormDescriptorAdmissionReturn =
    Result<ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclarationError>;

/// Two-arm resolution return type for [`ChainDeliveryTranscriptFormDescriptor::resolve`].
pub type ChainDeliveryTranscriptFormResolveReturn =
    Result<ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclarationError>;

/// Closed bounded form descriptor for on-chain recipient key-registration PoP transcripts (`1_u8..=5_u8`, refusing `Q17g` pairwise and classical `Pq` PoPs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPopTranscriptFormDescriptor {
    /// `Base` EVM classical Schnorr recipient PoP transcript (`"pop_transcript_evm_classical_schnorr"`, wire code `1_u8`).
    EvmClassicalSchnorr,
    /// `Base` EVM `Module-LWE` `T1` short-key recipient PoP transcript (`"pop_transcript_evm_mlwe_t1_short_key"`, wire code `2_u8`).
    EvmMlweT1ShortKey,
    /// `Base` EVM `Alternative D` dual recipient PoP transcript (`"pop_transcript_evm_alternative_d_dual"`, wire code `3_u8`).
    EvmAlternativeDDual,
    /// `Chain_PQ` `QRVM` `Module-LWE` `T1` short-key recipient PoP transcript (`"pop_transcript_pq_mlwe_t1_short_key"`, wire code `4_u8`).
    PqMlweT1ShortKey,
    /// `Chain_PQ` `QRVM` `Alternative D` dual recipient PoP transcript (`"pop_transcript_pq_alternative_d_dual"`, wire code `5_u8`).
    PqAlternativeDDual,
}

/// Two-arm boundary admission return type for [`ChainPopTranscriptFormDescriptor`].
pub type ChainPopTranscriptFormDescriptorAdmissionReturn =
    Result<ChainPopTranscriptFormDescriptor, ChainFormsDeclarationError>;

/// Two-arm resolution return type for [`ChainPopTranscriptFormDescriptor::resolve`].
pub type ChainPopTranscriptFormResolveReturn =
    Result<ChainPopTranscriptFormDescriptor, ChainFormsDeclarationError>;

/// Closed bounded form descriptor for [`super::ChainStatementTranscriptProduct`] (`1_u8..=10_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainStatementTranscriptFormDescriptor {
    /// Verifiable-delivery settlement transcript form (`1_u8..=5_u8`).
    Delivery(ChainDeliveryTranscriptFormDescriptor),
    /// Recipient envelope-key PoP registration transcript form (`6_u8..=10_u8`).
    RecipientPop(ChainPopTranscriptFormDescriptor),
}

/// Two-arm boundary admission return type for [`ChainStatementTranscriptFormDescriptor`].
pub type ChainStatementTranscriptFormDescriptorAdmissionReturn =
    Result<ChainStatementTranscriptFormDescriptor, ChainFormsDeclarationError>;

/// Closed bounded form descriptor for [`super::ChainIntentTranscriptProduct`] (`1_u8..=2_u8`, `LC-13`, `BS32`, `BS33`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainIntentTranscriptFormDescriptor {
    /// `Base` EVM `eip155:<chain_id>` `EIP-712` unsigned intent transcript form (`"intent_transcript_evm_eip712_unsigned"`, wire code `1_u8`).
    EvmEip712,
    /// `Chain_PQ` `chainpq:<chain_id>` `512`-bit `ML-DSA-87` unsigned intent transcript form (`"intent_transcript_pq_ml_dsa_87_unsigned"`, wire code `2_u8`).
    PqMlDsa87,
}

/// Two-arm boundary admission return type for [`ChainIntentTranscriptFormDescriptor`].
pub type ChainIntentTranscriptFormDescriptorAdmissionReturn =
    Result<ChainIntentTranscriptFormDescriptor, ChainFormsDeclarationError>;
