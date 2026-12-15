//! Public curve-modulus, arity, sub-frame, `ABDLOP`, frame-ceiling, and `KMAC256` customization constants, closed domain, verifier-form, statement-version, and delivery-purpose identifiers, closed bounded form descriptors, and internal helper structs and return aliases for [`super`].

use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema, FieldValue};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

#[cfg(any(test, feature = "test-support"))]
use crate::credential_forms::BN254_EIP197_G2_BYTES;
use crate::credential_forms::PAIRING_SCALAR_BYTES;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EntitlementId, EntitlementIdFormDescriptor,
    IntervalIndex, ParameterSetDigest, PrincipalId, PrincipalIdFormDescriptor,
};
use crate::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};
use crate::key_commitment::{PqKeyCommitment, SignatureSchemeId};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use super::interface_error::DeliveryStatementsError;
use super::interface_products::DeliveryStatementCommonContext;

/// Big-endian `32`-byte `BLS12-381` scalar-field modulus `r` (`0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`).
pub const BLS12_381_SCALAR_MODULUS_BE: [u8; PAIRING_SCALAR_BYTES] = [
    0x73, 0xED, 0xA7, 0x53, 0x29, 0x9D, 0x7D, 0x48, 0x33, 0x39, 0xD8, 0x08, 0x09, 0xA1, 0xD8, 0x05,
    0x53, 0xBD, 0xA4, 0x02, 0xFF, 0xFE, 0x5B, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
];

/// Big-endian `32`-byte `BN254` scalar-field modulus `r` (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`).
pub const BN254_SCALAR_MODULUS_BE: [u8; PAIRING_SCALAR_BYTES] = [
    0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58, 0x5D,
    0x28, 0x33, 0xE8, 0x48, 0x79, 0xB9, 0x70, 0x91, 0x43, 0xE1, 0xF5, 0x93, 0xF0, 0x00, 0x00, 0x01,
];

/// Big-endian `32`-byte `BN254` base-field modulus `p` (`0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47`).
pub const BN254_BASE_FIELD_MODULUS_BE: [u8; PAIRING_SCALAR_BYTES] = [
    0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58, 0x5D,
    0x97, 0x81, 0x6A, 0x91, 0x68, 0x71, 0xCA, 0x8D, 0x3C, 0x20, 0x8C, 0x16, 0xD8, 0x7C, 0xFD, 0x47,
];

/// Canonical scalar count in a mint or replacement Schnorr delivery proof (`5`).
pub const SCHNORR_MINT_SCALAR_COUNT: usize = 5;

/// Canonical scalar count in a chained transfer (`Resale`/`Grant`) Schnorr delivery proof (`6`).
pub const SCHNORR_TRANSFER_SCALAR_COUNT: usize = 6;

/// Canonical `EIP-197` `BN254` `G2` first-message count in `SchnorrBn254G2FirstMessage*` proofs (`3`).
pub const BN254_G2_FIRST_MESSAGE_COUNT: usize = 3;

/// Canonical `E84` QROM round-chained `cSHAKE256-512` Fiat–Shamir round count in `Lnp22Ve*` proofs (`4`).
pub const LNP22_FIAT_SHAMIR_ROUND_COUNT: usize = 4;

/// Inclusive minimum `1`-byte-versioned `EvmAbiCodec` byte length of an embedded `ModuleLweCat5Recipient` or `ModuleLweCat3Recipient` public-key sub-frame (`1_217`).
pub const MIN_MLWE_PUBLIC_KEY_ENCODED_BYTES: usize = 1_217;

/// Inclusive minimum `1`-byte-versioned `EvmAbiCodec` byte length of an embedded `AlternativeDDualRecipient` public-key sub-frame (`1_729`).
pub const MIN_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES: usize = 1_729;

/// Inclusive minimum `1`-byte-versioned `EvmAbiCodec` byte length of an embedded `C12MpCat5AssetMlwe` or `C12MpCat3AssetMlwe` envelope sub-frame (`5_441`).
pub const MIN_MLWE_ENVELOPE_ENCODED_BYTES: usize = 5_441;

/// Inclusive minimum `1`-byte-versioned `EvmAbiCodec` byte length of an embedded `AlternativeDDualEntitlement` envelope sub-frame (`6_465`).
pub const MIN_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES: usize = 6_465;

/// Inclusive minimum `ABDLOP` commitment and opening payload byte length for `Lnp22Ve` `Regime B` (`16_384`).
pub const MIN_LNP22_REGIME_B_PROOF_BYTES: usize = 16_384;

/// Inclusive maximum `ABDLOP` commitment and opening payload byte length for `Lnp22Ve` `Regime B` (`524_288`).
pub const MAX_LNP22_REGIME_B_PROOF_BYTES: usize = 524_288;

/// Inclusive minimum `ABDLOP` commitment and opening payload byte length for `Lnp22Ve` `Regime A` (`32_768`).
pub const MIN_LNP22_REGIME_A_PROOF_BYTES: usize = 32_768;

/// Inclusive maximum `ABDLOP` commitment and opening payload byte length for `Lnp22Ve` `Regime A` (`1_048_576`).
pub const MAX_LNP22_REGIME_A_PROOF_BYTES: usize = 1_048_576;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `ChainedSchnorrBls12_381*Mint` statements (`3_328`).
pub const CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ABI_BYTES: usize = 3_328;
/// Maximum `1`-byte-version-prefixed product ceiling for `ChainedSchnorrBls12_381*Mint` statements (`3_329`).
pub const CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ENCODED_BYTES: usize = 3_329;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `ChainedSchnorrBls12_381*Transfer` statements (`5_408`).
pub const CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ABI_BYTES: usize = 5_408;
/// Maximum `1`-byte-version-prefixed product ceiling for `ChainedSchnorrBls12_381*Transfer` statements (`5_409`).
pub const CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ENCODED_BYTES: usize = 5_409;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `ChainedSchnorrBn254*Mint` statements (`2_752`).
pub const CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ABI_BYTES: usize = 2_752;
/// Maximum `1`-byte-version-prefixed product ceiling for `ChainedSchnorrBn254*Mint` statements (`2_753`).
pub const CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ENCODED_BYTES: usize = 2_753;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `ChainedSchnorrBn254*Transfer` statements (`4_256`).
pub const CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ABI_BYTES: usize = 4_256;
/// Maximum `1`-byte-version-prefixed product ceiling for `ChainedSchnorrBn254*Transfer` statements (`4_257`).
pub const CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ENCODED_BYTES: usize = 4_257;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `UnchainedLnp22*` statements (`182_240`).
pub const MAX_UNCHAINED_LNP22_STATEMENT_ABI_BYTES: usize = 182_240;
/// Maximum `1`-byte-version-prefixed product ceiling for `UnchainedLnp22*` statements (`182_241`).
pub const MAX_UNCHAINED_LNP22_STATEMENT_ENCODED_BYTES: usize = 182_241;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `AlternativeDConjunctive*Mint` statements (`183_840`).
pub const MAX_ALTERNATIVE_D_MINT_STATEMENT_ABI_BYTES: usize = 183_840;
/// Maximum `1`-byte-version-prefixed product ceiling for `AlternativeDConjunctive*Mint` statements (`183_841`).
pub const MAX_ALTERNATIVE_D_MINT_STATEMENT_ENCODED_BYTES: usize = 183_841;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `AlternativeDConjunctive*Transfer` statements (`366_368`).
pub const MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ABI_BYTES: usize = 366_368;
/// Maximum `1`-byte-version-prefixed product ceiling for `AlternativeDConjunctive*Transfer` statements (`366_369`).
pub const MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ENCODED_BYTES: usize = 366_369;

/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `SchnorrG2DirectMint` proofs (`256`).
pub const SCHNORR_G2_DIRECT_MINT_PROOF_ABI_BYTES: usize = 256;
/// Exact `1`-byte-version-prefixed product ceiling for `SchnorrG2DirectMint` proofs (`257`).
pub const SCHNORR_G2_DIRECT_MINT_PROOF_ENCODED_BYTES: usize = 257;

/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `SchnorrG2DirectTransfer` proofs (`288`).
pub const SCHNORR_G2_DIRECT_TRANSFER_PROOF_ABI_BYTES: usize = 288;
/// Exact `1`-byte-version-prefixed product ceiling for `SchnorrG2DirectTransfer` proofs (`289`).
pub const SCHNORR_G2_DIRECT_TRANSFER_PROOF_ENCODED_BYTES: usize = 289;

/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `SchnorrBn254G2FirstMessageMint` proofs (`832`).
pub const SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ABI_BYTES: usize = 832;
/// Exact `1`-byte-version-prefixed product ceiling for `SchnorrBn254G2FirstMessageMint` proofs (`833`).
pub const SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ENCODED_BYTES: usize = 833;

/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `SchnorrBn254G2FirstMessageTransfer` proofs (`864`).
pub const SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ABI_BYTES: usize = 864;
/// Exact `1`-byte-version-prefixed product ceiling for `SchnorrBn254G2FirstMessageTransfer` proofs (`865`).
pub const SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ENCODED_BYTES: usize = 865;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Lnp22Ve*RegimeB` proofs (`524_704`).
pub const MAX_LNP22_REGIME_B_PROOF_ABI_BYTES: usize = 524_704;
/// Maximum `1`-byte-version-prefixed product ceiling for `Lnp22Ve*RegimeB` proofs (`524_705`).
pub const MAX_LNP22_REGIME_B_PROOF_ENCODED_BYTES: usize = 524_705;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Lnp22Ve*RegimeA` proofs (`1_048_992`).
pub const MAX_LNP22_REGIME_A_PROOF_ABI_BYTES: usize = 1_048_992;
/// Maximum `1`-byte-version-prefixed product ceiling for `Lnp22Ve*RegimeA` proofs (`1_048_993`).
pub const MAX_LNP22_REGIME_A_PROOF_ENCODED_BYTES: usize = 1_048_993;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `AlternativeDConjunctiveRegimeBMint` proofs (`524_928`).
pub const MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ABI_BYTES: usize = 524_928;
/// Maximum `1`-byte-version-prefixed product ceiling for `AlternativeDConjunctiveRegimeBMint` proofs (`524_929`).
pub const MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ENCODED_BYTES: usize = 524_929;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `AlternativeDConjunctiveRegimeBTransfer` proofs (`524_960`).
pub const MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ABI_BYTES: usize = 524_960;
/// Maximum `1`-byte-version-prefixed product ceiling for `AlternativeDConjunctiveRegimeBTransfer` proofs (`524_961`).
pub const MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ENCODED_BYTES: usize = 524_961;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `AlternativeDConjunctiveRegimeAMint` proofs (`1_049_216`).
pub const MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ABI_BYTES: usize = 1_049_216;
/// Maximum `1`-byte-version-prefixed product ceiling for `AlternativeDConjunctiveRegimeAMint` proofs (`1_049_217`).
pub const MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ENCODED_BYTES: usize = 1_049_217;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `AlternativeDConjunctiveRegimeATransfer` proofs (`1_049_248`).
pub const MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ABI_BYTES: usize = 1_049_248;
/// Maximum `1`-byte-version-prefixed product ceiling for `AlternativeDConjunctiveRegimeATransfer` proofs (`1_049_249`).
pub const MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ENCODED_BYTES: usize = 1_049_249;

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` folding `32_768`-byte slices of public statement and proof encodings.
pub const DELIVERY_STATEMENTS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.delivery-statements.encoding-chunk.v1";

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to [`boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest`].
pub const DELIVERY_STATEMENTS_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.delivery-statements.digest.v1";

pub(super) type InternalAdmissionReturn<T> = Result<T, DeliveryStatementsError>;
pub(super) type InternalUnitReturn = Result<(), DeliveryStatementsError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, DeliveryStatementsError>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], DeliveryStatementsError>;
pub(super) type InternalU64Return = Result<u64, DeliveryStatementsError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, DeliveryStatementsError>;
pub(super) type InternalFieldsReturn = Result<Vec<FieldValue>, DeliveryStatementsError>;
pub(super) type InternalFixedBytesReturn<const N: usize> = Result<[u8; N], DeliveryStatementsError>;
pub(super) type InternalSuiteIdReturn = Result<CompatibilitySuiteId, DeliveryStatementsError>;
pub(super) type InternalPrincipalIdReturn = Result<PrincipalId, DeliveryStatementsError>;
pub(super) type InternalEntitlementIdReturn = Result<EntitlementId, DeliveryStatementsError>;
pub(super) type InternalIntervalIndexReturn = Result<IntervalIndex, DeliveryStatementsError>;
pub(super) type InternalMerkleRootReturn = Result<MerkleRoot, DeliveryStatementsError>;
pub(super) type InternalParamDigestReturn = Result<ParameterSetDigest, DeliveryStatementsError>;
pub(super) type InternalPqCommitmentReturn = Result<PqKeyCommitment, DeliveryStatementsError>;
pub(super) type InternalPublicKeyProductReturn =
    Result<EnvelopePublicKeyProduct, DeliveryStatementsError>;
pub(super) type InternalEnvelopeProductReturn = Result<EnvelopeProduct, DeliveryStatementsError>;
pub(super) type InternalCommonContextReturn =
    Result<DeliveryStatementCommonContext, DeliveryStatementsError>;

pub(super) struct ExtractedInitialPqAnchorWire {
    pub(super) scheme_code: u16,
    pub(super) commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) type InternalExtractedPqAnchorReturn =
    Result<ExtractedInitialPqAnchorWire, DeliveryStatementsError>;

pub(super) struct ValidatedStatementHeaderWire {
    pub(super) purpose: DeliveryPurpose,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) asset_root_scheme: CommitmentSchemeId,
    pub(super) entitlement_form: EntitlementIdFormDescriptor,
    pub(super) pq_anchor_scheme: SignatureSchemeId,
}

pub(super) type InternalValidatedStatementHeaderReturn =
    Result<ValidatedStatementHeaderWire, DeliveryStatementsError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type RawBytesStrategy = BoxedStrategy<Vec<u8>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type FixedBytesStrategy<const N: usize> = BoxedStrategy<[u8; N]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type MintScalarsStrategy =
    BoxedStrategy<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type TransferScalarsStrategy =
    BoxedStrategy<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Bn254G2MessagesStrategy =
    BoxedStrategy<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Lnp22RoundDigestsStrategy =
    BoxedStrategy<[[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT]>;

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

pub(super) type InternalPublicTranscriptDimensionsReturn =
    Result<PublicDigestTranscriptDimensions, DeliveryStatementsError>;
pub(super) type InternalPublicChunkDimensionsReturn =
    Result<PublicDigestChunkDimensions, DeliveryStatementsError>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStatementsDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Additive private canonical encoding-version identifier set (`"encoding_version"`, wire code `2`).
    EncodingVersion,
    /// Verifier-form identifier set (`"verifier_form"`, wire code `3`).
    VerifierForm,
    /// Delivery-statement version identifier set (`"delivery_statement_version"`, wire code `4`).
    DeliveryStatementVersion,
    /// Delivery-purpose identifier set (`"delivery_purpose"`, wire code `5`).
    DeliveryPurpose,
    /// Delivery-statement form-descriptor set (`"delivery_statement_form"`, wire code `6`).
    DeliveryStatementForm,
    /// Delivery-proof form-descriptor set (`"delivery_proof_form"`, wire code `7`).
    DeliveryProofForm,
}

/// Two-arm boundary admission return type for [`DeliveryStatementsDomain`].
pub type DeliveryStatementsDomainAdmissionReturn =
    Result<DeliveryStatementsDomain, DeliveryStatementsError>;

/// Closed additive private canonical encoding-version identifier prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStatementsEncodingVersion {
    /// Initial `1`-byte versioned `32`-byte-word `EvmAbiCodec` encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`DeliveryStatementsEncodingVersion`].
pub type DeliveryStatementsEncodingVersionAdmissionReturn =
    Result<DeliveryStatementsEncodingVersion, DeliveryStatementsError>;

/// Closed capability-isolated verifier-form identifier (`CR-09@v2`, `S32@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, S32@v2, BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2, BRANCH-VERIFIER-FORM-ALGEBRA-AND-REGIME-PROJECTIONS@v2, BRANCH-VERIFIER-FORM-CREDENTIAL-FORM-ADMITTED@v2, BRANCH-VERIFIER-FORM-CREDENTIAL-FORM-REFUSED@v2
/// // Contract: VerifierForm projects canonical spellings, capability choices, envelope algebras, G2/Regime A flags, and NIST category-isolated credential-form compatibility.
/// // Arrange: VerifierForm::SchnorrBn254G2FirstMessage, VerifierForm::Lnp22VeCat3RegimeB, VerifierForm::AlternativeDConjunctiveRegimeA, CredentialForm::BonehBoyenBn254Asset, CredentialForm::C12MpCat3Asset, and CredentialForm::C12MpCat5Asset.
/// // Act: inspect spellings, algebra/regime projections, and admits_credential_form outcomes.
/// // Assert: BN254 verifier requires G2 first messages and admits BonehBoyenBn254Asset; Lnp22VeCat3RegimeB projects ModuleLweCat3, admits C12MpCat3Asset, and refuses C12MpCat5Asset; AlternativeDConjunctiveRegimeA is conjunctive hybrid and Regime A.
/// use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
/// use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
///
/// // Arrange
/// let bn254 = VerifierForm::SchnorrBn254G2FirstMessage;
/// let lnp_cat3 = VerifierForm::Lnp22VeCat3RegimeB;
/// let alt_d_a = VerifierForm::AlternativeDConjunctiveRegimeA;
///
/// // Act
/// let bn254_admits = bn254.admits_credential_form(CredentialForm::BonehBoyenBn254Asset);
/// let cat3_admits_cat3 = lnp_cat3.admits_credential_form(CredentialForm::C12MpCat3Asset);
/// let cat3_refuses_cat5 = lnp_cat3.admits_credential_form(CredentialForm::C12MpCat5Asset);
///
/// // Assert
/// assert_eq!(bn254.name(), "schnorr_bn254_g2_first_message");
/// assert_eq!(bn254.statement_version(), DeliveryStatementVersion::ChainedSchnorr);
/// assert_eq!(bn254.capability_choice(), AlgebraicCapabilityChoice::Bn254);
/// assert_eq!(bn254.envelope_algebra(), EnvelopeAlgebraIdentifier::ElGamalBn254);
/// assert!(bn254.requires_g2_first_messages());
/// assert!(!bn254.is_statistically_binding_regime_a());
/// assert!(bn254_admits);
/// assert_eq!(lnp_cat3.name(), "lnp22_ve_cat3_regime_b");
/// assert_eq!(lnp_cat3.capability_choice(), AlgebraicCapabilityChoice::ModuleLweCat3);
/// assert_eq!(lnp_cat3.envelope_algebra(), EnvelopeAlgebraIdentifier::ModuleLweCat3);
/// assert!(cat3_admits_cat3);
/// assert!(!cat3_refuses_cat5);
/// assert!(alt_d_a.is_conjunctive_hybrid());
/// assert!(alt_d_a.uses_lattice_verifier());
/// assert!(alt_d_a.uses_pairing_verifier());
/// assert!(alt_d_a.is_statistically_binding_regime_a());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifierForm {
    /// Direct `BLS12-381` `G2` Schnorr pairing verifier (`"schnorr_g2_direct"`, wire code `1`).
    SchnorrG2Direct,
    /// `BN254` `EIP-197` `G2`-first-message Schnorr pairing verifier (`"schnorr_bn254_g2_first_message"`, wire code `2`).
    SchnorrBn254G2FirstMessage,
    /// Category 5 computationally binding `LNP22` `ABDLOP` lattice verifier (`"lnp22_ve_cat5_regime_b"`, wire code `3`).
    Lnp22VeCat5RegimeB,
    /// Category 5 statistically binding `LNP22` `ABDLOP` lattice verifier (`"lnp22_ve_cat5_regime_a"`, wire code `4`).
    Lnp22VeCat5RegimeA,
    /// `Alternative D` conjunctive (`BLS12-381` + `LNP22` `Regime B`) hybrid verifier (`"alternative_d_conjunctive_regime_b"`, wire code `5`).
    AlternativeDConjunctiveRegimeB,
    /// `Alternative D` conjunctive (`BLS12-381` + `LNP22` `Regime A`) hybrid verifier (`"alternative_d_conjunctive_regime_a"`, wire code `6`).
    AlternativeDConjunctiveRegimeA,
    /// Category 3 computationally binding `LNP22` `ABDLOP` lattice verifier (`"lnp22_ve_cat3_regime_b"`, wire code `7`).
    Lnp22VeCat3RegimeB,
    /// Category 3 statistically binding `LNP22` `ABDLOP` lattice verifier (`"lnp22_ve_cat3_regime_a"`, wire code `8`).
    Lnp22VeCat3RegimeA,
}

/// Two-arm boundary admission return type for [`VerifierForm`].
pub type VerifierFormAdmissionReturn = Result<VerifierForm, DeliveryStatementsError>;

/// Closed verifiable-delivery statement-version identifier (`0x0001..=0x0003`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStatementVersion {
    /// Chained `BonehBoyen` pairing Schnorr statement version (`"chained_schnorr"`, `0x0001`).
    ChainedSchnorr,
    /// Unchained `C12-MP` `LNP22` lattice statement version (`"unchained_lnp22"`, `0x0002`).
    UnchainedLnp22,
    /// Conjunctive `Alternative D` dual (`Module-LWE` + `BLS12-381`) statement version (`"alternative_d_conjunctive"`, `0x0003`).
    AlternativeDConjunctive,
}

/// Two-arm boundary admission return type for [`DeliveryStatementVersion`].
pub type DeliveryStatementVersionAdmissionReturn =
    Result<DeliveryStatementVersion, DeliveryStatementsError>;

/// Closed verifiable-delivery settlement purpose (`1_u16..=4_u16` in exact specification order, `CD-01@v2`, `CD-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01@v2, CD-02@v2, BRANCH-VERSION-AND-PURPOSE-SEMANTIC-PROJECTIONS, BRANCH-U16-WIRE-CODE-ADMIT-KNOWN
/// // Contract: DeliveryPurpose maps Mint, Resale, Grant, and Replacement to wire codes 1..=4 and projects exact witness-origin, scope, entitlement, principal, and interval transition rules.
/// // Arrange: all four closed DeliveryPurpose variants.
/// // Act: inspect wire codes, try_from_wire_code admissions, witness_origin, and transition predicates.
/// // Assert: wire codes are 1..=4, Grant exclusively requires IdentityScope::Asset and distinct entitlements, Resale/Grant require distinct principals, and Mint/Grant record genesis new_interval == 0.
/// use protocol_products::credential_forms::WitnessOrigin;
/// use protocol_products::delivery_statements::DeliveryPurpose;
///
/// // Arrange
/// let mint = DeliveryPurpose::Mint;
/// let resale = DeliveryPurpose::Resale;
/// let grant = DeliveryPurpose::Grant;
/// let replacement = DeliveryPurpose::Replacement;
///
/// // Act
/// let codes = DeliveryPurpose::ALL.map(DeliveryPurpose::wire_code);
/// let round_trip = DeliveryPurpose::try_from_wire_code(3_u16);
///
/// // Assert
/// assert_eq!(codes, [1_u16, 2_u16, 3_u16, 4_u16]);
/// assert_eq!(round_trip, Ok(DeliveryPurpose::Grant));
/// assert_eq!(mint.witness_origin(), WitnessOrigin::MintIssuance);
/// assert_eq!(replacement.witness_origin(), WitnessOrigin::MintIssuance);
/// assert_eq!(resale.witness_origin(), WitnessOrigin::TransferReissue);
/// assert_eq!(grant.witness_origin(), WitnessOrigin::TransferReissue);
/// assert!(grant.requires_asset_identity_scope());
/// assert!(!resale.requires_asset_identity_scope());
/// assert!(grant.requires_distinct_entitlements());
/// assert!(!mint.requires_distinct_entitlements());
/// assert!(resale.requires_distinct_principals());
/// assert!(!replacement.requires_distinct_principals());
/// assert!(mint.records_genesis_new_interval());
/// assert!(grant.records_genesis_new_interval());
/// assert!(!resale.records_genesis_new_interval());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryPurpose {
    /// Primary mint issuance (`"mint"`, wire code `1`).
    Mint,
    /// Secondary entitlement resale (`"resale"`, wire code `2`).
    Resale,
    /// Holder-assisted zero-price grant (`"grant"`, wire code `3`, `IdentityScope::Asset` only per `CD-08@v2`).
    Grant,
    /// Faulted-delivery replacement re-encryption (`"replacement"`, wire code `4`).
    Replacement,
}

/// Two-arm boundary admission return type for [`DeliveryPurpose`].
pub type DeliveryPurposeAdmissionReturn = Result<DeliveryPurpose, DeliveryStatementsError>;

/// Two-arm return type for [`DeliveryStatementFormDescriptor::schema`] and [`DeliveryProofFormDescriptor::schema`].
pub type DeliveryFormSchemaReturn = Result<FieldFrameSchema, DeliveryStatementsError>;

/// Closed bounded form descriptor for [`super::DeliveryStatementProduct`] (`1_u8..=16_u8`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01@v2, CD-02@v2, S32@v2, BRANCH-STATEMENT-FORM-RESOLVE-ADMITTED@v2, BRANCH-STATEMENT-FORM-RESOLVE-GRANT-ENTITLEMENT-SCOPE-REFUSAL@v2
/// // Contract: DeliveryStatementFormDescriptor::resolve selects the unique statement form for compatible (verifier_form, credential_form, purpose) triples and refuses Grant under IdentityScope::Entitlement.
/// // Arrange: (SchnorrG2Direct, BonehBoyenBls12_381Asset, Grant) and (AlternativeDConjunctiveRegimeB, AlternativeDDualEntitlement, Grant).
/// // Act: invoke DeliveryStatementFormDescriptor::resolve on both triples.
/// // Assert: IdentityScope::Asset Grant resolves to ChainedSchnorrBls12_381AssetTransfer while IdentityScope::Entitlement Grant fails with HolderAssistedGrantRefusedForEntitlementScope.
/// use protocol_products::credential_forms::{CredentialForm, IdentityScope};
/// use protocol_products::delivery_statements::{
///     DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementsError, VerifierForm,
/// };
///
/// // Arrange
/// let asset_verifier = VerifierForm::SchnorrG2Direct;
/// let dual_verifier = VerifierForm::AlternativeDConjunctiveRegimeB;
///
/// // Act
/// let admitted = DeliveryStatementFormDescriptor::resolve(
///     asset_verifier,
///     CredentialForm::BonehBoyenBls12_381Asset,
///     DeliveryPurpose::Grant,
/// );
/// let refused = DeliveryStatementFormDescriptor::resolve(
///     dual_verifier,
///     CredentialForm::AlternativeDDualEntitlement,
///     DeliveryPurpose::Grant,
/// );
///
/// // Assert
/// assert_eq!(admitted, Ok(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer));
/// assert_eq!(
///     refused,
///     Err(DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
///         credential_form: CredentialForm::AlternativeDDualEntitlement,
///         identity_scope: IdentityScope::Entitlement,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStatementFormDescriptor {
    /// `BLS12-381` `IdentityScope::Asset` mint/replacement statement (`"delivery_statement_chained_schnorr_bls12_381_asset_mint"`, `1`).
    ChainedSchnorrBls12_381AssetMint,
    /// `BLS12-381` `IdentityScope::Asset` chained transfer (`Resale`/`Grant`) statement (`"delivery_statement_chained_schnorr_bls12_381_asset_transfer"`, `2`).
    ChainedSchnorrBls12_381AssetTransfer,
    /// `BLS12-381` `IdentityScope::Entitlement` mint/replacement statement (`"delivery_statement_chained_schnorr_bls12_381_entitlement_mint"`, `3`).
    ChainedSchnorrBls12_381EntitlementMint,
    /// `BLS12-381` `IdentityScope::Entitlement` chained resale statement (`"delivery_statement_chained_schnorr_bls12_381_entitlement_transfer"`, `4`).
    ChainedSchnorrBls12_381EntitlementTransfer,
    /// `BN254` `IdentityScope::Asset` mint/replacement statement (`"delivery_statement_chained_schnorr_bn254_asset_mint"`, `5`).
    ChainedSchnorrBn254AssetMint,
    /// `BN254` `IdentityScope::Asset` chained transfer (`Resale`/`Grant`) statement (`"delivery_statement_chained_schnorr_bn254_asset_transfer"`, `6`).
    ChainedSchnorrBn254AssetTransfer,
    /// `BN254` `IdentityScope::Entitlement` mint/replacement statement (`"delivery_statement_chained_schnorr_bn254_entitlement_mint"`, `7`).
    ChainedSchnorrBn254EntitlementMint,
    /// `BN254` `IdentityScope::Entitlement` chained resale statement (`"delivery_statement_chained_schnorr_bn254_entitlement_transfer"`, `8`).
    ChainedSchnorrBn254EntitlementTransfer,
    /// `C12-MP` Category 5 `IdentityScope::Asset` unchained `LNP22` `Regime B` statement (`"delivery_statement_unchained_lnp22_cat5_regime_b_asset"`, `9`).
    UnchainedLnp22Cat5RegimeBAsset,
    /// `C12-MP` Category 5 `IdentityScope::Asset` unchained `LNP22` `Regime A` statement (`"delivery_statement_unchained_lnp22_cat5_regime_a_asset"`, `10`).
    UnchainedLnp22Cat5RegimeAAsset,
    /// `Alternative D` `IdentityScope::Entitlement` `Regime B` mint/replacement statement (`"delivery_statement_alternative_d_conjunctive_regime_b_mint"`, `11`).
    AlternativeDConjunctiveRegimeBMint,
    /// `Alternative D` `IdentityScope::Entitlement` `Regime B` chained resale statement (`"delivery_statement_alternative_d_conjunctive_regime_b_transfer"`, `12`).
    AlternativeDConjunctiveRegimeBTransfer,
    /// `Alternative D` `IdentityScope::Entitlement` `Regime A` mint/replacement statement (`"delivery_statement_alternative_d_conjunctive_regime_a_mint"`, `13`).
    AlternativeDConjunctiveRegimeAMint,
    /// `Alternative D` `IdentityScope::Entitlement` `Regime A` chained resale statement (`"delivery_statement_alternative_d_conjunctive_regime_a_transfer"`, `14`).
    AlternativeDConjunctiveRegimeATransfer,
    /// `C12-MP` Category 3 `IdentityScope::Asset` unchained `LNP22` `Regime B` statement (`"delivery_statement_unchained_lnp22_cat3_regime_b_asset"`, `15`).
    UnchainedLnp22Cat3RegimeBAsset,
    /// `C12-MP` Category 3 `IdentityScope::Asset` unchained `LNP22` `Regime A` statement (`"delivery_statement_unchained_lnp22_cat3_regime_a_asset"`, `16`).
    UnchainedLnp22Cat3RegimeAAsset,
}

/// Two-arm boundary admission return type for [`DeliveryStatementFormDescriptor`].
pub type DeliveryStatementFormDescriptorAdmissionReturn =
    Result<DeliveryStatementFormDescriptor, DeliveryStatementsError>;

/// Two-arm form-resolution return type for [`DeliveryStatementFormDescriptor::resolve`].
pub type DeliveryStatementFormResolveReturn =
    Result<DeliveryStatementFormDescriptor, DeliveryStatementsError>;

/// Closed bounded form descriptor for [`super::DeliveryProofProduct`] (`1_u8..=12_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofFormDescriptor {
    /// `BLS12-381` `G2`-direct `5`-scalar mint/replacement proof (`"delivery_proof_schnorr_g2_direct_mint"`, `1`).
    SchnorrG2DirectMint,
    /// `BLS12-381` `G2`-direct `6`-scalar transfer (`Resale`/`Grant`) proof (`"delivery_proof_schnorr_g2_direct_transfer"`, `2`).
    SchnorrG2DirectTransfer,
    /// `BN254` `5`-scalar + `3` `EIP-197` `G2` first-message mint/replacement proof (`"delivery_proof_schnorr_bn254_g2_first_message_mint"`, `3`).
    SchnorrBn254G2FirstMessageMint,
    /// `BN254` `6`-scalar + `3` `EIP-197` `G2` first-message transfer (`Resale`/`Grant`) proof (`"delivery_proof_schnorr_bn254_g2_first_message_transfer"`, `4`).
    SchnorrBn254G2FirstMessageTransfer,
    /// Category 5 `LNP22` `ABDLOP` `Regime B` proof (`"delivery_proof_lnp22_ve_cat5_regime_b"`, `5`).
    Lnp22VeCat5RegimeB,
    /// Category 5 `LNP22` `ABDLOP` `Regime A` proof (`"delivery_proof_lnp22_ve_cat5_regime_a"`, `6`).
    Lnp22VeCat5RegimeA,
    /// `Alternative D` conjunctive `Regime B` mint/replacement proof (`"delivery_proof_alternative_d_conjunctive_regime_b_mint"`, `7`).
    AlternativeDConjunctiveRegimeBMint,
    /// `Alternative D` conjunctive `Regime B` resale transfer proof (`"delivery_proof_alternative_d_conjunctive_regime_b_transfer"`, `8`).
    AlternativeDConjunctiveRegimeBTransfer,
    /// `Alternative D` conjunctive `Regime A` mint/replacement proof (`"delivery_proof_alternative_d_conjunctive_regime_a_mint"`, `9`).
    AlternativeDConjunctiveRegimeAMint,
    /// `Alternative D` conjunctive `Regime A` resale transfer proof (`"delivery_proof_alternative_d_conjunctive_regime_a_transfer"`, `10`).
    AlternativeDConjunctiveRegimeATransfer,
    /// Category 3 `LNP22` `ABDLOP` `Regime B` proof (`"delivery_proof_lnp22_ve_cat3_regime_b"`, `11`).
    Lnp22VeCat3RegimeB,
    /// Category 3 `LNP22` `ABDLOP` `Regime A` proof (`"delivery_proof_lnp22_ve_cat3_regime_a"`, `12`).
    Lnp22VeCat3RegimeA,
}

/// Two-arm boundary admission return type for [`DeliveryProofFormDescriptor`].
pub type DeliveryProofFormDescriptorAdmissionReturn =
    Result<DeliveryProofFormDescriptor, DeliveryStatementsError>;

/// Two-arm form-resolution return type for [`DeliveryProofFormDescriptor::resolve`].
pub type DeliveryProofFormResolveReturn =
    Result<DeliveryProofFormDescriptor, DeliveryStatementsError>;
