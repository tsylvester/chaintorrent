//! Public width, count, freshness-window, attestation, and `EvmAbiCodec` frame-ceiling constants, closed domain, construction, collaborator, posture, and explicit-presence identifiers, closed bounded form descriptors, and boundary admission/schema return aliases for [`super`].

use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use super::interface_error::CompatibilitySuiteError;
use super::interface_products::CompatibilityStatementView;
#[cfg(any(test, feature = "test-support"))]
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

/// Canonical byte width of a `64`-bit `AES-256-CTR` initialization vector under [`crate::piece_geometry::CounterLayout::SixtyFourIvSixtyFour`] (`8`).
pub const AES_CTR_64_IV_BYTES: usize = 8;
/// Canonical byte width of a `96`-bit `AES-256-CTR` initialization vector under [`crate::piece_geometry::CounterLayout::NinetySixIvThirtyTwo`] (`12`).
pub const AES_CTR_96_IV_BYTES: usize = 12;
/// Canonical big-endian byte width of a `BLS12-381` (`CFRG` / `EIP-2537`) `Fp12` target-group element (`576`).
pub const BLS12_381_FP12_TARGET_GROUP_BYTES: usize = 576;
/// Canonical big-endian byte width of a `BN254` (`EIP-197`) `Fp12` target-group element (`384`).
pub const BN254_FP12_TARGET_GROUP_BYTES: usize = 384;
/// Inclusive maximum count of admitted compatibility statements in a [`super::ReleaseCompatibilitySetProduct`] (`64`).
pub const MAX_RELEASE_ADMITTED_SUITES: usize = 64;
/// Inclusive maximum count of live parameter-set sidecar bindings in a [`super::DeploymentHashCardProduct`] (`32`).
pub const MAX_HASH_CARD_LIVE_PARAMETER_SETS: usize = 32;
/// Inclusive maximum count of transport-independent [`crate::swarm_locators::SwarmLocatorProduct`] entries per swarm object (`8`).
pub const MAX_LOCATORS_PER_SWARM_OBJECT: usize = 8;
/// Inclusive maximum attempt-freshness window (`τ_soft` or `τ_wallet`) in seconds (`86_400`).
pub const MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS: u32 = 86_400_u32;
/// Inclusive minimum byte length of a signed upstream source attestation payload (`1`).
pub const MIN_ATTESTED_STATEMENT_BYTES: usize = 1;
/// Inclusive maximum byte length of a signed upstream source attestation payload (`4_096`).
pub const MAX_ATTESTED_STATEMENT_BYTES: usize = 4_096;
/// Inclusive minimum byte length of a signed upstream source attestation signature (`64`).
pub const MIN_UPSTREAM_SIGNATURE_BYTES: usize = 64;
/// Exact `FIPS 204` `ML-DSA-65` signature byte length (`3_309`).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3_309;
/// Inclusive maximum byte length of a signed upstream source attestation signature (`4_731`, `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512`).
pub const MAX_UPSTREAM_SIGNATURE_BYTES: usize = 4_731;

/// Exact canonical `32`-byte-word `EvmAbiCodec` frame length for [`CompatibilityStatementFormDescriptor::PurePostQuantumLattice`] (`544`).
pub const PURE_PQ_COMPATIBILITY_STATEMENT_ABI_BYTES: usize = 544;
/// Exact `1`-byte-version-prefixed product byte length for [`CompatibilityStatementFormDescriptor::PurePostQuantumLattice`] (`545`).
pub const PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES: usize = 545;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame length for [`CompatibilityStatementFormDescriptor::HybridDualCombiner`] and [`CompatibilityStatementFormDescriptor::ClassicalPairingLaunch`] (`608`).
pub const PAIRING_COMPATIBILITY_STATEMENT_ABI_BYTES: usize = 608;
/// Exact `1`-byte-version-prefixed product byte length for [`CompatibilityStatementFormDescriptor::HybridDualCombiner`] and [`CompatibilityStatementFormDescriptor::ClassicalPairingLaunch`] (`609`).
pub const PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES: usize = 609;
/// Minimum canonical `32`-byte-word `EvmAbiCodec` byte length of a `2`-field release statement entry sub-frame (`672`).
pub const MIN_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES: usize = 672;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` byte length of a `2`-field release statement entry sub-frame (`736`).
pub const MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES: usize = 736;
/// Minimum canonical `32`-byte-word `EvmAbiCodec` byte length of a packed release statements bundle (`736`).
pub const MIN_RELEASE_STATEMENTS_BUNDLE_BYTES: usize = 736;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` byte length of a packed release statements bundle (`51_200`).
pub const MAX_RELEASE_STATEMENTS_BUNDLE_BYTES: usize = 51_200;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for [`super::ReleaseCompatibilitySetProduct`] (`51_392`).
pub const MAX_RELEASE_COMPATIBILITY_SET_ABI_BYTES: usize = 51_392;
/// Maximum `1`-byte-version-prefixed product ceiling for [`super::ReleaseCompatibilitySetProduct`] (`51_393`).
pub const MAX_RELEASE_COMPATIBILITY_SET_ENCODED_BYTES: usize = 51_393;

/// Minimum `1`-byte-versioned `EvmAbiCodec` byte length of a hash-card content-terms sub-frame (`353`, `1`-byte `DeploymentIdentityEncodingVersion::V1` tag plus `352`-byte minimal `ContentTermsProduct` frame).
pub const MIN_CONTENT_TERMS_SUBFRAME_ENCODED_BYTES: usize = 353;
/// Minimum canonical `32`-byte-word `EvmAbiCodec` byte length of a hash-card swarm-locator sub-frame (`192`).
pub const MIN_LOCATOR_SUBFRAME_ENCODED_BYTES: usize = 192;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` byte length of a hash-card swarm-locator sub-frame (`4_480`).
pub const MAX_LOCATOR_SUBFRAME_ENCODED_BYTES: usize = 4_480;
/// Minimum canonical `32`-byte-word `EvmAbiCodec` byte length of a packed swarm-locator set bundle (`256`).
pub const MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES: usize = 256;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` byte length of a packed swarm-locator set bundle (`36_352`).
pub const MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES: usize = 36_352;
/// Minimum canonical `32`-byte-word `EvmAbiCodec` byte length of a per-live-set sidecar binding sub-frame (`384`).
pub const MIN_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES: usize = 384;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` byte length of a per-live-set sidecar binding sub-frame (`36_608`).
pub const MAX_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES: usize = 36_608;
/// Minimum canonical `32`-byte-word `EvmAbiCodec` byte length of a packed live-sidecar set bundle (`448`).
pub const MIN_SIDECAR_SET_BUNDLE_ENCODED_BYTES: usize = 448;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` byte length of a packed live-sidecar set bundle (`1_173_504`).
pub const MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES: usize = 1_173_504;
/// Minimum canonical `32`-byte-word `EvmAbiCodec` byte length of an upstream attestation sub-frame (`32`).
pub const MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES: usize = 32;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` byte length of an upstream attestation sub-frame (`9_120`).
pub const MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES: usize = 9_120;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for [`super::DeploymentHashCardProduct`] (`1_245_184`).
pub const MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES: usize = 1_245_184;
/// Maximum `1`-byte-version-prefixed product ceiling for [`super::DeploymentHashCardProduct`] (`1_245_185`).
pub const MAX_DEPLOYMENT_HASH_CARD_ENCODED_BYTES: usize = 1_245_185;

pub(super) const MIN_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES: usize = 32;
pub(super) const MAX_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES: usize = 1_236_992;
pub(super) const MIN_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES: usize = 512;
pub(super) const MAX_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES: usize = 1_210_048;

pub(super) type InternalAdmissionReturn<T> = Result<T, CompatibilitySuiteError>;
pub(super) type InternalUnitReturn = Result<(), CompatibilitySuiteError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, CompatibilitySuiteError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, CompatibilitySuiteError>;
pub(super) type InternalStatementViewReturn =
    Result<CompatibilityStatementView, CompatibilitySuiteError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type RawBytesStrategy = BoxedStrategy<Vec<u8>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Bytes64Strategy = BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type ChainFormsStrategy = BoxedStrategy<SuiteChainFormsIdentifier>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type CanonicalCodecStrategy = BoxedStrategy<SuiteCanonicalCodecIdentifier>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LayoutAndIvSample {
    pub(super) counter_layout: crate::piece_geometry::CounterLayout,
    pub(super) initialization_vector: super::interface_products::PayloadCipherIv,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type LayoutAndIvStrategy = BoxedStrategy<LayoutAndIvSample>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type PieceGeometryProductStrategy =
    BoxedStrategy<crate::piece_geometry::PieceGeometryProduct>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type UpstreamAttestationStrategy =
    BoxedStrategy<super::interface_products::HashCardUpstreamAttestationView>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type AdvisoryBacklinkStrategy =
    BoxedStrategy<super::interface_products::HashCardAdvisoryBacklinkView>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type MerkleRootStrategy = BoxedStrategy<crate::merkle_commitment::MerkleRoot>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type PlaintextCommitmentStrategy =
    BoxedStrategy<crate::merkle_commitment::PlaintextRootCommitment>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type SwarmLocatorVecStrategy =
    BoxedStrategy<Vec<crate::swarm_locators::SwarmLocatorProduct>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type SidecarBindingVecStrategy =
    BoxedStrategy<Vec<super::interface_products::HashCardSidecarBindingView>>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals (`1_u8..=18_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatibilitySuiteDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Additive private canonical encoding-version identifier set (`"encoding_version"`, wire code `2`).
    EncodingVersion,
    /// KEM construction identifier set (`"kem_construction"`, wire code `3`).
    KemConstruction,
    /// Envelope construction identifier set (`"envelope_construction"`, wire code `4`).
    EnvelopeConstruction,
    /// Proof construction identifier set (`"proof_construction"`, wire code `5`).
    ProofConstruction,
    /// Payload cipher identifier set (`"payload_cipher"`, wire code `6`).
    PayloadCipher,
    /// Suite KDF identifier set (`"suite_kdf"`, wire code `7`).
    SuiteKdf,
    /// Canonical wire-codec identifier set (`"canonical_codec"`, wire code `8`).
    CanonicalCodec,
    /// Chain-forms profile identifier set (`"chain_forms"`, wire code `9`).
    ChainForms,
    /// Hash-to-scalar collaborator identifier set (`"hash_to_scalar"`, wire code `10`).
    HashToScalar,
    /// Target-group `Fp12` encoding identifier set (`"target_group_encoding"`, wire code `11`).
    TargetGroupEncoding,
    /// Deployment authority posture identifier set (`"authority_posture"`, wire code `12`).
    AuthorityPosture,
    /// Upstream attestation presence identifier set (`"upstream_attestation_presence"`, wire code `13`).
    UpstreamAttestationPresence,
    /// Advisory backlink presence identifier set (`"advisory_backlink_presence"`, wire code `14`).
    AdvisoryBacklinkPresence,
    /// Compatibility-statement form-descriptor set (`"compatibility_statement_form"`, wire code `15`).
    CompatibilityStatementForm,
    /// Release compatibility-set form-descriptor set (`"release_compatibility_set_form"`, wire code `16`).
    ReleaseCompatibilitySetForm,
    /// Deployment hash-card form-descriptor set (`"deployment_hash_card_form"`, wire code `17`).
    DeploymentHashCardForm,
    /// Geometry extent wire-width identifier set (`"extent_wire_width"`, wire code `18`).
    ExtentWireWidth,
}

/// Two-arm boundary admission return type for [`CompatibilitySuiteDomain`].
pub type CompatibilitySuiteDomainAdmissionReturn =
    Result<CompatibilitySuiteDomain, CompatibilitySuiteError>;

/// Closed additive private canonical encoding-version identifier prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatibilitySuiteEncodingVersion {
    /// Initial `1`-byte versioned `32`-byte-word `EvmAbiCodec` encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`CompatibilitySuiteEncodingVersion`].
pub type CompatibilitySuiteEncodingVersionAdmissionReturn =
    Result<CompatibilitySuiteEncodingVersion, CompatibilitySuiteError>;

/// Closed credential-KEM construction family identifier (`IC-05@v2`, `CR-06@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, CR-06@v2, BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-SUITE-CONSTRUCTION-COMPATIBILITY-ADMITTED@v2, BRANCH-SUITE-CONSTRUCTION-COMPATIBILITY-REFUSED@v2
/// // Contract: SuiteKemConstructionIdentifier maps C12Mp, Bb1DepthOne, and AlternativeDDualC12MpBb1 to distinct spellings and admits only algebra-aligned CredentialForm variants across NIST Category 5 and Category 3.
/// // Arrange: SuiteKemConstructionIdentifier::C12Mp, CredentialForm::C12MpCat5Asset, CredentialForm::C12MpCat3Asset, and CredentialForm::BonehBoyenBls12_381Asset.
/// // Act: inspect spelling, round-trip try_from_name, and evaluate admits_credential_form on all three credential forms.
/// // Assert: spelling is "c12_mp", admission returns Ok(C12Mp), C12MpCat5Asset and C12MpCat3Asset are admitted, and BonehBoyenBls12_381Asset is refused.
/// use protocol_products::compatibility_suite::{
///     CompatibilitySuiteError, SuiteKemConstructionIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
///
/// // Arrange
/// let kem = SuiteKemConstructionIdentifier::C12Mp;
///
/// // Act
/// let admitted = SuiteKemConstructionIdentifier::try_from_name(kem.name())?;
/// let admits_cat5 = kem.admits_credential_form(CredentialForm::C12MpCat5Asset);
/// let admits_cat3 = kem.admits_credential_form(CredentialForm::C12MpCat3Asset);
/// let admits_pairing = kem.admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset);
///
/// // Assert
/// assert_eq!(kem.name(), "c12_mp");
/// assert_eq!(admitted, SuiteKemConstructionIdentifier::C12Mp);
/// assert!(admits_cat5);
/// assert!(admits_cat3);
/// assert!(!admits_pairing);
/// # Ok::<(), CompatibilitySuiteError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteKemConstructionIdentifier {
    /// Post-quantum `C12-MP` (`[MP12]` `Module-LWE`) credential-KEM construction (`"c12_mp"`, wire code `1`).
    C12Mp,
    /// Depth-one `BonehBoyen` bilinear pairing credential-KEM construction (`"bb1_depth_one"`, wire code `2`).
    Bb1DepthOne,
    /// `Alternative D` dual (`C12-MP` + `BLS12-381` `BonehBoyen`) credential-KEM combiner (`"dual_c12_bls12_381"`, wire code `3`).
    AlternativeDDualC12MpBb1,
}

/// Two-arm boundary admission return type for [`SuiteKemConstructionIdentifier`].
pub type SuiteKemConstructionIdentifierAdmissionReturn =
    Result<SuiteKemConstructionIdentifier, CompatibilitySuiteError>;

/// Closed recipient credential-envelope construction identifier (`IC-05`, `CR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteEnvelopeConstructionIdentifier {
    /// Post-quantum `Module-LWE` `E81` stream credential-envelope construction (`"mlwe_envelope"`, wire code `1`).
    MlweEnvelope,
    /// Classical bilinear pairing `ElGamal` credential-envelope construction (`"pairing_elgamal"`, wire code `2`).
    PairingElGamal,
    /// `Alternative D` dual (`Module-LWE` + `BLS12-381` `ElGamal`) credential-envelope combiner (`"dual_mlwe_elgamal_bls12_381"`, wire code `3`).
    AlternativeDDualMlweElGamal,
}

/// Two-arm boundary admission return type for [`SuiteEnvelopeConstructionIdentifier`].
pub type SuiteEnvelopeConstructionIdentifierAdmissionReturn =
    Result<SuiteEnvelopeConstructionIdentifier, CompatibilitySuiteError>;

/// Closed verifiable-delivery proof construction identifier (`IC-05`, `CR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteProofConstructionIdentifier {
    /// Unchained `LNP22` `ABDLOP` lattice verifiable-encryption proof construction (`"lnp22_ve"`, wire code `1`).
    Lnp22Ve,
    /// Chained Fiat–Shamir Schnorr pairing proof construction (`"schnorr_fs"`, wire code `2`).
    SchnorrFs,
    /// `Alternative D` conjunctive (`LNP22` + `BLS12-381` Schnorr) hybrid proof construction (`"dual_lnp22_schnorr_bls12_381"`, wire code `3`).
    AlternativeDDualLnp22Schnorr,
}

/// Two-arm boundary admission return type for [`SuiteProofConstructionIdentifier`].
pub type SuiteProofConstructionIdentifierAdmissionReturn =
    Result<SuiteProofConstructionIdentifier, CompatibilitySuiteError>;

/// Closed deployment payload stream-cipher identifier (`CR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuitePayloadCipherIdentifier {
    /// `AES-256-CTR` block-counter stream cipher (`"aes_256_ctr"`, wire code `1`).
    Aes256Ctr,
}

/// Two-arm boundary admission return type for [`SuitePayloadCipherIdentifier`].
pub type SuitePayloadCipherIdentifierAdmissionReturn =
    Result<SuitePayloadCipherIdentifier, CompatibilitySuiteError>;

/// Closed suite key-derivation function identifier enforcing Option H1 post-quantum capability bounds (`IC-05`, `CR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteKdfIdentifier {
    /// `NIST SP 800-185` `KMAC256` (`"kmac256"`, wire code `1`, Option H1 post-quantum capable).
    Kmac256,
    /// `BLAKE3` keyed derivation (`"blake3_keyed"`, wire code `2`, classical pairing suites only).
    Blake3Keyed,
}

/// Two-arm boundary admission return type for [`SuiteKdfIdentifier`].
pub type SuiteKdfIdentifierAdmissionReturn = Result<SuiteKdfIdentifier, CompatibilitySuiteError>;

/// Closed canonical framing codec identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteCanonicalCodecIdentifier {
    /// Self-tagged byte framing ([`canonical_codec::field_frame::FieldFrameCodec`], `"field_frame"`, wire code `1`).
    FieldFrame,
    /// `32`-byte-word canonical EVM ABI framing ([`canonical_codec::evm_abi::EvmAbiCodec`], `"evm_abi"`, wire code `2`).
    EvmAbi,
}

/// Two-arm boundary admission return type for [`SuiteCanonicalCodecIdentifier`].
pub type SuiteCanonicalCodecIdentifierAdmissionReturn =
    Result<SuiteCanonicalCodecIdentifier, CompatibilitySuiteError>;

/// Closed piece-geometry extent wire-width identifier (`CR-06@v2`, `XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteExtentWireWidthIdentifier {
    /// `64`-bit unsigned extent slot (`"uint64"`, wire code `1`).
    SixtyFour,
    /// `256`-bit big-endian unsigned extent slot (`"uint256"`, wire code `2`).
    TwoFiftySix,
}

/// Two-arm boundary admission return type for [`SuiteExtentWireWidthIdentifier`].
pub type SuiteExtentWireWidthIdentifierAdmissionReturn =
    Result<SuiteExtentWireWidthIdentifier, CompatibilitySuiteError>;

/// Closed settlement chain-forms profile identifier (`IC-05@v2`, `IC-09@v2`, `XA-01@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, IC-09@v2, XA-01@v2, BRANCH-SUITE-CODEC-CHAIN-AND-TARGET-GROUP-PROJECTIONS@v2, BRANCH-SUITE-CONSTRUCTION-COMPATIBILITY-REFUSED@v2
/// // Contract: SuiteChainFormsIdentifier projects EVM (20B/32B) and ChainPq (64B/64B) identity forms and refuses purely classical suites on ChainPq.
/// // Arrange: SuiteChainFormsIdentifier::Evm and SuiteChainFormsIdentifier::ChainPq alongside AlgebraicCapabilityChoice::Bls12_381 and ModuleLweCat5.
/// // Act: query spellings, principal_form, entitlement_form, and admits_capability_choice.
/// // Assert: Evm maps to ("evm", EvmBytes20, EvmUint256) and ChainPq maps to ("pq", ProtocolBytes64, ProtocolBytes64) refusing Bls12_381 while admitting ModuleLweCat5.
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::AlgebraicCapabilityChoice;
/// use protocol_products::deployment_identity::{
///     EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
/// };
///
/// // Arrange
/// let evm = SuiteChainFormsIdentifier::Evm;
/// let pq = SuiteChainFormsIdentifier::ChainPq;
///
/// // Act
/// let pq_admits_classical = pq.admits_capability_choice(AlgebraicCapabilityChoice::Bls12_381);
/// let pq_admits_lattice = pq.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5);
///
/// // Assert
/// assert_eq!(evm.name(), "evm");
/// assert_eq!(evm.principal_form(), PrincipalIdFormDescriptor::EvmBytes20);
/// assert_eq!(evm.entitlement_form(), EntitlementIdFormDescriptor::EvmUint256);
/// assert_eq!(pq.name(), "pq");
/// assert_eq!(pq.principal_form(), PrincipalIdFormDescriptor::ProtocolBytes64);
/// assert_eq!(pq.entitlement_form(), EntitlementIdFormDescriptor::ProtocolBytes64);
/// assert!(!pq_admits_classical);
/// assert!(pq_admits_lattice);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteChainFormsIdentifier {
    /// EVM `bytes20` principal and `uint256` entitlement chain-forms profile (`"evm"`, wire code `1`).
    Evm,
    /// Post-quantum `bytes64` principal and `bytes64` entitlement chain-forms profile (`"pq"`, wire code `2`).
    ChainPq,
}

/// Two-arm boundary admission return type for [`SuiteChainFormsIdentifier`].
pub type SuiteChainFormsIdentifierAdmissionReturn =
    Result<SuiteChainFormsIdentifier, CompatibilitySuiteError>;

/// Subset-only pairing hash-to-scalar collaborator identifier (`IC-05@v2`, `CR-06@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteHashToScalarIdentifier {
    /// `Keccak-256` hash-to-scalar reduction confined to classical `Bls12_381` and `Bn254` launch suites (`"keccak256"`, wire code `1`).
    Keccak256,
    /// Option H1 post-quantum capable `cSHAKE256-512` wide scalar reduction required on `Alternative D` `HybridDualCombiner` suites (`"cshake256_wide"`, wire code `2`).
    CShake256Wide,
}

/// Two-arm boundary admission return type for [`SuiteHashToScalarIdentifier`].
pub type SuiteHashToScalarIdentifierAdmissionReturn =
    Result<SuiteHashToScalarIdentifier, CompatibilitySuiteError>;

/// Subset-only pairing `Fp12` target-group element encoding collaborator identifier (`IC-05@v2`, `CR-06@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteTargetGroupEncodingIdentifier {
    /// `BLS12-381` `CFRG` / `EIP-2537` big-endian `576`-byte `Fp12` encoding (`"bls12_381_cfrg_eip2537_fp12_be"`, wire code `1`).
    Bls12_381CfrgEip2537,
    /// `BN254` `EIP-197` big-endian `384`-byte `Fp12` encoding (`"bn254_eip197_fp12_be"`, wire code `2`).
    Bn254Eip197,
}

/// Two-arm boundary admission return type for [`SuiteTargetGroupEncodingIdentifier`].
pub type SuiteTargetGroupEncodingIdentifierAdmissionReturn =
    Result<SuiteTargetGroupEncodingIdentifier, CompatibilitySuiteError>;

/// Closed deployment authority posture identifier (`CR-06`, `LI-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentAuthorityPosture {
    /// Zero-price public `AssetScope` First Finder escrow posture (`"first_finder_escrow"`, wire code `1`).
    FirstFinderEscrow,
    /// Explicit rights-holder or project-package publisher posture (`"explicit_publisher"`, wire code `2`).
    ExplicitPublisher,
}

/// Two-arm boundary admission return type for [`DeploymentAuthorityPosture`].
pub type DeploymentAuthorityPostureAdmissionReturn =
    Result<DeploymentAuthorityPosture, CompatibilitySuiteError>;

/// Closed upstream source-attestation presence tag (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpstreamAttestationPresence {
    /// Explicit recorded absence of an upstream source statement (`"recorded_absence"`, wire code `1`).
    RecordedAbsence,
    /// Signed upstream source-attestation statement present (`"signed_source_statement"`, wire code `2`).
    SignedSourceStatement,
}

/// Two-arm boundary admission return type for [`UpstreamAttestationPresence`].
pub type UpstreamAttestationPresenceAdmissionReturn =
    Result<UpstreamAttestationPresence, CompatibilitySuiteError>;

/// Closed advisory metadata-backlink presence tag (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdvisoryBacklinkPresence {
    /// Unanchored advisory backlink (`[0_u8; 64]` wire root, `"unanchored"`, wire code `1`).
    Unanchored,
    /// Non-zero `64`-byte anchored advisory backlink root (`"anchored"`, wire code `2`).
    Anchored,
}

/// Two-arm boundary admission return type for [`AdvisoryBacklinkPresence`].
pub type AdvisoryBacklinkPresenceAdmissionReturn =
    Result<AdvisoryBacklinkPresence, CompatibilitySuiteError>;

/// Two-arm return type for `<*FormDescriptor>::schema`.
pub type CompatibilitySuiteSchemaReturn = Result<FieldFrameSchema, CompatibilitySuiteError>;

/// Closed bounded form descriptor for [`super::CompatibilityStatementProduct`] (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatibilityStatementFormDescriptor {
    /// Pure post-quantum `Module-LWE` `16`-field (`544` B) statement form (`"compatibility_statement_pure_pq_lattice"`, wire code `1`).
    PurePostQuantumLattice,
    /// `Alternative D` dual (`Module-LWE` + `BLS12-381`) `18`-field (`608` B) statement form (`"compatibility_statement_hybrid_dual_combiner"`, wire code `2`).
    HybridDualCombiner,
    /// Classical pairing (`BLS12-381` or `BN254`) `18`-field (`608` B) launch statement form (`"compatibility_statement_classical_pairing_launch"`, wire code `3`).
    ClassicalPairingLaunch,
}

/// Two-arm boundary admission return type for [`CompatibilityStatementFormDescriptor`].
pub type CompatibilityStatementFormDescriptorAdmissionReturn =
    Result<CompatibilityStatementFormDescriptor, CompatibilitySuiteError>;

/// Closed bounded form descriptor for [`super::ReleaseCompatibilitySetProduct`] (`IC-09@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReleaseCompatibilitySetFormDescriptor {
    /// Dual-stage release requiring both classical `Evm` and post-quantum `ChainPq` stage coverage (`"release_compatibility_set_dual_stage"`, wire code `1`).
    DualStage,
    /// Post-quantum cutover release admitting solely lattice/hybrid suites (`"release_compatibility_set_pq_only"`, wire code `2`).
    PostQuantumOnly,
}

/// Two-arm boundary admission return type for [`ReleaseCompatibilitySetFormDescriptor`].
pub type ReleaseCompatibilitySetFormDescriptorAdmissionReturn =
    Result<ReleaseCompatibilitySetFormDescriptor, CompatibilitySuiteError>;

/// Closed bounded form descriptor for [`super::DeploymentHashCardProduct`] (`CR-06@v2`, `LI-01@v2`, `XA-01@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06@v2, LI-01@v2, XA-01@v2, BRANCH-HASH-CARD-FORM-RESOLVE-ADMITTED@v2, BRANCH-HASH-CARD-FORM-RESOLVE-REFUSED@v2, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// // Contract: DeploymentHashCardFormDescriptor::resolve selects the unique hash-card form for valid posture/disclosure/terms triples, refuses confidential or ProjectPackage First Finder escrow, and builds a 24-field EvmAbiCodec schema.
/// // Arrange: (FirstFinderEscrow, Public, RightsHolder), (FirstFinderEscrow, Keyed, RightsHolder), and (FirstFinderEscrow, Public, ProjectPackage).
/// // Act: call DeploymentHashCardFormDescriptor::resolve on all three triples and build schema() on FirstFinderEscrowPublic.
/// // Assert: valid triple resolves to FirstFinderEscrowPublic with a 24-field 1,245,184B-ceiling ABI schema, Keyed fails with DisclosureModeDisallowedForHashCardForm, and ProjectPackage fails with ContentTermsFormDisallowedForHashCardForm.
/// use protocol_products::compatibility_suite::{
///     CompatibilitySuiteError, DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
///     MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES,
/// };
/// use protocol_products::deployment_identity::ContentTermsFormDescriptor;
/// use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
///
/// // Arrange
/// let posture = DeploymentAuthorityPosture::FirstFinderEscrow;
///
/// // Act
/// let resolved = DeploymentHashCardFormDescriptor::resolve(
///     posture,
///     PlaintextRootDisclosureMode::Public,
///     ContentTermsFormDescriptor::RightsHolder,
/// )?;
/// let schema = resolved.schema()?;
/// let key_refused = DeploymentHashCardFormDescriptor::resolve(
///     posture,
///     PlaintextRootDisclosureMode::Keyed,
///     ContentTermsFormDescriptor::RightsHolder,
/// );
/// let terms_refused = DeploymentHashCardFormDescriptor::resolve(
///     posture,
///     PlaintextRootDisclosureMode::Public,
///     ContentTermsFormDescriptor::ProjectPackage,
/// );
///
/// // Assert
/// assert_eq!(resolved, DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic);
/// assert_eq!(schema.field_count(), 24);
/// assert_eq!(schema.max_encoded_bytes(), MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES);
/// assert_eq!(
///     key_refused,
///     Err(CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm {
///         form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///         actual_mode: PlaintextRootDisclosureMode::Keyed,
///     })
/// );
/// assert_eq!(
///     terms_refused,
///     Err(CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm {
///         hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///         content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
///     })
/// );
/// # Ok::<(), CompatibilitySuiteError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentHashCardFormDescriptor {
    /// Zero-price public `IdentityScope::Asset` `ContentTermsFormDescriptor::RightsHolder` First Finder escrow hash-card form (`"deployment_hash_card_first_finder_escrow_public"`, wire code `1`).
    FirstFinderEscrowPublic,
    /// Explicit publisher public `ContentTermsFormDescriptor::RightsHolder` hash-card form (`"deployment_hash_card_explicit_publisher_public_rights_holder"`, wire code `2`).
    ExplicitPublisherPublicRightsHolder,
    /// Explicit publisher public `ContentTermsFormDescriptor::ProjectPackage` hash-card form (`"deployment_hash_card_explicit_publisher_public_project_package"`, wire code `3`).
    ExplicitPublisherPublicProjectPackage,
    /// Explicit publisher confidential (`Keyed` or `Absent`) post-quantum `ChainPq` lattice hash-card form (`"deployment_hash_card_explicit_publisher_confidential"`, wire code `4`).
    ExplicitPublisherConfidential,
}

/// Two-arm boundary admission return type for [`DeploymentHashCardFormDescriptor`].
pub type DeploymentHashCardFormDescriptorAdmissionReturn =
    Result<DeploymentHashCardFormDescriptor, CompatibilitySuiteError>;

/// Two-arm form-resolution return type for [`DeploymentHashCardFormDescriptor::resolve`].
pub type DeploymentHashCardFormResolveReturn =
    Result<DeploymentHashCardFormDescriptor, CompatibilitySuiteError>;
