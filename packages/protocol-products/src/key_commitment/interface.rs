//! Public domain-separation, key/signature width, code-point, JCS-bound, and frame-ceiling constants, closed domain/scheme/replay/DID/TLS identifiers, closed bounded form descriptors, and admission/schema return aliases for [`super`].

use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use super::interface_error::KeyCommitmentError;
#[cfg(any(test, feature = "test-support"))]
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

/// Domain-separation prefix (`b"CT-KEY-COMMIT-V1"`) framed ahead of `u16be(scheme_id) || u32be(|pk|) || pk` in [`SignatureSchemeId::frame_commitment_preimage`] (`S42@v2`).
pub const KEY_COMMITMENT_DOMAIN_TAG: &[u8] = b"CT-KEY-COMMIT-V1";

/// Big-endian `u16` [`SignatureSchemeId`] wire-code byte width in [`SignatureSchemeId::frame_commitment_preimage`] (`2`, `S42@v2`).
pub const KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES: usize = 2;

/// Big-endian `u32` public-key byte-length prefix width in [`SignatureSchemeId::frame_commitment_preimage`] (`4`, `S42@v2`).
pub const KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES: usize = 4;

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to [`boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest`].
pub const KEY_COMMITMENT_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.key-commitment.digest.v1";

/// Exact `FIPS 204` `ML-DSA-87` public-key byte length (`2_592`).
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2_592;

/// Exact `FIPS 204` `ML-DSA-87` signature byte length (`4_627`).
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;

/// Exact `FIPS 204` `ML-DSA-65` public-key byte length (`1_952`).
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1_952;

/// Exact `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite public-key byte length (`2_689`).
pub const COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES: usize = 2_689;

/// Exact `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite public-key byte length (`2_049`).
pub const COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES: usize = 2_049;

/// Exact `RFC 8032` `Ed25519` public-key byte length (`32`).
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;

/// Exact `SEC1` compressed `secp256k1` public-key byte length (`33`).
pub const SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES: usize = 33;

/// Exact raw `X || Y` coordinate `secp256k1` public-key byte length (`64`).
pub const SECP256K1_RAW_PUBLIC_KEY_BYTES: usize = 64;

/// Exact `SEC1` uncompressed `secp256k1` public-key byte length (`65`).
pub const SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;

/// Exact `SEC1` compressed `ECDSA-P256` public-key byte length (`33`).
pub const ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES: usize = 33;

/// Exact `SEC1` uncompressed `ECDSA-P256` public-key byte length (`65`).
pub const ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;

/// Exact `SEC1` compressed `ECDSA-P384` public-key byte length (`49`).
pub const ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES: usize = 49;

/// Exact `SEC1` uncompressed `ECDSA-P384` public-key byte length (`97`).
pub const ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 97;

/// Exact `RFC 9964` `SHA-512` `AKP` JWK thumbprint byte length (`64`).
pub const RFC9964_AKP_THUMBPRINT_BYTES: usize = 64;

/// Multicodec public-key varint code point for `ML-DSA-87` (`0x1212`).
pub const MULTICODEC_MLDSA87_PUB_CODE: u16 = 0x1212_u16;

/// Multicodec public-key varint code point for `ML-DSA-65` (`0x1211`).
pub const MULTICODEC_MLDSA65_PUB_CODE: u16 = 0x1211_u16;

/// Multicodec public-key varint code point for `ML-KEM-1024` (`0x120D`).
pub const MULTICODEC_MLKEM1024_PUB_CODE: u16 = 0x120D_u16;

/// Inclusive minimum UTF-8 byte length of a canonical RFC 8785 JCS DID document (`2`).
pub const MIN_DID_DOCUMENT_JCS_BYTES: usize = 2;

/// Inclusive maximum UTF-8 byte length of a canonical RFC 8785 JCS DID document (`24_576`).
pub const MAX_DID_DOCUMENT_JCS_BYTES: usize = 24_576;

/// `IANA` / `RFC 10024` TLS 1.3 hybrid key-exchange `NamedGroup` code point for `SecP384r1MLKEM1024` (`0x11ED`).
pub const TLS_GROUP_SECP384R1_MLKEM1024_CODE: u16 = 0x11ED_u16;

/// `IANA` / `RFC 10024` TLS 1.3 hybrid key-exchange `NamedGroup` code point for `X25519MLKEM768` (`0x11EC`).
pub const TLS_GROUP_X25519_MLKEM768_CODE: u16 = 0x11EC_u16;

/// `IANA` TLS 1.3 `CipherSuite` code point for `TLS_AES_256_GCM_SHA384` (`0x1302`).
pub const TLS_CIPHER_SUITE_AES_256_GCM_SHA384_CODE: u16 = 0x1302_u16;

/// Canonical `32`-byte-word EVM ABI frame byte length of a [`super::HandshakeKeyCommitment`] (`96`).
pub const HANDSHAKE_KEY_COMMITMENT_ABI_BYTES: usize = 96;

/// Versioned encoded byte length of a [`super::HandshakeKeyCommitment`] (`97`, `1 + 96`).
pub const HANDSHAKE_KEY_COMMITMENT_ENCODED_BYTES: usize = 97;

/// Canonical `32`-byte-word EVM ABI frame byte length of an initial [`super::PqKeyCommitment`] (`96`).
pub const PQ_KEY_COMMITMENT_INITIAL_ABI_BYTES: usize = 96;

/// Versioned encoded byte length of an initial [`super::PqKeyCommitment`] (`97`, `1 + 96`).
pub const PQ_KEY_COMMITMENT_INITIAL_ENCODED_BYTES: usize = 97;

/// Canonical `32`-byte-word EVM ABI frame byte length of a rotation-guarded [`super::PqKeyCommitment`] (`7_552`).
pub const PQ_KEY_COMMITMENT_ROTATED_ABI_BYTES: usize = 7_552;

/// Versioned encoded byte length of a rotation-guarded [`super::PqKeyCommitment`] (`7_553`, `1 + 7_552`).
pub const PQ_KEY_COMMITMENT_ROTATED_ENCODED_BYTES: usize = 7_553;

/// Canonical `32`-byte-word EVM ABI frame byte length of an on-chain digest-only [`super::DidDocumentAnchor`] (`64`).
pub const ON_CHAIN_DID_DOCUMENT_ANCHOR_ABI_BYTES: usize = 64;

/// Versioned encoded byte length of an on-chain digest-only [`super::DidDocumentAnchor`] (`65`, `1 + 64`).
pub const ON_CHAIN_DID_DOCUMENT_ANCHOR_ENCODED_BYTES: usize = 65;

/// Maximum canonical `32`-byte-word EVM ABI frame byte length of a `W3C CID v1.0` / `RFC 9964` `AKP` [`super::DidDocumentAnchor`] (`24_864`).
pub const MAX_AKP_DID_DOCUMENT_ANCHOR_ABI_BYTES: usize = 24_864;

/// Maximum versioned encoded byte length of a `W3C CID v1.0` / `RFC 9964` `AKP` [`super::DidDocumentAnchor`] (`24_865`, `1 + 24_864`).
pub const MAX_AKP_DID_DOCUMENT_ANCHOR_ENCODED_BYTES: usize = 24_865;

/// Maximum canonical `32`-byte-word EVM ABI frame byte length of a `W3C CID v1.0` `Multikey` [`super::DidDocumentAnchor`] (`24_832`).
pub const MAX_MULTIKEY_DID_DOCUMENT_ANCHOR_ABI_BYTES: usize = 24_832;

/// Maximum versioned encoded byte length of a `W3C CID v1.0` `Multikey` [`super::DidDocumentAnchor`] (`24_833`, `1 + 24_832`).
pub const MAX_MULTIKEY_DID_DOCUMENT_ANCHOR_ENCODED_BYTES: usize = 24_833;

/// Canonical `32`-byte-word EVM ABI frame byte length of a pinned pure `ML-DSA-87` [`super::TlsProfileDescriptor`] (`384`).
pub const PINNED_TLS_PROFILE_ABI_BYTES: usize = 384;

/// Versioned encoded byte length of a pinned pure `ML-DSA-87` [`super::TlsProfileDescriptor`] (`385`, `1 + 384`).
pub const PINNED_TLS_PROFILE_ENCODED_BYTES: usize = 385;

/// Canonical `32`-byte-word EVM ABI frame byte length of a WebPKI browser-endpoint [`super::TlsProfileDescriptor`] (`288`).
pub const WEBPKI_TLS_PROFILE_ABI_BYTES: usize = 288;

/// Versioned encoded byte length of a WebPKI browser-endpoint [`super::TlsProfileDescriptor`] (`289`, `1 + 288`).
pub const WEBPKI_TLS_PROFILE_ENCODED_BYTES: usize = 289;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PreimageDimensions {
    pub(super) pk_len_u32: u32,
    pub(super) capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, KeyCommitmentError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, KeyCommitmentError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, KeyCommitmentError>;
pub(super) type InternalUnitReturn = Result<(), KeyCommitmentError>;
pub(super) type InternalPreimageDimensionsReturn = Result<PreimageDimensions, KeyCommitmentError>;
pub(super) type InternalTranscriptDimensionsReturn =
    Result<TranscriptDimensions, KeyCommitmentError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type RawEncodingStrategy = BoxedStrategy<Vec<u8>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Bytes64Strategy = BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type StringStrategy = BoxedStrategy<String>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCommitmentDomain {
    /// Domain of [`KeyCommitmentDomain`] itself (`1`).
    Domain,
    /// Domain of [`KeyCommitmentEncodingVersion`] (`2`).
    EncodingVersion,
    /// Domain of [`SignatureSchemeId`] (`3`).
    SignatureScheme,
    /// Domain of [`ReplayKeyingModeIdentifier`] (`4`).
    ReplayKeyingMode,
    /// Domain of [`DidVerificationMethodEncoding`] (`5`).
    DidVerificationMethodEncoding,
    /// Domain of [`DidKeyAgreementSuiteIdentifier`] (`6`).
    DidKeyAgreementSuite,
    /// Domain of [`TlsKeyExchangeGroupIdentifier`] (`7`).
    TlsKeyExchangeGroup,
    /// Domain of [`TlsCipherSuiteIdentifier`] (`8`).
    TlsCipherSuite,
    /// Domain of [`TlsPeerAuthenticationMode`] (`9`).
    TlsPeerAuthenticationMode,
    /// Domain of [`HandshakeKeyCommitmentFormDescriptor`] (`10`).
    HandshakeKeyCommitmentForm,
    /// Domain of [`PqKeyCommitmentFormDescriptor`] (`11`).
    PqKeyCommitmentForm,
    /// Domain of [`DidDocumentAnchorFormDescriptor`] (`12`).
    DidDocumentAnchorForm,
    /// Domain of [`TlsProfileDescriptorFormDescriptor`] (`13`).
    TlsProfileDescriptorForm,
}

/// Two-arm boundary admission return type for [`KeyCommitmentDomain`].
pub type KeyCommitmentDomainAdmissionReturn = Result<KeyCommitmentDomain, KeyCommitmentError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCommitmentEncodingVersion {
    /// Initial `1`-byte versioned `32`-byte-word `EvmAbiCodec` encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`KeyCommitmentEncodingVersion`].
pub type KeyCommitmentEncodingVersionAdmissionReturn =
    Result<KeyCommitmentEncodingVersion, KeyCommitmentError>;

/// Closed cryptographic signature-scheme identifier (`S42@v2`, `IW-03@v2`, `X33@v2`).
///
/// # Examples
///
/// ```
/// // Covers: S42@v2, X33@v2, BRANCH-PREIMAGE-VALID@v2, BRANCH-SCHEME-PQ-ROTATION-AND-MIGRATION-AUTHORITY
/// // Contract: SignatureSchemeId::MlDsa87 holds exclusive post-quantum rotation authority and frames injective CT-KEY-COMMIT-V1 preimages.
/// // Arrange: SignatureSchemeId::MlDsa87, SignatureSchemeId::Secp256k1, and a 2,592-byte ML-DSA-87 public key.
/// // Act: query has_pq_rotation_and_migration_authority on both schemes and frame the ML-DSA-87 commitment preimage.
/// // Assert: MlDsa87 authority is true, Secp256k1 authority is false, and preimage equals b"CT-KEY-COMMIT-V1" || 0x0001 || u32be(2592) || pk.
/// use protocol_products::key_commitment::{
///     KEY_COMMITMENT_DOMAIN_TAG, KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES,
///     KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES, KeyCommitmentError, ML_DSA_87_PUBLIC_KEY_BYTES,
///     SignatureSchemeId,
/// };
///
/// // Arrange
/// let mldsa87 = SignatureSchemeId::MlDsa87;
/// let secp256k1 = SignatureSchemeId::Secp256k1;
/// let public_key = vec![0x42_u8; ML_DSA_87_PUBLIC_KEY_BYTES];
///
/// // Act
/// let mldsa87_authority = mldsa87.has_pq_rotation_and_migration_authority();
/// let secp256k1_authority = secp256k1.has_pq_rotation_and_migration_authority();
/// let preimage = mldsa87.frame_commitment_preimage(&public_key)?;
///
/// // Assert
/// assert!(mldsa87_authority);
/// assert!(!secp256k1_authority);
/// assert_eq!(
///     preimage.len(),
///     KEY_COMMITMENT_DOMAIN_TAG.len()
///         + KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES
///         + KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES
///         + ML_DSA_87_PUBLIC_KEY_BYTES
/// );
/// assert_eq!(&preimage[..16], KEY_COMMITMENT_DOMAIN_TAG);
/// assert_eq!(&preimage[16..18], &[0x00, 0x01]);
/// assert_eq!(&preimage[18..22], &[0x00, 0x00, 0x0A, 0x20]);
/// assert_eq!(&preimage[22..], public_key.as_slice());
/// # Ok::<(), KeyCommitmentError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureSchemeId {
    /// `FIPS 204` pure `ML-DSA-87` (`"ml_dsa_87"`, `0x0001`).
    MlDsa87,
    /// `FIPS 204` pure `ML-DSA-65` (`"ml_dsa_65"`, `0x0002`).
    MlDsa65,
    /// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite (`"composite_mldsa87_ecdsa_p384_sha512"`, `0x0003`).
    CompositeMlDsa87EcdsaP384Sha512,
    /// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite (`"composite_mldsa65_ecdsa_p384_sha512"`, `0x0004`).
    CompositeMlDsa65EcdsaP384Sha512,
    /// Classical launch-stage `RFC 8032` `Ed25519` (`"ed25519"`, `0x0005`).
    Ed25519,
    /// Classical chain-only `secp256k1` (`"secp256k1"`, `0x0006`).
    Secp256k1,
    /// Classical external-ingest `ECDSA-P256` (`"ecdsa_p256"`, `0x0007`).
    EcdsaP256,
    /// Classical external-ingest `ECDSA-P384` (`"ecdsa_p384"`, `0x0008`).
    EcdsaP384,
}

/// Two-arm boundary admission return type for [`SignatureSchemeId`].
pub type SignatureSchemeIdAdmissionReturn = Result<SignatureSchemeId, KeyCommitmentError>;

/// Two-arm preimage framing return type for [`SignatureSchemeId::frame_commitment_preimage`].
pub type KeyCommitmentPreimageReturn = Result<Vec<u8>, KeyCommitmentError>;

/// Closed explicit signed nonce/counter replay-keying mode identifier (`X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplayKeyingModeIdentifier {
    /// Explicit monotonic signed intent counter (`"intent_counter"`, `1`).
    IntentCounter,
    /// Explicit signed claim-voucher identifier (`"voucher_identifier"`, `2`).
    VoucherIdentifier,
    /// Explicit monotonic signed `pq_key_commitment` rotation counter (`"rotation_counter"`, `3`).
    RotationCounter,
}

/// Two-arm boundary admission return type for [`ReplayKeyingModeIdentifier`].
pub type ReplayKeyingModeIdentifierAdmissionReturn =
    Result<ReplayKeyingModeIdentifier, KeyCommitmentError>;

/// Closed `W3C Controlled Identifiers v1.0` verification-method public-key encoding (`S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DidVerificationMethodEncoding {
    /// `type: "JsonWebKey"` with `RFC 9964` `kty: "AKP"` (`"json_web_key_akp"`, `1`).
    JsonWebKeyAkp,
    /// `type: "Multikey"` with `0x1212` / `0x1211` multicodec prefix (`"multikey"`, `2`).
    Multikey,
}

/// Two-arm boundary admission return type for [`DidVerificationMethodEncoding`].
pub type DidVerificationMethodEncodingAdmissionReturn =
    Result<DidVerificationMethodEncoding, KeyCommitmentError>;

/// Closed `W3C Controlled Identifiers v1.0` `keyAgreement` verification-method suite identifier (`IW-03`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DidKeyAgreementSuiteIdentifier {
    /// Mandatory protocol Module-LWE envelope key-agreement suite (`"chaintorrent_module_lwe_envelope_key_2026"`, `1`).
    ChainTorrentModuleLweEnvelopeKey2026,
    /// Auxiliary `ML-KEM-1024` `Multikey` (`0x120D`) representation (`"multikey_mlkem_1024"`, `2`).
    MultikeyMlKem1024,
}

/// Two-arm boundary admission return type for [`DidKeyAgreementSuiteIdentifier`].
pub type DidKeyAgreementSuiteIdentifierAdmissionReturn =
    Result<DidKeyAgreementSuiteIdentifier, KeyCommitmentError>;

/// Closed `RFC 10024` TLS 1.3 post-quantum hybrid key-exchange group identifier (`XA-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsKeyExchangeGroupIdentifier {
    /// Interoperability fallback floor hybrid group `X25519MLKEM768` (`"x25519_mlkem768"`, `0x11EC`).
    X25519MlKem768,
    /// `NIST` Category 5 primary hybrid group `SecP384r1MLKEM1024` (`"secp384r1_mlkem1024"`, `0x11ED`).
    SecP384r1MlKem1024,
}

/// Two-arm boundary admission return type for [`TlsKeyExchangeGroupIdentifier`].
pub type TlsKeyExchangeGroupIdentifierAdmissionReturn =
    Result<TlsKeyExchangeGroupIdentifier, KeyCommitmentError>;

/// Closed `XA-11` TLS 1.3 AEAD cipher-suite identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsCipherSuiteIdentifier {
    /// Mandatory 256-bit key / 384-bit hash suite `TLS_AES_256_GCM_SHA384` (`"tls_aes_256_gcm_sha384"`, `0x1302`).
    TlsAes256GcmSha384,
}

/// Two-arm boundary admission return type for [`TlsCipherSuiteIdentifier`].
pub type TlsCipherSuiteIdentifierAdmissionReturn =
    Result<TlsCipherSuiteIdentifier, KeyCommitmentError>;

/// Closed `XA-11` TLS 1.3 peer-authentication mode identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsPeerAuthenticationMode {
    /// Pinned pure `ML-DSA-87` key commitment on daemon and relayer channels (`"pinned_pure_ml_dsa_87"`, `1`).
    PinnedPureMlDsa87,
    /// `RFC 10073` hybrid X.509 certificate chain on WebPKI browser endpoints (`"webpki_hybrid_chain"`, `2`).
    WebPkiHybridChain,
}

/// Two-arm boundary admission return type for [`TlsPeerAuthenticationMode`].
pub type TlsPeerAuthenticationModeAdmissionReturn =
    Result<TlsPeerAuthenticationMode, KeyCommitmentError>;

/// Two-arm return type for `<*FormDescriptor>::schema`.
pub type KeyCommitmentFormSchemaReturn = Result<FieldFrameSchema, KeyCommitmentError>;

/// Closed bounded form descriptor for [`super::HandshakeKeyCommitment`] (`S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HandshakeKeyCommitmentFormDescriptor {
    /// Strict post-quantum or `RFC 10073` `P-384` hybrid handshake form (`"handshake_key_commitment_pq_or_hybrid"`, `1`).
    PostQuantumOrHybridHandshake,
    /// Launch-stage handshake form admitting PQ/hybrid schemes and classical `Ed25519` (`"handshake_key_commitment_launch_stage"`, `2`).
    LaunchStageHandshake,
    /// General signer key-commitment form admitting any closed [`SignatureSchemeId`] (`"handshake_key_commitment_any_scheme_signer"`, `3`).
    AnySchemeSigner,
}

/// Two-arm boundary admission return type for [`HandshakeKeyCommitmentFormDescriptor`].
pub type HandshakeKeyCommitmentFormDescriptorAdmissionReturn =
    Result<HandshakeKeyCommitmentFormDescriptor, KeyCommitmentError>;

/// Closed bounded form descriptor for [`super::PqKeyCommitment`] (`IW-03`, `S42`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqKeyCommitmentFormDescriptor {
    /// Initial unrotated `ML-DSA-87` post-quantum anchor form (`"pq_key_commitment_initial_ml_dsa_87"`, `1`).
    InitialMlDsa87Anchor,
    /// Rotation-guarded self-signed `ML-DSA-87` post-quantum anchor form (`"pq_key_commitment_rotation_guarded_ml_dsa_87"`, `2`).
    RotationGuardedMlDsa87,
}

/// Two-arm boundary admission return type for [`PqKeyCommitmentFormDescriptor`].
pub type PqKeyCommitmentFormDescriptorAdmissionReturn =
    Result<PqKeyCommitmentFormDescriptor, KeyCommitmentError>;

/// Closed bounded form descriptor for [`super::DidDocumentAnchor`] (`IW-03`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DidDocumentAnchorFormDescriptor {
    /// Compact `bytes64` on-chain RFC 8785 JCS DID-document digest form (`"did_document_anchor_on_chain_jcs_digest"`, `1`).
    OnChainJcsDigest,
    /// Full `W3C CID v1.0` / `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` JCS document form (`"did_document_anchor_w3c_cid_rfc9964_akp_profile"`, `2`).
    W3cCidRfc9964AkpProfile,
    /// Full `W3C CID v1.0` `Multikey` + `ChainTorrentModuleLweEnvelopeKey2026` JCS document form (`"did_document_anchor_w3c_cid_multikey_document"`, `3`).
    W3cCidMultikeyDocument,
}

/// Two-arm boundary admission return type for [`DidDocumentAnchorFormDescriptor`].
pub type DidDocumentAnchorFormDescriptorAdmissionReturn =
    Result<DidDocumentAnchorFormDescriptor, KeyCommitmentError>;

/// Closed bounded form descriptor for [`super::TlsProfileDescriptor`] (`XA-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsProfileDescriptorFormDescriptor {
    /// Pinned pure `ML-DSA-87` daemon and relayer TLS 1.3 channel profile (`"tls_profile_pinned_ml_dsa_87_channel"`, `1`).
    PinnedMlDsa87Channel,
    /// WebPKI `RFC 10073` hybrid X.509 browser-endpoint TLS 1.3 profile (`"tls_profile_webpki_browser_endpoint"`, `2`).
    WebPkiBrowserEndpoint,
}

/// Two-arm boundary admission return type for [`TlsProfileDescriptorFormDescriptor`].
pub type TlsProfileDescriptorFormDescriptorAdmissionReturn =
    Result<TlsProfileDescriptorFormDescriptor, KeyCommitmentError>;
