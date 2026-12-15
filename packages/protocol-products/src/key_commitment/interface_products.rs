//! Public typed views, owned boundary product wrappers, constructor and receipt parameters, and product return aliases for [`super`].

use boundary_wrappers::secret_wrapper::KeyedDigest;

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    RFC9964_AKP_THUMBPRINT_BYTES, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};
use super::interface_error::KeyCommitmentError;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type KeyCommitmentKeyedDigestReturn = Result<KeyedDigest, KeyCommitmentError>;

/// Decoded typed view for [`HandshakeKeyCommitment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandshakeKeyCommitmentView {
    /// Closed signature scheme owning the committed verification key (`S42`).
    pub scheme_id: SignatureSchemeId,
    /// Non-zero `64`-byte `cSHAKE256-512` public-key commitment (`S42`, `XA-01`).
    pub commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Form-encoder input parameters for [`HandshakeKeyCommitment::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandshakeKeyCommitmentConstructorParams {
    /// Target handshake or signer commitment form descriptor.
    pub form_descriptor: HandshakeKeyCommitmentFormDescriptor,
    /// Typed handshake commitment view to validate and encode.
    pub view: HandshakeKeyCommitmentView,
}

/// Receipt-decoder conformance parameters for [`HandshakeKeyCommitment::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandshakeKeyCommitmentReceiptParams {
    /// Expected handshake commitment form descriptor accepted by the consumer.
    pub accepted_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Two-arm form-encoder return type for [`HandshakeKeyCommitment::try_new`].
pub type HandshakeKeyCommitmentTryNewReturn = Result<HandshakeKeyCommitment, KeyCommitmentError>;

/// Two-arm receipt-decoder return type for [`HandshakeKeyCommitment::decode_receipt`].
pub type HandshakeKeyCommitmentDecodeReceiptReturn =
    Result<HandshakeKeyCommitmentView, KeyCommitmentError>;

/// Owned scheme-tagged handshake or signer key-commitment boundary product pairing [`HandshakeKeyCommitmentFormDescriptor`] with a private versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: S42@v2, XA-01@v2, BRANCH-HANDSHAKE-COMMITMENT-ENCODE-VALID@v2, BRANCH-HANDSHAKE-COMMITMENT-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// // Contract: HandshakeKeyCommitment::try_new encodes an admitted non-zero scheme-tagged commitment, exposes form_descriptor, and round-trips via decode_receipt.
/// // Arrange: non-zero MlDsa87 HandshakeKeyCommitmentConstructorParams under PostQuantumOrHybridHandshake.
/// // Act: construct HandshakeKeyCommitment via try_new, read form_descriptor, and decode via decode_receipt.
/// // Assert: form_descriptor equals PostQuantumOrHybridHandshake and decoded view equals the input view.
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
///     HandshakeKeyCommitmentView, KeyCommitmentError, SignatureSchemeId,
/// };
///
/// // Arrange
/// let expected_view = HandshakeKeyCommitmentView {
///     scheme_id: SignatureSchemeId::MlDsa87,
///     commitment: [0x3A_u8; BYTES64_IDENTIFIER_BYTES],
/// };
/// let params = HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     view: expected_view,
/// };
///
/// // Act
/// let commitment = HandshakeKeyCommitment::try_new(params)?;
/// let form = commitment.form_descriptor();
/// let decoded = commitment.decode_receipt(HandshakeKeyCommitmentReceiptParams {
///     accepted_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
/// })?;
///
/// // Assert
/// assert_eq!(form, HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), KeyCommitmentError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HandshakeKeyCommitment {
    pub(super) form_descriptor: HandshakeKeyCommitmentFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Initial unrotated `ML-DSA-87` post-quantum anchor typed view variant of [`PqKeyCommitmentView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InitialPqKeyCommitmentView {
    /// Anchor signature scheme (`SignatureSchemeId::MlDsa87`, `IW-03`, `X33`).
    pub scheme_id: SignatureSchemeId,
    /// Non-zero `64`-byte `ML-DSA-87` public-key commitment.
    pub commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Rotation-guarded `ML-DSA-87` post-quantum anchor typed view variant of [`PqKeyCommitmentView`] (`X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RotationGuardedPqKeyCommitmentView {
    /// Authorizing anchor signature scheme (`SignatureSchemeId::MlDsa87`).
    pub scheme_id: SignatureSchemeId,
    /// Non-zero `64`-byte prior `pq_key_commitment` being superseded (`previous_commitment != new_commitment`).
    pub previous_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte successor `pq_key_commitment`.
    pub new_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Explicit non-zero signed rotation counter (`>= 1`, `X33`).
    pub explicit_rotation_nonce: u64,
    /// Non-zero `2,592`-byte `FIPS 204` `ML-DSA-87` authorizing public key calldata payload.
    pub authorizing_mldsa87_public_key: Vec<u8>,
    /// Non-zero `4,627`-byte `FIPS 204` `ML-DSA-87` self-signature calldata payload.
    pub mldsa87_self_signature: Vec<u8>,
}

/// Decoded typed view for [`PqKeyCommitment`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PqKeyCommitmentView {
    /// Initial unrotated `ML-DSA-87` anchor ([`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`]).
    InitialAnchor(InitialPqKeyCommitmentView),
    /// Self-signed rotation-guarded `ML-DSA-87` anchor ([`PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`]).
    RotationGuarded(RotationGuardedPqKeyCommitmentView),
}

/// Form-encoder input parameters for [`PqKeyCommitment::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyCommitmentConstructorParams {
    /// Target post-quantum anchor form descriptor.
    pub form_descriptor: PqKeyCommitmentFormDescriptor,
    /// Typed post-quantum anchor view matching `form_descriptor`.
    pub view: PqKeyCommitmentView,
}

/// Receipt-decoder conformance parameters for [`PqKeyCommitment::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyCommitmentReceiptParams {
    /// Expected post-quantum anchor form descriptor accepted by the consumer.
    pub accepted_form: PqKeyCommitmentFormDescriptor,
}

/// Two-arm form-encoder return type for [`PqKeyCommitment::try_new`].
pub type PqKeyCommitmentTryNewReturn = Result<PqKeyCommitment, KeyCommitmentError>;

/// Two-arm receipt-decoder return type for [`PqKeyCommitment::decode_receipt`].
pub type PqKeyCommitmentDecodeReceiptReturn = Result<PqKeyCommitmentView, KeyCommitmentError>;

/// Owned post-quantum `ML-DSA-87` anchor boundary product pairing [`PqKeyCommitmentFormDescriptor`] with a private versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: IW-03@v2, S42@v2, X33@v2, BRANCH-PQ-COMMITMENT-ENCODE-VALID@v2, BRANCH-PQ-COMMITMENT-DECODE-VALID@v2
/// // Contract: PqKeyCommitment::try_new encodes an initial pure ML-DSA-87 post-quantum anchor and round-trips via decode_receipt.
/// // Arrange: InitialPqKeyCommitmentView with SignatureSchemeId::MlDsa87 and non-zero 64-byte anchor commitment.
/// // Act: construct PqKeyCommitment via try_new and decode via decode_receipt.
/// // Assert: decoded PqKeyCommitmentView equals InitialAnchor(expected_view).
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, KeyCommitmentError, PqKeyCommitment,
///     PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
///     PqKeyCommitmentReceiptParams, PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let initial_view = InitialPqKeyCommitmentView {
///     scheme_id: SignatureSchemeId::MlDsa87,
///     commitment: [0x5C_u8; BYTES64_IDENTIFIER_BYTES],
/// };
/// let params = PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(initial_view),
/// };
///
/// // Act
/// let pq_anchor = PqKeyCommitment::try_new(params)?;
/// let decoded = pq_anchor.decode_receipt(PqKeyCommitmentReceiptParams {
///     accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
/// })?;
///
/// // Assert
/// assert_eq!(decoded, PqKeyCommitmentView::InitialAnchor(initial_view));
/// # Ok::<(), KeyCommitmentError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyCommitment {
    pub(super) form_descriptor: PqKeyCommitmentFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Digest-only on-chain RFC 8785 JCS DID-document anchor view variant of [`DidDocumentAnchorView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OnChainDidDocumentAnchorView {
    /// Non-zero `64`-byte `cSHAKE256-512` digest of the RFC 8785 JCS canonical UTF-8 DID document.
    pub jcs_anchor_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// `W3C CID v1.0` / `RFC 9964` `AKP` profile DID-document anchor view variant of [`DidDocumentAnchorView`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AkpDidDocumentAnchorView {
    /// Non-zero `64`-byte `cSHAKE256-512` digest of `jcs_canonical_utf8_json`.
    pub jcs_anchor_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// `ML-DSA` authentication scheme (`MlDsa87` or `MlDsa65`).
    pub authentication_scheme: SignatureSchemeId,
    /// Verification-method representation (`DidVerificationMethodEncoding::JsonWebKeyAkp`).
    pub verification_method_encoding: DidVerificationMethodEncoding,
    /// Non-zero `64`-byte `RFC 9964` `SHA-512` `AKP` JWK thumbprint.
    pub akp_sha512_thumbprint: [u8; RFC9964_AKP_THUMBPRINT_BYTES],
    /// Mandatory envelope key-agreement suite (`ChainTorrentModuleLweEnvelopeKey2026`).
    pub key_agreement_suite: DidKeyAgreementSuiteIdentifier,
    /// Whitespace-free RFC 8785 JCS canonical UTF-8 JSON DID document.
    pub jcs_canonical_utf8_json: String,
}

/// `W3C CID v1.0` `Multikey` profile DID-document anchor view variant of [`DidDocumentAnchorView`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MultikeyDidDocumentAnchorView {
    /// Non-zero `64`-byte `cSHAKE256-512` digest of `jcs_canonical_utf8_json`.
    pub jcs_anchor_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// `ML-DSA` authentication scheme (`MlDsa87` or `MlDsa65`).
    pub authentication_scheme: SignatureSchemeId,
    /// Verification-method representation (`DidVerificationMethodEncoding::Multikey`).
    pub verification_method_encoding: DidVerificationMethodEncoding,
    /// Matching `Multikey` multicodec public-key code (`0x1212` for `MlDsa87`, `0x1211` for `MlDsa65`).
    pub multicodec_prefix: u16,
    /// Mandatory envelope key-agreement suite (`ChainTorrentModuleLweEnvelopeKey2026`).
    pub key_agreement_suite: DidKeyAgreementSuiteIdentifier,
    /// Whitespace-free RFC 8785 JCS canonical UTF-8 JSON DID document.
    pub jcs_canonical_utf8_json: String,
}

/// Decoded typed view for [`DidDocumentAnchor`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DidDocumentAnchorView {
    /// On-chain `bytes64` RFC 8785 JCS digest anchor ([`DidDocumentAnchorFormDescriptor::OnChainJcsDigest`]).
    OnChainJcsDigest(OnChainDidDocumentAnchorView),
    /// Full `W3C CID v1.0` / `RFC 9964` `AKP` profile anchor ([`DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile`]).
    W3cCidRfc9964AkpProfile(AkpDidDocumentAnchorView),
    /// Full `W3C CID v1.0` `Multikey` document anchor ([`DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument`]).
    W3cCidMultikeyDocument(MultikeyDidDocumentAnchorView),
}

/// Form-encoder input parameters for [`DidDocumentAnchor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DidDocumentAnchorConstructorParams {
    /// Target DID-document anchor form descriptor.
    pub form_descriptor: DidDocumentAnchorFormDescriptor,
    /// Typed DID-document anchor view matching `form_descriptor`.
    pub view: DidDocumentAnchorView,
}

/// Receipt-decoder conformance parameters for [`DidDocumentAnchor::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DidDocumentAnchorReceiptParams {
    /// Expected DID-document anchor form descriptor accepted by the consumer.
    pub accepted_form: DidDocumentAnchorFormDescriptor,
}

/// Two-arm form-encoder return type for [`DidDocumentAnchor::try_new`].
pub type DidDocumentAnchorTryNewReturn = Result<DidDocumentAnchor, KeyCommitmentError>;

/// Two-arm receipt-decoder return type for [`DidDocumentAnchor::decode_receipt`].
pub type DidDocumentAnchorDecodeReceiptReturn = Result<DidDocumentAnchorView, KeyCommitmentError>;

/// Owned RFC 8785 JCS DID-document anchor boundary product pairing [`DidDocumentAnchorFormDescriptor`] with a private versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: IW-03@v2, S42@v2, XA-01@v2, BRANCH-DID-ANCHOR-ENCODE-VALID@v2, BRANCH-DID-ANCHOR-DECODE-VALID@v2
/// // Contract: DidDocumentAnchor::try_new encodes a non-zero OnChainJcsDigest anchor and round-trips via decode_receipt.
/// // Arrange: OnChainDidDocumentAnchorView with non-zero 64-byte RFC 8785 JCS anchor digest.
/// // Act: construct DidDocumentAnchor via try_new and decode via decode_receipt.
/// // Assert: decoded DidDocumentAnchorView equals OnChainJcsDigest(expected_view).
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::{
///     DidDocumentAnchor, DidDocumentAnchorConstructorParams, DidDocumentAnchorFormDescriptor,
///     DidDocumentAnchorReceiptParams, DidDocumentAnchorView, KeyCommitmentError,
///     OnChainDidDocumentAnchorView,
/// };
///
/// // Arrange
/// let on_chain_view = OnChainDidDocumentAnchorView {
///     jcs_anchor_digest: [0x7E_u8; BYTES64_IDENTIFIER_BYTES],
/// };
/// let params = DidDocumentAnchorConstructorParams {
///     form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///     view: DidDocumentAnchorView::OnChainJcsDigest(on_chain_view),
/// };
///
/// // Act
/// let anchor = DidDocumentAnchor::try_new(params)?;
/// let decoded = anchor.decode_receipt(DidDocumentAnchorReceiptParams {
///     accepted_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
/// })?;
///
/// // Assert
/// assert_eq!(decoded, DidDocumentAnchorView::OnChainJcsDigest(on_chain_view));
/// # Ok::<(), KeyCommitmentError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DidDocumentAnchor {
    pub(super) form_descriptor: DidDocumentAnchorFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Pinned pure `ML-DSA-87` daemon/relayer TLS 1.3 profile view variant of [`TlsProfileDescriptorView`] (`XA-11@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PinnedTlsProfileView {
    /// Primary post-quantum hybrid key-exchange group (`SecP384r1MlKem1024`, `0x11ED`).
    pub primary_group: TlsKeyExchangeGroupIdentifier,
    /// Minimum interoperability fallback floor group (`0x11ED` or `0x11EC`).
    pub fallback_floor_group: TlsKeyExchangeGroupIdentifier,
    /// Mandatory TLS 1.3 AEAD cipher suite (`TlsAes256GcmSha384`, `0x1302`).
    pub cipher_suite: TlsCipherSuiteIdentifier,
    /// Peer-authentication mode (`TlsPeerAuthenticationMode::PinnedPureMlDsa87`).
    pub peer_authentication_mode: TlsPeerAuthenticationMode,
    /// Whether classical-only ECDHE groups are enabled (must be `false`).
    pub classical_only_ecdhe_enabled: bool,
    /// Whether obsoleted `Kyber768Draft00` groups are enabled (must be `false`).
    pub kyber_draft_enabled: bool,
    /// Whether `FIPS 203` Section 7.2 encapsulation-key validation is required (must be `true`).
    pub fips203_ek_validation_required: bool,
    /// Whether `RFC 10024` hedged encapsulation randomness is required (must be `true`).
    pub hedged_encapsulation_rng_required: bool,
    /// Whether replayable TLS 1.3 `0-RTT` early data is enabled (must be `false`, `XA-11@v2`, `X33@v2`).
    pub zero_rtt_early_data_enabled: bool,
    /// Pinned peer signature scheme (`SignatureSchemeId::MlDsa87`).
    pub pinned_peer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte pinned pure `ML-DSA-87` peer key commitment.
    pub pinned_mldsa87_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// WebPKI browser-endpoint TLS 1.3 profile view variant of [`TlsProfileDescriptorView`] (`XA-11@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WebPkiTlsProfileView {
    /// Primary post-quantum hybrid key-exchange group (`SecP384r1MlKem1024`, `0x11ED`).
    pub primary_group: TlsKeyExchangeGroupIdentifier,
    /// Minimum interoperability fallback floor group (`0x11ED` or `0x11EC`).
    pub fallback_floor_group: TlsKeyExchangeGroupIdentifier,
    /// Mandatory TLS 1.3 AEAD cipher suite (`TlsAes256GcmSha384`, `0x1302`).
    pub cipher_suite: TlsCipherSuiteIdentifier,
    /// Peer-authentication mode (`TlsPeerAuthenticationMode::WebPkiHybridChain`).
    pub peer_authentication_mode: TlsPeerAuthenticationMode,
    /// Whether classical-only ECDHE groups are enabled (must be `false`).
    pub classical_only_ecdhe_enabled: bool,
    /// Whether obsoleted `Kyber768Draft00` groups are enabled (must be `false`).
    pub kyber_draft_enabled: bool,
    /// Whether `FIPS 203` Section 7.2 encapsulation-key validation is required (must be `true`).
    pub fips203_ek_validation_required: bool,
    /// Whether `RFC 10024` hedged encapsulation randomness is required (must be `true`).
    pub hedged_encapsulation_rng_required: bool,
    /// Whether replayable TLS 1.3 `0-RTT` early data is enabled (must be `false`, `XA-11@v2`, `X33@v2`).
    pub zero_rtt_early_data_enabled: bool,
}

/// Decoded typed view for [`TlsProfileDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsProfileDescriptorView {
    /// Pinned pure `ML-DSA-87` daemon/relayer channel profile ([`TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel`]).
    PinnedMlDsa87Channel(PinnedTlsProfileView),
    /// WebPKI `RFC 10073` hybrid X.509 browser-endpoint profile ([`TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint`]).
    WebPkiBrowserEndpoint(WebPkiTlsProfileView),
}

/// Form-encoder input parameters for [`TlsProfileDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TlsProfileDescriptorConstructorParams {
    /// Target TLS 1.3 transport-profile form descriptor.
    pub form_descriptor: TlsProfileDescriptorFormDescriptor,
    /// Typed TLS 1.3 transport-profile view matching `form_descriptor`.
    pub view: TlsProfileDescriptorView,
}

/// Receipt-decoder conformance parameters for [`TlsProfileDescriptor::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TlsProfileDescriptorReceiptParams {
    /// Expected TLS 1.3 transport-profile form descriptor accepted by the consumer.
    pub accepted_form: TlsProfileDescriptorFormDescriptor,
}

/// Two-arm form-encoder return type for [`TlsProfileDescriptor::try_new`].
pub type TlsProfileDescriptorTryNewReturn = Result<TlsProfileDescriptor, KeyCommitmentError>;

/// Two-arm receipt-decoder return type for [`TlsProfileDescriptor::decode_receipt`].
pub type TlsProfileDescriptorDecodeReceiptReturn =
    Result<TlsProfileDescriptorView, KeyCommitmentError>;

/// Owned vendor-free `XA-11@v2` TLS 1.3 transport-profile boundary product pairing [`TlsProfileDescriptorFormDescriptor`] with a private versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: XA-11@v2, X33@v2, BRANCH-TLS-PROFILE-ENCODE-VALID@v2, BRANCH-TLS-PROFILE-DECODE-VALID@v2
/// // Contract: TlsProfileDescriptor::try_new encodes an XA-11@v2 compliant WebPkiBrowserEndpoint TLS 1.3 profile and round-trips via decode_receipt.
/// // Arrange: WebPkiTlsProfileView with 0x11ED primary group, 0x11EC fallback floor, 0x1302 cipher suite, disabled classical/draft groups, FIPS 203 ek validation, hedged RNG, and disabled 0-RTT early data.
/// // Act: construct TlsProfileDescriptor via try_new and decode via decode_receipt.
/// // Assert: decoded TlsProfileDescriptorView equals WebPkiBrowserEndpoint(expected_view).
/// use protocol_products::key_commitment::{
///     KeyCommitmentError, TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier,
///     TlsPeerAuthenticationMode, TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
///     TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
///     TlsProfileDescriptorView, WebPkiTlsProfileView,
/// };
///
/// // Arrange
/// let webpki_view = WebPkiTlsProfileView {
///     primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
///     fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
///     cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
///     peer_authentication_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
///     classical_only_ecdhe_enabled: false,
///     kyber_draft_enabled: false,
///     fips203_ek_validation_required: true,
///     hedged_encapsulation_rng_required: true,
///     zero_rtt_early_data_enabled: false,
/// };
/// let params = TlsProfileDescriptorConstructorParams {
///     form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///     view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(webpki_view),
/// };
///
/// // Act
/// let profile = TlsProfileDescriptor::try_new(params)?;
/// let decoded = profile.decode_receipt(TlsProfileDescriptorReceiptParams {
///     accepted_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
/// })?;
///
/// // Assert
/// assert_eq!(decoded, TlsProfileDescriptorView::WebPkiBrowserEndpoint(webpki_view));
/// # Ok::<(), KeyCommitmentError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TlsProfileDescriptor {
    pub(super) form_descriptor: TlsProfileDescriptorFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
