//! Owned boundary product wrappers, typed views, constructor/receipt/raw-decode/digest parameter structs, and return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::deployment_identity::PrincipalId;

use super::interface::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcDeclarationError,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedDigestDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedSlice<'a> {
    pub(super) slice: &'a [u8],
    pub(super) next_offset: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedFixedArray<const N: usize> {
    pub(super) bytes: [u8; N],
    pub(super) next_offset: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU64 {
    pub(super) value: u64,
    pub(super) next_offset: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU32 {
    pub(super) value: u32,
    pub(super) next_offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DecodedPrincipal {
    pub(super) principal: PrincipalId,
    pub(super) next_offset: usize,
}

pub(super) type InternalDigestDimensionsReturn =
    Result<CheckedDigestDimensions, IpcDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), IpcDeclarationError>;
pub(super) type InternalBoolReturn = Result<bool, IpcDeclarationError>;
pub(super) type InternalByteReturn = Result<u8, IpcDeclarationError>;
pub(super) type InternalUsizeReturn = Result<usize, IpcDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, IpcDeclarationError>;
pub(super) type InternalSliceReadReturn<'a> = Result<DecodedSlice<'a>, IpcDeclarationError>;
pub(super) type InternalFixedArrayReadReturn<const N: usize> =
    Result<DecodedFixedArray<N>, IpcDeclarationError>;
pub(super) type InternalU64ReadReturn = Result<DecodedU64, IpcDeclarationError>;
pub(super) type InternalU32ReadReturn = Result<DecodedU32, IpcDeclarationError>;
pub(super) type InternalPrincipalDecodeReturn = Result<DecodedPrincipal, IpcDeclarationError>;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by declaration product `keyed_digest` methods.
pub type IpcKeyedDigestReturn = Result<KeyedDigest, IpcDeclarationError>;

/// Domain-separated `KMAC256` fingerprinting parameters consumed by [`IpcPresenceReceiptProduct::keyed_digest`] and [`IpcControlPrincipalProduct::keyed_digest`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IpcProductKeyedDigestParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_IPC_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Domain-separated `KMAC256` fingerprinting parameters consumed by [`SingleUsePresenceNonce::keyed_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PresenceNonceKeyedDigestParams<'a> {
    /// `KMAC256` PRF key slice delegated to [`SingleUseWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_IPC_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Decoded typed view for [`SingleUsePresenceNonce`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PresenceNonceView {
    /// Presence-required IPC operation bound to this single-use confirmation nonce.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Authenticated control principal bound to this confirmation request.
    pub principal: PrincipalId,
    /// Daemon-owned interactive confirmation surface permitted to confirm this nonce.
    pub allowed_surface: IpcPresenceConfirmationSurface,
    /// Nonzero Unix issue timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub issued_at_unix_millis: u64,
    /// Strict post-issue expiry Unix timestamp in milliseconds within the form's `max_ttl_millis`.
    pub expires_at_unix_millis: u64,
    /// Non-zero raw presence confirmation nonce bytes matching `form_descriptor.nonce_byte_length`.
    pub nonce_bytes: Vec<u8>,
}

/// Form-encoder input parameters for [`SingleUsePresenceNonce::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleUsePresenceNonceConstructorParams {
    /// Closed bounded nonce form descriptor governing length, TTL, principal form, and confirmation surface.
    pub form_descriptor: IpcPresenceNonceFormDescriptor,
    /// Typed nonce view encoded canonically into move-only [`SingleUseWrapper`] custody.
    pub view: PresenceNonceView,
}

/// Receipt-decoder conformance parameters for [`SingleUsePresenceNonce::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PresenceNonceReceiptParams {
    /// Expected [`IpcPresenceNonceFormDescriptor`] verified strictly before inspecting wrapped bytes.
    pub accepted_form: IpcPresenceNonceFormDescriptor,
}

/// Untrusted wire-intake decoding parameters for [`SingleUsePresenceNonce::decode_raw_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RawPresenceNonceDecodeParams<'a> {
    /// Expected [`IpcPresenceNonceFormDescriptor`] governing framing width and semantic checks.
    pub accepted_form: IpcPresenceNonceFormDescriptor,
    /// Untrusted raw canonical byte slice evaluated fail-closed without panics.
    pub raw_bytes: &'a [u8],
}

/// Consuming commit outcome emitted when [`SingleUsePresenceNonce::commit`] consumes a pending nonce once.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleUsePresenceNonceCommitOutcome {
    /// Secret-free consumption receipt returned by [`SingleUseWrapper::commit`].
    pub commit_receipt: SingleUseCommitReceipt,
    /// Validated [`PresenceNonceView`] decoded before consuming the underlying single-use wrapper.
    pub view: PresenceNonceView,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`IpcDeclarationError`] with the intact unconsumed [`SingleUsePresenceNonce`].
pub struct SingleUsePresenceNonceCommitError {
    pub(super) reason: Box<IpcDeclarationError>,
    pub(super) unconsumed: Box<SingleUsePresenceNonce>,
}

/// Move-only (`!Clone`, `!Copy`) single-use daemon-owned `XA-02` local-presence confirmation nonce wrapped in [`SingleUseWrapper`].
pub struct SingleUsePresenceNonce {
    pub(super) form_descriptor: IpcPresenceNonceFormDescriptor,
    pub(super) wrapper: SingleUseWrapper,
}

/// Two-arm form-encoder return type for [`SingleUsePresenceNonce::try_new`].
pub type SingleUsePresenceNonceTryNewReturn = Result<SingleUsePresenceNonce, IpcDeclarationError>;

/// Two-arm receipt-decoder and raw-decode return type for [`SingleUsePresenceNonce`].
pub type PresenceNonceDecodeReceiptReturn = Result<PresenceNonceView, IpcDeclarationError>;

/// Two-arm consuming commit return type for [`SingleUsePresenceNonce::commit`].
pub type SingleUsePresenceNonceCommitReturn =
    Result<SingleUsePresenceNonceCommitOutcome, SingleUsePresenceNonceCommitError>;

/// Decoded typed view for [`IpcPresenceReceiptProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IpcPresenceReceiptView {
    /// Presence-required IPC operation confirmed by the daemon-owned interactive surface.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Confirmed control principal identity.
    pub principal: PrincipalId,
    /// Daemon-owned interactive surface that performed confirmation.
    pub confirmation_surface: IpcPresenceConfirmationSurface,
    /// Non-zero `64`-byte keyed digest of the consumed single-use presence nonce.
    pub nonce_digest: KeyedDigest,
    /// Nonzero Unix confirmation timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub confirmed_at_unix_millis: u64,
    /// Must be `true`: interactive confirmation must be backed by a consent-trace record.
    pub consent_trace_recorded: bool,
}

/// Form-encoder input parameters for [`IpcPresenceReceiptProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IpcPresenceReceiptConstructorParams {
    /// Closed bounded presence-receipt form descriptor.
    pub form_descriptor: IpcPresenceReceiptFormDescriptor,
    /// Typed presence-receipt view validated and serialized canonically.
    pub view: IpcPresenceReceiptView,
}

/// Receipt-decoder conformance parameters for [`IpcPresenceReceiptProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcPresenceReceiptParams {
    /// Expected [`IpcPresenceReceiptFormDescriptor`] checked strictly before decoding bytes.
    pub accepted_form: IpcPresenceReceiptFormDescriptor,
}

/// Untrusted wire-intake decoding parameters for [`IpcPresenceReceiptProduct::decode_raw_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RawIpcPresenceReceiptDecodeParams<'a> {
    /// Expected [`IpcPresenceReceiptFormDescriptor`] governing framing width and semantic checks.
    pub accepted_form: IpcPresenceReceiptFormDescriptor,
    /// Untrusted raw canonical byte slice evaluated fail-closed without panics.
    pub raw_bytes: &'a [u8],
}

/// Owned daemon-confirmed `XA-02` presence receipt boundary product with private `V1` canonical encoding and form-descriptor-only `Debug`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IpcPresenceReceiptProduct {
    pub(super) form_descriptor: IpcPresenceReceiptFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Two-arm form-encoder return type for [`IpcPresenceReceiptProduct::try_new`].
pub type IpcPresenceReceiptTryNewReturn = Result<IpcPresenceReceiptProduct, IpcDeclarationError>;

/// Two-arm receipt-decoder and raw-decode return type for [`IpcPresenceReceiptProduct`].
pub type IpcPresenceReceiptDecodeReceiptReturn =
    Result<IpcPresenceReceiptView, IpcDeclarationError>;

/// Decoded typed view for [`IpcControlPrincipalProduct`] wrapping optional token-file credential in [`SecretWrapper`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IpcControlPrincipalView {
    /// Effective caller authority tier bounded by the authentication mechanism and form ceiling.
    pub authority_tier: IpcCallerAuthorityTier,
    /// Closed caller authentication mechanism.
    pub auth_mechanism: IpcPrincipalAuthMechanism,
    /// Authenticated caller [`PrincipalId`] (`None` iff `PackageCallerOnly`).
    pub principal: Option<PrincipalId>,
    /// Memory-only `VerificationSecret` control token (`Some` iff `ControlPrincipalTokenFile`).
    pub auth_token: Option<SecretWrapper>,
}

/// Secret-free decoded metadata view returned by [`IpcControlPrincipalProduct::decode_metadata_bytes`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IpcControlPrincipalMetadataView {
    /// Effective caller authority tier bounded by the authentication mechanism and form ceiling.
    pub authority_tier: IpcCallerAuthorityTier,
    /// Closed caller authentication mechanism.
    pub auth_mechanism: IpcPrincipalAuthMechanism,
    /// Authenticated caller [`PrincipalId`] (`None` iff `PackageCallerOnly`).
    pub principal: Option<PrincipalId>,
    /// Whether this principal form mandates a memory-only secret auth token.
    pub has_secret_auth_token: bool,
}

/// Form-encoder input parameters for [`IpcControlPrincipalProduct::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IpcControlPrincipalConstructorParams {
    /// Closed bounded control-principal form descriptor.
    pub form_descriptor: IpcControlPrincipalFormDescriptor,
    /// Typed caller principal view including optional memory-only [`SecretWrapper`] auth token.
    pub view: IpcControlPrincipalView,
}

/// Receipt-decoder conformance parameters for [`IpcControlPrincipalProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcControlPrincipalReceiptParams {
    /// Expected [`IpcControlPrincipalFormDescriptor`] checked strictly before decoding metadata bytes.
    pub accepted_form: IpcControlPrincipalFormDescriptor,
}

/// Untrusted wire-intake metadata decoding parameters for [`IpcControlPrincipalProduct::decode_metadata_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RawIpcControlPrincipalMetadataDecodeParams<'a> {
    /// Expected [`IpcControlPrincipalFormDescriptor`] validated and checked against metadata bytes.
    pub accepted_form: IpcControlPrincipalFormDescriptor,
    /// Untrusted raw canonical metadata byte slice evaluated fail-closed without panics.
    pub raw_bytes: &'a [u8],
}

/// Owned non-cloneable (`!Clone`, `!Copy`) control-principal boundary product holding private metadata encoding and optional memory-only [`SecretWrapper`] auth token.
pub struct IpcControlPrincipalProduct {
    pub(super) form_descriptor: IpcControlPrincipalFormDescriptor,
    pub(super) encoding: Vec<u8>,
    pub(super) auth_token: Option<SecretWrapper>,
}

/// Two-arm form-encoder return type for [`IpcControlPrincipalProduct::try_new`].
pub type IpcControlPrincipalTryNewReturn = Result<IpcControlPrincipalProduct, IpcDeclarationError>;

/// Two-arm receipt-decoder return type for [`IpcControlPrincipalProduct::decode_receipt`].
pub type IpcControlPrincipalDecodeReceiptReturn =
    Result<IpcControlPrincipalView, IpcDeclarationError>;

/// Two-arm untrusted metadata decode return type for [`IpcControlPrincipalProduct::decode_metadata_bytes`].
pub type IpcControlPrincipalMetadataDecodeReturn =
    Result<IpcControlPrincipalMetadataView, IpcDeclarationError>;

/// Decoded typed view for [`IpcFrameEnvelopeProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IpcFrameEnvelopeView {
    /// Direction (`Inbound` or `Outbound`) matching the form descriptor.
    pub direction: IpcFrameDirection,
    /// Closed local IPC operation identifier permitted by the envelope authority tier.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Issue-time `StageIdempotencyKey` (`Some` iff `operation.is_mutating()` and `form.requires_idempotency_key()`).
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Bounded opaque canonical payload body bytes (`<= MAX_IPC_PAYLOAD_BODY_BYTES`).
    pub payload_body: Vec<u8>,
}

/// Form-encoder input parameters for [`IpcFrameEnvelopeProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IpcFrameEnvelopeConstructorParams {
    /// Closed bounded frame envelope form descriptor.
    pub form_descriptor: IpcFrameEnvelopeFormDescriptor,
    /// Typed frame envelope view validated and serialized canonically.
    pub view: IpcFrameEnvelopeView,
}

/// Receipt-decoder conformance parameters for [`IpcFrameEnvelopeProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcFrameEnvelopeReceiptParams {
    /// Expected [`IpcFrameEnvelopeFormDescriptor`] checked strictly before decoding bytes.
    pub accepted_form: IpcFrameEnvelopeFormDescriptor,
}

/// Untrusted wire-intake decoding parameters for [`IpcFrameEnvelopeProduct::decode_raw_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RawIpcFrameEnvelopeDecodeParams<'a> {
    /// Expected [`IpcFrameEnvelopeFormDescriptor`] whose pre-parse frame bound is enforced before parsing bytes.
    pub accepted_form: IpcFrameEnvelopeFormDescriptor,
    /// Untrusted raw canonical frame bytes evaluated fail-closed without panics.
    pub raw_bytes: &'a [u8],
}

/// Parameters consumed by [`IpcFrameEnvelopeProduct::input_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcFrameFingerprintParams<'a> {
    /// `KMAC256` PRF key slice delegated to [`InputFingerprint::from_components`].
    pub digest_key: &'a [u8],
    /// Pre-computed secret [`KeyedDigest`] slices delegated to [`InputFingerprint::from_components`].
    pub secret_digests: &'a [KeyedDigest],
}

/// Owned canonical IPC frame envelope boundary product with private `V1` encoding and form-descriptor-only `Debug`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, BRANCH-FRAME-ENVELOPE-TRY-NEW-VALID, BRANCH-FRAME-ENVELOPE-DECODE-VALID
/// // Contract: IpcFrameEnvelopeProduct encodes a valid read-only package query envelope and round-trips through decode_receipt.
/// // Arrange: an AnyLocalCaller inbound frame envelope form and a PackageResolve view with non-zero correlation_id.
/// // Act: construct IpcFrameEnvelopeProduct via try_new and decode via decode_receipt.
/// // Assert: decoded view equals input view and encoded_byte_length equals 41 + payload length.
/// use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
/// use ipc_port::declaration::{
///     IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES, IpcCallerAuthorityTier, IpcDeclarationError,
///     IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
///     IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams,
///     IpcFrameEnvelopeView, IpcOperationIdentifier, MIN_PRE_PARSE_FRAME_BYTES,
/// };
///
/// // Arrange
/// let form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Inbound,
///     frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///         max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///         max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///         max_inbound_queue_depth: 16,
///     },
///     authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///     requires_idempotency_key: false,
/// };
/// let view = IpcFrameEnvelopeView {
///     direction: IpcFrameDirection::Inbound,
///     operation: IpcOperationIdentifier::PackageResolve,
///     correlation_id: [0x2A_u8; CORRELATION_ID_BYTE_LENGTH],
///     idempotency_key: None,
///     payload_body: b"pkg-query".to_vec(),
/// };
///
/// // Act
/// let envelope = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///     form_descriptor: form,
///     view: view.clone(),
/// })?;
/// let decoded = envelope.decode_receipt(IpcFrameEnvelopeReceiptParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(envelope.encoded_byte_length(), IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES + 9);
/// assert_eq!(decoded, view);
/// Ok::<(), IpcDeclarationError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IpcFrameEnvelopeProduct {
    pub(super) form_descriptor: IpcFrameEnvelopeFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Two-arm form-encoder return type for [`IpcFrameEnvelopeProduct::try_new`].
pub type IpcFrameEnvelopeTryNewReturn = Result<IpcFrameEnvelopeProduct, IpcDeclarationError>;

/// Two-arm receipt-decoder and raw-decode return type for [`IpcFrameEnvelopeProduct`].
pub type IpcFrameEnvelopeDecodeReceiptReturn = Result<IpcFrameEnvelopeView, IpcDeclarationError>;

/// Two-arm input-fingerprint return type for [`IpcFrameEnvelopeProduct::input_fingerprint`].
pub type IpcInputFingerprintReturn = Result<InputFingerprint, IpcDeclarationError>;
