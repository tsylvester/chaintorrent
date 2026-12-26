//! Dynamically dispatchable [`IIpcPort`] trait, least-authority parameter and form-binding records, move-only invocation input and payload records, presence-confirmation outputs, and named return and future aliases for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcPlanParameters, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptProduct, SingleUsePresenceNonce,
};
use crate::error::IpcError;

/// Least-authority binding pairing the installing control principal with admitted control-principal forms and optional memory-only token-secret form (`XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcControlPrincipalBinding {
    /// Installing user's canonical [`PrincipalId`] from [`protocol_products::deployment_identity`].
    pub installing_principal: PrincipalId,
    /// Admitted [`IpcControlPrincipalFormDescriptor`] forms for control-principal authentication on this handle.
    pub accepted_principal_forms: BTreeSet<IpcControlPrincipalFormDescriptor>,
    /// Optional memory-only `VerificationSecret` [`SecretFormDescriptor`] (present when `accepted_principal_forms` includes `ControlPrincipalTokenFile` and `None` otherwise).
    pub expected_token_secret_form: Option<SecretFormDescriptor>,
}

/// Least-authority binding pairing installing control-principal authentication with admitted `XA-02` single-use presence-nonce and confirmed presence-receipt forms (`XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPresenceEscalationBinding {
    /// Installing control-principal identity and admitted authentication forms required ahead of interactive presence confirmation.
    pub control_binding: IpcControlPrincipalBinding,
    /// Admitted [`IpcPresenceNonceFormDescriptor`] forms for pending single-use presence nonces on this handle.
    pub accepted_presence_nonce_forms: BTreeSet<IpcPresenceNonceFormDescriptor>,
    /// Admitted [`IpcPresenceReceiptFormDescriptor`] forms emitted on confirmed presence receipts from this handle.
    pub emitted_presence_receipt_forms: BTreeSet<IpcPresenceReceiptFormDescriptor>,
}

/// Closed handle-authority sum ordered in monotonic privilege sequence matching [`crate::declaration::IpcCallerAuthorityTier`] (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// // Contract: IpcPortAuthorityBinding orders PackageCallerOnly < ControlPrincipalOnly < ControlPrincipalWithPresence in monotonic privilege sequence while sealing authority-specific bindings per variant.
/// // Arrange: PackageCallerOnly, ControlPrincipalOnly, and ControlPrincipalWithPresence bindings over an EvmBytes20 installing principal and DaemonDesktopDialog presence surface.
/// // Act: insert all three bindings out of order into a BTreeSet and collect into a Vec.
/// // Assert: iteration yields [PackageCallerOnly, ControlPrincipalOnly, ControlPrincipalWithPresence] with strict ascending inequality.
/// use std::collections::BTreeSet;
/// use ipc_port::declaration::{
///     IpcControlPrincipalFormDescriptor, IpcPresenceConfirmationSurface,
///     IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, MIN_PRESENCE_NONCE_BYTES,
/// };
/// use ipc_port::port::{
///     IpcControlPrincipalBinding, IpcPortAuthorityBinding, IpcPresenceEscalationBinding,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let installing_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let control_binding = IpcControlPrincipalBinding {
///     installing_principal,
///     accepted_principal_forms: BTreeSet::from([
///         IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
///             principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             allows_local_presence_escalation: true,
///         },
///     ]),
///     expected_token_secret_form: None,
/// };
/// let package_only = IpcPortAuthorityBinding::PackageCallerOnly;
/// let control_only = IpcPortAuthorityBinding::ControlPrincipalOnly(control_binding.clone());
/// let with_presence =
///     IpcPortAuthorityBinding::ControlPrincipalWithPresence(IpcPresenceEscalationBinding {
///         control_binding,
///         accepted_presence_nonce_forms: BTreeSet::from([
///             IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
///                 nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
///                 max_ttl_millis: 30_000,
///                 principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///                 allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///             },
///         ]),
///         emitted_presence_receipt_forms: BTreeSet::from([
///             IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
///                 principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///                 confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///             },
///         ]),
///     });
///
/// // Act
/// let ordered: Vec<IpcPortAuthorityBinding> = BTreeSet::from([
///     with_presence.clone(),
///     package_only.clone(),
///     control_only.clone(),
/// ])
/// .into_iter()
/// .collect();
///
/// // Assert
/// assert_eq!(ordered, vec![package_only, control_only, with_presence]);
/// assert!(ordered[0] < ordered[1]);
/// assert!(ordered[1] < ordered[2]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcPortAuthorityBinding {
    /// Unauthenticated local package caller limited strictly to read-only package queries.
    PackageCallerOnly,
    /// Authenticated installing control principal without interactive `XA-02` presence escalation.
    ControlPrincipalOnly(IpcControlPrincipalBinding),
    /// Authenticated installing control principal paired with admitted `XA-02` presence nonce and receipt forms.
    ControlPrincipalWithPresence(IpcPresenceEscalationBinding),
}

/// Handle-scoped least-authority control parameters consumed by [`IIpcPort::invoke`] (`XA-01`, `XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPortParams {
    /// Admitted [`IpcPlanParameters`] fixing endpoint label, frame bounds, allowed operations, tier ceiling, presence surfaces, TTL, and deadline.
    pub plan_params: IpcPlanParameters,
    /// Closed handle authority binding matching `plan_params.max_caller_authority_tier()`.
    pub authority_binding: IpcPortAuthorityBinding,
    /// Admitted inbound [`IpcFrameEnvelopeFormDescriptor`] forms accepted before frame parsing.
    pub accepted_inbound_frame_forms: BTreeSet<IpcFrameEnvelopeFormDescriptor>,
    /// Admitted outbound [`IpcFrameEnvelopeFormDescriptor`] forms emitted by this handle.
    pub emitted_outbound_frame_forms: BTreeSet<IpcFrameEnvelopeFormDescriptor>,
}

/// Move-only (`!Clone`, `!Copy`) boundary invocation input bundling inbound frame, authenticated caller principal, and optional single-use `XA-02` presence nonce (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// // Contract: IpcInput bundles move-only control-principal and single-use presence-nonce custody while rendering form-descriptor-only Debug text free of raw token and nonce bytes.
/// // Arrange: an inbound IdentityCreate frame, a ControlPrincipalTokenFile caller principal carrying ASCII token bytes "SECRET_TOKEN_BYTES_32_CHARS_LONG", and a SingleUsePresenceNonce carrying ASCII nonce bytes "PRESENCE_NONCE_BYTES_32_CHARS!!!".
/// // Act: construct IpcInput, format it with Debug, and inspect form descriptors via receipt decoders.
/// // Assert: Debug text omits both raw token and raw nonce substrings while decode_receipt recovers IdentityCreate, UserOnlyTokenFile, and DaemonDesktopDialog metadata.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
///     IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
///     IpcControlPrincipalReceiptParams, IpcControlPrincipalView, IpcFrameBoundFormDescriptor,
///     IpcFrameDirection, IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor,
///     IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView,
///     IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
///     IpcPrincipalAuthMechanism, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRE_PARSE_FRAME_BYTES,
///     MIN_PRESENCE_NONCE_BYTES, PresenceNonceReceiptParams, PresenceNonceView,
///     SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParams,
/// };
/// use ipc_port::port::IpcInput;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let correlation_id = [0x31_u8; CORRELATION_ID_BYTE_LENGTH];
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id,
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_inbound_queue_depth: 16,
/// };
/// let frame_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Inbound,
///     frame_bound,
///     authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///     requires_idempotency_key: true,
/// };
/// let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///     form_descriptor: frame_form,
///     view: IpcFrameEnvelopeView {
///         direction: IpcFrameDirection::Inbound,
///         operation: IpcOperationIdentifier::IdentityCreate,
///         correlation_id,
///         idempotency_key: Some(idempotency_key),
///         payload_body: b"identity-create".to_vec(),
///     },
/// })?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// })?;
/// let token_secret_form = SecretFormDescriptor::VerificationSecret { declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES };
/// let principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     token_secret_form,
///     allows_local_presence_escalation: true,
/// };
/// let caller_principal = IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
///     form_descriptor: principal_form,
///     view: IpcControlPrincipalView {
///         authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///         auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
///         principal: Some(principal.clone()),
///         auth_token: Some(SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: token_secret_form,
///             secret_bytes: b"SECRET_TOKEN_BYTES_32_CHARS_LONG".to_vec(),
///         })?),
///     },
/// })?;
/// let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
///     nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
///     max_ttl_millis: 30_000,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
/// };
/// let presence_nonce = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
///     form_descriptor: nonce_form,
///     view: PresenceNonceView {
///         operation: IpcOperationIdentifier::IdentityCreate,
///         correlation_id,
///         principal,
///         allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///         issued_at_unix_millis: 1_700_000_000_000,
///         expires_at_unix_millis: 1_700_000_030_000,
///         nonce_bytes: b"PRESENCE_NONCE_BYTES_32_CHARS!!!".to_vec(),
///     },
/// })?;
///
/// // Act
/// let input = IpcInput { inbound_frame, caller_principal, presence_nonce: Some(presence_nonce) };
/// let debug_text = format!("{input:?}");
/// let decoded_frame = input.inbound_frame.decode_receipt(IpcFrameEnvelopeReceiptParams { accepted_form: frame_form })?;
/// let decoded_principal = input.caller_principal.decode_receipt(IpcControlPrincipalReceiptParams { accepted_form: principal_form })?;
/// let decoded_nonce = input.presence_nonce.as_ref().map(|n| n.decode_receipt(PresenceNonceReceiptParams { accepted_form: nonce_form })).transpose()?;
///
/// // Assert
/// assert!(!debug_text.contains("SECRET_TOKEN_BYTES"));
/// assert!(!debug_text.contains("PRESENCE_NONCE_BYTES"));
/// assert_eq!(decoded_frame.operation, IpcOperationIdentifier::IdentityCreate);
/// assert_eq!(decoded_principal.auth_mechanism, IpcPrincipalAuthMechanism::UserOnlyTokenFile);
/// assert_eq!(decoded_nonce.map(|v| v.allowed_surface), Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IpcInput {
    /// Canonical `IpcFrameDirection::Inbound` frame envelope product (`IpcSlotIdentifier::InboundFrame`).
    pub inbound_frame: IpcFrameEnvelopeProduct,
    /// Move-only control-principal product (`IpcSlotIdentifier::CallerPrincipal`) holding optional memory-only token material.
    pub caller_principal: IpcControlPrincipalProduct,
    /// Optional move-only single-use `XA-02` presence confirmation nonce (`IpcSlotIdentifier::PresenceNonce`).
    pub presence_nonce: Option<SingleUsePresenceNonce>,
}

/// Move-only (`!Clone`, `!Copy`) execution-context payload consumed by [`IIpcPort::invoke`] (`XA-01`, `XA-02`, `XA-09`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IpcPortPayload {
    /// Per-run [`StageIdempotencyKey`] carrying non-zero `correlation_id`, `stage_identity_digest`, and `issued_at_unix_millis`.
    pub idempotency_key: StageIdempotencyKey,
    /// Secret-safe `64`-byte `KMAC256` [`InputFingerprint`] detecting payload divergence across mutating retries.
    pub input_fingerprint: InputFingerprint,
    /// Caller-supplied clock-issued observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
    /// Fresh move-only [`IpcInput`] carrying inbound frame, caller principal, and optional single-use presence nonce.
    pub input: IpcInput,
}

/// Confirmed `XA-02` presence output pairing the daemon-confirmed presence receipt product with its single-use commit receipt (`XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IpcConfirmedPresenceOutput {
    /// Daemon-confirmed [`IpcPresenceReceiptProduct`] (`IpcSlotIdentifier::PresenceReceipt`) recording `consent_trace_recorded == true`.
    pub presence_receipt: IpcPresenceReceiptProduct,
    /// Consumed single-use [`SingleUseCommitReceipt`] recorded under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Closed presence-confirmation outcome sum making partial confirmation states unrepresentable (`XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IpcPresenceConfirmationOutcome {
    /// Operation required no interactive `XA-02` local-presence confirmation.
    NotRequired,
    /// Interactive `XA-02` local-presence confirmation succeeded and committed the single-use nonce once.
    Confirmed(IpcConfirmedPresenceOutput),
}

/// Named boundary output record pairing the canonical outbound frame product with its presence-confirmation outcome (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-02@v2, XA-09@v2
/// // Contract: IpcOutput pairs an Outbound IpcFrameEnvelopeProduct with IpcPresenceConfirmationOutcome::Confirmed carrying a consent-trace-backed presence receipt and an OutputEmission single-use commit receipt.
/// // Arrange: an Outbound IdentityCreate frame envelope, a DaemonConfirmedPresenceReceipt product with consent_trace_recorded == true, and a SingleUseCommitReceipt under OutputEmission.
/// // Act: assemble IpcOutput, clone it, and decode both carried products via decode_receipt.
/// // Assert: clone equals original, decoded outbound frame has Outbound direction, presence receipt records consent_trace_recorded == true, and commit_receipt records SingleUseCommitMode::OutputEmission.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcFrameBoundFormDescriptor, IpcFrameDirection,
///     IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct,
///     IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView, IpcOperationIdentifier,
///     IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
///     IpcPresenceReceiptConstructorParams, IpcPresenceReceiptFormDescriptor,
///     IpcPresenceReceiptParams, IpcPresenceReceiptProduct, IpcPresenceReceiptView,
///     MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_NONCE_BYTES,
/// };
/// use ipc_port::port::{IpcConfirmedPresenceOutput, IpcOutput, IpcPresenceConfirmationOutcome};
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let correlation_id = [0x31_u8; CORRELATION_ID_BYTE_LENGTH];
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id,
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let outbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Outbound,
///     frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///         max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///         max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///         max_inbound_queue_depth: 16,
///     },
///     authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///     requires_idempotency_key: true,
/// };
/// let outbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///     form_descriptor: outbound_form,
///     view: IpcFrameEnvelopeView {
///         direction: IpcFrameDirection::Outbound,
///         operation: IpcOperationIdentifier::IdentityCreate,
///         correlation_id,
///         idempotency_key: Some(idempotency_key),
///         payload_body: b"identity-created".to_vec(),
///     },
/// })?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// })?;
/// let receipt_form = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
/// };
/// let presence_receipt = IpcPresenceReceiptProduct::try_new(IpcPresenceReceiptConstructorParams {
///     form_descriptor: receipt_form,
///     view: IpcPresenceReceiptView {
///         operation: IpcOperationIdentifier::IdentityCreate,
///         correlation_id,
///         principal,
///         confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///         nonce_digest: KeyedDigest { bytes: [0x7C_u8; KEYED_DIGEST_BYTE_LENGTH] },
///         confirmed_at_unix_millis: 1_700_000_005_000,
///         consent_trace_recorded: true,
///     },
/// })?;
/// let single_use_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
///     nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
///     max_ttl_millis: 30_000,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
/// }.single_use_form_descriptor()?;
///
/// // Act
/// let output = IpcOutput {
///     outbound_frame,
///     presence_outcome: IpcPresenceConfirmationOutcome::Confirmed(IpcConfirmedPresenceOutput {
///         presence_receipt,
///         commit_receipt: SingleUseCommitReceipt { form_descriptor: single_use_form, commit_mode: SingleUseCommitMode::OutputEmission },
///     }),
/// };
/// let cloned = output.clone();
/// let decoded_frame = cloned.outbound_frame.decode_receipt(IpcFrameEnvelopeReceiptParams { accepted_form: outbound_form })?;
///
/// // Assert
/// assert_eq!(cloned, output);
/// assert_eq!(decoded_frame.direction, IpcFrameDirection::Outbound);
/// match &cloned.presence_outcome {
///     IpcPresenceConfirmationOutcome::NotRequired => return Err("expected confirmed presence outcome".into()),
///     IpcPresenceConfirmationOutcome::Confirmed(confirmed) => {
///         let decoded_receipt = confirmed.presence_receipt.decode_receipt(IpcPresenceReceiptParams { accepted_form: receipt_form })?;
///         assert!(decoded_receipt.consent_trace_recorded);
///         assert_eq!(confirmed.commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IpcOutput {
    /// Canonical `IpcFrameDirection::Outbound` frame envelope product (`IpcSlotIdentifier::OutboundFrame`).
    pub outbound_frame: IpcFrameEnvelopeProduct,
    /// Presence-confirmation outcome (`NotRequired` or `Confirmed` with presence and single-use commit receipts).
    pub presence_outcome: IpcPresenceConfirmationOutcome,
}

/// Direct two-arm family port outcome returned by [`IIpcPort::invoke`] with zero per-function return wrapper.
pub type IpcPortReturn = Result<IpcOutput, IpcError>;

/// Heap-allocated `Send` future returned by [`IIpcPort::invoke`] so `dyn IIpcPort` dispatches cleanly across threads.
pub type IpcCallFuture<'a> = Pin<Box<dyn Future<Output = IpcPortReturn> + Send + 'a>>;

/// Dynamically dispatchable `Send + Sync` local IPC port trait enforcing package-caller isolation, control-principal authentication, and interactive `XA-02` local-presence confirmation (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// // Contract: IIpcPort dispatches dynamically via Arc<dyn IIpcPort>, refusing unaccepted inbound frame forms before decode with unconsumed move-only input recovery and admitting read-only PackageResolve calls with IpcPresenceConfirmationOutcome::NotRequired.
/// // Arrange: a dyn-dispatched IIpcPort implementer, PackageCallerOnly IpcPortParams admitting AnyLocalCaller Inbound/Outbound frames, a matching PackageResolve payload, and an unaccepted ControlPrincipal inbound frame payload.
/// // Act: invoke both payloads through Arc<dyn IIpcPort> and poll the returned Send futures.
/// // Assert: matching PackageResolve yields Ok(IpcOutput) with NotRequired and outbound_form, while the unaccepted inbound form yields Err(IpcError) with ValueRefusal, member_id Some(UnixSocket), and ReceiptFormRefusal(InboundFrame) and recovers Some(PackageCallerOnly) control_principal with None presence_nonce by move.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
///     IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
///     IpcEndpointLabel, IpcEndpointLabelConstructorParams, IpcFrameBoundFormDescriptor,
///     IpcFrameDirection, IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor,
///     IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView,
///     IpcIdentifier, IpcOperationIdentifier, IpcPlanParameters, IpcPlanParametersConstructorParams,
///     IpcPrincipalAuthMechanism, IpcSlotIdentifier, MIN_PRE_PARSE_FRAME_BYTES,
/// };
/// use ipc_port::error::{
///     IpcDisposition, IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcRefusalDetail,
///     IpcUnconsumedInputs, PreEffectRefusalErrorParams,
/// };
/// use ipc_port::port::{
///     IIpcPort, IpcCallFuture, IpcInput, IpcOutput, IpcPortAuthorityBinding, IpcPortParams,
///     IpcPortPayload, IpcPresenceConfirmationOutcome,
/// };
///
/// fn make_refusal(detail: IpcLiveRefusalDetail, caller: Option<IpcControlPrincipalProduct>, nonce: Option<ipc_port::declaration::SingleUsePresenceNonce>) -> IpcError {
///     IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
///         disposition: IpcPreEffectDisposition::ValueRefusal,
///         member_id: Some(IpcIdentifier::UnixSocket),
///         refusal_detail: detail,
///         unconsumed_inputs: IpcUnconsumedInputs { control_principal: caller, presence_nonce: nonce },
///     })
/// }
///
/// struct PackageQueryProbe;
///
/// impl IIpcPort for PackageQueryProbe {
///     fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
///         Box::pin(async move {
///             let inbound_form = payload.input.inbound_frame.form_descriptor();
///             if !params.accepted_inbound_frame_forms.contains(&inbound_form) {
///                 return Err(make_refusal(
///                     IpcLiveRefusalDetail::ReceiptFormRefusal { expected_slot: IpcSlotIdentifier::InboundFrame },
///                     Some(payload.input.caller_principal),
///                     payload.input.presence_nonce,
///                 ));
///             }
///             let decoded = payload.input.inbound_frame.decode_receipt(IpcFrameEnvelopeReceiptParams { accepted_form: inbound_form })
///                 .map_err(|err| make_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(err), None, None))?;
///             let Some(outbound_form) = params.emitted_outbound_frame_forms.iter().next().copied() else {
///                 return Err(make_refusal(
///                     IpcLiveRefusalDetail::ReceiptFormRefusal { expected_slot: IpcSlotIdentifier::OutboundFrame },
///                     Some(payload.input.caller_principal),
///                     payload.input.presence_nonce,
///                 ));
///             };
///             let outbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///                 form_descriptor: outbound_form,
///                 view: IpcFrameEnvelopeView {
///                     direction: IpcFrameDirection::Outbound,
///                     operation: decoded.operation,
///                     correlation_id: decoded.correlation_id,
///                     idempotency_key: None,
///                     payload_body: b"resolved".to_vec(),
///                 },
///             }).map_err(|err| make_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(err), Some(payload.input.caller_principal), payload.input.presence_nonce))?;
///             Ok(IpcOutput { outbound_frame, presence_outcome: IpcPresenceConfirmationOutcome::NotRequired })
///         })
///     }
/// }
///
/// fn build_payload(
///     key: StageIdempotencyKey,
///     fp: InputFingerprint,
///     form: IpcFrameEnvelopeFormDescriptor,
///     operation: IpcOperationIdentifier,
/// ) -> Result<IpcPortPayload, Box<dyn std::error::Error>> {
///     let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///         form_descriptor: form,
///         view: IpcFrameEnvelopeView { direction: IpcFrameDirection::Inbound, operation, correlation_id: *key.correlation_id(), idempotency_key: None, payload_body: b"req".to_vec() },
///     })?;
///     let caller_principal = IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
///         form_descriptor: IpcControlPrincipalFormDescriptor::PackageCallerOnly,
///         view: IpcControlPrincipalView { authority_tier: IpcCallerAuthorityTier::AnyLocalCaller, auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal, principal: None, auth_token: None },
///     })?;
///     Ok(IpcPortPayload { idempotency_key: key, input_fingerprint: fp, observed_at_unix_millis: 1_700_000_001_000, input: IpcInput { inbound_frame, caller_principal, presence_nonce: None } })
/// }
///
/// // Arrange
/// let port: Arc<dyn IIpcPort> = Arc::new(PackageQueryProbe);
/// let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_inbound_queue_depth: 16,
/// };
/// let inbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Inbound, frame_bound, authority_tier: IpcCallerAuthorityTier::AnyLocalCaller, requires_idempotency_key: false,
/// };
/// let outbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Outbound, frame_bound, authority_tier: IpcCallerAuthorityTier::AnyLocalCaller, requires_idempotency_key: false,
/// };
/// let wrong_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Inbound, frame_bound, authority_tier: IpcCallerAuthorityTier::ControlPrincipal, requires_idempotency_key: false,
/// };
/// let params = IpcPortParams {
///     plan_params: IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
///         endpoint_label: IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams { label: "chaintorrent.pkg-query.v1".to_owned() })?,
///         frame_bound,
///         allowed_operations: BTreeSet::from([IpcOperationIdentifier::PackageResolve]),
///         max_caller_authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///         required_presence_surfaces: BTreeSet::new(),
///         presence_ttl_millis: None,
///         request_deadline_millis: 1_000,
///     })?,
///     authority_binding: IpcPortAuthorityBinding::PackageCallerOnly,
///     accepted_inbound_frame_forms: BTreeSet::from([inbound_form]),
///     emitted_outbound_frame_forms: BTreeSet::from([outbound_form]),
/// };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams { digest: KeyedDigest { bytes: [0x55_u8; KEYED_DIGEST_BYTE_LENGTH] } })?;
/// let ok_payload = build_payload(idempotency_key, input_fingerprint, inbound_form, IpcOperationIdentifier::PackageResolve)?;
/// let bad_payload = build_payload(idempotency_key, input_fingerprint, wrong_form, IpcOperationIdentifier::StatusHealth)?;
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(ok_result) = port.invoke(params.clone(), ok_payload).as_mut().poll(&mut cx) else { return Err("probe future must resolve immediately".into()); };
/// let Poll::Ready(err_result) = port.invoke(params, bad_payload).as_mut().poll(&mut cx) else { return Err("probe future must resolve immediately".into()); };
///
/// // Assert
/// let output = ok_result?;
/// assert_eq!(output.presence_outcome, IpcPresenceConfirmationOutcome::NotRequired);
/// assert_eq!(output.outbound_frame.form_descriptor(), outbound_form);
/// let Err(err) = err_result else { return Err("expected ReceiptFormRefusal error".into()); };
/// assert_eq!(err.disposition(), IpcDisposition::ValueRefusal);
/// assert_eq!(err.member_id(), Some(IpcIdentifier::UnixSocket));
/// assert_eq!(err.refusal_detail(), Some(&IpcRefusalDetail::ReceiptFormRefusal { expected_slot: IpcSlotIdentifier::InboundFrame }));
/// let recovered = err.into_unconsumed_inputs();
/// assert_eq!(recovered.control_principal.map(|p| p.form_descriptor()), Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly));
/// assert!(recovered.presence_nonce.is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IIpcPort: Send + Sync {
    /// Invokes a bounded local IPC operation under least-authority handle parameters and move-only caller/presence custody.
    fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a>;
}
