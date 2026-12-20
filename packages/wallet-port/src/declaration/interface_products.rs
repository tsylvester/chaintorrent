//! Public boundary product wrappers and typed views for [`WalletSessionBinding`] and [`WalletSigningRequest`].

use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ChainPqCaip2ChainId, EIP712_HASH_BYTES, Eip155Caip2ChainId, IntentActionKind,
    IntentNonce, SignedIntentProduct,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    WalletCustodyIsolationPosture, WalletIdentifier, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{
    Caip10AccountId, ChainPqCaip10AccountId, Eip155Caip10AccountId,
};
use super::interface_error::WalletDeclarationError;

pub use super::interface_plan_declaration::{
    CanonicalWalletDeclarationParams, CanonicalWalletNamespaceProfile, WalletInput,
    WalletInputFingerprintParams, WalletInputFingerprintReturn, WalletInputForms,
    WalletIsolationValidationReturn, WalletMemberDeclaration,
    WalletMemberDeclarationConstructorParams, WalletMemberDeclarationReturn, WalletOutput,
    WalletOutputForms, WalletOutputInheritanceRule, WalletOutputSlotInheritance,
    WalletStagePlanParams, WalletStagePlanParamsConstructorParams, WalletStagePlanParamsReturn,
};

/// Decoded typed view projected from or encoded into [`WalletSessionBinding`] (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletSessionBindingView {
    /// External wallet member owning this active session.
    pub wallet_identifier: WalletIdentifier,
    /// Active `CAIP-2` chain identifier (`eip155:<chain_id>` or `chainpq:<chain_id>`).
    pub active_chain_id: Caip2ChainId,
    /// Active `CAIP-10` signer account matching `active_chain_id`.
    pub active_account: Caip10AccountId,
    /// Signing-only RPC protocol aligned with `active_chain_id.namespace()`.
    pub signing_protocol: WalletSigningProtocol,
    /// Active signer signature scheme (`MlDsa87` required on `Chain_PQ`).
    pub signer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte signer public-key commitment.
    pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed custody-isolation posture confirming zero custody secrets in the external wallet.
    pub isolation_posture: WalletCustodyIsolationPosture,
}

/// Form-encoder input parameters for [`WalletSessionBinding::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletSessionBindingConstructorParams {
    /// Target closed session form descriptor.
    pub form_descriptor: WalletSessionFormDescriptor,
    /// Typed session binding view matching `form_descriptor`.
    pub view: WalletSessionBindingView,
}

/// Receipt-decoder conformance parameters for [`WalletSessionBinding::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WalletSessionBindingReceiptParams {
    /// Expected closed session form descriptor accepted by the consumer.
    pub accepted_form: WalletSessionFormDescriptor,
}

/// Untrusted raw-frame decoding parameters for [`WalletSessionBinding::decode_untrusted_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UntrustedWalletSessionDecodeParams<'a> {
    /// Expected closed session form descriptor for the untrusted frame.
    pub expected_form: WalletSessionFormDescriptor,
    /// Untrusted `V1`-prefixed session encoding slice.
    pub raw_bytes: &'a [u8],
}

/// Two-arm form-encoder and untrusted-decode return type for [`WalletSessionBinding`].
pub type WalletSessionBindingTryNewReturn = Result<WalletSessionBinding, WalletDeclarationError>;

/// Two-arm receipt-decoder return type for [`WalletSessionBinding::decode_receipt`].
pub type WalletSessionBindingDecodeReceiptReturn =
    Result<WalletSessionBindingView, WalletDeclarationError>;

/// Two-arm `64`-byte `KMAC256` digest return type for [`WalletSessionBinding::keyed_digest`] and [`WalletSigningRequest::keyed_digest`].
pub type WalletProductDigestReturn = Result<KeyedDigest, WalletDeclarationError>;

/// Owned external wallet session-binding boundary product pairing [`WalletSessionFormDescriptor`] with a private `V1`-prefixed big-endian encoding.
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32, BRANCH-SESSION-ENCODE-VALID, BRANCH-SESSION-DECODE-VALID
/// // Contract: WalletSessionBinding::try_new encodes a validated session view into a private V1 canonical frame that round-trips via decode_receipt.
/// // Arrange: WalletConnect Chain_PQ session binding view with MlDsa87 signer scheme.
/// // Act: construct WalletSessionBinding via try_new and decode via decode_receipt.
/// // Assert: form_descriptor equals WalletConnectChainPqSignIntent and decoded view equals the input view.
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use wallet_port::declaration::{
///     Caip10AccountId, WalletCustodyIsolationPosture, WalletDeclarationError, WalletIdentifier,
///     WalletSessionBinding, WalletSessionBindingConstructorParams,
///     WalletSessionBindingReceiptParams, WalletSessionBindingView, WalletSessionFormDescriptor,
///     WalletSigningProtocol,
/// };
///
/// // Arrange
/// let account = Caip10AccountId::try_from_caip10_text(&format!("chainpq:512001:0x{}", "42".repeat(64)))?;
/// let view = WalletSessionBindingView {
///     wallet_identifier: WalletIdentifier::WalletConnect,
///     active_chain_id: account.chain_id().clone(),
///     active_account: account,
///     signing_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
///     signer_scheme: SignatureSchemeId::MlDsa87,
///     signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
/// };
///
/// // Act
/// let binding = WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
///     form_descriptor: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
///     view: view.clone(),
/// })?;
/// let decoded = binding.decode_receipt(WalletSessionBindingReceiptParams {
///     accepted_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
/// })?;
///
/// // Assert
/// assert_eq!(binding.form_descriptor(), WalletSessionFormDescriptor::WalletConnectChainPqSignIntent);
/// assert_eq!(decoded, view);
/// # Ok::<(), WalletDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletSessionBinding {
    pub(super) form_descriptor: WalletSessionFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Typed `Base` `eip155` `EIP-712` unsigned signing-request view variant of [`WalletSigningRequestView`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseEip712SigningRequestView {
    /// Validated `Base` `eip155:<chain_id>` chain identifier.
    pub chain_id: Eip155Caip2ChainId,
    /// Non-zero `20`-byte target EVM contract address.
    pub target_contract: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Non-zero `20`-byte acting EVM identity address.
    pub acting_identity: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Expected `Base` `CAIP-10` signer account matching `chain_id`.
    pub expected_signer_account: Eip155Caip10AccountId,
    /// Closed signed-intent action classification.
    pub action_kind: IntentActionKind,
    /// Explicit monotonic signed account replay counter.
    pub intent_nonce: IntentNonce,
    /// Non-zero expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-zero `32`-byte `EIP-712` domain separator digest.
    pub eip712_domain_separator: [u8; EIP712_HASH_BYTES],
    /// Non-zero `32`-byte `EIP-712` typed-data struct hash.
    pub eip712_struct_hash: [u8; EIP712_HASH_BYTES],
    /// Bounded non-empty call payload (`MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`).
    pub call_payload: Vec<u8>,
    /// Expected signer signature scheme (`MlDsa87` required when `action_kind == RotatePqKeyCommitment`).
    pub expected_signer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte expected signer public-key commitment.
    pub expected_signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Typed `Chain_PQ` `chainpq` `ct_signIntent` unsigned signing-request view variant of [`WalletSigningRequestView`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainPqSigningRequestView {
    /// Validated `Chain_PQ` `chainpq:<chain_id>` chain identifier.
    pub chain_id: ChainPqCaip2ChainId,
    /// Non-zero `64`-byte target protocol contract principal.
    pub target_contract: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte acting protocol account identity principal.
    pub acting_identity: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Expected `Chain_PQ` `CAIP-10` signer account matching `chain_id`.
    pub expected_signer_account: ChainPqCaip10AccountId,
    /// Closed signed-intent action classification.
    pub action_kind: IntentActionKind,
    /// Explicit monotonic signed account replay counter.
    pub intent_nonce: IntentNonce,
    /// Non-zero expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-zero `64`-byte unsigned intent digest.
    pub unsigned_intent_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Bounded non-empty call payload (`MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`).
    pub call_payload: Vec<u8>,
    /// Expected post-quantum signer scheme (`SignatureSchemeId::MlDsa87`).
    pub expected_signer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte expected `ML-DSA-87` signer public-key commitment.
    pub expected_signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Closed typed view projected from or encoded into [`WalletSigningRequest`] (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum WalletSigningRequestView {
    /// `Base` `eip155` `EIP-712` unsigned signing-request view.
    BaseEip712(BaseEip712SigningRequestView),
    /// `Chain_PQ` `chainpq` `ct_signIntent` unsigned signing-request view.
    ChainPqSignIntent(ChainPqSigningRequestView),
}

/// Parameters supplying external wallet signature bytes to [`WalletSigningRequestView::assemble_signed_intent`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssembleSignedIntentParams {
    /// Non-zero signature bytes within `signature_byte_bounds_for_scheme(expected_signer_scheme)`.
    pub signature_bytes: Vec<u8>,
}

/// Two-arm return type for [`WalletSigningRequestView::assemble_signed_intent`].
pub type AssembleSignedIntentReturn = Result<SignedIntentProduct, WalletDeclarationError>;

/// Form-encoder input parameters for [`WalletSigningRequest::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletSigningRequestConstructorParams {
    /// Target closed signing-request form descriptor.
    pub form_descriptor: WalletSigningRequestFormDescriptor,
    /// Typed unsigned signing-request view matching `form_descriptor`.
    pub view: WalletSigningRequestView,
}

/// Receipt-decoder conformance parameters for [`WalletSigningRequest::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WalletSigningRequestReceiptParams {
    /// Expected closed signing-request form descriptor accepted by the consumer.
    pub accepted_form: WalletSigningRequestFormDescriptor,
}

/// Untrusted raw-frame decoding parameters for [`WalletSigningRequest::decode_untrusted_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UntrustedWalletSigningRequestDecodeParams<'a> {
    /// Expected closed signing-request form descriptor for the untrusted frame.
    pub expected_form: WalletSigningRequestFormDescriptor,
    /// Untrusted `V1`-prefixed signing-request encoding slice.
    pub raw_bytes: &'a [u8],
}

/// Two-arm form-encoder and untrusted-decode return type for [`WalletSigningRequest`].
pub type WalletSigningRequestTryNewReturn = Result<WalletSigningRequest, WalletDeclarationError>;

/// Two-arm receipt-decoder return type for [`WalletSigningRequest::decode_receipt`].
pub type WalletSigningRequestDecodeReceiptReturn =
    Result<WalletSigningRequestView, WalletDeclarationError>;

/// Owned unsigned external wallet signing-request boundary product pairing [`WalletSigningRequestFormDescriptor`] with a private `V1`-prefixed big-endian encoding.
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32, BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-DECODE-VALID, BRANCH-ASSEMBLE-SIGNED-INTENT-PRESERVES-UNSIGNED-FIELDS
/// // Contract: WalletSigningRequest round-trips via decode_receipt and assemble_signed_intent emits SignedIntentProduct preserving every unsigned field unchanged.
/// // Arrange: valid ChainPqSigningRequestView and a 4,627-byte ML-DSA-87 signature.
/// // Act: encode WalletSigningRequest, decode via decode_receipt, assemble SignedIntentProduct, and decode its receipt.
/// // Assert: decoded request view matches input and assembled SignedIntentView::PqNativeMlDsa87 preserves every unsigned field byte-for-byte.
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::intent_and_voucher_forms::{
///     ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams, IntentActionKind, IntentNonce,
///     IntentNonceConstructorParams, SignedIntentFormDescriptor, SignedIntentReceiptParams,
///     SignedIntentView,
/// };
/// use protocol_products::key_commitment::{
///     ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
/// use wallet_port::declaration::{
///     AssembleSignedIntentParams, ChainPqCaip10AccountId, ChainPqCaip10AccountIdConstructorParams,
///     ChainPqSigningRequestView, WalletDeclarationError, WalletSigningRequest,
///     WalletSigningRequestConstructorParams, WalletSigningRequestFormDescriptor,
///     WalletSigningRequestReceiptParams, WalletSigningRequestView,
/// };
///
/// // Arrange
/// let chain_id = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams { chain_id: 512_001 })
///     .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
/// let signer_account = ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
///     chain_id: chain_id.clone(),
///     address_bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 7,
/// })
/// .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
/// let pq_view = ChainPqSigningRequestView {
///     chain_id,
///     target_contract: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
///     acting_identity: [0x23_u8; BYTES64_IDENTIFIER_BYTES],
///     expected_signer_account: signer_account,
///     action_kind: IntentActionKind::RotatePqKeyCommitment,
///     intent_nonce,
///     expires_at_unix_seconds: 1_900_000_600,
///     unsigned_intent_digest: [0x67_u8; BYTES64_IDENTIFIER_BYTES],
///     call_payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
///     expected_signer_scheme: SignatureSchemeId::MlDsa87,
///     expected_signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
/// };
/// let view = WalletSigningRequestView::ChainPqSignIntent(pq_view.clone());
///
/// // Act
/// let request = WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
///     form_descriptor: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
///     view: view.clone(),
/// })?;
/// let decoded = request.decode_receipt(WalletSigningRequestReceiptParams {
///     accepted_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
/// })?;
/// let signed = decoded.assemble_signed_intent(AssembleSignedIntentParams {
///     signature_bytes: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
/// })?;
/// let signed_view = signed
///     .decode_receipt(SignedIntentReceiptParams {
///         accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     })
///     .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
///
/// // Assert
/// assert_eq!(decoded, view);
/// match signed_view {
///     SignedIntentView::PqNativeMlDsa87(emitted) => {
///         assert_eq!(emitted.chain_id, 512_001);
///         assert_eq!(emitted.target_contract, pq_view.target_contract);
///         assert_eq!(emitted.acting_identity, pq_view.acting_identity);
///         assert_eq!(emitted.action_kind, pq_view.action_kind);
///         assert_eq!(emitted.intent_nonce, pq_view.intent_nonce);
///         assert_eq!(emitted.expires_at_unix_seconds, pq_view.expires_at_unix_seconds);
///         assert_eq!(emitted.unsigned_intent_digest, pq_view.unsigned_intent_digest);
///         assert_eq!(emitted.call_payload, pq_view.call_payload);
///         assert_eq!(emitted.signer_scheme, pq_view.expected_signer_scheme);
///         assert_eq!(emitted.signer_key_commitment, pq_view.expected_signer_key_commitment);
///     }
///     SignedIntentView::EvmEip712(_) => unreachable!("PqNativeMlDsa87 receipt returns PqNativeMlDsa87"),
/// }
/// # Ok::<(), WalletDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletSigningRequest {
    pub(super) form_descriptor: WalletSigningRequestFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
