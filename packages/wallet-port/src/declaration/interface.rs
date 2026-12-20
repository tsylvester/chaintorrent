//! Public constants, closed unit identifiers, closed form descriptors, and admission return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::interface_error::WalletDeclarationError;

/// Canonical `Base` `eip155` `EIP-712` typed-data signing RPC method (`BS32`).
pub const EVM_EIP712_SIGN_TYPED_DATA_V4_METHOD: &str = "eth_signTypedData_v4";

/// Lowercase hex prefix required on every `CAIP-10` account body (`BS32`).
pub const CAIP10_HEX_PREFIX: &str = "0x";

/// Exact lowercase hex body length for a `20`-byte `Base` EVM `CAIP-10` address (`40`).
pub const EVM_CAIP10_HEX_BODY_BYTES: usize = 40;

/// Exact lowercase hex body length for a `64`-byte `Chain_PQ` `CAIP-10` principal (`128`).
pub const CHAIN_PQ_CAIP10_HEX_BODY_BYTES: usize = 128;

/// Minimum `Base` `eip155` `CAIP-10` account string byte length (`"eip155:1:0x"` + `40` hex bytes = `51`).
pub const MIN_EVM_CAIP10_ACCOUNT_ID_BYTES: usize = 51;

/// Maximum `Base` `eip155` `CAIP-10` account string byte length (`"eip155:"` + `20` digits + `":0x"` + `40` hex bytes = `70`).
pub const MAX_EVM_CAIP10_ACCOUNT_ID_BYTES: usize = 70;

/// Minimum `Chain_PQ` `CAIP-10` account string byte length (`"chainpq:1:0x"` + `128` hex bytes = `140`).
pub const MIN_CHAIN_PQ_CAIP10_ACCOUNT_ID_BYTES: usize = 140;

/// Maximum `Chain_PQ` `CAIP-10` account string byte length (`"chainpq:"` + `20` digits + `":0x"` + `128` hex bytes = `159`).
pub const MAX_CHAIN_PQ_CAIP10_ACCOUNT_ID_BYTES: usize = 159;

/// Overall minimum `CAIP-10` account string byte length across all namespaces (`51`).
pub const MIN_CAIP10_ACCOUNT_ID_BYTES: usize = 51;

/// Overall pre-parse ceiling on untrusted `CAIP-10` account strings (`159`).
pub const MAX_CAIP10_ACCOUNT_ID_BYTES: usize = 159;

/// Maximum number of `CAIP-2` chains permitted in a scoped wallet handle allowlist (`8`).
pub const MAX_WALLET_ALLOWED_CHAINS: usize = 8;

/// Maximum number of `CAIP-10` signer accounts permitted in a scoped wallet handle allowlist (`16`).
pub const MAX_WALLET_ALLOWED_ACCOUNTS: usize = 16;

/// Maximum number of target contract principals permitted in a scoped wallet handle or stage plan (`32`).
pub const MAX_WALLET_ALLOWED_CONTRACTS: usize = 32;

/// Minimum pre-parse ceiling on untrusted external-wallet RPC responses (`256`).
pub const MIN_WALLET_RPC_RESPONSE_CEILING_BYTES: u32 = 256;

/// Minimum pre-parse ceiling required whenever `Chain_PQ` is admitted (`12_288`, 12 KiB).
pub const MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES: u32 = 12_288;

/// Maximum pre-parse ceiling on untrusted external-wallet RPC responses (`65_536`, 64 KiB).
pub const MAX_WALLET_RPC_RESPONSE_CEILING_BYTES: u32 = 65_536;

/// Minimum interactive signing deadline in milliseconds (`1_000`, 1 s).
pub const MIN_WALLET_SIGNING_DEADLINE_MILLIS: u64 = 1_000;

/// Maximum interactive signing deadline in milliseconds (`300_000`, 5 min).
pub const MAX_WALLET_SIGNING_DEADLINE_MILLIS: u64 = 300_000;

/// Maximum pre-prompt transient transport retry attempts (`3`).
pub const MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS: u8 = 3;

/// Minimum transient retry backoff in milliseconds (`100`).
pub const MIN_WALLET_RETRY_BACKOFF_MILLIS: u64 = 100;

/// Maximum transient retry backoff in milliseconds (`10_000`).
pub const MAX_WALLET_RETRY_BACKOFF_MILLIS: u64 = 10_000;

/// Fixed `V1`-prefixed canonical encoded byte length of a `Base` `eip155` [`super::WalletSessionBinding`] (`99`).
pub const WALLET_SESSION_BINDING_EVM_ENCODED_BYTES: usize = 99;

/// Fixed `V1`-prefixed canonical encoded byte length of a `Chain_PQ` [`super::WalletSessionBinding`] (`143`).
pub const WALLET_SESSION_BINDING_CHAIN_PQ_ENCODED_BYTES: usize = 143;

/// Maximum `V1`-prefixed canonical encoded byte length of any [`super::WalletSessionBinding`] (`143`).
pub const MAX_WALLET_SESSION_BINDING_ENCODED_BYTES: usize = 143;

/// Fixed `V1`-prefixed header byte length of a `Base` `EIP-712` [`super::WalletSigningRequest`] (`220`).
pub const BASE_EIP712_SIGNING_REQUEST_HEADER_BYTES: usize = 220;

/// Minimum canonical encoded byte length of a `Base` `EIP-712` [`super::WalletSigningRequest`] (`221`).
pub const MIN_BASE_EIP712_SIGNING_REQUEST_ENCODED_BYTES: usize = 221;

/// Maximum canonical encoded byte length of a `Base` `EIP-712` [`super::WalletSigningRequest`] (`1_573_084`).
pub const MAX_BASE_EIP712_SIGNING_REQUEST_ENCODED_BYTES: usize = 1_573_084;

/// Fixed `V1`-prefixed header byte length of a `Chain_PQ` `ct_signIntent` [`super::WalletSigningRequest`] (`352`).
pub const CHAIN_PQ_SIGNING_REQUEST_HEADER_BYTES: usize = 352;

/// Minimum canonical encoded byte length of a `Chain_PQ` `ct_signIntent` [`super::WalletSigningRequest`] (`353`).
pub const MIN_CHAIN_PQ_SIGNING_REQUEST_ENCODED_BYTES: usize = 353;

/// Maximum canonical encoded byte length of a `Chain_PQ` `ct_signIntent` [`super::WalletSigningRequest`] (`1_573_216`).
pub const MAX_CHAIN_PQ_SIGNING_REQUEST_ENCODED_BYTES: usize = 1_573_216;

/// Overall maximum canonical encoded byte length of any [`super::WalletSigningRequest`] (`1_573_216`).
pub const MAX_WALLET_SIGNING_REQUEST_ENCODED_BYTES: usize = 1_573_216;

/// Chunk width in bytes used to fold large signing-request encodings into `KMAC256` digests (`32_768`).
pub const WALLET_DIGEST_ENCODING_CHUNK_BYTES: usize = 32_768;

/// Fixed injective slot-descriptor header width prefixed to `WalletInput` fingerprints (`7`).
pub const WALLET_INPUT_SLOT_HEADER_BYTES: usize = 7;

/// `KMAC256` customization string for folding per-chunk signing-request slices.
pub const WALLET_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.wallet-port.encoding-chunk.v1";

/// `KMAC256` customization string for `WalletSessionBinding` and `WalletSigningRequest` digests.
pub const WALLET_PRODUCT_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.wallet-port.product.v1";

/// `KMAC256` customization string for optional `WalletInput::presence_ticket` digests.
pub const WALLET_TICKET_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.wallet-port.presence-ticket.v1";

/// `KMAC256` customization string for optional `WalletInput::session_auth_token` digests.
pub const WALLET_SESSION_AUTH_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.wallet-port.session-auth.v1";

/// `KMAC256` customization string for composite `WalletInput::compute_input_fingerprint` outputs.
pub const WALLET_INPUT_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.wallet-port.input-fingerprint.v1";

/// Closed identifier naming every identifier, form-descriptor, and bounded-collection domain in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletDeclarationDomain {
    /// Domain of [`WalletDeclarationDomain`] itself (`1`).
    Domain,
    /// Domain of [`WalletEncodingVersion`] (`2`).
    EncodingVersion,
    /// Domain of [`WalletIdentifier`] (`3`).
    MemberIdentifier,
    /// Domain of [`WalletSigningProtocol`] (`4`).
    SigningProtocol,
    /// Domain of [`WalletOperationKind`] (`5`).
    OperationKind,
    /// Domain of [`WalletCustodyIsolationPosture`] (`6`).
    CustodyIsolationPosture,
    /// Domain of [`WalletPqAnchorRequirement`] (`7`).
    PqAnchorRequirement,
    /// Domain of [`WalletPresenceTicketPolicy`] (`8`).
    PresenceTicketPolicy,
    /// Domain of [`WalletSessionAuthPolicy`] (`9`).
    SessionAuthPolicy,
    /// Domain of [`WalletInputSlot`] (`10`).
    InputSlot,
    /// Domain of [`WalletOutputSlot`] (`11`).
    OutputSlot,
    /// Domain of [`WalletInheritedProperty`] (`12`).
    InheritedProperty,
    /// Domain of [`WalletRequiredDeclarationSet`] (`13`).
    RequiredDeclarationSet,
    /// Domain of [`WalletCrossSlotRelation`] (`14`).
    CrossSlotRelation,
    /// Domain of [`WalletInnerFamilyKind`] (`15`).
    InnerFamilyKind,
    /// Domain of [`WalletEffectPosture`] (`16`).
    EffectPosture,
    /// Domain of [`WalletCrashRepetition`] (`17`).
    CrashRepetition,
    /// Domain of [`WalletSessionFormDescriptor`] (`18`).
    SessionForm,
    /// Domain of [`WalletSigningRequestFormDescriptor`] (`19`).
    SigningRequestForm,
}

/// Two-arm boundary admission return type for [`WalletDeclarationDomain`].
pub type WalletDeclarationDomainAdmissionReturn =
    Result<WalletDeclarationDomain, WalletDeclarationError>;

/// Closed additive canonical encoding version prepended to `wallet-port` boundary product frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletEncodingVersion {
    /// Initial `1`-byte big-endian canonical encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`WalletEncodingVersion`].
pub type WalletEncodingVersionAdmissionReturn =
    Result<WalletEncodingVersion, WalletDeclarationError>;

/// Closed external wallet family member identifier (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32, BRANCH-WALLET-MEMBER-NAMESPACE-EIP1193-BASE-ONLY, BRANCH-WALLET-MEMBER-NAMESPACE-WALLETCONNECT-DUAL, BRANCH-SESSION-FORM-RESOLVE-ADMITTED, BRANCH-SESSION-FORM-RESOLVE-EIP1193-CHAINPQ-REFUSED
/// // Contract: Eip1193 admits Base eip155 alone and refuses ChainPq, while WalletConnect admits both Base eip155 and Chain_PQ chainpq.
/// // Arrange: WalletIdentifier::Eip1193, WalletIdentifier::WalletConnect, and both Caip2ChainNamespace variants.
/// // Act: evaluate admits_caip2_namespace and WalletSessionFormDescriptor::resolve across all four (member, namespace) pairs.
/// // Assert: Eip1193+ChainPq refuses with NamespaceUnsupportedByWalletMember while the other three pairs resolve cleanly.
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use wallet_port::declaration::{
///     WalletDeclarationError, WalletIdentifier, WalletSessionFormDescriptor,
/// };
///
/// // Arrange
/// let eip1193 = WalletIdentifier::Eip1193;
/// let walletconnect = WalletIdentifier::WalletConnect;
///
/// // Act
/// let eip1193_base = WalletSessionFormDescriptor::resolve(eip1193, Caip2ChainNamespace::Eip155);
/// let eip1193_pq = WalletSessionFormDescriptor::resolve(eip1193, Caip2ChainNamespace::ChainPq);
/// let wc_base = WalletSessionFormDescriptor::resolve(walletconnect, Caip2ChainNamespace::Eip155);
/// let wc_pq = WalletSessionFormDescriptor::resolve(walletconnect, Caip2ChainNamespace::ChainPq);
///
/// // Assert
/// assert!(eip1193.admits_caip2_namespace(Caip2ChainNamespace::Eip155));
/// assert!(!eip1193.admits_caip2_namespace(Caip2ChainNamespace::ChainPq));
/// assert!(walletconnect.admits_caip2_namespace(Caip2ChainNamespace::Eip155));
/// assert!(walletconnect.admits_caip2_namespace(Caip2ChainNamespace::ChainPq));
/// assert_eq!(eip1193_base, Ok(WalletSessionFormDescriptor::Eip1193BaseEip712));
/// assert_eq!(
///     eip1193_pq,
///     Err(WalletDeclarationError::NamespaceUnsupportedByWalletMember {
///         wallet_identifier: WalletIdentifier::Eip1193,
///         namespace: Caip2ChainNamespace::ChainPq,
///     })
/// );
/// assert_eq!(wc_base, Ok(WalletSessionFormDescriptor::WalletConnectBaseEip712));
/// assert_eq!(wc_pq, Ok(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletIdentifier {
    /// Browser-injected `EIP-1193` wallet provider scoped strictly to `Base` `eip155:<chain_id>` (`"eip1193"`, `1`).
    Eip1193,
    /// `WalletConnect v2` external wallet session supporting `Base` `eip155` and `Chain_PQ` `chainpq` (`"walletconnect"`, `2`).
    WalletConnect,
}

/// Two-arm boundary admission return type for [`WalletIdentifier`].
pub type WalletIdentifierAdmissionReturn = Result<WalletIdentifier, WalletDeclarationError>;

/// Closed signing-only external wallet RPC protocol identifier (`BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSigningProtocol {
    /// `Base` `eip155` `EIP-712` `eth_signTypedData_v4` signing protocol (`"eip712_sign_typed_data_v4"`, `1`).
    Eip712TypedDataV4,
    /// `Chain_PQ` `chainpq` `WalletConnect v2` `ct_signIntent` `ML-DSA-87` signing protocol (`"chainpq_ct_sign_intent"`, `2`).
    ChainPqCtSignIntent,
}

/// Two-arm boundary admission return type for [`WalletSigningProtocol`].
pub type WalletSigningProtocolAdmissionReturn =
    Result<WalletSigningProtocol, WalletDeclarationError>;

/// Closed signing-only external wallet operation identifier (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletOperationKind {
    /// Inspect and verify active external wallet `CAIP-2`/`CAIP-10` session binding (`"inspect_active_session"`, `1`).
    InspectActiveSession,
    /// Request an external signature over an explicit-`IntentNonce` unsigned intent (`"sign_explicit_nonce_intent"`, `2`).
    SignExplicitNonceIntent,
}

/// Two-arm boundary admission return type for [`WalletOperationKind`].
pub type WalletOperationKindAdmissionReturn = Result<WalletOperationKind, WalletDeclarationError>;

/// Closed secret-material isolation posture proving external wallets hold zero custody secrets (`IW-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BRANCH-ISOLATION-REFUSE-CUSTODY-PROTECTED-SECRET, BRANCH-ISOLATION-REFUSE-NON-TRANSPORT-MEMORY-SECRET, BRANCH-ISOLATION-ADMIT-MEMORY-VERIFICATION-TOKEN
/// // Contract: SigningOnlyZeroCustodySecrets admits VerificationSecret alone and refuses all custody-protected and cryptographic runtime secrets.
/// // Arrange: CustodyProtected HolderSeed, MemoryOnly PieceGroupKey, and MemoryOnly VerificationSecret descriptors.
/// // Act: evaluate verify_secret_isolation across all three descriptors and holds_envelope_or_issuance_secrets.
/// // Assert: HolderSeed and PieceGroupKey fail with typed isolation errors, VerificationSecret succeeds, and holds_envelope_or_issuance_secrets is false.
/// use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
/// use wallet_port::declaration::{WalletCustodyIsolationPosture, WalletDeclarationError};
///
/// // Arrange
/// let posture = WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets;
/// let custody_seed = SecretFormDescriptor::HolderSeed { declared_byte_length: 32 };
/// let piece_key = SecretFormDescriptor::PieceGroupKey { declared_byte_length: 32 };
/// let relay_token = SecretFormDescriptor::VerificationSecret { declared_byte_length: 32 };
///
/// // Act
/// let seed_res = posture.verify_secret_isolation(custody_seed);
/// let key_res = posture.verify_secret_isolation(piece_key);
/// let token_res = posture.verify_secret_isolation(relay_token);
///
/// // Assert
/// assert!(!posture.holds_envelope_or_issuance_secrets());
/// assert_eq!(
///     seed_res,
///     Err(WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
///         material_kind: SecretMaterialKind::HolderSeed,
///     })
/// );
/// assert_eq!(
///     key_res,
///     Err(WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
///         material_kind: SecretMaterialKind::PieceGroupKey,
///     })
/// );
/// assert_eq!(token_res, Ok(relay_token));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletCustodyIsolationPosture {
    /// Signing-only external wallet posture holding zero envelope, issuance, or derivation secrets (`1`).
    SigningOnlyZeroCustodySecrets,
}

/// Two-arm boundary admission return type for [`WalletCustodyIsolationPosture`].
pub type WalletCustodyIsolationPostureAdmissionReturn =
    Result<WalletCustodyIsolationPosture, WalletDeclarationError>;

/// Two-arm return type for [`WalletCustodyIsolationPosture::verify_secret_isolation`].
pub type WalletSecretIsolationCheckReturn = Result<SecretFormDescriptor, WalletDeclarationError>;

/// Closed post-quantum key-commitment anchor requirement policy for a wallet stage (`BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletPqAnchorRequirement {
    /// No post-quantum anchor commitment required on non-rotation `Base` calls (`"not_required"`, `1`).
    NotRequired,
    /// Initial or rotation-guarded `ML-DSA-87` anchor commitment required (`"initial_or_rotated_ml_dsa_87"`, `2`).
    InitialOrRotatedMlDsa87,
    /// Rotation-guarded self-signed `ML-DSA-87` anchor commitment required (`"rotation_guarded_ml_dsa_87"`, `3`).
    RotationGuardedMlDsa87,
}

/// Two-arm boundary admission return type for [`WalletPqAnchorRequirement`].
pub type WalletPqAnchorRequirementAdmissionReturn =
    Result<WalletPqAnchorRequirement, WalletDeclarationError>;

/// Closed single-use presence-confirmation ticket policy for external wallet calls (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletPresenceTicketPolicy {
    /// Presence confirmation nonce is optional; when present it must be public `PresenceConfirmationNonce` (`1`).
    OptionalPublicPresenceNonce,
    /// Public `PresenceConfirmationNonce` single-use ticket is mandatory (`2`).
    MandatoryConfirmation,
}

/// Two-arm boundary admission return type for [`WalletPresenceTicketPolicy`].
pub type WalletPresenceTicketPolicyAdmissionReturn =
    Result<WalletPresenceTicketPolicy, WalletDeclarationError>;

/// Closed transport-session authentication secret policy (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSessionAuthPolicy {
    /// No transport authentication secret slot admitted (`"no_transport_auth_secret"`, `1`).
    NoTransportAuthSecret,
    /// Optional memory-only `VerificationSecret` relay/transport authentication token admitted (`2`).
    MemoryOnlyVerificationToken,
}

/// Two-arm boundary admission return type for [`WalletSessionAuthPolicy`].
pub type WalletSessionAuthPolicyAdmissionReturn =
    Result<WalletSessionAuthPolicy, WalletDeclarationError>;

/// Closed input-slot identifier naming every slot on [`super::WalletInput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletInputSlot {
    /// Active external wallet session binding slot (`"session_binding"`, `1`).
    SessionBinding,
    /// Optional unsigned signing-request slot (`"signing_request"`, `2`).
    SigningRequest,
    /// Optional expected signer key-commitment slot (`"signer_key_commitment"`, `3`).
    SignerKeyCommitment,
    /// Optional post-quantum rotation anchor slot (`"pq_rotation_anchor"`, `4`).
    PqRotationAnchor,
    /// Optional public single-use presence-confirmation ticket slot (`"presence_ticket"`, `5`).
    PresenceTicket,
    /// Optional memory-only transport authentication token slot (`"session_auth_token"`, `6`).
    SessionAuthToken,
}

/// Two-arm boundary admission return type for [`WalletInputSlot`].
pub type WalletInputSlotAdmissionReturn = Result<WalletInputSlot, WalletDeclarationError>;

/// Closed output-slot identifier naming every slot on [`super::WalletOutput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletOutputSlot {
    /// Verified external wallet session binding output slot (`"verified_session_binding"`, `1`).
    VerifiedSessionBinding,
    /// Optional emitted move-only `SignedIntentProduct` output slot (`"signed_intent"`, `2`).
    SignedIntent,
}

/// Two-arm boundary admission return type for [`WalletOutputSlot`].
pub type WalletOutputSlotAdmissionReturn = Result<WalletOutputSlot, WalletDeclarationError>;

/// Closed form property inherited from input slots onto output slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletInheritedProperty {
    /// External wallet member identifier (`"wallet_member"`, `1`).
    WalletMember,
    /// `CAIP-2` chain namespace (`"caip2_namespace"`, `2`).
    Caip2Namespace,
    /// Principal width form descriptor (`"principal_form"`, `3`).
    PrincipalForm,
    /// External wallet signing protocol (`"signing_protocol"`, `4`).
    SigningProtocol,
    /// Emitted `SignedIntentFormDescriptor` (`"emitted_signed_intent_form"`, `5`).
    EmittedSignedIntentForm,
}

/// Two-arm boundary admission return type for [`WalletInheritedProperty`].
pub type WalletInheritedPropertyAdmissionReturn =
    Result<WalletInheritedProperty, WalletDeclarationError>;

/// Closed identifier naming every required non-empty set across access scope, plan params, and declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletRequiredDeclarationSet {
    /// Non-empty set of accepted [`WalletOperationKind`] values (`1`).
    AcceptedOperations,
    /// Non-empty set of accepted [`WalletSessionFormDescriptor`] values (`2`).
    AcceptedSessionForms,
    /// Non-empty set of accepted [`WalletSigningRequestFormDescriptor`] values (`3`).
    AcceptedSigningRequestForms,
    /// Non-empty set of accepted handshake key-commitment forms (`4`).
    AcceptedSignerCommitmentForms,
    /// Non-empty set of emitted signed-intent forms (`5`).
    EmittedSignedIntentForms,
    /// Non-empty set of supported signature schemes (`6`).
    SupportedSigningSchemes,
    /// Non-empty set of required cross-slot relations (`7`).
    RequiredCrossSlotRelations,
    /// Non-empty set of output inheritance rules (`8`).
    OutputInheritanceRules,
    /// Non-empty set of allowed `CAIP-2` chain identifiers (`9`).
    AllowedChains,
    /// Non-empty set of allowed `CAIP-10` signer accounts (`10`).
    AllowedAccounts,
    /// Non-empty set of allowed target contract principals (`11`).
    AllowedContracts,
    /// Non-empty set of allowed intent action kinds (`12`).
    AllowedActions,
}

/// Two-arm boundary admission return type for [`WalletRequiredDeclarationSet`].
pub type WalletRequiredDeclarationSetAdmissionReturn =
    Result<WalletRequiredDeclarationSet, WalletDeclarationError>;

/// Closed cross-slot invariant enforced across wallet inputs, plans, and outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletCrossSlotRelation {
    /// Session binding and signing request agree on `CAIP-2` chain ID and `CAIP-10` signer account (`1`).
    SessionAndRequestAgreeOnChainAndAccount,
    /// Signer key-commitment form admits the expected signing scheme (`2`).
    SignerCommitmentAdmitsExpectedScheme,
    /// `Chain_PQ` and `RotatePqKeyCommitment` enforce `ML-DSA-87`-only signer authority (`3`).
    ChainPqAndRotationEnforceMlDsa87Authority,
    /// Target contract and action kind remain within the holder's scoped allowlists (`4`).
    TargetAndActionWithinHolderAccessScope,
    /// Optional single-use and secret slots uphold signing-only secret isolation (`5`).
    SingleUseAndSecretSlotsEnforceSigningOnlyIsolation,
    /// Emitted `SignedIntentProduct` preserves all unsigned fields unchanged (`6`).
    SignedIntentPreservesUnsignedFieldsUnchanged,
}

/// Two-arm boundary admission return type for [`WalletCrossSlotRelation`].
pub type WalletCrossSlotRelationAdmissionReturn =
    Result<WalletCrossSlotRelation, WalletDeclarationError>;

/// Closed inner family kind admissible from `wallet-port` declarations (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletInnerFamilyKind {
    /// Upstream stateless `signature-port` verification family (`"signature"`, `1`).
    Signature,
}

/// Two-arm boundary admission return type for [`WalletInnerFamilyKind`].
pub type WalletInnerFamilyKindAdmissionReturn =
    Result<WalletInnerFamilyKind, WalletDeclarationError>;

/// Closed effect posture declaring that `wallet-port` performs zero irreversible ledger or custody mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletEffectPosture {
    /// Signing-only non-irreversible posture with zero `reconcile` surface (`1`).
    SigningOnlyNonIrreversible,
}

/// Two-arm boundary admission return type for [`WalletEffectPosture`].
pub type WalletEffectPostureAdmissionReturn = Result<WalletEffectPosture, WalletDeclarationError>;

/// Closed crash-repetition posture for signing-only external wallet prompts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletCrashRepetition {
    /// Side-effect-free external signing prompt safely repeatable after crash (`1`).
    SideEffectFreePromptRepeatable,
}

/// Two-arm boundary admission return type for [`WalletCrashRepetition`].
pub type WalletCrashRepetitionAdmissionReturn =
    Result<WalletCrashRepetition, WalletDeclarationError>;

/// Closed bounded form descriptor for [`super::WalletSessionBinding`], excluding `Eip1193` + `ChainPq` by construction (`BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSessionFormDescriptor {
    /// `EIP-1193` browser-provider session on `Base` `eip155` using `EIP-712` (`"wallet_session_eip1193_base_eip712"`, `1`).
    Eip1193BaseEip712,
    /// `WalletConnect v2` session on `Base` `eip155` using `EIP-712` (`"wallet_session_walletconnect_base_eip712"`, `2`).
    WalletConnectBaseEip712,
    /// `WalletConnect v2` session on `Chain_PQ` `chainpq` using `ct_signIntent` (`"wallet_session_walletconnect_chainpq_ct_sign_intent"`, `3`).
    WalletConnectChainPqSignIntent,
}

/// Two-arm boundary admission return type for [`WalletSessionFormDescriptor`].
pub type WalletSessionFormDescriptorAdmissionReturn =
    Result<WalletSessionFormDescriptor, WalletDeclarationError>;

/// Two-arm resolution return type for [`WalletSessionFormDescriptor::resolve`].
pub type WalletSessionFormResolveReturn =
    Result<WalletSessionFormDescriptor, WalletDeclarationError>;

/// Closed bounded form descriptor for [`super::WalletSigningRequest`] (`BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletSigningRequestFormDescriptor {
    /// `Base` `eip155` `EIP-712` signing request (`"wallet_signing_request_base_eip712"`, `1`).
    BaseEip712,
    /// `Chain_PQ` `chainpq` `ct_signIntent` `ML-DSA-87` signing request (`"wallet_signing_request_chainpq_ct_sign_intent"`, `2`).
    ChainPqSignIntent,
}

/// Two-arm boundary admission return type for [`WalletSigningRequestFormDescriptor`].
pub type WalletSigningRequestFormDescriptorAdmissionReturn =
    Result<WalletSigningRequestFormDescriptor, WalletDeclarationError>;
