//! Public constants, closed-set identifiers, boundary admission return aliases, and re-exports for [`super`].

pub use super::interface_descriptors::{
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalFormValidationReturn, IpcEndpointLabel,
    IpcEndpointLabelConstructorParams, IpcEndpointLabelReturn, IpcFrameBoundFormDescriptor,
    IpcFrameBoundValidationReturn, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeFormValidationReturn, IpcMemberDeclaration,
    IpcMemberDeclarationConstructorParams, IpcMemberDeclarationReturn, IpcPlanParameters,
    IpcPlanParametersConstructorParams, IpcPlanParametersReturn,
    IpcPresenceNonceEncodedLengthReturn, IpcPresenceNonceFormDescriptor,
    IpcPresenceNonceFormValidationReturn, IpcPresenceNonceSingleUseFormReturn,
    IpcPresenceReceiptEncodedLengthReturn, IpcPresenceReceiptFormDescriptor,
    IpcSlotInheritanceRule, PreParseFrameSizeCheckParams, PreParseFrameSizeCheckReturn,
};
pub use super::interface_error::IpcDeclarationError;
pub use super::interface_products::{
    IpcControlPrincipalConstructorParams, IpcControlPrincipalDecodeReceiptReturn,
    IpcControlPrincipalMetadataDecodeReturn, IpcControlPrincipalMetadataView,
    IpcControlPrincipalProduct, IpcControlPrincipalReceiptParams, IpcControlPrincipalTryNewReturn,
    IpcControlPrincipalView, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeDecodeReceiptReturn, IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams,
    IpcFrameEnvelopeTryNewReturn, IpcFrameEnvelopeView, IpcFrameFingerprintParams,
    IpcInputFingerprintReturn, IpcKeyedDigestReturn, IpcPresenceReceiptConstructorParams,
    IpcPresenceReceiptDecodeReceiptReturn, IpcPresenceReceiptParams, IpcPresenceReceiptProduct,
    IpcPresenceReceiptTryNewReturn, IpcPresenceReceiptView, IpcProductKeyedDigestParams,
    PresenceNonceDecodeReceiptReturn, PresenceNonceKeyedDigestParams, PresenceNonceReceiptParams,
    PresenceNonceView, RawIpcControlPrincipalMetadataDecodeParams, RawIpcFrameEnvelopeDecodeParams,
    RawIpcPresenceReceiptDecodeParams, RawPresenceNonceDecodeParams, SingleUsePresenceNonce,
    SingleUsePresenceNonceCommitError, SingleUsePresenceNonceCommitOutcome,
    SingleUsePresenceNonceCommitReturn, SingleUsePresenceNonceConstructorParams,
    SingleUsePresenceNonceTryNewReturn,
};

/// Single leading `u8` additive encoding-version discriminant ahead of every canonical boundary product encoding (`1`).
pub const IPC_ENCODING_VERSION_TAG_BYTES: usize = 1;

/// Big-endian `u32` wire frame length prefix evaluated strictly before parsing untrusted frame bytes (`4`).
pub const IPC_FRAME_LENGTH_PREFIX_BYTES: usize = 4;

/// Exact fixed `V1` frame envelope header width when no `StageIdempotencyKey` is attached (`41`).
pub const IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES: usize = 41;

/// Exact fixed `V1` `StageIdempotencyKey` wire block width (`105`).
pub const IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES: usize = 105;

/// Exact maximum `V1` frame envelope header width when a mutation carries `StageIdempotencyKey` (`146`).
pub const IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES: usize = 146;

/// Minimum admissible pre-parse frame bound strictly above `IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES` (`256`).
pub const MIN_PRE_PARSE_FRAME_BYTES: u32 = 256;

/// Hard protocol ceiling on pre-parse IPC frame bounds matching `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` (`1_048_576`, 1 MiB).
pub const MAX_PRE_PARSE_FRAME_BYTES: u32 = 1_048_576;

/// Exact maximum opaque canonical payload body length inside an [`IpcFrameEnvelopeProduct`] (`1_048_430`).
pub const MAX_IPC_PAYLOAD_BODY_BYTES: usize = 1_048_430;

/// Inclusive minimum declared depth for bounded outside-fed inbound IPC frame queues (`1`).
pub const MIN_INBOUND_QUEUE_DEPTH: u16 = 1;

/// Inclusive maximum declared depth for bounded outside-fed inbound IPC frame queues (`1_024`).
pub const MAX_INBOUND_QUEUE_DEPTH: u16 = 1_024;

/// Inclusive minimum byte length (`256`-bit entropy floor) of single-use `XA-02` local-presence confirmation nonces (`32`).
pub const MIN_PRESENCE_NONCE_BYTES: usize = 32;

/// Inclusive maximum byte length (`512`-bit ceiling) of single-use `XA-02` local-presence confirmation nonces (`64`).
pub const MAX_PRESENCE_NONCE_BYTES: usize = 64;

/// Inclusive minimum interactive `XA-02` local-presence confirmation lifetime in milliseconds (`5_000`, 5 s).
pub const MIN_PRESENCE_CONFIRMATION_TTL_MILLIS: u64 = 5_000;

/// Inclusive maximum interactive `XA-02` local-presence confirmation lifetime in milliseconds (`300_000`, 5 min).
pub const MAX_PRESENCE_CONFIRMATION_TTL_MILLIS: u64 = 300_000;

/// Inclusive minimum byte length (`256`-bit floor) for memory-only `VerificationSecret` control tokens (`32`).
pub const MIN_CONTROL_AUTH_TOKEN_BYTES: usize = 32;

/// Inclusive maximum byte length (`512`-bit ceiling) for memory-only `VerificationSecret` control tokens (`64`).
pub const MAX_CONTROL_AUTH_TOKEN_BYTES: usize = 64;

/// Inclusive minimum per-call process-boundary deadline in milliseconds admitted by [`IpcPlanParameters`] (`100`).
pub const MIN_IPC_DEADLINE_MILLIS: u64 = 100;

/// Inclusive maximum per-call process-boundary deadline in milliseconds admitted by [`IpcPlanParameters`] (`60_000`).
pub const MAX_IPC_DEADLINE_MILLIS: u64 = 60_000;

/// Inclusive maximum length in bytes of a validated logical [`IpcEndpointLabel`] (`128`).
pub const MAX_IPC_ENDPOINT_LABEL_BYTES: usize = 128;

/// Header byte width `[product_kind_tag, form_descriptor.wire_code()]` in keyed-digest transcripts (`2`).
pub const IPC_DIGEST_HEADER_BYTES: usize = 2;

/// Little-endian `u32` length-prefix byte width in keyed-digest transcripts (`4`).
pub const IPC_DIGEST_LENGTH_PREFIX_BYTES: usize = 4;

/// Inclusive maximum caller-supplied `context` byte length accepted by declaration `keyed_digest` methods (`32_768`, 32 KiB).
pub const MAX_IPC_DIGEST_CONTEXT_BYTES: usize = 32_768;

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` for `ipc-port/declaration` product digests (`43` bytes).
pub const IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.ipc-port.declaration.digest.v1";

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` for [`IpcFrameEnvelopeProduct::input_fingerprint`] (`39` bytes).
pub const IPC_FRAME_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.ipc-port.frame-envelope.v1";

pub(super) type InternalAdmissionReturn<T> = Result<T, IpcDeclarationError>;

/// Closed identifier typing unknown-name, unknown-wire-code, empty-declaration-set, and receipt-form-mismatch refusals in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, `1_u8`).
    Domain,
    /// Closed `ipc-port` member identifier set (`"ipc_identifier"`, `2_u8`).
    IpcIdentifier,
    /// Additive canonical encoding version set (`"encoding_version"`, `3_u8`).
    EncodingVersion,
    /// Inbound vs outbound IPC frame direction set (`"frame_direction"`, `4_u8`).
    FrameDirection,
    /// Least-authority caller tier set (`"caller_authority_tier"`, `5_u8`).
    CallerAuthorityTier,
    /// Control-principal authentication mechanism set (`"principal_auth_mechanism"`, `6_u8`).
    PrincipalAuthMechanism,
    /// Daemon-owned interactive `XA-02` local-presence surface set (`"presence_confirmation_surface"`, `7_u8`).
    PresenceConfirmationSurface,
    /// Closed local IPC operation identifier set (`"ipc_operation"`, `8_u8`).
    IpcOperation,
    /// Closed `XA-09` supply-chain threat surface set (`"supply_chain_threat"`, `9_u8`).
    SupplyChainThreat,
    /// Named `ipc-port` input/output slot set (`"slot_kind"`, `10_u8`).
    SlotKind,
    /// Input-to-output inherited property tag set (`"inherited_property"`, `11_u8`).
    InheritedProperty,
    /// Required cross-slot invariant relation set (`"cross_slot_relation"`, `12_u8`).
    CrossSlotRelation,
    /// Pre-parse frame bound form descriptor domain (`"frame_bound_form"`, `13_u8`).
    FrameBoundForm,
    /// Control-principal form descriptor domain (`"control_principal_form"`, `14_u8`).
    ControlPrincipalForm,
    /// Single-use presence-nonce form descriptor domain (`"presence_nonce_form"`, `15_u8`).
    PresenceNonceForm,
    /// Presence-receipt form descriptor domain (`"presence_receipt_form"`, `16_u8`).
    PresenceReceiptForm,
    /// Framed operation envelope form descriptor domain (`"frame_envelope_form"`, `17_u8`).
    FrameEnvelopeForm,
}

/// Two-arm boundary admission return type for [`IpcDeclarationDomain`].
pub type IpcDeclarationDomainAdmissionReturn = Result<IpcDeclarationDomain, IpcDeclarationError>;

/// Closed `ipc-port` family member identifier (`unix_socket`, `named_pipe`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-09, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE-TOTAL, BRANCH-IDENTIFIER-ADMIT-NAME-VALID, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-VALID
/// // Contract: IpcIdentifier round-trips canonical names and nonzero wire codes across UnixSocket and NamedPipe.
/// // Arrange: both closed IpcIdentifier variants from IpcIdentifier::ALL.
/// // Act: read name() and wire_code() and re-admit via try_from_name and try_from_wire_code.
/// // Assert: spellings equal ["unix_socket", "named_pipe"], codes equal [1, 2], and round-trips succeed.
/// use ipc_port::declaration::{IpcDeclarationError, IpcIdentifier};
///
/// // Arrange
/// let all = IpcIdentifier::ALL;
///
/// // Act
/// let names = all.map(IpcIdentifier::name);
/// let codes = all.map(IpcIdentifier::wire_code);
/// let decoded_name = IpcIdentifier::try_from_name("unix_socket")?;
/// let decoded_code = IpcIdentifier::try_from_wire_code(2)?;
///
/// // Assert
/// assert_eq!(names, ["unix_socket", "named_pipe"]);
/// assert_eq!(codes, [1, 2]);
/// assert_eq!(decoded_name, IpcIdentifier::UnixSocket);
/// assert_eq!(decoded_code, IpcIdentifier::NamedPipe);
/// Ok::<(), IpcDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcIdentifier {
    /// Local POSIX Unix domain socket adapter (`"unix_socket"`, `1_u8`).
    UnixSocket,
    /// Local Windows named pipe adapter (`"named_pipe"`, `2_u8`).
    NamedPipe,
}

/// Two-arm boundary admission return type for [`IpcIdentifier`].
pub type IpcIdentifierAdmissionReturn = Result<IpcIdentifier, IpcDeclarationError>;

/// Additive private canonical encoding version tag for `ipc-port/declaration` boundary products.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcEncodingVersion {
    /// Initial `1`-byte versioned canonical little-endian wire encoding (`"v1"`, `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`IpcEncodingVersion`].
pub type IpcEncodingVersionAdmissionReturn = Result<IpcEncodingVersion, IpcDeclarationError>;

/// Closed direction classifying untrusted outside-fed inbound IPC frames vs daemon-emitted outbound frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcFrameDirection {
    /// Untrusted caller-to-daemon inbound frame (`"inbound"`, `1_u8`).
    Inbound,
    /// Daemon-emitted outbound response frame (`"outbound"`, `2_u8`).
    Outbound,
}

/// Two-arm boundary admission return type for [`IpcFrameDirection`].
pub type IpcFrameDirectionAdmissionReturn = Result<IpcFrameDirection, IpcDeclarationError>;

/// Closed monotonically ordered least-authority caller tier (`AnyLocalCaller < ControlPrincipal < ControlPrincipalWithLocalPresence`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcCallerAuthorityTier {
    /// Any local process limited strictly to read-only package queries (`"any_local_caller"`, `1_u8`).
    AnyLocalCaller,
    /// Authenticated local control principal without interactive presence confirmation (`"control_principal"`, `2_u8`).
    ControlPrincipal,
    /// Authenticated local control principal backed by daemon-owned interactive `XA-02` presence confirmation (`"control_principal_with_local_presence"`, `3_u8`).
    ControlPrincipalWithLocalPresence,
}

/// Two-arm boundary admission return type for [`IpcCallerAuthorityTier`].
pub type IpcCallerAuthorityTierAdmissionReturn =
    Result<IpcCallerAuthorityTier, IpcDeclarationError>;

/// Closed authentication mechanism classifying how a local caller proves its authority tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcPrincipalAuthMechanism {
    /// Unauthenticated local caller restricted strictly to [`IpcCallerAuthorityTier::AnyLocalCaller`] (`"unauthenticated_local"`, `1_u8`).
    UnauthenticatedLocal,
    /// Installing-user OS peer credential verification (`"os_peer_credentials"`, `2_u8`).
    OsPeerCredentials,
    /// Holder-permissioned user-only token-file authentication carrying a memory-only secret token (`"user_only_token_file"`, `3_u8`).
    UserOnlyTokenFile,
}

/// Two-arm boundary admission return type for [`IpcPrincipalAuthMechanism`].
pub type IpcPrincipalAuthMechanismAdmissionReturn =
    Result<IpcPrincipalAuthMechanism, IpcDeclarationError>;

/// Closed daemon-owned interactive `XA-02` local-presence confirmation surfaces; IPC channels and project scripts are structurally absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcPresenceConfirmationSurface {
    /// Daemon-owned local desktop dialog (`"daemon_desktop_dialog"`, `1_u8`).
    DaemonDesktopDialog,
    /// Platform-native interactive confirmation prompt owned by the daemon (`"platform_native_prompt"`, `2_u8`).
    PlatformNativePrompt,
}

/// Two-arm boundary admission return type for [`IpcPresenceConfirmationSurface`].
pub type IpcPresenceConfirmationSurfaceAdmissionReturn =
    Result<IpcPresenceConfirmationSurface, IpcDeclarationError>;

/// Closed local IPC operation identifier partitioned across least-authority caller tiers (`1_u8..=34_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcOperationIdentifier {
    /// Read-only package resolution query (`"package.resolve"`, `1_u8`).
    PackageResolve,
    /// Read-only package status query (`"package.status"`, `2_u8`).
    PackageStatus,
    /// Control-principal health status read (`"status.health"`, `3_u8`).
    StatusHealth,
    /// Control-principal job listing read (`"status.jobs"`, `4_u8`).
    StatusJobs,
    /// Control-principal archive status read (`"status.archive"`, `5_u8`).
    StatusArchive,
    /// Control-principal storage footprint read (`"status.footprint"`, `6_u8`).
    StatusFootprint,
    /// Control-principal independence check read (`"status.independence"`, `7_u8`).
    StatusIndependence,
    /// Control-principal diagnostics read (`"status.diagnostics"`, `8_u8`).
    StatusDiagnostics,
    /// Control-principal settings schema read (`"settings.schema"`, `9_u8`).
    SettingsSchema,
    /// Control-principal secret-free settings value read (`"settings.get"`, `10_u8`).
    SettingsGet,
    /// Control-principal secret-free settings export (`"settings.export"`, `11_u8`).
    SettingsExport,
    /// Control-principal mutating job repair operation (`"job.repair"`, `12_u8`).
    JobRepair,
    /// Control-principal unprotected settings mutation (`"settings.set_unprotected"`, `13_u8`).
    SettingsSetUnprotected,
    /// Control-principal unprotected settings reset (`"settings.reset_unprotected"`, `14_u8`).
    SettingsResetUnprotected,
    /// Presence-required settings mutation (`"settings.set_presence_required"`, `15_u8`).
    SettingsSetPresenceRequired,
    /// Presence-required settings reset (`"settings.reset_presence_required"`, `16_u8`).
    SettingsResetPresenceRequired,
    /// Presence-required settings import (`"settings.import"`, `17_u8`).
    SettingsImport,
    /// Presence-required job cancellation (`"job.cancel"`, `18_u8`).
    JobCancel,
    /// Presence-required identity creation (`"identity.create"`, `19_u8`).
    IdentityCreate,
    /// Presence-required identity import (`"identity.import"`, `20_u8`).
    IdentityImport,
    /// Presence-required post-quantum commitment rotation (`"identity.rotate_pq_commitment"`, `21_u8`).
    IdentityRotatePqCommitment,
    /// Presence-required envelope key registration (`"identity.register_envelope_keys"`, `22_u8`).
    IdentityRegisterEnvelopeKeys,
    /// Presence-required wallet connection (`"identity.connect_wallet"`, `23_u8`).
    IdentityConnectWallet,
    /// Presence-required identity export (`"identity.export"`, `24_u8`).
    IdentityExport,
    /// Presence-required custody upgrade (`"identity.upgrade_custody"`, `25_u8`).
    IdentityUpgradeCustody,
    /// Presence-required device pairing (`"device.pair"`, `26_u8`).
    DevicePair,
    /// Presence-required device admission (`"device.admit"`, `27_u8`).
    DeviceAdmit,
    /// Presence-required device rescoping (`"device.rescope"`, `28_u8`).
    DeviceRescope,
    /// Presence-required device revocation (`"device.revoke"`, `29_u8`).
    DeviceRevoke,
    /// Presence-required entitlement acquisition (`"entitlement.acquire"`, `30_u8`).
    EntitlementAcquire,
    /// Presence-required entitlement transfer (`"entitlement.transfer"`, `31_u8`).
    EntitlementTransfer,
    /// Presence-required package publication (`"publish.package"`, `32_u8`).
    PublishPackage,
    /// Presence-required claim submission (`"claim.submit"`, `33_u8`).
    ClaimSubmit,
    /// Presence-required administrative uninstall (`"admin.uninstall"`, `34_u8`).
    AdminUninstall,
}

/// Two-arm boundary admission return type for [`IpcOperationIdentifier`].
pub type IpcOperationIdentifierAdmissionReturn =
    Result<IpcOperationIdentifier, IpcDeclarationError>;

/// Closed `XA-09` developer-machine supply-chain threat surface countered by `ipc-port` controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcSupplyChainThreatKind {
    /// Same-user process attempting control-principal escalation (`"same_user_process_escalation"`, `1_u8`).
    SameUserProcessEscalation,
    /// Local privilege escalation across authority tiers (`"local_privilege_escalation"`, `2_u8`).
    LocalPrivilegeEscalation,
    /// Untrusted oversized or malformed IPC frame abuse (`"untrusted_frame_abuse"`, `3_u8`).
    UntrustedFrameAbuse,
    /// Replay or IPC-origin forgery of interactive `XA-02` presence confirmation (`"presence_replay_or_forgery"`, `4_u8`).
    PresenceReplayOrForgery,
}

/// Two-arm boundary admission return type for [`IpcSupplyChainThreatKind`].
pub type IpcSupplyChainThreatKindAdmissionReturn =
    Result<IpcSupplyChainThreatKind, IpcDeclarationError>;

/// Named input and output slots for `ipc-port` member declarations and acceptance checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcSlotIdentifier {
    /// Inbound untrusted caller frame slot (`"inbound_frame"`, `1_u8`).
    InboundFrame,
    /// Authenticated caller principal slot (`"caller_principal"`, `2_u8`).
    CallerPrincipal,
    /// Single-use daemon-owned presence nonce slot (`"presence_nonce"`, `3_u8`).
    PresenceNonce,
    /// Confirmed daemon-owned presence receipt slot (`"presence_receipt"`, `4_u8`).
    PresenceReceipt,
    /// Daemon-emitted outbound frame slot (`"outbound_frame"`, `5_u8`).
    OutboundFrame,
}

/// Two-arm boundary admission return type for [`IpcSlotIdentifier`].
pub type IpcSlotIdentifierAdmissionReturn = Result<IpcSlotIdentifier, IpcDeclarationError>;

/// Input-to-output form property inheritance tags carried in [`IpcSlotInheritanceRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcInheritedPropertyKind {
    /// Pre-parse frame size bound inheritance (`"frame_size_bound"`, `1_u8`).
    FrameSizeBound,
    /// Caller authority tier inheritance (`"caller_authority_tier"`, `2_u8`).
    CallerAuthorityTier,
    /// Principal identity form inheritance (`"principal_identity_form"`, `3_u8`).
    PrincipalIdentityForm,
    /// Interactive presence confirmation surface inheritance (`"presence_confirmation_surface"`, `4_u8`).
    PresenceConfirmationSurface,
    /// `RO-04` correlation identity inheritance (`"correlation_identity"`, `5_u8`).
    CorrelationIdentity,
}

/// Two-arm boundary admission return type for [`IpcInheritedPropertyKind`].
pub type IpcInheritedPropertyKindAdmissionReturn =
    Result<IpcInheritedPropertyKind, IpcDeclarationError>;

/// Required cross-slot invariants enforced by `ipc-port/acceptance` and the pre-run DAG fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcCrossSlotRelation {
    /// Inbound frame authority tier is bounded by caller principal tier (`"inbound_frame_tier_bounded_by_caller_principal"`, `1_u8`).
    InboundFrameTierBoundedByCallerPrincipal,
    /// Presence-required frames require both presence nonce and presence receipt (`"presence_required_frame_requires_nonce_and_receipt"`, `2_u8`).
    PresenceRequiredFrameRequiresNonceAndReceipt,
    /// Presence receipt principal form matches the authenticated caller principal form (`"presence_receipt_matches_caller_principal_form"`, `3_u8`).
    PresenceReceiptMatchesCallerPrincipalForm,
    /// Outbound frame size is bounded by the declared outbound pre-parse ceiling (`"outbound_frame_bounded_by_declared_ceiling"`, `4_u8`).
    OutboundFrameBoundedByDeclaredCeiling,
}

/// Two-arm boundary admission return type for [`IpcCrossSlotRelation`].
pub type IpcCrossSlotRelationAdmissionReturn = Result<IpcCrossSlotRelation, IpcDeclarationError>;
