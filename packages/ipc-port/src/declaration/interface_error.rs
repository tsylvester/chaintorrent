//! Uniquely owned, secret-free, thread-safe typed error surface [`IpcDeclarationError`] for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseWrapperError};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use super::interface::{
    IpcCallerAuthorityTier, IpcCrossSlotRelation, IpcDeclarationDomain, IpcFrameDirection,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
    IpcSlotIdentifier, IpcSupplyChainThreatKind,
};

/// Uniquely owned, secret-free, thread-safe typed error returned across all `ipc-port/declaration` validation, encoding, decoding, and declaration boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcDeclarationError {
    /// Boundary text failed to match any closed canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain whose canonical name lookup failed.
        domain: IpcDeclarationDomain,
    },
    /// Boundary wire byte (`0_u8` or out-of-range) failed to match any closed variant in `domain`.
    UnknownWireCode {
        /// Closed domain whose wire-code lookup failed.
        domain: IpcDeclarationDomain,
        /// Unrecognized wire byte encountered at the boundary.
        wire_code: u8,
    },
    /// Raw canonical encoding slice was empty (`0` bytes).
    EmptyEncodedBytes,
    /// Leading encoding-version byte did not match any supported [`super::IpcEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized leading encoding-version wire byte.
        version_tag: u8,
    },
    /// Raw canonical encoding slice ended before the minimum expected byte width.
    TruncatedEncoding {
        /// Minimum expected byte width for the canonical structure being decoded.
        expected_min_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Raw canonical encoding slice carried unconsumed bytes past the exact canonical boundary.
    TrailingBytes {
        /// Exact expected canonical byte length.
        expected_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Canonical boolean byte lay outside `{0_u8, 1_u8}`.
    InvalidBooleanFlag {
        /// Offending non-boolean wire byte.
        flag_byte: u8,
    },
    /// Pre-parse frame length check received a zero-byte frame (`0`).
    EmptyFrame,
    /// Pre-parse frame size bound lay outside `MIN_PRE_PARSE_FRAME_BYTES..=MAX_PRE_PARSE_FRAME_BYTES`.
    FrameBoundOutOfRange {
        /// Frame direction whose bound was invalid.
        direction: IpcFrameDirection,
        /// Rejected frame bound in bytes.
        bound_bytes: u32,
        /// Inclusive minimum admissible frame bound in bytes.
        min_bytes: u32,
        /// Inclusive maximum admissible frame bound in bytes.
        max_bytes: u32,
    },
    /// Declared inbound queue depth lay outside `MIN_INBOUND_QUEUE_DEPTH..=MAX_INBOUND_QUEUE_DEPTH`.
    InboundQueueDepthOutOfRange {
        /// Rejected queue depth.
        depth: u16,
        /// Inclusive minimum admissible queue depth.
        min_depth: u16,
        /// Inclusive maximum admissible queue depth.
        max_depth: u16,
    },
    /// Declared or observed wire frame byte length exceeded the pre-parse ceiling for `direction`.
    FrameSizeExceedsPreParseBound {
        /// Frame direction checked against its pre-parse bound.
        direction: IpcFrameDirection,
        /// Actual or declared wire frame length in bytes.
        actual_bytes: u32,
        /// Maximum permitted pre-parse bound in bytes.
        max_bound_bytes: u32,
    },
    /// Frame envelope payload body length exceeded `MAX_IPC_PAYLOAD_BODY_BYTES`.
    PayloadBodyExceedsCeiling {
        /// Actual payload body byte length.
        actual_bytes: usize,
        /// Maximum permitted payload body byte length.
        max_bytes: usize,
    },
    /// Logical endpoint label was empty (`0` bytes).
    EmptyEndpointLabel,
    /// Logical endpoint label length exceeded `MAX_IPC_ENDPOINT_LABEL_BYTES`.
    EndpointLabelExceedsMaximum {
        /// Actual byte length of the rejected endpoint label.
        actual_bytes: usize,
        /// Maximum permitted byte length (`128`).
        max_bytes: usize,
    },
    /// Logical endpoint label contained a byte outside ASCII `[a-zA-Z0-9._-]`.
    InvalidEndpointLabelByte {
        /// Lowest offending zero-based byte index.
        byte_index: usize,
    },
    /// Logical endpoint label began or ended with `'.'` or contained `".."`.
    EndpointLabelTraversalRefused,
    /// Per-call IPC deadline lay outside `MIN_IPC_DEADLINE_MILLIS..=MAX_IPC_DEADLINE_MILLIS`.
    RequestDeadlineOutOfRange {
        /// Rejected deadline in milliseconds.
        deadline_millis: u64,
        /// Inclusive minimum admissible deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum admissible deadline in milliseconds.
        max_millis: u64,
    },
    /// Token-file control principal form declared a secret material kind other than `SecretMaterialKind::VerificationSecret`.
    ControlTokenMaterialKindInvalid {
        /// Rejected secret material kind.
        actual_kind: SecretMaterialKind,
    },
    /// Token-file control secret byte length lay outside `MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES`.
    ControlTokenLengthOutOfRange {
        /// Rejected declared token byte length.
        declared_bytes: usize,
        /// Inclusive minimum admissible token byte length (`32`).
        min_bytes: usize,
        /// Inclusive maximum admissible token byte length (`64`).
        max_bytes: usize,
    },
    /// Requested caller authority tier exceeded the form descriptor's declared maximum tier.
    AuthorityTierExceedsFormMaximum {
        /// Requested authority tier.
        requested_tier: IpcCallerAuthorityTier,
        /// Maximum authority tier admitted by the form descriptor.
        max_tier: IpcCallerAuthorityTier,
    },
    /// Supplied or encoded authentication mechanism disagreed with the accepted form descriptor.
    AuthMechanismMismatch {
        /// Authentication mechanism required by the form descriptor.
        expected: IpcPrincipalAuthMechanism,
        /// Authentication mechanism supplied or decoded.
        actual: IpcPrincipalAuthMechanism,
    },
    /// Authentication mechanism does not admit the requested caller authority tier.
    AuthMechanismRefusesAuthorityTier {
        /// Authentication mechanism that refused the tier.
        mechanism: IpcPrincipalAuthMechanism,
        /// Requested authority tier refused by `mechanism`.
        tier: IpcCallerAuthorityTier,
    },
    /// IPC operation requires a higher caller authority tier than the caller or handle permits.
    OperationExceedsAuthorityTier {
        /// Offending IPC operation identifier.
        operation: IpcOperationIdentifier,
        /// Minimum caller authority tier required by `operation`.
        required_tier: IpcCallerAuthorityTier,
        /// Actual caller or handle authority tier.
        actual_tier: IpcCallerAuthorityTier,
    },
    /// `PackageCallerOnly` form received a `Some(PrincipalId)` value.
    UnexpectedPrincipalForPackageCaller,
    /// Control-principal form (`ControlPrincipalPeerCreds` or `ControlPrincipalTokenFile`) lacked a required `PrincipalId`.
    MissingPrincipalForControlCaller,
    /// Caller principal form descriptor disagreed with the form descriptor's declared `principal_form`.
    PrincipalFormMismatch {
        /// Expected caller principal form descriptor.
        expected: PrincipalIdFormDescriptor,
        /// Actual supplied or decoded principal form descriptor.
        actual: PrincipalIdFormDescriptor,
    },
    /// Non-token-file authentication mechanism received a secret auth token.
    UnexpectedAuthTokenForMechanism {
        /// Authentication mechanism that forbids carrying a secret auth token.
        mechanism: IpcPrincipalAuthMechanism,
    },
    /// `ControlPrincipalTokenFile` lacked a required memory-only `VerificationSecret` auth token.
    MissingAuthTokenForTokenFile,
    /// Supplied `SecretWrapper` auth token form descriptor disagreed with the declared `token_secret_form`.
    AuthTokenFormMismatch {
        /// Expected token `SecretFormDescriptor`.
        expected: SecretFormDescriptor,
        /// Actual token `SecretFormDescriptor`.
        actual: SecretFormDescriptor,
    },
    /// Presence confirmation nonce byte length lay outside `MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES` or disagreed with form length.
    PresenceNonceLengthOutOfRange {
        /// Rejected nonce byte length.
        declared_bytes: usize,
        /// Inclusive minimum admissible nonce byte length.
        min_bytes: usize,
        /// Inclusive maximum admissible nonce byte length.
        max_bytes: usize,
    },
    /// Interactive presence confirmation TTL lay outside `MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=MAX_PRESENCE_CONFIRMATION_TTL_MILLIS`.
    PresenceTtlOutOfRange {
        /// Rejected TTL in milliseconds.
        ttl_millis: u64,
        /// Inclusive minimum admissible TTL in milliseconds.
        min_millis: u64,
        /// Inclusive maximum admissible TTL in milliseconds.
        max_millis: u64,
    },
    /// Operation supplied to a presence nonce or presence receipt does not require interactive `XA-02` local presence.
    OperationDoesNotRequireLocalPresence {
        /// Offending IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Supplied or decoded confirmation surface disagreed with the accepted form descriptor.
    PresenceSurfaceMismatch {
        /// Expected daemon-owned interactive confirmation surface.
        expected: IpcPresenceConfirmationSurface,
        /// Actual supplied or decoded confirmation surface.
        actual: IpcPresenceConfirmationSurface,
    },
    /// Correlation identifier was all-zero (`[0_u8; 32]`).
    ZeroCorrelationId,
    /// Presence confirmation nonce bytes were all-zero.
    ZeroPresenceNonce,
    /// Presence receipt `nonce_digest` was all-zero (`[0_u8; 64]`).
    ZeroNonceDigest,
    /// Issue or confirmation timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroTimestamp,
    /// Presence nonce `expires_at_unix_millis` was not strictly greater than `issued_at_unix_millis`.
    PresenceExpiryNotAfterIssue {
        /// Issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Expiry timestamp in Unix milliseconds.
        expires_at_unix_millis: u64,
    },
    /// Presence nonce lifetime (`expires_at - issued_at`) exceeded the form descriptor's `max_ttl_millis`.
    PresenceLifetimeExceedsFormTtl {
        /// Actual nonce lifetime in milliseconds.
        actual_ttl_millis: u64,
        /// Form descriptor maximum TTL in milliseconds.
        max_ttl_millis: u64,
    },
    /// Presence receipt reported `consent_trace_recorded == false`.
    ConsentTraceNotRecorded,
    /// `SingleUsePresenceNonce::commit` refused a disallowed commit mode (such as `HolderAssistedGrantEmission`).
    PresenceNonceCommitModeRefused {
        /// Refused single-use commit mode.
        mode: SingleUseCommitMode,
    },
    /// Receipt decoder observed a product or wire form descriptor disagreeing with `accepted_form`.
    ReceiptFormMismatch {
        /// Closed form-descriptor domain whose receipt conformance check failed.
        domain: IpcDeclarationDomain,
    },
    /// Frame direction disagreed with the accepted frame envelope form descriptor.
    FrameDirectionMismatch {
        /// Expected frame direction.
        expected: IpcFrameDirection,
        /// Actual supplied or decoded frame direction.
        actual: IpcFrameDirection,
    },
    /// `IpcFrameEnvelopeFormDescriptor` declared `requires_idempotency_key == true` under `AnyLocalCaller`.
    IdempotencyKeyNotPermittedForAnyLocalCaller,
    /// Operation mutation classification disagreed with `form_descriptor.requires_idempotency_key()`.
    IdempotencyKeyPolicyMismatch {
        /// Operation whose mutation classification disagreed with the form.
        operation: IpcOperationIdentifier,
        /// Whether the form descriptor required an idempotency key.
        form_requires_key: bool,
    },
    /// Mutating operation envelope lacked a required `StageIdempotencyKey`.
    MissingIdempotencyKeyForMutatingOperation {
        /// Mutating operation missing its `StageIdempotencyKey`.
        operation: IpcOperationIdentifier,
    },
    /// Read-only operation envelope unexpectedly carried a `StageIdempotencyKey`.
    UnexpectedIdempotencyKeyForReadOnlyOperation {
        /// Read-only operation carrying an unexpected `StageIdempotencyKey`.
        operation: IpcOperationIdentifier,
    },
    /// Attached `StageIdempotencyKey::correlation_id()` disagreed with the frame envelope's `correlation_id`.
    IdempotencyKeyCorrelationMismatch,
    /// Caller-supplied keyed-digest `context` exceeded `MAX_IPC_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual context byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked integer arithmetic or target-width conversion overflowed.
    ArithmeticOverflow,
    /// `IpcPlanParameters` received an empty `allowed_operations` set.
    EmptyOperationSet,
    /// `IpcPlanParameters` enabled local-presence escalation with an empty `required_presence_surfaces` set.
    MissingPresenceSurfaceForEscalation,
    /// `IpcPlanParameters` supplied `required_presence_surfaces` without enabling local-presence escalation.
    UnexpectedPresenceSurfaceWithoutEscalation,
    /// `IpcPlanParameters` enabled local-presence escalation with `presence_ttl_millis: None`.
    MissingPresenceTtlForEscalation,
    /// `IpcPlanParameters` supplied `presence_ttl_millis: Some(_)` without enabling local-presence escalation.
    UnexpectedPresenceTtlWithoutEscalation,
    /// `IpcMemberDeclaration` contained an empty required declaration set for `domain`.
    EmptyDeclarationSet {
        /// Closed domain identifying which declaration set was empty.
        domain: IpcDeclarationDomain,
    },
    /// `IpcMemberDeclaration::emitted_outbound_frame_forms` contained an `Inbound` frame form descriptor.
    OutboundFrameFormMustBeOutbound,
    /// `IpcMemberDeclaration::required_cross_slot_relations` omitted a mandatory cross-slot invariant.
    MissingRequiredCrossSlotRelation {
        /// Missing mandatory cross-slot relation.
        relation: IpcCrossSlotRelation,
    },
    /// `IpcMemberDeclaration::output_inheritance_rules` contained a self-loop, outbound source, or non-output target slot.
    InvalidInheritanceRule {
        /// Offending target output slot.
        output_slot: IpcSlotIdentifier,
        /// Offending source slot.
        source_slot: IpcSlotIdentifier,
    },
    /// `IpcMemberDeclaration::countered_threats` omitted a mandatory `XA-09` supply-chain threat surface.
    MissingCounteredThreat {
        /// Missing mandatory `XA-09` supply-chain threat kind.
        threat: IpcSupplyChainThreatKind,
    },
    /// `IpcMemberDeclaration` illegally declared `performs_irreversible_effect == true`.
    IrreversibleEffectForbiddenOnIpc,
    /// `IpcMemberDeclaration` illegally declared `can_raise_runtime_refusal == false`.
    RuntimeRefusalRequiredOnIpc,
    /// `IpcMemberDeclaration` illegally declared `refusal_can_follow_own_effect == true`.
    RefusalCannotFollowNonExistentEffect,
    /// Underlying [`SecretWrapperError`] surfaced unchanged from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] surfaced unchanged from [`boundary_wrappers::single_use_wrapper`].
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] surfaced unchanged from [`boundary_wrappers::idempotency_primitives`].
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged from [`protocol_products::deployment_identity`].
    DeploymentIdentity(DeploymentIdentityError),
}
