//! Typed views, owned boundary product wrappers, commit outcomes, parameter structs, return type aliases, and family invocation envelopes for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, SettledOutputSlot,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::deployment_identity::{CompatibilitySuiteId, PrincipalId};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootProduct};

use super::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind, LifecycleHostPlatform,
    LifecycleLockScope, LifecycleLockStatus, LifecycleOperationKind, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleCommandFormDescriptor,
    LifecycleOutcomeFormDescriptor, LifecycleUnitName,
};

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting parameters shared across lifecycle products.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LifecycleProductKeyedDigestParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type LifecycleProductKeyedDigestReturn = Result<KeyedDigest, LifecycleDeclarationError>;

/// Two-arm secret-safe [`InputFingerprint`] outcome returned by `<Product>::input_fingerprint`.
pub type LifecycleProductInputFingerprintReturn =
    Result<InputFingerprint, LifecycleDeclarationError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type CheckedTranscriptDimensionsReturn =
    Result<CheckedTranscriptDimensions, LifecycleDeclarationError>;

/// Decoded typed view for a single-instance lock [`LifecycleCommandProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleLockCommandView {
    /// Lock lifecycle operation (`AcquireLock`, `ReleaseLock`, or `InspectLock`).
    pub operation: LifecycleOperationKind,
    /// Target OS host platform.
    pub host_platform: LifecycleHostPlatform,
    /// Privilege scope governing lock custody.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Single-instance lock contention scope.
    pub lock_scope: LifecycleLockScope,
    /// Holder principal bound to the lock lease.
    pub owner_principal: PrincipalId,
    /// Validated canonical lock unit name.
    pub service_unit_id: LifecycleUnitName,
    /// Authoritative monotonic lease fencing token.
    pub fencing_token: FencingToken,
    /// Lock lease TTL in milliseconds (`MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS`).
    pub lease_ttl_millis: u64,
}

/// Decoded typed view for a managed daemon service [`LifecycleCommandProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleServiceCommandView {
    /// Daemon service lifecycle operation (any operation with `target_kind() == DaemonService`).
    pub operation: LifecycleOperationKind,
    /// Target OS host platform.
    pub host_platform: LifecycleHostPlatform,
    /// Privilege scope governing service registration.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Companion lock contention scope.
    pub lock_scope: LifecycleLockScope,
    /// Holder principal bound to the daemon service.
    pub owner_principal: PrincipalId,
    /// Validated canonical OS service unit name.
    pub service_unit_id: LifecycleUnitName,
    /// Compatibility suite identifier bound to the daemon deployment.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Authenticated universal `PlaintextPublic` (`CtMerkle512_4kV1`) daemon binary commitment.
    pub binary_commitment: MerkleRootProduct,
    /// OS supervisor restart policy for the daemon service.
    pub restart_policy: LifecycleRestartPolicy,
    /// Whether boot-time auto-start is requested.
    pub enable_on_boot: bool,
    /// Authoritative monotonic lease fencing token.
    pub fencing_token: FencingToken,
    /// OS supervisor IPC operation deadline (`MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`).
    pub operation_deadline_millis: u64,
}

/// Closed decoded typed view projected from or encoded into [`LifecycleCommandProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleCommandView {
    /// Single-instance lock command view.
    SingleInstanceLock(LifecycleLockCommandView),
    /// Managed daemon service command view.
    DaemonService(LifecycleServiceCommandView),
}

/// Form-encoder input parameters for [`LifecycleCommandProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleCommandProductConstructorParams {
    /// Closed bounded form descriptor emitted by the producer.
    pub form_descriptor: LifecycleCommandFormDescriptor,
    /// Typed command view matching `form_descriptor`.
    pub view: LifecycleCommandView,
}

/// Receipt-decoder conformance parameters for [`LifecycleCommandProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleCommandProductReceiptParams {
    /// Closed bounded form descriptor accepted by the consumer.
    pub accepted_form: LifecycleCommandFormDescriptor,
}

/// Two-arm form-encoder return type for [`LifecycleCommandProduct::try_new`].
pub type LifecycleCommandProductTryNewReturn =
    Result<LifecycleCommandProduct, LifecycleDeclarationError>;

/// Two-arm receipt-decoder return type for [`LifecycleCommandProduct::decode_receipt`].
pub type LifecycleCommandProductDecodeReceiptReturn =
    Result<LifecycleCommandView, LifecycleDeclarationError>;

/// Owned lifecycle command boundary product pairing [`LifecycleCommandFormDescriptor`] with a private `V1` canonical encoding.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-COMMAND-PRODUCT-ENCODE-VALID, BRANCH-COMMAND-PRODUCT-DECODE-VALID
/// // Contract: LifecycleCommandProduct::try_new and decode_receipt round-trip a SingleInstanceLock command view.
/// // Arrange: a valid SingleInstanceLock LifecycleLockCommandView with EvmBytes20 principal and 1_000 ms lease TTL.
/// // Act: encode via LifecycleCommandProduct::try_new and decode via decode_receipt.
/// // Assert: decoded view equals the original command view.
/// use boundary_wrappers::idempotency_primitives::FencingToken;
/// use lifecycle_port::declaration::{
///     LifecycleCommandProduct, LifecycleCommandProductConstructorParams,
///     LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleDeclarationError,
///     LifecycleHostPlatform, LifecycleLockCommandView, LifecycleLockScope,
///     LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleUnitName,
///     LifecycleUnitNameConstructorParams, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })
/// .map_err(LifecycleDeclarationError::DeploymentIdentity)?;
/// let unit = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
///     name: "chaintorrent.lock".to_owned(),
/// })?;
/// let view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
///     operation: LifecycleOperationKind::AcquireLock,
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     owner_principal: principal,
///     service_unit_id: unit,
///     fencing_token: FencingToken::initial(),
///     lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
/// });
/// let form = view.form_descriptor();
///
/// // Act
/// let product = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
///     form_descriptor: form,
///     view: view.clone(),
/// })?;
/// let decoded = product.decode_receipt(LifecycleCommandProductReceiptParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), form);
/// assert_eq!(decoded, view);
/// # Ok::<(), LifecycleDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleCommandProduct {
    pub(super) form_descriptor: LifecycleCommandFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view projected from or encoded into [`SingleUseLifecycleAuthorizationProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleAuthorizationView {
    /// Closed single-use authorization kind.
    pub authorization_kind: LifecycleAuthorizationKind,
    /// Privilege scope bound by the authorization.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Lock scope bound by the authorization.
    pub lock_scope: LifecycleLockScope,
    /// Holder principal bound to the authorization.
    pub owner_principal: PrincipalId,
    /// Validated canonical OS unit or lock name bound by the authorization.
    pub service_unit_id: LifecycleUnitName,
    /// Non-zero `32`-byte single-use presence-confirmation or lock-release nonce.
    pub confirmation_nonce: [u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
    /// Minimum monotonic fencing token floor required on the companion command.
    pub minimum_fencing_token: FencingToken,
    /// Clock-issued Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub issued_at_unix_millis: u64,
}

/// Form-encoder input parameters for [`SingleUseLifecycleAuthorizationProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseLifecycleAuthorizationConstructorParams {
    /// Closed bounded form descriptor emitted by the producer.
    pub form_descriptor: LifecycleAuthorizationFormDescriptor,
    /// Typed authorization view matching `form_descriptor`.
    pub view: LifecycleAuthorizationView,
}

/// Companion command slot relation checked by [`SingleUseLifecycleAuthorizationProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleExpectedCommandRelation<'a> {
    /// Borrowed companion command product validated against `accepted_command_form`.
    pub command: &'a LifecycleCommandProduct,
    /// Closed command form descriptor required when decoding `command`.
    pub accepted_command_form: LifecycleCommandFormDescriptor,
}

/// Borrow-only standalone and relational receipt-decoder parameters for [`SingleUseLifecycleAuthorizationProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleAuthorizationReceiptParams<'a> {
    /// Closed bounded authorization form descriptor accepted by the consumer.
    pub accepted_form: LifecycleAuthorizationFormDescriptor,
    /// Optional companion command slot validated under `MatchingPrincipalUnitAndFencingFloor`.
    pub expected_command: Option<LifecycleExpectedCommandRelation<'a>>,
}

/// Two-arm form-encoder return type for [`SingleUseLifecycleAuthorizationProduct::try_new`].
pub type SingleUseLifecycleAuthorizationTryNewReturn =
    Result<SingleUseLifecycleAuthorizationProduct, LifecycleDeclarationError>;

/// Two-arm receipt-decoder return type for [`SingleUseLifecycleAuthorizationProduct::decode_receipt`].
pub type SingleUseLifecycleAuthorizationDecodeReceiptReturn =
    Result<LifecycleAuthorizationView, LifecycleDeclarationError>;

/// Move-only single-use lifecycle authorization boundary product wrapping private [`SingleUseWrapper`] custody.
pub struct SingleUseLifecycleAuthorizationProduct {
    pub(super) form_descriptor: LifecycleAuthorizationFormDescriptor,
    pub(super) wrapper: SingleUseWrapper,
}

/// Consumed commit success outcome pairing [`SingleUseCommitReceipt`] with the validated [`LifecycleAuthorizationView`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseLifecycleAuthorizationCommitOutcome {
    /// Secret-free consumption receipt returned by [`SingleUseWrapper::commit`].
    pub commit_receipt: SingleUseCommitReceipt,
    /// Validated authorization view decoded ahead of single-use consumption.
    pub authorization_view: LifecycleAuthorizationView,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`LifecycleDeclarationError`] with the unconsumed [`SingleUseLifecycleAuthorizationProduct`].
pub struct SingleUseLifecycleAuthorizationCommitError {
    pub(super) reason: LifecycleDeclarationError,
    pub(super) unconsumed: Box<SingleUseLifecycleAuthorizationProduct>,
}

/// Two-arm consuming commit return type for [`SingleUseLifecycleAuthorizationProduct::commit`].
pub type SingleUseLifecycleAuthorizationCommitReturn = Result<
    SingleUseLifecycleAuthorizationCommitOutcome,
    SingleUseLifecycleAuthorizationCommitError,
>;

/// Decoded typed view for a single-instance lock [`LifecycleOutcomeProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleLockOutcomeView {
    /// Target OS host platform inherited from command slot.
    pub host_platform: LifecycleHostPlatform,
    /// Privilege scope inherited from command slot.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Lock scope inherited from command slot.
    pub lock_scope: LifecycleLockScope,
    /// Whether this outcome is provisional (`Compensable` stage).
    pub provisional: bool,
    /// Holder principal bound to the lock lease.
    pub owner_principal: PrincipalId,
    /// Validated canonical lock unit name.
    pub service_unit_id: LifecycleUnitName,
    /// Observed single-instance lock custody status.
    pub lock_status: LifecycleLockStatus,
    /// Authoritative monotonic lease fencing token.
    pub fencing_token: FencingToken,
    /// Observation Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
}

/// Decoded typed view for a managed daemon service [`LifecycleOutcomeProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleServiceOutcomeView {
    /// Target OS host platform inherited from command slot.
    pub host_platform: LifecycleHostPlatform,
    /// Privilege scope inherited from command slot.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Lock scope inherited from command slot.
    pub lock_scope: LifecycleLockScope,
    /// Whether this outcome is provisional (`Compensable` stage).
    pub provisional: bool,
    /// Holder principal bound to the daemon service.
    pub owner_principal: PrincipalId,
    /// Validated canonical OS service unit name.
    pub service_unit_id: LifecycleUnitName,
    /// Compatibility suite identifier bound to the daemon deployment.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Wire codec declared on the outcome form for daemon binary commitments.
    pub binary_root_codec: MerkleCodecKind,
    /// Observed OS supervisor registration state.
    pub registration_state: LifecycleServiceRegistrationState,
    /// Observed OS supervisor runtime process state.
    pub runtime_state: LifecycleServiceRuntimeState,
    /// Observed OS supervisor restart policy.
    pub restart_policy: LifecycleRestartPolicy,
    /// Active authenticated `PlaintextPublic` binary commitment (`None` iff `registration_state == NotInstalled`).
    pub active_binary_commitment: Option<MerkleRootProduct>,
    /// Authoritative monotonic lease fencing token.
    pub fencing_token: FencingToken,
    /// Observation Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
}

/// Closed decoded typed view projected from or encoded into [`LifecycleOutcomeProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleOutcomeView {
    /// Single-instance lock outcome view.
    LockOutcome(LifecycleLockOutcomeView),
    /// Managed daemon service outcome view.
    ServiceOutcome(LifecycleServiceOutcomeView),
}

/// Form-encoder input parameters for [`LifecycleOutcomeProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleOutcomeProductConstructorParams {
    /// Closed bounded form descriptor emitted by the producer.
    pub form_descriptor: LifecycleOutcomeFormDescriptor,
    /// Typed outcome view matching `form_descriptor`.
    pub view: LifecycleOutcomeView,
}

/// Receipt-decoder conformance parameters for [`LifecycleOutcomeProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleOutcomeProductReceiptParams {
    /// Closed bounded form descriptor accepted by the consumer.
    pub accepted_form: LifecycleOutcomeFormDescriptor,
}

/// Durable settlement output-slot packaging parameters for [`LifecycleOutcomeProduct::to_settled_output_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleOutcomeToSettledSlotParams {
    /// Zero-based canonical slot index within the settled stage output object.
    pub slot_index: u16,
}

/// Durable settlement output-slot restoration parameters for [`LifecycleOutcomeProduct::decode_from_outcome_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifecycleOutcomeDecodeFromSlotParams<'a> {
    /// Borrowed durable settled output slot to validate and restore.
    pub slot: &'a SettledOutputSlot,
    /// Closed bounded outcome form descriptor required by the consumer.
    pub accepted_form: LifecycleOutcomeFormDescriptor,
}

/// Two-arm form-encoder return type for [`LifecycleOutcomeProduct::try_new`].
pub type LifecycleOutcomeProductTryNewReturn =
    Result<LifecycleOutcomeProduct, LifecycleDeclarationError>;

/// Two-arm receipt-decoder return type for [`LifecycleOutcomeProduct::decode_receipt`].
pub type LifecycleOutcomeProductDecodeReceiptReturn =
    Result<LifecycleOutcomeView, LifecycleDeclarationError>;

/// Two-arm durable output-slot packaging return type for [`LifecycleOutcomeProduct::to_settled_output_slot`].
pub type LifecycleOutcomeToSettledSlotReturn = Result<SettledOutputSlot, LifecycleDeclarationError>;

/// Two-arm durable output-slot restoration return type for [`LifecycleOutcomeProduct::decode_from_outcome_slot`].
pub type LifecycleOutcomeDecodeFromSlotReturn =
    Result<LifecycleOutcomeProduct, LifecycleDeclarationError>;

/// Owned lifecycle outcome boundary product pairing [`LifecycleOutcomeFormDescriptor`] with a private `V1` canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleOutcomeProduct {
    pub(super) form_descriptor: LifecycleOutcomeFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Move-only fresh family input bundle pairing a lifecycle command with an optional single-use authorization.
pub struct LifecycleFamilyInput {
    /// Primary lifecycle command boundary product.
    pub command: LifecycleCommandProduct,
    /// Optional move-only single-use presence-confirmation or lock-release authorization.
    pub authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Move-only family invocation envelope distinguishing a fresh call from a durable key-resume call.
pub enum LifecycleInvocationEnvelope {
    /// Fresh execution carrying owned lifecycle command and optional single-use authorization inputs.
    Fresh(LifecycleFamilyInput),
    /// Durable key-resume execution carrying zero fresh single-use inputs.
    ResumeByKey,
}

/// Owned family output envelope carrying the validated [`LifecycleOutcomeProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleFamilyOutput {
    /// Validated lifecycle outcome product emitted by the adapter or durable replay.
    pub outcome: LifecycleOutcomeProduct,
}
