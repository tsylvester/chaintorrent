//! Closed-set identifiers, parameterized closed-set descriptors, and boundary validation error surface for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreOperationKind, DistinctWrappingKeySlotPair, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};

/// Closed identifier classifying fresh input-bearing invocations versus key-only custody resumes.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: CredentialStoreInvocationEnvelopeKind::ALL orders Fresh and ResumeByKey by ascending Ord and nonzero tags 1..=2 with canonical snake-case names.
/// // Arrange: all closed CredentialStoreInvocationEnvelopeKind variants from ALL.
/// // Act: read name() and tag() on each variant.
/// // Assert: pairs match ("fresh", 1) and ("resume_by_key", 2) in strictly ascending Ord order.
/// use credential_store_port::port::CredentialStoreInvocationEnvelopeKind;
///
/// // Arrange
/// let all = CredentialStoreInvocationEnvelopeKind::ALL;
///
/// // Act
/// let pairs = all.map(|kind| (kind.name(), kind.tag()));
///
/// // Assert
/// assert_eq!(pairs, [("fresh", 1_u8), ("resume_by_key", 2_u8)]);
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreInvocationEnvelopeKind {
    /// Fresh invocation carrying caller-owned holder principal and optional single-use wrapping key (`"fresh"`, tag `1_u8`).
    Fresh,
    /// Key-only custody resume whose single-use wrapping key already resides in durable store custody (`"resume_by_key"`, tag `2_u8`).
    ResumeByKey,
}

/// Closed identifier classifying adapter-managed versus caller-fenced lease authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreLeaseAuthorityKind {
    /// Adapter acquires and manages its own lease grant (`"adapter_managed_lease"`, tag `1_u8`).
    AdapterManagedLease,
    /// Caller supplies an already-claimed fencing token for lapsed-lease reconciliation (`"caller_fenced_lease"`, tag `2_u8`).
    CallerFencedLease,
}

/// Parameterized closed lease authority distinguishing adapter-managed leases from caller-fenced reconciliation calls.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-LEASE-AUTHORITY-PROJECTIONS
/// // Contract: CredentialStoreLeaseAuthority projects kind() and optional FencingToken across AdapterManagedLease and CallerFencedLease.
/// // Arrange: AdapterManagedLease and CallerFencedLease carrying FencingToken::initial().
/// // Act: project kind() and fencing_token() on both variants.
/// // Assert: AdapterManagedLease yields (AdapterManagedLease, None) and CallerFencedLease yields (CallerFencedLease, Some(token)).
/// use boundary_wrappers::idempotency_primitives::FencingToken;
/// use credential_store_port::port::{
///     CredentialStoreLeaseAuthority, CredentialStoreLeaseAuthorityKind,
/// };
///
/// // Arrange
/// let token = FencingToken::initial();
/// let adapter = CredentialStoreLeaseAuthority::AdapterManagedLease;
/// let caller = CredentialStoreLeaseAuthority::CallerFencedLease {
///     fencing_token: token,
/// };
///
/// // Act
/// let adapter_proj = (adapter.kind(), adapter.fencing_token());
/// let caller_proj = (caller.kind(), caller.fencing_token());
///
/// // Assert
/// assert_eq!(
///     adapter_proj,
///     (CredentialStoreLeaseAuthorityKind::AdapterManagedLease, None)
/// );
/// assert_eq!(
///     caller_proj,
///     (CredentialStoreLeaseAuthorityKind::CallerFencedLease, Some(token))
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreLeaseAuthority {
    /// Normal stage call where the adapter manages lease acquisition.
    AdapterManagedLease,
    /// Lapsed-lease reconciliation call presenting an already-claimed [`FencingToken`].
    CallerFencedLease {
        /// Previously claimed fencing token authorizing this reconciliation invocation.
        fencing_token: FencingToken,
    },
}

/// Narrowed closed subset of [`CredentialStoreOperationKind`] covering single-slot irreversible operations.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-NARROWED-OPERATION-WIDENING-AND-STATE
/// // Contract: SingleSlotIrreversibleOperationKind widens losslessly to CredentialStoreOperationKind and projects its exact resulting_slot_state().
/// // Arrange: all three SingleSlotIrreversibleOperationKind variants.
/// // Act: call into_operation_kind() and resulting_slot_state() on each variant.
/// // Assert: StoreWrappingKey -> Provisional, FinalizeWrappingKey -> Active, CompensateWrappingKey -> CompensatedRemoved.
/// use credential_store_port::declaration::{
///     CredentialStoreOperationKind, WrappingKeySlotLifecycleState,
/// };
/// use credential_store_port::port::SingleSlotIrreversibleOperationKind;
///
/// // Arrange
/// let all = SingleSlotIrreversibleOperationKind::ALL;
///
/// // Act
/// let projected = all.map(|op| (op.into_operation_kind(), op.resulting_slot_state()));
///
/// // Assert
/// assert_eq!(
///     projected,
///     [
///         (
///             CredentialStoreOperationKind::StoreWrappingKey,
///             WrappingKeySlotLifecycleState::Provisional,
///         ),
///         (
///             CredentialStoreOperationKind::FinalizeWrappingKey,
///             WrappingKeySlotLifecycleState::Active,
///         ),
///         (
///             CredentialStoreOperationKind::CompensateWrappingKey,
///             WrappingKeySlotLifecycleState::CompensatedRemoved,
///         ),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleSlotIrreversibleOperationKind {
    /// Provisional initial storage of a single-use wrapping key (`"store_wrapping_key"`, tag `1_u8`).
    StoreWrappingKey,
    /// Idempotent promotion of a provisionally staged wrapping-key slot to active state (`"finalize_wrapping_key"`, tag `2_u8`).
    FinalizeWrappingKey,
    /// Idempotent rollback erasure of a provisionally staged wrapping-key slot (`"compensate_wrapping_key"`, tag `3_u8`).
    CompensateWrappingKey,
}

/// Narrowed closed subset of [`CredentialStoreOperationKind`] covering two-slot distinct-pair transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlotTransitionOperationKind {
    /// Provisional wrapping-key rotation into a distinct replacement slot (`"rotate_wrapping_key"`, tag `1_u8`).
    RotateWrappingKey,
    /// Post-verification retirement of a superseded wrapping-key slot (`"retire_wrapping_key"`, tag `2_u8`).
    RetireWrappingKey,
}

/// Closed identifier classifying single-slot, rotation, and retirement slot receipt subjects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreSlotSubjectKind {
    /// Single-slot subject (`"single_slot"`, tag `1_u8`).
    SingleSlot,
    /// Two-slot rotation subject (`"rotation"`, tag `2_u8`).
    Rotation,
    /// Two-slot retirement subject (`"retirement"`, tag `3_u8`).
    Retirement,
}

/// Parameterized closed slot subject making coincident rotation or retirement slots unrepresentable (`IW-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-SLOT-SUBJECT-PROJECTIONS-AND-ADMISSION
/// // Contract: CredentialStoreSlotSubject projects primary_target_slot_id, related_slot_id, and admits_operation_kind across SingleSlot, Rotation, and Retirement.
/// // Arrange: a DistinctWrappingKeySlotPair over origin [0x11; 64] and target [0x22; 64] wrapped in Rotation and Retirement subjects.
/// // Act: project primary_target_slot_id, related_slot_id, and admits_operation_kind on both transition subjects.
/// // Assert: Rotation targets slot_pair.target_slot_id() and admits only RotateWrappingKey; Retirement targets slot_pair.origin_slot_id() and admits only RetireWrappingKey.
/// use credential_store_port::declaration::{
///     CredentialStoreOperationKind, DistinctWrappingKeySlotPair,
///     DistinctWrappingKeySlotPairParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
///     WrappingKeySlotIdConstructorParams,
/// };
/// use credential_store_port::port::{
///     CredentialStoreSlotSubject, CredentialStoreSlotSubjectKind,
/// };
///
/// // Arrange
/// let origin = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let target = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let pair = DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
///     origin_slot_id: origin,
///     target_slot_id: target,
/// })?;
/// let rotation = CredentialStoreSlotSubject::Rotation { slot_pair: pair };
/// let retirement = CredentialStoreSlotSubject::Retirement { slot_pair: pair };
///
/// // Act
/// let rot_proj = (
///     rotation.kind(),
///     rotation.primary_target_slot_id(),
///     rotation.related_slot_id(),
///     rotation.admits_operation_kind(CredentialStoreOperationKind::RotateWrappingKey),
///     rotation.admits_operation_kind(CredentialStoreOperationKind::RetireWrappingKey),
/// );
/// let ret_proj = (
///     retirement.kind(),
///     retirement.primary_target_slot_id(),
///     retirement.related_slot_id(),
///     retirement.admits_operation_kind(CredentialStoreOperationKind::RetireWrappingKey),
///     retirement.admits_operation_kind(CredentialStoreOperationKind::RotateWrappingKey),
/// );
///
/// // Assert
/// assert_eq!(
///     rot_proj,
///     (CredentialStoreSlotSubjectKind::Rotation, target, Some(origin), true, false)
/// );
/// assert_eq!(
///     ret_proj,
///     (CredentialStoreSlotSubjectKind::Retirement, origin, Some(target), true, false)
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreSlotSubject {
    /// Single-slot subject for store, load, finalize, or compensate operations.
    SingleSlot {
        /// Target wrapping-key slot identifier.
        target_slot_id: WrappingKeySlotId,
    },
    /// Distinct-pair subject for wrapping-key rotation (`origin` = prior active, `target` = provisional replacement).
    Rotation {
        /// Validated pair of distinct origin and target wrapping-key slots.
        slot_pair: DistinctWrappingKeySlotPair,
    },
    /// Distinct-pair subject for wrapping-key retirement (`origin` = retired slot, `target` = active replacement).
    Retirement {
        /// Validated pair of distinct retired and active replacement wrapping-key slots.
        slot_pair: DistinctWrappingKeySlotPair,
    },
}

/// Closed identifier classifying non-secret slot presence during keystore reconciliation queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreSlotPresence {
    /// Target wrapping-key slot has no entry in the operating-system keystore (`"absent"`, tag `1_u8`).
    Absent,
    /// Target wrapping-key slot holds a recorded non-secret slot entry (`"occupied"`, tag `2_u8`).
    Occupied,
}

/// Secret-free uniquely owned boundary validation error for [`super`] slot receipts and output-slot conformance checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStorePortValidationError {
    /// Slot receipt paired an operation kind with an incompatible [`CredentialStoreSlotSubjectKind`].
    SlotSubjectOperationMismatch {
        /// Operation kind named on the candidate slot receipt.
        operation_kind: CredentialStoreOperationKind,
        /// Incompatible slot subject kind supplied on the candidate slot receipt.
        subject_kind: CredentialStoreSlotSubjectKind,
    },
    /// Slot receipt reported a lifecycle state incompatible with its operation kind.
    ResultingSlotStateMismatch {
        /// Operation kind named on the candidate slot receipt.
        operation_kind: CredentialStoreOperationKind,
        /// Expected lifecycle state derived from `operation_kind`.
        expected_state: WrappingKeySlotLifecycleState,
        /// Conflicting lifecycle state supplied on the candidate slot receipt.
        actual_state: WrappingKeySlotLifecycleState,
    },
    /// Slot receipt reported an [`OutputSlotCustodyMode`] incompatible with its operation kind.
    ReceiptCustodyModeMismatch {
        /// Operation kind named on the candidate slot receipt.
        operation_kind: CredentialStoreOperationKind,
        /// Expected output custody mode derived from `operation_kind`.
        expected_custody_mode: OutputSlotCustodyMode,
        /// Conflicting output custody mode supplied on the candidate slot receipt.
        actual_custody_mode: OutputSlotCustodyMode,
    },
    /// Irreversible operation slot receipt omitted a settled [`FencingToken`].
    MissingFencingTokenForIrreversibleOperation {
        /// Irreversible operation kind requiring a settled fencing token.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Read-only `LoadWrappingKey` slot receipt unexpectedly carried a [`FencingToken`].
    UnexpectedFencingTokenOnReadOperation {
        /// Unexpected fencing token attached to the read-only load receipt.
        fencing_token: FencingToken,
    },
    /// Loaded wrapping-key secret output presence or [`SecretFormDescriptor`] disagreed with the expected output form.
    LoadedWrappingKeyFormMismatch {
        /// Expected loaded wrapping-key secret form descriptor (`Some` on load, `None` on non-load).
        expected_form: Option<SecretFormDescriptor>,
        /// Actual loaded wrapping-key secret form descriptor received at the boundary.
        received_form: Option<SecretFormDescriptor>,
    },
    /// Output slot receipt's holder principal form disagreed with the expected [`PrincipalIdFormDescriptor`].
    OutputHolderPrincipalFormMismatch {
        /// Expected holder-principal form descriptor from the admitted stage plan.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual holder-principal form descriptor carried on the output receipt.
        received_form: PrincipalIdFormDescriptor,
    },
    /// Output slot receipt's [`OutputSlotCustodyMode`] disagreed with the expected output forms.
    OutputSlotReceiptCustodyModeMismatch {
        /// Expected output-slot custody mode from the admitted stage plan.
        expected_custody_mode: OutputSlotCustodyMode,
        /// Actual output-slot custody mode carried on the output receipt.
        received_custody_mode: OutputSlotCustodyMode,
    },
    /// Output slot receipt's [`WrappingKeyWidthClass`] disagreed with the expected output forms.
    OutputWrappingKeyWidthMismatch {
        /// Expected wrapping-key width class from the admitted stage plan.
        expected_width: WrappingKeyWidthClass,
        /// Actual wrapping-key width class carried on the output receipt.
        actual_width: WrappingKeyWidthClass,
    },
    /// Output slot receipt's [`WrappingKeySlotLifecycleState`] disagreed with the expected output forms.
    OutputResultingSlotStateMismatch {
        /// Expected resulting slot lifecycle state from the admitted stage plan.
        expected_state: WrappingKeySlotLifecycleState,
        /// Actual resulting slot lifecycle state carried on the output receipt.
        actual_state: WrappingKeySlotLifecycleState,
    },
}
