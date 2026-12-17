//! Move-only single-use recovery carriers, closed two-arm [`StorageErrorCause`], construction refusal types, and
//! thread-safe [`StorageError`] surface for [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, SingleUseDeploymentId};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    SingleUseStorageCheckpointTicket, StorageCheckpointForm, StorageIdentifier,
    StorageRootIdentifier, StorageTableSchemaForm,
};

use super::interface::{
    BoxedStorageMemberError, StorageDisposition, StorageFailureContext,
    StoragePostCustodyDisposition, StoragePreCustodyDisposition, StorageRecoverableRefusalDetail,
    StorageRefusalDetail, StorageRefusalKind, StorageZeroRecoveryRefusalDetail,
};

/// Closed secret-free descriptor summary projected from [`StorageSingleUseInput`] without reading wrapped bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageSingleUseInputDescriptor {
    /// Closed descriptor summary for [`StorageSingleUseInput::CheckpointTicket`].
    CheckpointTicket {
        /// Migration [`StorageCheckpointForm`] carried by the ticket.
        checkpoint_form: StorageCheckpointForm,
        /// Underlying [`SingleUseFormDescriptor`] governing wrapper custody.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Closed descriptor summary for [`StorageSingleUseInput::DeploymentId`].
    DeploymentId {
        /// Closed [`DeploymentIdFormDescriptor`] carried by the single-use deployment allocation.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Underlying [`SingleUseFormDescriptor`] governing wrapper custody.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Closed descriptor summary for [`StorageSingleUseInput::BoundaryWrapper`].
    BoundaryWrapper {
        /// Closed [`SingleUseFormDescriptor`] governing wrapper scope, confidentiality, and length.
        single_use_form: SingleUseFormDescriptor,
    },
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) single-use input union recovered on pre-custody failures.
pub enum StorageSingleUseInput {
    /// Unconsumed move-only schema-migration [`SingleUseStorageCheckpointTicket`].
    CheckpointTicket(SingleUseStorageCheckpointTicket),
    /// Unconsumed move-only [`SingleUseDeploymentId`] allocation.
    DeploymentId(SingleUseDeploymentId),
    /// Unconsumed move-only [`SingleUseWrapper`] boundary product.
    BoundaryWrapper(SingleUseWrapper),
}

/// Constructor parameters validated by [`StorageUnconsumedInputs::try_new`].
#[derive(Debug)]
pub struct StorageUnconsumedInputsConstructorParams {
    /// Candidate unconsumed single-use inputs bounded to `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`.
    pub inputs: Vec<StorageSingleUseInput>,
}

/// Typed zero-element constructor parameters for [`StorageUnconsumedInputs::from_empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyStorageUnconsumedInputsParams;

/// Typed single-element constructor parameters for [`StorageUnconsumedInputs::from_single_input`].
#[derive(Debug)]
pub struct SingleStorageUnconsumedInputParams {
    /// Single unconsumed move-only [`StorageSingleUseInput`] recovered on a pre-custody failure.
    pub input: StorageSingleUseInput,
}

/// Typed optional migration-ticket constructor parameters for [`StorageUnconsumedInputs::from_checkpoint_ticket`].
#[derive(Debug)]
pub struct CheckpointTicketUnconsumedInputParams {
    /// Optional unconsumed [`SingleUseStorageCheckpointTicket`] recovered from a pre-custody checkpoint failure.
    pub migration_ticket: Option<SingleUseStorageCheckpointTicket>,
}

/// Bounded (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`) move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) carrier
/// holding unconsumed [`StorageSingleUseInput`] items recovered on pre-custody failures.
pub struct StorageUnconsumedInputs {
    pub(super) inputs: Vec<StorageSingleUseInput>,
}

/// Closed two-arm family error cause pairing either an adapter's opaque member error or a family-level refusal detail.
pub enum StorageErrorCause {
    /// Concrete adapter member error carried unchanged behind an opaque thread-safe trait object.
    MemberSource {
        /// Storage member identifier of the adapter that raised `source`.
        member_id: StorageIdentifier,
        /// Uniquely owned opaque adapter error recoverable by reference via standard `Error` downcasting.
        source: BoxedStorageMemberError,
    },
    /// Family-level refusal detail where no live adapter member error exists.
    RefusalDetail(StorageRefusalDetail),
}

/// Secret-free validation reason refusing contradictory [`StorageFailureContext`] or [`StorageError`] constructor inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageErrorConstructionReason {
    /// Explicit `store_root` disagreed with `table_schema.store_root()`.
    StoreRootDisagreesWithTableSchema {
        /// Explicit `store_root` supplied in [`super::StorageFailureContextConstructorParams`].
        store_root: StorageRootIdentifier,
        /// Authoritative `store_root` projected from `table_schema`.
        schema_store_root: StorageRootIdentifier,
    },
    /// `operation_form` carried a transaction table schema disagreeing with explicit `table_schema`.
    OperationFormDisagreesWithTableSchema {
        /// Table schema projected from `operation_form`.
        operation_table_schema: StorageTableSchemaForm,
        /// Explicit `table_schema` supplied in [`super::StorageFailureContextConstructorParams`].
        context_table_schema: StorageTableSchemaForm,
    },
    /// `operation_form.store_root()` disagreed with explicit or table-derived `store_root`.
    OperationFormDisagreesWithStoreRoot {
        /// Store root projected from `operation_form`.
        operation_store_root: StorageRootIdentifier,
        /// Explicit or table-derived context store root.
        context_store_root: StorageRootIdentifier,
    },
    /// `target_object_root.scheme_id()` disagreed with explicit or table-derived `CommitmentSchemeId`.
    ObjectRootSchemeDisagreesWithContext {
        /// Commitment scheme carried by `target_object_root`.
        root_scheme_id: CommitmentSchemeId,
        /// Expected commitment scheme required by explicit `commitment_scheme_id` or effective `table_schema`.
        expected_scheme_id: CommitmentSchemeId,
    },
    /// Explicit `commitment_scheme_id` disagreed with the effective `table_schema.commitment_scheme_id()`.
    CommitmentSchemeDisagreesWithTableSchema {
        /// Explicit `commitment_scheme_id` supplied on context.
        context_scheme_id: CommitmentSchemeId,
        /// Effective [`StorageTableSchemaForm`] whose commitment scheme disagreed.
        table_schema: StorageTableSchemaForm,
    },
    /// Explicit `locator_kind` disagreed with the effective `table_schema.locator_kind()`.
    LocatorKindDisagreesWithTableSchema {
        /// Explicit `locator_kind` supplied on context.
        context_locator_kind: SwarmLocatorKind,
        /// Effective [`StorageTableSchemaForm`] whose locator kind disagreed.
        table_schema: StorageTableSchemaForm,
    },
    /// Supplied `unconsumed_single_use_inputs` count exceeded [`super::MAX_UNCONSUMED_SINGLE_USE_INPUTS`].
    UnconsumedSingleUseInputsExceedMaximum {
        /// Actual count of single-use inputs passed to [`StorageUnconsumedInputs::try_new`] or [`StorageError::try_new`].
        actual_count: usize,
        /// Maximum permitted count ([`super::MAX_UNCONSUMED_SINGLE_USE_INPUTS`]).
        max_count: usize,
    },
    /// Non-empty `unconsumed_single_use_inputs` were supplied under a post-custody [`StorageDisposition`].
    UnconsumedInputsDisallowedForDisposition {
        /// Post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
        disposition: StorageDisposition,
        /// Count of disallowed single-use inputs preserved for caller recovery.
        input_count: usize,
    },
    /// Non-empty `unconsumed_single_use_inputs` were supplied under a [`StorageRefusalKind`] that forbids recovery.
    UnconsumedInputsDisallowedForRefusalKind {
        /// Refusal kind forbidding single-use recovery (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
        refusal_kind: StorageRefusalKind,
        /// Count of disallowed single-use inputs preserved for caller recovery.
        input_count: usize,
    },
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) error returned by [`StorageUnconsumedInputs::try_new`] and
/// [`StorageError::try_new`], preserving any supplied [`StorageSingleUseInput`] items intact by move.
pub struct StorageErrorConstructionError {
    pub(super) reason: StorageErrorConstructionReason,
    pub(super) unconsumed_single_use_inputs: Vec<StorageSingleUseInput>,
}

/// Constructor parameters moved into [`StorageError::try_new`].
#[derive(Debug)]
pub struct StorageErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: StorageDisposition,
    /// Closed two-arm cause (`MemberSource` or `RefusalDetail`).
    pub cause: StorageErrorCause,
    /// Optional validated failure attribution context.
    pub context: Option<StorageFailureContext>,
    /// Bounded (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`) unconsumed single-use inputs returned on pre-custody failures.
    pub unconsumed_single_use_inputs: Vec<StorageSingleUseInput>,
}

/// Typed infallible constructor parameters for [`StorageError::from_pre_custody_member`].
#[derive(Debug)]
pub struct PreCustodyMemberStorageErrorParams {
    /// Narrowed pre-custody failure disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: StoragePreCustodyDisposition,
    /// Storage member identifier of the adapter that raised `source`.
    pub member_id: StorageIdentifier,
    /// Uniquely owned opaque adapter error recoverable by reference via standard `Error` downcasting.
    pub source: BoxedStorageMemberError,
    /// Optional validated failure attribution context.
    pub context: Option<StorageFailureContext>,
    /// Bounded (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`) unconsumed single-use inputs.
    pub unconsumed_single_use_inputs: StorageUnconsumedInputs,
}

/// Typed infallible constructor parameters for [`StorageError::from_pre_custody_refusal`].
#[derive(Debug, PartialEq, Eq)]
pub struct PreCustodyRefusalStorageErrorParams {
    /// Narrowed pre-custody failure disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: StoragePreCustodyDisposition,
    /// Narrowed recovery-permitting family-level refusal detail.
    pub detail: StorageRecoverableRefusalDetail,
    /// Optional validated failure attribution context.
    pub context: Option<StorageFailureContext>,
    /// Bounded (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`) unconsumed single-use inputs.
    pub unconsumed_single_use_inputs: StorageUnconsumedInputs,
}

/// Typed infallible constructor parameters for [`StorageError::from_zero_recovery_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroRecoveryRefusalStorageErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: StorageDisposition,
    /// Narrowed zero-recovery family-level refusal detail (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
    pub detail: StorageZeroRecoveryRefusalDetail,
    /// Optional validated failure attribution context.
    pub context: Option<StorageFailureContext>,
}

/// Typed infallible constructor parameters for [`StorageError::from_post_custody_member`].
#[derive(Debug)]
pub struct PostCustodyMemberStorageErrorParams {
    /// Narrowed post-custody failure disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
    pub disposition: StoragePostCustodyDisposition,
    /// Storage member identifier of the adapter that raised `source`.
    pub member_id: StorageIdentifier,
    /// Uniquely owned opaque adapter error recoverable by reference via standard `Error` downcasting.
    pub source: BoxedStorageMemberError,
    /// Optional validated failure attribution context.
    pub context: Option<StorageFailureContext>,
}

/// Owned parts extracted from [`StorageError::into_parts`] by move with zero cloning.
#[derive(Debug)]
pub struct StorageErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: StorageDisposition,
    /// Closed two-arm cause (`MemberSource` or `RefusalDetail`).
    pub cause: StorageErrorCause,
    /// Optional validated failure attribution context.
    pub context: Option<StorageFailureContext>,
    /// Unconsumed move-only single-use inputs recovered from the error.
    pub unconsumed_single_use_inputs: Vec<StorageSingleUseInput>,
}

/// Uniquely owned thread-safe (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) `storage-port` family
/// error pairing [`StorageDisposition`] with [`StorageErrorCause`], optional [`StorageFailureContext`], and move-only
/// [`StorageUnconsumedInputs`] pre-effect recovery.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-SINGLE-USE-INPUT-DESCRIPTOR-PROJECTIONS, BRANCH-UNCONSUMED-INPUTS-INFALLIBLE-CONSTRUCTORS-AND-ACCESSORS, BRANCH-STORAGE-ERROR-INFALLIBLE-PRE-CUSTODY-CONSTRUCTORS, BRANCH-STORAGE-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST, BRANCH-STORAGE-ERROR-CONSUMING-SINGLE-USE-EXTRACTION
/// // Contract: StorageError::from_pre_custody_member infallibly pairs opaque member sources for typed reference downcasting with StorageUnconsumedInputs recovered by move on PreEffectFailure.
/// // Arrange: custom adapter error type and an unconsumed SingleUseStorageCheckpointTicket admitted via StorageUnconsumedInputs::from_checkpoint_ticket.
/// // Act: construct StorageError via from_pre_custody_member, downcast the opaque member error by reference, inspect unconsumed_inputs, and extract the single-use input by move.
/// // Assert: downcast_member_source recovers the exact custom adapter error, descriptor kind is CheckpointTicket with None secret_form, and into_unconsumed_single_use_inputs recovers 1 move-only item.
/// use std::fmt::{Display, Formatter};
/// use storage_port::declaration::{
///     STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketView,
///     SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketConstructorParams,
///     StorageCheckpointForm, StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion,
/// };
/// use storage_port::error::{
///     CheckpointTicketUnconsumedInputParams, PreCustodyMemberStorageErrorParams,
///     StorageError, StoragePreCustodyDisposition, StorageSingleUseInputKind,
///     StorageUnconsumedInputs,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// struct ExampleAdapterError(&'static str);
/// impl Display for ExampleAdapterError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         f.write_str(self.0)
///     }
/// }
/// impl std::error::Error for ExampleAdapterError {}
///
/// // Arrange
/// let checkpoint_form = StorageCheckpointForm::PrepareMigration {
///     store_root: StorageRootIdentifier::JobStore,
///     source_version: StorageSchemaVersion::V1,
///     target_version: StorageSchemaVersion::V1,
/// };
/// let ticket = SingleUseStorageCheckpointTicket::try_new(
///     SingleUseStorageCheckpointTicketConstructorParams {
///         checkpoint_form,
///         view: SingleUseCheckpointTicketView {
///             presence_nonce: [0x21_u8; STORAGE_PRESENCE_NONCE_BYTES],
///             migration_target_commitment: [0x43_u8; STORAGE_BYTES64_WIDTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         },
///     },
/// )?;
/// let unconsumed = StorageUnconsumedInputs::from_checkpoint_ticket(
///     CheckpointTicketUnconsumedInputParams {
///         migration_ticket: Some(ticket),
///     },
/// );
/// let error = StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
///     disposition: StoragePreCustodyDisposition::PreEffectFailure,
///     member_id: StorageIdentifier::Redb,
///     source: Box::new(ExampleAdapterError("table lock contention")),
///     context: None,
///     unconsumed_single_use_inputs: unconsumed,
/// });
///
/// // Act
/// let downcasted = error.downcast_member_source::<ExampleAdapterError>().copied();
/// let carrier_len = error.unconsumed_inputs().len();
/// let input_kind = error.unconsumed_single_use_inputs()[0].kind();
/// let secret_form = error.unconsumed_single_use_inputs()[0].secret_form();
/// let recovered = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(downcasted, Some(ExampleAdapterError("table lock contention")));
/// assert_eq!(carrier_len, 1);
/// assert_eq!(input_kind, StorageSingleUseInputKind::CheckpointTicket);
/// assert_eq!(secret_form, None);
/// assert_eq!(recovered.len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct StorageError {
    pub(super) disposition: StorageDisposition,
    pub(super) cause: StorageErrorCause,
    pub(super) context: Option<StorageFailureContext>,
    pub(super) unconsumed_single_use_inputs: StorageUnconsumedInputs,
}
