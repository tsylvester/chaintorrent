//! Validated coinciding `ST-02` store-root collision pairs, move-only single-use pre-effect recovery carriers,
//! and coherent optional failure context types in [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use storage_port::declaration::{
    SingleUseStorageCheckpointTicket, StorageCheckpointForm, StorageRootIdentifier, StorageTableId,
};

use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier,
};

use super::interface_identifiers::DistinctStoreRootPair;

/// Boundary constructor parameters validated by [`CoincidingStoreRootsPair::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoincidingStoreRootsPairConstructorParams {
    /// First colliding `ST-02` [`StorageRootIdentifier`].
    pub first_root: StorageRootIdentifier,
    /// Second colliding `ST-02` [`StorageRootIdentifier`] (must differ from `first_root`).
    pub second_root: StorageRootIdentifier,
}

/// Typed infallible constructor parameters for [`CoincidingStoreRootsPair::from_distinct_pair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctStoreRootPairParams {
    /// Unordered distinct `ST-02` store-root pair.
    pub pair: DistinctStoreRootPair,
}

/// Validated canonicalized pair of two distinct `ST-02` store roots pointing at the same directory (`ST-03`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03, BRANCH-STORE-ROOT-SETTING-BIJECTION, BRANCH-COINCIDING-ROOTS-IDENTICAL-REFUSED, BRANCH-COINCIDING-ROOTS-VALID-CANONICALIZED
/// // Contract: CoincidingStoreRootsPair refuses identical roots, canonicalizes distinct roots into strictly ascending order matching from_distinct_pair, and maps every StorageRootIdentifier bijectively to its SettingIdentifier.
/// // Arrange: reversed pair (Temporary, Configuration), distinct pair ConfigurationAndTemporary, and identical pair (JobStore, JobStore).
/// // Act: construct via try_new and from_distinct_pair and round-trip setting_for_storage_root/storage_root_for_setting.
/// // Assert: reversed try_new equals from_distinct_pair with lower_root Configuration, higher_root Temporary, and matching lower_setting/higher_setting, identical try_new returns IdenticalStoreRootsInCollisionPair, and the setting bijection holds.
/// use settings_catalogue::declaration::SettingIdentifier;
/// use settings_catalogue::error::{
///     CoincidingStoreRootsPair, CoincidingStoreRootsPairConstructorParams, DistinctStoreRootPair,
///     DistinctStoreRootPairParams, SettingsErrorConstructionReason,
/// };
/// use storage_port::declaration::StorageRootIdentifier;
///
/// // Arrange
/// let reversed = CoincidingStoreRootsPairConstructorParams {
///     first_root: StorageRootIdentifier::Temporary,
///     second_root: StorageRootIdentifier::Configuration,
/// };
/// let identical = CoincidingStoreRootsPairConstructorParams {
///     first_root: StorageRootIdentifier::JobStore,
///     second_root: StorageRootIdentifier::JobStore,
/// };
///
/// // Act
/// let from_try_new = CoincidingStoreRootsPair::try_new(reversed)?;
/// let from_distinct = CoincidingStoreRootsPair::from_distinct_pair(DistinctStoreRootPairParams {
///     pair: DistinctStoreRootPair::ConfigurationAndTemporary,
/// });
/// let rejected = CoincidingStoreRootsPair::try_new(identical);
/// let setting = CoincidingStoreRootsPair::setting_for_storage_root(StorageRootIdentifier::JobStore);
/// let round_trip_root = CoincidingStoreRootsPair::storage_root_for_setting(setting);
///
/// // Assert
/// assert_eq!(from_try_new, from_distinct);
/// assert_eq!(from_try_new.lower_root(), StorageRootIdentifier::Configuration);
/// assert_eq!(from_try_new.higher_root(), StorageRootIdentifier::Temporary);
/// assert_eq!(from_try_new.lower_setting(), SettingIdentifier::ConfigDirectoryRoot);
/// assert_eq!(from_try_new.higher_setting(), SettingIdentifier::TemporaryRoot);
/// assert_eq!(
///     rejected,
///     Err(SettingsErrorConstructionReason::IdenticalStoreRootsInCollisionPair {
///         root: StorageRootIdentifier::JobStore,
///     })
/// );
/// assert_eq!(round_trip_root, Some(StorageRootIdentifier::JobStore));
/// # Ok::<(), SettingsErrorConstructionReason>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoincidingStoreRootsPair {
    pub(super) distinct_pair: DistinctStoreRootPair,
    pub(super) lower_root: StorageRootIdentifier,
    pub(super) higher_root: StorageRootIdentifier,
    pub(super) lower_setting: SettingIdentifier,
    pub(super) higher_setting: SettingIdentifier,
}

/// Closed secret-free descriptor summary projected from [`SettingsSingleUseRecoveryInput`] without reading wrapped bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsSingleUseRecoveryDescriptor {
    /// Descriptor summary for [`SettingsSingleUseRecoveryInput::PresenceConfirmationNonce`].
    PresenceConfirmationNonce {
        /// Underlying [`SingleUseFormDescriptor`] governing nonce custody.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Descriptor summary for [`SettingsSingleUseRecoveryInput::StoreRootMigrationTicket`].
    StoreRootMigrationTicket {
        /// Migration [`StorageCheckpointForm`] carried by the ticket.
        checkpoint_form: StorageCheckpointForm,
        /// Underlying [`SingleUseFormDescriptor`] governing ticket custody.
        single_use_form: SingleUseFormDescriptor,
    },
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) single-use input union recovered on pre-effect settings or migration refusal (`XA-04`).
pub enum SettingsSingleUseRecoveryInput {
    /// Unconsumed move-only `XA-02` presence confirmation nonce wrapped in [`SingleUseWrapper`].
    PresenceConfirmationNonce(SingleUseWrapper),
    /// Unconsumed move-only `ST-02` store-root migration [`SingleUseStorageCheckpointTicket`].
    StoreRootMigrationTicket(SingleUseStorageCheckpointTicket),
}

/// Closed coherent failure scope guaranteeing aligned `(setting, scope, consent_item, store_root)` attribution by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsCatalogueFailureScope {
    /// Failure not pinned to a single setting identifier, carrying optional scope, consent item, and store root.
    Unscoped {
        /// Optional setting scope associated with the failure.
        scope: Option<SettingScopeIdentifier>,
        /// Optional consent item associated with the failure.
        consent_item: Option<ConsentItemIdentifier>,
        /// Optional `ST-02` store root associated with the failure.
        store_root: Option<StorageRootIdentifier>,
    },
    /// Failure pinned to one catalogue [`SettingIdentifier`], deriving scope, linked consent item, and store root authoritatively.
    Setting(SettingIdentifier),
}

/// Boundary constructor parameters validated by [`SettingsCatalogueFailureContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsCatalogueFailureContextConstructorParams {
    /// Optional setting identifier attributed to the failure.
    pub setting: Option<SettingIdentifier>,
    /// Optional setting scope (must match `setting.catalogue_entry().scope` when `setting` is `Some`).
    pub scope: Option<SettingScopeIdentifier>,
    /// Optional control surface where the operation entered.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional `SI-19`/`SI-20` consent item (must match `setting.catalogue_entry().linked_consent_item` when `setting` is `Some`).
    pub consent_item: Option<ConsentItemIdentifier>,
    /// Optional `consent_trace` audit operation kind.
    pub consent_operation: Option<ConsentTraceOperationKind>,
    /// Optional `ST-02` store root (must match `CoincidingStoreRootsPair::storage_root_for_setting(setting)` when `setting` is `Some`).
    pub store_root: Option<StorageRootIdentifier>,
    /// Optional `storage-port` transactional table identifier (`Settings` or `ConsentTrace` may target any store root).
    pub table_id: Option<StorageTableId>,
    /// Optional stage idempotency key associated with the failed transaction.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional lease fencing token associated with the failed transaction.
    pub fencing_token: Option<FencingToken>,
}

/// Typed infallible constructor parameters for [`SettingsCatalogueFailureContext::from_scope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopedSettingsCatalogueFailureContextParams {
    /// Coherent [`SettingsCatalogueFailureScope`] supplying `(setting, scope, consent_item, store_root)`.
    pub scope: SettingsCatalogueFailureScope,
    /// Optional control surface where the operation entered.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional `consent_trace` audit operation kind.
    pub consent_operation: Option<ConsentTraceOperationKind>,
    /// Optional `storage-port` transactional table identifier.
    pub table_id: Option<StorageTableId>,
    /// Optional stage idempotency key associated with the failed transaction.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional lease fencing token associated with the failed transaction.
    pub fencing_token: Option<FencingToken>,
}

/// Validated secret-free optional transactional and control-plane failure attribution context (`ST-03`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03, XA-04@v2, BRANCH-FAILURE-CONTEXT-INFALLIBLE-FROM-SCOPE, BRANCH-FAILURE-CONTEXT-VALID
/// // Contract: SettingsCatalogueFailureContext::from_scope derives coherent setting scope, linked consent item, and store root directly and formats secret-free Display text.
/// // Arrange: ScopedSettingsCatalogueFailureContextParams pinned to SettingIdentifier::PlaintextCasRoot on SettingsSurfaceIdentifier::Cli and StorageTableId::Settings.
/// // Act: construct via from_scope, read accessors, and format via Display.
/// // Assert: setting, scope, consent_item, store_root, surface, and table_id match catalogue declarations and Display renders canonical identifier spellings.
/// use settings_catalogue::declaration::{
///     SettingIdentifier, SettingScopeIdentifier, SettingsSurfaceIdentifier,
/// };
/// use settings_catalogue::error::{
///     ScopedSettingsCatalogueFailureContextParams, SettingsCatalogueFailureContext,
///     SettingsCatalogueFailureScope,
/// };
/// use storage_port::declaration::{StorageRootIdentifier, StorageTableId};
///
/// // Arrange
/// let params = ScopedSettingsCatalogueFailureContextParams {
///     scope: SettingsCatalogueFailureScope::Setting(SettingIdentifier::PlaintextCasRoot),
///     surface: Some(SettingsSurfaceIdentifier::Cli),
///     consent_operation: None,
///     table_id: Some(StorageTableId::Settings),
///     stage_idempotency_key: None,
///     fencing_token: None,
/// };
///
/// // Act
/// let context = SettingsCatalogueFailureContext::from_scope(params);
/// let rendered = context.to_string();
///
/// // Assert
/// assert_eq!(context.setting(), Some(SettingIdentifier::PlaintextCasRoot));
/// assert_eq!(context.scope(), Some(SettingScopeIdentifier::Machine));
/// assert_eq!(context.consent_item(), None);
/// assert_eq!(context.store_root(), Some(StorageRootIdentifier::PlaintextCas));
/// assert_eq!(context.surface(), Some(SettingsSurfaceIdentifier::Cli));
/// assert_eq!(context.table_id(), Some(StorageTableId::Settings));
/// assert!(rendered.contains("setting=plaintext_cas_root"));
/// assert!(rendered.contains("store_root=plaintext_cas"));
/// assert!(rendered.contains("table_id=settings"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsCatalogueFailureContext {
    pub(super) setting: Option<SettingIdentifier>,
    pub(super) scope: Option<SettingScopeIdentifier>,
    pub(super) surface: Option<SettingsSurfaceIdentifier>,
    pub(super) consent_item: Option<ConsentItemIdentifier>,
    pub(super) consent_operation: Option<ConsentTraceOperationKind>,
    pub(super) store_root: Option<StorageRootIdentifier>,
    pub(super) table_id: Option<StorageTableId>,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) fencing_token: Option<FencingToken>,
}
