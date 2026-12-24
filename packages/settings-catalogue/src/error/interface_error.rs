//! Closed refusal causes, narrowed pre-effect and pre-custody storage inputs, construction validation errors,
//! constructor parameter bundles, and uniquely owned [`SettingsCatalogueError`] in [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use storage_port::declaration::{StorageRootIdentifier, StorageSchemaVersion, StorageTableId};
use storage_port::error::{
    PreCustodyMemberStorageErrorParams, PreCustodyRefusalStorageErrorParams, StorageDisposition,
    StorageError, StorageRefusalKind,
};

use crate::declaration::{
    ConsentItemIdentifier, ForbiddenSettingKind, ProtocolFixedFieldKind, SettingIdentifier,
    SettingScopeIdentifier, SettingValueDomainKind, SettingsBoundFieldKind,
    SettingsDeclarationError, SettingsDocumentVersion, SettingsSurfaceIdentifier,
};

use super::interface_identifiers::{
    CacheOnlyConflictKind, SettingsBackupRefusalKind, SettingsConstraintViolationKind,
    SettingsDocumentParseFailureKind, SettingsMigrationRefusalKind,
};
use super::interface_types::{
    CoincidingStoreRootsPair, SettingsCatalogueFailureContext, SettingsSingleUseRecoveryInput,
};

/// Narrowed pre-effect local refusal cause enumerating all fifteen non-`Storage` variants of [`SettingsCatalogueErrorCause`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsLocalRefusalCause {
    /// Attempt to declare or override a hash-card or protocol-fixed value (`ST-03`).
    ProtocolFixedOverride {
        /// Protocol-fixed field that cannot be overridden via settings.
        field: ProtocolFixedFieldKind,
    },
    /// Leaf declaration identifier, wire-code, or operational-bound refusal (`ST-03`).
    DeclarationValidation {
        /// Preserved [`SettingsDeclarationError`] from [`crate::declaration`].
        source: SettingsDeclarationError,
    },
    /// Catalogue constraint, stricter-only settlement tier, immutability, holding protection, or exposure refusal (`ST-03`).
    ConstraintViolation {
        /// Target catalogue setting whose constraint was violated.
        setting: SettingIdentifier,
        /// Closed constraint violation classification.
        violation: SettingsConstraintViolationKind,
        /// Expected closed value domain when relevant to the violation.
        expected_domain: Option<SettingValueDomainKind>,
        /// Bounded operational field kind when relevant to the violation.
        bound_field: Option<SettingsBoundFieldKind>,
    },
    /// Two distinct `ST-02` store roots pointing at one location (`ST-03`).
    CoincidingStoreRoots {
        /// Validated canonicalized pair of colliding store roots.
        pair: CoincidingStoreRootsPair,
    },
    /// Unconditional refusal of a specification-forbidden setting without echoing untrusted payload bytes (`ST-08`).
    ForbiddenSetting {
        /// Closed specification-forbidden setting classification.
        kind: ForbiddenSettingKind,
    },
    /// Mutation rejected for a non-control-principal caller (`ST-03`, `XA-04`).
    ControlPrincipalRequired {
        /// Control surface where the unprivileged mutation entered.
        surface: SettingsSurfaceIdentifier,
        /// Optional target setting identifier when scoped to one setting.
        setting: Option<SettingIdentifier>,
    },
    /// Missing or unconfirmed `XA-02` interactive local presence (`ST-03`, `XA-04`).
    LocalPresenceRequired {
        /// Control surface where the mutation entered.
        surface: SettingsSurfaceIdentifier,
        /// Optional target setting identifier when scoped to one setting.
        setting: Option<SettingIdentifier>,
        /// Optional setting scope requiring local presence confirmation.
        scope: Option<SettingScopeIdentifier>,
        /// Required public single-use material kind proving interactive local presence.
        required_material: PublicSingleUseMaterialKind,
    },
    /// `PCN-CACHE-ONLY-MODE` zero-identity/zero-network invariant conflict (`ST-03`).
    CacheOnlyModeConflict {
        /// Setting whose requested state conflicts with `PCN-CACHE-ONLY-MODE`.
        conflicting_setting: SettingIdentifier,
        /// Closed `PCN-CACHE-ONLY-MODE` conflict classification.
        conflict: CacheOnlyConflictKind,
    },
    /// Edit attempt against reserved unavailable `account-link` consent item (`ST-03`, `XA-04`).
    ReservedUnavailableConsentItem {
        /// Target reserved setting identifier.
        setting: SettingIdentifier,
        /// Reserved unavailable consent item identifier.
        consent_item: ConsentItemIdentifier,
    },
    /// Attempt to persist, export, or import secret, key, seed, or decrypt-capable credential material (`ST-03`, `ST-08`, `XA-04`).
    SecretMaterialRefused {
        /// Optional secret material classification when known without inspecting secret bytes.
        material_kind: Option<SecretMaterialKind>,
        /// Optional secret custody classification when known.
        custody_class: Option<SecretCustodyClass>,
    },
    /// Untrusted JSON document exceeds pre-parse byte ceiling before `serde_json` invocation (`ST-03`, `XA-04`).
    DocumentCeilingExceeded {
        /// Observed raw input byte count.
        actual_bytes: usize,
        /// Declared maximum allowed byte ceiling.
        max_bytes: u32,
    },
    /// Unrecognized additive JSON settings document schema version (`ST-03`, `XA-04`).
    UnsupportedDocumentVersion {
        /// Highest supported additive JSON settings document version.
        highest_supported: SettingsDocumentVersion,
    },
    /// Malformed JSON syntax, structural violation, unknown/duplicate key, invalid spelling, or serialization failure (`ST-03`, `XA-04`).
    DocumentParseFailure {
        /// Closed document parse or serialization failure classification.
        kind: SettingsDocumentParseFailureKind,
        /// Optional setting identifier where the parse or serialization failure occurred.
        setting: Option<SettingIdentifier>,
    },
    /// Missing, malformed, or unsupported-version backup on exact restore (`ST-03`, `XA-04`).
    BackupRestoreRefused {
        /// Closed backup-restore refusal classification.
        kind: SettingsBackupRefusalKind,
        /// Optional storage schema version associated with the refused backup.
        schema_version: Option<StorageSchemaVersion>,
    },
    /// Invalid store-root migration plan input or missing/mismatched single-use migration ticket (`ST-03`, `XA-04`).
    MigrationPlanRefused {
        /// Closed migration-plan refusal classification.
        kind: SettingsMigrationRefusalKind,
        /// Optional setting identifier targeted by the refused migration plan.
        setting: Option<SettingIdentifier>,
        /// Optional `ST-02` store root targeted by the refused migration plan.
        store_root: Option<StorageRootIdentifier>,
    },
}

/// Closed sixteen-arm refusal cause (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) for [`SettingsCatalogueError`].
#[derive(Debug, PartialEq, Eq)]
pub enum SettingsCatalogueErrorCause {
    /// Attempt to declare or override a hash-card or protocol-fixed value (`ST-03`).
    ProtocolFixedOverride {
        /// Protocol-fixed field that cannot be overridden via settings.
        field: ProtocolFixedFieldKind,
    },
    /// Leaf declaration identifier, wire-code, or operational-bound refusal (`ST-03`).
    DeclarationValidation {
        /// Preserved [`SettingsDeclarationError`] from [`crate::declaration`].
        source: SettingsDeclarationError,
    },
    /// Catalogue constraint, stricter-only settlement tier, immutability, holding protection, or exposure refusal (`ST-03`).
    ConstraintViolation {
        /// Target catalogue setting whose constraint was violated.
        setting: SettingIdentifier,
        /// Closed constraint violation classification.
        violation: SettingsConstraintViolationKind,
        /// Expected closed value domain when relevant to the violation.
        expected_domain: Option<SettingValueDomainKind>,
        /// Bounded operational field kind when relevant to the violation.
        bound_field: Option<SettingsBoundFieldKind>,
    },
    /// Two distinct `ST-02` store roots pointing at one location (`ST-03`).
    CoincidingStoreRoots {
        /// Validated canonicalized pair of colliding store roots.
        pair: CoincidingStoreRootsPair,
    },
    /// Unconditional refusal of a specification-forbidden setting without echoing untrusted payload bytes (`ST-08`).
    ForbiddenSetting {
        /// Closed specification-forbidden setting classification.
        kind: ForbiddenSettingKind,
    },
    /// Mutation rejected for a non-control-principal caller (`ST-03`, `XA-04`).
    ControlPrincipalRequired {
        /// Control surface where the unprivileged mutation entered.
        surface: SettingsSurfaceIdentifier,
        /// Optional target setting identifier when scoped to one setting.
        setting: Option<SettingIdentifier>,
    },
    /// Missing or unconfirmed `XA-02` interactive local presence (`ST-03`, `XA-04`).
    LocalPresenceRequired {
        /// Control surface where the mutation entered.
        surface: SettingsSurfaceIdentifier,
        /// Optional target setting identifier when scoped to one setting.
        setting: Option<SettingIdentifier>,
        /// Optional setting scope requiring local presence confirmation.
        scope: Option<SettingScopeIdentifier>,
        /// Required public single-use material kind proving interactive local presence.
        required_material: PublicSingleUseMaterialKind,
    },
    /// `PCN-CACHE-ONLY-MODE` zero-identity/zero-network invariant conflict (`ST-03`).
    CacheOnlyModeConflict {
        /// Setting whose requested state conflicts with `PCN-CACHE-ONLY-MODE`.
        conflicting_setting: SettingIdentifier,
        /// Closed `PCN-CACHE-ONLY-MODE` conflict classification.
        conflict: CacheOnlyConflictKind,
    },
    /// Edit attempt against reserved unavailable `account-link` consent item (`ST-03`, `XA-04`).
    ReservedUnavailableConsentItem {
        /// Target reserved setting identifier.
        setting: SettingIdentifier,
        /// Reserved unavailable consent item identifier.
        consent_item: ConsentItemIdentifier,
    },
    /// Attempt to persist, export, or import secret, key, seed, or decrypt-capable credential material (`ST-03`, `ST-08`, `XA-04`).
    SecretMaterialRefused {
        /// Optional secret material classification when known without inspecting secret bytes.
        material_kind: Option<SecretMaterialKind>,
        /// Optional secret custody classification when known.
        custody_class: Option<SecretCustodyClass>,
    },
    /// Untrusted JSON document exceeds pre-parse byte ceiling before `serde_json` invocation (`ST-03`, `XA-04`).
    DocumentCeilingExceeded {
        /// Observed raw input byte count.
        actual_bytes: usize,
        /// Declared maximum allowed byte ceiling.
        max_bytes: u32,
    },
    /// Unrecognized additive JSON settings document schema version (`ST-03`, `XA-04`).
    UnsupportedDocumentVersion {
        /// Highest supported additive JSON settings document version.
        highest_supported: SettingsDocumentVersion,
    },
    /// Malformed JSON syntax, structural violation, unknown/duplicate key, invalid spelling, or serialization failure (`ST-03`, `XA-04`).
    DocumentParseFailure {
        /// Closed document parse or serialization failure classification.
        kind: SettingsDocumentParseFailureKind,
        /// Optional setting identifier where the parse or serialization failure occurred.
        setting: Option<SettingIdentifier>,
    },
    /// Missing, malformed, or unsupported-version backup on exact restore (`ST-03`, `XA-04`).
    BackupRestoreRefused {
        /// Closed backup-restore refusal classification.
        kind: SettingsBackupRefusalKind,
        /// Optional storage schema version associated with the refused backup.
        schema_version: Option<StorageSchemaVersion>,
    },
    /// Invalid store-root migration plan input or missing/mismatched single-use migration ticket (`ST-03`, `XA-04`).
    MigrationPlanRefused {
        /// Closed migration-plan refusal classification.
        kind: SettingsMigrationRefusalKind,
        /// Optional setting identifier targeted by the refused migration plan.
        setting: Option<SettingIdentifier>,
        /// Optional `ST-02` store root targeted by the refused migration plan.
        store_root: Option<StorageRootIdentifier>,
    },
    /// Preserved boxed [`StorageError`] from [`storage_port::error`] (`XA-04`).
    Storage {
        /// Optional attributed storage table identifier.
        table_id: Option<StorageTableId>,
        /// Uniquely owned boxed [`StorageError`] preserved intact without `Arc` or `Rc`.
        source: Box<StorageError>,
    },
}

/// Closed partition returned by [`SettingsCatalogueErrorCause::classify_cause`].
#[derive(Debug, PartialEq, Eq)]
pub enum SettingsClassifiedErrorCause {
    /// Pre-effect local settings-catalogue refusal cause.
    Local(SettingsLocalRefusalCause),
    /// Underlying `storage-port` failure carrying boxed [`StorageError`].
    Storage {
        /// Optional attributed storage table identifier.
        table_id: Option<StorageTableId>,
        /// Uniquely owned boxed [`StorageError`].
        source: Box<StorageError>,
    },
}

/// Narrowed pre-custody recoverable storage input guaranteeing pre-custody single-use recovery admission by construction.
#[derive(Debug, PartialEq, Eq)]
pub enum PreCustodyRecoverableStorageSource {
    /// Pre-custody adapter member failure constructed via [`StorageError::from_pre_custody_member`].
    Member(PreCustodyMemberStorageErrorParams),
    /// Pre-custody recovery-permitting storage refusal constructed via [`StorageError::from_pre_custody_refusal`].
    Refusal(PreCustodyRefusalStorageErrorParams),
}

/// Secret-free validation reason refusing contradictory error-construction inputs (`ST-03`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsErrorConstructionReason {
    /// `CoincidingStoreRootsPair::try_new` received two identical `ST-02` store roots.
    IdenticalStoreRootsInCollisionPair {
        /// Repeated `ST-02` store-root identifier.
        root: StorageRootIdentifier,
    },
    /// Explicit `scope` disagreed with `setting.catalogue_entry().scope`.
    SettingScopeMismatch {
        /// Setting identifier supplied in failure context.
        setting: SettingIdentifier,
        /// Authoritative catalogue scope of `setting`.
        expected_scope: SettingScopeIdentifier,
        /// Contradictory scope supplied by the caller.
        provided_scope: SettingScopeIdentifier,
    },
    /// Explicit `consent_item` disagreed with `setting.catalogue_entry().linked_consent_item`.
    SettingConsentItemMismatch {
        /// Setting identifier supplied in failure context.
        setting: SettingIdentifier,
        /// Authoritative optional consent item linked to `setting`.
        expected_consent_item: Option<ConsentItemIdentifier>,
        /// Contradictory consent item supplied by the caller.
        provided_consent_item: ConsentItemIdentifier,
    },
    /// Explicit `store_root` disagreed with `CoincidingStoreRootsPair::storage_root_for_setting(setting)`.
    SettingStoreRootMismatch {
        /// Setting identifier supplied in failure context.
        setting: SettingIdentifier,
        /// Authoritative optional `ST-02` store root owned by `setting`.
        expected_store_root: Option<StorageRootIdentifier>,
        /// Contradictory store root supplied by the caller.
        provided_store_root: StorageRootIdentifier,
    },
    /// `SettingsCatalogueErrorCause::Storage::table_id` disagreed with `context.table_id()`.
    StorageTableIdMismatch {
        /// Storage table identifier declared on `SettingsCatalogueErrorCause::Storage`.
        cause_table_id: StorageTableId,
        /// Contradictory storage table identifier declared on `SettingsCatalogueFailureContext`.
        context_table_id: StorageTableId,
    },
    /// A single-use recovery input was attached to a post-custody `StorageDisposition`.
    UnconsumedInputDisallowedForStorageDisposition {
        /// Post-custody `StorageDisposition` forbidding single-use recovery.
        disposition: StorageDisposition,
    },
    /// A single-use recovery input was attached to a zero-recovery `StorageRefusalKind`.
    UnconsumedInputDisallowedForStorageRefusalKind {
        /// Zero-recovery `StorageRefusalKind` forbidding single-use recovery.
        refusal_kind: StorageRefusalKind,
    },
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) error returned by [`SettingsCatalogueError::try_new`],
/// preserving any handed [`SettingsSingleUseRecoveryInput`] intact by move.
pub struct SettingsErrorConstructionError {
    pub(super) reason: SettingsErrorConstructionReason,
    pub(super) unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>,
}

/// Boundary constructor parameters moved into [`SettingsCatalogueError::try_new`].
#[derive(Debug, PartialEq, Eq)]
pub struct SettingsCatalogueErrorConstructorParams {
    /// Closed sixteen-arm refusal cause.
    pub cause: SettingsCatalogueErrorCause,
    /// Optional validated failure attribution context.
    pub context: Option<SettingsCatalogueFailureContext>,
    /// Optional move-only single-use input recovered on pre-effect refusal.
    pub unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>,
}

/// Typed infallible constructor parameters for [`SettingsCatalogueError::from_local_refusal`].
#[derive(Debug, PartialEq, Eq)]
pub struct LocalRefusalSettingsErrorParams {
    /// Narrowed pre-effect local refusal cause.
    pub cause: SettingsLocalRefusalCause,
    /// Optional validated failure attribution context.
    pub context: Option<SettingsCatalogueFailureContext>,
    /// Optional move-only single-use input recovered on pre-effect refusal.
    pub unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>,
}

/// Typed infallible constructor parameters for [`SettingsCatalogueError::from_storage`].
#[derive(Debug, PartialEq, Eq)]
pub struct StorageSettingsErrorParams {
    /// Preserved [`StorageError`] from [`storage_port::error`].
    pub source: StorageError,
    /// Optional validated failure attribution context supplying `table_id` directly.
    pub context: Option<SettingsCatalogueFailureContext>,
}

/// Typed infallible constructor parameters for [`SettingsCatalogueError::from_pre_custody_storage`].
#[derive(Debug, PartialEq, Eq)]
pub struct PreCustodyStorageSettingsErrorParams {
    /// Narrowed pre-custody recoverable storage source guaranteeing single-use recovery admission.
    pub pre_custody_storage: PreCustodyRecoverableStorageSource,
    /// Optional validated failure attribution context supplying `table_id` directly.
    pub context: Option<SettingsCatalogueFailureContext>,
    /// Optional move-only single-use input recovered on pre-custody storage failure.
    pub unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>,
}

/// Owned fields extracted from [`SettingsCatalogueError::into_parts`] by move with zero cloning.
#[derive(Debug, PartialEq, Eq)]
pub struct SettingsCatalogueErrorParts {
    /// Closed sixteen-arm refusal cause.
    pub cause: SettingsCatalogueErrorCause,
    /// Optional validated failure attribution context.
    pub context: Option<SettingsCatalogueFailureContext>,
    /// Optional move-only single-use input recovered from the error.
    pub unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>,
}

/// Uniquely owned, pointer-sized, secret-free (`!Clone`, `!Copy`, `Send + Sync + 'static`,
/// `std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes,
/// zero `Arc` or `Rc`) primary error exported by `settings-catalogue` behind uniquely owned
/// `Box<SettingsCatalogueErrorState>` storage (`ST-03`, `ST-08`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03, ST-08, XA-04@v2, BRANCH-ERROR-TRY-NEW-VALID-AND-INFALLIBLE-CONSTRUCTORS@v2, BRANCH-ERROR-INSPECTION-NO-SIDE-EFFECT-AND-STORAGE-DOWNCAST@v2, BRANCH-ERROR-SOURCE-CHAIN-AND-SECRET-FREE-DIAGNOSTICS, BRANCH-ERROR-CONSUMING-RECOVERY-AND-PARTS@v2
/// // Contract: SettingsCatalogueError::from_local_refusal constructs a uniquely owned pointer-sized pre-effect refusal behind Box<SettingsCatalogueErrorState> preserving single-use recovery inputs by move, rendering secret-free XA-04 diagnostics, and extracting recovery inputs via into_unconsumed_single_use_input.
/// // Arrange: a ForbiddenSetting local refusal cause and a 16-byte PublicUnscoped PresenceConfirmationNonce SingleUseWrapper carrying marker bytes.
/// // Act: measure size_of::<SettingsCatalogueError>(), construct via from_local_refusal, inspect capability, recovery_action, no-side-effect flag, Display text, and extract the single-use input by move.
/// // Assert: size_of::<SettingsCatalogueError>() equals size_of::<usize>() (<= 64 bytes), classifications match (SettingsAdmission, RemoveForbiddenSetting, true), Display omits raw marker bytes, and into_unconsumed_single_use_input recovers the exact PresenceConfirmationNonce input.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use settings_catalogue::declaration::ForbiddenSettingKind;
/// use settings_catalogue::error::{
///     LocalRefusalSettingsErrorParams, SettingsCapabilityKind, SettingsCatalogueError,
///     SettingsLocalRefusalCause, SettingsRecoveryAction, SettingsSingleUseInputKind,
///     SettingsSingleUseRecoveryInput,
/// };
///
/// // Arrange
/// let nonce_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: 16,
///     },
///     material: SingleUseMaterial::Public(b"SECRET_NONCE_TAG".to_vec()),
/// })?;
/// let error = SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
///     cause: SettingsLocalRefusalCause::ForbiddenSetting {
///         kind: ForbiddenSettingKind::DisableHardZeroization,
///     },
///     context: None,
///     unconsumed_single_use_input: Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
///         nonce_wrapper,
///     )),
/// });
///
/// // Act
/// let error_size = std::mem::size_of::<SettingsCatalogueError>();
/// let capability = error.capability();
/// let action = error.recovery_action();
/// let no_side_effect = error.preserves_no_side_effect_guarantee();
/// let rendered = error.to_string();
/// let recovered = error.into_unconsumed_single_use_input();
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size <= 64);
/// assert_eq!(capability, SettingsCapabilityKind::SettingsAdmission);
/// assert_eq!(action, SettingsRecoveryAction::RemoveForbiddenSetting);
/// assert!(no_side_effect);
/// assert!(rendered.contains("forbidden_setting"));
/// assert!(!rendered.contains("SECRET_NONCE_TAG"));
/// assert_eq!(
///     recovered.as_ref().map(SettingsSingleUseRecoveryInput::kind),
///     Some(SettingsSingleUseInputKind::PresenceConfirmationNonce)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SettingsCatalogueError {
    pub(super) state: Box<SettingsCatalogueErrorState>,
}

/// Private heap-allocated state sealed behind uniquely owned `Box<SettingsCatalogueErrorState>` so
/// [`SettingsCatalogueError`] remains pointer-sized (`< 128` bytes).
pub(super) struct SettingsCatalogueErrorState {
    pub(super) cause: SettingsCatalogueErrorCause,
    pub(super) context: Option<SettingsCatalogueFailureContext>,
    pub(super) unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>,
}
