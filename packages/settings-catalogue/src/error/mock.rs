//! Reusable `test-support` builders (`*Overrides` and `build_*`) and move-only single-use recovery helpers for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use storage_port::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageRootIdentifier,
    StorageTableId, build_single_use_storage_checkpoint_ticket,
};

use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier,
};

use super::interface::{
    CoincidingStoreRootsPair, CoincidingStoreRootsPairConstructorParams, DistinctStoreRootPair,
    DistinctStoreRootPairParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueFailureContext, SettingsCatalogueFailureContextConstructorParams,
    SettingsCatalogueFailureScope, SettingsSingleUseRecoveryInput,
};
pub use super::mock_error::{
    LocalRefusalSettingsErrorParamsOverrides, PreCustodyStorageSettingsErrorParamsOverrides,
    SettingsCatalogueErrorConstructorParamsOverrides, SettingsCatalogueErrorPartsOverrides,
    SettingsErrorConstructionErrorOverrides, StorageSettingsErrorParamsOverrides,
    build_local_refusal_settings_error_params, build_pre_custody_storage_settings_error_params,
    build_settings_catalogue_error, build_settings_catalogue_error_constructor_params,
    build_settings_catalogue_error_parts, build_settings_error_construction_error,
    build_storage_settings_catalogue_error, build_storage_settings_error_params,
};

const DEFAULT_PRESENCE_NONCE_BYTE_LENGTH: usize = 32;

/// Optional field overrides for [`build_coinciding_store_roots_pair_constructor_params`] and [`build_coinciding_store_roots_pair`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoincidingStoreRootsPairConstructorParamsOverrides {
    /// Optional replacement first `ST-02` [`StorageRootIdentifier`].
    pub first_root: Option<StorageRootIdentifier>,
    /// Optional replacement second `ST-02` [`StorageRootIdentifier`].
    pub second_root: Option<StorageRootIdentifier>,
}

/// Builds a valid [`CoincidingStoreRootsPairConstructorParams`] with distinct defaults while preserving explicit overrides verbatim.
#[must_use]
pub fn build_coinciding_store_roots_pair_constructor_params(
    overrides: CoincidingStoreRootsPairConstructorParamsOverrides,
) -> CoincidingStoreRootsPairConstructorParams {
    let first_root = overrides
        .first_root
        .unwrap_or(StorageRootIdentifier::Configuration);
    let second_root = overrides.second_root.unwrap_or(match first_root {
        StorageRootIdentifier::PlaintextCas => StorageRootIdentifier::Configuration,
        StorageRootIdentifier::Configuration
        | StorageRootIdentifier::OwnedCiphertext
        | StorageRootIdentifier::JobStore
        | StorageRootIdentifier::LogsAndMetrics
        | StorageRootIdentifier::Temporary => StorageRootIdentifier::PlaintextCas,
    });
    CoincidingStoreRootsPairConstructorParams {
        first_root,
        second_root,
    }
}

/// Optional field overrides for [`build_distinct_store_root_pair_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctStoreRootPairParamsOverrides {
    /// Optional replacement [`DistinctStoreRootPair`].
    pub pair: Option<DistinctStoreRootPair>,
}

/// Builds a valid [`DistinctStoreRootPairParams`] defaulting to [`DistinctStoreRootPair::ConfigurationAndPlaintextCas`].
#[must_use]
pub fn build_distinct_store_root_pair_params(
    overrides: DistinctStoreRootPairParamsOverrides,
) -> DistinctStoreRootPairParams {
    DistinctStoreRootPairParams {
        pair: overrides
            .pair
            .unwrap_or(DistinctStoreRootPair::ConfigurationAndPlaintextCas),
    }
}

/// Builds a validated [`CoincidingStoreRootsPair`] via [`CoincidingStoreRootsPair::try_new`].
#[must_use]
pub fn build_coinciding_store_roots_pair(
    overrides: CoincidingStoreRootsPairConstructorParamsOverrides,
) -> CoincidingStoreRootsPair {
    CoincidingStoreRootsPair::try_new(build_coinciding_store_roots_pair_constructor_params(
        overrides,
    ))
    .expect(
        "built CoincidingStoreRootsPairConstructorParams contain two distinct ST-02 store roots",
    )
}

/// Optional field overrides for [`build_settings_catalogue_failure_context_constructor_params`] and [`build_settings_catalogue_failure_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsCatalogueFailureContextConstructorParamsOverrides {
    /// Optional replacement `setting`.
    pub setting: Option<Option<SettingIdentifier>>,
    /// Optional replacement `scope`.
    pub scope: Option<Option<SettingScopeIdentifier>>,
    /// Optional replacement `surface`.
    pub surface: Option<Option<SettingsSurfaceIdentifier>>,
    /// Optional replacement `consent_item`.
    pub consent_item: Option<Option<ConsentItemIdentifier>>,
    /// Optional replacement `consent_operation`.
    pub consent_operation: Option<Option<ConsentTraceOperationKind>>,
    /// Optional replacement `store_root`.
    pub store_root: Option<Option<StorageRootIdentifier>>,
    /// Optional replacement `table_id`.
    pub table_id: Option<Option<StorageTableId>>,
    /// Optional replacement `stage_idempotency_key`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds a coherent [`SettingsCatalogueFailureContextConstructorParams`], aligning un-overridden dependent fields
/// to `setting` while preserving every explicit override verbatim.
#[must_use]
pub fn build_settings_catalogue_failure_context_constructor_params(
    overrides: SettingsCatalogueFailureContextConstructorParamsOverrides,
) -> SettingsCatalogueFailureContextConstructorParams {
    let setting = overrides
        .setting
        .unwrap_or(Some(SettingIdentifier::PlaintextCasRoot));
    let scope = match overrides.scope {
        Some(explicit_scope) => explicit_scope,
        None => setting.map(|id| id.catalogue_entry().scope),
    };
    let consent_item = match overrides.consent_item {
        Some(explicit_consent) => explicit_consent,
        None => setting.and_then(|id| id.catalogue_entry().linked_consent_item),
    };
    let store_root = match overrides.store_root {
        Some(explicit_root) => explicit_root,
        None => setting.and_then(CoincidingStoreRootsPair::storage_root_for_setting),
    };
    SettingsCatalogueFailureContextConstructorParams {
        setting,
        scope,
        surface: overrides
            .surface
            .unwrap_or(Some(SettingsSurfaceIdentifier::Cli)),
        consent_item,
        consent_operation: overrides
            .consent_operation
            .unwrap_or(Some(ConsentTraceOperationKind::UpdateSetting)),
        store_root,
        table_id: overrides.table_id.unwrap_or(Some(StorageTableId::Settings)),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_scoped_settings_catalogue_failure_context_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopedSettingsCatalogueFailureContextParamsOverrides {
    /// Optional replacement [`SettingsCatalogueFailureScope`].
    pub scope: Option<SettingsCatalogueFailureScope>,
    /// Optional replacement `surface`.
    pub surface: Option<Option<SettingsSurfaceIdentifier>>,
    /// Optional replacement `consent_operation`.
    pub consent_operation: Option<Option<ConsentTraceOperationKind>>,
    /// Optional replacement `table_id`.
    pub table_id: Option<Option<StorageTableId>>,
    /// Optional replacement `stage_idempotency_key`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds a valid [`ScopedSettingsCatalogueFailureContextParams`] for [`SettingsCatalogueFailureContext::from_scope`].
#[must_use]
pub fn build_scoped_settings_catalogue_failure_context_params(
    overrides: ScopedSettingsCatalogueFailureContextParamsOverrides,
) -> ScopedSettingsCatalogueFailureContextParams {
    ScopedSettingsCatalogueFailureContextParams {
        scope: overrides
            .scope
            .unwrap_or(SettingsCatalogueFailureScope::Setting(
                SettingIdentifier::PlaintextCasRoot,
            )),
        surface: overrides
            .surface
            .unwrap_or(Some(SettingsSurfaceIdentifier::Cli)),
        consent_operation: overrides
            .consent_operation
            .unwrap_or(Some(ConsentTraceOperationKind::UpdateSetting)),
        table_id: overrides.table_id.unwrap_or(Some(StorageTableId::Settings)),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Builds a validated [`SettingsCatalogueFailureContext`] via [`SettingsCatalogueFailureContext::try_new`].
#[must_use]
pub fn build_settings_catalogue_failure_context(
    overrides: SettingsCatalogueFailureContextConstructorParamsOverrides,
) -> SettingsCatalogueFailureContext {
    SettingsCatalogueFailureContext::try_new(
        build_settings_catalogue_failure_context_constructor_params(overrides),
    )
    .expect("built SettingsCatalogueFailureContextConstructorParams satisfy context coherence invariants")
}

/// Builds a [`SettingsSingleUseRecoveryInput::PresenceConfirmationNonce`] composing [`build_public_single_use_wrapper`]
/// with [`PublicSingleUseMaterialKind::PresenceConfirmationNonce`].
#[must_use]
pub fn build_presence_nonce_recovery_input(
    overrides: SingleUseWrapperConstructorParamsOverrides,
) -> SettingsSingleUseRecoveryInput {
    let default_nonce_form = match overrides.material.as_ref() {
        Some(SingleUseMaterial::Public(bytes))
            if (MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH).contains(&bytes.len()) =>
        {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: bytes.len(),
            }
        }
        Some(SingleUseMaterial::Secret(_) | SingleUseMaterial::Public(_)) | None => {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTE_LENGTH,
            }
        }
    };
    let wrapper = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(overrides.form_descriptor.unwrap_or(default_nonce_form)),
        material: overrides.material,
    });
    SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(wrapper)
}

/// Builds a [`SettingsSingleUseRecoveryInput::StoreRootMigrationTicket`] composing [`build_single_use_storage_checkpoint_ticket`].
#[must_use]
pub fn build_migration_ticket_recovery_input(
    overrides: SingleUseStorageCheckpointTicketConstructorParamsOverrides,
) -> SettingsSingleUseRecoveryInput {
    SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
        build_single_use_storage_checkpoint_ticket(overrides),
    )
}
