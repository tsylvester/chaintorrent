//! Reusable `test-support` `Overrides` and `build_*` builders for table keys, data-only record views,
//! [`super::StorageDeclaration`], and [`super::StoragePlanParams`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, IntervalIndexConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64EntitlementView,
    ProtocolBytes64PrincipalView, SettlementTierIdentifier, build_deployment_id,
    build_entitlement_id, build_interval_index, build_parameter_set_digest, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MAGNET_BTIH_PREFIX, MerkleStreamLocatorView,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
    SwarmLocatorView,
};

use super::interface::{
    STORAGE_BYTES64_WIDTH, StorageHoldingKind, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableId,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageTableSchemaForm, StorageTransactionForm,
};
use super::interface_products::{
    CasIndexRecordView, CiphertextHoldingRecordView, EntitlementStorageRecordView,
    HeldSidecarBindingView, PrincipalScopedMetadataRecordView, StorageTableKeyView,
    StorageTableRecordView, TransactionalMetadataRecordView,
};

pub use super::mock_declarations::{
    StorageDeclarationConstructorParamsOverrides, StorageFormInheritanceRuleOverrides,
    StorageKeyedRecordEntryViewOverrides, StoragePlanParamsConstructorParamsOverrides,
    StorageProductKeyedDigestParamsOverrides, StorageStageOperationPlanOverrides,
    StorageTableOperationViewOverrides, StorageTransactionFencingViewOverrides,
    build_storage_declaration, build_storage_declaration_constructor_params,
    build_storage_form_inheritance_rule, build_storage_keyed_record_entry_view,
    build_storage_plan_params, build_storage_plan_params_constructor_params,
    build_storage_product_keyed_digest_params, build_storage_stage_operation_plan,
    build_storage_table_operation_view, build_storage_transaction_fencing_view,
};

pub(super) const DEFAULT_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_BYTES64_KEY: [u8; STORAGE_BYTES64_WIDTH] =
    [0x41_u8; STORAGE_BYTES64_WIDTH];
pub(super) const DEFAULT_TABLE_SCHEMA_FORM: StorageTableSchemaForm = StorageTableSchemaForm::Jobs {
    schema_version: StorageSchemaVersion::V1,
};
pub(super) const DEFAULT_TRANSACTION_FORM: StorageTransactionForm =
    StorageTransactionForm::AtomicWrite {
        table_schema: DEFAULT_TABLE_SCHEMA_FORM,
    };
pub(super) const DEFAULT_MIGRATION_CHECKPOINT_FORM: StorageCheckpointForm =
    StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
pub(super) const DEFAULT_CHECKPOINT_FORM: StorageCheckpointForm =
    StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };

pub(super) fn build_merkle_root_for_scheme(
    scheme_id: CommitmentSchemeId,
    fill_byte: u8,
) -> MerkleRoot {
    let active = if fill_byte == 0 { 0x5A_u8 } else { fill_byte };
    let bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [active; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            buf[..32].fill(active);
            buf
        }
    };
    MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .expect("scheme-aligned non-zero bytes construct valid MerkleRoot")
}

pub(super) fn build_locator_for_ciphertext(
    scheme_id: CommitmentSchemeId,
    locator_kind: SwarmLocatorKind,
    ciphertext_root: MerkleRoot,
    seed_byte: u8,
) -> SwarmLocatorProduct {
    let active = if seed_byte == 0 { 0x2B_u8 } else { seed_byte };
    let codec_kind = if active & 1 == 0 {
        SwarmCodecKind::FieldFrame
    } else {
        SwarmCodecKind::EvmAbi
    };
    let (form, addressing) = match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih = [active; BTIH_V1_BYTE_LENGTH];
            let mut magnet_uri = String::from(MAGNET_BTIH_PREFIX);
            for byte in btih {
                magnet_uri.push_str(&format!("{byte:02x}"));
            }
            (
                SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id,
                    codec_kind,
                },
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView { btih, magnet_uri }),
            )
        }
        SwarmLocatorKind::MerkleStreamNative => (
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: Some(format!("https://relay-{active}.chaintorrent.example:443")),
            }),
        ),
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::RootOnly {
                object_root: ciphertext_root,
            },
            addressing,
        },
    })
    .expect("root-aligned swarm locator constructs cleanly")
}

pub(super) fn valid_key_for_table_schema(
    table_schema: StorageTableSchemaForm,
    fill_byte: u8,
) -> StorageTableKeyView {
    let active = if fill_byte == 0 { 0x31_u8 } else { fill_byte };
    match table_schema {
        StorageTableSchemaForm::CiphertextIndex { scheme_id, .. } => {
            StorageTableKeyView::CiphertextRoot(build_merkle_root_for_scheme(scheme_id, active))
        }
        StorageTableSchemaForm::CasIndex { .. } => StorageTableKeyView::CasAssetRoot(
            build_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, active),
        ),
        StorageTableSchemaForm::Entitlements {
            entitlement_id_form,
            ..
        } => {
            let view = match entitlement_id_form {
                EntitlementIdFormDescriptor::EvmUint256 => {
                    EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                        bytes: [active; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                    })
                }
                EntitlementIdFormDescriptor::ProtocolBytes64 => {
                    EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                        bytes: [active; BYTES64_IDENTIFIER_BYTES],
                    })
                }
            };
            StorageTableKeyView::Entitlement(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(entitlement_id_form),
                    view: Some(view),
                },
            ))
        }
        StorageTableSchemaForm::Settings { .. }
        | StorageTableSchemaForm::ConsentTrace { .. }
        | StorageTableSchemaForm::Jobs { .. }
        | StorageTableSchemaForm::Resolutions { .. }
        | StorageTableSchemaForm::Requests { .. }
        | StorageTableSchemaForm::Independence { .. }
        | StorageTableSchemaForm::StateViews { .. }
        | StorageTableSchemaForm::Health { .. } => {
            StorageTableKeyView::Bytes64Key([active; STORAGE_BYTES64_WIDTH])
        }
    }
}

pub(super) fn valid_record_for_table_schema(
    table_schema: StorageTableSchemaForm,
    key: &StorageTableKeyView,
    fill_byte: u8,
) -> StorageTableRecordView {
    let active = if fill_byte == 0 { 0x47_u8 } else { fill_byte };
    match table_schema {
        StorageTableSchemaForm::CiphertextIndex {
            scheme_id,
            locator_kind,
            ..
        } => {
            let ciphertext_root = match key {
                StorageTableKeyView::CiphertextRoot(root) if root.scheme_id() == scheme_id => *root,
                StorageTableKeyView::CiphertextRoot(_)
                | StorageTableKeyView::CasAssetRoot(_)
                | StorageTableKeyView::Entitlement(_)
                | StorageTableKeyView::Bytes64Key(_) => {
                    build_merkle_root_for_scheme(scheme_id, active)
                }
            };
            StorageTableRecordView::CiphertextHolding(Box::new(CiphertextHoldingRecordView {
                holding_kind: StorageHoldingKind::Obligated,
                ciphertext_byte_length: 8_192,
                deployment_id: Some(build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                )),
                locators: vec![build_locator_for_ciphertext(
                    scheme_id,
                    locator_kind,
                    ciphertext_root,
                    active,
                )],
                held_sidecars: vec![HeldSidecarBindingView {
                    parameter_set_digest: build_parameter_set_digest(
                        ParameterSetDigestConstructorParamsOverrides::default(),
                    ),
                    sidecar_root: build_merkle_root_for_scheme(scheme_id, active ^ 0x11_u8),
                }],
            }))
        }
        StorageTableSchemaForm::CasIndex { .. } => {
            StorageTableRecordView::CasIndex(Box::new(CasIndexRecordView {
                tarball_byte_length: 16_384,
                integrity_digest: [active; STORAGE_BYTES64_WIDTH],
                resolving_project_count: 1,
                pinned_by_live_project: true,
                last_used_unix_millis: DEFAULT_UNIX_MILLIS,
            }))
        }
        StorageTableSchemaForm::Entitlements { .. } => {
            let slot_fill = if active == u8::MAX {
                1_u8
            } else {
                active.saturating_add(1)
            };
            StorageTableRecordView::Entitlement(Box::new(EntitlementStorageRecordView {
                asset_root: build_merkle_root_for_scheme(
                    CommitmentSchemeId::CtMerkle512_4kV1,
                    active,
                ),
                parameter_set_digest: build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides::default(),
                ),
                interval_index: build_interval_index(
                    IntervalIndexConstructorParamsOverrides::default(),
                ),
                envelope_digest: [active; STORAGE_BYTES64_WIDTH],
                custody_envelope_slot_digest: [slot_fill; STORAGE_BYTES64_WIDTH],
            }))
        }
        StorageTableSchemaForm::Settings {
            schema_version,
            principal_id_form,
        }
        | StorageTableSchemaForm::ConsentTrace {
            schema_version,
            principal_id_form,
        } => {
            let principal_view = match principal_id_form {
                PrincipalIdFormDescriptor::EvmBytes20 => {
                    PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: [active; EVM_PRINCIPAL_ID_BYTES],
                    })
                }
                PrincipalIdFormDescriptor::ProtocolBytes64 => {
                    PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: [active; BYTES64_IDENTIFIER_BYTES],
                    })
                }
            };
            StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                PrincipalScopedMetadataRecordView {
                    record_schema_version: schema_version,
                    acting_principal: Some(build_principal_id(
                        PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(principal_id_form),
                            view: Some(principal_view),
                        },
                    )),
                    recorded_at_unix_millis: DEFAULT_UNIX_MILLIS,
                    canonical_data_bytes: vec![active; 16],
                },
            ))
        }
        StorageTableSchemaForm::Jobs { schema_version }
        | StorageTableSchemaForm::Resolutions { schema_version }
        | StorageTableSchemaForm::Requests { schema_version }
        | StorageTableSchemaForm::Independence { schema_version }
        | StorageTableSchemaForm::StateViews { schema_version }
        | StorageTableSchemaForm::Health { schema_version } => {
            let table_id = table_schema.table_id();
            StorageTableRecordView::TransactionalMetadata(Box::new(
                TransactionalMetadataRecordView {
                    record_schema_version: schema_version,
                    settlement_tier: (table_id == StorageTableId::StateViews)
                        .then_some(SettlementTierIdentifier::Settled),
                    stage_idempotency_key: (table_id == StorageTableId::Jobs).then(|| {
                        build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides::default(),
                        )
                    }),
                    updated_at_unix_millis: DEFAULT_UNIX_MILLIS,
                    canonical_data_bytes: vec![active; 16],
                },
            ))
        }
    }
}

/// Optional variant override for [`build_storage_table_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTableKeyViewOverrides {
    /// Optional replacement [`StorageTableKeyView`].
    pub key: Option<StorageTableKeyView>,
}

/// Builds a valid [`StorageTableKeyView`] defaulting to a non-zero `Bytes64Key`.
pub fn build_storage_table_key_view(
    overrides: StorageTableKeyViewOverrides,
) -> StorageTableKeyView {
    overrides
        .key
        .unwrap_or(StorageTableKeyView::Bytes64Key(DEFAULT_BYTES64_KEY))
}

/// Optional field overrides for [`build_held_sidecar_binding_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HeldSidecarBindingViewOverrides {
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<protocol_products::deployment_identity::ParameterSetDigest>,
    /// Optional replacement `sidecar_root`.
    pub sidecar_root: Option<MerkleRoot>,
}

/// Builds a valid [`HeldSidecarBindingView`].
pub fn build_held_sidecar_binding_view(
    overrides: HeldSidecarBindingViewOverrides,
) -> HeldSidecarBindingView {
    HeldSidecarBindingView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        sidecar_root: overrides
            .sidecar_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_ciphertext_holding_record_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CiphertextHoldingRecordViewOverrides {
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<StorageHoldingKind>,
    /// Optional replacement `ciphertext_byte_length`.
    pub ciphertext_byte_length: Option<u64>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<protocol_products::deployment_identity::DeploymentId>>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `held_sidecars`.
    pub held_sidecars: Option<Vec<HeldSidecarBindingView>>,
}

/// Builds a valid [`CiphertextHoldingRecordView`] (`SW-05`).
pub fn build_ciphertext_holding_record_view(
    overrides: CiphertextHoldingRecordViewOverrides,
) -> CiphertextHoldingRecordView {
    let root = build_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, 0x31_u8);
    CiphertextHoldingRecordView {
        holding_kind: overrides
            .holding_kind
            .unwrap_or(StorageHoldingKind::Obligated),
        ciphertext_byte_length: overrides.ciphertext_byte_length.unwrap_or(8_192),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
        locators: overrides.locators.unwrap_or_else(|| {
            vec![build_locator_for_ciphertext(
                CommitmentSchemeId::CtMerkle512_4kV1,
                SwarmLocatorKind::BitTorrentV1,
                root,
                0x3A_u8,
            )]
        }),
        held_sidecars: overrides.held_sidecars.unwrap_or_else(|| {
            vec![build_held_sidecar_binding_view(
                HeldSidecarBindingViewOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_cas_index_record_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasIndexRecordViewOverrides {
    /// Optional replacement `tarball_byte_length`.
    pub tarball_byte_length: Option<u64>,
    /// Optional replacement `integrity_digest`.
    pub integrity_digest: Option<[u8; STORAGE_BYTES64_WIDTH]>,
    /// Optional replacement `resolving_project_count`.
    pub resolving_project_count: Option<u32>,
    /// Optional replacement `pinned_by_live_project`.
    pub pinned_by_live_project: Option<bool>,
    /// Optional replacement `last_used_unix_millis`.
    pub last_used_unix_millis: Option<u64>,
}

/// Builds a valid [`CasIndexRecordView`] (`SW-05`).
pub fn build_cas_index_record_view(overrides: CasIndexRecordViewOverrides) -> CasIndexRecordView {
    CasIndexRecordView {
        tarball_byte_length: overrides.tarball_byte_length.unwrap_or(16_384),
        integrity_digest: overrides
            .integrity_digest
            .unwrap_or([0x52_u8; STORAGE_BYTES64_WIDTH]),
        resolving_project_count: overrides.resolving_project_count.unwrap_or(1),
        pinned_by_live_project: overrides.pinned_by_live_project.unwrap_or(true),
        last_used_unix_millis: overrides
            .last_used_unix_millis
            .unwrap_or(DEFAULT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_entitlement_storage_record_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntitlementStorageRecordViewOverrides {
    /// Optional replacement `asset_root`.
    pub asset_root: Option<MerkleRoot>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<protocol_products::deployment_identity::ParameterSetDigest>,
    /// Optional replacement `interval_index`.
    pub interval_index: Option<protocol_products::deployment_identity::IntervalIndex>,
    /// Optional replacement `envelope_digest`.
    pub envelope_digest: Option<[u8; STORAGE_BYTES64_WIDTH]>,
    /// Optional replacement `custody_envelope_slot_digest`.
    pub custody_envelope_slot_digest: Option<[u8; STORAGE_BYTES64_WIDTH]>,
}

/// Builds a valid [`EntitlementStorageRecordView`].
pub fn build_entitlement_storage_record_view(
    overrides: EntitlementStorageRecordViewOverrides,
) -> EntitlementStorageRecordView {
    EntitlementStorageRecordView {
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        envelope_digest: overrides
            .envelope_digest
            .unwrap_or([0x61_u8; STORAGE_BYTES64_WIDTH]),
        custody_envelope_slot_digest: overrides
            .custody_envelope_slot_digest
            .unwrap_or([0x62_u8; STORAGE_BYTES64_WIDTH]),
    }
}

/// Optional field overrides for [`build_principal_scoped_metadata_record_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrincipalScopedMetadataRecordViewOverrides {
    /// Optional replacement `record_schema_version`.
    pub record_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement `acting_principal`.
    pub acting_principal: Option<Option<protocol_products::deployment_identity::PrincipalId>>,
    /// Optional replacement `recorded_at_unix_millis`.
    pub recorded_at_unix_millis: Option<u64>,
    /// Optional replacement `canonical_data_bytes`.
    pub canonical_data_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PrincipalScopedMetadataRecordView`].
pub fn build_principal_scoped_metadata_record_view(
    overrides: PrincipalScopedMetadataRecordViewOverrides,
) -> PrincipalScopedMetadataRecordView {
    PrincipalScopedMetadataRecordView {
        record_schema_version: overrides
            .record_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        acting_principal: overrides.acting_principal.unwrap_or_else(|| {
            Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            ))
        }),
        recorded_at_unix_millis: overrides
            .recorded_at_unix_millis
            .unwrap_or(DEFAULT_UNIX_MILLIS),
        canonical_data_bytes: overrides
            .canonical_data_bytes
            .unwrap_or_else(|| b"default-principal-record".to_vec()),
    }
}

/// Optional field overrides for [`build_transactional_metadata_record_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransactionalMetadataRecordViewOverrides {
    /// Optional replacement `record_schema_version`.
    pub record_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement `settlement_tier`.
    pub settlement_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement `stage_idempotency_key`.
    pub stage_idempotency_key:
        Option<Option<boundary_wrappers::idempotency_primitives::StageIdempotencyKey>>,
    /// Optional replacement `updated_at_unix_millis`.
    pub updated_at_unix_millis: Option<u64>,
    /// Optional replacement `canonical_data_bytes`.
    pub canonical_data_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`TransactionalMetadataRecordView`] aligned with `Jobs` table defaults.
pub fn build_transactional_metadata_record_view(
    overrides: TransactionalMetadataRecordViewOverrides,
) -> TransactionalMetadataRecordView {
    TransactionalMetadataRecordView {
        record_schema_version: overrides
            .record_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        settlement_tier: overrides.settlement_tier.unwrap_or(None),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        updated_at_unix_millis: overrides
            .updated_at_unix_millis
            .unwrap_or(DEFAULT_UNIX_MILLIS),
        canonical_data_bytes: overrides
            .canonical_data_bytes
            .unwrap_or_else(|| b"default-transactional-record".to_vec()),
    }
}

/// Optional variant override for [`build_storage_table_record_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTableRecordViewOverrides {
    /// Optional replacement [`StorageTableRecordView`].
    pub record: Option<StorageTableRecordView>,
}

/// Builds a valid [`StorageTableRecordView`] defaulting to `TransactionalMetadata`.
pub fn build_storage_table_record_view(
    overrides: StorageTableRecordViewOverrides,
) -> StorageTableRecordView {
    overrides.record.unwrap_or_else(|| {
        StorageTableRecordView::TransactionalMetadata(Box::new(
            build_transactional_metadata_record_view(
                TransactionalMetadataRecordViewOverrides::default(),
            ),
        ))
    })
}
