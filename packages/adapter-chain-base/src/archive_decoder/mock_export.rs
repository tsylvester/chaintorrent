//! Reusable `test-support` builders for `HARD`-finalized `B_freeze` export entries, snapshots, and persisted fuzz regression cases in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    DeploymentId, DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, IntervalIndexView, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier, build_compatibility_suite_id, build_deployment_id,
    build_entitlement_id, build_interval_index, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId, build_pq_key_commitment,
};

use super::interface::{
    BaseArchiveEnvelopeSourceKind, BaseArchiveEventKind, BaseFreezeAccountBindingEntry,
    BaseFreezeDeploymentEntry, BaseFreezeEntitlementEnvelopeEntry, BaseFreezeEscrowLockEntry,
    BaseFreezeExportRecordKind, BaseFreezeExportSnapshotInput, MAX_B_FREEZE_EXPORT_RECORDS,
};
use super::interface_async::{BaseArchiveDecoderFuzzRegressionCase, VerifyHardBFreezeExportParams};
use super::mock::{
    DEFAULT_TEST_FREEZE_BLOCK_NUMBER, build_default_bn254_envelope,
    build_valid_pq_rotation_calldata_bytes,
};

/// Optional field overrides for [`build_verify_hard_b_freeze_export_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyHardBFreezeExportParamsOverrides<'a> {
    /// Optional replacement `max_total_records`.
    pub max_total_records: Option<usize>,
    /// Optional replacement `integrity_digest_context`.
    pub integrity_digest_context: Option<&'a [u8]>,
}

/// Builds a valid [`VerifyHardBFreezeExportParams`] taking handed secret/key borrows ahead of overrides.
#[must_use]
pub fn build_verify_hard_b_freeze_export_params<'a>(
    integrity_digest_secret: Option<&'a SecretWrapper>,
    integrity_digest_key: Option<&'a [u8]>,
    overrides: VerifyHardBFreezeExportParamsOverrides<'a>,
) -> VerifyHardBFreezeExportParams<'a> {
    VerifyHardBFreezeExportParams {
        max_total_records: overrides
            .max_total_records
            .unwrap_or(MAX_B_FREEZE_EXPORT_RECORDS),
        integrity_digest_secret,
        integrity_digest_key,
        integrity_digest_context: overrides
            .integrity_digest_context
            .unwrap_or(b"chaintorrent.base.b_freeze.export.v1"),
    }
}

/// Optional field overrides for [`build_base_freeze_account_binding_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseFreezeAccountBindingEntryOverrides {
    /// Optional replacement `account_principal`.
    pub account_principal: Option<PrincipalId>,
    /// Optional replacement `pq_key_commitment`.
    pub pq_key_commitment: Option<PqKeyCommitment>,
}

/// Builds a valid [`BaseFreezeAccountBindingEntry`].
#[must_use]
pub fn build_base_freeze_account_binding_entry(
    overrides: BaseFreezeAccountBindingEntryOverrides,
) -> BaseFreezeAccountBindingEntry {
    BaseFreezeAccountBindingEntry {
        account_principal: overrides.account_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                })),
            })
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(
                protocol_products::key_commitment::PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                    view: None,
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_base_freeze_deployment_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseFreezeDeploymentEntryOverrides {
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `allocation_single_use_form`.
    pub allocation_single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `compatibility_suite_id`.
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
}

/// Builds a valid [`BaseFreezeDeploymentEntry`].
#[must_use]
pub fn build_base_freeze_deployment_entry(
    overrides: BaseFreezeDeploymentEntryOverrides,
) -> BaseFreezeDeploymentEntry {
    BaseFreezeDeploymentEntry {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        allocation_single_use_form: overrides.allocation_single_use_form.unwrap_or(
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 64,
            },
        ),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        compatibility_suite_id: overrides.compatibility_suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_base_freeze_entitlement_envelope_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseFreezeEntitlementEnvelopeEntryOverrides {
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `interval_index`.
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement `recipient_principal`.
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement `envelope`.
    pub envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`BaseFreezeEntitlementEnvelopeEntry`].
#[must_use]
pub fn build_base_freeze_entitlement_envelope_entry(
    overrides: BaseFreezeEntitlementEnvelopeEntryOverrides,
) -> BaseFreezeEntitlementEnvelopeEntry {
    BaseFreezeEntitlementEnvelopeEntry {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
                view: Some(EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                    bytes: [0x55_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                })),
            })
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                view: Some(IntervalIndexView { interval: 1_u64 }),
            })
        }),
        recipient_principal: overrides.recipient_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x66_u8; EVM_PRINCIPAL_ID_BYTES],
                })),
            })
        }),
        envelope: overrides
            .envelope
            .unwrap_or_else(build_default_bn254_envelope),
    }
}

/// Optional field overrides for [`build_base_freeze_escrow_lock_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseFreezeEscrowLockEntryOverrides {
    /// Optional replacement `lock_id`.
    pub lock_id: Option<[u8; 32]>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `buyer_principal`.
    pub buyer_principal: Option<PrincipalId>,
    /// Optional replacement `auto_refund_eligible`.
    pub auto_refund_eligible: Option<bool>,
}

/// Builds a valid [`BaseFreezeEscrowLockEntry`].
#[must_use]
pub fn build_base_freeze_escrow_lock_entry(
    overrides: BaseFreezeEscrowLockEntryOverrides,
) -> BaseFreezeEscrowLockEntry {
    BaseFreezeEscrowLockEntry {
        lock_id: overrides.lock_id.unwrap_or([0x77_u8; 32]),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        buyer_principal: overrides.buyer_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x88_u8; EVM_PRINCIPAL_ID_BYTES],
                })),
            })
        }),
        auto_refund_eligible: overrides.auto_refund_eligible.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_base_freeze_export_snapshot_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseFreezeExportSnapshotInputOverrides {
    /// Optional replacement `freeze_block_number`.
    pub freeze_block_number: Option<u64>,
    /// Optional replacement `freeze_block_hash`.
    pub freeze_block_hash: Option<[u8; 32]>,
    /// Optional replacement `settlement_tier`.
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `state_root`.
    pub state_root: Option<[u8; 32]>,
    /// Optional replacement `account_bindings`.
    pub account_bindings: Option<Vec<BaseFreezeAccountBindingEntry>>,
    /// Optional replacement `deployments`.
    pub deployments: Option<Vec<BaseFreezeDeploymentEntry>>,
    /// Optional replacement `entitlement_envelopes`.
    pub entitlement_envelopes: Option<Vec<BaseFreezeEntitlementEnvelopeEntry>>,
    /// Optional replacement `active_escrow_locks`.
    pub active_escrow_locks: Option<Vec<BaseFreezeEscrowLockEntry>>,
    /// Optional replacement `exported_secret_forms`.
    pub exported_secret_forms: Option<Vec<SecretFormDescriptor>>,
}

/// Builds a valid `HARD`-finalized [`BaseFreezeExportSnapshotInput`].
#[must_use]
pub fn build_base_freeze_export_snapshot_input(
    overrides: BaseFreezeExportSnapshotInputOverrides,
) -> BaseFreezeExportSnapshotInput {
    let deployment =
        build_base_freeze_deployment_entry(BaseFreezeDeploymentEntryOverrides::default());
    let dep_id = deployment.deployment_id.clone();
    BaseFreezeExportSnapshotInput {
        freeze_block_number: overrides
            .freeze_block_number
            .unwrap_or(DEFAULT_TEST_FREEZE_BLOCK_NUMBER),
        freeze_block_hash: overrides.freeze_block_hash.unwrap_or([0xC1_u8; 32]),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        state_root: overrides.state_root.unwrap_or([0xC2_u8; 32]),
        account_bindings: overrides.account_bindings.unwrap_or_else(|| {
            vec![build_base_freeze_account_binding_entry(
                BaseFreezeAccountBindingEntryOverrides::default(),
            )]
        }),
        deployments: overrides.deployments.unwrap_or_else(|| vec![deployment]),
        entitlement_envelopes: overrides.entitlement_envelopes.unwrap_or_else(|| {
            vec![build_base_freeze_entitlement_envelope_entry(
                BaseFreezeEntitlementEnvelopeEntryOverrides {
                    deployment_id: Some(dep_id.clone()),
                    ..Default::default()
                },
            )]
        }),
        active_escrow_locks: overrides.active_escrow_locks.unwrap_or_else(|| {
            vec![build_base_freeze_escrow_lock_entry(
                BaseFreezeEscrowLockEntryOverrides {
                    deployment_id: Some(dep_id),
                    ..Default::default()
                },
            )]
        }),
        exported_secret_forms: overrides.exported_secret_forms.unwrap_or_else(|| {
            vec![SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 32,
            }]
        }),
    }
}

/// Optional field overrides for [`build_base_archive_decoder_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseArchiveDecoderFuzzRegressionCaseOverrides {
    /// Optional replacement `source_kind`.
    pub source_kind: Option<Option<BaseArchiveEnvelopeSourceKind>>,
    /// Optional replacement `event_kind`.
    pub event_kind: Option<Option<BaseArchiveEventKind>>,
    /// Optional replacement `freeze_record_kind`.
    pub freeze_record_kind: Option<Option<BaseFreezeExportRecordKind>>,
    /// Optional replacement `raw_input`.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`BaseArchiveDecoderFuzzRegressionCase`] fixture.
#[must_use]
pub fn build_base_archive_decoder_fuzz_regression_case(
    overrides: BaseArchiveDecoderFuzzRegressionCaseOverrides,
) -> BaseArchiveDecoderFuzzRegressionCase {
    BaseArchiveDecoderFuzzRegressionCase {
        source_kind: overrides
            .source_kind
            .unwrap_or(Some(BaseArchiveEnvelopeSourceKind::TransactionCalldata)),
        event_kind: overrides.event_kind.unwrap_or(None),
        freeze_record_kind: overrides.freeze_record_kind.unwrap_or(None),
        raw_input: overrides.raw_input.unwrap_or_else(|| vec![0xFF_u8; 3]),
    }
}

/// Returns the persisted fuzz regression corpus replayed by unit tests and `fuzz/fuzz_targets/archive_decoder.rs`.
#[must_use]
pub fn base_archive_decoder_fuzz_regression_cases() -> Vec<BaseArchiveDecoderFuzzRegressionCase> {
    let secp_forged = build_valid_pq_rotation_calldata_bytes(
        SignatureSchemeId::Secp256k1,
        [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
        [0x55_u8; BYTES64_IDENTIFIER_BYTES],
        [0x66_u8; BYTES64_IDENTIFIER_BYTES],
        1_u64,
        vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
        vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
    );
    vec![
        build_base_archive_decoder_fuzz_regression_case(
            BaseArchiveDecoderFuzzRegressionCaseOverrides {
                source_kind: Some(Some(BaseArchiveEnvelopeSourceKind::TransactionCalldata)),
                raw_input: Some(Vec::new()),
                ..Default::default()
            },
        ),
        build_base_archive_decoder_fuzz_regression_case(
            BaseArchiveDecoderFuzzRegressionCaseOverrides {
                source_kind: Some(Some(BaseArchiveEnvelopeSourceKind::TransactionCalldata)),
                raw_input: Some(vec![0x11, 0x07, 0xA7, 0x07, 0x00]),
                ..Default::default()
            },
        ),
        build_base_archive_decoder_fuzz_regression_case(
            BaseArchiveDecoderFuzzRegressionCaseOverrides {
                source_kind: Some(Some(BaseArchiveEnvelopeSourceKind::EventLog)),
                event_kind: Some(Some(BaseArchiveEventKind::DeliveryEnvelopeRecorded)),
                raw_input: Some(vec![0xAA_u8; 31]),
                ..Default::default()
            },
        ),
        build_base_archive_decoder_fuzz_regression_case(
            BaseArchiveDecoderFuzzRegressionCaseOverrides {
                source_kind: Some(None),
                event_kind: Some(Some(BaseArchiveEventKind::PqKeyCommitmentRotated)),
                raw_input: Some(secp_forged),
                ..Default::default()
            },
        ),
    ]
}
