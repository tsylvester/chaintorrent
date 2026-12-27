//! Reusable `test-support` runtime-configuration builders for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use cas_port::call::{CasCallParams, CasCallParamsOverrides, build_cas_call_params};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
    CasOperationKind, CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
use cas_port::reconcile::{CasReconcileParams, CasReconcilePayload};
use chain_forms_port::call::{
    ChainFormsCallParams, ChainFormsCallParamsOverrides, build_chain_forms_call_params,
};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsPlanConstructorParams, ChainFormsPlanParams,
    ChainIntentTranscriptFormDescriptor, ContentTermsFormExpectation, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use chain_forms_port::port::{ChainFormsOperationParams, ExtractSignedIntentTranscriptParams};
use chain_port::quorum_view::{
    ReadQuorumViewParams, ReadQuorumViewParamsOverrides, build_read_quorum_view_params,
};
use clock_port::call::{CallClockParams, CallClockParamsOverrides, build_call_clock_params};
use clock_port::declaration::{
    ClockAuthorityScope, ClockRequestForm, ClockStagePlanParams, RetryBackoffBoundsOverrides,
    build_retry_backoff_bounds,
};
use consumption_stage_port::call::{
    ConsumptionStageCallParams, ConsumptionStageCallParamsOverrides,
    build_consumption_stage_call_params,
};
use custody_port::call::{
    CustodyCallParams, CustodyCallParamsOverrides, build_custody_call_params,
};
use custody_port::declaration::{
    CustodyOperationKind, CustodyStagePlanParamsOverrides, build_custody_stage_plan_params,
};
use custody_port::reconcile::{CustodyReconcileParams, CustodyReconcilePayload};
use discovery_port::call::{
    DiscoveryCallParams, DiscoveryCallParamsOverrides, build_discovery_call_params,
};
use hashing_port::call::{
    HashingCallParams, HashingCallParamsOverrides, build_hashing_call_params,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallParamsOverrides,
    build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceConstructorParamsOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicyConstructorParamsOverrides,
    build_idempotency_namespace, build_retention_and_lease_policy,
};
use ingest_port::call::{IngestCallParams, IngestCallParamsOverrides, build_ingest_call_params};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    build_tls_profile_descriptor,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};
use seed_host_port::call::{
    SeedHostCallParams, SeedHostCallParamsOverrides, build_seed_host_call_params,
};
use seed_host_port::declaration::{
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostPlanParamsOverrides, build_seed_host_plan_params,
};
use seed_host_port::reconcile::{SeedHostReconcileParams, SeedHostReconcilePayload};
use storage_port::call::{
    StorageCallParams, StorageCallParamsOverrides, build_storage_call_params,
};
use storage_port::declaration::{
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionMode,
};
use submission_port::call::{
    SubmissionCallParams, SubmissionCallParamsOverrides, build_submission_call_params,
};
use submission_port::declaration::{
    SponsorshipEnvelopeFormDescriptor, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParametersConstructorParamsOverrides, build_submission_plan_parameters,
};
use submission_port::reconcile::{SubmissionReconcileParams, SubmissionReconcilePayload};
use transport_port::call::{
    TransportCallParams, TransportCallParamsOverrides, build_transport_call_params,
};

use super::interface::{
    HedgedResolutionInnerReconcileConfig, HedgedResolutionLocalRuntimeConfig,
    HedgedResolutionRemoteRuntimeConfig, HedgedResolutionRuntimeConfig,
};

/// Field-level overrides for [`build_hedged_resolution_local_runtime_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HedgedResolutionLocalRuntimeConfigOverrides {
    /// Override for [`HedgedResolutionLocalRuntimeConfig::cas_serve_params`].
    pub cas_serve_params: Option<CasCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::cas_commit_params`].
    pub cas_commit_params: Option<CasCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::cas_inspect_params`].
    pub cas_inspect_params: Option<CasCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::ingest_fetch_params`].
    pub ingest_fetch_params: Option<IngestCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::ingest_probe_params`].
    pub ingest_probe_params: Option<IngestCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::hashing_commit_params`].
    pub hashing_commit_params: Option<HashingCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::storage_read_params`].
    pub storage_read_params: Option<StorageCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::storage_write_params`].
    pub storage_write_params: Option<StorageCallParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::clock_read_params`].
    pub clock_read_params: Option<CallClockParams>,
    /// Override for [`HedgedResolutionLocalRuntimeConfig::clock_wait_params`].
    pub clock_wait_params: Option<CallClockParams>,
}

/// Builds a valid [`HedgedResolutionLocalRuntimeConfig`] using upstream `test-support` builders.
#[must_use]
pub fn build_hedged_resolution_local_runtime_config(
    overrides: HedgedResolutionLocalRuntimeConfigOverrides,
) -> HedgedResolutionLocalRuntimeConfig {
    let cas_serve_params = overrides.cas_serve_params.unwrap_or_else(|| {
        build_cas_call_params(CasCallParamsOverrides {
            plan_params: Some(CasStagePlanParams {
                operation: CasOperationKind::ServeHit,
                requested_finality: None,
                finalizer_wired: false,
                compensation_wired: false,
                admit_crash_repetition: false,
                quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                ciphertext_isolation:
                    CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                declared_tarball_byte_ceiling: None,
            }),
            ..CasCallParamsOverrides::default()
        })
    });
    let cas_commit_params = overrides
        .cas_commit_params
        .unwrap_or_else(|| build_cas_call_params(CasCallParamsOverrides::default()));
    let cas_inspect_params = overrides.cas_inspect_params.unwrap_or_else(|| {
        build_cas_call_params(CasCallParamsOverrides {
            plan_params: Some(CasStagePlanParams {
                operation: CasOperationKind::InspectCachePolicy,
                requested_finality: None,
                finalizer_wired: false,
                compensation_wired: false,
                admit_crash_repetition: false,
                quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                ciphertext_isolation:
                    CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                declared_tarball_byte_ceiling: None,
            }),
            ..CasCallParamsOverrides::default()
        })
    });
    let storage_read_params = overrides.storage_read_params.unwrap_or_else(|| {
        build_storage_call_params(StorageCallParamsOverrides {
            plan_params: StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
                operation_plan: StorageStageOperationPlan::Transaction {
                    expected_table_schema: StorageTableSchemaForm::Resolutions {
                        schema_version: StorageSchemaVersion::V1,
                    },
                    required_mode: StorageTransactionMode::ReadOnlySnapshot,
                    requires_fencing_token: false,
                    max_batch_operations: 1_u16,
                },
            })
            .ok(),
            ..StorageCallParamsOverrides::default()
        })
    });
    let storage_write_params = overrides.storage_write_params.unwrap_or_else(|| {
        build_storage_call_params(StorageCallParamsOverrides {
            plan_params: StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
                operation_plan: StorageStageOperationPlan::Transaction {
                    expected_table_schema: StorageTableSchemaForm::Requests {
                        schema_version: StorageSchemaVersion::V1,
                    },
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 1_u16,
                },
            })
            .ok(),
            ..StorageCallParamsOverrides::default()
        })
    });
    let clock_wait_params = overrides.clock_wait_params.unwrap_or_else(|| {
        build_call_clock_params(CallClockParamsOverrides {
            plan_params: Some(ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                requested_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                    RetryBackoffBoundsOverrides::default(),
                )),
            }),
            ..CallClockParamsOverrides::default()
        })
    });
    HedgedResolutionLocalRuntimeConfig {
        cas_serve_params,
        cas_commit_params,
        cas_inspect_params,
        ingest_fetch_params: overrides
            .ingest_fetch_params
            .unwrap_or_else(|| build_ingest_call_params(IngestCallParamsOverrides::default())),
        ingest_probe_params: overrides
            .ingest_probe_params
            .unwrap_or_else(|| build_ingest_call_params(IngestCallParamsOverrides::default())),
        hashing_commit_params: overrides
            .hashing_commit_params
            .unwrap_or_else(|| build_hashing_call_params(HashingCallParamsOverrides::default())),
        storage_read_params,
        storage_write_params,
        clock_read_params: overrides
            .clock_read_params
            .unwrap_or_else(|| build_call_clock_params(CallClockParamsOverrides::default())),
        clock_wait_params,
    }
}

/// Field-level overrides for [`build_hedged_resolution_inner_reconcile_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HedgedResolutionInnerReconcileConfigOverrides {
    /// Override for [`HedgedResolutionInnerReconcileConfig::cas_reconcile`].
    pub cas_reconcile: Option<Option<(CasReconcileParams, CasReconcilePayload)>>,
    /// Override for [`HedgedResolutionInnerReconcileConfig::seed_host_reconcile`].
    pub seed_host_reconcile: Option<Option<(SeedHostReconcileParams, SeedHostReconcilePayload)>>,
    /// Override for [`HedgedResolutionInnerReconcileConfig::custody_reconcile`].
    pub custody_reconcile: Option<Option<(CustodyReconcileParams, CustodyReconcilePayload)>>,
    /// Override for [`HedgedResolutionInnerReconcileConfig::submission_reconcile`].
    pub submission_reconcile:
        Option<Option<(SubmissionReconcileParams, SubmissionReconcilePayload)>>,
}

/// Builds a valid [`HedgedResolutionInnerReconcileConfig`] defaulting all optional reconcilers to `None`.
#[must_use]
pub fn build_hedged_resolution_inner_reconcile_config(
    overrides: HedgedResolutionInnerReconcileConfigOverrides,
) -> HedgedResolutionInnerReconcileConfig {
    HedgedResolutionInnerReconcileConfig {
        cas_reconcile: overrides.cas_reconcile.unwrap_or(None),
        seed_host_reconcile: overrides.seed_host_reconcile.unwrap_or(None),
        custody_reconcile: overrides.custody_reconcile.unwrap_or(None),
        submission_reconcile: overrides.submission_reconcile.unwrap_or(None),
    }
}

/// Field-level overrides for [`build_hedged_resolution_remote_runtime_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HedgedResolutionRemoteRuntimeConfigOverrides {
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::run_key`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::idempotency_store_params`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::chain_forms_params`].
    pub chain_forms_params: Option<ChainFormsCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::chain_quorum_params`].
    pub chain_quorum_params: Option<ReadQuorumViewParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::consumption_authorize_params`].
    pub consumption_authorize_params: Option<ConsumptionStageCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::consumption_decrypt_params`].
    pub consumption_decrypt_params: Option<ConsumptionStageCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::discovery_params`].
    pub discovery_params: Option<DiscoveryCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::transport_acquire_params`].
    pub transport_acquire_params: Option<TransportCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::seed_host_pin_params`].
    pub seed_host_pin_params: Option<SeedHostCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::seed_host_inspect_params`].
    pub seed_host_inspect_params: Option<SeedHostCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::custody_read_params`].
    pub custody_read_params: Option<CustodyCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::submission_params`].
    pub submission_params: Option<SubmissionCallParams>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::submission_tls_profile`].
    pub submission_tls_profile: Option<TlsProfileDescriptor>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::resume_requester_principal`].
    pub resume_requester_principal: Option<PrincipalId>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::resume_deployment_id`].
    pub resume_deployment_id: Option<DeploymentId>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::resume_parameter_set_digest`].
    pub resume_parameter_set_digest: Option<ParameterSetDigest>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::resume_asset_root`].
    pub resume_asset_root: Option<CtMerkle512Root>,
    /// Override for [`HedgedResolutionRemoteRuntimeConfig::inner_reconcile`].
    pub inner_reconcile: Option<HedgedResolutionInnerReconcileConfig>,
}

/// Builds a valid [`HedgedResolutionRemoteRuntimeConfig`] admitting `StageLeasesAndOutcomes` plus `AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`, and `ListLapsedRecords`.
#[must_use]
pub fn build_hedged_resolution_remote_runtime_config(
    overrides: HedgedResolutionRemoteRuntimeConfigOverrides,
) -> HedgedResolutionRemoteRuntimeConfig {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        })
    });
    let idempotency_store_params = overrides.idempotency_store_params.unwrap_or_else(|| {
        let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(
                IdempotencyNamespaceConstructorParamsOverrides::default(),
            ),
            timing_policy: build_retention_and_lease_policy(
                RetentionAndLeasePolicyConstructorParamsOverrides::default(),
            ),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
                IdempotencyStoreOperationKind::ListLapsedRecords,
            ]),
        });
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(IdempotencyStoreIdentifier::Redb),
            plan_params: Some(plan_params),
        })
    });
    let chain_forms_params = overrides.chain_forms_params.unwrap_or_else(|| {
        build_chain_forms_call_params(ChainFormsCallParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Evm),
            operation_params: Some(ChainFormsOperationParams::ExtractSignedIntentTranscript(
                ExtractSignedIntentTranscriptParams {
                    plan_params: ChainFormsPlanParams::for_identifier(
                        ChainFormsPlanConstructorParams {
                            identifier: ChainFormsIdentifier::Evm,
                            release_compatibility_form:
                                ReleaseCompatibilitySetFormDescriptor::DualStage,
                            expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
                            expected_hash_card_form: HashCardFormExpectation::Unconstrained,
                            expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
                            expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
                        },
                    ),
                    accepted_signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                    expected_intent_transcript_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
                },
            )),
        })
    });
    let seed_host_pin_params = overrides.seed_host_pin_params.unwrap_or_else(|| {
        build_seed_host_call_params(SeedHostCallParamsOverrides {
            plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                operation: Some(SeedHostOperationKind::PinCustody),
                object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
                holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
                requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                ..SeedHostPlanParamsOverrides::default()
            })),
            ..SeedHostCallParamsOverrides::default()
        })
    });
    let seed_host_inspect_params = overrides.seed_host_inspect_params.unwrap_or_else(|| {
        build_seed_host_call_params(SeedHostCallParamsOverrides {
            plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                operation: Some(SeedHostOperationKind::InspectArchive),
                object_role: Some(None),
                holding_kind: Some(None),
                requested_finality: Some(None),
                admits_crash_repetition: Some(false),
                ..SeedHostPlanParamsOverrides::default()
            })),
            ..SeedHostCallParamsOverrides::default()
        })
    });
    let submission_tls_profile = overrides.submission_tls_profile.unwrap_or_else(|| {
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default())
    });
    let submission_params = overrides.submission_params.unwrap_or_else(|| {
        build_submission_call_params(SubmissionCallParamsOverrides {
            identifier: Some(SubmissionIdentifier::Paymaster),
            plan_params: Some(build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::SubmitIntent),
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    tls_profile_form: Some(submission_tls_profile.form_descriptor()),
                    max_sponsor_units: Some(1_000_u64),
                    ..SubmissionPlanParametersConstructorParamsOverrides::default()
                },
            )),
        })
    });
    let custody_read_params = overrides.custody_read_params.unwrap_or_else(|| {
        build_custody_call_params(CustodyCallParamsOverrides {
            plan_params: Some(build_custody_stage_plan_params(
                CustodyStagePlanParamsOverrides {
                    operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                    ..CustodyStagePlanParamsOverrides::default()
                },
            )),
            ..CustodyCallParamsOverrides::default()
        })
    });
    HedgedResolutionRemoteRuntimeConfig {
        run_key,
        idempotency_store_params,
        chain_forms_params,
        chain_quorum_params: overrides.chain_quorum_params.unwrap_or_else(|| {
            build_read_quorum_view_params(ReadQuorumViewParamsOverrides::default())
        }),
        consumption_authorize_params: overrides.consumption_authorize_params.unwrap_or_else(|| {
            build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides::default())
        }),
        consumption_decrypt_params: overrides.consumption_decrypt_params.unwrap_or_else(|| {
            build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides::default())
        }),
        discovery_params: overrides.discovery_params.unwrap_or_else(|| {
            build_discovery_call_params(DiscoveryCallParamsOverrides::default())
        }),
        transport_acquire_params: overrides.transport_acquire_params.unwrap_or_else(|| {
            build_transport_call_params(TransportCallParamsOverrides::default())
        }),
        seed_host_pin_params,
        seed_host_inspect_params,
        custody_read_params,
        submission_params,
        submission_tls_profile,
        resume_requester_principal: overrides.resume_requester_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        resume_deployment_id: overrides.resume_deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        resume_parameter_set_digest: overrides.resume_parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        resume_asset_root: overrides.resume_asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        inner_reconcile: overrides.inner_reconcile.unwrap_or_else(|| {
            build_hedged_resolution_inner_reconcile_config(
                HedgedResolutionInnerReconcileConfigOverrides::default(),
            )
        }),
    }
}

/// Field-level overrides for [`build_hedged_resolution_runtime_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HedgedResolutionRuntimeConfigOverrides {
    /// Override for [`HedgedResolutionRuntimeConfig::local`].
    pub local: Option<HedgedResolutionLocalRuntimeConfig>,
    /// Override for [`HedgedResolutionRuntimeConfig::remote`].
    pub remote: Option<Option<HedgedResolutionRemoteRuntimeConfig>>,
}

/// Builds a valid [`HedgedResolutionRuntimeConfig`] defaulting to `DefaultHedged` (`remote: Some(...)`).
#[must_use]
pub fn build_hedged_resolution_runtime_config(
    overrides: HedgedResolutionRuntimeConfigOverrides,
) -> HedgedResolutionRuntimeConfig {
    HedgedResolutionRuntimeConfig {
        local: overrides.local.unwrap_or_else(|| {
            build_hedged_resolution_local_runtime_config(
                HedgedResolutionLocalRuntimeConfigOverrides::default(),
            )
        }),
        remote: overrides.remote.unwrap_or_else(|| {
            Some(build_hedged_resolution_remote_runtime_config(
                HedgedResolutionRemoteRuntimeConfigOverrides::default(),
            ))
        }),
    }
}
