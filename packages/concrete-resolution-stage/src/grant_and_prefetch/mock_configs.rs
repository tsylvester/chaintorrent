//! Test-only call-configuration builders (`LocalHealthCallConfig`, `RemoteGrantAndPrefetchCallConfig`) for [`super`].

use cas_port::call::{CasCallParams, CasCallParamsOverrides, build_cas_call_params};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
    CasOperationKind, CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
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
use custody_port::call::{
    CustodyCallParams, CustodyCallParamsOverrides, build_custody_call_params,
};
use custody_port::declaration::{
    CustodyOperationKind, CustodyStagePlanParamsOverrides, build_custody_stage_plan_params,
};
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
use ingest_port::call::{IngestCallParams, IngestCallParamsOverrides, build_ingest_call_params};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    build_tls_profile_descriptor,
};
use seed_host_port::call::{
    SeedHostCallParams, SeedHostCallParamsOverrides, build_seed_host_call_params,
};
use seed_host_port::declaration::{
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostPlanParamsOverrides, build_seed_host_plan_params,
};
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
use transport_port::call::{
    TransportCallParams, TransportCallParamsOverrides, build_transport_call_params,
};

use super::interface::{LocalHealthCallConfig, RemoteGrantAndPrefetchCallConfig};

/// Field-level overrides for [`build_local_health_call_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalHealthCallConfigOverrides {
    /// Override for [`LocalHealthCallConfig::cas_inspect_params`].
    pub cas_inspect_params: Option<CasCallParams>,
    /// Override for [`LocalHealthCallConfig::cas_serve_params`].
    pub cas_serve_params: Option<CasCallParams>,
    /// Override for [`LocalHealthCallConfig::ingest_probe_params`].
    pub ingest_probe_params: Option<IngestCallParams>,
    /// Override for [`LocalHealthCallConfig::storage_read_params`].
    pub storage_read_params: Option<StorageCallParams>,
    /// Override for [`LocalHealthCallConfig::storage_write_params`].
    pub storage_write_params: Option<StorageCallParams>,
    /// Override for [`LocalHealthCallConfig::clock_read_params`].
    pub clock_read_params: Option<CallClockParams>,
    /// Override for [`LocalHealthCallConfig::clock_wait_params`].
    pub clock_wait_params: Option<CallClockParams>,
}

/// Builds a valid [`LocalHealthCallConfig`] using upstream `test-support` builders.
#[must_use]
pub(crate) fn build_local_health_call_config(
    overrides: LocalHealthCallConfigOverrides,
) -> LocalHealthCallConfig {
    let default_inspect = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(CasStagePlanParams {
            operation: CasOperationKind::InspectCachePolicy,
            requested_finality: None,
            finalizer_wired: false,
            compensation_wired: false,
            admit_crash_repetition: false,
            quota_form: CasQuotaFormDescriptor::UnboundedRetention,
            eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
            symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
            ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
            hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
            declared_tarball_byte_ceiling: None,
        }),
        ..CasCallParamsOverrides::default()
    });
    let default_serve = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(CasStagePlanParams {
            operation: CasOperationKind::ServeHit,
            requested_finality: None,
            finalizer_wired: false,
            compensation_wired: false,
            admit_crash_repetition: false,
            quota_form: CasQuotaFormDescriptor::UnboundedRetention,
            eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
            symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
            ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
            hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
            declared_tarball_byte_ceiling: None,
        }),
        ..CasCallParamsOverrides::default()
    });
    let default_read = build_storage_call_params(StorageCallParamsOverrides {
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
    });
    let default_write = build_storage_call_params(StorageCallParamsOverrides {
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
    });
    let default_wait = build_call_clock_params(CallClockParamsOverrides {
        plan_params: Some(ClockStagePlanParams {
            required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
            requested_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        }),
        ..CallClockParamsOverrides::default()
    });
    LocalHealthCallConfig {
        cas_inspect_params: overrides.cas_inspect_params.unwrap_or(default_inspect),
        cas_serve_params: overrides.cas_serve_params.unwrap_or(default_serve),
        ingest_probe_params: overrides
            .ingest_probe_params
            .unwrap_or_else(|| build_ingest_call_params(IngestCallParamsOverrides::default())),
        storage_read_params: overrides.storage_read_params.unwrap_or(default_read),
        storage_write_params: overrides.storage_write_params.unwrap_or(default_write),
        clock_read_params: overrides
            .clock_read_params
            .unwrap_or_else(|| build_call_clock_params(CallClockParamsOverrides::default())),
        clock_wait_params: overrides.clock_wait_params.unwrap_or(default_wait),
    }
}

/// Field-level overrides for [`build_remote_grant_and_prefetch_call_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RemoteGrantAndPrefetchCallConfigOverrides {
    /// Override for [`RemoteGrantAndPrefetchCallConfig::idempotency_store_params`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::hashing_params`].
    pub hashing_params: Option<HashingCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::chain_forms_params`].
    pub chain_forms_params: Option<ChainFormsCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::chain_quorum_params`].
    pub chain_quorum_params: Option<ReadQuorumViewParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::discovery_params`].
    pub discovery_params: Option<DiscoveryCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::transport_acquire_params`].
    pub transport_acquire_params: Option<TransportCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::seed_host_pin_params`].
    pub seed_host_pin_params: Option<SeedHostCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::seed_host_inspect_params`].
    pub seed_host_inspect_params: Option<SeedHostCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::custody_read_params`].
    pub custody_read_params: Option<CustodyCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::submission_params`].
    pub submission_params: Option<SubmissionCallParams>,
    /// Override for [`RemoteGrantAndPrefetchCallConfig::submission_tls_profile`].
    pub submission_tls_profile: Option<TlsProfileDescriptor>,
}

/// Builds a valid [`RemoteGrantAndPrefetchCallConfig`] using upstream `test-support` builders.
#[must_use]
pub(crate) fn build_remote_grant_and_prefetch_call_config(
    overrides: RemoteGrantAndPrefetchCallConfigOverrides,
) -> RemoteGrantAndPrefetchCallConfig {
    let default_chain_forms = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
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
    });
    let default_seed_pin = build_seed_host_call_params(SeedHostCallParamsOverrides {
        plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::PinCustody),
            object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
            holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
            requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
            ..SeedHostPlanParamsOverrides::default()
        })),
        ..SeedHostCallParamsOverrides::default()
    });
    let default_seed_inspect = build_seed_host_call_params(SeedHostCallParamsOverrides {
        plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::InspectArchive),
            object_role: Some(None),
            holding_kind: Some(None),
            requested_finality: Some(None),
            admits_crash_repetition: Some(false),
            ..SeedHostPlanParamsOverrides::default()
        })),
        ..SeedHostCallParamsOverrides::default()
    });
    let default_tls =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());
    let default_submission = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        plan_params: Some(build_submission_plan_parameters(
            SubmissionPlanParametersConstructorParamsOverrides {
                funding_mode: Some(SubmissionFundingMode::Sponsored),
                operation_kind: Some(SubmissionOperationKind::SubmitIntent),
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                sponsorship_envelope_form: Some(Some(
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                )),
                tls_profile_form: Some(default_tls.form_descriptor()),
                max_sponsor_units: Some(1_000_u64),
                ..SubmissionPlanParametersConstructorParamsOverrides::default()
            },
        )),
    });
    RemoteGrantAndPrefetchCallConfig {
        idempotency_store_params: overrides.idempotency_store_params.unwrap_or_else(|| {
            build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides::default())
        }),
        hashing_params: overrides
            .hashing_params
            .unwrap_or_else(|| build_hashing_call_params(HashingCallParamsOverrides::default())),
        chain_forms_params: overrides.chain_forms_params.unwrap_or(default_chain_forms),
        chain_quorum_params: overrides.chain_quorum_params.unwrap_or_else(|| {
            build_read_quorum_view_params(ReadQuorumViewParamsOverrides::default())
        }),
        discovery_params: overrides.discovery_params.unwrap_or_else(|| {
            build_discovery_call_params(DiscoveryCallParamsOverrides::default())
        }),
        transport_acquire_params: overrides.transport_acquire_params.unwrap_or_else(|| {
            build_transport_call_params(TransportCallParamsOverrides::default())
        }),
        seed_host_pin_params: overrides.seed_host_pin_params.unwrap_or(default_seed_pin),
        seed_host_inspect_params: overrides
            .seed_host_inspect_params
            .unwrap_or(default_seed_inspect),
        custody_read_params: overrides.custody_read_params.unwrap_or_else(|| {
            build_custody_call_params(CustodyCallParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                        ..CustodyStagePlanParamsOverrides::default()
                    },
                )),
                ..CustodyCallParamsOverrides::default()
            })
        }),
        submission_params: overrides.submission_params.unwrap_or(default_submission),
        submission_tls_profile: overrides.submission_tls_profile.unwrap_or(default_tls),
    }
}
