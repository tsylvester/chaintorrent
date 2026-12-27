//! Real inner-port lapsed-lease reconciliation dispatch (`reconcile_custody`, `reconcile_payment_lease`, `reconcile_submission_lapsed_lease`, `reconcile_seed_host`) for `FullNetworked` `ResumeByKey` runs.

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, SettlementOutcomeRecordVersion,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor, CustodyKdfProfile,
    CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
    DeviceRole, RoleAndFinalityScopedOperationPlan, SharedResumableOperation,
    WrappingKeyProtectionKind,
};
use custody_port::reconcile::{
    CustodyReconcileParams, CustodyReconcilePayload, CustodyReconcileVerificationExpectation,
    reconcile_custody,
};
use idempotency_store_port::call::IdempotencyCallExecutionContext;
use install_stage_port::declaration::{InstallCheckpointKind, InstallOperationKind};
use payment_port::acceptance::{DownstreamRefusalPosture, PaymentStageFinalityWiring};
use payment_port::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, PAYMENT_LOCK_ID_BYTES,
    PaymentFundingMode, PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId,
    PaymentLockIdConstructorParams, PaymentOperationKind, PaymentPlanParams,
};
use payment_port::reconcile::{
    PaymentReconcileParams, PaymentReconcilePayload, reconcile_payment_lease,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, EVM_PRINCIPAL_ID_BYTES,
    EntitlementIdFormDescriptor, EvmBytes20PrincipalView, PaymentAssetId,
    PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
    IntentNonce, IntentNonceConstructorParams, MIN_INTENT_CALL_PAYLOAD_BYTES,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier,
    TlsPeerAuthenticationMode, TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView, WebPkiTlsProfileView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};
use seed_host_port::declaration::{
    SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostEvictionPolicy,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputForm,
    SeedHostInputFormConstructorParams, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostPlanParams, SeedHostPlanParamsConstructorParams, SeedHostQuotaMode,
    VoluntaryHoldingPolicy,
};
use seed_host_port::reconcile::{
    SeedHostReconcileParams, SeedHostReconcilePayload, reconcile_seed_host,
};
use submission_port::declaration::{
    MIN_SUBMISSION_DEADLINE_MILLIS, SubmissionDeduplicationKey,
    SubmissionDeduplicationKeyConstructorParams, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
};
use submission_port::reconcile::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileParams, SubmissionReconcilePayload,
    reconcile_submission_lapsed_lease,
};

use crate::error::InstallCoordinatorError;

use super::custody_seal::{checkpoint_violation, expected_public_outcome_record_form};
use super::interface::{InstallCoordinatorDeps, InstallCoordinatorRuntimeConfig};
use super::reconcile_inner::{
    map_custody_reconcile_error, map_payment_reconcile_error, map_seed_host_reconcile_error,
    map_submission_reconcile_error,
};

fn build_payment_reconcile_inputs(
    deps: &payment_port::reconcile::PaymentReconcileDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    record_version: SettlementOutcomeRecordVersion,
    execution_key: ExecutionStageIdempotencyKey,
) -> Option<(PaymentReconcileParams, PaymentReconcilePayload)> {
    let first = deps.payment_members.iter().next();
    let member_id = first
        .map(|(&id, _)| id)
        .unwrap_or(PaymentIdentifier::Native);
    let payment_asset_id = first
        .and_then(|(_, m)| {
            m.declaration
                .admitted_payment_assets
                .values()
                .next()
                .cloned()
        })
        .or_else(|| {
            PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
                form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
                view: PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
                    asset_kind: PaymentAssetKindIdentifier::Native,
                    asset_id: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
                    caip19_asset_type: "eip155:8453/slip44:60".to_owned(),
                }),
            })
            .ok()
        })?;
    let input_form = first
        .and_then(|(_, m)| {
            m.declaration
                .accepted_input_forms
                .iter()
                .find(|f| matches!(f, PaymentInputFormDescriptor::LockCreation { .. }))
                .copied()
        })
        .unwrap_or(PaymentInputFormDescriptor::LockCreation {
            payment_identifier: member_id,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: member_id.expected_payment_asset_form(),
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        });
    let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453_u64,
    })
    .ok()?;
    let min_payment_amount =
        CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams { minor_units: 1_000 })
            .ok()?;
    let max_payment_amount = CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams {
        minor_units: 10_000_000,
    })
    .ok()?;
    let lock_id = PaymentLockId::try_new(PaymentLockIdConstructorParams {
        bytes: [0x22_u8; PAYMENT_LOCK_ID_BYTES],
    })
    .ok()?;
    let reconciled_at_unix_millis = runtime_config
        .call_started_at_unix_millis
        .max(execution_key.issued_at_unix_millis());
    let observed_at_unix_seconds = reconciled_at_unix_millis.checked_div(1_000_u64)?.max(1_u64);
    let params = PaymentReconcileParams {
        payment_plan_params: PaymentPlanParams {
            member_id,
            operation_kind: PaymentOperationKind::CreateLock,
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            chain_id,
            payment_asset_id,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
            max_lock_expiry_window_seconds: 3_600_u64,
            call_deadline_millis: 5_000_u64,
            outcome_record_version: record_version,
        },
        min_payment_amount,
        max_payment_amount,
        finality_wiring: PaymentStageFinalityWiring {
            finalizer_operation: Some(PaymentOperationKind::ReleaseOnDelivery),
            compensation_operation: Some(PaymentOperationKind::RefundOnExpiry),
            downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
        },
        idempotency_store_params: runtime_config.idempotency_store_params.clone(),
        expected_outcome_form: expected_public_outcome_record_form(record_version),
    };
    let payload = PaymentReconcilePayload {
        execution_key,
        run_key: runtime_config.run_key,
        lock_id,
        input_form,
        declared_amount: None,
        expected_fingerprint: None,
        observed_at_unix_seconds,
        reconciled_at_unix_millis,
    };
    Some((params, payload))
}

fn build_submission_reconcile_inputs(
    deps: &submission_port::reconcile::SubmissionReconcileDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    record_version: SettlementOutcomeRecordVersion,
    execution_key: ExecutionStageIdempotencyKey,
) -> Option<(SubmissionReconcileParams, SubmissionReconcilePayload)> {
    let identifier = deps
        .submission_members
        .keys()
        .next()
        .copied()
        .unwrap_or(SubmissionIdentifier::SelfFunded);
    let target_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453_u64,
    })
    .ok()?;
    let submission_plan_params =
        SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
            funding_mode: SubmissionFundingMode::SelfFunded,
            target_chain_id: target_chain_id.clone(),
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            operation_kind: SubmissionOperationKind::SubmitIntent,
            payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
            sponsorship_envelope_form: None,
            quota_allowance_form: None,
            tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            minimum_confirmation_tier: SettlementTierIdentifier::Soft,
            finality_mode: SubmissionFinalityMode::Terminal,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            max_call_payload_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
            deadline_millis: MIN_SUBMISSION_DEADLINE_MILLIS,
            max_sponsor_units: 0_u64,
        })
        .ok()?;
    let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .ok()?;
    let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .ok()?;
    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: 1_u64,
    })
    .ok()?;
    let deduplication_key =
        SubmissionDeduplicationKey::try_new(SubmissionDeduplicationKeyConstructorParams {
            chain_id: target_chain_id,
            acting_identity,
            target_contract,
            action_kind: IntentActionKind::Grant,
            intent_nonce,
            expires_at_unix_seconds: runtime_config
                .call_started_at_unix_millis
                .checked_div(1_000_u64)?
                .saturating_add(3_600_u64)
                .max(1_u64),
            unsigned_intent_commitment: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
        })
        .ok()?;
    let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
            primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
            fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
            cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
            peer_authentication_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
            classical_only_ecdhe_enabled: false,
            kyber_draft_enabled: false,
            fips203_ek_validation_required: true,
            hedged_encapsulation_rng_required: true,
            zero_rtt_early_data_enabled: false,
        }),
    })
    .ok()?;
    let params = SubmissionReconcileParams {
        identifier,
        submission_plan_params,
        store_call_params: runtime_config.idempotency_store_params.clone(),
        outcome_record_version: record_version,
        absence_policy: SubmissionReconcileAbsencePolicy::SettleNoEffectObserved,
    };
    let payload = SubmissionReconcilePayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: runtime_config.run_key,
            call_started_at_unix_millis: runtime_config.call_started_at_unix_millis,
        },
        stage_key: execution_key,
        deduplication_key,
        expected_input_fingerprint: None,
        tls_profile,
        sponsorship_envelope: None,
        quota_allowance: None,
    };
    Some((params, payload))
}

fn build_seed_host_reconcile_inputs(
    deps: &seed_host_port::reconcile::SeedHostReconcileDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    record_version: SettlementOutcomeRecordVersion,
    execution_key: ExecutionStageIdempotencyKey,
) -> Option<(SeedHostReconcileParams, SeedHostReconcilePayload)> {
    let seed_host_identifier = deps
        .seed_hosts
        .keys()
        .next()
        .copied()
        .unwrap_or(SeedHostIdentifier::Owned);
    let capacity_quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
        mode: SeedHostQuotaMode::BoundedBytes,
        max_bytes: Some(1_073_741_824_u64),
    })
    .ok()?;
    let seed_host_plan_params = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
        operation: SeedHostOperationKind::PinCustody,
        object_role: Some(SeedHostObjectRole::Ciphertext),
        commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::FieldFrame,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        holding_kind: Some(SeedHostHoldingKind::Obligated),
        voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
        capacity_quota,
        eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
        requested_finality: Some(SeedHostFinalityMode::Compensable),
        admits_crash_repetition: true,
    })
    .ok()?;
    let seed_host_input_form = SeedHostInputForm::try_new(SeedHostInputFormConstructorParams {
        target_root_form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        deployment_id_form: None,
        parameter_set_digest_form: None,
        piece_geometry_form: Some(PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
        outboard_form: Some(MerkleOutboardForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        verified_slice_form: None,
        locator_form: Some(SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }),
        challenge_request_form: None,
        single_use_ticket_form: None,
    })
    .ok()?;
    let params = SeedHostReconcileParams {
        seed_host_identifier,
        seed_host_plan_params,
        store_identifier: runtime_config.idempotency_store_params.identifier,
        store_plan_params: runtime_config.idempotency_store_params.plan_params.clone(),
        expected_outcome_form: expected_public_outcome_record_form(record_version),
    };
    let payload = SeedHostReconcilePayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: runtime_config.run_key,
            call_started_at_unix_millis: runtime_config.call_started_at_unix_millis,
        },
        stage_key: execution_key.into_stage_idempotency_key(),
        seed_host_input_form,
        expected_fingerprint: None,
    };
    Some((params, payload))
}

pub(super) async fn run_configured_inner_reconcilers(
    deps: &InstallCoordinatorDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    operation: InstallOperationKind,
    record_version: SettlementOutcomeRecordVersion,
    execution_key: ExecutionStageIdempotencyKey,
) -> Result<(), InstallCoordinatorError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    if let Some(ref custody_rec_deps) = deps.custody_reconcile {
        let custody_identifier = custody_rec_deps
            .custody_members
            .keys()
            .next()
            .copied()
            .unwrap_or(CustodyIdentifier::Keyring);
        let custody_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
            operation_plan: RoleAndFinalityScopedOperationPlan::SharedResumable {
                device_role: DeviceRole::Root,
                operation: SharedResumableOperation::PurgeRevokedDeviceCustody,
                execution_scope: execution_key.execution_scope_kind(),
            },
            expected_blob_version: CustodyBlobVersion::V1,
            wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            admits_crash_repetition: false,
        });
        let rec_params = CustodyReconcileParams {
            custody_identifier,
            custody_plan_params: custody_plan,
            store_params: runtime_config.idempotency_store_params.clone(),
        };
        let rec_payload = CustodyReconcilePayload {
            run_key: runtime_config.run_key,
            stage_key,
            reconcile_started_at_unix_millis: runtime_config.call_started_at_unix_millis,
            expected_input_form: CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
                device_role: DeviceRole::Root,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            custodied_input_slots: Vec::new(),
            expected_fingerprint: None,
            expected_deduplication: None,
            expected_outcome_form: expected_public_outcome_record_form(record_version),
            verification_expectation: CustodyReconcileVerificationExpectation::Unconstrained,
        };
        if let Err(err) = reconcile_custody(custody_rec_deps, rec_params, rec_payload).await {
            return Err(map_custody_reconcile_error(err, operation));
        }
    }

    if let Some(ref payment_rec_deps) = deps.payment_reconcile {
        let (rec_params, rec_payload) = build_payment_reconcile_inputs(
            payment_rec_deps,
            runtime_config,
            record_version,
            execution_key,
        )
        .ok_or_else(|| {
            checkpoint_violation(operation, InstallCheckpointKind::CompositionAdmitted)
        })?;
        if let Err(err) = reconcile_payment_lease(payment_rec_deps, rec_params, rec_payload).await {
            return Err(map_payment_reconcile_error(err, operation));
        }
    }

    if let Some(ref submission_rec_deps) = deps.submission_reconcile {
        let (rec_params, rec_payload) = build_submission_reconcile_inputs(
            submission_rec_deps,
            runtime_config,
            record_version,
            execution_key,
        )
        .ok_or_else(|| {
            checkpoint_violation(operation, InstallCheckpointKind::CompositionAdmitted)
        })?;
        if let Err(err) =
            reconcile_submission_lapsed_lease(submission_rec_deps, rec_params, rec_payload).await
        {
            return Err(map_submission_reconcile_error(err, operation));
        }
    }

    if let Some(ref seed_rec_deps) = deps.seed_host_reconcile {
        let (rec_params, rec_payload) = build_seed_host_reconcile_inputs(
            seed_rec_deps,
            runtime_config,
            record_version,
            execution_key,
        )
        .ok_or_else(|| {
            checkpoint_violation(operation, InstallCheckpointKind::CompositionAdmitted)
        })?;
        if let Err(err) = reconcile_seed_host(seed_rec_deps, rec_params, rec_payload).await {
            return Err(map_seed_host_reconcile_error(err, operation));
        }
    }

    Ok(())
}
