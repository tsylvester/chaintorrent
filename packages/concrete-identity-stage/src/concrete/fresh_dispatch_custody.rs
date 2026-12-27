//! Custody probe, `Compensable` in-place custody upgrade verification, and identity recovery dispatches for `Fresh` invocations in [`super`].

use at_rest_cipher_port::call::call_at_rest_cipher;
use at_rest_cipher_port::declaration::{
    AtRestAssociatedDataContext, AtRestContextConstructorParams, AtRestContextFormDescriptor,
    AtRestContextView, AtRestCustodySubject, DeviceCustodyRole, HolderKeyringContextView,
};
use at_rest_cipher_port::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestSealInput,
};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_port::ledger_views::{
    ChainIdentifier, ChainReadObservationContext, ChainReadObservationContextConstructorParams,
    SettlementHeaderRoots, SettlementHeaderRootsConstructorParams, SettlementReference,
    SettlementReferenceConstructorParams,
};
use chain_port::quorum_view::{
    QuorumReadQuery, QuorumReferenceSelection, QuorumVerifiedOutput, ReadQuorumViewPayload,
    read_quorum_view,
};
use custody_port::call::{CustodyCallParams, CustodyCallPayload, call_custody};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyKdfProfile, CustodyStagePlanParams,
    CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
    RecipientEnvelopeAlgebra, RoleAndFinalityScopedOperationPlan, WrappingKeyProtectionKind,
};
use custody_port::error::{
    CustodyCause, CustodyDispositionNarrowing, CustodyError, CustodyErrorInfallibleParams,
    CustodyErrorSpec, CustodyRefusalDetailNarrowing, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
};
use custody_port::port::{
    CustodiedMaterialView, CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    CustodyReadQuery, ReadCustodiedMaterialRequest,
};
use envelope_port::call::{
    EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallPayload, call_envelope,
};
use envelope_port::port::{EnvelopeUnwrapInput, RecipientUnwrapInput};
use identity_stage_port::declaration::{
    IdentityDeviceRole, IdentityRecoveryMode, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePlanParameters, IdentityStageUnconsumedInputs,
    UpgradeCustodyInPlaceFreshInput,
};
use identity_stage_port::error::IdentityStageError;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::backup_policy::FreshProfileOnboardingChoice;
use crate::error::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
};
use crate::restore_fsm::{
    RestoreEntryGateParams, RestoreProfilePresence, evaluate_restore_entry_gate,
};

use super::interface::AccountLifecycleStage;

fn map_device_role(role: IdentityDeviceRole) -> DeviceRole {
    match role {
        IdentityDeviceRole::Root => DeviceRole::Root,
        IdentityDeviceRole::Reader => DeviceRole::Reader,
    }
}

fn upgrade_verification_failed(previous_version: u32, target_version: u32) -> IdentityStageError {
    IdentityLifecycleError::LifecycleStage(
        LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
            previous_version,
            target_version,
        },
    )
    .into_identity_stage_error(IdentityLifecycleProjectionParams {
        operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
    })
}

fn strip_custody_error_unconsumed_inputs(custody_err: CustodyError) -> CustodyError {
    let parts = custody_err.into_parts();
    drop(parts.unconsumed_inputs);
    let empty = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    });
    let spec = match (parts.disposition.into_narrowing(), parts.cause) {
        (
            CustodyDispositionNarrowing::BeforeInFlightCustody(disposition),
            CustodyCause::MemberSource {
                failed_capability,
                recovery_action,
                source,
            },
        ) => CustodyErrorSpec::PreCustodyMemberSource {
            disposition,
            failed_capability,
            recovery_action,
            source,
            unconsumed_inputs: empty,
        },
        (
            CustodyDispositionNarrowing::InFlightOrSettled(disposition),
            CustodyCause::MemberSource {
                failed_capability,
                recovery_action,
                source,
            },
        ) => CustodyErrorSpec::PostCustodyMemberSource {
            disposition,
            failed_capability,
            recovery_action,
            source,
        },
        (
            CustodyDispositionNarrowing::BeforeInFlightCustody(disposition),
            CustodyCause::RefusalDetail(detail),
        ) => match detail.into_narrowing() {
            CustodyRefusalDetailNarrowing::PreCustody(detail) => {
                CustodyErrorSpec::PreCustodyRefusal {
                    disposition,
                    detail,
                    unconsumed_inputs: empty,
                }
            }
            CustodyRefusalDetailNarrowing::ReplayOrClaim(detail) => {
                CustodyErrorSpec::ReplayOrClaimRefusal {
                    disposition,
                    detail,
                }
            }
        },
        (
            CustodyDispositionNarrowing::InFlightOrSettled(disposition),
            CustodyCause::RefusalDetail(detail),
        ) => match detail.into_narrowing() {
            CustodyRefusalDetailNarrowing::PreCustody(detail) => {
                CustodyErrorSpec::PostCustodyRefusal {
                    disposition,
                    detail,
                }
            }
            CustodyRefusalDetailNarrowing::ReplayOrClaim(detail) => {
                CustodyErrorSpec::ReplayOrClaimRefusal {
                    disposition: PreCustodyDisposition::ValueRefusal,
                    detail,
                }
            }
        },
    };
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: parts.member_identifier,
        operation_kind: parts.operation_kind,
        spec,
    })
}

fn build_observation_context(
    chain_identifier: ChainIdentifier,
    stage_key: StageIdempotencyKey,
    observed_at_unix_millis: u64,
) -> Result<ChainReadObservationContext, IdentityLifecycleError> {
    let header_roots = match chain_identifier {
        ChainIdentifier::Base => {
            SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash: [0x11_u8; 32_usize],
                state_root: [0x22_u8; 32_usize],
            })
        }
        ChainIdentifier::ChainPq => SettlementHeaderRoots::try_new(
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                chain_port::ledger_views::ChainPqMultiRootHeaderParams {
                    block_hash: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                    state_root_64b: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
                    ancestry_mmr_root_64b: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
                    receipts_root_64b: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
                    tx_envelope_root_64b: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                    witness_root_64b: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                    validators_hash_64b: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
                    next_validators_hash_64b: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
                },
            )),
        ),
    }
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })?;
    let chain_id_number = match chain_identifier {
        ChainIdentifier::Base => 8_453_u64,
        ChainIdentifier::ChainPq => 512_001_u64,
    };
    let settlement_reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
        chain_identifier,
        chain_id_number,
        block_height: 1_u64,
        block_timestamp_unix_seconds: 1_u64,
        settlement_tier: SettlementTierIdentifier::Soft,
        header_roots,
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })?;
    ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
        settlement_reference,
        observed_at_unix_millis: observed_at_unix_millis.max(1_000_u64),
        stage_idempotency_key: Some(stage_key),
        fencing_token: None,
        input_fingerprint: None,
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })
}

pub(super) async fn dispatch_custody_probe_for_purge_or_recover(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    stage_key: StageIdempotencyKey,
    principal: &PrincipalId,
) -> Result<(), IdentityStageError> {
    let op = plan_params.operation_kind();
    let custody_role = map_device_role(plan_params.acting_device_role());
    let custody_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly {
            device_role: custody_role,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    });
    let payload = CustodyCallPayload {
        idempotency_key: stage_key,
        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                principal_id_form: principal.form_descriptor(),
                expected_blob_header: None,
                query: CustodyReadQuery::DeviceMlDsa87SignerKey,
            })),
        )),
    };
    match call_custody(
        &stage.deps.custody,
        CustodyCallParams {
            identifier: stage.runtime_config.custody_identifier,
            plan_params: custody_plan,
        },
        payload,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(custody_err) => {
            let stripped = strip_custody_error_unconsumed_inputs(custody_err);
            Err(
                IdentityLifecycleError::Custody(Box::new(stripped)).into_identity_stage_error(
                    IdentityLifecycleProjectionParams {
                        operation: op,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    },
                ),
            )
        }
    }
}

pub(super) async fn dispatch_custody_upgrade_and_verify(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    target_version: u32,
    req: &UpgradeCustodyInPlaceFreshInput,
) -> Result<(), IdentityStageError> {
    let op = IdentityStageOperationKind::UpgradeCustodyInPlace;
    let previous_version = req.previous_adapter_version();

    if let Some(cipher_params) = stage.runtime_config.at_rest_cipher_params {
        let context_form = match req.principal().form_descriptor() {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                AtRestContextFormDescriptor::HolderKeyringRootEvm
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                AtRestContextFormDescriptor::HolderKeyringRootPq
            }
        };
        let context = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
            form_descriptor: context_form,
            view: AtRestContextView::HolderKeyring(HolderKeyringContextView {
                holder_principal: req.principal().clone(),
                device_role: DeviceCustodyRole::Root,
                pq_anchor_commitment: stage
                    .runtime_config
                    .resume_defaults
                    .pq_key_commitment
                    .clone(),
                device_signer_commitment: stage
                    .runtime_config
                    .resume_defaults
                    .handshake_key_commitment
                    .clone(),
                wrapping_key_slot_id: *req.wrapping_key_id(),
                keyring_blob_version: target_version,
            }),
        })
        .map_err(|_| {
            IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                })
        })?;
        let seal_payload = AtRestCipherPayload {
            idempotency_key: stage_key,
            call_started_at_unix_millis,
            envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                AtRestSealInput {
                    context,
                    subject: AtRestCustodySubject::SecretBuffer(req.custody_secret().clone()),
                    pairwise_session_key: None,
                },
            )),
        };
        if let Err(cipher_err) =
            call_at_rest_cipher(&stage.deps.at_rest_cipher, cipher_params, seal_payload).await
        {
            let split = cipher_err.split_unconsumed_input();
            drop(split.unconsumed_input);
            return Err(IdentityLifecycleError::AtRestCipher(Box::new(split.error))
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                }));
        }
    }

    dispatch_custody_probe_for_purge_or_recover(stage, plan_params, stage_key, req.principal())
        .await?;

    if let Some(qv_params) = stage.runtime_config.quorum_view_params.clone() {
        let observation_context = build_observation_context(
            qv_params.chain_identifier,
            stage_key,
            call_started_at_unix_millis,
        )
        .map_err(|err| {
            err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation: op,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            })
        })?;
        let qv_payload = ReadQuorumViewPayload {
            observation_context,
            reference_selection: QuorumReferenceSelection::DiscoverCommonHead {
                target_tier: SettlementTierIdentifier::Soft,
            },
            query: QuorumReadQuery::AccountAndEnvelopeKeys {
                suite_filter: None,
                account_principal: req.principal().clone(),
            },
            chain_pq_proof_companion: None,
        };
        match read_quorum_view(&stage.deps.quorum_view, qv_params, qv_payload).await {
            Ok(res) => match res.verified_output {
                QuorumVerifiedOutput::AccountAndEnvelopeKeys(acct)
                    if acct.account_state.account_principal() == req.principal() => {}
                QuorumVerifiedOutput::AccountAndEnvelopeKeys(_)
                | QuorumVerifiedOutput::SettlementHead(_)
                | QuorumVerifiedOutput::ReferenceTierInspection(_)
                | QuorumVerifiedOutput::SingleAuthorization(_)
                | QuorumVerifiedOutput::AuthorizationBatch(_)
                | QuorumVerifiedOutput::DeploymentAndLocators(_)
                | QuorumVerifiedOutput::AssetSupplyAndParameterSets(_)
                | QuorumVerifiedOutput::EntitlementTransitionsAndLocks(_)
                | QuorumVerifiedOutput::GrantRequestsBatch(_)
                | QuorumVerifiedOutput::StateAndEventProofs(_)
                | QuorumVerifiedOutput::ArchiveEnvelopeRecovery(_) => {
                    return Err(upgrade_verification_failed(
                        previous_version,
                        target_version,
                    ));
                }
            },
            Err(_) => {
                return Err(upgrade_verification_failed(
                    previous_version,
                    target_version,
                ));
            }
        }
    }

    if let Some(env_params) = stage.runtime_config.envelope_params {
        let recipient_algebra = match plan_params.operation_params() {
            IdentityStageOperationPlanParams::UpgradeCustodyInPlace(p) => {
                match p.recipient_envelope_algebra {
                    EnvelopeAlgebraIdentifier::ModuleLweCat5 => {
                        RecipientEnvelopeAlgebra::ModuleLweCat5
                    }
                    EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
                        RecipientEnvelopeAlgebra::ModuleLweCat3
                    }
                    EnvelopeAlgebraIdentifier::ElGamalBls12_381 => {
                        RecipientEnvelopeAlgebra::ElGamalBls12_381
                    }
                    EnvelopeAlgebraIdentifier::ElGamalBn254 => {
                        RecipientEnvelopeAlgebra::ElGamalBn254
                    }
                    EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
                        RecipientEnvelopeAlgebra::DualModuleLweBls12_381
                    }
                    EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                    | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                        RecipientEnvelopeAlgebra::ModuleLweCat5
                    }
                }
            }
            IdentityStageOperationPlanParams::BindIdentity(_)
            | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
            | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
            | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
            | IdentityStageOperationPlanParams::AdmitDevice(_)
            | IdentityStageOperationPlanParams::RescopeDevice(_)
            | IdentityStageOperationPlanParams::RevokeDevice(_)
            | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
            | IdentityStageOperationPlanParams::RecoverIdentity(_)
            | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                RecipientEnvelopeAlgebra::ModuleLweCat5
            }
        };
        let custody_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
            operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly {
                device_role: map_device_role(plan_params.acting_device_role()),
            },
            expected_blob_version: CustodyBlobVersion::V1,
            wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            admits_crash_repetition: false,
        });
        let read_out = call_custody(
            &stage.deps.custody,
            CustodyCallParams {
                identifier: stage.runtime_config.custody_identifier,
                plan_params: custody_plan,
            },
            CustodyCallPayload {
                idempotency_key: stage_key,
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                        ReadCustodiedMaterialRequest {
                            principal_id_form: req.principal().form_descriptor(),
                            expected_blob_header: None,
                            query: CustodyReadQuery::RecipientEnvelopeSecret { recipient_algebra },
                        },
                    )),
                )),
            },
        )
        .await;
        let recipient_sk = match read_out {
            Ok(CustodyFamilyOutput::ReadCustodiedMaterial(resp)) => match resp.material {
                CustodiedMaterialView::RecipientEnvelopeSecret { secret_key, .. } => secret_key,
                CustodiedMaterialView::HolderSeed { .. }
                | CustodiedMaterialView::RootIdentitySigningKey { .. }
                | CustodiedMaterialView::RootPqAnchorKey { .. }
                | CustodiedMaterialView::PublisherDerivationSeed { .. }
                | CustodiedMaterialView::DeviceMlDsa87SignerKey { .. }
                | CustodiedMaterialView::ErasedRzIssuanceSecret(_)
                | CustodiedMaterialView::EntitlementEnvelopeRecord { .. } => {
                    return Err(upgrade_verification_failed(
                        previous_version,
                        target_version,
                    ));
                }
            },
            Ok(
                CustodyFamilyOutput::ProvisionRootAuthority(_)
                | CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(_)
                | CustodyFamilyOutput::StoreErasedRzIssuanceSecret(_)
                | CustodyFamilyOutput::PersistEntitlementEnvelope(_)
                | CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(_)
                | CustodyFamilyOutput::FinalizeVerifiedUpgrade(_)
                | CustodyFamilyOutput::RecoverRootFromHolderSeed(_)
                | CustodyFamilyOutput::PurgeRevokedDeviceCustody(_),
            )
            | Err(_) => {
                return Err(upgrade_verification_failed(
                    previous_version,
                    target_version,
                ));
            }
        };
        let env_payload = EnvelopeCallPayload {
            idempotency_key: stage_key,
            invocation: EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::Unwrap(
                EnvelopeUnwrapInput::RecipientDelivery(RecipientUnwrapInput {
                    recipient_secret_key: recipient_sk,
                    recipient_public_key: stage
                        .runtime_config
                        .resume_defaults
                        .envelope_public_key
                        .clone(),
                    parameter_set_digest: stage
                        .runtime_config
                        .resume_defaults
                        .parameter_set
                        .clone(),
                    wrapped_envelope: stage
                        .runtime_config
                        .resume_defaults
                        .pairwise_envelope
                        .clone(),
                }),
            ))),
        };
        if call_envelope(&stage.deps.envelope, env_params, env_payload)
            .await
            .is_err()
        {
            return Err(upgrade_verification_failed(
                previous_version,
                target_version,
            ));
        }
    }

    Ok(())
}

pub(super) async fn dispatch_recover_identity(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    principal: &PrincipalId,
    recovery_mode: IdentityRecoveryMode,
) -> Result<(), IdentityStageError> {
    let op = IdentityStageOperationKind::RecoverIdentity;
    if recovery_mode.requires_root_device_role() {
        let _entry = evaluate_restore_entry_gate(RestoreEntryGateParams {
            profile_mode: stage.runtime_config.profile_mode,
            device_role: map_device_role(plan_params.acting_device_role()),
            profile_presence: RestoreProfilePresence::FreshUnpopulated,
            explicit_choice: Some(FreshProfileOnboardingChoice::RestoreExistingIdentity),
        })
        .map_err(|err| {
            err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation: op,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            })
        })?;
    }

    if let Some(qv_params) = stage.runtime_config.quorum_view_params.clone() {
        let observation_context = build_observation_context(
            qv_params.chain_identifier,
            stage_key,
            call_started_at_unix_millis,
        )
        .map_err(|err| {
            err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation: op,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            })
        })?;
        let qv_payload = ReadQuorumViewPayload {
            observation_context,
            reference_selection: QuorumReferenceSelection::DiscoverCommonHead {
                target_tier: SettlementTierIdentifier::Soft,
            },
            query: QuorumReadQuery::AccountAndEnvelopeKeys {
                suite_filter: None,
                account_principal: principal.clone(),
            },
            chain_pq_proof_companion: None,
        };
        if let Err(qv_err) = read_quorum_view(&stage.deps.quorum_view, qv_params, qv_payload).await
        {
            return Err(IdentityLifecycleError::QuorumView(Box::new(qv_err))
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                }));
        }
    }

    dispatch_custody_probe_for_purge_or_recover(stage, plan_params, stage_key, principal).await
}
