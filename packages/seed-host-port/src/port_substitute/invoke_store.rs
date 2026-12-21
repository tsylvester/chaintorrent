//! Durable `idempotency-store-port` lease acquisition, context construction, and error-mapping helpers for [`super::SeedHostPortSubstitute`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, InputFingerprint,
    ObservedSettlementFactKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    InputFingerprintRecord, InputFingerprintSlot, InputFingerprintSlotConstructorParams,
    InputFingerprintSlotForm, ObservedSettlementOutcomeFormParams,
    ProtocolProductCustodySlotParams, ServiceDeduplicationIdentity,
    SingleSlotInputFingerprintParams, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParams,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{SeedHostOperationKind, SeedHostSingleUseTicket};
use crate::error::{
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause,
    SeedHostKeyPayloadMismatch, SeedHostLeaseTokenFailurePhase, SeedHostPostOrInFlightDisposition,
    SeedHostPreEffectDisposition, SeedHostPreEffectRefusal, SeedHostRecoverableValueRefusal,
    SeedHostReplayDisposition,
};

use super::interface::{
    SUBSTITUTE_SINGLE_USE_TICKET_SLOT_INDEX, SeedHostPortSubstitute, SeedHostSubstituteMemberError,
};
use super::invoke_crypto::derive_custody_bytes_for_ticket;
use super::setup_and_control::build_public_multi_use_outcome_form;

pub(super) enum StoreAcquireDecision {
    LeaseGranted {
        fencing_token: FencingToken,
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    },
    SettledReplay,
}

pub(super) enum StoreResumeDecision {
    Reclaimed {
        fencing_token: FencingToken,
        input_fingerprint: InputFingerprint,
    },
    SettledReplay,
}

pub(super) struct AcquireStageLeaseCallParams {
    pub(super) operation: SeedHostOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) target_root: Option<MerkleRoot>,
    pub(super) ticket_form: Option<SingleUseFormDescriptor>,
    pub(super) ticket_digest: Option<KeyedDigest>,
    pub(super) expect_observed_settlement: bool,
}

impl SeedHostPortSubstitute {
    pub(super) fn current_store_unix_millis(&self) -> u64 {
        self.backing_store
            .inspect_snapshot(
                InspectSubstituteSnapshotParams {
                    namespace_filter: Some(self.store_plan_params.namespace().clone()),
                },
                InspectSubstituteSnapshotPayload,
            )
            .current_unix_millis
    }

    pub(super) fn build_store_call_deps(&self) -> IdempotencyStoreCallDeps {
        let member = IdempotencyStoreRegisteredMember {
            declaration: self.store_declaration.clone(),
            port: Arc::new(self.backing_store.clone()),
        };
        IdempotencyStoreCallDeps {
            members: BTreeMap::from([(self.store_declaration.identifier(), member)]),
        }
    }

    pub(super) fn build_store_execution_context(
        &self,
        stage_key: &StageIdempotencyKey,
        now_unix_millis: u64,
    ) -> IdempotencyCallExecutionContext {
        let effective_now = now_unix_millis
            .max(stage_key.issued_at_unix_millis())
            .max(1_u64);
        let mut run_digest = [0xA1_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
        run_digest[..CORRELATION_ID_BYTE_LENGTH].copy_from_slice(stage_key.correlation_id());
        let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::SagaRun,
            correlation_id: *stage_key.correlation_id(),
            stage_identity_digest: run_digest,
            issued_at_unix_millis: effective_now,
        })
        .unwrap_or(*stage_key);
        IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: effective_now,
        }
    }

    pub(super) fn map_store_error(
        &self,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        store_error: IdempotencyStoreError,
        unconsumed_ticket: Option<SeedHostSingleUseTicket>,
        is_post_or_in_flight: bool,
    ) -> SeedHostError {
        let member_id = self.declaration.member_id();
        let split = store_error.split_unconsumed_single_use_inputs();
        let stripped_error = split.error_without_inputs;

        if let Some(refusal) = stripped_error.refusal_detail() {
            let cause = match refusal {
                IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx) => {
                    SeedHostInfallibleCause::PreEffectRefusal {
                        disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                        member_id: Some(member_id),
                        refusal: SeedHostPreEffectRefusal::LiveLeaseConflict {
                            stage_key,
                            active_fencing_token: ctx.active_fencing_token(),
                        },
                        unconsumed_single_use_ticket: unconsumed_ticket,
                    }
                }
                IdempotencyStoreRefusalDetail::KeyPayloadMismatch(ctx) => {
                    SeedHostInfallibleCause::RecoverableValueRefusal {
                        member_id: Some(member_id),
                        refusal: SeedHostRecoverableValueRefusal::KeyPayloadMismatch(Box::new(
                            SeedHostKeyPayloadMismatch {
                                stage_key,
                                recorded_fingerprint: ctx.recorded_fingerprint(),
                                presented_fingerprint: ctx.presented_fingerprint(),
                            },
                        )),
                        unconsumed_single_use_ticket: unconsumed_ticket,
                    }
                }
                IdempotencyStoreRefusalDetail::SupersededFencingToken(ctx) => {
                    SeedHostInfallibleCause::SupersededLeaseToken {
                        member_id: Some(member_id),
                        stage_key,
                        presented_token: ctx.presented_token(),
                        current_grant: ctx.current_grant(),
                        phase: if is_post_or_in_flight {
                            SeedHostLeaseTokenFailurePhase::AmbiguousInFlight
                        } else {
                            SeedHostLeaseTokenFailurePhase::PreEffect {
                                unconsumed_single_use_ticket: unconsumed_ticket,
                            }
                        },
                    }
                }
                IdempotencyStoreRefusalDetail::RecordNotFound(_) => {
                    SeedHostInfallibleCause::PreEffectRefusal {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        member_id: Some(member_id),
                        refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
                        unconsumed_single_use_ticket: unconsumed_ticket,
                    }
                }
                IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {
                    SeedHostInfallibleCause::AlreadyClaimedSingleUseOutput {
                        member_id: Some(member_id),
                        stage_key,
                        ticket_form: SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::DeploymentId,
                            declared_byte_length:
                                protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                        },
                    }
                }
                IdempotencyStoreRefusalDetail::ReplayedFailure(observed_outcome) => {
                    SeedHostInfallibleCause::ReplayedFailure {
                        disposition: SeedHostReplayDisposition::ValueRefusal,
                        member_id: Some(member_id),
                        stage_key,
                        outcome: Box::new(observed_outcome.record().envelope().clone()),
                    }
                }
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_) => {
                    let custody = if is_post_or_in_flight {
                        SeedHostDispositionCustody::PostOrInFlight {
                            disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                        }
                    } else {
                        SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                            unconsumed_single_use_ticket: unconsumed_ticket,
                        }
                    };
                    SeedHostInfallibleCause::from_member_source(
                        member_id,
                        SeedHostSubstituteMemberError::IdempotencyStore(Box::new(stripped_error)),
                        custody,
                    )
                }
            };
            return SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause,
            });
        }

        let custody = if is_post_or_in_flight {
            SeedHostDispositionCustody::PostOrInFlight {
                disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
            }
        } else {
            SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                unconsumed_single_use_ticket: unconsumed_ticket,
            }
        };
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(operation),
            cause: SeedHostInfallibleCause::from_member_source(
                member_id,
                SeedHostSubstituteMemberError::IdempotencyStore(Box::new(stripped_error)),
                custody,
            ),
        })
    }

    pub(super) async fn acquire_stage_lease(
        &self,
        params: AcquireStageLeaseCallParams,
    ) -> Result<StoreAcquireDecision, IdempotencyStoreError> {
        let operation = params.operation;
        let stage_key = params.stage_key;
        let input_fingerprint = params.input_fingerprint;
        let target_root = params.target_root;
        let ticket_form = params.ticket_form;
        let ticket_digest = params.ticket_digest;
        let expect_observed_settlement = params.expect_observed_settlement;
        let now = self.current_store_unix_millis();
        let execution_context = self.build_store_execution_context(&stage_key, now);

        let fp_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64_usize,
        };
        let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
            slot_index: 0_u16,
            slot_form: fp_slot_form,
            slot_digest: KeyedDigest {
                bytes: *input_fingerprint.as_bytes(),
            },
        })
        .unwrap_or_else(|_| {
            InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
                    slot_index: 0_u16,
                    slot_form: fp_slot_form,
                    slot_digest: KeyedDigest { bytes: [1_u8; 64] },
                })
                .ok()
                .unwrap_or_else(|| {
                    idempotency_store_port::declaration::build_input_fingerprint_slot(
                        Default::default(),
                    )
                })
        });
        let fp_record =
            InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
                composite_fingerprint: input_fingerprint,
                slot: fp_slot,
            });

        let mut custody_slots = Vec::new();
        let mut custody_slot_forms = Vec::new();
        if let (Some(tf), Some(kd)) = (ticket_form, ticket_digest) {
            match tf.public_material_kind() {
                Some(PublicSingleUseMaterialKind::DeploymentId) => {
                    let derived = derive_custody_bytes_for_ticket(
                        &self.digest_secret,
                        &stage_key,
                        &kd,
                        BYTES64_IDENTIFIER_BYTES,
                    );
                    let mut bytes = [1_u8; BYTES64_IDENTIFIER_BYTES];
                    bytes.copy_from_slice(&derived[..BYTES64_IDENTIFIER_BYTES]);
                    if let Ok(alloc) =
                        SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                            view: DeploymentIdView { bytes },
                        })
                    {
                        let slot = SingleUseCustodySlot::from_protocol_product(
                            ProtocolProductCustodySlotParams {
                                slot_index: SUBSTITUTE_SINGLE_USE_TICKET_SLOT_INDEX,
                                product: CustodyEligibleProtocolProduct::DeploymentAllocation(
                                    alloc,
                                ),
                            },
                        );
                        custody_slot_forms.push(slot.slot_form());
                        custody_slots.push(slot);
                    }
                }
                Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => {
                    let derived = derive_custody_bytes_for_ticket(
                        &self.digest_secret,
                        &stage_key,
                        &kd,
                        tf.declared_byte_length(),
                    );
                    if let Ok(wrapper) =
                        SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                            form_descriptor: tf,
                            material: SingleUseMaterial::Public(derived),
                        })
                        && let Ok(slot) =
                            SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                                slot_index: SUBSTITUTE_SINGLE_USE_TICKET_SLOT_INDEX,
                                slot_form: SingleUseCustodySlotForm::RawWrapper(tf),
                                value: SingleUseCustodyValue::RawWrapper(wrapper),
                            })
                    {
                        custody_slot_forms.push(slot.slot_form());
                        custody_slots.push(slot);
                    }
                }
                Some(
                    PublicSingleUseMaterialKind::PayloadCipherIv
                    | PublicSingleUseMaterialKind::SignedIntent
                    | PublicSingleUseMaterialKind::ClaimVoucher,
                )
                | None => {}
            }
        }

        let deduplication_identity = target_root.map(|artifact_root| {
            ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::MerkleArtifact { artifact_root },
                },
            )
        });
        let deduplication_form = deduplication_identity
            .as_ref()
            .map(ServiceDeduplicationIdentity::form_descriptor);

        let expected_outcome_form = if expect_observed_settlement {
            IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                ObservedSettlementOutcomeFormParams {
                    minimum_record_version: SettlementOutcomeRecordVersion::V1,
                    allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                },
            )
        } else {
            build_public_multi_use_outcome_form()
        };

        let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: vec![fp_slot_form],
            custody_slots: custody_slot_forms,
            deduplication_form,
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: target_root.map(|r| r.scheme_id()),
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        };
        let store_input_form = operation_slots.to_input_form();
        let store_payload = IdempotencyStorePayload {
            input_form: store_input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_record,
                single_use_custody_inputs: custody_slots,
                deduplication_identity,
                expected_outcome_form: expected_outcome_form.clone(),
            })),
        };

        tracing::info!(
            setting = "store_plan_params.timing_policy.lease_duration_millis",
            lease_duration_millis = self
                .store_plan_params
                .timing_policy()
                .lease_duration_millis(),
            operation = operation.name(),
            "acquiring seed-host substitute stage lease"
        );

        let deps = self.build_store_call_deps();
        let out = call_idempotency_store(
            &deps,
            IdempotencyStoreCallParams {
                identifier: self.store_declaration.identifier(),
                plan_params: self.store_plan_params.clone(),
            },
            IdempotencyStoreCallPayload {
                execution_context,
                operation_slots,
                store_payload,
            },
        )
        .await?;

        match out {
            IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                    Ok(StoreAcquireDecision::LeaseGranted {
                        fencing_token: grant.active_fencing_token,
                        expected_outcome_form,
                    })
                }
                StageLeaseAcquisitionDecision::SettledReplay(_) => {
                    Ok(StoreAcquireDecision::SettledReplay)
                }
            },
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
                Ok(StoreAcquireDecision::SettledReplay)
            }
        }
    }
}

pub(super) fn single_use_descriptor_to_custody_slot_form(
    ticket_form: SingleUseFormDescriptor,
) -> SingleUseCustodySlotForm {
    match ticket_form.public_material_kind() {
        Some(PublicSingleUseMaterialKind::DeploymentId) => {
            SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            )
        }
        Some(
            PublicSingleUseMaterialKind::PresenceConfirmationNonce
            | PublicSingleUseMaterialKind::PayloadCipherIv
            | PublicSingleUseMaterialKind::SignedIntent
            | PublicSingleUseMaterialKind::ClaimVoucher,
        )
        | None => SingleUseCustodySlotForm::RawWrapper(ticket_form),
    }
}

pub(super) fn is_observed_outcome_form(form: &IdempotencyOutcomeRecordForm) -> bool {
    match form.arm_form() {
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => true,
        IdempotencyOutcomeArmForm::OutputProducts { .. } => false,
    }
}
