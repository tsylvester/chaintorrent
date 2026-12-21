//! `IdempotencyStorePortSubstitute` harness setup and lease-seeding helpers for port-contract check 7 in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestOverrides, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
    build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MAX_RETENTION_DURATION_MILLIS,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, ServiceDeduplicationForm,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct, build_idempotency_store_declaration,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParams,
    IdempotencyStoreSubstituteState, SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use crate::call::CasVerifiedTarballFixture;
use crate::declaration::{
    CasCommitProvenanceForm, CasInputSlotForms, CasOperationKind, CasPinFormDescriptor,
};

use super::contract_helpers::block_on_future;
use super::interface::{
    CAS_PORT_CONTRACT_STORE_NAMESPACE, CasPortContractCheck, CasPortContractHarnessError,
    CasPortContractInvariant, CasPortContractRunnerParams, CasPortContractViolation,
};

pub(super) struct SeedStoreLeaseParams<'a> {
    pub(super) check: CasPortContractCheck,
    pub(super) store_call_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_plan_params: &'a IdempotencyStorePlanParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) now_unix_millis: u64,
    pub(super) dedup_root: CtMerkle512Root,
    pub(super) ticket: Option<SingleUseWrapper>,
}

pub(super) fn build_store_harness(
    check: CasPortContractCheck,
    params: CasPortContractRunnerParams,
) -> Result<
    (
        Arc<IdempotencyStorePortSubstitute>,
        IdempotencyStoreCallDeps,
        IdempotencyStorePlanParams,
    ),
    CasPortContractViolation,
> {
    let store_decl: IdempotencyStoreDeclaration =
        build_idempotency_store_declaration(Default::default());
    let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0x63_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES],
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::SecretWrapper(err)),
    })?;
    let store_sub = Arc::new(
        IdempotencyStorePortSubstitute::try_new(IdempotencyStorePortSubstituteConstructorParams {
            declaration: store_decl.clone(),
            initial_state: IdempotencyStoreSubstituteState::Healthy,
            initial_unix_millis: params.initial_unix_millis,
            wrapping_key,
            confined_namespace: None,
        })
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::StoreSubstituteSetup(err)),
        })?,
    );
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: CAS_PORT_CONTRACT_STORE_NAMESPACE.to_owned(),
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::StoreDeclaration(Box::new(err))),
    })?;
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: params.lease_duration_millis,
            retention_duration_millis: params
                .lease_duration_millis
                .saturating_mul(4)
                .min(MAX_RETENTION_DURATION_MILLIS),
        })
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::StoreDeclaration(Box::new(err))),
        })?;
    let store_plan_params =
        IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
            namespace,
            admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
            admitted_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
            timing_policy,
        })
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::StoreDeclaration(Box::new(err))),
        })?;
    let shared_store: Arc<dyn IIdempotencyStorePort> = store_sub.clone();
    let store_call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: shared_store,
            },
        )]),
    };
    Ok((store_sub, store_call_deps, store_plan_params))
}

pub(super) fn seed_store_lease(
    seed_params: SeedStoreLeaseParams<'_>,
) -> Result<InputFingerprint, CasPortContractViolation> {
    let SeedStoreLeaseParams {
        check,
        store_call_deps,
        store_plan_params,
        run_key,
        stage_key,
        now_unix_millis,
        dedup_root,
        ticket,
    } = seed_params;
    let raw_digest = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some(*dedup_root.as_bytes()),
    });
    let slot_fingerprint =
        InputFingerprint::try_new(InputFingerprintConstructorParams { digest: raw_digest })
            .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
                check,
                source: Box::new(CasPortContractHarnessError::IdempotencyPrimitive(err)),
            })?;
    let slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 64,
    };
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form,
        slot_digest: raw_digest,
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::StoreDeclaration(Box::new(err))),
    })?;
    let fp_record = InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint: slot_fingerprint,
        slots: vec![fp_slot],
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::StoreDeclaration(Box::new(err))),
    })?;
    let composite_fp = fp_record.composite_fingerprint();
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let deduplication_identity = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::MerkleArtifact {
                artifact_root: dedup_root.into_merkle_root(),
            },
        },
    );
    let mut custody_slot_forms = Vec::new();
    let mut custody_slots = Vec::new();
    if let Some(wrapper) = ticket {
        let form = SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor());
        custody_slot_forms.push(form);
        let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
            slot_index: 0,
            slot_form: form,
            value: SingleUseCustodyValue::RawWrapper(wrapper),
        })
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::StoreDeclaration(Box::new(
                err.reason().clone(),
            ))),
        })?;
        custody_slots.push(slot);
    }
    let op_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: vec![slot_form],
        custody_slots: custody_slot_forms,
        deduplication_form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        }),
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let out = block_on_future(call_idempotency_store(
        store_call_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: now_unix_millis,
            },
            operation_slots: op_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: op_slots.to_input_form(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fp_record,
                        single_use_custody_inputs: custody_slots,
                        deduplication_identity: Some(deduplication_identity),
                        expected_outcome_form,
                    },
                )),
            },
        },
    ))
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::StoreCall(Box::new(err))),
    })?;
    match out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp)
            if matches!(
                resp.decision,
                StageLeaseAcquisitionDecision::LeaseGranted(_)
            ) =>
        {
            Ok(composite_fp)
        }
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                check,
                operation: CasOperationKind::CommitArtifact,
                invariant: CasPortContractInvariant::MonotonicFencingAuthority,
            })
        }
    }
}

pub(super) fn commit_input_forms(
    fixture: &CasVerifiedTarballFixture,
    ticket: Option<&SingleUseWrapper>,
) -> CasInputSlotForms {
    CasInputSlotForms {
        target_root_form: Some(fixture.target_root.form()),
        tarball_outboard_form: Some(fixture.tarball_outboard.form()),
        tarball_verified_slice_form: Some(fixture.tarball_slices[0].form()),
        commit_provenance_form: Some(CasCommitProvenanceForm::PublicUpstreamIngest),
        project_pin_form: Some(CasPinFormDescriptor::Unpinned),
        single_use_ticket_form: ticket.map(SingleUseWrapper::form_descriptor),
    }
}
