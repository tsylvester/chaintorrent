//! Consumer-contract probe suites verifying accepted forms, unaccepted closed descriptors, exact and just-outside declared bounds, mismatched-stream non-serveability, and constant-time single-use wrapper move recovery for [`super::mock_consumer_contract`].

#![allow(clippy::expect_used)]

use std::cell::Cell;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, build_deployment_id};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    build_merkle_root_product,
};

use crate::declaration::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceKind,
    CasCrashRepetitionBehavior, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasMemberDeclaration, CasOperationKind, CasPinFormDescriptor,
    CasProjectPinId, CasProjectPinIdConstructorParams, CasQuotaBytes,
    CasQuotaBytesConstructorParams, CasQuotaFormDescriptor, CasQuotaMode, CasStagePlanParams,
    CasSymlinkPolicyForm,
};
use crate::error::CasDisposition;
use crate::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasInput,
    CasInvocationEnvelope, CasOperationInput, CasProjectPinSlot,
};

use super::call_cas;
use super::interface::{
    CasCallParams, CasConsumerContractCheck, CasConsumerContractDeps, CasConsumerContractError,
    CasConsumerContractParams, CasContractTicketSample, CasRegisteredMember,
    CasVerifiedTarballFixture, InternalConsumerStepReturn, InternalConsumerUnitReturn,
};
use super::mock_fixtures::{block_on_future, mint_contract_ticket};

const CONSUMER_BASE_UNIX_MILLIS: u64 = 1_700_020_000_000;

pub(super) fn increment_consumer_cases(total: &mut u64, delta: u64) -> InternalConsumerStepReturn {
    *total = total
        .checked_add(delta)
        .ok_or_else(|| CasConsumerContractError::ProptestRunner {
            reason: "consumer verified case counter overflow".to_owned(),
        })?;
    Ok(*total)
}

pub(super) fn next_consumer_key(
    counter: &Cell<u64>,
    scope_kind: IdempotencyScopeKind,
    domain_tag: u8,
) -> StageIdempotencyKey {
    let seq = counter.get().saturating_add(1);
    counter.set(seq);
    let seq_bytes = seq.to_le_bytes();
    let mut correlation_id = [domain_tag; CORRELATION_ID_BYTE_LENGTH];
    correlation_id[..8].copy_from_slice(&seq_bytes);
    let mut stage_identity_digest =
        [domain_tag.wrapping_add(0x41); STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..8].copy_from_slice(&seq_bytes);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: CONSUMER_BASE_UNIX_MILLIS.saturating_add(seq),
    })
    .expect("deterministic consumer contract idempotency key is valid")
}

pub(super) fn first_consumer_scope(
    declaration: &CasMemberDeclaration,
    operation: CasOperationKind,
) -> IdempotencyScopeKind {
    let op_decl = declaration.operation_declaration(operation);
    if !op_decl.performs_irreversible_effect() {
        return IdempotencyScopeKind::StageExecution;
    }
    match op_decl.admitted_execution_scopes().iter().next().copied() {
        Some(ExecutionIdempotencyScopeKind::StageExecution) | None => {
            IdempotencyScopeKind::StageExecution
        }
        Some(ExecutionIdempotencyScopeKind::InnerFamilyCall) => {
            IdempotencyScopeKind::InnerFamilyCall
        }
        Some(ExecutionIdempotencyScopeKind::SagaCompensation) => {
            IdempotencyScopeKind::SagaCompensation
        }
        Some(ExecutionIdempotencyScopeKind::SagaFinalizer) => IdempotencyScopeKind::SagaFinalizer,
    }
}

pub(super) fn build_consumer_base_plan(
    declaration: &CasMemberDeclaration,
    operation: CasOperationKind,
) -> CasStagePlanParams {
    let op_decl = declaration.operation_declaration(operation);
    let quota_form = if declaration
        .accepted_quota_modes()
        .contains(&CasQuotaMode::UnboundedRetention)
    {
        CasQuotaFormDescriptor::UnboundedRetention
    } else {
        CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
                max_retained_bytes: declaration.max_tarball_byte_length().get(),
            })
            .expect("positive max_tarball_byte_length forms valid CasQuotaBytes"),
        }
    };
    let eviction_form = declaration
        .accepted_eviction_forms()
        .iter()
        .next()
        .copied()
        .expect("accepted_eviction_forms non-empty");
    let (requested_finality, finalizer_wired, compensation_wired, admit_crash_repetition) =
        if !op_decl.performs_irreversible_effect() {
            (None, false, false, false)
        } else {
            let mode = op_decl
                .admitted_finality_modes()
                .iter()
                .next()
                .copied()
                .expect("irreversible operation admits finality");
            let (finality, wired) = match mode {
                CasAdmittedFinalityMode::Compensable => (CasFinalityMode::Compensable, true),
                CasAdmittedFinalityMode::Resumable => (CasFinalityMode::Resumable, false),
            };
            let admit_crash = matches!(
                op_decl.crash_repetition(),
                CasCrashRepetitionBehavior::MayRepeatAfterCrash
            );
            (Some(finality), wired, wired, admit_crash)
        };
    CasStagePlanParams {
        operation,
        requested_finality,
        finalizer_wired,
        compensation_wired,
        admit_crash_repetition,
        quota_form,
        eviction_form,
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        declared_tarball_byte_ceiling: Some(declaration.max_tarball_byte_length().get()),
    }
}

pub(super) fn default_consumer_provenance(
    declaration: &CasMemberDeclaration,
) -> CasCommitProvenanceInput {
    if declaration
        .accepted_commit_provenance_kinds()
        .contains(&CasCommitProvenanceKind::PublicUpstreamIngest)
    {
        CasCommitProvenanceInput::PublicUpstreamIngest
    } else {
        CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
            deployment_id: build_deployment_id(Default::default()),
            reauthorizable_after_eviction: true,
        }
    }
}

pub(super) fn default_consumer_pin_slot(
    declaration: &CasMemberDeclaration,
    seed: u8,
) -> CasProjectPinSlot {
    if declaration
        .accepted_pin_forms()
        .contains(&CasPinFormDescriptor::Unpinned)
    {
        CasProjectPinSlot {
            pin_form: CasPinFormDescriptor::Unpinned,
            project_pin_id: None,
        }
    } else {
        let pin_id = CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
            bytes: [seed.max(1); BYTES64_IDENTIFIER_BYTES],
        })
        .expect("non-zero pin id");
        CasProjectPinSlot {
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
            project_pin_id: Some(pin_id),
        }
    }
}

pub(super) fn public_probe_ticket(
    declaration: &CasMemberDeclaration,
    tag: u8,
) -> CasContractTicketSample {
    if declaration.admits_public_single_use_input() {
        CasContractTicketSample::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            payload_bytes: vec![tag.max(1); 12],
        }
    } else {
        CasContractTicketSample::Absent
    }
}

pub(super) fn assert_pre_effect_value_refusal(
    deps: &CasConsumerContractDeps<'_>,
    params: CasConsumerContractParams,
    plan_params: CasStagePlanParams,
    operation_input: CasOperationInput,
    ticket_sample: &CasContractTicketSample,
    idempotency_key: StageIdempotencyKey,
    check_on_wrong_outcome: CasConsumerContractCheck,
) -> InternalConsumerUnitReturn {
    let operation = plan_params.operation;
    let submitted_ticket = mint_contract_ticket(ticket_sample);
    let expected_ticket = mint_contract_ticket(ticket_sample);
    let payload = CasCallPayload {
        idempotency_key,
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input,
            single_use_ticket: submitted_ticket,
        })),
    };
    let outcome = block_on_future(call_cas(
        deps.call_deps,
        CasCallParams {
            identifier: params.identifier,
            plan_params,
        },
        payload,
    ));
    match outcome {
        Ok(_) => Err(CasConsumerContractError::CheckViolation {
            check: check_on_wrong_outcome,
            operation,
            detail: "expected pre-effect ValueRefusal but call_cas returned Ok".to_owned(),
        }),
        Err(error) => {
            if error.disposition() != CasDisposition::ValueRefusal {
                return Err(CasConsumerContractError::CheckViolation {
                    check: check_on_wrong_outcome,
                    operation,
                    detail: format!(
                        "expected ValueRefusal disposition, observed '{}'",
                        error.disposition().name()
                    ),
                });
            }
            let recovered = error.into_unconsumed_single_use_ticket();
            if recovered != expected_ticket {
                return Err(CasConsumerContractError::CheckViolation {
                    check: CasConsumerContractCheck::SingleUseTicketRecoveredOnPreEffectError,
                    operation,
                    detail: "pre-effect refusal failed to recover exact SingleUseWrapper by move"
                        .to_owned(),
                });
            }
            Ok(())
        }
    }
}

pub(super) fn run_accepted_forms_probe(
    deps: &CasConsumerContractDeps<'_>,
    params: CasConsumerContractParams,
    member: &CasRegisteredMember,
    fixtures: &[CasVerifiedTarballFixture],
    key_counter: &Cell<u64>,
) -> InternalConsumerStepReturn {
    let decl = &member.declaration;
    let mut verified = 0_u64;
    for root_form in decl.accepted_root_forms() {
        let Some(fixture) = fixtures.iter().find(|f| {
            f.codec_kind == root_form.codec_kind()
                && f.tarball_byte_length <= decl.max_tarball_byte_length().get()
        }) else {
            continue;
        };
        for quota_mode in decl.accepted_quota_modes() {
            let quota_form = match quota_mode {
                CasQuotaMode::UnboundedRetention => CasQuotaFormDescriptor::UnboundedRetention,
                CasQuotaMode::BoundedBytes => CasQuotaFormDescriptor::BoundedBytes {
                    max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
                        max_retained_bytes: decl.max_tarball_byte_length().get(),
                    })
                    .expect("valid quota ceiling"),
                },
            };
            for eviction_form in decl.accepted_eviction_forms() {
                let mut plan = build_consumer_base_plan(decl, CasOperationKind::CommitArtifact);
                plan.quota_form = quota_form;
                plan.eviction_form = *eviction_form;
                let payload = CasCallPayload {
                    idempotency_key: next_consumer_key(
                        key_counter,
                        first_consumer_scope(decl, CasOperationKind::CommitArtifact),
                        0x31,
                    ),
                    recovery_fencing_token: None,
                    envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                        operation_input: CasOperationInput::CommitArtifact(
                            CasCommitArtifactInput {
                                target_root: fixture.target_root.clone(),
                                tarball_outboard: fixture.tarball_outboard.clone(),
                                tarball_slices: fixture.tarball_slices.clone(),
                                commit_provenance: default_consumer_provenance(decl),
                                pin_slot: default_consumer_pin_slot(decl, 0x22),
                            },
                        ),
                        single_use_ticket: None,
                    })),
                };
                block_on_future(call_cas(
                    deps.call_deps,
                    CasCallParams {
                        identifier: params.identifier,
                        plan_params: plan,
                    },
                    payload,
                ))
                .map_err(|err| CasConsumerContractError::CheckViolation {
                    check: CasConsumerContractCheck::AcceptedFormSucceeds,
                    operation: CasOperationKind::CommitArtifact,
                    detail: format!("accepted form combination failed: {err}"),
                })?;
                increment_consumer_cases(&mut verified, 1)?;
            }
        }
    }
    Ok(verified)
}

pub(super) fn run_unaccepted_descriptors_probe(
    deps: &CasConsumerContractDeps<'_>,
    params: CasConsumerContractParams,
    member: &CasRegisteredMember,
    fixture: &CasVerifiedTarballFixture,
    key_counter: &Cell<u64>,
) -> InternalConsumerStepReturn {
    let decl = &member.declaration;
    let mut verified = 0_u64;
    let base_plan = build_consumer_base_plan(decl, CasOperationKind::CommitArtifact);
    let base_commit = CasCommitArtifactInput {
        target_root: fixture.target_root.clone(),
        tarball_outboard: fixture.tarball_outboard.clone(),
        tarball_slices: fixture.tarball_slices.clone(),
        commit_provenance: default_consumer_provenance(decl),
        pin_slot: default_consumer_pin_slot(decl, 0x33),
    };
    let pub_ticket = public_probe_ticket(decl, 0x44);
    let scope = first_consumer_scope(decl, CasOperationKind::CommitArtifact);

    // Non-compliant policies and forbidden Terminal finality
    let invalid_plans: [CasStagePlanParams; 4] = [
        CasStagePlanParams {
            symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
            ..base_plan
        },
        CasStagePlanParams {
            ciphertext_isolation: CasCiphertextIsolationForm::SharedWithCiphertextStore,
            ..base_plan
        },
        CasStagePlanParams {
            hit_access_boundary: CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
            ..base_plan
        },
        CasStagePlanParams {
            requested_finality: Some(CasFinalityMode::Terminal),
            ..base_plan
        },
    ];
    for plan in invalid_plans {
        assert_pre_effect_value_refusal(
            deps,
            params,
            plan,
            CasOperationInput::CommitArtifact(base_commit.clone()),
            &pub_ticket,
            next_consumer_key(key_counter, scope, 0x32),
            CasConsumerContractCheck::UnacceptedDescriptorRefused,
        )?;
        increment_consumer_cases(&mut verified, 1)?;
    }

    // Forbidden SagaRun scope
    assert_pre_effect_value_refusal(
        deps,
        params,
        base_plan,
        CasOperationInput::CommitArtifact(base_commit.clone()),
        &pub_ticket,
        next_consumer_key(key_counter, IdempotencyScopeKind::SagaRun, 0x33),
        CasConsumerContractCheck::UnacceptedDescriptorRefused,
    )?;
    increment_consumer_cases(&mut verified, 1)?;

    // Forbidden secret-backed SingleUseWrapper tickets (Unscoped, AssetScoped, EntitlementScoped)
    let secret_tickets: [CasContractTicketSample; 3] = [
        CasContractTicketSample::SecretUnscoped {
            material_kind: SecretMaterialKind::PieceGroupKey,
            payload_bytes: vec![0xA1_u8; 16],
        },
        CasContractTicketSample::SecretAssetScoped {
            material_kind: SecretMaterialKind::DecryptedCredential,
            payload_bytes: vec![0xB2_u8; 16],
        },
        CasContractTicketSample::SecretEntitlementScoped {
            material_kind: SecretMaterialKind::ProtocolWitness,
            payload_bytes: vec![0xC3_u8; 16],
        },
    ];
    for secret_sample in secret_tickets {
        assert_pre_effect_value_refusal(
            deps,
            params,
            base_plan,
            CasOperationInput::CommitArtifact(base_commit.clone()),
            &secret_sample,
            next_consumer_key(key_counter, scope, 0x34),
            CasConsumerContractCheck::UnacceptedDescriptorRefused,
        )?;
        increment_consumer_cases(&mut verified, 1)?;
    }

    // Non-PlaintextPublic root form
    let mut bad_root_commit = base_commit.clone();
    bad_root_commit.target_root =
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: fixture.codec_kind,
            }),
            view: None,
        });
    assert_pre_effect_value_refusal(
        deps,
        params,
        base_plan,
        CasOperationInput::CommitArtifact(bad_root_commit),
        &pub_ticket,
        next_consumer_key(key_counter, scope, 0x35),
        CasConsumerContractCheck::UnacceptedDescriptorRefused,
    )?;
    increment_consumer_cases(&mut verified, 1)?;

    // Any closed quota mode or eviction form absent from the member's declaration
    for quota_mode in CasQuotaMode::ALL {
        if !decl.accepted_quota_modes().contains(&quota_mode) {
            let mut plan = base_plan;
            plan.quota_form = match quota_mode {
                CasQuotaMode::UnboundedRetention => CasQuotaFormDescriptor::UnboundedRetention,
                CasQuotaMode::BoundedBytes => CasQuotaFormDescriptor::BoundedBytes {
                    max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
                        max_retained_bytes: decl.max_tarball_byte_length().get(),
                    })
                    .expect("valid quota ceiling"),
                },
            };
            assert_pre_effect_value_refusal(
                deps,
                params,
                plan,
                CasOperationInput::CommitArtifact(base_commit.clone()),
                &pub_ticket,
                next_consumer_key(key_counter, scope, 0x36),
                CasConsumerContractCheck::UnacceptedDescriptorRefused,
            )?;
            increment_consumer_cases(&mut verified, 1)?;
        }
    }
    for eviction_form in CasEvictionFormDescriptor::ALL {
        if !decl.accepted_eviction_forms().contains(&eviction_form) {
            let mut plan = base_plan;
            plan.eviction_form = eviction_form;
            assert_pre_effect_value_refusal(
                deps,
                params,
                plan,
                CasOperationInput::CommitArtifact(base_commit.clone()),
                &pub_ticket,
                next_consumer_key(key_counter, scope, 0x37),
                CasConsumerContractCheck::UnacceptedDescriptorRefused,
            )?;
            increment_consumer_cases(&mut verified, 1)?;
        }
    }
    Ok(verified)
}
