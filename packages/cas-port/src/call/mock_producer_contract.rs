//! Reusable four-slot producer-contract test runner ([`run_cas_producer_contract`]) verifying `CasOutput` operation alignment, `accept_cas_forms` slot-form parity, fencing-token presence, receipt conformance, served-hit integrity, and pin-set membership across regressions, boundary workflows, and `ChaCha`-seeded `proptest` samples.

#![allow(clippy::expect_used)]

use std::cell::Cell;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use proptest::prelude::{Strategy, any};
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::deployment_identity::arb_deployment_id;

use crate::declaration::{
    CasAdmittedFinalityMode, CasCommitProvenanceKind, CasOperationKind, CasPinFormDescriptor,
    CasProjectPinId, CasProjectPinIdConstructorParams, CasRootFormDescriptor,
};
use crate::port::{
    CasCommitArtifactInput, CasCommitProvenanceInput, CasCompensateCommitInput,
    CasEnforceQuotaEvictionInput, CasFinalizeCommitInput, CasInspectCachePolicyInput,
    CasOperationInput, CasPinProjectInput, CasProjectPinSlot, CasServeHitInput,
    CasUnpinProjectInput,
};

use super::interface::{
    CasContractTicketSample, CasProducerContractDeps, CasProducerContractError,
    CasProducerContractFn, CasProducerContractParams, CasProducerContractPayload,
    CasProducerContractReturn, CasProducerContractSuccessReturn, CasRegisteredMember,
    CasVerifiedTarballFixture, InternalProducerStepReturn, InternalProducerUnitReturn,
};
use super::mock_producer_checks::{
    build_compliant_plan, default_commit_pin_slot, default_commit_provenance, first_admitted_scope,
    increment_cases, next_idempotency_key, verify_pin_membership, verify_served_hit,
    verify_single_producer_call,
};

#[derive(Clone, Debug)]
struct SeededProducerSample {
    fixture_index: usize,
    deployment_id: protocol_products::deployment_identity::DeploymentId,
    reauthorizable_after_eviction: bool,
    pin_byte: u8,
    attach_ticket: bool,
}

fn run_boundary_workflows(
    deps: &CasProducerContractDeps<'_>,
    params: CasProducerContractParams,
    member: &CasRegisteredMember,
    fixtures: &[CasVerifiedTarballFixture],
    key_counter: &Cell<u64>,
) -> InternalProducerStepReturn {
    let decl = &member.declaration;
    let mut verified = 0_u64;
    let commit_decl = decl.operation_declaration(CasOperationKind::CommitArtifact);
    let admits_resumable = commit_decl
        .admitted_finality_modes()
        .contains(&CasAdmittedFinalityMode::Resumable);
    let admits_compensable = commit_decl
        .admitted_finality_modes()
        .contains(&CasAdmittedFinalityMode::Compensable);
    let admits_pin = decl
        .accepted_pin_forms()
        .contains(&CasPinFormDescriptor::LiveProjectPinned);
    let admits_unpin = decl
        .accepted_pin_forms()
        .contains(&CasPinFormDescriptor::LiveProjectUnpin);

    for root_form in decl.accepted_root_forms() {
        for (idx, fixture) in fixtures
            .iter()
            .filter(|f| f.codec_kind == root_form.codec_kind())
            .enumerate()
        {
            if fixture.tarball_byte_length > decl.max_tarball_byte_length().get() {
                continue;
            }
            let pin_seed = u8::try_from(idx.wrapping_add(1) % 250).unwrap_or(1).max(1);
            let provenance = default_commit_provenance(decl);
            let commit_pin = default_commit_pin_slot(decl, pin_seed);

            if admits_resumable {
                let commit_plan = build_compliant_plan(
                    decl,
                    CasOperationKind::CommitArtifact,
                    Some(CasAdmittedFinalityMode::Resumable),
                );
                let commit_key = next_idempotency_key(
                    key_counter,
                    first_admitted_scope(decl, CasOperationKind::CommitArtifact),
                    0x11,
                );
                let _ = verify_single_producer_call(
                    deps,
                    params,
                    member,
                    commit_plan,
                    CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: fixture.target_root.clone(),
                        tarball_outboard: fixture.tarball_outboard.clone(),
                        tarball_slices: fixture.tarball_slices.clone(),
                        commit_provenance: provenance.clone(),
                        pin_slot: commit_pin,
                    }),
                    &CasContractTicketSample::Absent,
                    commit_key,
                )?;
                increment_cases(&mut verified, 1)?;

                let serve_out = verify_single_producer_call(
                    deps,
                    params,
                    member,
                    build_compliant_plan(decl, CasOperationKind::ServeHit, None),
                    CasOperationInput::ServeHit(CasServeHitInput {
                        target_root: fixture.target_root.clone(),
                    }),
                    &CasContractTicketSample::Absent,
                    next_idempotency_key(key_counter, IdempotencyScopeKind::StageExecution, 0x12),
                )?;
                verify_served_hit(&serve_out, fixture, *root_form)?;
                increment_cases(&mut verified, 1)?;

                if admits_pin {
                    let pin_id = CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
                        bytes: [pin_seed;
                            protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
                    })
                    .expect("non-zero pin id");
                    let pin_out = verify_single_producer_call(
                        deps,
                        params,
                        member,
                        build_compliant_plan(decl, CasOperationKind::PinProject, None),
                        CasOperationInput::PinProject(CasPinProjectInput {
                            target_root: fixture.target_root.clone(),
                            pin_slot: CasProjectPinSlot {
                                pin_form: CasPinFormDescriptor::LiveProjectPinned,
                                project_pin_id: Some(pin_id),
                            },
                        }),
                        &CasContractTicketSample::Absent,
                        next_idempotency_key(
                            key_counter,
                            first_admitted_scope(decl, CasOperationKind::PinProject),
                            0x13,
                        ),
                    )?;
                    verify_pin_membership(&pin_out, pin_id, true)?;
                    increment_cases(&mut verified, 1)?;

                    if admits_unpin {
                        let unpin_out = verify_single_producer_call(
                            deps,
                            params,
                            member,
                            build_compliant_plan(decl, CasOperationKind::UnpinProject, None),
                            CasOperationInput::UnpinProject(CasUnpinProjectInput {
                                target_root: fixture.target_root.clone(),
                                pin_slot: CasProjectPinSlot {
                                    pin_form: CasPinFormDescriptor::LiveProjectUnpin,
                                    project_pin_id: Some(pin_id),
                                },
                            }),
                            &CasContractTicketSample::Absent,
                            next_idempotency_key(
                                key_counter,
                                first_admitted_scope(decl, CasOperationKind::UnpinProject),
                                0x14,
                            ),
                        )?;
                        verify_pin_membership(&unpin_out, pin_id, false)?;
                        increment_cases(&mut verified, 1)?;
                    }
                }
            }

            if admits_compensable {
                let comp_plan = build_compliant_plan(
                    decl,
                    CasOperationKind::CommitArtifact,
                    Some(CasAdmittedFinalityMode::Compensable),
                );
                let _ = verify_single_producer_call(
                    deps,
                    params,
                    member,
                    comp_plan,
                    CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: fixture.target_root.clone(),
                        tarball_outboard: fixture.tarball_outboard.clone(),
                        tarball_slices: fixture.tarball_slices.clone(),
                        commit_provenance: provenance.clone(),
                        pin_slot: commit_pin,
                    }),
                    &CasContractTicketSample::Absent,
                    next_idempotency_key(
                        key_counter,
                        first_admitted_scope(decl, CasOperationKind::CommitArtifact),
                        0x15,
                    ),
                )?;
                increment_cases(&mut verified, 1)?;

                let _ = verify_single_producer_call(
                    deps,
                    params,
                    member,
                    build_compliant_plan(decl, CasOperationKind::FinalizeCommit, None),
                    CasOperationInput::FinalizeCommit(CasFinalizeCommitInput {
                        target_root: fixture.target_root.clone(),
                    }),
                    &CasContractTicketSample::Absent,
                    next_idempotency_key(key_counter, IdempotencyScopeKind::SagaFinalizer, 0x16),
                )?;
                increment_cases(&mut verified, 1)?;

                let serve_out = verify_single_producer_call(
                    deps,
                    params,
                    member,
                    build_compliant_plan(decl, CasOperationKind::ServeHit, None),
                    CasOperationInput::ServeHit(CasServeHitInput {
                        target_root: fixture.target_root.clone(),
                    }),
                    &CasContractTicketSample::Absent,
                    next_idempotency_key(key_counter, IdempotencyScopeKind::StageExecution, 0x17),
                )?;
                verify_served_hit(&serve_out, fixture, *root_form)?;
                increment_cases(&mut verified, 1)?;

                let _ = verify_single_producer_call(
                    deps,
                    params,
                    member,
                    build_compliant_plan(decl, CasOperationKind::CompensateCommit, None),
                    CasOperationInput::CompensateCommit(CasCompensateCommitInput {
                        target_root: fixture.target_root.clone(),
                    }),
                    &CasContractTicketSample::Absent,
                    next_idempotency_key(key_counter, IdempotencyScopeKind::SagaCompensation, 0x18),
                )?;
                increment_cases(&mut verified, 1)?;
            }
        }
    }

    let _ = verify_single_producer_call(
        deps,
        params,
        member,
        build_compliant_plan(decl, CasOperationKind::EnforceQuotaEviction, None),
        CasOperationInput::EnforceQuotaEviction(CasEnforceQuotaEvictionInput {
            required_headroom_bytes: 0,
        }),
        &CasContractTicketSample::Absent,
        next_idempotency_key(
            key_counter,
            first_admitted_scope(decl, CasOperationKind::EnforceQuotaEviction),
            0x19,
        ),
    )?;
    increment_cases(&mut verified, 1)?;

    let _ = verify_single_producer_call(
        deps,
        params,
        member,
        build_compliant_plan(decl, CasOperationKind::InspectCachePolicy, None),
        CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
        &CasContractTicketSample::Absent,
        next_idempotency_key(key_counter, IdempotencyScopeKind::StageExecution, 0x1A),
    )?;
    increment_cases(&mut verified, 1)?;

    Ok(verified)
}

/// Reusable four-slot producer-contract test runner exercising `call_cas` across regressions, boundary multi-operation workflows, and `ChaCha`-seeded `proptest` samples (`PR-04`, `PR-05`, `PR-06`).
pub fn run_cas_producer_contract(
    deps: &CasProducerContractDeps<'_>,
    params: CasProducerContractParams,
    payload: CasProducerContractPayload,
) -> CasProducerContractReturn {
    let Some(member) = deps.call_deps.members.get(&params.identifier) else {
        return Err(CasProducerContractError::UnregisteredTargetMember {
            identifier: params.identifier,
        });
    };
    if params.seeded_cases == 0 {
        return Err(CasProducerContractError::ZeroSeededCaseCount);
    }
    if payload.verified_tarball_fixtures.is_empty() {
        return Err(CasProducerContractError::EmptyVerifiedTarballFixtures);
    }
    for root_form in member.declaration.accepted_root_forms() {
        let codec_kind = root_form.codec_kind();
        if !payload
            .verified_tarball_fixtures
            .iter()
            .any(|fixture| fixture.codec_kind == codec_kind)
        {
            return Err(CasProducerContractError::MissingAcceptedCodecFixture { codec_kind });
        }
    }

    let mut cases_verified = 0_u64;
    let key_counter = Cell::new(0_u64);

    for regression in &payload.regression_cases {
        let output = verify_single_producer_call(
            deps,
            params,
            member,
            regression.plan_params,
            regression.operation_input.clone(),
            &regression.ticket_sample,
            regression.idempotency_key,
        )?;
        match &regression.operation_input {
            CasOperationInput::PinProject(pin) => {
                if let Some(pin_id) = pin.pin_slot.project_pin_id {
                    verify_pin_membership(&output, pin_id, true)?;
                }
            }
            CasOperationInput::UnpinProject(unpin) => {
                if let Some(pin_id) = unpin.pin_slot.project_pin_id {
                    verify_pin_membership(&output, pin_id, false)?;
                }
            }
            CasOperationInput::CommitArtifact(_)
            | CasOperationInput::FinalizeCommit(_)
            | CasOperationInput::CompensateCommit(_)
            | CasOperationInput::ServeHit(_)
            | CasOperationInput::EnforceQuotaEviction(_)
            | CasOperationInput::InspectCachePolicy(_) => {}
        }
        increment_cases(&mut cases_verified, 1)?;
    }

    let boundary_count = run_boundary_workflows(
        deps,
        params,
        member,
        &payload.verified_tarball_fixtures,
        &key_counter,
    )?;
    increment_cases(&mut cases_verified, boundary_count)?;

    let accepted_fixtures: Vec<CasVerifiedTarballFixture> = payload
        .verified_tarball_fixtures
        .iter()
        .filter(|fixture| {
            let root_form = CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: fixture.codec_kind,
            };
            member
                .declaration
                .accepted_root_forms()
                .contains(&root_form)
                && fixture.tarball_byte_length <= member.declaration.max_tarball_byte_length().get()
        })
        .cloned()
        .collect();
    if accepted_fixtures.is_empty() {
        return Ok(CasProducerContractSuccessReturn { cases_verified });
    }

    let fixture_count = accepted_fixtures.len();
    let strategy = (
        0_usize..fixture_count,
        arb_deployment_id(),
        any::<bool>(),
        1_u8..=u8::MAX,
        any::<bool>(),
    )
        .prop_map(
            |(
                fixture_index,
                deployment_id,
                reauthorizable_after_eviction,
                pin_byte,
                attach_ticket,
            )| SeededProducerSample {
                fixture_index,
                deployment_id,
                reauthorizable_after_eviction,
                pin_byte,
                attach_ticket,
            },
        )
        .boxed();

    let decl = &member.declaration;
    let admits_auth_decryption = decl
        .accepted_commit_provenance_kinds()
        .contains(&CasCommitProvenanceKind::AuthorizedCiphertextDecryption);
    let admits_ticket = decl.admits_public_single_use_input();
    let admits_pin = decl
        .accepted_pin_forms()
        .contains(&CasPinFormDescriptor::LiveProjectPinned);
    let admits_unpin = decl
        .accepted_pin_forms()
        .contains(&CasPinFormDescriptor::LiveProjectUnpin);
    let commit_decl = decl.operation_declaration(CasOperationKind::CommitArtifact);
    let prefer_resumable = commit_decl
        .admitted_finality_modes()
        .contains(&CasAdmittedFinalityMode::Resumable);

    let check_sample = |sample: &SeededProducerSample| -> InternalProducerUnitReturn {
        let fixture = &accepted_fixtures[sample.fixture_index];
        let root_form = CasRootFormDescriptor::CtMerkle512PlaintextPublic {
            codec_kind: fixture.codec_kind,
        };
        let provenance = if admits_auth_decryption
            && decl
                .accepted_deployment_id_forms()
                .contains(&sample.deployment_id.form_descriptor())
        {
            CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                deployment_id: sample.deployment_id.clone(),
                reauthorizable_after_eviction: sample.reauthorizable_after_eviction,
            }
        } else {
            default_commit_provenance(decl)
        };
        let ticket_sample = if admits_ticket && sample.attach_ticket {
            CasContractTicketSample::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                payload_bytes: vec![sample.pin_byte; 8],
            }
        } else {
            CasContractTicketSample::Absent
        };
        let commit_plan = build_compliant_plan(
            decl,
            CasOperationKind::CommitArtifact,
            Some(if prefer_resumable {
                CasAdmittedFinalityMode::Resumable
            } else {
                CasAdmittedFinalityMode::Compensable
            }),
        );
        let _ = verify_single_producer_call(
            deps,
            params,
            member,
            commit_plan,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: fixture.target_root.clone(),
                tarball_outboard: fixture.tarball_outboard.clone(),
                tarball_slices: fixture.tarball_slices.clone(),
                commit_provenance: provenance,
                pin_slot: default_commit_pin_slot(decl, sample.pin_byte),
            }),
            &ticket_sample,
            next_idempotency_key(
                &key_counter,
                first_admitted_scope(decl, CasOperationKind::CommitArtifact),
                0x21,
            ),
        )?;
        if !prefer_resumable {
            let _ = verify_single_producer_call(
                deps,
                params,
                member,
                build_compliant_plan(decl, CasOperationKind::FinalizeCommit, None),
                CasOperationInput::FinalizeCommit(CasFinalizeCommitInput {
                    target_root: fixture.target_root.clone(),
                }),
                &CasContractTicketSample::Absent,
                next_idempotency_key(&key_counter, IdempotencyScopeKind::SagaFinalizer, 0x22),
            )?;
        }
        let serve_out = verify_single_producer_call(
            deps,
            params,
            member,
            build_compliant_plan(decl, CasOperationKind::ServeHit, None),
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: fixture.target_root.clone(),
            }),
            &CasContractTicketSample::Absent,
            next_idempotency_key(&key_counter, IdempotencyScopeKind::StageExecution, 0x23),
        )?;
        verify_served_hit(&serve_out, fixture, root_form)?;
        if admits_pin {
            let pin_id = CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
                bytes: [sample.pin_byte;
                    protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
            })
            .expect("non-zero pin id");
            let pin_out = verify_single_producer_call(
                deps,
                params,
                member,
                build_compliant_plan(decl, CasOperationKind::PinProject, None),
                CasOperationInput::PinProject(CasPinProjectInput {
                    target_root: fixture.target_root.clone(),
                    pin_slot: CasProjectPinSlot {
                        pin_form: CasPinFormDescriptor::LiveProjectPinned,
                        project_pin_id: Some(pin_id),
                    },
                }),
                &CasContractTicketSample::Absent,
                next_idempotency_key(
                    &key_counter,
                    first_admitted_scope(decl, CasOperationKind::PinProject),
                    0x24,
                ),
            )?;
            verify_pin_membership(&pin_out, pin_id, true)?;
            if admits_unpin {
                let unpin_out = verify_single_producer_call(
                    deps,
                    params,
                    member,
                    build_compliant_plan(decl, CasOperationKind::UnpinProject, None),
                    CasOperationInput::UnpinProject(CasUnpinProjectInput {
                        target_root: fixture.target_root.clone(),
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::LiveProjectUnpin,
                            project_pin_id: Some(pin_id),
                        },
                    }),
                    &CasContractTicketSample::Absent,
                    next_idempotency_key(
                        &key_counter,
                        first_admitted_scope(decl, CasOperationKind::UnpinProject),
                        0x25,
                    ),
                )?;
                verify_pin_membership(&unpin_out, pin_id, false)?;
            }
        }
        Ok(())
    };

    let config = Config {
        cases: params.seeded_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    match runner.run(&strategy, |sample| {
        check_sample(&sample).map_err(|err| TestCaseError::fail(err.to_string()))
    }) {
        Ok(()) => {
            increment_cases(&mut cases_verified, u64::from(params.seeded_cases))?;
            Ok(CasProducerContractSuccessReturn { cases_verified })
        }
        Err(TestError::Fail(reason, shrunk)) => {
            check_sample(&shrunk)?;
            Err(CasProducerContractError::ProptestRunner {
                reason: reason.to_string(),
            })
        }
        Err(TestError::Abort(reason)) => Err(CasProducerContractError::ProptestRunner {
            reason: reason.to_string(),
        }),
    }
}

const _: CasProducerContractFn = run_cas_producer_contract;
