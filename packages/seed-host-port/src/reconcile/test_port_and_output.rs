//! Unit tests for seed-host port error propagation and post-invoke output conformance violation branches of [`super::reconcile_seed_host`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    IdempotencyStoreCallPayloadOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_call_payload,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStorePayloadOverrides,
    build_acquire_stage_lease_request, build_idempotency_store_payload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, build_advance_substitute_clock_params,
    build_advance_substitute_clock_payload, build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, arb_malformed_merkle_root_product,
    build_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{
    SeedHostAuthorityScopeOverrides, SeedHostCustodyState, SeedHostDeclarationOverrides,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostHoldingRecordOverrides, SeedHostIdentifier,
    SeedHostInputFormOverrides, SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputOverrides,
    SeedHostOutputPayload, SeedHostOutputSlot, SeedHostPlanParamsOverrides,
    build_seed_host_authority_scope, build_seed_host_declaration,
    build_seed_host_deduplication_params, build_seed_host_holding_record, build_seed_host_input,
    build_seed_host_input_form, build_seed_host_output, build_seed_host_plan_params,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides, SeedHostBoundaryError,
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorParamsOverrides,
    SeedHostInfallibleCause, SeedHostPreEffectDisposition, build_sample_seed_host_member_error,
    build_seed_host_error_params,
};
use crate::port::{SeedHostLeaseContextOverrides, build_seed_host_lease_context};

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileFailureDisposition, SeedHostReconcileOutputViolation,
    SeedHostReconcileOutputViolationKind,
};
use super::mock::{
    SeedHostReconcileDepsOverrides, SeedHostReconcileParamsOverrides,
    SeedHostReconcilePayloadOverrides, SeedHostReconcileRegisteredMemberOverrides,
    build_seed_host_reconcile_deps, build_seed_host_reconcile_params,
    build_seed_host_reconcile_payload, build_seed_host_reconcile_registered_member,
};
use super::reconcile_seed_host;
use super::test_harness::{ScriptedSeedHostPort, TestResult, deterministic_sample, poll_ready};

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-SEED-HOST-PORT-ERROR-PROPAGATED@v3
/// Contract: reconcile_seed_host invokes ISeedHostPort::invoke with Some(SeedHostLeaseContext) and ResumeByKey after reclaiming a lapsed lease and propagates SeedHostError unchanged alongside lease_context, preserving opaque member sources and any unconsumed SeedHostSingleUseTicket.
/// Arrange: a real lapsed in-flight lease in IdempotencyStorePortSubstitute and a ScriptedSeedHostPort returning a PreEffectFailure SeedHostError wrapping SampleSeedHostMemberError and an unconsumed DeploymentAllocation SeedHostSingleUseTicket.
/// Act: invoke reconcile_seed_host, compare whole outer SeedHostReconcileError, downcast SampleSeedHostMemberError, and extract the unconsumed ticket by value.
/// Assert: ISeedHostPort::invoke received ResumeByKey with reclaimed fencing token 2 and derived deduplication identity; error equals whole expected SeedHostPort error, carries RetryableInFlightOrTransient disposition, downcasts to SampleSeedHostMemberError, and recovers the exact constant-time-equal unconsumed ticket.
#[test]
fn reconcile_propagates_seed_host_port_error_with_lease_context_and_ticket_recovery() -> TestResult
{
    // Arrange
    let params = build_seed_host_reconcile_params(Default::default());
    let payload = build_seed_host_reconcile_payload(Default::default());
    let ticket = build_seed_host_single_use_ticket(Default::default());
    let expected_ticket_outer = build_seed_host_single_use_ticket(Default::default());
    let expected_ticket_recovered = build_seed_host_single_use_ticket(Default::default());
    let sample_member_err =
        build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
            detail: Some(String::from("transient seed host socket reset")),
            ..Default::default()
        });
    let port_error =
        SeedHostError::new(build_seed_host_error_params(SeedHostErrorParamsOverrides {
            cause: Some(SeedHostInfallibleCause::from_member_source(
                SeedHostIdentifier::Owned,
                sample_member_err.clone(),
                SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                    unconsumed_single_use_ticket: Some(ticket),
                },
            )),
            ..Default::default()
        }));
    let expected_port_error =
        SeedHostError::new(build_seed_host_error_params(SeedHostErrorParamsOverrides {
            cause: Some(SeedHostInfallibleCause::from_member_source(
                SeedHostIdentifier::Owned,
                sample_member_err.clone(),
                SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                    unconsumed_single_use_ticket: Some(expected_ticket_outer),
                },
            )),
            ..Default::default()
        }));
    let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, vec![Err(port_error)]);
    let substitute = Arc::new(build_idempotency_store_port_substitute(Default::default()));
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        substitute.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(seed_port.clone(), Default::default()),
        )])),
    });
    let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(payload.stage_key),
        expected_outcome_form: Some(params.expected_outcome_form.clone()),
        ..Default::default()
    });
    let _ = poll_ready(call_idempotency_store(
        &deps.idempotency_store,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(params.store_identifier),
            plan_params: Some(params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(payload.execution_context),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                        acquire_req,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;
    let delta = params
        .store_plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(delta),
        }),
        build_advance_substitute_clock_payload(Default::default()),
    )?;

    // Act
    let err = poll_ready(reconcile_seed_host(&deps, params, payload))
        .err()
        .ok_or("expected SeedHostPort error")?;

    // Assert
    let expected_dedup = build_seed_host_input(Default::default()).derive_deduplication_identity(
        build_seed_host_deduplication_params(&payload.stage_key, Default::default()),
    )?;
    let expected_lease_context = build_seed_host_lease_context(SeedHostLeaseContextOverrides {
        fencing_token: Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides {
                sequence: Some(2_u64),
            },
        )),
        deduplication_identity: Some(expected_dedup),
    });
    let calls = seed_port.recorded_calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].is_resume_by_key);
    assert_eq!(calls[0].idempotency_key, payload.stage_key);
    assert_eq!(calls[0].lease_context, Some(expected_lease_context));
    assert_eq!(
        err,
        SeedHostReconcileError::SeedHostPort {
            lease_context: expected_lease_context,
            source: Box::new(expected_port_error),
        }
    );
    assert_eq!(err.seed_host_lease_context(), Some(expected_lease_context));
    assert_eq!(
        err.failure_disposition(),
        SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient
    );
    assert_eq!(
        err.downcast_seed_host_member_source::<SampleSeedHostMemberError>(),
        Some(&sample_member_err)
    );
    let recovered = err
        .into_unconsumed_single_use_ticket()
        .ok_or("expected unconsumed ticket recovery")?;
    assert_eq!(recovered, expected_ticket_recovered);
    Ok(())
} // reconcile_propagates_seed_host_port_error_with_lease_context_and_ticket_recovery

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-POST-INVOKE-OUTPUT-CONFORMANCE-REFUSED@v3
/// Contract: reconcile_seed_host refuses non-conformant SeedHostOutput across all eight SeedHostReconcileOutputViolationKind variants under EmittedOutputViolation with UnresolvableEscalationRequired.
/// Arrange: eight lapsed-lease scenarios via IdempotencyStorePortSubstitute paired with ScriptedSeedHostPort outputs triggering OperationMismatch, MissingExpectedOutputSlot, UnexpectedPopulatedOutputSlot, OutputFormDescriptorMismatch, ProvisionalCustodyStateMismatch, EffectiveHoldingKindMismatch, EvictedRootRoleOutsideScope, and ProductReceiptDecodeFailed.
/// Act: invoke reconcile_seed_host for each violating output scenario.
/// Assert: each scenario equals the whole expected Err(EmittedOutputViolation) with exact stage_key, member_id, lease_context, expected_output_form, violation_kind, optional offending slot, and optional boundary_source, with requires_operator_escalation() == true.
#[test]
fn reconcile_refuses_all_post_invoke_output_conformance_violations() -> TestResult {
    // Arrange
    let base_params = build_seed_host_reconcile_params(Default::default());
    let base_payload = build_seed_host_reconcile_payload(Default::default());
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });

    let missing_loc_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        custody_state: Some(SeedHostCustodyState::Provisional),
        audit_status: Some(None),
        locators: Some(Vec::new()),
        ..Default::default()
    });

    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let unexpected_dep_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        custody_state: Some(SeedHostCustodyState::Provisional),
        audit_status: Some(None),
        deployment_id: Some(Some(dep_id)),
        locators: Some(vec![build_swarm_locator_product(
            SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                }),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });

    let wrong_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        ..Default::default()
    });
    let wrong_root_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        object_root: Some(wrong_root),
        custody_state: Some(SeedHostCustodyState::Provisional),
        audit_status: Some(None),
        locators: Some(vec![build_swarm_locator_product(
            SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::FieldFrame,
                }),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });

    let non_prov_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
        ..Default::default()
    });

    let voluntary_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        holding_kind: Some(SeedHostHoldingKind::Voluntary),
        custody_state: Some(SeedHostCustodyState::Provisional),
        audit_status: Some(None),
        ..Default::default()
    });

    let ct_only_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Ciphertext])),
        ..Default::default()
    });
    let ct_only_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        authority_scope: Some(ct_only_scope),
        ..Default::default()
    });
    let evict_params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::EvictVoluntary),
            object_role: Some(None),
            holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
            requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let evict_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        seed_host_input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            target_root_form: Some(None),
            deployment_id_form: Some(None),
            parameter_set_digest_form: Some(None),
            piece_geometry_form: Some(None),
            outboard_form: Some(None),
            verified_slice_form: Some(None),
            locator_form: Some(None),
            challenge_request_form: Some(None),
            single_use_ticket_form: Some(None),
        })),
        ..Default::default()
    });
    let sidecar_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        ..Default::default()
    });

    let ct_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let malformed_root = deterministic_sample(
        arb_malformed_merkle_root_product(ct_root_form),
        [0x88_u8; 32],
    )?;
    let expected_merkle_err = malformed_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: ct_root_form,
        })
        .err()
        .ok_or("expected malformed MerkleRootProduct decode_receipt failure")?;
    let comp_params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::CompensateCustody),
            object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
            holding_kind: Some(None),
            requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let comp_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        seed_host_input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            target_root_form: Some(Some(ct_root_form)),
            deployment_id_form: Some(None),
            parameter_set_digest_form: Some(None),
            piece_geometry_form: Some(None),
            outboard_form: Some(None),
            verified_slice_form: Some(None),
            locator_form: Some(None),
            challenge_request_form: Some(None),
            single_use_ticket_form: Some(None),
        })),
        ..Default::default()
    });

    let cases = [
        (
            "operation_mismatch",
            base_params.clone(),
            base_payload,
            None,
            SeedHostOutputPayload::ArchiveSnapshot {
                holdings: Vec::new(),
            },
            SeedHostReconcileOutputViolationKind::OperationMismatch,
            None,
            None,
        ),
        (
            "missing_expected_output_slot",
            base_params.clone(),
            base_payload,
            None,
            SeedHostOutputPayload::CustodyPinned {
                holding: missing_loc_holding,
                commit_receipt: None,
            },
            SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
            Some(SeedHostOutputSlot::Locator),
            None,
        ),
        (
            "unexpected_populated_output_slot",
            base_params.clone(),
            base_payload,
            None,
            SeedHostOutputPayload::CustodyPinned {
                holding: unexpected_dep_holding,
                commit_receipt: None,
            },
            SeedHostReconcileOutputViolationKind::UnexpectedPopulatedOutputSlot,
            Some(SeedHostOutputSlot::DeploymentId),
            None,
        ),
        (
            "output_form_descriptor_mismatch",
            base_params.clone(),
            base_payload,
            None,
            SeedHostOutputPayload::CustodyPinned {
                holding: wrong_root_holding,
                commit_receipt: None,
            },
            SeedHostReconcileOutputViolationKind::OutputFormDescriptorMismatch,
            Some(SeedHostOutputSlot::Root),
            None,
        ),
        (
            "provisional_custody_state_mismatch",
            base_params.clone(),
            base_payload,
            None,
            SeedHostOutputPayload::CustodyPinned {
                holding: non_prov_holding,
                commit_receipt: None,
            },
            SeedHostReconcileOutputViolationKind::ProvisionalCustodyStateMismatch,
            None,
            None,
        ),
        (
            "effective_holding_kind_mismatch",
            base_params,
            base_payload,
            None,
            SeedHostOutputPayload::CustodyPinned {
                holding: voluntary_holding,
                commit_receipt: None,
            },
            SeedHostReconcileOutputViolationKind::EffectiveHoldingKindMismatch,
            None,
            None,
        ),
        (
            "evicted_root_role_outside_scope",
            evict_params,
            evict_payload,
            Some(ct_only_decl),
            SeedHostOutputPayload::VoluntaryEvicted {
                evicted_voluntary_roots: vec![sidecar_root],
                reclaimed_bytes: 4_096_u64,
                commit_receipt: None,
            },
            SeedHostReconcileOutputViolationKind::EvictedRootRoleOutsideScope,
            Some(SeedHostOutputSlot::Root),
            None,
        ),
        (
            "product_receipt_decode_failed",
            comp_params,
            comp_payload,
            None,
            SeedHostOutputPayload::CustodyCompensated {
                object_role: SeedHostObjectRole::Ciphertext,
                compensated_root: malformed_root,
                reclaimed_bytes: 1_024_u64,
            },
            SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
            Some(SeedHostOutputSlot::Root),
            Some(SeedHostBoundaryError::MerkleCommitment(expected_merkle_err)),
        ),
    ];

    for (
        case_name,
        case_params,
        case_payload,
        case_decl,
        output_payload,
        expected_violation_kind,
        expected_slot,
        expected_boundary_source,
    ) in cases
    {
        let output = build_seed_host_output(SeedHostOutputOverrides {
            payload: Some(output_payload),
            ..Default::default()
        });
        let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, vec![Ok(output)]);
        let substitute = Arc::new(build_idempotency_store_port_substitute(Default::default()));
        let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        IdempotencyStoreIdentifier::Redb,
                        build_idempotency_store_registered_member(
                            substitute.clone(),
                            Default::default(),
                        ),
                    )])),
                },
            )),
            seed_hosts: Some(BTreeMap::from([(
                SeedHostIdentifier::Owned,
                build_seed_host_reconcile_registered_member(
                    seed_port.clone(),
                    SeedHostReconcileRegisteredMemberOverrides {
                        declaration: case_decl,
                    },
                ),
            )])),
        });
        let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
            stage_key: Some(case_payload.stage_key),
            expected_outcome_form: Some(case_params.expected_outcome_form.clone()),
            ..Default::default()
        });
        let _ = poll_ready(call_idempotency_store(
            &deps.idempotency_store,
            build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
                identifier: Some(case_params.store_identifier),
                plan_params: Some(case_params.store_plan_params.clone()),
            }),
            build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                execution_context: Some(case_payload.execution_context),
                store_payload: Some(build_idempotency_store_payload(
                    IdempotencyStorePayloadOverrides {
                        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                            acquire_req,
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        ))?;
        let delta = case_params
            .store_plan_params
            .timing_policy()
            .lease_duration_millis()
            .saturating_add(1_000_u64);
        let _ = substitute.advance_virtual_clock(
            build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                delta_millis: Some(delta),
            }),
            build_advance_substitute_clock_payload(Default::default()),
        )?;

        // Act
        let outcome = poll_ready(reconcile_seed_host(
            &deps,
            case_params.clone(),
            case_payload,
        ));

        // Assert
        let expected_dedup =
            build_seed_host_input(Default::default()).derive_deduplication_identity(
                build_seed_host_deduplication_params(&case_payload.stage_key, Default::default()),
            )?;
        let expected_lease_context = build_seed_host_lease_context(SeedHostLeaseContextOverrides {
            fencing_token: Some(token_2),
            deduplication_identity: Some(expected_dedup),
        });
        let expected_output_form = case_payload
            .seed_host_input_form
            .compute_output_form(&case_params.seed_host_plan_params)?;
        let expected_err = SeedHostReconcileError::EmittedOutputViolation(Box::new(
            SeedHostReconcileOutputViolation {
                stage_key: case_payload.stage_key,
                member_id: case_params.seed_host_identifier,
                lease_context: expected_lease_context,
                expected_output_form,
                violation_kind: expected_violation_kind,
                slot: expected_slot,
                boundary_source: expected_boundary_source,
            },
        ));
        assert_eq!(
            outcome
                .as_ref()
                .err()
                .map(SeedHostReconcileError::failure_disposition),
            Some(SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired),
            "{case_name}"
        );
        assert_eq!(
            outcome
                .as_ref()
                .err()
                .map(SeedHostReconcileError::requires_operator_escalation),
            Some(true),
            "{case_name}"
        );
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }
    Ok(())
} // reconcile_refuses_all_post_invoke_output_conformance_violations
