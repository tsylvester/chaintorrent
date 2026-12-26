//! Unit tests for completed lapsed in-flight reconciliation across custody-slot, monotonic-retention, and operation variants of [`super::reconcile_seed_host`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    IdempotencyStoreCallPayloadOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_call_payload,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, ServiceDeduplicationForm, ServiceDeduplicationIdentityOverrides,
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, SingleUseCustodyValue,
    build_input_fingerprint_record, build_service_deduplication_identity,
    build_single_use_custody_slot,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStorePayloadOverrides,
    build_acquire_stage_lease_request, build_idempotency_store_payload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, build_advance_substitute_clock_params,
    build_advance_substitute_clock_payload, build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdViewOverrides, SingleUseDeploymentIdConstructorParamsOverrides,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, build_deployment_id, build_deployment_id_view,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{
    SeedHostCustodyState, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostHoldingRecordOverrides, SeedHostIdentifier, SeedHostInputFormOverrides,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputOverrides, SeedHostOutputPayload,
    SeedHostPlanParamsOverrides, build_seed_host_deduplication_params,
    build_seed_host_holding_record, build_seed_host_input, build_seed_host_input_form,
    build_seed_host_output, build_seed_host_plan_params,
};

use super::interface::{
    SeedHostReconcileResolutionKind, SeedHostReconcileSuccessReturn,
    SeedHostReconciledInFlightRecord,
};
use super::mock::{
    SeedHostReconcileDepsOverrides, SeedHostReconcileParamsOverrides,
    SeedHostReconcilePayloadOverrides, build_seed_host_reconcile_deps,
    build_seed_host_reconcile_params, build_seed_host_reconcile_payload,
    build_seed_host_reconcile_registered_member,
};
use super::reconcile_seed_host;
use super::test_harness::{ScriptedSeedHostPort, TestResult, poll_ready};

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-IN-FLIGHT-COMPLETED-SUCCESS@v3
/// Contract: reconcile_seed_host reclaims lapsed in-flight leases across DeploymentAllocation custody, PresenceConfirmationNonce custody, monotonic Obligated retention, FinalizeCustody with bound deployment_id/locators, and untargeted EvictVoluntary, verifies post-invoke output conformance, and returns ReconciledInFlight carrying strictly advanced fencing tokens and deterministic deduplication identity.
/// Arrange: four lapsed-lease scenarios seeded in real IdempotencyStorePortSubstitute paired with conformant ScriptedSeedHostPort outputs.
/// Act: invoke reconcile_seed_host on each scenario.
/// Assert: every scenario equals Ok(ReconciledInFlight(expected_record)) with previous_lapsed_token == 1, reclaimed_fencing_token == 2, lease_expires_at_unix_millis > lease_granted_at_unix_millis, exact derived deduplication_identity, matching recorded_fingerprint, and receipt-verified SeedHostOutput.
#[test]
fn reconcile_completes_lapsed_in_flight_leases_across_custody_and_operation_variants() -> TestResult
{
    // Arrange
    let dep_alloc =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x51_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let dep_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        )),
        value: Some(SingleUseCustodyValue::DeploymentAllocation(dep_alloc)),
    });
    let dep_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let pinned_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        deployment_id: Some(Some(dep_id.clone())),
        holding_kind: Some(SeedHostHoldingKind::Obligated),
        custody_state: Some(SeedHostCustodyState::Provisional),
        audit_status: Some(None),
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
    let pinned_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::CustodyPinned {
            holding: pinned_holding,
            commit_receipt: None,
        }),
        ..Default::default()
    });
    let pin_params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let pin_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        seed_host_input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            deployment_id_form: Some(None),
            locator_form: Some(Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            })),
            single_use_ticket_form: Some(Some(dep_ticket_form)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let merkle_dedup =
        build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
            form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            }),
            ..Default::default()
        });

    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32_usize,
    };
    let nonce_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_form),
            material: Some(SingleUseMaterial::Public(vec![0x7E_u8; 32])),
        });
    let nonce_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(nonce_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(nonce_wrapper)),
    });
    let nonce_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        custody_state: Some(SeedHostCustodyState::Provisional),
        audit_status: Some(None),
        ..Default::default()
    });
    let nonce_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::CustodyPinned {
            holding: nonce_holding,
            commit_receipt: None,
        }),
        ..Default::default()
    });
    let nonce_params = build_seed_host_reconcile_params(Default::default());
    let nonce_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        seed_host_input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            single_use_ticket_form: Some(Some(nonce_form)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let host_dedup = build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
        form: Some(ServiceDeduplicationForm::HostScopedLabel),
        ..Default::default()
    });

    let finalized_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        deployment_id: Some(Some(dep_id)),
        custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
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
    let finalized_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::CustodyFinalized {
            holding: finalized_holding,
        }),
        ..Default::default()
    });
    let fin_params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
            object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
            holding_kind: Some(None),
            requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let fin_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        seed_host_input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            target_root_form: Some(Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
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

    let evicted_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        ..Default::default()
    });
    let evict_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::VoluntaryEvicted {
            evicted_voluntary_roots: vec![evicted_root],
            reclaimed_bytes: 8_192_u64,
            commit_receipt: None,
        }),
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

    let token_1 = FencingToken::initial();
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let scenarios = [
        (
            "pin_custody_deployment_allocation",
            pin_params,
            pin_payload,
            Some(merkle_dedup),
            vec![dep_slot],
            pinned_output,
        ),
        (
            "pin_custody_presence_nonce",
            nonce_params,
            nonce_payload,
            Some(host_dedup),
            vec![nonce_slot],
            nonce_output,
        ),
        (
            "finalize_custody_bound_metadata",
            fin_params,
            fin_payload,
            None,
            Vec::new(),
            finalized_output,
        ),
        (
            "untargeted_evict_voluntary",
            evict_params,
            evict_payload,
            None,
            Vec::new(),
            evict_output,
        ),
    ];

    for (case_name, case_params, case_payload, dedup, custody_slots, expected_output) in scenarios {
        let seed_port =
            ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, vec![Ok(expected_output.clone())]);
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
        let fp_record = build_input_fingerprint_record(Default::default());
        let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
            stage_key: Some(case_payload.stage_key),
            input_fingerprint: Some(fp_record.clone()),
            single_use_custody_inputs: Some(custody_slots),
            deduplication_identity: Some(dedup),
            expected_outcome_form: Some(case_params.expected_outcome_form.clone()),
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
        let clock_advanced = substitute.advance_virtual_clock(
            build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                delta_millis: Some(delta),
            }),
            build_advance_substitute_clock_payload(Default::default()),
        )?;

        // Act
        let success = poll_ready(reconcile_seed_host(
            &deps,
            case_params.clone(),
            case_payload,
        ))?;

        // Assert
        let expected_expires = case_params
            .store_plan_params
            .timing_policy()
            .lease_expires_at_unix_millis(clock_advanced.current_unix_millis)?;
        let expected_accepted_form = case_payload
            .seed_host_input_form
            .compute_output_form(&case_params.seed_host_plan_params)?;
        let expected_dedup =
            build_seed_host_input(Default::default()).derive_deduplication_identity(
                build_seed_host_deduplication_params(&case_payload.stage_key, Default::default()),
            )?;
        let rec = success
            .reconciled_in_flight()
            .ok_or("expected ReconciledInFlight record")?;
        assert_eq!(
            success.resolution_kind(),
            SeedHostReconcileResolutionKind::ReconciledInFlight,
            "{case_name}"
        );
        assert_eq!(rec.previous_lapsed_token, token_1, "{case_name}");
        assert_eq!(rec.reclaimed_fencing_token, token_2, "{case_name}");
        assert!(
            rec.lease_expires_at_unix_millis > rec.lease_granted_at_unix_millis,
            "{case_name}"
        );
        assert_eq!(
            success,
            SeedHostReconcileSuccessReturn::ReconciledInFlight(Box::new(
                SeedHostReconciledInFlightRecord {
                    stage_key: case_payload.stage_key,
                    member_id: case_params.seed_host_identifier,
                    store_identifier: case_params.store_identifier,
                    reclaimed_fencing_token: token_2,
                    previous_lapsed_token: token_1,
                    lease_granted_at_unix_millis: clock_advanced.current_unix_millis,
                    lease_expires_at_unix_millis: expected_expires,
                    deduplication_identity: expected_dedup,
                    recorded_fingerprint: fp_record.composite_fingerprint(),
                    accepted_output_form: expected_accepted_form,
                    seed_host_output: expected_output,
                }
            )),
            "{case_name}"
        );
    }
    Ok(())
} // reconcile_completes_lapsed_in_flight_leases_across_custody_and_operation_variants
