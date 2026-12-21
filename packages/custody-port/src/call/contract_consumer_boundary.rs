//! At-bound and just-outside-bound consumer contract case builders for [`super::contract_consumer`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::arb_principal_id_for_form;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyProduct, arb_envelope_secret_key_product_for_form,
};

use crate::declaration::{
    CustodyDerivationBranch, CustodyIdentifier, CustodyMemberDeclaration, CustodyOperationKind,
    CustodyRecordKind, DeviceRole, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, HeldEnvelopeUpgradeTarget,
    MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS, MAX_CUSTODY_OPERATION_BLOB_HEADERS,
    MAX_CUSTODY_RECOVERY_ENVELOPES, MAX_CUSTODY_UPGRADE_HELD_ENVELOPES,
    ProvisionDeviceAndEnvelopeSecretsRequest, PurgeRevokedDeviceCustodyRequest,
    RecoveredEntitlementEnvelope,
};

use super::contract_consumer_cases::{make_presence_nonce, single_use_only_unconsumed};
use super::contract_samples::{
    build_valid_fresh_input, make_distinct_header, new_seeded_runner, pick_handshake_and_scheme,
    sample_value,
};
use super::contract_traits::{
    deterministic_stage_key, empty_unconsumed, plan_params_for_declaration,
};
use super::interface::{CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerSampleCase,
};

pub(super) fn build_boundary_threshold_cases(
    declaration: &CustodyMemberDeclaration,
    identifier: CustodyIdentifier,
    seed: u64,
    runner: &mut TestRunner,
) -> Vec<CustodyConsumerSampleCase> {
    let mut cases = Vec::new();
    let mut idx = 0_u32;
    let next_idx = |i: &mut u32| -> u32 {
        let cur = *i;
        *i = cur.saturating_add(1_u32);
        cur
    };

    // 1. At-bound valid ProvisionDeviceAndEnvelopeSecrets (max distinct supported algebras up to 5) + duplicate algebra refusal
    if declaration
        .supported_operations()
        .contains(&CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets)
        && let Some(&role) = declaration.supported_device_roles().first()
        && let Some(plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
            role,
        )
        && let Some(pform) = declaration.supported_principal_id_forms().first().copied()
        && let Some((hform, _)) = pick_handshake_and_scheme(declaration, 0, true)
    {
        let algebras: Vec<RecipientEnvelopeAlgebra> = declaration
            .supported_recipient_envelope_algebras()
            .iter()
            .copied()
            .collect();
        if let Some(&primary_alg) = algebras.first()
            && let Some(principal_id) = sample_value(&arb_principal_id_for_form(pform), runner)
            && let Some(primary_key) = sample_value(
                &arb_envelope_secret_key_product_for_form(primary_alg.secret_key_form()),
                runner,
            )
        {
            let mut extras: [Option<EnvelopeSecretKeyProduct>;
                MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS] = [None, None, None, None];
            for (slot, &alg) in extras.iter_mut().zip(algebras.iter().skip(1)) {
                *slot = sample_value(
                    &arb_envelope_secret_key_product_for_form(alg.secret_key_form()),
                    runner,
                );
            }
            let case_index = next_idx(&mut idx);
            cases.push(CustodyConsumerSampleCase {
                case_index,
                check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
                expectation: CustodyConsumerCaseExpectation::AcceptValid,
                params: CustodyCallParams {
                    identifier,
                    plan_params: plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(case_index).saturating_add(600),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                            ProvisionDeviceAndEnvelopeSecretsRequest {
                                principal_id: principal_id.clone(),
                                handshake_commitment_form: hform,
                                device_signing_secret: None,
                                primary_envelope_secret: primary_key.clone(),
                                additional_envelope_secrets: extras,
                            },
                        )),
                    )),
                },
                expected_unconsumed_inputs: empty_unconsumed(),
            });

            let dup_index = next_idx(&mut idx);
            let dup_extras = [Some(primary_key.clone()), None, None, None];
            let expected = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                    device_signing_secret: None,
                    primary_envelope_secret: primary_key.clone(),
                    additional_envelope_secrets: [Some(primary_key.clone()), None, None, None],
                },
            });
            cases.push(CustodyConsumerSampleCase {
                case_index: dup_index,
                check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
                expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                params: CustodyCallParams {
                    identifier,
                    plan_params: plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(dup_index).saturating_add(610),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                            ProvisionDeviceAndEnvelopeSecretsRequest {
                                principal_id,
                                handshake_commitment_form: hform,
                                device_signing_secret: None,
                                primary_envelope_secret: primary_key,
                                additional_envelope_secrets: dup_extras,
                            },
                        )),
                    )),
                },
                expected_unconsumed_inputs: expected,
            });
        }
    }

    // 2. Empty and oversized (> MAX_CUSTODY_OPERATION_BLOB_HEADERS = 256) target_blob_headers on PurgeRevokedDeviceCustody
    if declaration
        .supported_operations()
        .contains(&CustodyOperationKind::PurgeRevokedDeviceCustody)
        && let Some(&role) = declaration.supported_device_roles().first()
        && let Some(plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::PurgeRevokedDeviceCustody,
            role,
        )
        && let Some(pform) = declaration.supported_principal_id_forms().first().copied()
        && let Some(principal_id) = sample_value(&arb_principal_id_for_form(pform), runner)
    {
        let empty_idx = next_idx(&mut idx);
        let nonce_live = make_presence_nonce(0x61);
        let nonce_twin = make_presence_nonce(0x61);
        cases.push(CustodyConsumerSampleCase {
            case_index: empty_idx,
            check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
            expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
            params: CustodyCallParams {
                identifier,
                plan_params: plan,
            },
            payload: CustodyCallPayload {
                idempotency_key: deterministic_stage_key(
                    seed,
                    u64::from(empty_idx).saturating_add(650),
                    IdempotencyScopeKind::StageExecution,
                ),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::PurgeRevokedDeviceCustody(
                        PurgeRevokedDeviceCustodyRequest {
                            principal_id: principal_id.clone(),
                            target_blob_headers: BTreeSet::new(),
                            entitlement_scope_filter: None,
                            presence_confirmation_nonce: nonce_live,
                        },
                    ),
                )),
            },
            expected_unconsumed_inputs: single_use_only_unconsumed(nonce_twin),
        });

        let mut at_bound_headers = BTreeSet::new();
        for n in 1_usize..=MAX_CUSTODY_OPERATION_BLOB_HEADERS {
            if let Some(hdr) = make_distinct_header(
                declaration,
                plan,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                pform,
                u64::try_from(n).unwrap_or(1_u64),
            ) {
                at_bound_headers.insert(hdr);
            }
        }
        if at_bound_headers.len() == MAX_CUSTODY_OPERATION_BLOB_HEADERS {
            let at_idx = next_idx(&mut idx);
            cases.push(CustodyConsumerSampleCase {
                case_index: at_idx,
                check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
                expectation: CustodyConsumerCaseExpectation::AcceptValid,
                params: CustodyCallParams {
                    identifier,
                    plan_params: plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(at_idx).saturating_add(655),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::PurgeRevokedDeviceCustody(
                            PurgeRevokedDeviceCustodyRequest {
                                principal_id: principal_id.clone(),
                                target_blob_headers: at_bound_headers.clone(),
                                entitlement_scope_filter: None,
                                presence_confirmation_nonce: None,
                            },
                        ),
                    )),
                },
                expected_unconsumed_inputs: empty_unconsumed(),
            });
        }

        let mut oversized_headers = at_bound_headers;
        if let Some(hdr) = make_distinct_header(
            declaration,
            plan,
            CustodyRecordKind::DeviceMlDsa87SignerKey,
            CustodyDerivationBranch::EnvelopeSecrets,
            pform,
            u64::try_from(MAX_CUSTODY_OPERATION_BLOB_HEADERS.saturating_add(1)).unwrap_or(1_u64),
        ) {
            oversized_headers.insert(hdr);
        }
        if oversized_headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS {
            let over_idx = next_idx(&mut idx);
            let nonce_live = make_presence_nonce(0x62);
            let nonce_twin = make_presence_nonce(0x62);
            cases.push(CustodyConsumerSampleCase {
                case_index: over_idx,
                check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
                expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                params: CustodyCallParams {
                    identifier,
                    plan_params: plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(over_idx).saturating_add(660),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::PurgeRevokedDeviceCustody(
                            PurgeRevokedDeviceCustodyRequest {
                                principal_id,
                                target_blob_headers: oversized_headers,
                                entitlement_scope_filter: None,
                                presence_confirmation_nonce: nonce_live,
                            },
                        ),
                    )),
                },
                expected_unconsumed_inputs: single_use_only_unconsumed(nonce_twin),
            });
        }
    }

    // 3. At-bound (= MAX_CUSTODY_UPGRADE_HELD_ENVELOPES = 256) and oversized (> 256) held_envelopes_to_verify
    if declaration
        .supported_operations()
        .contains(&CustodyOperationKind::VerifyAndStageInPlaceUpgrade)
        && let Some(&role) = declaration.supported_device_roles().first()
        && let Some(plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            role,
        )
        && let (
            Some(CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(mut at_req)),
            Some(CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(mut over_req)),
        ) = (
            build_valid_fresh_input(declaration, plan, 0, runner),
            build_valid_fresh_input(declaration, plan, 1, runner),
        )
        && let (Some(at_tpl), Some(over_tpl)) = (
            at_req.held_envelopes_to_verify.first().cloned(),
            over_req.held_envelopes_to_verify.first().cloned(),
        )
    {
        let mut at_bound: Vec<HeldEnvelopeUpgradeTarget> =
            Vec::with_capacity(MAX_CUSTODY_UPGRADE_HELD_ENVELOPES);
        for _ in 0..MAX_CUSTODY_UPGRADE_HELD_ENVELOPES {
            at_bound.push(at_tpl.clone());
        }
        at_req.held_envelopes_to_verify = at_bound;
        let at_idx = next_idx(&mut idx);
        cases.push(CustodyConsumerSampleCase {
            case_index: at_idx,
            check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
            expectation: CustodyConsumerCaseExpectation::AcceptValid,
            params: CustodyCallParams {
                identifier,
                plan_params: plan,
            },
            payload: CustodyCallPayload {
                idempotency_key: deterministic_stage_key(
                    seed,
                    u64::from(at_idx).saturating_add(668),
                    IdempotencyScopeKind::StageExecution,
                ),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(at_req),
                )),
            },
            expected_unconsumed_inputs: empty_unconsumed(),
        });

        let target_len = MAX_CUSTODY_UPGRADE_HELD_ENVELOPES.saturating_add(1);
        let mut oversized: Vec<HeldEnvelopeUpgradeTarget> = Vec::with_capacity(target_len);
        for _ in 0..target_len {
            oversized.push(over_tpl.clone());
        }
        over_req.held_envelopes_to_verify = oversized;
        let over_idx = next_idx(&mut idx);
        cases.push(CustodyConsumerSampleCase {
            case_index: over_idx,
            check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
            expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
            params: CustodyCallParams {
                identifier,
                plan_params: plan,
            },
            payload: CustodyCallPayload {
                idempotency_key: deterministic_stage_key(
                    seed,
                    u64::from(over_idx).saturating_add(670),
                    IdempotencyScopeKind::StageExecution,
                ),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(over_req),
                )),
            },
            expected_unconsumed_inputs: empty_unconsumed(),
        });
    }

    // 4. At-bound (= MAX_CUSTODY_RECOVERY_ENVELOPES = 256) and oversized (> 256) chain_recovered_envelopes
    if declaration
        .supported_device_roles()
        .contains(&DeviceRole::Root)
        && declaration
            .supported_operations()
            .contains(&CustodyOperationKind::RecoverRootFromHolderSeed)
        && let Some(plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::RecoverRootFromHolderSeed,
            DeviceRole::Root,
        )
    {
        if let Some(CustodyFamilyInput::RecoverRootFromHolderSeed(mut at_req)) =
            build_valid_fresh_input(declaration, plan, 1, runner)
            && let Some(at_tpl) = at_req.chain_recovered_envelopes.first().cloned()
        {
            let mut at_bound: Vec<RecoveredEntitlementEnvelope> =
                Vec::with_capacity(MAX_CUSTODY_RECOVERY_ENVELOPES);
            for _ in 0..MAX_CUSTODY_RECOVERY_ENVELOPES {
                at_bound.push(at_tpl.clone());
            }
            at_req.chain_recovered_envelopes = at_bound;
            let at_idx = next_idx(&mut idx);
            cases.push(CustodyConsumerSampleCase {
                case_index: at_idx,
                check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
                expectation: CustodyConsumerCaseExpectation::AcceptValid,
                params: CustodyCallParams {
                    identifier,
                    plan_params: plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(at_idx).saturating_add(682),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::RecoverRootFromHolderSeed(at_req),
                    )),
                },
                expected_unconsumed_inputs: empty_unconsumed(),
            });
        }

        let mut twin_a = new_seeded_runner(seed.wrapping_add(680));
        let mut twin_b = new_seeded_runner(seed.wrapping_add(680));
        if let (Some(CustodyFamilyInput::RecoverRootFromHolderSeed(mut req)), Some(twin_in)) = (
            build_valid_fresh_input(declaration, plan, 0, &mut twin_a),
            build_valid_fresh_input(declaration, plan, 0, &mut twin_b),
        ) && let Some(template) = req.chain_recovered_envelopes.first().cloned()
        {
            let target_len = MAX_CUSTODY_RECOVERY_ENVELOPES.saturating_add(1);
            let mut oversized: Vec<RecoveredEntitlementEnvelope> = Vec::with_capacity(target_len);
            for _ in 0..target_len {
                oversized.push(template.clone());
            }
            req.chain_recovered_envelopes = oversized;
            let over_idx = next_idx(&mut idx);
            cases.push(CustodyConsumerSampleCase {
                case_index: over_idx,
                check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
                expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                params: CustodyCallParams {
                    identifier,
                    plan_params: plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(over_idx).saturating_add(685),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::RecoverRootFromHolderSeed(req),
                    )),
                },
                expected_unconsumed_inputs: twin_in.into_unconsumed_inputs(),
            });
        }
    }

    cases
}
