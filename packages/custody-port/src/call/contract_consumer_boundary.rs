//! Stateful at-bound and just-outside-bound consumer contract checks for [`super::contract_consumer`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmUint256EntitlementView,
    arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams, EnvelopeSecretKeyProduct,
    arb_envelope_product_for_form, arb_envelope_secret_key_product_for_form,
};

use crate::declaration::{
    CustodyDerivationBranch, CustodyIdentifier, CustodyMemberDeclaration, CustodyOperationKind,
    CustodyRecordKind, CustodyStagePlanParams, DeviceRole, RecipientEnvelopeAlgebra,
    UpgradeVerificationFormConstructorParams, UpgradeVerificationFormDescriptor,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    FinalizeVerifiedUpgradeRequest, HeldEnvelopeUpgradeTarget,
    MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS, MAX_CUSTODY_OPERATION_BLOB_HEADERS,
    MAX_CUSTODY_RECOVERY_ENVELOPES, MAX_CUSTODY_UPGRADE_HELD_ENVELOPES,
    ProvisionDeviceAndEnvelopeSecretsRequest, PurgeRevokedDeviceCustodyRequest,
    RecoveredEntitlementEnvelope,
};

use super::contract_consumer::execute_consumer_case;
use super::contract_consumer_cases::{make_presence_nonce, single_use_only_unconsumed};
use super::contract_lifecycle::{
    ActiveRoleCustodyState, DistinctStageKeyGenerator, LifecycleStep, PendingStepContext,
    pick_covered_upgrade_suite,
};
use super::contract_lifecycle_builders::{
    build_stateful_persist_envelope_input, build_stateful_step_input,
};
use super::contract_lifecycle_upgrade::{
    build_stateful_finalize_upgrade_input, build_stateful_purge_input,
    build_stateful_recover_root_input, build_stateful_verify_upgrade_input,
};
use super::contract_samples::{
    build_valid_fresh_input, make_distinct_header, new_seeded_runner, pick_handshake_and_scheme,
    sample_value,
};
use super::contract_traits::{
    checked_increment_u32, empty_unconsumed, extract_envelope_digest, plan_params_for_declaration,
};
use super::interface::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractError,
    CustodyConsumerSampleCase,
};

/// Shared read-only context passed into stateful boundary threshold execution.
#[derive(Clone, Copy)]
pub(super) struct BoundaryCheckContext<'a> {
    pub(super) call_deps: &'a CustodyCallDeps,
    pub(super) declaration: &'a CustodyMemberDeclaration,
    pub(super) identifier: CustodyIdentifier,
    pub(super) seed: u64,
}

struct BoundaryRunner<'a> {
    ctx: BoundaryCheckContext<'a>,
    key_gen: &'a mut DistinctStageKeyGenerator,
    idx: u32,
    count: u32,
}

impl<'a> BoundaryRunner<'a> {
    async fn run_accept(
        &mut self,
        plan_params: CustodyStagePlanParams,
        input: CustodyFamilyInput,
    ) -> Result<Option<CustodyFamilyOutput>, CustodyConsumerContractError> {
        self.run_case(
            plan_params,
            CustodyConsumerCaseExpectation::AcceptValid,
            input,
            empty_unconsumed(),
        )
        .await
    }

    async fn run_refusal(
        &mut self,
        plan_params: CustodyStagePlanParams,
        input: CustodyFamilyInput,
        expected_unconsumed_inputs: CustodyUnconsumedInputs,
    ) -> Result<(), CustodyConsumerContractError> {
        let _ = self
            .run_case(
                plan_params,
                CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                input,
                expected_unconsumed_inputs,
            )
            .await?;
        Ok(())
    }

    async fn run_case(
        &mut self,
        plan_params: CustodyStagePlanParams,
        expectation: CustodyConsumerCaseExpectation,
        input: CustodyFamilyInput,
        expected_unconsumed_inputs: CustodyUnconsumedInputs,
    ) -> Result<Option<CustodyFamilyOutput>, CustodyConsumerContractError> {
        let case_index = self.idx;
        self.idx = case_index.saturating_add(1_u32);
        let case = CustodyConsumerSampleCase {
            case_index,
            check: CustodyConsumerContractCheck::BoundaryThresholdEnforced,
            expectation,
            params: CustodyCallParams {
                identifier: self.ctx.identifier,
                plan_params,
            },
            payload: CustodyCallPayload {
                idempotency_key: self.key_gen.next_key(IdempotencyScopeKind::StageExecution),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(input)),
            },
            expected_unconsumed_inputs,
        };
        let output = execute_consumer_case(self.ctx.call_deps, case).await?;
        checked_increment_u32(&mut self.count);
        Ok(output)
    }
}

fn distinct_evm_entitlement_id(ordinal: usize) -> Option<EntitlementId> {
    let mut bytes = [0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES];
    let ord = u64::try_from(ordinal)
        .unwrap_or(1_u64)
        .saturating_add(1_u64);
    let tail = ord.to_be_bytes();
    let offset = EVM_UINT256_ENTITLEMENT_ID_BYTES.saturating_sub(tail.len());
    for (slot, b) in bytes[offset..].iter_mut().zip(tail) {
        *slot = b;
    }
    EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes }),
    })
    .ok()
}

/// Executes stateful boundary threshold checks threading live provisioned custody into every at-bound `AcceptValid` check and assigning distinct `StageIdempotencyKey`s across all checks.
pub(super) async fn run_boundary_threshold_checks(
    ctx: BoundaryCheckContext<'_>,
    runner: &mut TestRunner,
    key_gen: &mut DistinctStageKeyGenerator,
) -> Result<u32, CustodyConsumerContractError> {
    let decl = ctx.declaration;
    let Some(&role) = decl.supported_device_roles().first() else {
        return Ok(0_u32);
    };
    let mut br = BoundaryRunner {
        ctx,
        key_gen,
        idx: 0_u32,
        count: 0_u32,
    };
    let mut state = ActiveRoleCustodyState::default();

    // 0. Provision live Root authority when the boundary target role is Root so downstream at-bound checks inherit live Root commitments and headers.
    if role == DeviceRole::Root
        && decl
            .supported_operations()
            .contains(&CustodyOperationKind::ProvisionRootAuthority)
        && let Some(plan) = plan_params_for_declaration(
            decl,
            CustodyOperationKind::ProvisionRootAuthority,
            DeviceRole::Root,
        )
        && let Some((input, pending)) = build_stateful_step_input(
            decl,
            plan,
            LifecycleStep::ProvisionRootAuthority,
            &state,
            0,
            runner,
        )
        && let Some(output) = br.run_accept(plan, input).await?
    {
        state.record_output(&output, pending);
    }

    // 1. At-bound valid ProvisionDeviceAndEnvelopeSecrets (max distinct supported algebras up to 5) + duplicate algebra refusal.
    if decl
        .supported_operations()
        .contains(&CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets)
        && let Some(plan) = plan_params_for_declaration(
            decl,
            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
            role,
        )
        && let Some((hform, _)) = pick_handshake_and_scheme(decl, 0, true)
    {
        let algebras: Vec<RecipientEnvelopeAlgebra> = decl
            .supported_recipient_envelope_algebras()
            .iter()
            .copied()
            .collect();
        let principal_opt = state.principal_id.clone().or_else(|| {
            let pform = decl.supported_principal_id_forms().first().copied()?;
            sample_value(&arb_principal_id_for_form(pform), runner)
        });
        let primary_key_opt = algebras.first().and_then(|&primary_alg| {
            sample_value(
                &arb_envelope_secret_key_product_for_form(primary_alg.secret_key_form()),
                runner,
            )
        });
        if let (Some(principal_id), Some(primary_key)) = (principal_opt, primary_key_opt) {
            let mut extras: [Option<EnvelopeSecretKeyProduct>;
                MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS] = [None, None, None, None];
            for (slot, &alg) in extras.iter_mut().zip(algebras.iter().skip(1)) {
                *slot = sample_value(
                    &arb_envelope_secret_key_product_for_form(alg.secret_key_form()),
                    runner,
                );
            }
            if let Some(output) = br
                .run_accept(
                    plan,
                    CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                        ProvisionDeviceAndEnvelopeSecretsRequest {
                            principal_id: principal_id.clone(),
                            handshake_commitment_form: hform,
                            device_signing_secret: None,
                            primary_envelope_secret: primary_key.clone(),
                            additional_envelope_secrets: extras,
                        },
                    )),
                )
                .await?
            {
                state.record_output(&output, PendingStepContext::default());
            }

            let dup_extras = [Some(primary_key.clone()), None, None, None];
            let expected = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                    device_signing_secret: None,
                    primary_envelope_secret: primary_key.clone(),
                    additional_envelope_secrets: [Some(primary_key.clone()), None, None, None],
                },
            });
            br.run_refusal(
                plan,
                CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                    ProvisionDeviceAndEnvelopeSecretsRequest {
                        principal_id,
                        handshake_commitment_form: hform,
                        device_signing_secret: None,
                        primary_envelope_secret: primary_key,
                        additional_envelope_secrets: dup_extras,
                    },
                )),
                expected,
            )
            .await?;
        }
    }

    // 2. Persist one live entitlement envelope so 256-envelope VerifyAndStageInPlaceUpgrade verifies a live held record.
    if decl
        .supported_operations()
        .contains(&CustodyOperationKind::PersistEntitlementEnvelope)
        && let Some(plan) = plan_params_for_declaration(
            decl,
            CustodyOperationKind::PersistEntitlementEnvelope,
            role,
        )
        && let Some((input, pending)) =
            build_stateful_persist_envelope_input(decl, &state, 0, runner)
        && let Some(output) = br.run_accept(plan, input).await?
    {
        state.record_output(&output, pending);
    }

    // 3. Stateful at-bound (256-envelope) and oversized (257-envelope) VerifyAndStageInPlaceUpgrade + staged FinalizeVerifiedUpgrade.
    if decl
        .supported_operations()
        .contains(&CustodyOperationKind::VerifyAndStageInPlaceUpgrade)
        && let Some(plan) = plan_params_for_declaration(
            decl,
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            role,
        )
        && let Some((CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(mut at_req), pending)) =
            build_stateful_verify_upgrade_input(decl, plan, &state, 0, runner)
    {
        let template_opt = at_req.held_envelopes_to_verify.first().cloned().or_else(|| {
            let active_algs: BTreeSet<RecipientEnvelopeAlgebra> = at_req
                .expected_envelope_public_keys
                .keys()
                .copied()
                .collect();
            let suite = pick_covered_upgrade_suite(decl, &active_algs, 0)?;
            let env_form = EnvelopeProductFormDescriptor::from_credential_form(suite);
            let envelope = sample_value(&arb_envelope_product_for_form(env_form), runner)?;
            let view = envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: env_form,
                })
                .ok()?;
            let parameter_set_digest = extract_envelope_digest(&view)?;
            let entitlement_id = distinct_evm_entitlement_id(0)?;
            let interval_index = sample_value(
                &protocol_products::deployment_identity::arb_interval_index_for_form(
                    protocol_products::deployment_identity::IntervalIndexFormDescriptor::UnconstrainedU64,
                ),
                runner,
            )?;
            Some(HeldEnvelopeUpgradeTarget {
                entitlement_id,
                interval_index,
                credential_form: suite,
                parameter_set_digest,
                envelope,
            })
        });
        if let Some(tpl) = template_opt
            && let Ok(form) = UpgradeVerificationFormDescriptor::try_new(
                UpgradeVerificationFormConstructorParams {
                    source_blob_version: at_req.upgrade_form.source_blob_version(),
                    target_blob_version: at_req.upgrade_form.target_blob_version(),
                    device_role: at_req.upgrade_form.device_role(),
                    wrapping_key_protection: at_req.upgrade_form.wrapping_key_protection(),
                    kdf_profile: at_req.upgrade_form.kdf_profile(),
                    principal_id_form: at_req.upgrade_form.principal_id_form(),
                    handshake_commitment_form: at_req.upgrade_form.handshake_commitment_form(),
                    signing_scheme: at_req.upgrade_form.signing_scheme(),
                    pq_anchor_commitment_form: at_req.upgrade_form.pq_anchor_commitment_form(),
                    envelope_algebras: at_req
                        .expected_envelope_public_keys
                        .keys()
                        .map(|a| a.into_envelope_algebra())
                        .collect(),
                    held_envelope_suites: BTreeSet::from([tpl.credential_form]),
                },
            )
        {
            at_req.upgrade_form = form;
            let mut at_bound = Vec::with_capacity(MAX_CUSTODY_UPGRADE_HELD_ENVELOPES);
            for _ in 0..MAX_CUSTODY_UPGRADE_HELD_ENVELOPES {
                at_bound.push(tpl.clone());
            }
            let nonce_live = make_presence_nonce(0x63);
            let nonce_twin = make_presence_nonce(0x63);
            let over_req = Box::new(crate::port::VerifyAndStageInPlaceUpgradeRequest {
                upgrade_form: at_req.upgrade_form.clone(),
                expected_principal: at_req.expected_principal.clone(),
                expected_handshake_commitment: at_req.expected_handshake_commitment.clone(),
                expected_pq_anchor_commitment: at_req.expected_pq_anchor_commitment.clone(),
                expected_envelope_public_keys: at_req.expected_envelope_public_keys.clone(),
                retained_blob_headers: at_req.retained_blob_headers.clone(),
                held_envelopes_to_verify: {
                    let target_len = MAX_CUSTODY_UPGRADE_HELD_ENVELOPES.saturating_add(1);
                    let mut v = Vec::with_capacity(target_len);
                    for _ in 0..target_len {
                        v.push(tpl.clone());
                    }
                    v
                },
                presence_confirmation_nonce: nonce_live,
            });
            at_req.held_envelopes_to_verify = at_bound;

            if let Some(output) = br
                .run_accept(
                    plan,
                    CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(at_req),
                )
                .await?
            {
                state.record_output(&output, pending);
            }
            br.run_refusal(
                plan,
                CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(over_req),
                single_use_only_unconsumed(nonce_twin),
            )
            .await?;
        }
    }

    if decl
        .supported_operations()
        .contains(&CustodyOperationKind::FinalizeVerifiedUpgrade)
        && let Some(plan) =
            plan_params_for_declaration(decl, CustodyOperationKind::FinalizeVerifiedUpgrade, role)
    {
        if let Some(input) = build_stateful_finalize_upgrade_input(decl, plan, &state, 0, runner)
            && let Some(output) = br.run_accept(plan, input).await?
        {
            state.record_output(&output, PendingStepContext::default());
        }
        let principal_opt = state.principal_id.clone().or_else(|| {
            let pform = decl.supported_principal_id_forms().first().copied()?;
            sample_value(&arb_principal_id_for_form(pform), runner)
        });
        if let Some(principal_id) = principal_opt {
            let nonce_live = make_presence_nonce(0x64);
            let nonce_twin = make_presence_nonce(0x64);
            br.run_refusal(
                plan,
                CustodyFamilyInput::FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeRequest {
                    source_blob_version: plan.expected_blob_version(),
                    target_blob_version: plan.expected_blob_version(),
                    principal_id,
                    staged_blob_headers: BTreeSet::new(),
                    superseded_blob_headers: BTreeSet::new(),
                    presence_confirmation_nonce: nonce_live,
                }),
                single_use_only_unconsumed(nonce_twin),
            )
            .await?;
        }
    }

    // 4. Empty refusal, oversized (> 256) refusal, and active PurgeRevokedDeviceCustody (also pre-purging Root for Group 5).
    if decl
        .supported_operations()
        .contains(&CustodyOperationKind::PurgeRevokedDeviceCustody)
        && let Some(plan) =
            plan_params_for_declaration(decl, CustodyOperationKind::PurgeRevokedDeviceCustody, role)
    {
        let principal_opt = state.principal_id.clone().or_else(|| {
            let pform = decl.supported_principal_id_forms().first().copied()?;
            sample_value(&arb_principal_id_for_form(pform), runner)
        });
        if let Some(principal_id) = principal_opt {
            let pform = principal_id.form_descriptor();
            let nonce_live = make_presence_nonce(0x61);
            let nonce_twin = make_presence_nonce(0x61);
            br.run_refusal(
                plan,
                CustodyFamilyInput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyRequest {
                    principal_id: principal_id.clone(),
                    target_blob_headers: BTreeSet::new(),
                    entitlement_scope_filter: None,
                    presence_confirmation_nonce: nonce_live,
                }),
                single_use_only_unconsumed(nonce_twin),
            )
            .await?;

            let mut oversized_headers = BTreeSet::new();
            for n in 1_usize..=MAX_CUSTODY_OPERATION_BLOB_HEADERS.saturating_add(1) {
                if let Some(hdr) = make_distinct_header(
                    decl,
                    plan,
                    CustodyRecordKind::DeviceMlDsa87SignerKey,
                    CustodyDerivationBranch::EnvelopeSecrets,
                    pform,
                    u64::try_from(n).unwrap_or(1_u64),
                ) {
                    oversized_headers.insert(hdr);
                }
            }
            if oversized_headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS {
                let nonce_over_live = make_presence_nonce(0x62);
                let nonce_over_twin = make_presence_nonce(0x62);
                br.run_refusal(
                    plan,
                    CustodyFamilyInput::PurgeRevokedDeviceCustody(
                        PurgeRevokedDeviceCustodyRequest {
                            principal_id,
                            target_blob_headers: oversized_headers,
                            entitlement_scope_filter: None,
                            presence_confirmation_nonce: nonce_over_live,
                        },
                    ),
                    single_use_only_unconsumed(nonce_over_twin),
                )
                .await?;
            }
        }

        if let Some(purge_in) = build_stateful_purge_input(decl, plan, &state, 0, runner)
            && let Some(output) = br.run_accept(plan, purge_in).await?
        {
            state.record_output(&output, PendingStepContext::default());
        }
    }

    // 5. Pre-purged at-bound (256-envelope) and oversized (257-envelope) RecoverRootFromHolderSeed + post-recovery cleanup purge.
    if decl.supported_device_roles().contains(&DeviceRole::Root)
        && decl
            .supported_operations()
            .contains(&CustodyOperationKind::RecoverRootFromHolderSeed)
        && let Some(plan) = plan_params_for_declaration(
            decl,
            CustodyOperationKind::RecoverRootFromHolderSeed,
            DeviceRole::Root,
        )
    {
        if let Some((CustodyFamilyInput::RecoverRootFromHolderSeed(mut at_req), pending)) =
            build_stateful_recover_root_input(decl, &state, 1, runner)
            && let Some(at_tpl) = at_req.chain_recovered_envelopes.first().cloned()
        {
            let mut at_bound = Vec::with_capacity(MAX_CUSTODY_RECOVERY_ENVELOPES);
            for ord in 0..MAX_CUSTODY_RECOVERY_ENVELOPES {
                let ent_id = distinct_evm_entitlement_id(ord)
                    .unwrap_or_else(|| at_tpl.entitlement_id.clone());
                at_bound.push(RecoveredEntitlementEnvelope {
                    entitlement_id: ent_id,
                    interval_index: at_tpl.interval_index.clone(),
                    parameter_set_digest: at_tpl.parameter_set_digest.clone(),
                    envelope: at_tpl.envelope.clone(),
                });
            }
            at_req.chain_recovered_envelopes = at_bound;
            if let Some(output) = br
                .run_accept(plan, CustodyFamilyInput::RecoverRootFromHolderSeed(at_req))
                .await?
            {
                state.record_output(&output, pending);
            }
        }

        let mut twin_a = new_seeded_runner(ctx.seed.wrapping_add(680));
        let mut twin_b = new_seeded_runner(ctx.seed.wrapping_add(680));
        if let (Some(CustodyFamilyInput::RecoverRootFromHolderSeed(mut req)), Some(twin_in)) = (
            build_valid_fresh_input(decl, plan, 0, &mut twin_a),
            build_valid_fresh_input(decl, plan, 0, &mut twin_b),
        ) && let Some(template) = req.chain_recovered_envelopes.first().cloned()
        {
            let target_len = MAX_CUSTODY_RECOVERY_ENVELOPES.saturating_add(1);
            let mut oversized = Vec::with_capacity(target_len);
            for _ in 0..target_len {
                oversized.push(template.clone());
            }
            req.chain_recovered_envelopes = oversized;
            br.run_refusal(
                plan,
                CustodyFamilyInput::RecoverRootFromHolderSeed(req),
                twin_in.into_unconsumed_inputs(),
            )
            .await?;
        }

        if decl
            .supported_operations()
            .contains(&CustodyOperationKind::PurgeRevokedDeviceCustody)
            && state.has_active_custody()
            && let Some(purge_plan) = plan_params_for_declaration(
                decl,
                CustodyOperationKind::PurgeRevokedDeviceCustody,
                DeviceRole::Root,
            )
            && let Some(purge_in) = build_stateful_purge_input(decl, purge_plan, &state, 1, runner)
            && let Some(output) = br.run_accept(purge_plan, purge_in).await?
        {
            state.record_output(&output, PendingStepContext::default());
        }
    }

    Ok(br.count)
}
