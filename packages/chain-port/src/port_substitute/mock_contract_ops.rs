//! Post-admission twelve-operation `call_chain` and idempotent replay verification helpers for [`super::run_chain_port_contract`].

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, IntentActionKind, SignedIntentReceiptParams,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::call::{
    ChainCallDeps, ChainCallInput, ChainCallParams, ChainCallPayload, ChainEndpointOrdinal,
    ChainInvocationEnvelope, call_chain,
};
use crate::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainOperation,
    CurrentSettlementReferenceInputFormsOverrides, EstimateFeeAndResourcesInputFormsOverrides,
    EvaluateAuthorizationBatchInputFormsOverrides, EvaluateAuthorizationInputFormsOverrides,
    InspectReferenceTierInputFormsOverrides, ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, RecoverArchiveEnvelopeInputFormsOverrides,
    ResourceEstimationInputForm, VerifyStateAndEventProofsInputFormsOverrides,
    build_current_settlement_reference_input_forms, build_estimate_fee_and_resources_input_forms,
    build_evaluate_authorization_batch_input_forms, build_evaluate_authorization_input_forms,
    build_inspect_reference_tier_input_forms, build_read_account_and_envelope_keys_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_deployment_and_locators_input_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms, build_recover_archive_envelope_input_forms,
    build_verify_state_and_event_proofs_input_forms,
};
use crate::ledger_views::{ArchiveEnvelopeSourceKind, ChainIdentifier};
use crate::port::{AssetLedgerQueryTarget, ResourceEstimationTarget};

use super::interface_contract::{ChainPortContractFailure, ChainPortContractPayload};
use super::mock_contract::{checked_inc, plan_for_operation, run_call_and_replay};

pub(super) struct PostAdmissionCounts {
    pub(super) ops_verified: usize,
    pub(super) replays_verified: usize,
}

struct StepRunner<'a> {
    call_deps: &'a ChainCallDeps,
    primary_ordinal: ChainEndpointOrdinal,
    decl: &'a ChainMemberDeclaration,
    obs: crate::ledger_views::ChainReadObservationContext,
    ops: usize,
    replays: usize,
}

impl<'a> StepRunner<'a> {
    async fn run(
        &mut self,
        operation: ChainOperation,
        min_tier: SettlementTierIdentifier,
        is_priced: bool,
        input_forms: ChainInputForms,
        make_input: impl Fn() -> ChainCallInput<'a>,
    ) -> Result<(), ChainPortContractFailure> {
        let _ = run_call_and_replay(
            self.call_deps,
            ChainCallParams {
                identifier: self.decl.identifier(),
                endpoint_ordinal: self.primary_ordinal,
                plan_params: plan_for_operation(self.decl, operation, min_tier, is_priced),
                input_forms,
            },
            self.obs,
            make_input,
        )
        .await?;
        self.ops = checked_inc(self.ops)?;
        self.replays = checked_inc(self.replays)?;
        Ok(())
    }
}

pub(super) async fn verify_twelve_post_admission_operations(
    call_deps: &ChainCallDeps,
    primary_ordinal: ChainEndpointOrdinal,
    decl: &ChainMemberDeclaration,
    payload: &ChainPortContractPayload,
) -> Result<PostAdmissionCounts, ChainPortContractFailure> {
    let chain = decl.identifier();
    let obs = payload.observation_context;
    let mut runner = StepRunner {
        call_deps,
        primary_ordinal,
        decl,
        obs,
        ops: 0_usize,
        replays: 0_usize,
    };

    // 1. CurrentSettlementReference
    runner
        .run(
            ChainOperation::CurrentSettlementReference,
            payload.target_tier,
            false,
            ChainInputForms::CurrentSettlementReference(
                build_current_settlement_reference_input_forms(
                    CurrentSettlementReferenceInputFormsOverrides {
                        chain_identifier: Some(chain),
                        target_settlement_tier: Some(payload.target_tier),
                        ..CurrentSettlementReferenceInputFormsOverrides::default()
                    },
                ),
            ),
            || ChainCallInput::CurrentSettlementReference {
                target_tier: payload.target_tier,
            },
        )
        .await?;

    // 2. InspectReferenceTier
    runner
        .run(
            ChainOperation::InspectReferenceTier,
            SettlementTierIdentifier::Soft,
            false,
            ChainInputForms::InspectReferenceTier(build_inspect_reference_tier_input_forms(
                InspectReferenceTierInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..InspectReferenceTierInputFormsOverrides::default()
                },
            )),
            || ChainCallInput::InspectReferenceTier {
                checkpoint: payload.active_reference,
                observed_now_unix_seconds: payload.observed_now_unix_seconds,
            },
        )
        .await?;

    // 3 & 4. EvaluateAuthorization + EvaluateAuthorizationBatch
    let attempt = &payload.attempt_context;
    let auth_scheme = attempt.asset_root().scheme_id();
    let auth_dep = attempt.deployment_id().form_descriptor();
    let auth_prin = attempt.entitlement_contract().form_descriptor();
    let auth_ent = attempt.entitlement_id().form_descriptor();
    let auth_hk = attempt.bound_handshake_key().form_descriptor();
    let auth_iv = attempt.credential_interval().form_descriptor();
    runner
        .run(
            ChainOperation::EvaluateAuthorization,
            SettlementTierIdentifier::Soft,
            false,
            ChainInputForms::EvaluateAuthorization(build_evaluate_authorization_input_forms(
                EvaluateAuthorizationInputFormsOverrides {
                    chain_identifier: Some(chain),
                    asset_root_scheme: Some(auth_scheme),
                    deployment_id_form: Some(auth_dep),
                    principal_form: Some(auth_prin),
                    entitlement_form: Some(auth_ent),
                    handshake_key_form: Some(auth_hk),
                    interval_form: Some(auth_iv),
                },
            )),
            || ChainCallInput::EvaluateAuthorization {
                reference: payload.active_reference,
                attempt_context: payload.attempt_context.clone(),
            },
        )
        .await?;
    runner
        .run(
            ChainOperation::EvaluateAuthorizationBatch,
            SettlementTierIdentifier::Soft,
            false,
            ChainInputForms::EvaluateAuthorizationBatch(
                build_evaluate_authorization_batch_input_forms(
                    EvaluateAuthorizationBatchInputFormsOverrides {
                        chain_identifier: Some(chain),
                        asset_root_scheme: Some(auth_scheme),
                        deployment_id_form: Some(auth_dep),
                        principal_form: Some(auth_prin),
                        entitlement_form: Some(auth_ent),
                        handshake_key_form: Some(auth_hk),
                        interval_form: Some(auth_iv),
                    },
                ),
            ),
            || ChainCallInput::EvaluateAuthorizationBatch {
                batch_request: payload.batch_request.clone(),
            },
        )
        .await?;
    let mut ops = runner.ops;
    let mut replays = runner.replays;

    // 5. ReadDeploymentAndLocators
    let _ = run_call_and_replay(
        call_deps,
        ChainCallParams {
            identifier: chain,
            endpoint_ordinal: primary_ordinal,
            plan_params: plan_for_operation(
                decl,
                ChainOperation::ReadDeploymentAndLocators,
                SettlementTierIdentifier::Soft,
                false,
            ),
            input_forms: ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        chain_identifier: Some(chain),
                        deployment_id_form: Some(payload.deployment_id.form_descriptor()),
                        ciphertext_locator_form: Some(
                            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: SwarmCodecKind::EvmAbi,
                            },
                        ),
                        sidecar_locator_form: Some(
                            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: SwarmCodecKind::EvmAbi,
                            },
                        ),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            ),
        },
        obs,
        || ChainCallInput::ReadDeploymentAndLocators {
            reference: payload.active_reference,
            deployment_id: payload.deployment_id.clone(),
        },
    )
    .await?;
    ops = checked_inc(ops)?;
    replays = checked_inc(replays)?;

    // 6. ReadAssetSupplyAndParameterSets
    let uses_alias = matches!(payload.asset_query, AssetLedgerQueryTarget::AliasKey { .. });
    let root_codec = match chain {
        ChainIdentifier::Base => MerkleCodecKind::EvmAbi,
        ChainIdentifier::ChainPq => MerkleCodecKind::FieldFrame,
    };
    let _ = run_call_and_replay(
        call_deps,
        ChainCallParams {
            identifier: chain,
            endpoint_ordinal: primary_ordinal,
            plan_params: plan_for_operation(
                decl,
                ChainOperation::ReadAssetSupplyAndParameterSets,
                SettlementTierIdentifier::Soft,
                false,
            ),
            input_forms: ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        chain_identifier: Some(chain),
                        asset_root_form: Some(MerkleRootForm::PlaintextPublic {
                            codec_kind: root_codec,
                        }),
                        uses_alias_lookup: Some(uses_alias),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            ),
        },
        obs,
        || ChainCallInput::ReadAssetSupplyAndParameterSets {
            reference: payload.active_reference,
            query: payload.asset_query.clone(),
        },
    )
    .await?;
    ops = checked_inc(ops)?;
    replays = checked_inc(replays)?;

    // 7. ReadEntitlementTransitionsAndLocks
    let _ = run_call_and_replay(
        call_deps,
        ChainCallParams {
            identifier: chain,
            endpoint_ordinal: primary_ordinal,
            plan_params: plan_for_operation(
                decl,
                ChainOperation::ReadEntitlementTransitionsAndLocks,
                SettlementTierIdentifier::Soft,
                false,
            ),
            input_forms: ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        chain_identifier: Some(chain),
                        principal_form: Some(payload.entitlement_contract.form_descriptor()),
                        entitlement_form: Some(payload.entitlement_id.form_descriptor()),
                        interval_form: payload.target_interval.as_ref().map(
                            protocol_products::deployment_identity::IntervalIndex::form_descriptor,
                        ),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            ),
        },
        obs,
        || ChainCallInput::ReadEntitlementTransitionsAndLocks {
            reference: payload.active_reference,
            entitlement_contract: payload.entitlement_contract.clone(),
            entitlement_id: payload.entitlement_id.clone(),
            target_interval: payload.target_interval.clone(),
        },
    )
    .await?;
    ops = checked_inc(ops)?;
    replays = checked_inc(replays)?;

    // 8. ReadGrantRequestsBatch
    runner.ops = ops;
    runner.replays = replays;
    runner
        .run(
            ChainOperation::ReadGrantRequestsBatch,
            SettlementTierIdentifier::Soft,
            false,
            ChainInputForms::ReadGrantRequestsBatch(build_read_grant_requests_batch_input_forms(
                ReadGrantRequestsBatchInputFormsOverrides {
                    chain_identifier: Some(chain),
                    asset_root_form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: root_codec,
                    }),
                    ..ReadGrantRequestsBatchInputFormsOverrides::default()
                },
            )),
            || ChainCallInput::ReadGrantRequestsBatch {
                include_closed_requests: payload.grant_include_closed,
                reference: payload.active_reference,
                asset_root: payload.grant_asset_root,
                requester_filter: payload.grant_requester_filter.clone(),
                page_offset: payload.grant_page_offset,
                max_page_items: payload.grant_max_page_items,
            },
        )
        .await?;

    // 9. ReadAccountAndEnvelopeKeys
    runner
        .run(
            ChainOperation::ReadAccountAndEnvelopeKeys,
            SettlementTierIdentifier::Soft,
            false,
            ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            ),
            || ChainCallInput::ReadAccountAndEnvelopeKeys {
                suite_filter: payload.account_suite_filter.clone(),
                reference: payload.active_reference,
                account_principal: payload.account_principal.clone(),
            },
        )
        .await?;

    // 10. VerifyStateAndEventProofs
    runner
        .run(
            ChainOperation::VerifyStateAndEventProofs,
            SettlementTierIdentifier::Soft,
            false,
            ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(chain),
                        reference_tier: Some(payload.active_reference.settlement_tier()),
                        includes_ct_jmt_state_proofs: Some(
                            chain.requires_ct_jmt_and_receipt_proofs(),
                        ),
                        includes_receipt_event_proofs: Some(true),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            ),
            || ChainCallInput::VerifyStateAndEventProofs {
                reference: payload.active_reference,
                state_slot_queries: payload.proof_state_slot_queries.clone(),
                event_log_queries: payload.proof_event_log_queries.clone(),
                supplied_proof_bundle: payload.proof_supplied_bundle.clone(),
            },
        )
        .await?;
    ops = runner.ops;
    replays = runner.replays;

    // 11. RecoverArchiveEnvelope
    let expected_archive_source = match chain {
        ChainIdentifier::Base => ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
        ChainIdentifier::ChainPq => ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
    };
    let _ = run_call_and_replay(
        call_deps,
        ChainCallParams {
            identifier: chain,
            endpoint_ordinal: primary_ordinal,
            plan_params: plan_for_operation(
                decl,
                ChainOperation::RecoverArchiveEnvelope,
                SettlementTierIdentifier::Soft,
                false,
            ),
            input_forms: ChainInputForms::RecoverArchiveEnvelope(
                build_recover_archive_envelope_input_forms(
                    RecoverArchiveEnvelopeInputFormsOverrides {
                        chain_identifier: Some(chain),
                        principal_form: Some(
                            payload
                                .archive_lookup_key
                                .entitlement_contract()
                                .form_descriptor(),
                        ),
                        entitlement_form: Some(
                            payload
                                .archive_lookup_key
                                .entitlement_id()
                                .form_descriptor(),
                        ),
                        interval_form: Some(
                            payload
                                .archive_lookup_key
                                .interval_index()
                                .form_descriptor(),
                        ),
                        source_kind: Some(expected_archive_source),
                        ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                    },
                ),
            ),
        },
        obs,
        || ChainCallInput::RecoverArchiveEnvelope {
            minimum_reference: payload.archive_minimum_reference,
            lookup_key: payload.archive_lookup_key.clone(),
        },
    )
    .await?;
    ops = checked_inc(ops)?;
    replays = checked_inc(replays)?;

    // 12. EstimateFeeAndResources (both borrowed SignedIntentProduct and ClaimVoucherProduct)
    let intent_form = ResourceEstimationInputForm::BorrowedSignedIntent(
        payload.estimate_signed_intent.form_descriptor(),
    );
    let _ = run_call_and_replay(
        call_deps,
        ChainCallParams {
            identifier: chain,
            endpoint_ordinal: primary_ordinal,
            plan_params: plan_for_operation(
                decl,
                ChainOperation::EstimateFeeAndResources,
                SettlementTierIdentifier::Soft,
                payload.estimate_is_priced_settlement,
            ),
            input_forms: ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        chain_identifier: Some(chain),
                        action_kind: Some(IntentActionKind::Deliver),
                        target_form: Some(intent_form),
                        includes_sponsorship_evaluation: Some(false),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            ),
        },
        obs,
        || ChainCallInput::EstimateFeeAndResources {
            input_form: intent_form,
            is_priced_settlement: payload.estimate_is_priced_settlement,
            reference: payload.active_reference,
            target: ResourceEstimationTarget::SignedIntentBorrow {
                signed_intent: &payload.estimate_signed_intent,
            },
        },
    )
    .await?;
    let voucher_form = ResourceEstimationInputForm::BorrowedClaimVoucher(
        payload.estimate_claim_voucher.form_descriptor(),
    );
    let _ = call_chain(
        call_deps,
        ChainCallParams {
            identifier: chain,
            endpoint_ordinal: primary_ordinal,
            plan_params: plan_for_operation(
                decl,
                ChainOperation::EstimateFeeAndResources,
                SettlementTierIdentifier::Soft,
                payload.estimate_is_priced_settlement,
            ),
            input_forms: ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        chain_identifier: Some(chain),
                        action_kind: Some(IntentActionKind::ClaimEscrow),
                        target_form: Some(voucher_form),
                        includes_sponsorship_evaluation: Some(false),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            ),
        },
        ChainCallPayload {
            observation_context: obs,
            envelope: ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::EstimateFeeAndResources {
                    input_form: voucher_form,
                    is_priced_settlement: payload.estimate_is_priced_settlement,
                    reference: payload.active_reference,
                    target: ResourceEstimationTarget::ClaimVoucherBorrow {
                        claim_voucher: &payload.estimate_claim_voucher,
                    },
                },
            )),
        },
    )
    .await
    .map_err(
        |err| ChainPortContractFailure::PostAdmissionOperationFailed {
            operation: ChainOperation::EstimateFeeAndResources,
            disposition: err.disposition(),
        },
    )?;
    if payload
        .estimate_signed_intent
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: payload.estimate_signed_intent.form_descriptor(),
        })
        .is_err()
        || payload
            .estimate_claim_voucher
            .decode_receipt(ClaimVoucherReceiptParams {
                accepted_form: payload.estimate_claim_voucher.form_descriptor(),
            })
            .is_err()
    {
        return Err(
            ChainPortContractFailure::BorrowedSingleUseCustodyCorrupted {
                operation: ChainOperation::EstimateFeeAndResources,
            },
        );
    }
    ops = checked_inc(ops)?;
    replays = checked_inc(replays)?;

    Ok(PostAdmissionCounts {
        ops_verified: ops,
        replays_verified: replays,
    })
}
