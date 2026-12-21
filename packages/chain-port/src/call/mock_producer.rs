//! `#[cfg(any(test, feature = "test-support"))]` reusable four-slot producer-contract test runner [`run_chain_producer_contract`] over [`super::call_chain`] and `accept_chain` from [`crate::acceptance`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, DeploymentHashCardReceiptParams,
};
use protocol_products::credential_forms::ParameterSetProductReceiptParams;
use protocol_products::deployment_identity::{
    ContentTermsProductReceiptParams, DeploymentIdReceiptParams, PaymentAssetIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopePublicKeyProductReceiptParams,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentReceiptParams,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::acceptance::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, ChainSingleUseInspection,
    accept_chain,
};
use crate::declaration::{ChainMemberDeclaration, ChainOperation, ChainOutputForms};
use crate::ledger_views::{ChainIdentifier, ChainMeteringEstimate};
use crate::port::ChainProofVerificationOutcome;

use super::call_chain;
use super::interface::{ChainCallOutput, ChainCallParams, ChainCallPayload};
use super::interface_contract::{
    BoxedContractStepReturn, ChainContractFailure, ChainContractVerificationCategory,
    ChainProducerContractDeps, ChainProducerContractFuture, ChainProducerContractParams,
    ChainProducerContractPayload, ChainProducerContractSummary, OwnedChainCallInput,
    OwnedChainCallSample, OwnedResourceEstimationTarget,
};
use super::mock_samples::arb_valid_chain_call_sample_for_declaration;

pub(super) fn single_use_inspection_for_sample(
    sample: &OwnedChainCallSample,
) -> ChainSingleUseInspection {
    match &sample.input {
        OwnedChainCallInput::EstimateFeeAndResources {
            target: OwnedResourceEstimationTarget::SignedIntentOwned { signed_intent },
            ..
        } => match signed_intent.expose_for_custody() {
            Ok(bytes) => ChainSingleUseInspection::BorrowedReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: bytes.len(),
                },
            ),
            Err(_) => ChainSingleUseInspection::FoldDeclarationOnly,
        },
        OwnedChainCallInput::EstimateFeeAndResources {
            target: OwnedResourceEstimationTarget::ClaimVoucherOwned { claim_voucher },
            ..
        } => match claim_voucher.expose_for_custody() {
            Ok(bytes) => ChainSingleUseInspection::BorrowedReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: bytes.len(),
                },
            ),
            Err(_) => ChainSingleUseInspection::FoldDeclarationOnly,
        },
        OwnedChainCallInput::CurrentSettlementReference { .. }
        | OwnedChainCallInput::InspectReferenceTier { .. }
        | OwnedChainCallInput::EvaluateAuthorization { .. }
        | OwnedChainCallInput::EvaluateAuthorizationBatch { .. }
        | OwnedChainCallInput::ReadDeploymentAndLocators { .. }
        | OwnedChainCallInput::ReadAssetSupplyAndParameterSets { .. }
        | OwnedChainCallInput::ReadEntitlementTransitionsAndLocks { .. }
        | OwnedChainCallInput::ReadGrantRequestsBatch { .. }
        | OwnedChainCallInput::ReadAccountAndEnvelopeKeys { .. }
        | OwnedChainCallInput::VerifyStateAndEventProofs { .. }
        | OwnedChainCallInput::RecoverArchiveEnvelope { .. }
        | OwnedChainCallInput::EstimateFeeAndResources {
            target:
                OwnedResourceEstimationTarget::UnsignedIntentCall { .. }
                | OwnedResourceEstimationTarget::DeliveryStatementBundle { .. },
            ..
        } => ChainSingleUseInspection::FoldDeclarationOnly,
    }
}

fn verify_emitted_output_conformance(
    output: &ChainCallOutput,
    expected_forms: ChainOutputForms,
) -> bool {
    match (output, expected_forms) {
        (
            ChainCallOutput::CurrentSettlementReference(out),
            ChainOutputForms::CurrentSettlementReference(forms),
        ) => {
            out.reference.chain_identifier() == forms.chain_identifier
                && out.reference.satisfies_minimum_tier(forms.settlement_tier)
        }
        (
            ChainCallOutput::InspectReferenceTier(out),
            ChainOutputForms::InspectReferenceTier(forms),
        ) => {
            out.inspection.read_reference().chain_identifier() == forms.chain_identifier
                && out.inspection.is_priced() == forms.is_priced_deployment
                && out
                    .inspection
                    .effective_read_tier()
                    .satisfies_minimum(forms.effective_minimum_tier)
        }
        (
            ChainCallOutput::EvaluateAuthorization(out),
            ChainOutputForms::EvaluateAuthorization(forms),
        ) => {
            out.evaluation
                .attempt_context()
                .settlement_reference()
                .chain_identifier()
                == forms.chain_identifier
        }
        (
            ChainCallOutput::EvaluateAuthorizationBatch(out),
            ChainOutputForms::EvaluateAuthorizationBatch(forms),
        ) => {
            out.page.settlement_reference().chain_identifier() == forms.chain_identifier
                && (forms.carries_ct_jmt_state_proof || out.page.state_proof().is_none())
        }
        (
            ChainCallOutput::ReadDeploymentAndLocators(out),
            ChainOutputForms::ReadDeploymentAndLocators(forms),
        ) => {
            let dep = &out.deployment;
            let basics = dep.settlement_reference().chain_identifier() == forms.chain_identifier
                && dep
                    .deployment_id()
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: forms.deployment_id_form,
                    })
                    .is_ok()
                && dep
                    .compatibility_statement()
                    .decode_receipt(CompatibilityStatementReceiptParams {
                        accepted_form: forms.compatibility_statement_form,
                    })
                    .is_ok()
                && dep
                    .hash_card()
                    .decode_receipt(DeploymentHashCardReceiptParams {
                        accepted_form: forms.hash_card_form,
                        admitted_release_set: None,
                    })
                    .is_ok()
                && dep
                    .piece_geometry()
                    .decode_receipt(DecodePieceGeometryReceiptParams {
                        accepted_form: forms.piece_geometry_form,
                    })
                    .is_ok()
                && dep
                    .content_terms()
                    .decode_receipt(ContentTermsProductReceiptParams {
                        accepted_form: forms.content_terms_form,
                    })
                    .is_ok();
            let locators_ok = dep.locators_view().ciphertext_locators().iter().all(|loc| {
                loc.decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: forms.ciphertext_locator_form,
                })
                .is_ok()
            }) && dep.locators_view().sidecar_locators().iter().all(|entry| {
                entry.locators().iter().all(|loc| {
                    loc.decode_receipt(DecodeSwarmLocatorParams {
                        accepted_form: forms.sidecar_locator_form,
                    })
                    .is_ok()
                })
            });
            basics && locators_ok
        }
        (
            ChainCallOutput::ReadAssetSupplyAndParameterSets(out),
            ChainOutputForms::ReadAssetSupplyAndParameterSets(forms),
        ) => {
            let state = &out.asset_state;
            state.settlement_reference().chain_identifier() == forms.chain_identifier
                && !state.supply_state().has_protocol_supply_cap()
                && state
                    .authority_pq_commitment()
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: forms.pq_anchor_form,
                    })
                    .is_ok()
                && state
                    .content_terms()
                    .decode_receipt(ContentTermsProductReceiptParams {
                        accepted_form: forms.content_terms_form,
                    })
                    .is_ok()
                && state.parameter_sets().iter().all(|ps| {
                    ps.parameter_set()
                        .decode_receipt(ParameterSetProductReceiptParams {
                            accepted_form: ps.parameter_set().form_descriptor(),
                        })
                        .is_ok()
                })
        }
        (
            ChainCallOutput::ReadEntitlementTransitionsAndLocks(out),
            ChainOutputForms::ReadEntitlementTransitionsAndLocks(forms),
        ) => {
            let interval_ok = out.interval_state.settlement_reference().chain_identifier()
                == forms.chain_identifier
                && out.interval_state.direct_transfer_and_approval_disabled()
                && out
                    .interval_state
                    .holder_envelope_public_key()
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: out
                            .interval_state
                            .holder_envelope_public_key()
                            .form_descriptor(),
                    })
                    .is_ok();
            let lock_ok = out.active_or_latest_lock.as_ref().is_none_or(|lock| {
                lock.payment_asset()
                    .decode_receipt(PaymentAssetIdReceiptParams {
                        accepted_form: lock.payment_asset().form_descriptor(),
                    })
                    .is_ok()
            });
            let transitions_ok = out
                .transitions
                .iter()
                .all(|tx| tx.reentrancy_guard_post_final_state());
            interval_ok && lock_ok && transitions_ok
        }
        (
            ChainCallOutput::ReadGrantRequestsBatch(out),
            ChainOutputForms::ReadGrantRequestsBatch(forms),
        ) => {
            out.page.settlement_reference().chain_identifier() == forms.chain_identifier
                && out
                    .page
                    .requests()
                    .iter()
                    .all(|req| !req.confers_decryption_authority())
        }
        (
            ChainCallOutput::ReadAccountAndEnvelopeKeys(out),
            ChainOutputForms::ReadAccountAndEnvelopeKeys(forms),
        ) => {
            let acct = &out.account_state;
            acct.settlement_reference().chain_identifier() == forms.chain_identifier
                && acct
                    .primary_handshake_key()
                    .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                        accepted_form: forms.handshake_key_form,
                    })
                    .is_ok()
                && acct
                    .pq_key_commitment()
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: forms.pq_anchor_form,
                    })
                    .is_ok()
                && acct
                    .did_document_anchor()
                    .decode_receipt(DidDocumentAnchorReceiptParams {
                        accepted_form: forms.did_anchor_form,
                    })
                    .is_ok()
                && acct.registered_envelope_keys().iter().all(|rec| {
                    rec.public_key()
                        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                            accepted_form: rec.public_key().form_descriptor(),
                        })
                        .is_ok()
                })
        }
        (
            ChainCallOutput::VerifyStateAndEventProofs(out),
            ChainOutputForms::VerifyStateAndEventProofs(forms),
        ) => match (&out.verification, forms.chain_identifier) {
            (ChainProofVerificationOutcome::BaseReceiptEvents { .. }, ChainIdentifier::Base)
            | (ChainProofVerificationOutcome::ChainPqBundle(_), ChainIdentifier::ChainPq) => true,
            (ChainProofVerificationOutcome::BaseReceiptEvents { .. }, ChainIdentifier::ChainPq)
            | (ChainProofVerificationOutcome::ChainPqBundle(_), ChainIdentifier::Base) => false,
        },
        (
            ChainCallOutput::RecoverArchiveEnvelope(out),
            ChainOutputForms::RecoverArchiveEnvelope(forms),
        ) => {
            out.recovered_envelope.source_kind() == forms.source_kind
                && out.recovered_envelope.envelope_member() == forms.envelope_member
                && out
                    .recovered_envelope
                    .recovered_envelope()
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: forms.envelope_form,
                    })
                    .is_ok()
        }
        (
            ChainCallOutput::EstimateFeeAndResources(out),
            ChainOutputForms::EstimateFeeAndResources(forms),
        ) => {
            let metering_matches = match (out.resource_estimate.metering(), forms.chain_identifier)
            {
                (ChainMeteringEstimate::BaseEvm(_), ChainIdentifier::Base)
                | (ChainMeteringEstimate::ChainPqVector(_), ChainIdentifier::ChainPq) => true,
                (ChainMeteringEstimate::BaseEvm(_), ChainIdentifier::ChainPq)
                | (ChainMeteringEstimate::ChainPqVector(_), ChainIdentifier::Base) => false,
            };
            metering_matches
                && (out.resource_estimate.sponsorship_evaluation().is_some()
                    == forms.includes_sponsorship_evaluation)
        }
        (
            ChainCallOutput::CurrentSettlementReference(_)
            | ChainCallOutput::InspectReferenceTier(_)
            | ChainCallOutput::EvaluateAuthorization(_)
            | ChainCallOutput::EvaluateAuthorizationBatch(_)
            | ChainCallOutput::ReadDeploymentAndLocators(_)
            | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
            | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
            | ChainCallOutput::ReadGrantRequestsBatch(_)
            | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
            | ChainCallOutput::VerifyStateAndEventProofs(_)
            | ChainCallOutput::RecoverArchiveEnvelope(_)
            | ChainCallOutput::EstimateFeeAndResources(_),
            ChainOutputForms::ReadServiceDeclaration(_)
            | ChainOutputForms::CurrentSettlementReference(_)
            | ChainOutputForms::InspectReferenceTier(_)
            | ChainOutputForms::EvaluateAuthorization(_)
            | ChainOutputForms::EvaluateAuthorizationBatch(_)
            | ChainOutputForms::ReadDeploymentAndLocators(_)
            | ChainOutputForms::ReadAssetSupplyAndParameterSets(_)
            | ChainOutputForms::ReadEntitlementTransitionsAndLocks(_)
            | ChainOutputForms::ReadGrantRequestsBatch(_)
            | ChainOutputForms::ReadAccountAndEnvelopeKeys(_)
            | ChainOutputForms::VerifyStateAndEventProofs(_)
            | ChainOutputForms::RecoverArchiveEnvelope(_)
            | ChainOutputForms::EstimateFeeAndResources(_),
        ) => false,
    }
}

fn generate_sample_with_seed(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
    seed: [u8; 32],
) -> Option<OwnedChainCallSample> {
    let strategy = arb_valid_chain_call_sample_for_declaration(decl, operation);
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    strategy
        .new_tree(&mut runner)
        .ok()
        .map(|tree| tree.current())
}

async fn execute_and_verify_producer_sample(
    deps: &ChainProducerContractDeps,
    params: &ChainProducerContractParams,
    decl: &ChainMemberDeclaration,
    sample: OwnedChainCallSample,
    category: ChainContractVerificationCategory,
) -> BoxedContractStepReturn {
    let operation = sample.operation();
    let execution_scope = sample
        .observation_context
        .stage_idempotency_key()
        .map_or(IdempotencyScopeKind::StageExecution, |key| key.scope_kind());
    let expected_output_forms = accept_chain(
        &ChainAcceptanceDeps,
        ChainAcceptanceParams {
            declaration: decl.clone(),
            plan_params: sample.plan_params.clone(),
        },
        ChainAcceptancePayload {
            input_forms: sample.input_forms,
            execution_scope,
            output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_inspection: single_use_inspection_for_sample(&sample),
        },
    )
    .map_err(|refusal| {
        Box::new(ChainContractFailure::AcceptanceComputationFailed { operation, refusal })
    })?;

    let call_params = ChainCallParams {
        identifier: params.identifier,
        endpoint_ordinal: params.endpoint_ordinal,
        plan_params: sample.plan_params.clone(),
        input_forms: sample.input_forms,
    };
    let call_payload = ChainCallPayload {
        observation_context: sample.observation_context,
        envelope: sample.input.as_fresh_envelope(),
    };
    let output = call_chain(&deps.call_deps, call_params, call_payload)
        .await
        .map_err(|err| {
            Box::new(ChainContractFailure::AcceptedSampleRejected {
                category,
                operation,
                disposition: err.disposition(),
            })
        })?;

    if output.operation() != operation
        || !verify_emitted_output_conformance(&output, expected_output_forms)
        || !sample.verify_single_use_intact(true)
    {
        return Err(Box::new(ChainContractFailure::EmittedOutputViolatedForm {
            operation,
            output_slot: output.output_slot(),
        }));
    }
    Ok(())
}

/// Reusable four-slot producer-contract test runner verifying replayed regression fixtures and seeded valid samples across every covered post-admission [`ChainOperation`].
pub fn run_chain_producer_contract<'a>(
    deps: &'a ChainProducerContractDeps,
    params: ChainProducerContractParams,
    payload: ChainProducerContractPayload,
) -> ChainProducerContractFuture<'a> {
    Box::pin(async move {
        if params.covered_operations.is_empty() {
            return Err(ChainContractFailure::EmptyOperationCoverage);
        }
        if params
            .covered_operations
            .contains(&ChainOperation::ReadServiceDeclaration)
        {
            return Err(ChainContractFailure::PreFoldOperationDisallowed {
                operation: ChainOperation::ReadServiceDeclaration,
            });
        }
        if params.seeded_cases_per_operation == 0 {
            return Err(ChainContractFailure::ZeroSeededCaseCount);
        }
        let Some(decl) = deps
            .call_deps
            .endpoint_declaration(params.identifier, params.endpoint_ordinal)
            .cloned()
        else {
            return Err(ChainContractFailure::UnconfiguredTargetEndpoint {
                identifier: params.identifier,
                endpoint_ordinal: params.endpoint_ordinal,
            });
        };

        let mut emitted_outputs_verified = 0_usize;

        for fixture in &payload.regression_fixtures {
            if fixture.identifier != params.identifier
                || !params.covered_operations.contains(&fixture.operation)
            {
                continue;
            }
            match fixture.category {
                ChainContractVerificationCategory::AcceptedFormExecution
                | ChainContractVerificationCategory::DeclaredBoundInclusivePass => {
                    if let Some(sample) =
                        generate_sample_with_seed(&decl, fixture.operation, fixture.seed)
                    {
                        execute_and_verify_producer_sample(
                            deps,
                            &params,
                            &decl,
                            sample,
                            fixture.category,
                        )
                        .await
                        .map_err(|boxed| *boxed)?;
                        emitted_outputs_verified = emitted_outputs_verified.saturating_add(1);
                    }
                }
                ChainContractVerificationCategory::UnacceptedDescriptorRejection
                | ChainContractVerificationCategory::OutOfBoundsAdjacentRejection
                | ChainContractVerificationCategory::MalformedEncodingValueRefusal => {}
            }
        }

        let seeded_samples: Vec<OwnedChainCallSample> = {
            let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.deterministic_seed);
            let mut runner = TestRunner::new_with_rng(Config::default(), rng);
            let mut samples = Vec::with_capacity(
                params
                    .covered_operations
                    .len()
                    .saturating_mul(usize::from(params.seeded_cases_per_operation)),
            );
            for &operation in &params.covered_operations {
                let strategy = arb_valid_chain_call_sample_for_declaration(&decl, operation);
                for _ in 0..params.seeded_cases_per_operation {
                    if let Ok(tree) = strategy.new_tree(&mut runner) {
                        samples.push(tree.current());
                    }
                }
            }
            samples
        };

        for sample in seeded_samples {
            execute_and_verify_producer_sample(
                deps,
                &params,
                &decl,
                sample,
                ChainContractVerificationCategory::AcceptedFormExecution,
            )
            .await
            .map_err(|boxed| *boxed)?;
            emitted_outputs_verified = emitted_outputs_verified.saturating_add(1);
        }

        Ok(ChainProducerContractSummary {
            identifier: params.identifier,
            operations_verified: params.covered_operations.len(),
            emitted_outputs_verified,
        })
    })
}
