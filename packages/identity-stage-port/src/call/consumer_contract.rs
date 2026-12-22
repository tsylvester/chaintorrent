//! Internal `#[cfg(any(test, feature = "test-support"))]` consumer-contract runner orchestration for [`super::run_identity_stage_consumer_contract`].

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::acceptance::{IdentityStageAcceptanceParams, admit_identity_stage_composition};
use crate::declaration::{
    BindIdentityInputForms, CoordinateQ17gPairingInputForms, IdentityStageCallParams,
    IdentityStageInputFormBundle, IdentityStageInvocationEnvelope, IdentityStageMemberDeclaration,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, RegisterEnvelopeKeysInputForms,
    RotateAuthorityInputForms,
};

use super::call_identity_stage;
use super::consumer_bounds::verify_declared_bounds;
use super::consumer_malformed_suites::run_malformed_and_mismatch_probes;
use super::consumer_unaccepted_and_bounds::verify_unaccepted_variants;
use super::contract_checks::{
    CallFailureContext, FreshInvariantSnapshot, classify_call_error,
    collect_secret_samples_from_fresh, verify_output_conformance,
};
use super::interface_contract::{
    IdentityStageConsumerBaselines, IdentityStageConsumerContractFuture,
    IdentityStageConsumerContractParams, IdentityStageConsumerContractPayload,
    IdentityStageConsumerContractSuccessReturn, IdentityStageContractDeps,
    IdentityStageContractError, MAX_CONTRACT_SAMPLES_PER_SLOT, MIN_CONTRACT_SAMPLES_PER_SLOT,
};
use super::producer_contract::validate_fresh_and_resume_coverage;

const BASELINE_PRESENCE_NONCE_BYTES: usize = 32;

fn validate_consumer_baselines(
    declaration: &IdentityStageMemberDeclaration,
    baselines: &IdentityStageConsumerBaselines,
) -> Result<(), IdentityStageContractError> {
    let accepted = declaration.accepted_operations();

    if accepted.contains(&IdentityStageOperationKind::BindIdentity) {
        let Some(bind) = &baselines.bind_identity else {
            return Err(IdentityStageContractError::MissingConsumerBaseline {
                operation: IdentityStageOperationKind::BindIdentity,
            });
        };
        let intent_form = bind
            .plan_params
            .expected_signed_intent_form()
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
        let input_forms = IdentityStageInputFormBundle::BindIdentity(BindIdentityInputForms {
            principal_form: bind.principal.form_descriptor(),
            signed_intent_form: intent_form,
            handshake_form: bind.handshake_key_commitment.form_descriptor(),
            pq_key_commitment_form: bind.pq_key_commitment.form_descriptor(),
            did_anchor_form: bind.did_document_anchor.form_descriptor(),
        });
        admit_identity_stage_composition(IdentityStageAcceptanceParams {
            declaration,
            plan_params: &bind.plan_params,
            input_forms,
        })
        .map_err(|refusal| {
            IdentityStageContractError::ConsumerBaselineRejectedByAcceptance {
                operation: IdentityStageOperationKind::BindIdentity,
                refusal,
            }
        })?;
    }

    if accepted.contains(&IdentityStageOperationKind::RegisterEnvelopeKeys) {
        let Some(reg) = &baselines.register_envelope_keys else {
            return Err(IdentityStageContractError::MissingConsumerBaseline {
                operation: IdentityStageOperationKind::RegisterEnvelopeKeys,
            });
        };
        let intent_form = reg
            .plan_params
            .expected_signed_intent_form()
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
        let input_forms =
            IdentityStageInputFormBundle::RegisterEnvelopeKeys(RegisterEnvelopeKeysInputForms {
                principal_form: reg.principal.form_descriptor(),
                signed_intent_form: intent_form,
                envelope_public_key_form: reg.envelope_public_key.form_descriptor(),
                pop_statement_form: reg.pop_statement.form_descriptor(),
                compatibility_statement_form: reg.compatibility_statement.form_descriptor(),
            });
        admit_identity_stage_composition(IdentityStageAcceptanceParams {
            declaration,
            plan_params: &reg.plan_params,
            input_forms,
        })
        .map_err(|refusal| {
            IdentityStageContractError::ConsumerBaselineRejectedByAcceptance {
                operation: IdentityStageOperationKind::RegisterEnvelopeKeys,
                refusal,
            }
        })?;
    }

    if accepted.contains(&IdentityStageOperationKind::CoordinateQ17gPairing) {
        let Some(pair) = &baselines.coordinate_q17g_pairing else {
            return Err(IdentityStageContractError::MissingConsumerBaseline {
                operation: IdentityStageOperationKind::CoordinateQ17gPairing,
            });
        };
        let coins_form = match pair.plan_params.operation_params() {
            IdentityStageOperationPlanParams::CoordinateQ17gPairing(p) => {
                match p.pairwise_algebra {
                    EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                        WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync
                    }
                    EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                    | EnvelopeAlgebraIdentifier::ModuleLweCat5
                    | EnvelopeAlgebraIdentifier::ElGamalBls12_381
                    | EnvelopeAlgebraIdentifier::ElGamalBn254
                    | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
                    | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
                        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
                    }
                }
            }
            IdentityStageOperationPlanParams::BindIdentity(_)
            | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
            | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
            | IdentityStageOperationPlanParams::AdmitDevice(_)
            | IdentityStageOperationPlanParams::RescopeDevice(_)
            | IdentityStageOperationPlanParams::RevokeDevice(_)
            | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
            | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
            | IdentityStageOperationPlanParams::RecoverIdentity(_)
            | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
            }
        };
        let input_forms =
            IdentityStageInputFormBundle::CoordinateQ17gPairing(CoordinateQ17gPairingInputForms {
                principal_form: pair.principal.form_descriptor(),
                pairwise_public_key_form: pair.pairwise_public_key.form_descriptor(),
                pairwise_pop_form: pair.pairwise_pop.form_descriptor(),
                recipient_envelope_secret_form: pair.recipient_envelope_secret.form_descriptor(),
                pairwise_wrap_coins_form: coins_form,
                presence_confirmation_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: BASELINE_PRESENCE_NONCE_BYTES,
                },
            });
        admit_identity_stage_composition(IdentityStageAcceptanceParams {
            declaration,
            plan_params: &pair.plan_params,
            input_forms,
        })
        .map_err(|refusal| {
            IdentityStageContractError::ConsumerBaselineRejectedByAcceptance {
                operation: IdentityStageOperationKind::CoordinateQ17gPairing,
                refusal,
            }
        })?;
    }

    if accepted.contains(&IdentityStageOperationKind::RotateAuthority) {
        let Some(rot) = &baselines.rotate_authority else {
            return Err(IdentityStageContractError::MissingConsumerBaseline {
                operation: IdentityStageOperationKind::RotateAuthority,
            });
        };
        let intent_form = rot
            .plan_params
            .expected_signed_intent_form()
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
        let input_forms =
            IdentityStageInputFormBundle::RotateAuthority(RotateAuthorityInputForms {
                current_authority_form: rot.current_authority.form_descriptor(),
                successor_authority_form: rot.successor_authority.form_descriptor(),
                signed_intent_form: intent_form,
                successor_pq_key_commitment_form: rot.successor_pq_key_commitment.form_descriptor(),
                preserved_parameter_set_form: rot.preserved_parameter_set.form_descriptor(),
                preserved_suite_form: rot.preserved_suite.form_descriptor(),
                preserved_deployment_form: rot.preserved_deployment.form_descriptor(),
            });
        admit_identity_stage_composition(IdentityStageAcceptanceParams {
            declaration,
            plan_params: &rot.plan_params,
            input_forms,
        })
        .map_err(|refusal| {
            IdentityStageContractError::ConsumerBaselineRejectedByAcceptance {
                operation: IdentityStageOperationKind::RotateAuthority,
                refusal,
            }
        })?;
    }

    Ok(())
}

pub(super) fn execute_consumer_contract<'a>(
    deps: &'a IdentityStageContractDeps<'a>,
    params: IdentityStageConsumerContractParams,
    payload: IdentityStageConsumerContractPayload,
) -> IdentityStageConsumerContractFuture<'a> {
    Box::pin(async move {
        if params.malformed_samples_per_slot < MIN_CONTRACT_SAMPLES_PER_SLOT
            || params.malformed_samples_per_slot > MAX_CONTRACT_SAMPLES_PER_SLOT
        {
            return Err(IdentityStageContractError::InvalidSampleCount {
                actual_samples: params.malformed_samples_per_slot,
                min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
                max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
            });
        }

        validate_fresh_and_resume_coverage(
            deps.declaration.accepted_operations(),
            &payload.accepted_cases,
            &payload.accepted_resume_cases,
        )?;

        validate_consumer_baselines(deps.declaration, &payload.baselines)?;

        if params.identifier != deps.declaration.identifier()
            || !deps.call_deps.members.contains_key(&params.identifier)
        {
            return Err(IdentityStageContractError::UnselectedContractIdentifier {
                identifier: params.identifier,
            });
        }

        let mut accepted_cases_verified: usize = 0;
        let mut resume_cases_verified: usize = 0;

        for (case_index, case) in payload.accepted_cases.into_iter().enumerate() {
            let (expected_bundle, snapshot, secrets) = match &case.payload.envelope {
                IdentityStageInvocationEnvelope::Fresh(input) => {
                    let expected_bundle =
                        admit_identity_stage_composition(IdentityStageAcceptanceParams {
                            declaration: deps.declaration,
                            plan_params: &case.plan_params,
                            input_forms: input.input_form_bundle(),
                        })
                        .map_err(|refusal| {
                            IdentityStageContractError::ProducerInputRejectedByAcceptance {
                                case_index,
                                refusal,
                            }
                        })?;
                    (
                        expected_bundle,
                        FreshInvariantSnapshot::from_fresh(input),
                        collect_secret_samples_from_fresh(input),
                    )
                }
                IdentityStageInvocationEnvelope::ResumeByKey => {
                    return Err(IdentityStageContractError::UnexpectedEnvelopeKind {
                        case_index,
                        expected_resume: false,
                    });
                }
            };

            let output = call_identity_stage(
                deps.call_deps,
                IdentityStageCallParams {
                    identifier: params.identifier,
                    plan_params: case.plan_params.clone(),
                },
                case.payload,
            )
            .await
            .map_err(|err| {
                classify_call_error(case_index, CallFailureContext::ConsumerFresh, &err)
            })?;

            verify_output_conformance(
                case_index,
                &case.plan_params,
                Some(&expected_bundle),
                Some(&snapshot),
                &output,
                &secrets,
            )?;
            accepted_cases_verified = accepted_cases_verified.saturating_add(1);
        }

        for (case_index, case) in payload.accepted_resume_cases.into_iter().enumerate() {
            let output = call_identity_stage(
                deps.call_deps,
                IdentityStageCallParams {
                    identifier: params.identifier,
                    plan_params: case.plan_params.clone(),
                },
                case.payload,
            )
            .await
            .map_err(|err| classify_call_error(case_index, CallFailureContext::Resume, &err))?;

            verify_output_conformance(case_index, &case.plan_params, None, None, &output, &[])?;
            resume_cases_verified = resume_cases_verified.saturating_add(1);
        }

        let unaccepted_variants_refused =
            verify_unaccepted_variants(deps, params.identifier, &payload.baselines).await?;
        let bound_checks_verified =
            verify_declared_bounds(deps, params.identifier, &payload.baselines).await?;
        let (malformed_samples_refused, single_use_recoveries_verified) =
            run_malformed_and_mismatch_probes(
                deps,
                params.identifier,
                params.seed,
                params.malformed_samples_per_slot,
                &payload.baselines,
            )
            .await?;

        Ok(IdentityStageConsumerContractSuccessReturn {
            accepted_cases_verified,
            resume_cases_verified,
            unaccepted_variants_refused,
            bound_checks_verified,
            malformed_samples_refused,
            single_use_recoveries_verified,
        })
    })
}
