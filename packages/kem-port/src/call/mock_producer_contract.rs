//! Reusable async producer contract test runner [`run_kem_producer_contract`] with persisted regression replay and synchronous shrinking for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::capsule_and_key_forms::{
    CapsuleProductReceiptParams, SingleUseEncapsulatedKeyProductReceiptParams,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductReceiptParams, IdentityScope, ParameterSetProduct,
    ReissueWitnessProductReceiptParams, WitnessOrigin,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use subtle::ConstantTimeEq;

use crate::declaration::{
    KemInputSlotForms, KemMemberDeclaration, KemOperation, KemOutputSlot, KemOutputSlotForms,
    KemStagePlanParams,
};
use crate::port::{
    KemDecapsulateInput, KemEncapsulateCoinSource, KemEncapsulateInput, KemIdentityBinding,
    KemPortInput, KemPortOutput, KemReissueInput,
};

use super::interface::{
    KemCallDeps, KemProducerContractCheck, KemProducerContractDeps, KemProducerContractError,
    KemProducerContractFuture, KemProducerContractParams, KemProducerContractPayload,
    KemProducerContractReturn, KemProducerContractSuccessReturn, ProducerCaseReturn,
    ProducerShrinkFailure, ProducerStepOutcomeReturn, ProducerUnitStepReturn,
};
use super::mock_malformed_generators::sample_strategy_at_step;
use super::mock_member_port::project_binding_form;
use super::mock_producer_contract_lifecycle::{
    ProducerRoundCtx, arb_producer_lifecycle_sample, run_setup_and_issue_checks,
};

const MAX_PRODUCER_SHRINK_STEPS: u32 = 16;

fn extract_deployment_id(binding: &KemIdentityBinding) -> DeploymentId {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => asset.deployment_id.clone(),
        KemIdentityBinding::EntitlementToken(entitlement) => entitlement.deployment_id.clone(),
    }
}

async fn run_reissue_and_key_agreement_checks(
    ctx: &ProducerRoundCtx<'_>,
    parameter_set: &ParameterSetProduct,
    setup_digest: &ParameterSetDigest,
    issued_credential: CredentialProduct,
    identity_binding: &KemIdentityBinding,
    coin_source: KemEncapsulateCoinSource,
) -> ProducerUnitStepReturn {
    let reissue_check = KemProducerContractCheck::ReissueEmitsConformingProductsAcrossUnboundedHops;
    let hop_purposes: [DeliveryPurpose; 3] = match ctx.identity_scope {
        IdentityScope::Asset => [
            DeliveryPurpose::Resale,
            DeliveryPurpose::Grant,
            DeliveryPurpose::Resale,
        ],
        IdentityScope::Entitlement => [
            DeliveryPurpose::Resale,
            DeliveryPurpose::Resale,
            DeliveryPurpose::Resale,
        ],
    };
    let mut hop_credential = issued_credential.clone();
    for hop_purpose in hop_purposes {
        let single_use_cred = hop_credential.into_single_use().map_err(|_| {
            ctx.fail_provenance(
                reissue_check,
                KemOutputSlot::ReissuedCredential,
                KemOperation::Reissue,
                Some(hop_purpose),
            )
        })?;
        let reissue_plan = KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope: ctx.identity_scope,
            delivery_purpose: Some(hop_purpose),
        };
        let KemOutputSlotForms::Reissue {
            reissued_credential_form,
            reissue_witness_form,
        } = ctx.expected_outputs(
            reissue_plan,
            KemInputSlotForms::Reissue {
                parameter_set_form: parameter_set.form_descriptor(),
                source_credential_form: single_use_cred.form_descriptor(),
                source_single_use_scope: ctx.identity_scope.to_single_use_scope(),
                identity_binding: project_binding_form(identity_binding),
            },
            reissue_check,
        )?
        else {
            return Err(ctx.fail_provenance(
                reissue_check,
                KemOutputSlot::ReissuedCredential,
                KemOperation::Reissue,
                Some(hop_purpose),
            ));
        };
        let KemPortOutput::Reissue(reissue_out) = ctx
            .invoke(
                reissue_plan,
                KemPortInput::Reissue(KemReissueInput {
                    parameter_set: parameter_set.clone(),
                    source_credential: single_use_cred,
                    identity_binding: identity_binding.clone(),
                }),
                reissue_check,
            )
            .await?
        else {
            return Err(ctx.fail_conformance(
                reissue_check,
                KemOutputSlot::ReissuedCredential,
                KemOperation::Reissue,
                Some(hop_purpose),
            ));
        };
        let reissued_view = reissue_out
            .reissued_credential
            .decode_receipt(CredentialProductReceiptParams {
                accepted_form: reissued_credential_form,
            })
            .map_err(|_| {
                ctx.fail_conformance(
                    reissue_check,
                    KemOutputSlot::ReissuedCredential,
                    KemOperation::Reissue,
                    Some(hop_purpose),
                )
            })?;
        let witness_view = reissue_out
            .reissue_witness
            .decode_receipt(ReissueWitnessProductReceiptParams {
                accepted_form: reissue_witness_form,
            })
            .map_err(|_| {
                ctx.fail_conformance(
                    reissue_check,
                    KemOutputSlot::ReissueWitness,
                    KemOperation::Reissue,
                    Some(hop_purpose),
                )
            })?;
        let expected_commit = match hop_purpose {
            DeliveryPurpose::Grant => SingleUseCommitMode::HolderAssistedGrantEmission,
            DeliveryPurpose::Mint | DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
                SingleUseCommitMode::OutputEmission
            }
        };
        if reissue_out.source_credential_commit_receipt.commit_mode != expected_commit
            || reissue_out.reissued_credential.expose_for_custody().is_ok()
            || reissued_view.parameter_set_digest() != setup_digest
        {
            return Err(ctx.fail_provenance(
                reissue_check,
                KemOutputSlot::ReissuedCredential,
                KemOperation::Reissue,
                Some(hop_purpose),
            ));
        }
        if reissue_out.reissue_witness.expose_for_custody().is_ok()
            || reissue_out
                .reissue_witness
                .form_descriptor()
                .witness_origin()
                != WitnessOrigin::TransferReissue
            || witness_view.parameter_set_digest() != setup_digest
        {
            return Err(ctx.fail_provenance(
                reissue_check,
                KemOutputSlot::ReissueWitness,
                KemOperation::Reissue,
                Some(hop_purpose),
            ));
        }
        hop_credential = reissue_out.reissued_credential;
    }

    let encap_check = KemProducerContractCheck::EncapsulateEmitsSupplyIndependentCapsuleAndKey;
    let deployment_id = extract_deployment_id(identity_binding);
    let encap_plan = KemStagePlanParams {
        operation: KemOperation::Encapsulate,
        identity_scope: ctx.identity_scope,
        delivery_purpose: None,
    };
    let KemOutputSlotForms::Encapsulate {
        capsule_form,
        encapsulated_key_form,
    } = ctx.expected_outputs(
        encap_plan,
        KemInputSlotForms::Encapsulate {
            parameter_set_form: parameter_set.form_descriptor(),
            deployment_id_form: deployment_id.form_descriptor(),
        },
        encap_check,
    )?
    else {
        return Err(ctx.fail_provenance(
            encap_check,
            KemOutputSlot::Capsule,
            KemOperation::Encapsulate,
            None,
        ));
    };
    let KemPortOutput::Encapsulate(encap_out) = ctx
        .invoke(
            encap_plan,
            KemPortInput::Encapsulate(KemEncapsulateInput {
                parameter_set: parameter_set.clone(),
                deployment_id,
                coin_source,
            }),
            encap_check,
        )
        .await?
    else {
        return Err(ctx.fail_conformance(
            encap_check,
            KemOutputSlot::Capsule,
            KemOperation::Encapsulate,
            None,
        ));
    };
    let cap_view = encap_out
        .capsule
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: capsule_form,
        })
        .map_err(|_| {
            ctx.fail_conformance(
                encap_check,
                KemOutputSlot::Capsule,
                KemOperation::Encapsulate,
                None,
            )
        })?;
    let encap_key_view = encap_out
        .encapsulated_key
        .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
            accepted_form: encapsulated_key_form,
        })
        .map_err(|_| {
            ctx.fail_conformance(
                encap_check,
                KemOutputSlot::EncapsulatedKey,
                KemOperation::Encapsulate,
                None,
            )
        })?;
    if cap_view.parameter_set_digest() != setup_digest {
        return Err(ctx.fail_provenance(
            encap_check,
            KemOutputSlot::Capsule,
            KemOperation::Encapsulate,
            None,
        ));
    }
    if encap_out.encapsulated_key.expose_for_custody().is_ok()
        || &encap_key_view.parameter_set_digest != setup_digest
    {
        return Err(ctx.fail_provenance(
            encap_check,
            KemOutputSlot::EncapsulatedKey,
            KemOperation::Encapsulate,
            None,
        ));
    }

    let decap_check = KemProducerContractCheck::DecapsulateAgreesAcrossIssuedAndReissuedCredentials;
    let decap_plan = KemStagePlanParams {
        operation: KemOperation::Decapsulate,
        identity_scope: ctx.identity_scope,
        delivery_purpose: None,
    };
    for candidate_cred in [issued_credential, hop_credential] {
        let KemOutputSlotForms::Decapsulate {
            encapsulated_key_form: decap_key_form,
        } = ctx.expected_outputs(
            decap_plan,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: parameter_set.form_descriptor(),
                credential_form: candidate_cred.form_descriptor(),
                capsule_form: encap_out.capsule.form_descriptor(),
                identity_binding: project_binding_form(identity_binding),
            },
            decap_check,
        )?
        else {
            return Err(ctx.fail_provenance(
                decap_check,
                KemOutputSlot::EncapsulatedKey,
                KemOperation::Decapsulate,
                None,
            ));
        };
        let KemPortOutput::Decapsulate(decap_out) = ctx
            .invoke(
                decap_plan,
                KemPortInput::Decapsulate(KemDecapsulateInput {
                    parameter_set: parameter_set.clone(),
                    credential: candidate_cred,
                    capsule: encap_out.capsule.clone(),
                    identity_binding: identity_binding.clone(),
                }),
                decap_check,
            )
            .await?
        else {
            return Err(ctx.fail_conformance(
                decap_check,
                KemOutputSlot::EncapsulatedKey,
                KemOperation::Decapsulate,
                None,
            ));
        };
        let decap_key_view = decap_out
            .encapsulated_key
            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                accepted_form: decap_key_form,
            })
            .map_err(|_| {
                ctx.fail_conformance(
                    decap_check,
                    KemOutputSlot::EncapsulatedKey,
                    KemOperation::Decapsulate,
                    None,
                )
            })?;
        if decap_out.encapsulated_key.expose_for_custody().is_ok()
            || &decap_key_view.parameter_set_digest != setup_digest
        {
            return Err(ctx.fail_provenance(
                decap_check,
                KemOutputSlot::EncapsulatedKey,
                KemOperation::Decapsulate,
                None,
            ));
        }
        if !bool::from(
            encap_key_view
                .key_material
                .ct_eq(&decap_key_view.key_material),
        ) {
            return Err(ProducerShrinkFailure {
                error: KemProducerContractError::DecapsulatedKeyAgreementMismatch {
                    check: decap_check,
                    minimized_regression: ctx.reg(KemOperation::Decapsulate, None),
                },
                advanced_all: ctx.advanced_all,
            });
        }
    }
    Ok(())
}

async fn execute_single_producer_lifecycle(
    call_deps: &KemCallDeps,
    declaration: &KemMemberDeclaration,
    identity_scope: IdentityScope,
    sample_seed: u64,
    shrink_step: u32,
) -> ProducerStepOutcomeReturn {
    let identifier = declaration.identifier();
    let sampled = sample_strategy_at_step(
        arb_producer_lifecycle_sample(identifier, identity_scope),
        sample_seed,
        shrink_step,
    );
    let ctx = ProducerRoundCtx {
        call_deps,
        declaration,
        identifier,
        identity_scope,
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        sample_seed,
        shrink_step,
        advanced_all: sampled.advanced_all,
    };
    let setup_artifacts = run_setup_and_issue_checks(
        &ctx,
        sampled.value.setup_input,
        &sampled.value.identity_binding,
    )
    .await?;
    run_reissue_and_key_agreement_checks(
        &ctx,
        &setup_artifacts.parameter_set,
        &setup_artifacts.setup_digest,
        setup_artifacts.issued_credential,
        &sampled.value.identity_binding,
        sampled.value.coin_source,
    )
    .await?;
    Ok(sampled.advanced_all)
}

async fn execute_and_shrink_producer_case(
    call_deps: &KemCallDeps,
    declaration: &KemMemberDeclaration,
    identity_scope: IdentityScope,
    sample_seed: u64,
    initial_shrink_step: u32,
) -> ProducerCaseReturn {
    let mut best_error = match execute_single_producer_lifecycle(
        call_deps,
        declaration,
        identity_scope,
        sample_seed,
        initial_shrink_step,
    )
    .await
    {
        Ok(_) => return Ok(()),
        Err(failure) => failure.error,
    };

    for offset in 1..=MAX_PRODUCER_SHRINK_STEPS {
        let Some(next_step) = initial_shrink_step.checked_add(offset) else {
            break;
        };
        match execute_single_producer_lifecycle(
            call_deps,
            declaration,
            identity_scope,
            sample_seed,
            next_step,
        )
        .await
        {
            Ok(_) => break,
            Err(shrunk_failure) => {
                best_error = shrunk_failure.error;
                if !shrunk_failure.advanced_all {
                    break;
                }
            }
        }
    }
    Err(best_error)
}

/// Executes the reusable four-slot async `kem-port` producer contract suite across persisted regressions and seeded lifecycle cases (`CD-08`, `CR-08`).
pub fn run_kem_producer_contract<'a>(
    deps: &'a KemProducerContractDeps,
    params: KemProducerContractParams,
    payload: KemProducerContractPayload,
) -> KemProducerContractFuture<'a> {
    Box::pin(async move {
        let identifier = params.declaration.identifier();
        if params.cases_per_scope == 0 {
            return Err(KemProducerContractError::ZeroCasesRequested { identifier });
        }
        let regression_len = u32::try_from(payload.persisted_regressions.len())
            .map_err(|_| KemProducerContractError::ExecutionCountOverflow { identifier })?;
        let mut planned_total = regression_len;
        for _ in params.declaration.supported_scopes().as_slice() {
            planned_total = planned_total
                .checked_add(params.cases_per_scope)
                .ok_or(KemProducerContractError::ExecutionCountOverflow { identifier })?;
        }
        let _ = planned_total;
        let call_deps = KemCallDeps {
            members: BTreeMap::from([(identifier, Arc::clone(&deps.member))]),
        };
        let mut replayed_regressions: u32 = 0;
        let mut executed_cases: u32 = 0;

        for regression in payload.persisted_regressions {
            let scope = if params
                .declaration
                .admits_identity_scope(regression.identity_scope)
            {
                regression.identity_scope
            } else {
                params.declaration.supported_scopes().as_slice()[0]
            };
            execute_and_shrink_producer_case(
                &call_deps,
                &params.declaration,
                scope,
                regression.sample_seed,
                regression.shrink_step,
            )
            .await?;
            replayed_regressions = replayed_regressions
                .checked_add(1)
                .ok_or(KemProducerContractError::ExecutionCountOverflow { identifier })?;
            executed_cases = executed_cases
                .checked_add(1)
                .ok_or(KemProducerContractError::ExecutionCountOverflow { identifier })?;
        }

        for (scope_idx, &scope) in params
            .declaration
            .supported_scopes()
            .as_slice()
            .iter()
            .enumerate()
        {
            let scope_offset = u64::try_from(scope_idx).unwrap_or(0);
            for case_idx in 0..params.cases_per_scope {
                let sample_seed = params
                    .deterministic_seed
                    .wrapping_add(scope_offset.wrapping_mul(0x1_0000_u64))
                    .wrapping_add(u64::from(case_idx));
                execute_and_shrink_producer_case(
                    &call_deps,
                    &params.declaration,
                    scope,
                    sample_seed,
                    0,
                )
                .await?;
                executed_cases = executed_cases
                    .checked_add(1)
                    .ok_or(KemProducerContractError::ExecutionCountOverflow { identifier })?;
            }
        }

        let summary: KemProducerContractReturn = Ok(KemProducerContractSuccessReturn {
            identifier,
            replayed_regressions,
            executed_cases,
        });
        summary
    })
}
