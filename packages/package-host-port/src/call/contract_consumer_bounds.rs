//! Outside-bound and single-use pre-effect move recovery check helpers for [`super::contract_consumer`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::{
    AliasEvidencePolicy, LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryView,
    MAX_PRE_PARSE_REQUEST_CEILING_BYTES, MIN_PRE_PARSE_REQUEST_CEILING_BYTES, PackageHostInputSlot,
    PackageHostMemberDeclaration, PackageHostOperationKind, PreParseRequestCeiling,
    PreParseRequestCeilingConstructorParams, UpstreamRegistryAvailability,
};
use crate::port::PackageHostInput;

use super::contract_consumer_checks::assert_value_refusal;
use super::contract_types::plan_params_for;
use super::interface::{
    PackageHostCallParams, PackageHostCallPayload, PackageHostConsumerContractCheck,
    PackageHostContractRunnerDeps, PackageHostContractRunnerParams, PackageHostContractSeedCorpus,
    PackageHostContractViolation, PackageHostSingleUseFormMap, SingleUseRecoveryCheckCounts,
};

pub(super) async fn run_outside_bound_checks(
    deps: &PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    declaration: &PackageHostMemberDeclaration,
    corpus: &PackageHostContractSeedCorpus,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
) -> Result<usize, PackageHostContractViolation> {
    let check = PackageHostConsumerContractCheck::OutsideDeclaredBound;
    let mut refusals = 0_usize;
    let min_bytes = declaration.min_pre_parse_ceiling().max_bytes();
    let max_bytes = declaration.max_pre_parse_ceiling().max_bytes();

    for candidate_bytes in [
        min_bytes
            .checked_sub(1)
            .filter(|&b| b >= MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
        max_bytes
            .checked_add(1)
            .filter(|&b| b <= MAX_PRE_PARSE_REQUEST_CEILING_BYTES),
    ]
    .into_iter()
    .flatten()
    {
        let bad_ceiling =
            PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
                max_bytes: candidate_bytes,
            })
            .map_err(|source| PackageHostContractViolation::SampleEncoding {
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                source,
            })?;
        let call_params = PackageHostCallParams {
            identifier: params.identifier,
            plan_params: plan_params_for(
                declaration,
                PackageHostOperationKind::ServeLoopbackRequest,
                bad_ceiling,
                default_policy,
                UpstreamRegistryAvailability::Available,
            ),
        };
        let product = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: call_params
                .port_params()
                .expected_input_forms()
                .loopback_request,
            view: LoopbackRegistryView::InboundRequest(corpus.loopback_requests[0].clone()),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source,
        })?;
        let _ = assert_value_refusal(
            deps,
            check,
            call_params,
            PackageHostCallPayload {
                idempotency_key: stage_key,
                observed_at_unix_millis: corpus.observed_at_unix_millis,
                input: PackageHostInput::ServeLoopbackRequest {
                    loopback_request: product,
                },
                single_use_inputs: BTreeMap::new(),
            },
        )
        .await?;
        refusals = refusals.saturating_add(1);
    }

    let plan_ceiling = declaration.min_pre_parse_ceiling();
    let alt_bytes = if plan_ceiling.max_bytes() < MAX_PRE_PARSE_REQUEST_CEILING_BYTES {
        plan_ceiling.max_bytes().saturating_add(1)
    } else {
        plan_ceiling.max_bytes().saturating_sub(1)
    };
    let alt_ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
        max_bytes: alt_bytes,
    })
    .map_err(|source| PackageHostContractViolation::SampleEncoding {
        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        source,
    })?;
    let call_params = PackageHostCallParams {
        identifier: params.identifier,
        plan_params: plan_params_for(
            declaration,
            PackageHostOperationKind::ServeLoopbackRequest,
            plan_ceiling,
            default_policy,
            UpstreamRegistryAvailability::Available,
        ),
    };
    let mismatched_product =
        LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: declaration.namespace(),
                authority_scope: declaration.authority_scope(),
                pre_parse_ceiling: alt_ceiling,
            },
            view: LoopbackRegistryView::InboundRequest(corpus.loopback_requests[0].clone()),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source,
        })?;
    let _ = assert_value_refusal(
        deps,
        check,
        call_params,
        PackageHostCallPayload {
            idempotency_key: stage_key,
            observed_at_unix_millis: corpus.observed_at_unix_millis,
            input: PackageHostInput::ServeLoopbackRequest {
                loopback_request: mismatched_product,
            },
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await?;
    refusals = refusals.saturating_add(1);
    Ok(refusals)
}

pub(super) async fn run_single_use_recovery_checks(
    deps: &PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    declaration: &PackageHostMemberDeclaration,
    corpus: &PackageHostContractSeedCorpus,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
) -> Result<SingleUseRecoveryCheckCounts, PackageHostContractViolation> {
    let check = PackageHostConsumerContractCheck::SingleUsePreEffectRecovery;
    let call_params = PackageHostCallParams {
        identifier: params.identifier,
        plan_params: plan_params_for(
            declaration,
            PackageHostOperationKind::ServeLoopbackRequest,
            declaration.min_pre_parse_ceiling(),
            default_policy,
            UpstreamRegistryAvailability::Available,
        ),
    };
    let valid_lb = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: call_params
            .port_params()
            .expected_input_forms()
            .loopback_request,
        view: LoopbackRegistryView::InboundRequest(corpus.loopback_requests[0].clone()),
    })
    .map_err(|source| PackageHostContractViolation::SampleEncoding {
        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        source,
    })?;

    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x5A_u8; 32]),
            },
        ))),
    });

    let public_su_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let public_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(public_su_form),
        material: Some(SingleUseMaterial::Public(vec![
            0x3C_u8;
            public_su_form
                .declared_byte_length()
        ])),
    });

    let mut refusals = 0_usize;
    let mut recovered_cases = 0_usize;
    for (slot, wrapper) in [
        (PackageHostInputSlot::LoopbackInboundRequest, secret_su),
        (PackageHostInputSlot::AliasLookupQuery, public_su),
    ] {
        let expected_forms: PackageHostSingleUseFormMap =
            BTreeMap::from([(slot, wrapper.form_descriptor())]);
        let err = assert_value_refusal(
            deps,
            check,
            call_params,
            PackageHostCallPayload {
                idempotency_key: stage_key,
                observed_at_unix_millis: corpus.observed_at_unix_millis,
                input: PackageHostInput::ServeLoopbackRequest {
                    loopback_request: valid_lb.clone(),
                },
                single_use_inputs: BTreeMap::from([(slot, wrapper)]),
            },
        )
        .await?;
        let inspected_forms = err.unconsumed_single_use_forms();
        let moved_inputs = err.into_unconsumed_single_use_inputs();
        let actual_forms: PackageHostSingleUseFormMap = moved_inputs
            .iter()
            .map(|(&s, w)| (s, w.form_descriptor()))
            .collect();
        if inspected_forms != expected_forms || actual_forms != expected_forms {
            return Err(PackageHostContractViolation::SingleUseRecoveryMismatch {
                expected_forms,
                actual_forms,
            });
        }
        refusals = refusals.saturating_add(1);
        recovered_cases = recovered_cases.saturating_add(1);
    }

    Ok(SingleUseRecoveryCheckCounts {
        refusals,
        recovered_cases,
    })
}
