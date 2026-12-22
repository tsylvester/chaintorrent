//! Portable packument and direct-port least-authority / single-use move recovery helpers for [`super::contract_runner::run_package_host_port_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use subtle::ConstantTimeEq as _;

use crate::call::{
    PackageHostCallParams, PackageHostRegisteredMember, PackageHostSingleUseFormMap,
};
use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasProductConstructorParamsOverrides, LoopbackHttpMethod,
    LoopbackInboundRequestView, LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor,
    LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams,
    LoopbackRegistryProductConstructorParamsOverrides, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostIdentifier, PackageHostInputSlot, PackageHostMemberDeclaration,
    PackageHostOperationKind, PortablePackumentProduct, PortablePackumentProductConstructorParams,
    PortablePackumentView, UpstreamRegistryAvailability, build_client_evidence_alias_product,
    build_loopback_registry_product,
};
use crate::error::{PackageHostDisposition, PackageHostError};
use crate::port::{
    PackageHostInput, PackageHostPortParams, PackageHostPortPayload, VerifiedPackageHostOutputView,
};

use super::contract_checks::{
    build_plan_params, check_assembled_packument_portability, invoke_expected_value_refusal,
    invoke_verified_call,
};
use super::interface::{
    PackageHostPortContractCheck, PackageHostPortContractDeps, PackageHostPortContractPayload,
    PackageHostPortContractViolation,
};

pub(super) async fn verify_packument_portability(
    deps: &PackageHostPortContractDeps,
    identifier: PackageHostIdentifier,
    declaration: &PackageHostMemberDeclaration,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
    payload: &PackageHostPortContractPayload,
) -> Result<usize, PackageHostPortContractViolation> {
    let check = PackageHostPortContractCheck::OfflineAndOnlinePackumentPortability;
    let mut verified_cases = 0_usize;

    let online_call = PackageHostCallParams {
        identifier,
        plan_params: build_plan_params(
            declaration,
            PackageHostOperationKind::SynthesizePortablePackument,
            default_policy,
            UpstreamRegistryAvailability::Available,
        ),
    };
    let online_prod =
        PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
            form_descriptor: online_call
                .port_params()
                .expected_input_forms()
                .packument_input,
            view: PortablePackumentView::SynthesisInput(payload.online_packument_input.clone()),
        })
        .map_err(|source| PackageHostPortContractViolation::SampleEncoding { check, source })?;
    let online_view = invoke_verified_call(
        deps,
        check,
        online_call,
        stage_key,
        payload.corpus.observed_at_unix_millis,
        PackageHostInput::SynthesizePortablePackument {
            packument_input: online_prod,
        },
    )
    .await?;
    let VerifiedPackageHostOutputView::AssembledPackument(online_assembled) = online_view else {
        return Err(PackageHostPortContractViolation::UnexpectedOutputView {
            check,
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
        });
    };
    if online_assembled.package_name != payload.online_packument_input.package_name
        || online_assembled.canonical_registry_host
            != payload.online_packument_input.canonical_registry_host
    {
        return Err(
            PackageHostPortContractViolation::PackumentPortabilityViolation {
                package_name: payload.online_packument_input.package_name.clone(),
                upstream_availability: UpstreamRegistryAvailability::Available,
            },
        );
    }
    check_assembled_packument_portability(
        &online_assembled,
        UpstreamRegistryAvailability::Available,
    )?;
    verified_cases = verified_cases.saturating_add(1);

    let outage_call = PackageHostCallParams {
        identifier,
        plan_params: build_plan_params(
            declaration,
            PackageHostOperationKind::SynthesizePortablePackument,
            default_policy,
            UpstreamRegistryAvailability::Outage,
        ),
    };
    let outage_prod =
        PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
            form_descriptor: outage_call
                .port_params()
                .expected_input_forms()
                .packument_input,
            view: PortablePackumentView::SynthesisInput(payload.offline_packument_input.clone()),
        })
        .map_err(|source| PackageHostPortContractViolation::SampleEncoding { check, source })?;
    let outage_view = invoke_verified_call(
        deps,
        check,
        outage_call,
        stage_key,
        payload.corpus.observed_at_unix_millis,
        PackageHostInput::SynthesizePortablePackument {
            packument_input: outage_prod,
        },
    )
    .await?;
    let VerifiedPackageHostOutputView::AssembledPackument(outage_assembled) = outage_view else {
        return Err(PackageHostPortContractViolation::UnexpectedOutputView {
            check,
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
        });
    };
    check_assembled_packument_portability(&outage_assembled, UpstreamRegistryAvailability::Outage)?;
    for (tag, target_ver) in &payload.offline_packument_input.source_dist_tags {
        if !payload
            .offline_packument_input
            .decryptable_versions
            .contains_key(target_ver)
            && outage_assembled.dist_tags.contains_key(tag)
        {
            return Err(
                PackageHostPortContractViolation::PackumentPortabilityViolation {
                    package_name: payload.offline_packument_input.package_name.clone(),
                    upstream_availability: UpstreamRegistryAvailability::Outage,
                },
            );
        }
    }
    verified_cases = verified_cases.saturating_add(1);

    let has_dangling = payload
        .offline_packument_input
        .source_dist_tags
        .values()
        .any(|v| {
            !payload
                .offline_packument_input
                .decryptable_versions
                .contains_key(v)
        });
    let dangling_input = if has_dangling {
        Some(&payload.offline_packument_input)
    } else {
        payload.corpus.dangling_online_packument_inputs.first()
    };
    if let Some(dangling_view) = dangling_input {
        let dangling_prod =
            PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
                form_descriptor: online_call
                    .port_params()
                    .expected_input_forms()
                    .packument_input,
                view: PortablePackumentView::SynthesisInput(dangling_view.clone()),
            })
            .map_err(|source| PackageHostPortContractViolation::SampleEncoding { check, source })?;
        let _ = invoke_expected_value_refusal(
            deps,
            check,
            online_call,
            stage_key,
            payload.corpus.observed_at_unix_millis,
            PackageHostInput::SynthesizePortablePackument {
                packument_input: dangling_prod,
            },
        )
        .await?;
        verified_cases = verified_cases.saturating_add(1);
    }
    Ok(verified_cases)
}

async fn assert_direct_value_refusal(
    registered: &PackageHostRegisteredMember,
    params: PackageHostPortParams,
    payload: PackageHostPortPayload,
) -> Result<PackageHostError, PackageHostPortContractViolation> {
    let check = PackageHostPortContractCheck::DirectPortLeastAuthorityAndRecovery;
    let operation_kind = params.plan_params.operation_kind;
    match registered.port().invoke(params, payload).await {
        Ok(_) => Err(PackageHostPortContractViolation::ExpectedRefusalAdmitted {
            check,
            operation_kind,
        }),
        Err(source) => {
            let actual = source.disposition();
            if actual != PackageHostDisposition::ValueRefusal {
                return Err(
                    PackageHostPortContractViolation::UnexpectedRefusalDisposition {
                        check,
                        expected: PackageHostDisposition::ValueRefusal,
                        actual,
                        source,
                    },
                );
            }
            Ok(source)
        }
    }
}

fn build_direct_secret_single_use() -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x5A_u8; 32]),
            },
        ))),
    })
}

fn build_direct_public_single_use() -> SingleUseWrapper {
    let public_su_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(public_su_form),
        material: Some(SingleUseMaterial::Public(vec![
            0x3C_u8;
            public_su_form
                .declared_byte_length()
        ])),
    })
}

pub(super) async fn verify_direct_port_authority_and_recovery(
    registered: &PackageHostRegisteredMember,
    declaration: &PackageHostMemberDeclaration,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
) -> Result<usize, PackageHostPortContractViolation> {
    let check = PackageHostPortContractCheck::DirectPortLeastAuthorityAndRecovery;
    let base_params = PackageHostPortParams {
        plan_params: build_plan_params(
            declaration,
            PackageHostOperationKind::ServeLoopbackRequest,
            default_policy,
            UpstreamRegistryAvailability::Available,
        ),
    };
    let valid_ping = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: base_params.expected_input_forms().loopback_request,
        view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
            method: LoopbackHttpMethod::Get,
            route: LoopbackRegistryRoute::ReadinessPing,
            raw_byte_length: 41,
        }),
    })
    .map_err(|source| PackageHostPortContractViolation::SampleEncoding { check, source })?;
    let mut verified_cases = 0_usize;

    for (slot, wrapper, expected_wrapper) in [
        (
            PackageHostInputSlot::LoopbackInboundRequest,
            build_direct_secret_single_use(),
            build_direct_secret_single_use(),
        ),
        (
            PackageHostInputSlot::AliasLookupQuery,
            build_direct_public_single_use(),
            build_direct_public_single_use(),
        ),
    ] {
        let expected_forms: PackageHostSingleUseFormMap =
            BTreeMap::from([(slot, wrapper.form_descriptor())]);
        let err = assert_direct_value_refusal(
            registered,
            base_params,
            PackageHostPortPayload {
                idempotency_key: stage_key,
                input: PackageHostInput::ServeLoopbackRequest {
                    loopback_request: valid_ping.clone(),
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
        let recovered_identical = moved_inputs
            .get(&slot)
            .is_some_and(|recovered| bool::from(recovered.ct_eq(&expected_wrapper)));
        if inspected_forms != expected_forms
            || actual_forms != expected_forms
            || !recovered_identical
        {
            return Err(
                PackageHostPortContractViolation::DirectPortSingleUseRecoveryMismatch {
                    expected_forms,
                    actual_forms,
                },
            );
        }
        verified_cases = verified_cases.saturating_add(1);
    }

    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let _ = assert_direct_value_refusal(
        registered,
        base_params,
        PackageHostPortPayload {
            idempotency_key: saga_key,
            input: PackageHostInput::ServeLoopbackRequest {
                loopback_request: valid_ping.clone(),
            },
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await?;
    verified_cases = verified_cases.saturating_add(1);

    let mut bad_scheme_params = base_params;
    bad_scheme_params.plan_params.commitment_scheme = CommitmentSchemeId::Blake3Bao1k;
    let _ = assert_direct_value_refusal(
        registered,
        bad_scheme_params,
        PackageHostPortPayload {
            idempotency_key: stage_key,
            input: PackageHostInput::ServeLoopbackRequest {
                loopback_request: valid_ping,
            },
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await?;
    verified_cases = verified_cases.saturating_add(1);

    let wrong_slot_input = PackageHostInput::ResolveClientEvidenceAlias {
        alias_lookup: build_client_evidence_alias_product(
            ClientEvidenceAliasProductConstructorParamsOverrides::default(),
        ),
    };
    let _ = assert_direct_value_refusal(
        registered,
        base_params,
        PackageHostPortPayload {
            idempotency_key: stage_key,
            input: wrong_slot_input,
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await?;
    verified_cases = verified_cases.saturating_add(1);

    let wrong_polarity_product =
        build_loopback_registry_product(LoopbackRegistryProductConstructorParamsOverrides {
            form_descriptor: Some(LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace: declaration.namespace(),
                authority_scope: declaration.authority_scope(),
            }),
            view: Some(LoopbackRegistryView::OutboundResponse(
                LoopbackOutboundResponseView::ReadinessAck {
                    namespace: declaration.namespace(),
                    authority_scope: declaration.authority_scope(),
                },
            )),
        });
    let _ = assert_direct_value_refusal(
        registered,
        base_params,
        PackageHostPortPayload {
            idempotency_key: stage_key,
            input: PackageHostInput::ServeLoopbackRequest {
                loopback_request: wrong_polarity_product,
            },
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await?;
    verified_cases = verified_cases.saturating_add(1);

    Ok(verified_cases)
}
