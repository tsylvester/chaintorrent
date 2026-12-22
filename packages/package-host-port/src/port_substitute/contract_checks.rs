//! Shared call/refusal helpers, loopback readiness/serving check, and unregistered tarball check for [`super::contract_runner::run_package_host_port_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::call::{PackageHostCallParams, PackageHostCallPayload, call_package_host};
use crate::declaration::{
    AliasEvidencePolicy, AssembledPackumentView, CanonicalTarballUrl,
    CanonicalTarballUrlFromAliasParams, DecodePortablePackumentParams, LoopbackHttpMethod,
    LoopbackInboundRequestView, LoopbackOutboundResponseView, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostIdentifier, PackageHostMemberDeclaration, PackageHostOperationKind,
    PackageHostStagePlanParams, PortablePackumentView, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParams,
};
use crate::error::{PackageHostDisposition, PackageHostError};
use crate::port::{PackageHostInput, VerifiedPackageHostOutputView};

use super::interface::{
    PackageHostPortContractCheck, PackageHostPortContractDeps, PackageHostPortContractPayload,
    PackageHostPortContractViolation,
};

pub(super) fn build_plan_params(
    declaration: &PackageHostMemberDeclaration,
    operation_kind: PackageHostOperationKind,
    evidence_policy: AliasEvidencePolicy,
    upstream_availability: UpstreamRegistryAvailability,
) -> PackageHostStagePlanParams {
    PackageHostStagePlanParams {
        operation_kind,
        namespace: declaration.namespace(),
        authority_scope: declaration.authority_scope(),
        pre_parse_ceiling: declaration.min_pre_parse_ceiling(),
        evidence_policy,
        metadata_store_policy: declaration.metadata_store_policy(),
        dist_tags_trust: declaration.dist_tags_trust(),
        upstream_availability,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    }
}

pub(super) fn check_assembled_packument_portability(
    assembled: &AssembledPackumentView,
    upstream_availability: UpstreamRegistryAvailability,
) -> Result<(), PackageHostPortContractViolation> {
    for (version, record) in &assembled.versions {
        let alias_key =
            crate::declaration::PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                namespace: assembled.package_name.namespace(),
                package_name: assembled.package_name.clone(),
                version: version.clone(),
            });
        let expected_url =
            CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
                canonical_host: &assembled.canonical_registry_host,
                alias_key: &alias_key,
            });
        if record.canonical_tarball_url != expected_url {
            return Err(
                PackageHostPortContractViolation::PackumentPortabilityViolation {
                    package_name: assembled.package_name.clone(),
                    upstream_availability,
                },
            );
        }
    }
    for target_ver in assembled.dist_tags.values() {
        if !assembled.versions.contains_key(target_ver) {
            return Err(
                PackageHostPortContractViolation::PackumentPortabilityViolation {
                    package_name: assembled.package_name.clone(),
                    upstream_availability,
                },
            );
        }
    }
    Ok(())
}

pub(super) async fn invoke_verified_call(
    deps: &PackageHostPortContractDeps,
    check: PackageHostPortContractCheck,
    call_params: PackageHostCallParams,
    stage_key: StageIdempotencyKey,
    observed_at_unix_millis: u64,
    input: PackageHostInput,
) -> Result<VerifiedPackageHostOutputView, PackageHostPortContractViolation> {
    let output = call_package_host(
        &deps.call_deps,
        call_params,
        PackageHostCallPayload {
            idempotency_key: stage_key,
            observed_at_unix_millis,
            input,
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await
    .map_err(|source| PackageHostPortContractViolation::ExpectedSuccessRefused { check, source })?;
    output
        .decode_verified_output(call_params.port_params())
        .map_err(
            |source| PackageHostPortContractViolation::ExpectedSuccessRefused { check, source },
        )
}

pub(super) async fn invoke_expected_value_refusal(
    deps: &PackageHostPortContractDeps,
    check: PackageHostPortContractCheck,
    call_params: PackageHostCallParams,
    stage_key: StageIdempotencyKey,
    observed_at_unix_millis: u64,
    input: PackageHostInput,
) -> Result<PackageHostError, PackageHostPortContractViolation> {
    let operation_kind = call_params.plan_params.operation_kind;
    let res = call_package_host(
        &deps.call_deps,
        call_params,
        PackageHostCallPayload {
            idempotency_key: stage_key,
            observed_at_unix_millis,
            input,
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await;
    match res {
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

pub(super) async fn verify_loopback_readiness_and_serving(
    deps: &PackageHostPortContractDeps,
    identifier: PackageHostIdentifier,
    declaration: &PackageHostMemberDeclaration,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
    payload: &PackageHostPortContractPayload,
) -> Result<usize, PackageHostPortContractViolation> {
    let check = PackageHostPortContractCheck::LoopbackReadinessAndServing;
    let call_params = PackageHostCallParams {
        identifier,
        plan_params: build_plan_params(
            declaration,
            PackageHostOperationKind::ServeLoopbackRequest,
            default_policy,
            UpstreamRegistryAvailability::Available,
        ),
    };
    let inbound_form = call_params
        .port_params()
        .expected_input_forms()
        .loopback_request;
    let mut verified_cases = 0_usize;

    for method in [LoopbackHttpMethod::Get, LoopbackHttpMethod::Head] {
        let product = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: inbound_form,
            view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
                method,
                route: LoopbackRegistryRoute::ReadinessPing,
                raw_byte_length: 41,
            }),
        })
        .map_err(|source| PackageHostPortContractViolation::SampleEncoding { check, source })?;
        let view = invoke_verified_call(
            deps,
            check,
            call_params,
            stage_key,
            payload.corpus.observed_at_unix_millis,
            PackageHostInput::ServeLoopbackRequest {
                loopback_request: product,
            },
        )
        .await?;
        let VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::ReadinessAck {
                namespace,
                authority_scope,
            },
        ) = view
        else {
            return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                check,
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            });
        };
        if namespace != declaration.namespace() || authority_scope != declaration.authority_scope()
        {
            return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                check,
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            });
        }
        verified_cases = verified_cases.saturating_add(1);
    }

    let mut saw_packument = false;
    let mut saw_tarball = false;
    for req_view in &payload.corpus.loopback_requests {
        match &req_view.route {
            LoopbackRegistryRoute::ReadinessPing => {}
            LoopbackRegistryRoute::Packument { package_name } => {
                saw_packument = true;
                let product =
                    LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
                        form_descriptor: inbound_form,
                        view: LoopbackRegistryView::InboundRequest(req_view.clone()),
                    })
                    .map_err(|source| {
                        PackageHostPortContractViolation::SampleEncoding { check, source }
                    })?;
                let view = invoke_verified_call(
                    deps,
                    check,
                    call_params,
                    stage_key,
                    payload.corpus.observed_at_unix_millis,
                    PackageHostInput::ServeLoopbackRequest {
                        loopback_request: product,
                    },
                )
                .await?;
                let VerifiedPackageHostOutputView::LoopbackResponse(
                    LoopbackOutboundResponseView::PackumentServed {
                        package_name: out_pkg,
                        packument,
                    },
                ) = view
                else {
                    return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                        check,
                        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                    });
                };
                if &out_pkg != package_name {
                    return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                        check,
                        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                    });
                }
                let decoded_pack = packument
                    .decode_receipt(DecodePortablePackumentParams {
                        accepted_form: packument.form_descriptor(),
                    })
                    .map_err(|source| PackageHostPortContractViolation::SampleEncoding {
                        check,
                        source,
                    })?;
                let PortablePackumentView::AssembledPackument(assembled) = decoded_pack else {
                    return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                        check,
                        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                    });
                };
                check_assembled_packument_portability(
                    &assembled,
                    UpstreamRegistryAvailability::Available,
                )?;
                verified_cases = verified_cases.saturating_add(1);
            }
            LoopbackRegistryRoute::Tarball { alias_key } => {
                saw_tarball = true;
                let product =
                    LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
                        form_descriptor: inbound_form,
                        view: LoopbackRegistryView::InboundRequest(req_view.clone()),
                    })
                    .map_err(|source| {
                        PackageHostPortContractViolation::SampleEncoding { check, source }
                    })?;
                let view = invoke_verified_call(
                    deps,
                    check,
                    call_params,
                    stage_key,
                    payload.corpus.observed_at_unix_millis,
                    PackageHostInput::ServeLoopbackRequest {
                        loopback_request: product,
                    },
                )
                .await?;
                let VerifiedPackageHostOutputView::LoopbackResponse(
                    LoopbackOutboundResponseView::TarballServed {
                        alias_key: out_alias,
                        tarball_bytes,
                        ..
                    },
                ) = view
                else {
                    return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                        check,
                        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                    });
                };
                if &out_alias != alias_key || tarball_bytes.is_empty() {
                    return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                        check,
                        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                    });
                }
                verified_cases = verified_cases.saturating_add(1);
            }
        }
    }
    if !saw_packument || !saw_tarball {
        return Err(PackageHostPortContractViolation::EmptyFixtureCoverage { check });
    }
    Ok(verified_cases)
}

pub(super) async fn verify_unregistered_tarball_refusal(
    deps: &PackageHostPortContractDeps,
    identifier: PackageHostIdentifier,
    declaration: &PackageHostMemberDeclaration,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
    payload: &PackageHostPortContractPayload,
) -> Result<usize, PackageHostPortContractViolation> {
    let check = PackageHostPortContractCheck::UnregisteredAliasAndBoundaryRefusal;
    let call_params = PackageHostCallParams {
        identifier,
        plan_params: build_plan_params(
            declaration,
            PackageHostOperationKind::ServeLoopbackRequest,
            default_policy,
            UpstreamRegistryAvailability::Available,
        ),
    };
    let product = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: call_params
            .port_params()
            .expected_input_forms()
            .loopback_request,
        view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
            method: LoopbackHttpMethod::Get,
            route: LoopbackRegistryRoute::Tarball {
                alias_key: payload.unregistered_tarball_alias.clone(),
            },
            raw_byte_length: 96,
        }),
    })
    .map_err(|source| PackageHostPortContractViolation::SampleEncoding { check, source })?;
    let _ = invoke_expected_value_refusal(
        deps,
        check,
        call_params,
        stage_key,
        payload.corpus.observed_at_unix_millis,
        PackageHostInput::ServeLoopbackRequest {
            loopback_request: product,
        },
    )
    .await?;
    Ok(1)
}
