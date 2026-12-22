//! Accepted-forms and unaccepted-descriptor/scope check helpers for [`super::contract_consumer`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, AliasResolutionRecordView, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasView, LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor,
    LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams, LoopbackRegistryView,
    PackageHostDeclarationError, PackageHostMemberDeclaration, PackageHostOperationKind,
    PackageHostStagePlanParams, PortablePackumentFormDescriptor, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentView,
    SynthesizePortablePackumentParams, UpstreamRegistryAvailability,
};
use crate::error::{PackageHostDisposition, PackageHostError};
use crate::port::PackageHostInput;

use super::contract_types::plan_params_for;
use super::dispatch::call_package_host;
use super::interface::{
    PackageHostCallParams, PackageHostCallPayload, PackageHostConsumerContractCheck,
    PackageHostContractRunnerDeps, PackageHostContractRunnerParams, PackageHostContractSeedCorpus,
    PackageHostContractViolation,
};

pub(super) async fn assert_value_refusal(
    deps: &PackageHostContractRunnerDeps,
    check: PackageHostConsumerContractCheck,
    call_params: PackageHostCallParams,
    payload: PackageHostCallPayload,
) -> Result<PackageHostError, PackageHostContractViolation> {
    let op = call_params.plan_params.operation_kind;
    match call_package_host(&deps.call_deps, call_params, payload).await {
        Ok(_) => Err(
            PackageHostContractViolation::InvalidInputUnexpectedlyAdmitted {
                check,
                operation_kind: op,
            },
        ),
        Err(err) => {
            if err.disposition() != PackageHostDisposition::ValueRefusal {
                return Err(PackageHostContractViolation::WrongRefusalDisposition {
                    check,
                    expected: PackageHostDisposition::ValueRefusal,
                    actual: err.disposition(),
                    source: err,
                });
            }
            Ok(err)
        }
    }
}

pub(super) async fn run_accepted_forms_check(
    deps: &PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    declaration: &PackageHostMemberDeclaration,
    corpus: &PackageHostContractSeedCorpus,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
) -> Result<usize, PackageHostContractViolation> {
    let mut accepted_count = 0_usize;
    for ceiling in [
        declaration.min_pre_parse_ceiling(),
        declaration.max_pre_parse_ceiling(),
    ] {
        let call_params = PackageHostCallParams {
            identifier: params.identifier,
            plan_params: plan_params_for(
                declaration,
                PackageHostOperationKind::ServeLoopbackRequest,
                ceiling,
                default_policy,
                UpstreamRegistryAvailability::Available,
            ),
        };
        let port_params = call_params.port_params();
        let product = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: port_params.expected_input_forms().loopback_request,
            view: LoopbackRegistryView::InboundRequest(corpus.loopback_requests[0].clone()),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source,
        })?;
        let output = call_package_host(
            &deps.call_deps,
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
        .await
        .map_err(|source| PackageHostContractViolation::AcceptedCaseRefused {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source,
        })?;
        let _ = output
            .decode_verified_output(port_params)
            .map_err(|source| PackageHostContractViolation::OutputConformance {
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                source,
            })?;
        accepted_count = accepted_count.saturating_add(1);
    }

    for &policy in declaration.admitted_evidence_policies() {
        let Some(queries) = corpus.alias_queries.get(&policy) else {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            });
        };
        let call_params = PackageHostCallParams {
            identifier: params.identifier,
            plan_params: plan_params_for(
                declaration,
                PackageHostOperationKind::ResolveClientEvidenceAlias,
                declaration.min_pre_parse_ceiling(),
                policy,
                UpstreamRegistryAvailability::Available,
            ),
        };
        let port_params = call_params.port_params();
        let product =
            ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
                form_descriptor: port_params.expected_input_forms().alias_lookup,
                view: ClientEvidenceAliasView::LookupQuery(queries[0].clone()),
            })
            .map_err(|source| PackageHostContractViolation::SampleEncoding {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                source,
            })?;
        let output = call_package_host(
            &deps.call_deps,
            call_params,
            PackageHostCallPayload {
                idempotency_key: stage_key,
                observed_at_unix_millis: corpus.observed_at_unix_millis,
                input: PackageHostInput::ResolveClientEvidenceAlias {
                    alias_lookup: product,
                },
                single_use_inputs: BTreeMap::new(),
            },
        )
        .await
        .map_err(|source| PackageHostContractViolation::AcceptedCaseRefused {
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            source,
        })?;
        let _ = output
            .decode_verified_output(port_params)
            .map_err(|source| PackageHostContractViolation::OutputConformance {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                source,
            })?;
        accepted_count = accepted_count.saturating_add(1);
    }

    for availability in UpstreamRegistryAvailability::ALL {
        let Some(inputs) = corpus.packument_inputs.get(&availability) else {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
            });
        };
        let call_params = PackageHostCallParams {
            identifier: params.identifier,
            plan_params: plan_params_for(
                declaration,
                PackageHostOperationKind::SynthesizePortablePackument,
                declaration.max_pre_parse_ceiling(),
                default_policy,
                availability,
            ),
        };
        let port_params = call_params.port_params();
        let product =
            PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
                form_descriptor: port_params.expected_input_forms().packument_input,
                view: PortablePackumentView::SynthesisInput(inputs[0].clone()),
            })
            .map_err(|source| PackageHostContractViolation::SampleEncoding {
                operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
                source,
            })?;
        let output = call_package_host(
            &deps.call_deps,
            call_params,
            PackageHostCallPayload {
                idempotency_key: stage_key,
                observed_at_unix_millis: corpus.observed_at_unix_millis,
                input: PackageHostInput::SynthesizePortablePackument {
                    packument_input: product,
                },
                single_use_inputs: BTreeMap::new(),
            },
        )
        .await
        .map_err(|source| PackageHostContractViolation::AcceptedCaseRefused {
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
            source,
        })?;
        let _ = output
            .decode_verified_output(port_params)
            .map_err(|source| PackageHostContractViolation::OutputConformance {
                operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
                source,
            })?;
        accepted_count = accepted_count.saturating_add(1);
    }
    Ok(accepted_count)
}

pub(super) async fn run_unaccepted_descriptor_and_scope_checks(
    deps: &PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    declaration: &PackageHostMemberDeclaration,
    corpus: &PackageHostContractSeedCorpus,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
) -> Result<usize, PackageHostContractViolation> {
    let check = PackageHostConsumerContractCheck::UnacceptedDescriptorRefusal;
    let mut refusals = 0_usize;

    let lb_plan = plan_params_for(
        declaration,
        PackageHostOperationKind::ServeLoopbackRequest,
        declaration.min_pre_parse_ceiling(),
        default_policy,
        UpstreamRegistryAvailability::Available,
    );
    let alias_plan = plan_params_for(
        declaration,
        PackageHostOperationKind::ResolveClientEvidenceAlias,
        declaration.min_pre_parse_ceiling(),
        default_policy,
        UpstreamRegistryAvailability::Available,
    );
    let pack_plan = plan_params_for(
        declaration,
        PackageHostOperationKind::SynthesizePortablePackument,
        declaration.min_pre_parse_ceiling(),
        default_policy,
        UpstreamRegistryAvailability::Available,
    );

    let lb_call = PackageHostCallParams {
        identifier: params.identifier,
        plan_params: lb_plan,
    };
    let alias_call = PackageHostCallParams {
        identifier: params.identifier,
        plan_params: alias_plan,
    };
    let pack_call = PackageHostCallParams {
        identifier: params.identifier,
        plan_params: pack_plan,
    };

    let valid_lb = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: lb_call
            .port_params()
            .expected_input_forms()
            .loopback_request,
        view: LoopbackRegistryView::InboundRequest(corpus.loopback_requests[0].clone()),
    })
    .map_err(|source| PackageHostContractViolation::SampleEncoding {
        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        source,
    })?;
    let valid_alias_query = corpus
        .alias_queries
        .get(&default_policy)
        .and_then(|v| v.first())
        .ok_or(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
        })?;
    let valid_alias =
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: alias_call.port_params().expected_input_forms().alias_lookup,
            view: ClientEvidenceAliasView::LookupQuery(valid_alias_query.clone()),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            source,
        })?;
    let valid_pack_view = corpus
        .packument_inputs
        .get(&UpstreamRegistryAvailability::Available)
        .and_then(|v| v.first())
        .ok_or(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
        })?;
    let valid_pack = PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
        form_descriptor: pack_call
            .port_params()
            .expected_input_forms()
            .packument_input,
        view: PortablePackumentView::SynthesisInput(valid_pack_view.clone()),
    })
    .map_err(|source| PackageHostContractViolation::SampleEncoding {
        operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
        source,
    })?;

    let out_lb = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace: declaration.namespace(),
            authority_scope: declaration.authority_scope(),
        },
        view: LoopbackRegistryView::OutboundResponse(LoopbackOutboundResponseView::ReadinessAck {
            namespace: declaration.namespace(),
            authority_scope: declaration.authority_scope(),
        }),
    })
    .map_err(|source| PackageHostContractViolation::SampleEncoding {
        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        source,
    })?;
    let out_alias =
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                namespace: declaration.namespace(),
                evidence_policy: default_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            view: ClientEvidenceAliasView::ResolutionRecord(
                AliasResolutionRecordView::AbsentFromLedger {
                    alias_key: valid_alias_query.alias_key.clone(),
                },
            ),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            source,
        })?;
    let out_pack = valid_pack_view
        .synthesize_portable_packument(SynthesizePortablePackumentParams {
            namespace: declaration.namespace(),
            upstream_availability: UpstreamRegistryAvailability::Available,
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
            source,
        })?;

    let alt_policy = match default_policy {
        AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity => {
            AliasEvidencePolicy::SignedStatementOnly
        }
        AliasEvidencePolicy::SignedStatementOnly => {
            AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity
        }
    };
    let mismatched_policy_alias =
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: declaration.namespace(),
                evidence_policy: alt_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            view: ClientEvidenceAliasView::LookupQuery(valid_alias_query.clone()),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            source,
        })?;
    let mismatched_avail_pack =
        PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
            form_descriptor: PortablePackumentFormDescriptor::SynthesisInput {
                namespace: declaration.namespace(),
                metadata_store_policy: declaration.metadata_store_policy(),
                dist_tags_trust: declaration.dist_tags_trust(),
                upstream_availability: UpstreamRegistryAvailability::Outage,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            view: PortablePackumentView::SynthesisInput(valid_pack_view.clone()),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
            source,
        })?;
    let blake3_call = PackageHostCallParams {
        identifier: params.identifier,
        plan_params: PackageHostStagePlanParams {
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            ..lb_plan
        },
    };

    let bad_descriptor_cases = [
        (
            lb_call,
            PackageHostInput::ServeLoopbackRequest {
                loopback_request: out_lb,
            },
        ),
        (
            alias_call,
            PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: out_alias,
            },
        ),
        (
            pack_call,
            PackageHostInput::SynthesizePortablePackument {
                packument_input: out_pack,
            },
        ),
        (
            lb_call,
            PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: valid_alias,
            },
        ),
        (
            alias_call,
            PackageHostInput::SynthesizePortablePackument {
                packument_input: valid_pack,
            },
        ),
        (
            pack_call,
            PackageHostInput::ServeLoopbackRequest {
                loopback_request: valid_lb.clone(),
            },
        ),
        (
            blake3_call,
            PackageHostInput::ServeLoopbackRequest {
                loopback_request: valid_lb.clone(),
            },
        ),
        (
            alias_call,
            PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: mismatched_policy_alias,
            },
        ),
        (
            pack_call,
            PackageHostInput::SynthesizePortablePackument {
                packument_input: mismatched_avail_pack,
            },
        ),
    ];

    for (call_p, bad_input) in bad_descriptor_cases {
        let _ = assert_value_refusal(
            deps,
            check,
            call_p,
            PackageHostCallPayload {
                idempotency_key: stage_key,
                observed_at_unix_millis: corpus.observed_at_unix_millis,
                input: bad_input,
                single_use_inputs: BTreeMap::new(),
            },
        )
        .await?;
        refusals = refusals.saturating_add(1);
    }

    for policy in AliasEvidencePolicy::ALL {
        if !declaration.admitted_evidence_policies().contains(&policy) {
            let unadmitted_call = PackageHostCallParams {
                identifier: params.identifier,
                plan_params: plan_params_for(
                    declaration,
                    PackageHostOperationKind::ResolveClientEvidenceAlias,
                    declaration.min_pre_parse_ceiling(),
                    policy,
                    UpstreamRegistryAvailability::Available,
                ),
            };
            let unadmitted_product =
                ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
                    form_descriptor: unadmitted_call
                        .port_params()
                        .expected_input_forms()
                        .alias_lookup,
                    view: ClientEvidenceAliasView::LookupQuery(valid_alias_query.clone()),
                })
                .map_err(|source| {
                    PackageHostContractViolation::SampleEncoding {
                        operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                        source,
                    }
                })?;
            let _ = assert_value_refusal(
                deps,
                check,
                unadmitted_call,
                PackageHostCallPayload {
                    idempotency_key: stage_key,
                    observed_at_unix_millis: corpus.observed_at_unix_millis,
                    input: PackageHostInput::ResolveClientEvidenceAlias {
                        alias_lookup: unadmitted_product,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await?;
            refusals = refusals.saturating_add(1);
        }
    }

    for disallowed_scope in [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ] {
        let bad_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: disallowed_scope,
            correlation_id: *corpus.base_execution_key.correlation_id(),
            stage_identity_digest: *corpus.base_execution_key.stage_identity_digest(),
            issued_at_unix_millis: corpus.base_execution_key.issued_at_unix_millis(),
        })
        .map_err(|err| PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source: PackageHostDeclarationError::IdempotencyPrimitive(err),
        })?;
        let _ = assert_value_refusal(
            deps,
            check,
            lb_call,
            PackageHostCallPayload {
                idempotency_key: bad_key,
                observed_at_unix_millis: corpus.observed_at_unix_millis,
                input: PackageHostInput::ServeLoopbackRequest {
                    loopback_request: valid_lb.clone(),
                },
                single_use_inputs: BTreeMap::new(),
            },
        )
        .await?;
        refusals = refusals.saturating_add(1);
    }

    Ok(refusals)
}
