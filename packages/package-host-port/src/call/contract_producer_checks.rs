//! Pre-run admission, fingerprinting, loopback route alignment, and per-operation verification helpers for [`super::contract_producer`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::acceptance::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    accept_package_host,
};
use crate::declaration::{
    AliasLookupQueryView, AliasResolutionRecordView, AssembledPackumentView, CanonicalTarballUrl,
    CanonicalTarballUrlFromAliasParams, ClientEvidenceAliasProduct,
    ClientEvidenceAliasProductConstructorParams, ClientEvidenceAliasView,
    DecodePortablePackumentParams, EvaluateAliasCandidatesParams, LoopbackOutboundResponseView,
    LoopbackRegistryRoute, PackageAliasKey, PackageHostMemberDeclaration, PackageHostOperationKind,
    PackumentSynthesisInputView, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentView,
    SynthesizePortablePackumentParams, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParams,
};
use crate::port::{
    PackageHostInput, PackageHostOutput, PackageHostPortFingerprintParams, PackageHostPortParams,
    VerifiedPackageHostOutputView,
};

use super::contract_types::{execution_keys_for_run, plan_params_for};
use super::dispatch::call_package_host;
use super::interface::{
    PackageHostCallParams, PackageHostCallPayload, PackageHostContractRunnerDeps,
    PackageHostContractSeedCorpus, PackageHostContractViolation, PackageHostProducerContractCheck,
};

const FINGERPRINT_CONTEXT: &[u8] = b"package-host-port.producer_contract";

pub(super) fn verify_producer_corpus_coverage(
    declaration: &PackageHostMemberDeclaration,
    corpus: &PackageHostContractSeedCorpus,
) -> Result<(), PackageHostContractViolation> {
    if corpus.loopback_requests.is_empty() {
        return Err(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        });
    }
    for &policy in declaration.admitted_evidence_policies() {
        if corpus.alias_queries.get(&policy).is_none_or(Vec::is_empty) {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            });
        }
    }
    for availability in UpstreamRegistryAvailability::ALL {
        if corpus
            .packument_inputs
            .get(&availability)
            .is_none_or(Vec::is_empty)
        {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
            });
        }
    }
    Ok(())
}

pub(super) fn verify_pre_run_admission(
    declaration: &PackageHostMemberDeclaration,
    corpus: &PackageHostContractSeedCorpus,
) -> Result<(), PackageHostContractViolation> {
    let keys = execution_keys_for_run(&corpus.base_execution_key);
    let ceilings = [
        declaration.min_pre_parse_ceiling(),
        declaration.max_pre_parse_ceiling(),
    ];
    for ceiling in ceilings {
        for &policy in declaration.admitted_evidence_policies() {
            for availability in UpstreamRegistryAvailability::ALL {
                for operation_kind in PackageHostOperationKind::ALL {
                    let plan_params =
                        plan_params_for(declaration, operation_kind, ceiling, policy, availability);
                    let port_params = PackageHostPortParams { plan_params };
                    for &stage_key in &keys {
                        let _ = accept_package_host(
                            &PackageHostAcceptanceDeps,
                            PackageHostAcceptanceParams {
                                plan_params,
                                expected_namespace_id: plan_params.namespace.namespace_id_bytes32(),
                                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                                expected_inner_selections: declaration
                                    .fixed_inner_selections()
                                    .clone(),
                            },
                            PackageHostAcceptancePayload {
                                declaration,
                                input_forms: port_params.expected_input_forms(),
                                offered_single_use_forms: BTreeMap::new(),
                                stage_idempotency_key: Some(stage_key),
                            },
                        )
                        .map_err(|refusal| {
                            PackageHostContractViolation::DeclarationRejectedByAcceptance {
                                refusal,
                            }
                        })?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn check_fingerprints(
    operation_kind: PackageHostOperationKind,
    input: &PackageHostInput,
    output: &PackageHostOutput,
    corpus: &PackageHostContractSeedCorpus,
) -> Result<(), PackageHostContractViolation> {
    let fp_params = PackageHostPortFingerprintParams {
        secret: corpus.fingerprint_secret.as_ref(),
        digest_key: &corpus.fingerprint_digest_key,
        context: FINGERPRINT_CONTEXT,
    };
    let _ = input.fingerprint(fp_params).map_err(|source| {
        PackageHostContractViolation::FingerprintCheck {
            operation_kind,
            source,
        }
    })?;
    let _ = output.fingerprint(fp_params).map_err(|source| {
        PackageHostContractViolation::FingerprintCheck {
            operation_kind,
            source,
        }
    })?;
    Ok(())
}

pub(super) fn verify_assembled_packument_urls(
    assembled: &AssembledPackumentView,
    operation_kind: PackageHostOperationKind,
) -> Result<(), PackageHostContractViolation> {
    let violation = || PackageHostContractViolation::PortabilityOrEvidenceSemantics {
        check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
        operation_kind,
    };
    for (version, record) in &assembled.versions {
        let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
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
            return Err(violation());
        }
    }
    for target_ver in assembled.dist_tags.values() {
        if !assembled.versions.contains_key(target_ver) {
            return Err(violation());
        }
    }
    Ok(())
}

pub(super) fn verify_loopback_semantics(
    port_params: PackageHostPortParams,
    route: &LoopbackRegistryRoute,
    verified: &VerifiedPackageHostOutputView,
) -> Result<(), PackageHostContractViolation> {
    let violation = || PackageHostContractViolation::PortabilityOrEvidenceSemantics {
        check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
    };
    match (route, verified) {
        (
            LoopbackRegistryRoute::ReadinessPing,
            VerifiedPackageHostOutputView::LoopbackResponse(
                LoopbackOutboundResponseView::ReadinessAck {
                    namespace,
                    authority_scope,
                },
            ),
        ) => {
            if *namespace != port_params.plan_params.namespace
                || *authority_scope != port_params.plan_params.authority_scope
                || verified.verified_asset_binding().is_some()
            {
                return Err(violation());
            }
            Ok(())
        }
        (
            LoopbackRegistryRoute::Packument { package_name },
            VerifiedPackageHostOutputView::LoopbackResponse(
                LoopbackOutboundResponseView::PackumentServed {
                    package_name: out_pkg,
                    packument,
                },
            ),
        ) => {
            if out_pkg != package_name || verified.verified_asset_binding().is_some() {
                return Err(violation());
            }
            let decoded = packument
                .decode_receipt(DecodePortablePackumentParams {
                    accepted_form: packument.form_descriptor(),
                })
                .map_err(|_| violation())?;
            let PortablePackumentView::AssembledPackument(assembled) = decoded else {
                return Err(violation());
            };
            if assembled.package_name != *package_name {
                return Err(violation());
            }
            verify_assembled_packument_urls(
                &assembled,
                PackageHostOperationKind::ServeLoopbackRequest,
            )
        }
        (
            LoopbackRegistryRoute::Tarball { alias_key },
            VerifiedPackageHostOutputView::LoopbackResponse(
                LoopbackOutboundResponseView::TarballServed {
                    alias_key: out_key, ..
                },
            ),
        ) => {
            if out_key != alias_key || verified.verified_asset_binding().is_none() {
                return Err(violation());
            }
            Ok(())
        }
        (
            LoopbackRegistryRoute::ReadinessPing
            | LoopbackRegistryRoute::Packument { .. }
            | LoopbackRegistryRoute::Tarball { .. },
            VerifiedPackageHostOutputView::LoopbackResponse(_)
            | VerifiedPackageHostOutputView::AliasResolution(_)
            | VerifiedPackageHostOutputView::AssembledPackument(_),
        ) => Err(violation()),
    }
}

pub(super) async fn verify_alias_case(
    deps: &PackageHostContractRunnerDeps,
    corpus: &PackageHostContractSeedCorpus,
    call_params: PackageHostCallParams,
    stage_key: StageIdempotencyKey,
    query: &AliasLookupQueryView,
) -> Result<(), PackageHostContractViolation> {
    let op = PackageHostOperationKind::ResolveClientEvidenceAlias;
    let port_params = call_params.port_params();
    let expected_record = query
        .evaluate_candidates(EvaluateAliasCandidatesParams {
            namespace: call_params.plan_params.namespace,
            evidence_policy: call_params.plan_params.evidence_policy,
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: op,
            source,
        })?;

    let encode_query = |q: &AliasLookupQueryView| {
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: port_params.expected_input_forms().alias_lookup,
            view: ClientEvidenceAliasView::LookupQuery(q.clone()),
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: op,
            source,
        })
    };

    let input = PackageHostInput::ResolveClientEvidenceAlias {
        alias_lookup: encode_query(query)?,
    };
    let output = call_package_host(
        &deps.call_deps,
        call_params,
        PackageHostCallPayload {
            idempotency_key: stage_key,
            observed_at_unix_millis: corpus.observed_at_unix_millis,
            input: input.clone(),
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await
    .map_err(|source| PackageHostContractViolation::AcceptedCaseRefused {
        operation_kind: op,
        source,
    })?;
    if output.output_slot() != port_params.expected_output_slot() {
        return Err(PackageHostContractViolation::OutputFormMismatch {
            expected_slot: port_params.expected_output_slot(),
            actual_slot: output.output_slot(),
        });
    }
    let verified = output
        .decode_verified_output(port_params)
        .map_err(|source| PackageHostContractViolation::OutputConformance {
            operation_kind: op,
            source,
        })?;
    check_fingerprints(op, &input, &output, corpus)?;

    let expected_view = VerifiedPackageHostOutputView::AliasResolution(expected_record.clone());
    let expects_binding = match &expected_record {
        AliasResolutionRecordView::SelectedByClientEvidence { .. } => true,
        AliasResolutionRecordView::AbsentFromLedger { .. } => false,
    };
    if verified != expected_view || verified.verified_asset_binding().is_some() != expects_binding {
        return Err(
            PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                operation_kind: op,
            },
        );
    }

    if query.ledger_candidates.len() >= 2 {
        let mut reversed = query.clone();
        reversed.ledger_candidates.reverse();
        let rev_input = PackageHostInput::ResolveClientEvidenceAlias {
            alias_lookup: encode_query(&reversed)?,
        };
        let rev_out = call_package_host(
            &deps.call_deps,
            call_params,
            PackageHostCallPayload {
                idempotency_key: stage_key,
                observed_at_unix_millis: corpus.observed_at_unix_millis,
                input: rev_input,
                single_use_inputs: BTreeMap::new(),
            },
        )
        .await
        .map_err(|source| PackageHostContractViolation::AcceptedCaseRefused {
            operation_kind: op,
            source,
        })?;
        let rev_verified = rev_out
            .decode_verified_output(port_params)
            .map_err(|source| PackageHostContractViolation::OutputConformance {
                operation_kind: op,
                source,
            })?;
        if rev_verified != verified {
            return Err(
                PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                    check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                    operation_kind: op,
                },
            );
        }
    }
    Ok(())
}

pub(super) async fn verify_packument_case(
    deps: &PackageHostContractRunnerDeps,
    corpus: &PackageHostContractSeedCorpus,
    call_params: PackageHostCallParams,
    stage_key: StageIdempotencyKey,
    synth_input: &PackumentSynthesisInputView,
) -> Result<(), PackageHostContractViolation> {
    let op = PackageHostOperationKind::SynthesizePortablePackument;
    let port_params = call_params.port_params();
    let expected_product = synth_input
        .synthesize_portable_packument(SynthesizePortablePackumentParams {
            namespace: call_params.plan_params.namespace,
            upstream_availability: call_params.plan_params.upstream_availability,
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: op,
            source,
        })?;
    let expected_decoded = expected_product
        .decode_receipt(DecodePortablePackumentParams {
            accepted_form: port_params.expected_output_forms().assembled_packument,
        })
        .map_err(|source| PackageHostContractViolation::SampleEncoding {
            operation_kind: op,
            source,
        })?;
    let PortablePackumentView::AssembledPackument(expected_assembled) = expected_decoded else {
        return Err(
            PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                operation_kind: op,
            },
        );
    };

    let product = PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
        form_descriptor: port_params.expected_input_forms().packument_input,
        view: PortablePackumentView::SynthesisInput(synth_input.clone()),
    })
    .map_err(|source| PackageHostContractViolation::SampleEncoding {
        operation_kind: op,
        source,
    })?;
    let input = PackageHostInput::SynthesizePortablePackument {
        packument_input: product,
    };
    let output = call_package_host(
        &deps.call_deps,
        call_params,
        PackageHostCallPayload {
            idempotency_key: stage_key,
            observed_at_unix_millis: corpus.observed_at_unix_millis,
            input: input.clone(),
            single_use_inputs: BTreeMap::new(),
        },
    )
    .await
    .map_err(|source| PackageHostContractViolation::AcceptedCaseRefused {
        operation_kind: op,
        source,
    })?;
    if output.output_slot() != port_params.expected_output_slot() {
        return Err(PackageHostContractViolation::OutputFormMismatch {
            expected_slot: port_params.expected_output_slot(),
            actual_slot: output.output_slot(),
        });
    }
    let verified = output
        .decode_verified_output(port_params)
        .map_err(|source| PackageHostContractViolation::OutputConformance {
            operation_kind: op,
            source,
        })?;
    check_fingerprints(op, &input, &output, corpus)?;

    let VerifiedPackageHostOutputView::AssembledPackument(ref assembled) = verified else {
        return Err(
            PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                operation_kind: op,
            },
        );
    };
    if verified.verified_asset_binding().is_some() || assembled != &expected_assembled {
        return Err(
            PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                operation_kind: op,
            },
        );
    }
    verify_assembled_packument_urls(assembled, op)
}
