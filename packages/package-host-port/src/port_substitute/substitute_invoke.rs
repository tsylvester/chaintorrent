//! [`IPackageHostPort`] implementation, outer-edge refusal builder, operation handlers, and direct `tracing::Instrument` telemetry for [`InMemoryPackageHostPortSubstitute`].

use std::collections::BTreeMap;
use std::sync::PoisonError;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use tracing::Instrument;

use crate::declaration::{
    ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasView, DecodeClientEvidenceAliasParams, DecodeLoopbackRegistryParams,
    DecodePortablePackumentParams, EvaluateAliasCandidatesParams, LoopbackOutboundResponseView,
    LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute,
    LoopbackRegistryView, MAX_ALIAS_CANDIDATE_ENTRIES, PackageHostDeclarationError,
    PackageHostInputSlot, PackageHostOperationKind, PackageNamespaceIdentifier,
    PackumentSynthesisInputView, PackumentVersionInput, PortablePackumentProduct,
    PortablePackumentView, SynthesizePortablePackumentParams, UpstreamRegistryAvailability,
};
use crate::error::{
    PackageHostError, PackageHostRefusalDetail, PackumentSynthesisFailureReason,
    PostCustodyMemberErrorParams, PreEffectMemberErrorParams, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};
use crate::port::{
    AdmittedPackageHostInvocation, IPackageHostPort, PackageHostCallFuture, PackageHostInput,
    PackageHostOutput, PackageHostPortParams, PackageHostPortPayload, PackageHostPortReturn,
};

use super::interface::{
    InMemoryPackageHostPortSubstitute, MAX_SUBSTITUTE_OBSERVED_OPERATIONS,
    PackageHostSubstituteOuterEdgeRefusal, PackageHostSubstituteState,
    SubstituteMemberAdapterError,
};
use super::substitute_errors::map_packument_synthesis_error;

fn record_operation(state: &mut PackageHostSubstituteState, op: PackageHostOperationKind) {
    state.invocation_count = state.invocation_count.saturating_add(1);
    if state.observed_operations.len() < MAX_SUBSTITUTE_OBSERVED_OPERATIONS {
        state.observed_operations.push(op);
    }
}

fn pre_effect_refusal(detail: PreEffectPackageHostRefusalDetail) -> PackageHostError {
    PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail,
        unconsumed_single_use_inputs: BTreeMap::new(),
    })
}

fn build_outer_edge_error(
    refusal: &PackageHostSubstituteOuterEdgeRefusal,
    single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
) -> PackageHostError {
    match refusal {
        PackageHostSubstituteOuterEdgeRefusal::PreEffectMember {
            member,
            disposition,
            message,
        } => PackageHostError::from_pre_effect_member(PreEffectMemberErrorParams {
            member: *member,
            disposition: *disposition,
            source: Box::new(SubstituteMemberAdapterError {
                message: message.clone(),
            }),
            unconsumed_single_use_inputs: single_use_inputs,
        }),
        PackageHostSubstituteOuterEdgeRefusal::PostCustodyMember {
            member,
            disposition,
            message,
        } => PackageHostError::from_post_custody_member(PostCustodyMemberErrorParams {
            member: *member,
            disposition: *disposition,
            source: Box::new(SubstituteMemberAdapterError {
                message: message.clone(),
            }),
        }),
        PackageHostSubstituteOuterEdgeRefusal::PreEffectRefusal(detail) => {
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: detail.clone(),
                unconsumed_single_use_inputs: single_use_inputs,
            })
        }
        PackageHostSubstituteOuterEdgeRefusal::ReplayedOutcome(outcome) => {
            PackageHostError::from_replayed_failure(ReplayedFailureErrorParams {
                outcome: outcome.clone(),
            })
        }
    }
}

fn emit_invoke_telemetry(result: &PackageHostPortReturn) {
    match result {
        Ok(output) => {
            tracing::info!(
                output_slot = output.output_slot().name(),
                "package_host_substitute_invoke_completed"
            );
        }
        Err(error) => {
            let disposition = error.disposition().name();
            let refusal_detail = error
                .refusal_detail()
                .map_or("member_source", PackageHostRefusalDetail::detail_name);
            tracing::warn!(
                disposition = disposition,
                refusal_detail = refusal_detail,
                "package_host_substitute_invoke_refused"
            );
        }
    }
}

impl InMemoryPackageHostPortSubstitute {
    fn execute_invoke_locked(
        &self,
        params: PackageHostPortParams,
        payload: PackageHostPortPayload,
    ) -> (
        PackageNamespaceIdentifier,
        UpstreamRegistryAvailability,
        PackageHostPortReturn,
    ) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let op = params.plan_params.operation_kind;
        let namespace = state.namespace;
        let upstream_availability = state.upstream_availability;
        record_operation(&mut state, op);

        if let Some(refusal) = state.outer_edge_refusal.as_ref() {
            let err = build_outer_edge_error(refusal, payload.single_use_inputs);
            state.refused_count = state.refused_count.saturating_add(1);
            return (namespace, upstream_availability, Err(err));
        }

        let admitted = match payload.admit_for_invocation(params) {
            Ok(admitted) => admitted,
            Err(err) => {
                state.refused_count = state.refused_count.saturating_add(1);
                return (namespace, upstream_availability, Err(err));
            }
        };

        let result = match &admitted.input {
            PackageHostInput::ServeLoopbackRequest { loopback_request } => {
                handle_loopback(&state, params, &admitted, loopback_request)
            }
            PackageHostInput::ResolveClientEvidenceAlias { alias_lookup } => {
                handle_alias(&state, params, &admitted, alias_lookup)
            }
            PackageHostInput::SynthesizePortablePackument { packument_input } => {
                handle_packument(params, &admitted, packument_input)
            }
        };

        match &result {
            Ok(PackageHostOutput::LoopbackRequestServed { .. }) => {
                state.served_loopback_count = state.served_loopback_count.saturating_add(1);
            }
            Ok(PackageHostOutput::ClientEvidenceAliasResolved { .. }) => {
                state.resolved_alias_count = state.resolved_alias_count.saturating_add(1);
            }
            Ok(PackageHostOutput::PortablePackumentSynthesized { .. }) => {
                state.synthesized_packument_count =
                    state.synthesized_packument_count.saturating_add(1);
            }
            Err(_) => {
                state.refused_count = state.refused_count.saturating_add(1);
            }
        }
        (namespace, upstream_availability, result)
    }
}

fn handle_loopback(
    state: &PackageHostSubstituteState,
    params: PackageHostPortParams,
    admitted: &AdmittedPackageHostInvocation,
    loopback_request: &LoopbackRegistryProduct,
) -> PackageHostPortReturn {
    let view = loopback_request
        .decode_receipt(DecodeLoopbackRegistryParams {
            accepted_form: admitted.input_forms.loopback_request,
        })
        .map_err(|err| {
            if let PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                actual_bytes,
                ..
            } = err
            {
                pre_effect_refusal(
                    PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
                        actual_bytes,
                        ceiling: params.plan_params.pre_parse_ceiling,
                    },
                )
            } else {
                pre_effect_refusal(PreEffectPackageHostRefusalDetail::Declaration(err))
            }
        })?;
    let LoopbackRegistryView::InboundRequest(req) = view else {
        return Err(pre_effect_refusal(
            PreEffectPackageHostRefusalDetail::Declaration(
                PackageHostDeclarationError::ViewDoesNotMatchForm,
            ),
        ));
    };

    let response_view = match req.route {
        LoopbackRegistryRoute::ReadinessPing => LoopbackOutboundResponseView::ReadinessAck {
            namespace: state.namespace,
            authority_scope: state.authority_scope,
        },
        LoopbackRegistryRoute::Packument { package_name } => {
            let effective_availability = match (
                state.upstream_availability,
                params.plan_params.upstream_availability,
            ) {
                (UpstreamRegistryAvailability::Outage, _)
                | (_, UpstreamRegistryAvailability::Outage) => UpstreamRegistryAvailability::Outage,
                (
                    UpstreamRegistryAvailability::Available,
                    UpstreamRegistryAvailability::Available,
                ) => UpstreamRegistryAvailability::Available,
            };
            let mut decryptable_versions = BTreeMap::new();
            for (alias_key, record) in &state.seeded_tarballs {
                if alias_key.package_name() == &package_name {
                    decryptable_versions.insert(
                        alias_key.version().clone(),
                        PackumentVersionInput {
                            asset_root: record.asset_root,
                            deployment_id: record.deployment_id.clone(),
                            integrity: record.integrity,
                            package_json_bytes: record.package_json_bytes.clone(),
                            statement: record.statement.clone(),
                        },
                    );
                }
            }
            if decryptable_versions.is_empty() {
                return Err(pre_effect_refusal(
                    PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                        package_name,
                        upstream_availability: effective_availability,
                        reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
                    },
                ));
            }
            let source_dist_tags = state
                .seeded_dist_tags
                .get(&package_name)
                .cloned()
                .unwrap_or_default();
            let synthesis_input = PackumentSynthesisInputView {
                package_name: package_name.clone(),
                canonical_registry_host: state.canonical_registry_host.clone(),
                decryptable_versions,
                source_dist_tags,
            };
            let packument = synthesis_input
                .synthesize_portable_packument(SynthesizePortablePackumentParams {
                    namespace: state.namespace,
                    upstream_availability: effective_availability,
                })
                .map_err(|err| {
                    pre_effect_refusal(map_packument_synthesis_error(
                        err,
                        &package_name,
                        &state.canonical_registry_host,
                        effective_availability,
                    ))
                })?;
            LoopbackOutboundResponseView::PackumentServed {
                package_name,
                packument,
            }
        }
        LoopbackRegistryRoute::Tarball { alias_key } => {
            let Some(record) = state.seeded_tarballs.get(&alias_key) else {
                return Err(pre_effect_refusal(
                    PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias { alias_key },
                ));
            };
            if record.simulate_root_mismatch {
                return Err(pre_effect_refusal(
                    PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
                        alias_key,
                        expected_root: record.asset_root,
                        deployment_id: record.deployment_id.clone(),
                    },
                ));
            }
            LoopbackOutboundResponseView::TarballServed {
                alias_key,
                asset_root: record.asset_root,
                deployment_id: record.deployment_id.clone(),
                integrity: record.integrity,
                tarball_bytes: record.tarball_bytes.clone(),
            }
        }
    };

    let loopback_response =
        LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: admitted.expected_output_forms.loopback_response,
            view: LoopbackRegistryView::OutboundResponse(response_view),
        })
        .map_err(|err| pre_effect_refusal(PreEffectPackageHostRefusalDetail::Declaration(err)))?;
    Ok(PackageHostOutput::LoopbackRequestServed { loopback_response })
}

fn handle_alias(
    state: &PackageHostSubstituteState,
    params: PackageHostPortParams,
    admitted: &AdmittedPackageHostInvocation,
    alias_lookup: &ClientEvidenceAliasProduct,
) -> PackageHostPortReturn {
    let view = alias_lookup
        .decode_receipt(DecodeClientEvidenceAliasParams {
            accepted_form: admitted.input_forms.alias_lookup,
        })
        .map_err(|err| pre_effect_refusal(PreEffectPackageHostRefusalDetail::Declaration(err)))?;
    let ClientEvidenceAliasView::LookupQuery(mut query) = view else {
        return Err(pre_effect_refusal(
            PreEffectPackageHostRefusalDetail::Declaration(
                PackageHostDeclarationError::ViewDoesNotMatchForm,
            ),
        ));
    };

    let mut merged = Vec::new();
    for candidate in query.ledger_candidates {
        if !merged.contains(&candidate) {
            merged.push(candidate);
        }
    }
    if let Some(seeded) = state.seeded_alias_candidates.get(&query.alias_key) {
        for candidate in seeded {
            if !merged.contains(candidate) {
                merged.push(candidate.clone());
            }
        }
    }
    if merged.len() > MAX_ALIAS_CANDIDATE_ENTRIES {
        return Err(pre_effect_refusal(
            PreEffectPackageHostRefusalDetail::Declaration(
                PackageHostDeclarationError::TooManyAliasCandidates {
                    actual_count: merged.len(),
                    max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
                },
            ),
        ));
    }
    query.ledger_candidates = merged;

    let record = query
        .evaluate_candidates(EvaluateAliasCandidatesParams {
            namespace: params.plan_params.namespace,
            evidence_policy: params.plan_params.evidence_policy,
        })
        .map_err(|err| {
            if let PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots {
                alias_key,
                competing_roots,
            } = err
            {
                pre_effect_refusal(PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                    alias_key,
                    evidence_policy: params.plan_params.evidence_policy,
                    competing_roots,
                })
            } else {
                pre_effect_refusal(PreEffectPackageHostRefusalDetail::Declaration(err))
            }
        })?;

    let alias_resolution =
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: admitted.expected_output_forms.alias_resolution,
            view: ClientEvidenceAliasView::ResolutionRecord(record),
        })
        .map_err(|err| pre_effect_refusal(PreEffectPackageHostRefusalDetail::Declaration(err)))?;
    Ok(PackageHostOutput::ClientEvidenceAliasResolved { alias_resolution })
}

fn handle_packument(
    params: PackageHostPortParams,
    admitted: &AdmittedPackageHostInvocation,
    packument_input: &PortablePackumentProduct,
) -> PackageHostPortReturn {
    let view = packument_input
        .decode_receipt(DecodePortablePackumentParams {
            accepted_form: admitted.input_forms.packument_input,
        })
        .map_err(|err| pre_effect_refusal(PreEffectPackageHostRefusalDetail::Declaration(err)))?;
    let PortablePackumentView::SynthesisInput(input) = view else {
        return Err(pre_effect_refusal(
            PreEffectPackageHostRefusalDetail::Declaration(
                PackageHostDeclarationError::ViewDoesNotMatchForm,
            ),
        ));
    };

    let assembled_packument = input
        .synthesize_portable_packument(SynthesizePortablePackumentParams {
            namespace: params.plan_params.namespace,
            upstream_availability: params.plan_params.upstream_availability,
        })
        .map_err(|err| {
            pre_effect_refusal(map_packument_synthesis_error(
                err,
                &input.package_name,
                &input.canonical_registry_host,
                params.plan_params.upstream_availability,
            ))
        })?;
    Ok(PackageHostOutput::PortablePackumentSynthesized {
        assembled_packument,
    })
}

impl IPackageHostPort for InMemoryPackageHostPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: PackageHostPortParams,
        payload: PackageHostPortPayload,
    ) -> PackageHostCallFuture<'a> {
        let (namespace, upstream_availability, result) =
            self.execute_invoke_locked(params, payload);
        let span = tracing::info_span!(
            "package_host_port_substitute_invoke",
            namespace = namespace.name(),
            operation_kind = params.plan_params.operation_kind.name(),
            upstream_availability = upstream_availability.name(),
        );
        Box::pin(
            async move {
                emit_invoke_telemetry(&result);
                result
            }
            .instrument(span),
        )
    }
}
