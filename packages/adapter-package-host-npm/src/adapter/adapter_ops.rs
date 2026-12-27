//! Admitted `IPackageHostPort` operation handlers (client-evidence alias lookup, portable packument synthesis, and loopback readiness/tarball/packument serving) for [`super`].

use std::collections::BTreeMap;

use package_host_port::declaration::{
    CanonicalRegistryHost, ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasView, DecodeClientEvidenceAliasParams, DecodeLoopbackRegistryParams,
    DecodePortablePackumentParams, EvaluateAliasCandidatesParams, LedgerAliasCandidate,
    LoopbackOutboundResponseView, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostDeclarationError, PackageHostOutputSlot, PackumentSynthesisInputView,
    PackumentVersionInput, PortablePackumentView, SynthesizePortablePackumentParams,
};
use package_host_port::error::{
    PackageHostDisposition, PackageHostError, PackumentSynthesisFailureReason,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};
use package_host_port::port::{
    AdmittedPackageHostInvocation, PackageHostInput, PackageHostOutput, PackageHostPortParams,
    PackageHostPortReturn,
};

use crate::error::{LocalNpmPackageHostErrorParams, NpmPackageHostError, NpmPackageHostLocalCause};

use super::adapter_impl::{emit_invoke_refused, emit_invoke_succeeded, local_err};
use super::http_wire::extract_package_json_from_verified_tarball;
use super::interface::NpmPackageHostAdapter;

fn map_packument_decl_reason(
    decl_err: &PackageHostDeclarationError,
    expected_host: CanonicalRegistryHost,
) -> PackumentSynthesisFailureReason {
    if let PackageHostDeclarationError::DistTagReferencesMissingVersion {
        dist_tag,
        referenced_version,
    } = decl_err
    {
        PackumentSynthesisFailureReason::DanglingDistTag {
            dist_tag: dist_tag.clone(),
            referenced_version: referenced_version.clone(),
        }
    } else if matches!(
        decl_err,
        PackageHostDeclarationError::InvalidCanonicalRegistryHost { .. }
            | PackageHostDeclarationError::InvalidCanonicalTarballUrl { .. }
            | PackageHostDeclarationError::TarballUrlMismatch
    ) {
        PackumentSynthesisFailureReason::NonCanonicalTarballHost { expected_host }
    } else {
        PackumentSynthesisFailureReason::NoDecryptableVersions
    }
}

impl NpmPackageHostAdapter {
    pub(super) async fn execute_admitted(
        &self,
        params: PackageHostPortParams,
        admitted: AdmittedPackageHostInvocation,
    ) -> PackageHostPortReturn {
        let stage_key = admitted.execution_key.into_stage_idempotency_key();
        match admitted.input {
            PackageHostInput::ResolveClientEvidenceAlias { alias_lookup } => {
                let decoded = match alias_lookup.decode_receipt(DecodeClientEvidenceAliasParams {
                    accepted_form: admitted.input_forms.alias_lookup,
                }) {
                    Ok(decoded) => decoded,
                    Err(decl_err) => {
                        let err = local_err(NpmPackageHostLocalCause::PortDeclaration(decl_err));
                        emit_invoke_refused(err.disposition(), err.category().name());
                        return Err(err.into_package_host_error());
                    }
                };
                let ClientEvidenceAliasView::LookupQuery(mut query) = decoded else {
                    let err = local_err(NpmPackageHostLocalCause::PortDeclaration(
                        PackageHostDeclarationError::ViewDoesNotMatchForm,
                    ));
                    emit_invoke_refused(err.disposition(), err.category().name());
                    return Err(err.into_package_host_error());
                };

                if let Some(stored) = match self
                    .lookup_resolution_entry(stage_key, &query.alias_key)
                    .await
                {
                    Ok(entry) => entry,
                    Err(err) => {
                        emit_invoke_refused(err.disposition(), err.category().name());
                        return Err(err.into_package_host_error());
                    }
                } {
                    let already_present = query.ledger_candidates.iter().any(|cand| {
                        cand.asset_root == stored.asset_root
                            && cand.deployment_id == stored.deployment_id
                    });
                    if !already_present {
                        query.ledger_candidates.push(LedgerAliasCandidate {
                            asset_root: stored.asset_root,
                            deployment_id: stored.deployment_id,
                            statement: stored.statement,
                        });
                    }
                }

                match query.evaluate_candidates(EvaluateAliasCandidatesParams {
                    namespace: params.plan_params.namespace,
                    evidence_policy: params.plan_params.evidence_policy,
                }) {
                    Ok(resolution_view) => {
                        let alias_resolution = match ClientEvidenceAliasProduct::try_new(
                            ClientEvidenceAliasProductConstructorParams {
                                form_descriptor: admitted.expected_output_forms.alias_resolution,
                                view: ClientEvidenceAliasView::ResolutionRecord(resolution_view),
                            },
                        ) {
                            Ok(prod) => prod,
                            Err(decl_err) => {
                                let err =
                                    local_err(NpmPackageHostLocalCause::PortDeclaration(decl_err));
                                emit_invoke_refused(err.disposition(), err.category().name());
                                return Err(err.into_package_host_error());
                            }
                        };
                        emit_invoke_succeeded(PackageHostOutputSlot::AliasResolutionRecord);
                        Ok(PackageHostOutput::ClientEvidenceAliasResolved { alias_resolution })
                    }
                    Err(PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots {
                        alias_key,
                        competing_roots,
                    }) => {
                        emit_invoke_refused(
                            PackageHostDisposition::ValueRefusal,
                            "competing_alias_roots",
                        );
                        Err(PackageHostError::from_pre_effect_refusal(
                            PreEffectRefusalErrorParams {
                                detail: PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                                    alias_key,
                                    evidence_policy: params.plan_params.evidence_policy,
                                    competing_roots,
                                },
                                unconsumed_single_use_inputs: BTreeMap::new(),
                            },
                        ))
                    }
                    Err(decl_err) => {
                        let err = local_err(NpmPackageHostLocalCause::PortDeclaration(decl_err));
                        emit_invoke_refused(err.disposition(), err.category().name());
                        Err(err.into_package_host_error())
                    }
                }
            }
            PackageHostInput::SynthesizePortablePackument { packument_input } => {
                let decoded = match packument_input.decode_receipt(DecodePortablePackumentParams {
                    accepted_form: admitted.input_forms.packument_input,
                }) {
                    Ok(decoded) => decoded,
                    Err(decl_err) => {
                        let err = local_err(NpmPackageHostLocalCause::PortDeclaration(decl_err));
                        emit_invoke_refused(err.disposition(), err.category().name());
                        return Err(err.into_package_host_error());
                    }
                };
                let PortablePackumentView::SynthesisInput(input_view) = decoded else {
                    let err = local_err(NpmPackageHostLocalCause::PortDeclaration(
                        PackageHostDeclarationError::ViewDoesNotMatchForm,
                    ));
                    emit_invoke_refused(err.disposition(), err.category().name());
                    return Err(err.into_package_host_error());
                };

                match input_view.synthesize_portable_packument(SynthesizePortablePackumentParams {
                    namespace: params.plan_params.namespace,
                    upstream_availability: params.plan_params.upstream_availability,
                }) {
                    Ok(assembled_packument) => {
                        emit_invoke_succeeded(PackageHostOutputSlot::AssembledPortablePackument);
                        Ok(PackageHostOutput::PortablePackumentSynthesized {
                            assembled_packument,
                        })
                    }
                    Err(decl_err) => {
                        let reason = map_packument_decl_reason(
                            &decl_err,
                            input_view.canonical_registry_host,
                        );
                        let err = local_err(NpmPackageHostLocalCause::PackumentSynthesis {
                            package_name: input_view.package_name,
                            upstream_availability: params.plan_params.upstream_availability,
                            reason,
                        });
                        emit_invoke_refused(err.disposition(), err.category().name());
                        Err(err.into_package_host_error())
                    }
                }
            }
            PackageHostInput::ServeLoopbackRequest { loopback_request } => {
                let decoded = match loopback_request.decode_receipt(DecodeLoopbackRegistryParams {
                    accepted_form: admitted.input_forms.loopback_request,
                }) {
                    Ok(decoded) => decoded,
                    Err(decl_err) => {
                        let err = local_err(NpmPackageHostLocalCause::PortDeclaration(decl_err));
                        emit_invoke_refused(err.disposition(), err.category().name());
                        return Err(err.into_package_host_error());
                    }
                };
                let LoopbackRegistryView::InboundRequest(req_view) = decoded else {
                    let err = local_err(NpmPackageHostLocalCause::PortDeclaration(
                        PackageHostDeclarationError::ViewDoesNotMatchForm,
                    ));
                    emit_invoke_refused(err.disposition(), err.category().name());
                    return Err(err.into_package_host_error());
                };

                let response_view = match req_view.route {
                    LoopbackRegistryRoute::ReadinessPing => {
                        LoopbackOutboundResponseView::ReadinessAck {
                            namespace: params.plan_params.namespace,
                            authority_scope: params.plan_params.authority_scope,
                        }
                    }
                    LoopbackRegistryRoute::Tarball { alias_key } => {
                        let entry = match self.lookup_resolution_entry(stage_key, &alias_key).await
                        {
                            Ok(Some(entry)) => entry,
                            Ok(None) => {
                                let err = local_err(NpmPackageHostLocalCause::UnregisteredAlias {
                                    alias_key,
                                });
                                emit_invoke_refused(err.disposition(), err.category().name());
                                return Err(err.into_package_host_error());
                            }
                            Err(err) => {
                                emit_invoke_refused(err.disposition(), err.category().name());
                                return Err(err.into_package_host_error());
                            }
                        };
                        let tarball_bytes = match self
                            .fetch_and_verify_tarball(stage_key, &alias_key, entry.asset_root)
                            .await
                        {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                emit_invoke_refused(err.disposition(), err.category().name());
                                return Err(err.into_package_host_error());
                            }
                        };
                        LoopbackOutboundResponseView::TarballServed {
                            alias_key,
                            asset_root: entry.asset_root,
                            deployment_id: entry.deployment_id,
                            integrity: entry.integrity,
                            tarball_bytes,
                        }
                    }
                    LoopbackRegistryRoute::Packument { package_name } => {
                        let entries = match self
                            .scan_package_resolution_entries(stage_key, &package_name)
                            .await
                        {
                            Ok(entries) => entries,
                            Err(err) => {
                                emit_invoke_refused(err.disposition(), err.category().name());
                                return Err(err.into_package_host_error());
                            }
                        };
                        if entries.is_empty() {
                            let err = local_err(NpmPackageHostLocalCause::PackumentSynthesis {
                                package_name,
                                upstream_availability: params.plan_params.upstream_availability,
                                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
                            });
                            emit_invoke_refused(err.disposition(), err.category().name());
                            return Err(err.into_package_host_error());
                        }
                        let mut decryptable_versions = BTreeMap::new();
                        let mut source_dist_tags = BTreeMap::new();
                        for entry in entries {
                            let tarball_bytes = match self
                                .fetch_and_verify_tarball(
                                    stage_key,
                                    &entry.alias_key,
                                    entry.asset_root,
                                )
                                .await
                            {
                                Ok(bytes) => bytes,
                                Err(err) => {
                                    emit_invoke_refused(err.disposition(), err.category().name());
                                    return Err(err.into_package_host_error());
                                }
                            };
                            let Some(package_json_bytes) =
                                extract_package_json_from_verified_tarball(&tarball_bytes)
                            else {
                                let err = local_err(NpmPackageHostLocalCause::PackumentSynthesis {
                                    package_name,
                                    upstream_availability: params.plan_params.upstream_availability,
                                    reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
                                });
                                emit_invoke_refused(err.disposition(), err.category().name());
                                return Err(err.into_package_host_error());
                            };
                            let version = entry.alias_key.version().clone();
                            for tag in entry.dist_tags {
                                source_dist_tags.insert(tag, version.clone());
                            }
                            decryptable_versions.insert(
                                version,
                                PackumentVersionInput {
                                    asset_root: entry.asset_root,
                                    deployment_id: entry.deployment_id,
                                    integrity: entry.integrity,
                                    package_json_bytes,
                                    statement: entry.statement,
                                },
                            );
                        }
                        let synth_input = PackumentSynthesisInputView {
                            package_name: package_name.clone(),
                            canonical_registry_host: self
                                .settings()
                                .canonical_registry_host()
                                .clone(),
                            decryptable_versions,
                            source_dist_tags,
                        };
                        let packument = match synth_input.synthesize_portable_packument(
                            SynthesizePortablePackumentParams {
                                namespace: params.plan_params.namespace,
                                upstream_availability: params.plan_params.upstream_availability,
                            },
                        ) {
                            Ok(prod) => prod,
                            Err(decl_err) => {
                                let reason = map_packument_decl_reason(
                                    &decl_err,
                                    self.settings().canonical_registry_host().clone(),
                                );
                                let err = local_err(NpmPackageHostLocalCause::PackumentSynthesis {
                                    package_name,
                                    upstream_availability: params.plan_params.upstream_availability,
                                    reason,
                                });
                                emit_invoke_refused(err.disposition(), err.category().name());
                                return Err(err.into_package_host_error());
                            }
                        };
                        LoopbackOutboundResponseView::PackumentServed {
                            package_name,
                            packument,
                        }
                    }
                };

                let loopback_response = match LoopbackRegistryProduct::try_new(
                    LoopbackRegistryProductConstructorParams {
                        form_descriptor: admitted.expected_output_forms.loopback_response,
                        view: LoopbackRegistryView::OutboundResponse(response_view),
                    },
                ) {
                    Ok(prod) => prod,
                    Err(decl_err) => {
                        let err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
                            cause: NpmPackageHostLocalCause::PortDeclaration(decl_err),
                            misrouted_single_use_inputs: BTreeMap::new(),
                        });
                        emit_invoke_refused(err.disposition(), err.category().name());
                        return Err(err.into_package_host_error());
                    }
                };
                emit_invoke_succeeded(PackageHostOutputSlot::LoopbackOutboundResponse);
                Ok(PackageHostOutput::LoopbackRequestServed { loopback_response })
            }
        }
    }
}
