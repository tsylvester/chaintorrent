//! Private in-memory `IPackageHostPort` test doubles for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    AliasResolutionRecordView, ClientEvidenceAliasProduct,
    ClientEvidenceAliasProductConstructorParams, ClientEvidenceAliasView,
    DecodeClientEvidenceAliasParams, DecodeLoopbackRegistryParams, DecodePortablePackumentParams,
    EvaluateAliasCandidatesParams, LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor,
    LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute,
    LoopbackRegistryView, PackageHostDeclarationError, PackageHostIdentifier,
    PackageIntegrityDigestConstructorParamsOverrides, PortablePackumentView,
    PreParseRequestCeilingConstructorParamsOverrides, SynthesizePortablePackumentParams,
    build_assembled_packument_view, build_loopback_registry_product,
    build_package_integrity_digest, build_portable_packument_product,
    build_pre_parse_request_ceiling,
};
use crate::error::{
    PackageHostError, PackumentSynthesisFailureReason, PostCustodyMemberErrorParams,
    PostCustodyPackageHostDisposition, PreEffectMemberErrorParams, PreEffectPackageHostDisposition,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams, SamplePackageHostMemberError,
};
use crate::port::{
    IPackageHostPort, PackageHostCallFuture, PackageHostInput, PackageHostOutput,
    PackageHostPortParams, PackageHostPortPayload,
};

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("ready future unexpectedly returned Poll::Pending"),
    }
}

fn pre_effect_decl_err(err: PackageHostDeclarationError) -> PackageHostError {
    PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::Declaration(err),
        unconsumed_single_use_inputs: BTreeMap::new(),
    })
}

#[derive(Clone, Copy, Debug)]
pub(super) enum TestPortFaultMode {
    Compliant,
    OpaquePreEffectMemberError,
    OpaquePostCustodyMemberError,
    PreParseSizeBoundsRefusal,
    WrongOutputSlot,
    WrongOutputFormDescriptor,
    OrderDependentAliasMismatch,
    WrongLoopbackRoute,
    CompetingRootsWithoutDetail,
    PreEffectDispositionOnMalformed,
    AdmitMalformedLoopbackAsOk,
}

pub(super) struct InMemoryTestPort {
    pub(super) mode: TestPortFaultMode,
}

impl InMemoryTestPort {
    pub(super) fn compliant() -> Arc<Self> {
        Arc::new(Self {
            mode: TestPortFaultMode::Compliant,
        })
    }

    pub(super) fn with_mode(mode: TestPortFaultMode) -> Arc<Self> {
        Arc::new(Self { mode })
    }
}

impl IPackageHostPort for InMemoryTestPort {
    fn invoke<'a>(
        &'a self,
        params: PackageHostPortParams,
        payload: PackageHostPortPayload,
    ) -> PackageHostCallFuture<'a> {
        let mode = self.mode;
        Box::pin(async move {
            match mode {
                TestPortFaultMode::OpaquePreEffectMemberError => {
                    return Err(PackageHostError::from_pre_effect_member(
                        PreEffectMemberErrorParams {
                            member: PackageHostIdentifier::Npm,
                            disposition: PreEffectPackageHostDisposition::PreEffectFailure,
                            source: Box::new(SamplePackageHostMemberError {
                                label: "opaque_pre_effect_test_error".to_owned(),
                            }),
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        },
                    ));
                }
                TestPortFaultMode::OpaquePostCustodyMemberError => {
                    return Err(PackageHostError::from_post_custody_member(
                        PostCustodyMemberErrorParams {
                            member: PackageHostIdentifier::Npm,
                            disposition: PostCustodyPackageHostDisposition::SettledPostEffect,
                            source: Box::new(SamplePackageHostMemberError {
                                label: "opaque_post_custody_test_error".to_owned(),
                            }),
                        },
                    ));
                }
                TestPortFaultMode::PreParseSizeBoundsRefusal => {
                    return Err(PackageHostError::from_pre_effect_refusal(
                        PreEffectRefusalErrorParams {
                            detail: PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
                                actual_bytes: 99_999,
                                ceiling: params.plan_params.pre_parse_ceiling,
                            },
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        },
                    ));
                }
                TestPortFaultMode::Compliant
                | TestPortFaultMode::WrongOutputSlot
                | TestPortFaultMode::WrongOutputFormDescriptor
                | TestPortFaultMode::OrderDependentAliasMismatch
                | TestPortFaultMode::WrongLoopbackRoute
                | TestPortFaultMode::CompetingRootsWithoutDetail
                | TestPortFaultMode::PreEffectDispositionOnMalformed
                | TestPortFaultMode::AdmitMalformedLoopbackAsOk => {}
            }

            let admitted = payload.admit_for_invocation(params)?;
            let out_forms = admitted.expected_output_forms;
            match admitted.input {
                PackageHostInput::ServeLoopbackRequest { loopback_request } => {
                    let decoded = loopback_request.decode_receipt(DecodeLoopbackRegistryParams {
                        accepted_form: admitted.input_forms.loopback_request,
                    });
                    let req = match decoded {
                        Ok(LoopbackRegistryView::InboundRequest(req)) => req,
                        Ok(LoopbackRegistryView::OutboundResponse(_)) => {
                            return Err(pre_effect_decl_err(
                                PackageHostDeclarationError::ViewDoesNotMatchForm,
                            ));
                        }
                        Err(err) => {
                            if matches!(mode, TestPortFaultMode::PreEffectDispositionOnMalformed) {
                                return Err(PackageHostError::from_pre_effect_member(
                                    PreEffectMemberErrorParams {
                                        member: PackageHostIdentifier::Npm,
                                        disposition:
                                            PreEffectPackageHostDisposition::PreEffectFailure,
                                        source: Box::new(SamplePackageHostMemberError {
                                            label: "wrong_disposition_on_malformed".to_owned(),
                                        }),
                                        unconsumed_single_use_inputs: BTreeMap::new(),
                                    },
                                ));
                            }
                            if matches!(mode, TestPortFaultMode::AdmitMalformedLoopbackAsOk) {
                                let ok_resp = LoopbackRegistryProduct::try_new(
                                    LoopbackRegistryProductConstructorParams {
                                        form_descriptor: out_forms.loopback_response,
                                        view: LoopbackRegistryView::OutboundResponse(
                                            LoopbackOutboundResponseView::ReadinessAck {
                                                namespace: params.plan_params.namespace,
                                                authority_scope: params.plan_params.authority_scope,
                                            },
                                        ),
                                    },
                                )
                                .map_err(pre_effect_decl_err)?;
                                return Ok(PackageHostOutput::LoopbackRequestServed {
                                    loopback_response: ok_resp,
                                });
                            }
                            return Err(pre_effect_decl_err(err));
                        }
                    };
                    if matches!(mode, TestPortFaultMode::WrongOutputSlot) {
                        let assembled_packument = build_portable_packument_product(
                            crate::declaration::PortablePackumentProductConstructorParamsOverrides {
                                form_descriptor: Some(out_forms.assembled_packument),
                                view: Some(PortablePackumentView::AssembledPackument(
                                    build_assembled_packument_view(Default::default()),
                                )),
                            },
                        );
                        return Ok(PackageHostOutput::PortablePackumentSynthesized {
                            assembled_packument,
                        });
                    }
                    if matches!(mode, TestPortFaultMode::WrongOutputFormDescriptor) {
                        let bad_inbound = build_loopback_registry_product(
                            crate::declaration::LoopbackRegistryProductConstructorParamsOverrides {
                                form_descriptor: Some(LoopbackRegistryFormDescriptor::InboundRequest {
                                    namespace: params.plan_params.namespace,
                                    authority_scope: params.plan_params.authority_scope,
                                    pre_parse_ceiling: build_pre_parse_request_ceiling(
                                        PreParseRequestCeilingConstructorParamsOverrides::default(),
                                    ),
                                }),
                                ..Default::default()
                            },
                        );
                        return Ok(PackageHostOutput::LoopbackRequestServed {
                            loopback_response: bad_inbound,
                        });
                    }
                    let resp_view = match req.route {
                        LoopbackRegistryRoute::ReadinessPing => {
                            if matches!(mode, TestPortFaultMode::WrongLoopbackRoute) {
                                let packument = build_portable_packument_product(
                                    crate::declaration::PortablePackumentProductConstructorParamsOverrides {
                                        form_descriptor: Some(out_forms.assembled_packument),
                                        view: Some(PortablePackumentView::AssembledPackument(
                                            build_assembled_packument_view(Default::default()),
                                        )),
                                    },
                                );
                                LoopbackOutboundResponseView::PackumentServed {
                                    package_name: crate::declaration::build_package_name(
                                        Default::default(),
                                    ),
                                    packument,
                                }
                            } else {
                                LoopbackOutboundResponseView::ReadinessAck {
                                    namespace: params.plan_params.namespace,
                                    authority_scope: params.plan_params.authority_scope,
                                }
                            }
                        }
                        LoopbackRegistryRoute::Packument { package_name } => {
                            let packument = build_portable_packument_product(
                                crate::declaration::PortablePackumentProductConstructorParamsOverrides {
                                    form_descriptor: Some(out_forms.assembled_packument),
                                    view: Some(PortablePackumentView::AssembledPackument(
                                        build_assembled_packument_view(
                                            crate::declaration::AssembledPackumentViewOverrides {
                                                package_name: Some(package_name.clone()),
                                                ..Default::default()
                                            },
                                        ),
                                    )),
                                },
                            );
                            LoopbackOutboundResponseView::PackumentServed {
                                package_name,
                                packument,
                            }
                        }
                        LoopbackRegistryRoute::Tarball { alias_key } => {
                            LoopbackOutboundResponseView::TarballServed {
                                alias_key,
                                asset_root: build_ct_merkle_512_root(
                                    CtMerkle512RootConstructorParamsOverrides::default(),
                                ),
                                deployment_id: build_deployment_id(
                                    DeploymentIdConstructorParamsOverrides::default(),
                                ),
                                integrity: build_package_integrity_digest(
                                    PackageIntegrityDigestConstructorParamsOverrides::default(),
                                ),
                                tarball_bytes: b"verified-tarball-payload".to_vec(),
                            }
                        }
                    };
                    let loopback_response = LoopbackRegistryProduct::try_new(
                        LoopbackRegistryProductConstructorParams {
                            form_descriptor: out_forms.loopback_response,
                            view: LoopbackRegistryView::OutboundResponse(resp_view),
                        },
                    )
                    .map_err(pre_effect_decl_err)?;
                    Ok(PackageHostOutput::LoopbackRequestServed { loopback_response })
                }
                PackageHostInput::ResolveClientEvidenceAlias { alias_lookup } => {
                    let query = match alias_lookup
                        .decode_receipt(DecodeClientEvidenceAliasParams {
                            accepted_form: admitted.input_forms.alias_lookup,
                        })
                        .map_err(pre_effect_decl_err)?
                    {
                        ClientEvidenceAliasView::LookupQuery(query) => query,
                        ClientEvidenceAliasView::ResolutionRecord(_) => {
                            return Err(pre_effect_decl_err(
                                PackageHostDeclarationError::ViewDoesNotMatchForm,
                            ));
                        }
                    };
                    if matches!(mode, TestPortFaultMode::OrderDependentAliasMismatch)
                        && let Some(first) = query.ledger_candidates.first()
                    {
                        let record = AliasResolutionRecordView::SelectedByClientEvidence {
                            alias_key: query.alias_key,
                            asset_root: first.asset_root,
                            deployment_id: first.deployment_id.clone(),
                            evidence_kind:
                                crate::declaration::AliasEvidenceKind::VerifiedSignedStatement,
                        };
                        let alias_resolution = ClientEvidenceAliasProduct::try_new(
                            ClientEvidenceAliasProductConstructorParams {
                                form_descriptor: out_forms.alias_resolution,
                                view: ClientEvidenceAliasView::ResolutionRecord(record),
                            },
                        )
                        .map_err(pre_effect_decl_err)?;
                        return Ok(PackageHostOutput::ClientEvidenceAliasResolved {
                            alias_resolution,
                        });
                    }
                    let evaluated = query.evaluate_candidates(EvaluateAliasCandidatesParams {
                        namespace: params.plan_params.namespace,
                        evidence_policy: params.plan_params.evidence_policy,
                    });
                    match evaluated {
                        Ok(record) => {
                            let alias_resolution = ClientEvidenceAliasProduct::try_new(
                                ClientEvidenceAliasProductConstructorParams {
                                    form_descriptor: out_forms.alias_resolution,
                                    view: ClientEvidenceAliasView::ResolutionRecord(record),
                                },
                            )
                            .map_err(pre_effect_decl_err)?;
                            Ok(PackageHostOutput::ClientEvidenceAliasResolved { alias_resolution })
                        }
                        Err(PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots {
                            alias_key,
                            competing_roots,
                        }) => {
                            if matches!(mode, TestPortFaultMode::CompetingRootsWithoutDetail) {
                                return Err(PackageHostError::from_pre_effect_refusal(
                                    PreEffectRefusalErrorParams {
                                        detail: PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
                                            alias_key,
                                        },
                                        unconsumed_single_use_inputs: BTreeMap::new(),
                                    },
                                ));
                            }
                            Err(PackageHostError::from_pre_effect_refusal(
                                PreEffectRefusalErrorParams {
                                    detail:
                                        PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                                            alias_key,
                                            evidence_policy: params.plan_params.evidence_policy,
                                            competing_roots,
                                        },
                                    unconsumed_single_use_inputs: BTreeMap::new(),
                                },
                            ))
                        }
                        Err(other) => Err(pre_effect_decl_err(other)),
                    }
                }
                PackageHostInput::SynthesizePortablePackument { packument_input } => {
                    let input_view = match packument_input
                        .decode_receipt(DecodePortablePackumentParams {
                            accepted_form: admitted.input_forms.packument_input,
                        })
                        .map_err(pre_effect_decl_err)?
                    {
                        PortablePackumentView::SynthesisInput(view) => view,
                        PortablePackumentView::AssembledPackument(_) => {
                            return Err(pre_effect_decl_err(
                                PackageHostDeclarationError::ViewDoesNotMatchForm,
                            ));
                        }
                    };
                    match input_view.synthesize_portable_packument(
                        SynthesizePortablePackumentParams {
                            namespace: params.plan_params.namespace,
                            upstream_availability: params.plan_params.upstream_availability,
                        },
                    ) {
                        Ok(assembled_packument) => {
                            Ok(PackageHostOutput::PortablePackumentSynthesized {
                                assembled_packument,
                            })
                        }
                        Err(PackageHostDeclarationError::DistTagReferencesMissingVersion {
                            dist_tag,
                            referenced_version,
                        }) => Err(PackageHostError::from_pre_effect_refusal(
                            PreEffectRefusalErrorParams {
                                detail: PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                                    package_name: input_view.package_name,
                                    upstream_availability: params.plan_params.upstream_availability,
                                    reason: PackumentSynthesisFailureReason::DanglingDistTag {
                                        dist_tag,
                                        referenced_version,
                                    },
                                },
                                unconsumed_single_use_inputs: BTreeMap::new(),
                            },
                        )),
                        Err(other) => Err(pre_effect_decl_err(other)),
                    }
                }
            }
        })
    }
}
