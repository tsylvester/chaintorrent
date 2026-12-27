//! Pre-fold read-only `Base` service-declaration reader with fail-closed pre-probe guards and `IBaseCapabilityProbePort` delegation for [`super`].

use chain_port::declaration::ChainOperation;
use chain_port::error::{
    BaseAdmittedReleaseForm, ServiceDeclarationRefusal, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams,
};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port::ReadServiceDeclarationFuture;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::key_commitment::TlsProfileDescriptorReceiptParams;

use super::interface::{
    BaseEndpointProbeParams, BaseEndpointProbePayload, BaseProbeQuorumDeps, BaseProbeQuorumParams,
    BaseProbeQuorumPayload, BaseServiceDeclarationDeps, BaseServiceDeclarationParams,
    BaseServiceDeclarationPayload,
};
use super::quorum::evaluate_base_probe_quorum_impl;

fn validate_preprobe_invariants(
    params: &BaseServiceDeclarationParams,
    payload: &BaseServiceDeclarationPayload,
) -> Option<ServiceDeclarationRefusal> {
    let settings_caip2 = params.settings.caip2_chain_id().as_caip2_chain_id();
    if params.request.expected_chain != ChainIdentifier::Base {
        return Some(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: ChainIdentifier::Base,
                    observed_chain_id: Some(params.settings.caip2_chain_id().chain_id()),
                },
                member_source: None,
            },
        ));
    }
    if &payload.request.expected_caip2_chain_id != settings_caip2 {
        return Some(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: ChainIdentifier::Base,
                    observed_chain_id: Some(payload.request.expected_caip2_chain_id.chain_id()),
                },
                member_source: None,
            },
        ));
    }

    let scope = &params.request.required_access_scope;
    if scope.chain_identifier() != ChainIdentifier::Base
        || scope.caip2_chain_id() != settings_caip2
        || !scope.admits_operation(ChainOperation::ReadServiceDeclaration)
    {
        return Some(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                    release_form: Some(BaseAdmittedReleaseForm::DualStage),
                    hash_card_form: None,
                    declaration_error: None,
                },
                member_source: None,
            },
        ));
    }
    if params.request.release_compatibility_form != ReleaseCompatibilitySetFormDescriptor::DualStage
    {
        return Some(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                    release_form: None,
                    hash_card_form: None,
                    declaration_error: None,
                },
                member_source: None,
            },
        ));
    }
    if let Some(release_set) = &payload.request.release_compatibility_set
        && release_set
            .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                accepted_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
            })
            .is_err()
    {
        return Some(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                    release_form: Some(BaseAdmittedReleaseForm::DualStage),
                    hash_card_form: None,
                    declaration_error: None,
                },
                member_source: None,
            },
        ));
    }

    let expected_tls_form = params.settings.tls_profile_form();
    if params.request.expected_tls_profile_form != expected_tls_form {
        return Some(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                    chain_identifier: ChainIdentifier::Base,
                    expected_profile_form: expected_tls_form,
                },
                member_source: None,
            },
        ));
    }
    if let Some(active_profile) = &payload.request.active_tls_profile
        && (active_profile.form_descriptor() != expected_tls_form
            || active_profile
                .decode_receipt(TlsProfileDescriptorReceiptParams {
                    accepted_form: expected_tls_form,
                })
                .is_err())
    {
        return Some(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                    chain_identifier: ChainIdentifier::Base,
                    expected_profile_form: expected_tls_form,
                },
                member_source: None,
            },
        ));
    }

    None
}

/// Pre-fold read-only Stage-1 `Base` service-declaration reader validating pre-probe invariants before probing every configured quorum RPC endpoint.
pub(super) fn read_base_service_declaration_impl<'a>(
    deps: BaseServiceDeclarationDeps<'a>,
    params: BaseServiceDeclarationParams,
    payload: BaseServiceDeclarationPayload,
) -> ReadServiceDeclarationFuture<'a> {
    if let Some(refusal) = validate_preprobe_invariants(&params, &payload) {
        return Box::pin(std::future::ready(Err(refusal)));
    }

    Box::pin(async move {
        let active_tls_profile = payload
            .request
            .active_tls_profile
            .unwrap_or_else(|| params.settings.tls_profile().clone());
        let expected_caip2_chain_id = params.settings.caip2_chain_id().clone();
        let contracts = params.settings.contracts().clone();
        let expected_tls_profile_form = params.settings.tls_profile_form();
        let call_deadline_millis = params.settings.retry_and_deadline().call_deadline_millis();
        let target_minimum_tier = params.request.target_minimum_tier;
        let observed_now_unix_seconds = payload.request.observed_now_unix_seconds;
        let endpoints = params.settings.rpc_endpoints().endpoints().to_vec();

        let mut probe_outcomes = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let probe_params = BaseEndpointProbeParams {
                endpoint,
                expected_caip2_chain_id: expected_caip2_chain_id.clone(),
                contracts: contracts.clone(),
                expected_tls_profile_form,
                call_deadline_millis,
                target_minimum_tier,
            };
            let probe_payload = BaseEndpointProbePayload {
                active_tls_profile: active_tls_profile.clone(),
                observed_now_unix_seconds,
            };
            let outcome = deps
                .probe_port
                .probe_base_endpoint(probe_params, probe_payload)
                .await;
            probe_outcomes.push(outcome);
        }

        evaluate_base_probe_quorum_impl(
            &BaseProbeQuorumDeps {},
            BaseProbeQuorumParams {
                settings: params.settings,
                request: params.request,
            },
            BaseProbeQuorumPayload { probe_outcomes },
        )
    })
}
