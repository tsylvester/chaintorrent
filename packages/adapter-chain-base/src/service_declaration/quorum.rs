//! Synchronous `2-of-3` quorum capability verification and Stage-1 `Base` [`ChainMemberDeclaration`] assembly for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::declaration::{
    BaseRecipientArchiveEnvelopeForm, BaseServiceCapabilities,
    BaseServiceCapabilitiesConstructorParams, CHAIN_OPERATION_DECLARATIONS,
    ChainCrashRepetitionPolicy, ChainDeclaredEffect, ChainMemberDeclaration,
    ChainMemberDeclarationConstructorParams, ChainServiceCapabilities,
    REQUIRED_QUORUM_AGREEMENT_COUNT,
};
use chain_port::error::{
    BaseAdmittedReleaseForm, OpaqueChainMemberSource, ServiceDeclarationRefusal,
    ValidInvalidContractBinding, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams, ValidUnreachableEndpointsParams,
    VerifiedQuorumReadinessDeficit, VerifiedQuorumReadinessDeficitConstructorParams,
    VerifiedUnreachableEndpoints, ZeroAgreeingQuorumReadinessParams,
};
use chain_port::ledger_views::{
    BaseCatalogPricingPolicy, BaseSettlementReference, ChainIdentifier,
};
use chain_port::port::{ReadServiceDeclarationOutput, ReadServiceDeclarationReturn};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use super::interface::{
    BaseCapabilityConsensusKey, BaseEndpointProbeError, BaseEndpointProbeFailureKind,
    BaseEndpointProbeSnapshot, BaseProbeQuorumDeps, BaseProbeQuorumParams, BaseProbeQuorumPayload,
};

fn satisfies_stage_one_base_capabilities(
    snapshot: &BaseEndpointProbeSnapshot,
    params: &BaseProbeQuorumParams,
) -> bool {
    let required_pricing = params.settings.admitted_pricing_policies();
    snapshot
        .admitted_pricing_policies()
        .contains(&BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)
        && required_pricing.is_subset(snapshot.admitted_pricing_policies())
        && snapshot.confidential_paid_catalogs_disabled()
        && snapshot.requires_mandatory_content_terms()
        && !snapshot.admitted_content_terms_forms().is_empty()
        && snapshot.requires_day_one_pq_key_commitment()
        && snapshot.requires_mldsa87_rotation_self_signature()
        && snapshot.rip7212_p256_attestation_verifier_enabled()
        && snapshot.direct_entitlement_transfer_and_approval_disabled()
        && snapshot.reentrancy_and_envelope_recording_enforced()
        && snapshot.dynamic_unbounded_supply_enabled()
        && snapshot.state_locked_deployment_id_allocation_enabled()
        && !snapshot.admitted_verifier_forms().is_empty()
        && !snapshot.admitted_payment_asset_forms().is_empty()
        && !snapshot.admitted_archive_envelope_forms().is_empty()
        && snapshot
            .observed_head_reference()
            .as_settlement_reference()
            .satisfies_minimum_tier(params.request.target_minimum_tier)
}

fn build_quorum_deficit_refusal(
    configured_endpoint_count: u8,
    agreeing_endpoint_count: u8,
) -> ServiceDeclarationRefusal {
    let bounded_agreeing = agreeing_endpoint_count.min(configured_endpoint_count);
    let deficit =
        VerifiedQuorumReadinessDeficit::try_new(VerifiedQuorumReadinessDeficitConstructorParams {
            configured_endpoint_count,
            agreeing_endpoint_count: bounded_agreeing,
            required_endpoint_count: REQUIRED_QUORUM_AGREEMENT_COUNT,
        })
        .unwrap_or_else(|_| {
            VerifiedQuorumReadinessDeficit::from_valid(ZeroAgreeingQuorumReadinessParams {
                configured_endpoint_count,
            })
        });
    ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
        failure: ValidServiceDeclarationFailure::QuorumReadinessInsufficient {
            chain_identifier: ChainIdentifier::Base,
            deficit,
        },
        member_source: None,
    })
}

/// Evaluates collected read-only `Base` endpoint probe outcomes under `2-of-3` quorum agreement (`IC-05`, `LC-01`, `LC-03`, `FF-04`, `LI-01`, `R10`, `LC-11`, `LC08`, `S23`, `R-14`, `X33@v2`, `XA-04`, `XA-11@v2`).
#[allow(clippy::result_large_err)]
pub(super) fn evaluate_base_probe_quorum_impl(
    _deps: &BaseProbeQuorumDeps,
    params: BaseProbeQuorumParams,
    payload: BaseProbeQuorumPayload,
) -> ReadServiceDeclarationReturn {
    let expected_tls_form = params.settings.tls_profile_form();
    let mut reachable: Vec<BaseEndpointProbeSnapshot> = Vec::new();
    let mut first_error: Option<BaseEndpointProbeError> = None;

    for outcome in payload.probe_outcomes {
        match outcome {
            Err(err) => {
                if err.failure_kind() == BaseEndpointProbeFailureKind::TlsRejected {
                    return Err(ServiceDeclarationRefusal::from_valid(
                        ValidServiceDeclarationRefusalParams {
                            failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                                chain_identifier: ChainIdentifier::Base,
                                expected_profile_form: expected_tls_form,
                            },
                            member_source: Some(Box::new(err)),
                        },
                    ));
                }
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
            Ok(snapshot) => {
                if snapshot.observed_tls_profile_form() != expected_tls_form {
                    return Err(ServiceDeclarationRefusal::from_valid(
                        ValidServiceDeclarationRefusalParams {
                            failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                                chain_identifier: ChainIdentifier::Base,
                                expected_profile_form: expected_tls_form,
                            },
                            member_source: None,
                        },
                    ));
                }
                reachable.push(snapshot);
            }
        }
    }

    let configured_count = params.settings.quorum_endpoint_count().endpoint_count();
    if reachable.is_empty() {
        let configured_nz = NonZeroU8::new(configured_count).unwrap_or(NonZeroU8::MIN);
        let member_source: Option<OpaqueChainMemberSource> = first_error.map(|err| {
            let boxed: OpaqueChainMemberSource = Box::new(err);
            boxed
        });
        return Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::EndpointUnreachable {
                    chain_identifier: ChainIdentifier::Base,
                    counts: VerifiedUnreachableEndpoints::from_valid(
                        ValidUnreachableEndpointsParams {
                            configured_endpoint_count: configured_nz,
                        },
                    ),
                },
                member_source,
            },
        ));
    }

    let expected_chain_id = params.settings.caip2_chain_id().chain_id();
    let first_observed_chain_id = reachable.first().map(|s| s.observed_chain_id());
    let chain_matching: Vec<BaseEndpointProbeSnapshot> = reachable
        .into_iter()
        .filter(|s| s.observed_chain_id() == expected_chain_id)
        .collect();
    if chain_matching.is_empty() {
        return Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: ChainIdentifier::Base,
                    observed_chain_id: first_observed_chain_id,
                },
                member_source: None,
            },
        ));
    }

    let first_offending_contract = chain_matching.first().map(|s| {
        if s.registry_contract() != params.settings.registry_contract() {
            s.registry_contract().clone()
        } else {
            s.adapter_registry_contract().clone()
        }
    });
    let contract_matching: Vec<BaseEndpointProbeSnapshot> = chain_matching
        .into_iter()
        .filter(|s| {
            s.registry_contract() == params.settings.registry_contract()
                && s.adapter_registry_contract() == params.settings.adapter_registry_contract()
        })
        .collect();
    if contract_matching.is_empty() {
        let binding = match first_offending_contract {
            Some(contract_principal) => {
                ValidInvalidContractBinding::RejectedPrincipal { contract_principal }
            }
            None => ValidInvalidContractBinding::UnconfiguredSlot {
                chain_identifier: ChainIdentifier::Base,
            },
        };
        return Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ContractBindingInvalid(binding),
                member_source: None,
            },
        ));
    }

    let policy_valid: Vec<BaseEndpointProbeSnapshot> = contract_matching
        .into_iter()
        .filter(|s| satisfies_stage_one_base_capabilities(s, &params))
        .collect();
    if policy_valid.is_empty() {
        return Err(ServiceDeclarationRefusal::from_valid(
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

    let mut groups: BTreeMap<BaseCapabilityConsensusKey, (usize, BaseSettlementReference)> =
        BTreeMap::new();
    for snapshot in policy_valid {
        let key = snapshot.capability_consensus_key();
        let head = *snapshot.observed_head_reference();
        match groups.get_mut(&key) {
            Some((count, best_head)) => {
                *count = count.checked_add(1).unwrap_or(usize::MAX);
                if head > *best_head {
                    *best_head = head;
                }
            }
            None => {
                let _ = groups.insert(key, (1_usize, head));
            }
        }
    }

    let mut best_entry: Option<(BaseCapabilityConsensusKey, usize, BaseSettlementReference)> = None;
    for (key, (count, head)) in groups {
        let is_better = match &best_entry {
            None => true,
            Some((_, best_count, best_head)) => {
                count > *best_count || (count == *best_count && head > *best_head)
            }
        };
        if is_better {
            best_entry = Some((key, count, head));
        }
    }

    let Some((winning_key, agreeing_usize, highest_head)) = best_entry else {
        return Err(build_quorum_deficit_refusal(configured_count, 0_u8));
    };
    let agreeing_u8 = u8::try_from(agreeing_usize).unwrap_or(u8::MAX);
    if agreeing_u8 < REQUIRED_QUORUM_AGREEMENT_COUNT {
        return Err(build_quorum_deficit_refusal(configured_count, agreeing_u8));
    }

    let base_caps = BaseServiceCapabilities::try_new(BaseServiceCapabilitiesConstructorParams {
        caip2_chain_id: params.settings.caip2_chain_id().as_caip2_chain_id().clone(),
        registry_contract: winning_key.registry_contract,
        adapter_registry_contract: winning_key.adapter_registry_contract,
        admitted_pricing_policies: winning_key.admitted_pricing_policies,
        confidential_paid_catalogs_disabled: winning_key.confidential_paid_catalogs_disabled,
        admitted_content_terms_forms: winning_key.admitted_content_terms_forms,
        requires_mandatory_content_terms: winning_key.requires_mandatory_content_terms,
        requires_day_one_pq_key_commitment: winning_key.requires_day_one_pq_key_commitment,
        requires_mldsa87_rotation_self_signature: winning_key
            .requires_mldsa87_rotation_self_signature,
        rip7212_p256_attestation_verifier_enabled: winning_key
            .rip7212_p256_attestation_verifier_enabled,
        direct_entitlement_transfer_and_approval_disabled: winning_key
            .direct_entitlement_transfer_and_approval_disabled,
        reentrancy_and_envelope_recording_enforced: winning_key
            .reentrancy_and_envelope_recording_enforced,
        dynamic_unbounded_supply_enabled: winning_key.dynamic_unbounded_supply_enabled,
        state_locked_deployment_id_allocation_enabled: winning_key
            .state_locked_deployment_id_allocation_enabled,
        admitted_verifier_forms: winning_key.admitted_verifier_forms,
        admitted_payment_asset_forms: winning_key.admitted_payment_asset_forms,
        tls_profile_form: winning_key.observed_tls_profile_form,
        quorum_endpoint_count: configured_count,
    })
    .map_err(|declaration_error| {
        ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
            failure: ValidServiceDeclarationFailure::DeclarationInvariantRejected {
                chain_identifier: ChainIdentifier::Base,
                declaration_error,
            },
            member_source: None,
        })
    })?;

    let admitted_archive_envelope_forms: BTreeSet<_> = winning_key
        .admitted_archive_envelope_forms
        .into_iter()
        .map(BaseRecipientArchiveEnvelopeForm::into_envelope_form)
        .collect();

    let member_declaration =
        ChainMemberDeclaration::try_new(ChainMemberDeclarationConstructorParams {
            identifier: ChainIdentifier::Base,
            access_scope: params.request.required_access_scope,
            service_capabilities: ChainServiceCapabilities::Base(base_caps),
            expected_chain_forms: ChainFormsIdentifier::Evm,
            deployment_id_allocation_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            admitted_archive_envelope_forms,
            operation_declarations: &CHAIN_OPERATION_DECLARATIONS,
            declared_effect: ChainDeclaredEffect::ReadOnlyExternalView,
            crash_repetition_policy: ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery,
            can_raise_post_admission_refusal: true,
        })
        .map_err(|declaration_error| {
            ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::DeclarationInvariantRejected {
                    chain_identifier: ChainIdentifier::Base,
                    declaration_error,
                },
                member_source: None,
            })
        })?;

    Ok(ReadServiceDeclarationOutput {
        member_declaration,
        observed_head_reference: highest_head.into_settlement_reference(),
    })
}
