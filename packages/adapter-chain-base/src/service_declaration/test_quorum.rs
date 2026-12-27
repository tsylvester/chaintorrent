//! Unit tests for `evaluate_base_probe_quorum` across TLS, reachability, chain-ID, contract-binding, capability-policy, quorum-readiness, declaration-invariant, and 2-of-3 success branches (`IC-05`, `LC-01`, `LC-03`, `FF-04`, `LI-01`, `R10`, `LC-11`, `LC08`, `S23`, `R-14`, `X33@v2`, `XA-04`, `XA-11@v2`).

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::declaration::{
    BaseRecipientArchiveEnvelopeForm, CHAIN_OPERATION_DECLARATIONS, ChainAccessScopeOverrides,
    ChainCrashRepetitionPolicy, ChainDeclarationError, ChainDeclaredEffect,
    DistinctBaseContractPairOverrides, REQUIRED_QUORUM_AGREEMENT_COUNT,
    ValidatedBasePricingPolicySet, build_chain_access_scope, build_distinct_base_contract_pair,
};
use chain_port::error::{
    BaseAdmittedReleaseForm, ServiceDeclarationRefusal, ValidInvalidContractBinding,
    ValidServiceDeclarationFailure, ValidServiceDeclarationRefusalParams,
    ValidUnreachableEndpointsParams, VerifiedQuorumReadinessDeficit,
    VerifiedQuorumReadinessDeficitConstructorParams, VerifiedUnreachableEndpoints,
};
use chain_port::ledger_views::{
    BaseCatalogPricingPolicy, BaseSettlementReferenceOverrides, ChainIdentifier,
    build_base_settlement_reference,
};
use chain_port::port::{
    ReadServiceDeclarationParamsOverrides, build_read_service_declaration_params,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier, build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::settings::{
    BASE_SEPOLIA_CHAIN_ID, BaseChainAdapterSettingsOverrides, BaseEndpointRole,
    HttpsRpcEndpointUrlConstructorParamsOverrides, build_base_chain_adapter_settings,
    build_https_rpc_endpoint_url,
};

use super::{
    BaseEndpointProbeError, BaseEndpointProbeErrorConstructorParamsOverrides,
    BaseEndpointProbeFailureKind, BaseEndpointProbeSnapshotOverrides, BaseProbeQuorumDeps,
    BaseProbeQuorumParamsOverrides, BaseProbeQuorumPayloadOverrides,
    build_base_endpoint_probe_error, build_base_endpoint_probe_snapshot,
    build_base_probe_quorum_params, build_base_probe_quorum_payload, evaluate_base_probe_quorum,
};

/// Covers: XA-11@v2, IC-05, XA-04, BRANCH-QUORUM-TLS-REJECTED
/// Contract: evaluate_base_probe_quorum fails closed with TlsProfileRejected if any endpoint reports TlsRejected (preserving opaque BaseEndpointProbeError source) or any snapshot reports a mismatched observed_tls_profile_form.
/// Arrange: two healthy snapshots paired once with a transport TlsRejected error and once with a snapshot reporting WebPkiBrowserEndpoint instead of PinnedMlDsa87Channel.
/// Act: invoke evaluate_base_probe_quorum on both payloads.
/// Assert: both return TlsProfileRejected { expected_profile_form: PinnedMlDsa87Channel }, and the transport case downcasts member_source to BaseEndpointProbeError.
#[test]
fn quorum_refuses_any_tls_rejected_error_or_observed_tls_profile_mismatch() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides::default());
    let tls_err =
        build_base_endpoint_probe_error(BaseEndpointProbeErrorConstructorParamsOverrides {
            failure_kind: Some(BaseEndpointProbeFailureKind::TlsRejected),
            http_status_code: Some(Some(495_u16)),
        });
    let healthy = build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides::default());
    let transport_payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![Ok(healthy.clone()), Ok(healthy.clone()), Err(tls_err)]),
    });
    let mismatched_tls_snapshot =
        build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
            observed_tls_profile_form: Some(
                TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            ),
            ..BaseEndpointProbeSnapshotOverrides::default()
        });
    let snapshot_payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![
            Ok(healthy.clone()),
            Ok(healthy),
            Ok(mismatched_tls_snapshot),
        ]),
    });

    // Act
    let transport_res = evaluate_base_probe_quorum(&deps, params.clone(), transport_payload);
    let snapshot_res = evaluate_base_probe_quorum(&deps, params, snapshot_payload);

    // Assert
    let expected = ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
        failure: ValidServiceDeclarationFailure::TlsProfileRejected {
            chain_identifier: ChainIdentifier::Base,
            expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        },
        member_source: None,
    });
    let transport_refusal = transport_res.expect_err("transport TLS rejection must fail closed");
    assert_eq!(transport_refusal, expected);
    assert_eq!(
        transport_refusal.downcast_member_source_ref::<BaseEndpointProbeError>(),
        Some(&tls_err)
    );

    let snapshot_refusal =
        snapshot_res.expect_err("snapshot TLS profile mismatch must fail closed");
    assert_eq!(snapshot_refusal, expected);
    assert!(snapshot_refusal.member_source().is_none());
} // quorum_refuses_any_tls_rejected_error_or_observed_tls_profile_mismatch

/// Covers: IC-05, XA-04, BRANCH-QUORUM-ALL-ENDPOINTS-UNREACHABLE
/// Contract: evaluate_base_probe_quorum returns EndpointUnreachable with configured_endpoint_count from settings, reachable_endpoint_count == 0, and the first probe error as opaque member_source when zero endpoints return Ok.
/// Arrange: three non-TLS probe errors (Unreachable, DeadlineElapsed, MalformedPayload).
/// Act: invoke evaluate_base_probe_quorum.
/// Assert: returns EndpointUnreachable { configured_endpoint_count: 3, reachable_endpoint_count: 0 } whose member_source downcasts to the first BaseEndpointProbeError.
#[test]
fn quorum_refuses_when_all_endpoints_are_unreachable_preserving_first_member_source() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides::default());
    let first_err =
        build_base_endpoint_probe_error(BaseEndpointProbeErrorConstructorParamsOverrides {
            failure_kind: Some(BaseEndpointProbeFailureKind::Unreachable),
            http_status_code: Some(Some(503_u16)),
        });
    let second_err =
        BaseEndpointProbeError::from_kind(BaseEndpointProbeFailureKind::DeadlineElapsed);
    let third_err =
        BaseEndpointProbeError::from_kind(BaseEndpointProbeFailureKind::MalformedPayload);
    let payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![Err(first_err), Err(second_err), Err(third_err)]),
    });

    // Act
    let result = evaluate_base_probe_quorum(&deps, params, payload);

    // Assert
    let expected = ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
        failure: ValidServiceDeclarationFailure::EndpointUnreachable {
            chain_identifier: ChainIdentifier::Base,
            counts: VerifiedUnreachableEndpoints::from_valid(ValidUnreachableEndpointsParams {
                configured_endpoint_count: NonZeroU8::new(3_u8).expect("3 is non-zero"),
            }),
        },
        member_source: None,
    });
    let refusal = result.expect_err("all-unreachable outcomes must fail closed");
    assert_eq!(refusal, expected);
    assert_eq!(
        refusal.downcast_member_source_ref::<BaseEndpointProbeError>(),
        Some(&first_err)
    );
} // quorum_refuses_when_all_endpoints_are_unreachable_preserving_first_member_source

/// Covers: IC-05, LC-01, BRANCH-QUORUM-CHAIN-ID-MISMATCH
/// Contract: evaluate_base_probe_quorum returns ChainIdMismatch carrying the observed chain ID when every reachable snapshot disagrees with settings.caip2_chain_id().
/// Arrange: two reachable snapshots reporting BASE_SEPOLIA_CHAIN_ID against BASE_MAINNET_CHAIN_ID settings plus one unreachable endpoint.
/// Act: invoke evaluate_base_probe_quorum.
/// Assert: returns ChainIdMismatch { expected_chain: Base, observed_chain_id: Some(BASE_SEPOLIA_CHAIN_ID) }.
#[test]
fn quorum_refuses_when_all_reachable_snapshots_mismatch_chain_id() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides::default());
    let wrong_chain_snap = build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
        observed_chain_id: Some(BASE_SEPOLIA_CHAIN_ID),
        ..BaseEndpointProbeSnapshotOverrides::default()
    });
    let payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![
            Ok(wrong_chain_snap.clone()),
            Ok(wrong_chain_snap),
            Err(BaseEndpointProbeError::from_kind(
                BaseEndpointProbeFailureKind::Unreachable,
            )),
        ]),
    });

    // Act
    let result = evaluate_base_probe_quorum(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: ChainIdentifier::Base,
                    observed_chain_id: Some(BASE_SEPOLIA_CHAIN_ID),
                },
                member_source: None,
            }
        ))
    );
} // quorum_refuses_when_all_reachable_snapshots_mismatch_chain_id

/// Covers: R-14, IC-05, BRANCH-QUORUM-CONTRACT-BINDING-INVALID
/// Contract: evaluate_base_probe_quorum returns ContractBindingInvalid with the offending 20-byte principal when every chain-ID-matching snapshot disagrees with settings Registry or AdapterRegistry.
/// Arrange: snapshots carrying a distinct but unexpected 20-byte Registry principal.
/// Act: invoke evaluate_base_probe_quorum.
/// Assert: returns ContractBindingInvalid { principal_form: EvmBytes20, contract_principal: Some(offending_principal) }.
#[test]
fn quorum_refuses_when_all_chain_matching_snapshots_misbind_contracts() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides::default());
    let offending = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x99_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let misbound_snap = build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
        registry_contract: Some(offending.clone()),
        ..BaseEndpointProbeSnapshotOverrides::default()
    });
    let payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![Ok(misbound_snap.clone()), Ok(misbound_snap)]),
    });

    // Act
    let result = evaluate_base_probe_quorum(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ContractBindingInvalid(
                    ValidInvalidContractBinding::RejectedPrincipal {
                        contract_principal: offending,
                    },
                ),
                member_source: None,
            }
        ))
    );
} // quorum_refuses_when_all_chain_matching_snapshots_misbind_contracts

/// Covers: LC-01, LC-03, FF-04, LI-01, R10, LC-11, LC08, S23, X33@v2, BRANCH-QUORUM-CAPABILITY-POLICY-VIOLATION
/// Contract: evaluate_base_probe_quorum refuses any Stage-1 Base capability policy violation across pricing, content terms, PQ key anchor, RIP-7212, delivery guard, unbounded supply, state-locked deployment ID, empty form sets, and insufficient head tier.
/// Arrange: a table of snapshots each violating one distinct Stage-1 Base capability invariant.
/// Act: invoke evaluate_base_probe_quorum on each violated snapshot set.
/// Assert: every case returns CapabilityPolicyViolation { release_form: Some(DualStage), hash_card_form: None, declaration_error: None }.
#[test]
fn quorum_refuses_every_stage_one_base_capability_policy_violation() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let settings_dogfood = build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides {
        pricing_policy_set: Some(ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof),
        ..BaseChainAdapterSettingsOverrides::default()
    });
    let params_dogfood = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides {
        settings: Some(settings_dogfood),
        ..BaseProbeQuorumParamsOverrides::default()
    });
    let default_params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides::default());
    let low_tier_head = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        settlement_tier: Some(SettlementTierIdentifier::Included),
        ..BaseSettlementReferenceOverrides::default()
    });
    let cases = vec![
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                admitted_pricing_policies: Some(BTreeSet::from([
                    BaseCatalogPricingPolicy::ProjectDogfoodFlowProof,
                ])),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            params_dogfood,
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                admitted_pricing_policies: Some(BTreeSet::from([
                    BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
                ])),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                confidential_paid_catalogs_disabled: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                requires_mandatory_content_terms: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                admitted_content_terms_forms: Some(BTreeSet::new()),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                requires_day_one_pq_key_commitment: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                requires_mldsa87_rotation_self_signature: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                rip7212_p256_attestation_verifier_enabled: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                direct_entitlement_transfer_and_approval_disabled: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                reentrancy_and_envelope_recording_enforced: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                dynamic_unbounded_supply_enabled: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                state_locked_deployment_id_allocation_enabled: Some(false),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                admitted_verifier_forms: Some(BTreeSet::new()),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                admitted_payment_asset_forms: Some(BTreeSet::new()),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params.clone(),
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                admitted_archive_envelope_forms: Some(BTreeSet::new()),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
        (
            default_params,
            build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
                observed_head_reference: Some(low_tier_head),
                ..BaseEndpointProbeSnapshotOverrides::default()
            }),
        ),
    ];

    // Act
    let mut results = Vec::with_capacity(cases.len());
    for (params, snap) in cases {
        let payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
            probe_outcomes: Some(vec![Ok(snap.clone()), Ok(snap)]),
        });
        results.push(evaluate_base_probe_quorum(&deps, params, payload));
    }

    // Assert
    let expected = ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
        failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
            release_form: Some(BaseAdmittedReleaseForm::DualStage),
            hash_card_form: None,
            declaration_error: None,
        },
        member_source: None,
    });
    for result in results {
        assert_eq!(result.as_ref(), Err(&expected));
    }
} // quorum_refuses_every_stage_one_base_capability_policy_violation

/// Covers: IC-05, XA-04, BRANCH-QUORUM-INSUFFICIENT-AGREEMENT
/// Contract: evaluate_base_probe_quorum returns QuorumReadinessInsufficient when only 1 endpoint is reachable or when reachable endpoints disagree on capability_consensus_key.
/// Arrange: (a) 1 valid snapshot + 2 unreachable errors, and (b) 2 valid snapshots with distinct admitted_archive_envelope_forms + 1 unreachable error.
/// Act: invoke evaluate_base_probe_quorum on both payloads.
/// Assert: both return QuorumReadinessInsufficient { configured_endpoint_count: 3, agreeing_endpoint_count: 1, required_endpoint_count: REQUIRED_QUORUM_AGREEMENT_COUNT }.
#[test]
fn quorum_refuses_single_reachable_or_split_quorum_with_insufficient_agreement() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides::default());
    let snap_a = build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides::default());
    let snap_b = build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
        admitted_archive_envelope_forms: Some(BTreeSet::from([
            BaseRecipientArchiveEnvelopeForm::BonehBoyenBls12_381AssetElGamal,
        ])),
        ..BaseEndpointProbeSnapshotOverrides::default()
    });
    let err = BaseEndpointProbeError::from_kind(BaseEndpointProbeFailureKind::Unreachable);
    let single_payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![Ok(snap_a.clone()), Err(err), Err(err)]),
    });
    let split_payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![Ok(snap_a), Ok(snap_b), Err(err)]),
    });

    // Act
    let single_res = evaluate_base_probe_quorum(&deps, params.clone(), single_payload);
    let split_res = evaluate_base_probe_quorum(&deps, params, split_payload);

    // Assert
    let expected_deficit =
        VerifiedQuorumReadinessDeficit::try_new(VerifiedQuorumReadinessDeficitConstructorParams {
            configured_endpoint_count: 3_u8,
            agreeing_endpoint_count: 1_u8,
            required_endpoint_count: REQUIRED_QUORUM_AGREEMENT_COUNT,
        })
        .expect("1 of 3 agreeing endpoints is a valid quorum deficit");
    let expected = ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
        failure: ValidServiceDeclarationFailure::QuorumReadinessInsufficient {
            chain_identifier: ChainIdentifier::Base,
            deficit: expected_deficit,
        },
        member_source: None,
    });
    assert_eq!(single_res.as_ref(), Err(&expected));
    assert_eq!(split_res.as_ref(), Err(&expected));
} // quorum_refuses_single_reachable_or_split_quorum_with_insufficient_agreement

/// Covers: IC-05, XA-04, BRANCH-QUORUM-DECLARATION-INVARIANT-REFUSAL
/// Contract: evaluate_base_probe_quorum preserves ChainDeclarationError unchanged inside DeclarationInvariantRejected when ChainMemberDeclaration::try_new fails.
/// Arrange: three agreeing Base mainnet snapshots paired with a required_access_scope bound to BASE_SEPOLIA_CHAIN_ID.
/// Act: invoke evaluate_base_probe_quorum.
/// Assert: returns DeclarationInvariantRejected { declaration_error: ChainDeclarationError::MemberCaip2ChainIdMismatch }.
#[test]
fn quorum_preserves_chain_declaration_error_on_declaration_invariant_refusal() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let sepolia_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        caip2_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(BASE_SEPOLIA_CHAIN_ID),
            },
        )),
        ..ChainAccessScopeOverrides::default()
    });
    let params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides {
        request: Some(build_read_service_declaration_params(
            ReadServiceDeclarationParamsOverrides {
                required_access_scope: Some(sepolia_scope),
                ..ReadServiceDeclarationParamsOverrides::default()
            },
        )),
        ..BaseProbeQuorumParamsOverrides::default()
    });
    let payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides::default());

    // Act
    let result = evaluate_base_probe_quorum(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::DeclarationInvariantRejected {
                    chain_identifier: ChainIdentifier::Base,
                    declaration_error: ChainDeclarationError::MemberCaip2ChainIdMismatch,
                },
                member_source: None,
            }
        ))
    );
} // quorum_preserves_chain_declaration_error_on_declaration_invariant_refusal

/// Covers: IC-05, LC-01, LC-03, FF-04, LI-01, R10, LC-11, LC08, S23, R-14, X33@v2, XA-11@v2, BRANCH-QUORUM-ADMIT-SUCCESS
/// Contract: evaluate_base_probe_quorum admits 2-of-3 agreeing snapshots (even with 1 unreachable endpoint and adjacent block heights), selects the highest monotonic BaseSettlementReference, and binds all Stage-1 Base ChainMemberDeclaration invariants.
/// Arrange: two agreeing snapshots at block heights 200 and 205 (distinct URLs) plus one Unreachable endpoint error.
/// Act: invoke evaluate_base_probe_quorum.
/// Assert: returns Ok(ReadServiceDeclarationOutput) with observed_head_reference at height 205, ChainIdentifier::Base, ChainFormsIdentifier::Evm, CanonicalBytes64 deployment ID, CHAIN_OPERATION_DECLARATIONS, ReadOnlyExternalView, IdempotentReadOnlyQuery, and can_raise_post_admission_refusal == true.
#[test]
fn quorum_admits_two_of_three_agreement_with_highest_monotonic_head_reference() {
    // Arrange
    let deps = BaseProbeQuorumDeps {};
    let contracts = build_distinct_base_contract_pair(DistinctBaseContractPairOverrides::default());
    let params = build_base_probe_quorum_params(BaseProbeQuorumParamsOverrides::default());
    let head_200 = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(200),
        ..BaseSettlementReferenceOverrides::default()
    });
    let head_205 = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(205),
        ..BaseSettlementReferenceOverrides::default()
    });
    let snap_1 = build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
        endpoint: Some(build_https_rpc_endpoint_url(
            HttpsRpcEndpointUrlConstructorParamsOverrides {
                role: Some(BaseEndpointRole::QuorumRpc),
                url: Some("https://base-rpc-1.example.invalid".to_owned()),
            },
        )),
        observed_head_reference: Some(head_200),
        ..BaseEndpointProbeSnapshotOverrides::default()
    });
    let snap_2 = build_base_endpoint_probe_snapshot(BaseEndpointProbeSnapshotOverrides {
        endpoint: Some(build_https_rpc_endpoint_url(
            HttpsRpcEndpointUrlConstructorParamsOverrides {
                role: Some(BaseEndpointRole::QuorumRpc),
                url: Some("https://base-rpc-2.example.invalid".to_owned()),
            },
        )),
        observed_head_reference: Some(head_205),
        ..BaseEndpointProbeSnapshotOverrides::default()
    });
    let payload = build_base_probe_quorum_payload(BaseProbeQuorumPayloadOverrides {
        probe_outcomes: Some(vec![
            Ok(snap_1),
            Err(BaseEndpointProbeError::from_kind(
                BaseEndpointProbeFailureKind::Unreachable,
            )),
            Ok(snap_2),
        ]),
    });

    // Act
    let output = evaluate_base_probe_quorum(&deps, params, payload)
        .expect("2-of-3 agreeing Base snapshots must admit");

    // Assert
    assert_eq!(
        output.observed_head_reference,
        head_205.into_settlement_reference()
    );
    let decl = &output.member_declaration;
    assert_eq!(decl.identifier(), ChainIdentifier::Base);
    assert_eq!(decl.expected_chain_forms(), ChainFormsIdentifier::Evm);
    assert_eq!(
        decl.deployment_id_allocation_form(),
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(decl.operation_declarations(), &CHAIN_OPERATION_DECLARATIONS);
    assert_eq!(
        decl.declared_effect(),
        ChainDeclaredEffect::ReadOnlyExternalView
    );
    assert_eq!(
        decl.crash_repetition_policy(),
        ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery
    );
    assert!(decl.can_raise_post_admission_refusal());
    match decl.service_capabilities() {
        chain_port::declaration::ChainServiceCapabilities::Base(base_caps) => {
            assert_eq!(base_caps.registry_contract(), contracts.registry_contract());
        }
        chain_port::declaration::ChainServiceCapabilities::ChainPq(_) => {
            panic!("Base declaration must carry BaseServiceCapabilities");
        }
    }
} // quorum_admits_two_of_three_agreement_with_highest_monotonic_head_reference
