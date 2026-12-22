//! Shared port-contract fixture builder and passing contract-runner verification over both `Provenance` and `MaintainerOauth` substitutes in [`super`].

use std::sync::Arc;

use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::call::{
    PublisherProofConsumerContractParamsOverrides, PublisherProofContractDeps,
    PublisherProofContractPayloadOverrides, PublisherProofProducerContractParamsOverrides,
    build_publisher_proof_consumer_contract_params, build_publisher_proof_contract_payload,
    build_publisher_proof_producer_contract_params, run_publisher_proof_consumer_contract,
    run_publisher_proof_producer_contract,
};
use crate::declaration::{
    MaintainerOauthEvidenceViewOverrides, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceView, PublisherProofIdentifier, PublisherProofPurpose,
    SigstoreProvenanceEvidenceViewOverrides, build_maintainer_oauth_evidence_view,
    build_publisher_proof_evidence_product, build_sigstore_provenance_evidence_view,
};

use super::contract_runner::run_publisher_proof_port_contract;
use super::interface::{
    InMemoryPublisherProofPortSubstitute, PublisherProofClaimSetOverrideParams,
    PublisherProofOuterEdgeScenario, PublisherProofPackageKey, PublisherProofPortRefusalScenario,
};
use super::interface_contract::{
    PublisherProofPortContractDeps, PublisherProofPortContractParams,
    PublisherProofPortContractPayload, PublisherProofPortContractRefusalCase,
    PublisherProofPortContractSuccessReturn, PublisherProofPortContractValidCase,
};
use super::mock::{
    PublisherProofPortContractParamsOverrides, PublisherProofPortContractPayloadOverrides,
    PublisherProofRecordedInvocationOverrides, PublisherProofSubstituteConstructorParamsOverrides,
    PublisherProofSubstituteSnapshotOverrides, build_in_memory_publisher_proof_port_substitute,
    build_publisher_proof_port_contract_deps, build_publisher_proof_port_contract_params,
    build_publisher_proof_port_contract_payload, build_publisher_proof_recorded_invocation,
    build_publisher_proof_substitute_snapshot, mock_run_publisher_proof_port_contract,
};
use super::test_harness::{
    declaration_for, deps_for_substitute, evidence_form_for, malformed_evidence,
    outer_edge_ports_for, plan_for, poll_ready, verification_token,
};

pub(super) fn build_contract_suite_for(
    identifier: PublisherProofIdentifier,
) -> (
    Arc<InMemoryPublisherProofPortSubstitute>,
    PublisherProofPortContractDeps,
    PublisherProofPortContractParams,
    PublisherProofPortContractPayload,
) {
    let decl = declaration_for(identifier);
    let substitute = Arc::new(build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides {
            declaration: Some(decl.clone()),
            ..Default::default()
        },
    ));
    let revoked_token = verification_token(b"REVOKED_OAUTH_TOKEN_CONTRACT_01");
    let _ = substitute.revoke_oauth_token(&revoked_token);
    let _ = substitute.revoke_package(PublisherProofPackageKey {
        package_namespace: "npm".to_owned(),
        package_name: "@chaintorrent/revoked-pkg".to_owned(),
    });
    let forged_bundle = b"forged-sigstore-bundle-fixture-01".to_vec();
    let _ = substitute.revoke_sigstore_bundle_bytes(&forged_bundle);

    let (valid_cases, refusal_cases) = match identifier {
        PublisherProofIdentifier::Provenance => {
            let explicit_view =
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                    github_oauth_token: Some(verification_token(b"VALID_GH_TOKEN_PROVENANCE_0001")),
                    ..Default::default()
                });
            let escrow_view =
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::EscrowClaim),
                    package_name: Some("@chaintorrent/escrow-pkg".to_owned()),
                    github_oauth_token: Some(verification_token(b"VALID_GH_TOKEN_PROVENANCE_0002")),
                    ..Default::default()
                });
            let _ =
                substitute.set_package_claim_set_override(PublisherProofClaimSetOverrideParams {
                    package: PublisherProofPackageKey {
                        package_namespace: escrow_view.package_namespace.clone(),
                        package_name: escrow_view.package_name.clone(),
                    },
                    claim_set_root: build_ct_merkle_512_root(
                        CtMerkle512RootConstructorParamsOverrides {
                            bytes: Some([0x6D_u8; MERKLE_ROOT_BYTE_LENGTH]),
                        },
                    ),
                    escrow_covered_version_count: 4,
                });
            let revoked_tok_view =
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                    github_oauth_token: Some(revoked_token),
                    ..Default::default()
                });
            let revoked_auth_view =
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                    package_name: Some("@chaintorrent/revoked-pkg".to_owned()),
                    ..Default::default()
                });
            let forged_view =
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                    sigstore_bundle_bytes: Some(forged_bundle),
                    ..Default::default()
                });
            let p_exp = plan_for(
                identifier,
                PublisherProofPurpose::ExplicitPublishing,
                explicit_view.claimant_principal.form_descriptor(),
            );
            let p_esc = plan_for(
                identifier,
                PublisherProofPurpose::EscrowClaim,
                escrow_view.claimant_principal.form_descriptor(),
            );
            let valid = vec![
                PublisherProofPortContractValidCase {
                    plan_params: p_exp,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                                explicit_view,
                            )),
                        },
                    ),
                    expected_min_covered_versions: 1,
                },
                PublisherProofPortContractValidCase {
                    plan_params: p_esc,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::SigstoreProvenance(escrow_view)),
                        },
                    ),
                    expected_min_covered_versions: 4,
                },
            ];
            let refusals = vec![
                PublisherProofPortContractRefusalCase {
                    scenario: PublisherProofPortRefusalScenario::RevokedOAuthToken,
                    plan_params: p_exp,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                                revoked_tok_view,
                            )),
                        },
                    ),
                },
                PublisherProofPortContractRefusalCase {
                    scenario: PublisherProofPortRefusalScenario::RevokedAuthority,
                    plan_params: p_exp,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                                revoked_auth_view,
                            )),
                        },
                    ),
                },
                PublisherProofPortContractRefusalCase {
                    scenario: PublisherProofPortRefusalScenario::ForgedEvidence,
                    plan_params: p_exp,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::SigstoreProvenance(forged_view)),
                        },
                    ),
                },
                PublisherProofPortContractRefusalCase {
                    scenario: PublisherProofPortRefusalScenario::MalformedEncoding,
                    plan_params: p_exp,
                    evidence: malformed_evidence(evidence_form_for(
                        identifier,
                        PublisherProofPurpose::ExplicitPublishing,
                        PrincipalIdFormDescriptor::EvmBytes20,
                    )),
                },
            ];
            (valid, refusals)
        }
        PublisherProofIdentifier::MaintainerOauth => {
            let escrow_view =
                build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::EscrowClaim),
                    upstream_attestation_presence: Some(
                        UpstreamAttestationPresence::RecordedAbsence,
                    ),
                    maintainer_oauth_token: Some(verification_token(
                        b"VALID_NPM_TOKEN_MAINTAINER_001",
                    )),
                    ..Default::default()
                });
            let explicit_view =
                build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                    upstream_attestation_presence: Some(
                        UpstreamAttestationPresence::SignedSourceStatement,
                    ),
                    maintainer_oauth_token: Some(verification_token(
                        b"VALID_NPM_TOKEN_MAINTAINER_002",
                    )),
                    ..Default::default()
                });
            let revoked_tok_view =
                build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::EscrowClaim),
                    maintainer_oauth_token: Some(revoked_token),
                    ..Default::default()
                });
            let revoked_auth_view =
                build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
                    purpose: Some(PublisherProofPurpose::EscrowClaim),
                    package_name: Some("@chaintorrent/revoked-pkg".to_owned()),
                    ..Default::default()
                });
            let p_esc = plan_for(
                identifier,
                PublisherProofPurpose::EscrowClaim,
                escrow_view.claimant_principal.form_descriptor(),
            );
            let p_exp = plan_for(
                identifier,
                PublisherProofPurpose::ExplicitPublishing,
                explicit_view.claimant_principal.form_descriptor(),
            );
            let valid = vec![
                PublisherProofPortContractValidCase {
                    plan_params: p_esc,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::MaintainerOauth(escrow_view)),
                        },
                    ),
                    expected_min_covered_versions: 1,
                },
                PublisherProofPortContractValidCase {
                    plan_params: p_exp,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::MaintainerOauth(explicit_view)),
                        },
                    ),
                    expected_min_covered_versions: 1,
                },
            ];
            let refusals = vec![
                PublisherProofPortContractRefusalCase {
                    scenario: PublisherProofPortRefusalScenario::RevokedOAuthToken,
                    plan_params: p_esc,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::MaintainerOauth(
                                revoked_tok_view,
                            )),
                        },
                    ),
                },
                PublisherProofPortContractRefusalCase {
                    scenario: PublisherProofPortRefusalScenario::RevokedAuthority,
                    plan_params: p_esc,
                    evidence: build_publisher_proof_evidence_product(
                        PublisherProofEvidenceConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(PublisherProofEvidenceView::MaintainerOauth(
                                revoked_auth_view,
                            )),
                        },
                    ),
                },
                PublisherProofPortContractRefusalCase {
                    scenario: PublisherProofPortRefusalScenario::MalformedEncoding,
                    plan_params: p_esc,
                    evidence: malformed_evidence(evidence_form_for(
                        identifier,
                        PublisherProofPurpose::EscrowClaim,
                        PrincipalIdFormDescriptor::EvmBytes20,
                    )),
                },
            ];
            (valid, refusals)
        }
    };

    let deps = PublisherProofPortContractDeps {
        call_deps: deps_for_substitute(Arc::clone(&substitute)),
        outer_edge_refusal_ports: outer_edge_ports_for(&decl),
    };
    let params = PublisherProofPortContractParams { identifier };
    let payload =
        build_publisher_proof_port_contract_payload(PublisherProofPortContractPayloadOverrides {
            valid_cases: Some(valid_cases),
            revoked_or_invalid_cases: Some(refusal_cases),
            ..Default::default()
        });
    (substitute, deps, params, payload)
}

/// Covers: PC-01, PC-02, PC-03, BRANCH-PORT-CONTRACT-PASS
/// Contract: both Provenance and MaintainerOauth InMemoryPublisherProofPortSubstitute instances pass run_publisher_proof_port_contract, run_publisher_proof_producer_contract, and run_publisher_proof_consumer_contract, and builders plus mock_run_publisher_proof_port_contract behave consistently.
/// Arrange: Provenance and MaintainerOauth substitute suites wired for port, producer, and consumer contract runners alongside mock builders.
/// Act: execute all three contract runners over both Provenance and MaintainerOauth substitutes plus mock_run_publisher_proof_port_contract.
/// Assert: every contract runner returns Ok with exact verified case/scenario counts and mock_run_publisher_proof_port_contract returns matching counts.
#[test]
fn substitutes_pass_port_producer_and_consumer_contracts_for_both_members() {
    // Arrange
    let identifiers = [
        PublisherProofIdentifier::Provenance,
        PublisherProofIdentifier::MaintainerOauth,
    ];
    let mock_deps = build_publisher_proof_port_contract_deps(Default::default());
    let mock_params = build_publisher_proof_port_contract_params(
        PublisherProofPortContractParamsOverrides::default(),
    );
    let mock_payload = build_publisher_proof_port_contract_payload(Default::default());

    // Act
    let suite_results: Vec<_> = identifiers
        .iter()
        .copied()
        .map(|identifier| {
            let (_sub, port_deps, port_params, port_payload) = build_contract_suite_for(identifier);
            let expected_valid = port_payload.valid_cases.len();
            let expected_refusals = port_payload.revoked_or_invalid_cases.len();
            let port_res = poll_ready(run_publisher_proof_port_contract(
                &port_deps,
                port_params,
                port_payload,
            ));
            let fresh_sub = Arc::new(build_in_memory_publisher_proof_port_substitute(
                PublisherProofSubstituteConstructorParamsOverrides {
                    declaration: Some(declaration_for(identifier)),
                    ..Default::default()
                },
            ));
            let contract_deps = PublisherProofContractDeps {
                call_deps: deps_for_substitute(fresh_sub),
            };
            let producer_res = poll_ready(run_publisher_proof_producer_contract(
                &contract_deps,
                build_publisher_proof_producer_contract_params(
                    PublisherProofProducerContractParamsOverrides {
                        identifier: Some(identifier),
                        samples_per_form: Some(2),
                        ..Default::default()
                    },
                ),
                build_publisher_proof_contract_payload(
                    PublisherProofContractPayloadOverrides::default(),
                ),
            ));
            let consumer_res = poll_ready(run_publisher_proof_consumer_contract(
                &contract_deps,
                build_publisher_proof_consumer_contract_params(
                    PublisherProofConsumerContractParamsOverrides {
                        identifier: Some(identifier),
                        samples_per_form: Some(2),
                        malformed_samples_per_form: Some(2),
                        ..Default::default()
                    },
                ),
                build_publisher_proof_contract_payload(
                    PublisherProofContractPayloadOverrides::default(),
                ),
            ));
            (
                identifier,
                expected_valid,
                expected_refusals,
                port_res,
                producer_res,
                consumer_res,
            )
        })
        .collect();
    let mock_res = poll_ready(mock_run_publisher_proof_port_contract(
        &mock_deps,
        mock_params,
        mock_payload,
    ));
    let sample_inv = build_publisher_proof_recorded_invocation(
        PublisherProofRecordedInvocationOverrides::default(),
    );
    let sample_snap =
        build_publisher_proof_substitute_snapshot(PublisherProofSubstituteSnapshotOverrides {
            recorded_invocations: Some(vec![sample_inv]),
            total_invocations: Some(1),
            ..Default::default()
        });

    // Assert
    for (identifier, expected_valid, expected_refusals, port_res, producer_res, consumer_res) in
        suite_results
    {
        assert_eq!(
            port_res,
            Ok(Ok(PublisherProofPortContractSuccessReturn {
                identifier,
                valid_cases_verified: expected_valid,
                refusal_cases_verified: expected_refusals,
                outer_edge_scenarios_verified: PublisherProofOuterEdgeScenario::ALL.len(),
            }))
        );
        assert!(
            matches!(producer_res, Ok(Ok(s)) if s.identifier == identifier && s.forms_verified == 4)
        );
        assert!(
            matches!(consumer_res, Ok(Ok(s)) if s.identifier == identifier && s.forms_verified == 4)
        );
    }
    assert_eq!(
        mock_res,
        Ok(Ok(PublisherProofPortContractSuccessReturn {
            identifier: PublisherProofIdentifier::Provenance,
            valid_cases_verified: 1,
            refusal_cases_verified: 1,
            outer_edge_scenarios_verified: 3,
        }))
    );
    assert_eq!(sample_snap.recorded_invocations, vec![sample_inv]);
    assert_eq!(sample_snap.total_invocations, 1);
} // substitutes_pass_port_producer_and_consumer_contracts_for_both_members
