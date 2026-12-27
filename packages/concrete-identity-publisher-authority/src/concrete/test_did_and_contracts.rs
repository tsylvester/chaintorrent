//! End-to-end `identity-port/call` producer and consumer contract tests for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use identity_port::call::{
    IdentityCallDeps, IdentityConsumerContractDeps, IdentityConsumerContractParams,
    IdentityConsumerContractPayload, IdentityContractCase, IdentityContractCheck,
    IdentityProducerContractDeps, IdentityProducerContractParams, IdentityProducerContractPayload,
    run_identity_consumer_contract, run_identity_producer_contract,
};
use identity_port::declaration::{
    DidAnchorConstructionRequest, DidAnchorRecordFormDescriptor, DidAnchorVerificationRequest,
    EscrowIdentityCommitmentFormDescriptor, IdentityCallPayload, IdentityCapabilityLayer,
    IdentityIdentifier, IdentityOperationKind, IdentityPlanParams, IdentityPortInput,
    IdentityPortOutput, IdentityPortParams, PublisherAuthorityBindingFormDescriptor,
    PublisherAuthorityBindingRequest, ZeroMaintainerEscrowRequest,
    arb_malformed_did_anchor_record_product,
};
use identity_port::port::IIdentityPort;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_pop_statement_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParams, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentView, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::PublisherAuthorityIdentityDeps;
use super::mock::{
    PublisherAuthorityIdentityConcreteOverrides, build_publisher_authority_identity_concrete,
};
use super::test_fixtures::{
    AccountStateFixtureParams, block_on_test, build_account_state,
    build_chain_call_deps_with_accounts, build_consistent_did_anchor,
    build_consistent_envelope_and_pop, build_real_chain_forms_call_deps,
    build_real_hashing_call_deps, build_real_signature_call_deps, make_evm_principal,
    make_handshake, make_initial_pq, make_pq_principal,
};

// Covers: IW-01@v3, IW-03@v3, PC-01@v3, S42@v3, CR-02@v4, CR-03@v4, CR-09@v4, LC-13@v4, XA-04, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED, BRANCH-BIND-PUBLISHER-SUCCESS, BRANCH-CONSTRUCT-DID-SUCCESS, BRANCH-VERIFY-DID-SUCCESS
// Contract: PublisherAuthorityIdentityConcrete passes both run_identity_producer_contract and run_identity_consumer_contract end-to-end across all declared operations, chain forms, binding forms, DID record forms, unaccepted variants, boundary cases, outside-bound cases, and malformed-encoding cases.
// Arrange: concrete wired with real CtMerkle/Blake3Bao hashing, signature deps, Evm/Pq chain-forms deps, and ChainPortSubstitute seeded for Base and Chain_PQ accounts, plus complete producer and consumer contract case sets.
// Act: execute run_identity_producer_contract and run_identity_consumer_contract on a current-thread tokio runtime.
// Assert: both contract runners succeed with all declared operations, chains, and all eight IdentityContractCheck checks passed.
#[test]
fn producer_and_consumer_contracts_pass_end_to_end() {
    // Arrange
    let hashing_deps = build_real_hashing_call_deps();
    let (_, base_ref, pq_ref) =
        build_chain_call_deps_with_accounts(BTreeMap::new(), BTreeMap::new());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let evm_p = make_evm_principal(0x61);
    let evm_hs = make_handshake(0x62);
    let evm_pq = make_initial_pq(0x63);
    let (evm_did_onchain, evm_digest_onchain) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
    );
    let (evm_did_akp, evm_digest_akp) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (evm_did_mk, evm_digest_mk) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
    );
    let (evm_suite, evm_pk, evm_pop, evm_pk_digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &evm_p,
        &evm_hs,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let base_account = build_account_state(AccountStateFixtureParams {
        reference: base_ref,
        principal: evm_p.clone(),
        handshake: evm_hs.clone(),
        pq_commitment: evm_pq.clone(),
        did_anchor: evm_did_akp.clone(),
        suite_id: evm_suite,
        pk: evm_pk.clone(),
        pop_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        pk_digest: evm_pk_digest,
    });

    let pq_p = make_pq_principal(0x71);
    let pq_hs = make_handshake(0x72);
    let pq_anchor = make_initial_pq(0x73);
    let (pq_did_onchain, pq_digest_onchain) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
    );
    let (pq_did_akp, pq_digest_akp) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (pq_did_mk, pq_digest_mk) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
    );
    let (pq_suite, pq_pk, pq_pop, pq_pk_digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &pq_p,
        &pq_hs,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let pq_account = build_account_state(AccountStateFixtureParams {
        reference: pq_ref,
        principal: pq_p.clone(),
        handshake: pq_hs.clone(),
        pq_commitment: pq_anchor.clone(),
        did_anchor: pq_did_akp.clone(),
        suite_id: pq_suite,
        pk: pq_pk.clone(),
        pop_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        pk_digest: pq_pk_digest,
    });

    let (chain_deps, _, _) = build_chain_call_deps_with_accounts(
        BTreeMap::from([(evm_p.clone(), base_account)]),
        BTreeMap::from([(pq_p.clone(), pq_account)]),
    );
    let concrete = Arc::new(build_publisher_authority_identity_concrete(
        PublisherAuthorityIdentityDeps {
            hashing_call_deps: hashing_deps,
            signature_call_deps: build_real_signature_call_deps(true),
            chain_forms_call_deps: build_real_chain_forms_call_deps(),
            chain_call_deps: chain_deps,
        },
        PublisherAuthorityIdentityConcreteOverrides::default(),
    ));
    let declaration = concrete.declaration().clone();
    let identity_port: Arc<dyn IIdentityPort> = concrete.clone();
    let call_deps = IdentityCallDeps {
        members: BTreeMap::from([(IdentityIdentifier::PublisherAuthority, identity_port)]),
    };

    let layers = BTreeSet::from([
        IdentityCapabilityLayer::PrincipalAccount,
        IdentityCapabilityLayer::HandshakeSigning,
        IdentityCapabilityLayer::PostQuantumAnchor,
        IdentityCapabilityLayer::RecipientEnvelopeKey,
    ]);

    let make_bind_case =
        |binding_form, chain_forms, principal, hs, pq, did, pk, pop| IdentityContractCase {
            plan_params: IdentityPlanParams {
                operation: IdentityOperationKind::BindPublisherAuthority,
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                chain_forms,
                require_distinct_layer_keys: true,
                allow_launch_stage_ed25519_handshake: false,
            },
            call_payload: IdentityCallPayload {
                idempotency_key: key,
                input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
                    binding_form,
                    principal_id: principal,
                    handshake_key_commitment: hs,
                    pq_key_commitment: pq,
                    did_document_anchor: did,
                    envelope_public_key: pk,
                    pop_statement: pop,
                    capability_layers: layers.clone(),
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                }),
            },
        };

    let mut accepted_cases = vec![
        make_bind_case(
            PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
            SuiteChainFormsIdentifier::Evm,
            evm_p.clone(),
            evm_hs.clone(),
            evm_pq.clone(),
            evm_did_onchain.clone(),
            evm_pk.clone(),
            evm_pop.clone(),
        ),
        make_bind_case(
            PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
            SuiteChainFormsIdentifier::Evm,
            evm_p.clone(),
            evm_hs.clone(),
            evm_pq.clone(),
            evm_did_akp.clone(),
            evm_pk.clone(),
            evm_pop.clone(),
        ),
        make_bind_case(
            PublisherAuthorityBindingFormDescriptor::ChainPqIdentityBinding,
            SuiteChainFormsIdentifier::ChainPq,
            pq_p.clone(),
            pq_hs.clone(),
            pq_anchor.clone(),
            pq_did_onchain.clone(),
            pq_pk.clone(),
            pq_pop.clone(),
        ),
        make_bind_case(
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            SuiteChainFormsIdentifier::ChainPq,
            pq_p.clone(),
            pq_hs.clone(),
            pq_anchor.clone(),
            pq_did_akp.clone(),
            pq_pk.clone(),
            pq_pop.clone(),
        ),
    ];

    let did_combos = [
        (
            DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest,
            SuiteChainFormsIdentifier::Evm,
            evm_p.clone(),
            evm_did_onchain,
            evm_digest_onchain,
            evm_pq.clone(),
            evm_pk.clone(),
        ),
        (
            DidAnchorRecordFormDescriptor::BaseEvmRfc9964Akp,
            SuiteChainFormsIdentifier::Evm,
            evm_p.clone(),
            evm_did_akp,
            evm_digest_akp,
            evm_pq.clone(),
            evm_pk.clone(),
        ),
        (
            DidAnchorRecordFormDescriptor::BaseEvmMultikey,
            SuiteChainFormsIdentifier::Evm,
            evm_p.clone(),
            evm_did_mk,
            evm_digest_mk,
            evm_pq.clone(),
            evm_pk.clone(),
        ),
        (
            DidAnchorRecordFormDescriptor::ChainPqOnChainDigest,
            SuiteChainFormsIdentifier::ChainPq,
            pq_p.clone(),
            pq_did_onchain,
            pq_digest_onchain,
            pq_anchor.clone(),
            pq_pk.clone(),
        ),
        (
            DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            SuiteChainFormsIdentifier::ChainPq,
            pq_p.clone(),
            pq_did_akp,
            pq_digest_akp,
            pq_anchor.clone(),
            pq_pk.clone(),
        ),
        (
            DidAnchorRecordFormDescriptor::ChainPqMultikey,
            SuiteChainFormsIdentifier::ChainPq,
            pq_p.clone(),
            pq_did_mk,
            pq_digest_mk,
            pq_anchor.clone(),
            pq_pk.clone(),
        ),
    ];

    let mut verified_records = Vec::new();
    for (record_form, chain_forms, principal, did_anchor, digest, pq_commit, pk) in did_combos {
        let construct_plan = IdentityPlanParams {
            operation: IdentityOperationKind::ConstructDidAnchor,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        };
        let construct_payload = IdentityCallPayload {
            idempotency_key: key,
            input: IdentityPortInput::ConstructDid(DidAnchorConstructionRequest {
                did_record_form: record_form,
                principal_id: principal.clone(),
                did_document_anchor: did_anchor,
                pq_anchor_commitment: pq_commit,
                envelope_public_key: pk,
            }),
        };
        let out = block_on_test(concrete.invoke(
            IdentityPortParams {
                plan_params: construct_plan,
            },
            construct_payload.clone(),
        ))
        .expect("construct DID record for contract case");
        let IdentityPortOutput::DidConstructed(record) = out else {
            panic!("expected DidConstructed");
        };
        accepted_cases.push(IdentityContractCase {
            plan_params: construct_plan,
            call_payload: construct_payload,
        });
        let verify_case = IdentityContractCase {
            plan_params: IdentityPlanParams {
                operation: IdentityOperationKind::VerifyDidAnchor,
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                chain_forms,
                require_distinct_layer_keys: true,
                allow_launch_stage_ed25519_handshake: false,
            },
            call_payload: IdentityCallPayload {
                idempotency_key: key,
                input: IdentityPortInput::VerifyDid(DidAnchorVerificationRequest {
                    did_record: record.clone(),
                    expected_principal_id: principal,
                    expected_on_chain_jcs_digest: digest,
                }),
            },
        };
        accepted_cases.push(verify_case.clone());
        verified_records.push((record, chain_forms, digest));
    }

    let bound_admitted_cases = vec![accepted_cases[0].clone()];

    let any_scheme_hs = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        view: HandshakeKeyCommitmentView {
            scheme_id: SignatureSchemeId::Secp256k1,
            commitment: [0x81_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid AnySchemeSigner");
    let pairwise_pk_1 =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
            view: None,
        });
    let pairwise_pk_2 =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral),
            view: None,
        });
    let pairwise_pop_1 =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
            view: None,
        });
    let pairwise_pop_2 =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding),
            view: None,
        });

    let unaccepted_form_cases = vec![
        IdentityContractCase {
            plan_params: IdentityPlanParams {
                operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                require_distinct_layer_keys: true,
                allow_launch_stage_ed25519_handshake: false,
            },
            call_payload: IdentityCallPayload {
                idempotency_key: key,
                input: IdentityPortInput::CommitEscrow(ZeroMaintainerEscrowRequest {
                    escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
                    deployment_id: build_deployment_id(
                        DeploymentIdConstructorParamsOverrides::default(),
                    ),
                    asset_root: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                    escrow_parameter_set: build_parameter_set_digest(
                        ParameterSetDigestConstructorParamsOverrides::default(),
                    ),
                    source_provenance: "registry:pkg@1.0.0".to_owned(),
                    upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
                    superseded_dead_root: None,
                }),
            },
        },
        make_bind_case(
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            SuiteChainFormsIdentifier::ChainPq,
            pq_p.clone(),
            any_scheme_hs,
            pq_anchor.clone(),
            build_consistent_did_anchor(
                &build_real_hashing_call_deps(),
                DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            )
            .0,
            pairwise_pk_1,
            pairwise_pop_1,
        ),
        make_bind_case(
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            SuiteChainFormsIdentifier::ChainPq,
            pq_p.clone(),
            pq_hs,
            pq_anchor,
            build_consistent_did_anchor(
                &build_real_hashing_call_deps(),
                DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            )
            .0,
            pairwise_pk_2,
            pairwise_pop_2,
        ),
    ];

    let (sample_record, sample_chain, _sample_digest) = verified_records
        .into_iter()
        .find(|(_, c, _)| *c == SuiteChainFormsIdentifier::ChainPq)
        .expect("ChainPq record present");
    let outside_bound_cases = vec![IdentityContractCase {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::VerifyDidAnchor,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: sample_chain,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
        call_payload: IdentityCallPayload {
            idempotency_key: key,
            input: IdentityPortInput::VerifyDid(DidAnchorVerificationRequest {
                did_record: sample_record,
                expected_principal_id: pq_p.clone(),
                expected_on_chain_jcs_digest: [0_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        },
    }];

    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let malformed_record = proptest::strategy::ValueTree::current(
        &proptest::strategy::Strategy::new_tree(
            &arb_malformed_did_anchor_record_product(),
            &mut runner,
        )
        .expect("malformed DID record strategy generates sample"),
    );
    let malformed_chain = malformed_record.form_descriptor().chain_forms();
    let malformed_principal = match malformed_chain {
        SuiteChainFormsIdentifier::Evm => evm_p,
        SuiteChainFormsIdentifier::ChainPq => pq_p,
    };
    let malformed_encoding_cases = vec![IdentityContractCase {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::VerifyDidAnchor,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: malformed_chain,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
        call_payload: IdentityCallPayload {
            idempotency_key: key,
            input: IdentityPortInput::VerifyDid(DidAnchorVerificationRequest {
                did_record: malformed_record,
                expected_principal_id: malformed_principal,
                expected_on_chain_jcs_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        },
    }];

    // Act
    let producer_report = block_on_test(run_identity_producer_contract(
        &IdentityProducerContractDeps {
            call_deps: call_deps.clone(),
        },
        IdentityProducerContractParams {
            declaration: &declaration,
        },
        IdentityProducerContractPayload {
            cases: accepted_cases.clone(),
        },
    ))
    .expect("producer contract must pass");

    let consumer_report = block_on_test(run_identity_consumer_contract(
        &IdentityConsumerContractDeps { call_deps },
        IdentityConsumerContractParams {
            declaration: &declaration,
        },
        IdentityConsumerContractPayload {
            accepted_cases,
            bound_admitted_cases,
            unaccepted_form_cases,
            outside_bound_cases,
            malformed_encoding_cases,
        },
    ))
    .expect("consumer contract must pass");

    // Assert
    assert_eq!(
        producer_report.identifier,
        IdentityIdentifier::PublisherAuthority
    );
    assert_eq!(
        producer_report.checks_passed,
        BTreeSet::from([
            IdentityContractCheck::ProducerCaseAdmitted,
            IdentityContractCheck::ProducerOutputReceiptDecoded,
            IdentityContractCheck::ProducerDeclaredCoverageComplete,
        ])
    );
    assert_eq!(
        consumer_report.identifier,
        IdentityIdentifier::PublisherAuthority
    );
    assert_eq!(
        consumer_report.checks_passed,
        BTreeSet::from(IdentityContractCheck::ALL)
    );
}
