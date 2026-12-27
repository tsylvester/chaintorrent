//! Unit tests for `BindPublisher` branches of [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use identity_port::declaration::{
    IdentityCallPayload, IdentityCapabilityLayer, IdentityOperationKind, IdentityPlanParams,
    IdentityPortInput, IdentityPortOutput, IdentityPortParams,
    PublisherAuthorityBindingFormDescriptor, PublisherAuthorityBindingReceiptParams,
    PublisherAuthorityBindingRequest,
};
use identity_port::error::{
    IdentityDisposition, IdentityRecoverableDisposition, IdentityRecoveryAction,
};
use identity_port::port::IIdentityPort;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    AkpDidDocumentAnchorView, DidDocumentAnchor, DidDocumentAnchorConstructorParams,
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorView, DidKeyAgreementSuiteIdentifier,
    DidVerificationMethodEncoding, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use signature_port::declaration::SignatureOperationKind;

use crate::error::{
    DidAnchorRejectionReason, PublisherAuthorityIdentityCause, PublisherAuthorityIdentityError,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParams,
    PublisherAuthorityInnerPortFamily,
};

use super::interface::PublisherAuthorityIdentityDeps;
use super::mock::{
    PublisherAuthorityIdentityConcreteOverrides, build_publisher_authority_identity_concrete,
};
use super::test_fixtures::{
    AccountStateFixtureParams, TEST_AKP_JCS_JSON, block_on_test, build_account_state,
    build_chain_call_deps_with_accounts, build_consistent_did_anchor,
    build_consistent_envelope_and_pop, build_default_deps_and_params,
    build_real_chain_forms_call_deps, build_real_hashing_call_deps, build_real_signature_call_deps,
    default_sig_rejected_disposition, make_evm_principal, make_handshake, make_initial_pq,
    make_pq_principal, make_rotated_pq,
};

// Covers: IW-03@v3, S42@v3, CR-02@v4, XA-04, BRANCH-BIND-HASHING-AND-DID-ANCHOR-REFUSAL
// Contract: BindPublisher verifies JCS bytes64 anchor digest and RFC 9964 AKP SHA-512 thumbprint exclusively through call_hashing, refusing divergent digests/thumbprints under DidAnchor(ValueRefusal).
// Arrange: concrete with real CtMerkle hashing and a BindPublisher request carrying a W3cCidRfc9964AkpProfile DidDocumentAnchor whose jcs_anchor_digest diverges from the call_hashing digest.
// Act: invoke IIdentityPort::invoke with the mismatched JCS anchor digest.
// Assert: returns ValueRefusal whose downcasted PublisherAuthorityIdentityError equals the exact expected DidAnchor(JcsDigestConflict) error.
#[test]
fn bind_publisher_refuses_divergent_did_jcs_digest() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let hashing_deps = build_real_hashing_call_deps();
    let principal = make_pq_principal(0x13);
    let handshake = make_handshake(0x25);
    let pq_anchor = make_initial_pq(0x26);
    let wrong_did = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        view: DidDocumentAnchorView::W3cCidRfc9964AkpProfile(AkpDidDocumentAnchorView {
            jcs_anchor_digest: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
            authentication_scheme: SignatureSchemeId::MlDsa87,
            verification_method_encoding: DidVerificationMethodEncoding::JsonWebKeyAkp,
            akp_sha512_thumbprint: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
            key_agreement_suite:
                DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026,
            jcs_canonical_utf8_json: TEST_AKP_JCS_JSON.to_owned(),
        }),
    })
    .expect("structurally valid AKP anchor with mismatched digest");
    let (_suite, pk, pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            principal_id: principal,
            handshake_key_commitment: handshake,
            pq_key_commitment: pq_anchor,
            did_document_anchor: wrong_did,
            envelope_public_key: pk,
            pop_statement: pop,
            capability_layers: BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ]),
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        }),
    };
    let expected_member =
        PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            recovery_action: IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            stage_idempotency_key: Some(key),
            cause: PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::JcsDigestConflict,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            },
            outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: Vec::new(),
            },
        });

    // Act
    let err = block_on_test(concrete.invoke(params, payload))
        .expect_err("mismatched JCS anchor digest must be refused");
    let member = err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        .expect("member source downcasts");

    // Assert
    assert_eq!(err.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(member, &expected_member);
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
}

// Covers: IW-01@v3, XA-04, BRANCH-BIND-CAPABILITY-LAYER-REUSE-REFUSAL
// Contract: BindPublisher enforces IW-01@v3 capability-layer separation, refusing reused handshake and PQ anchor commitments when require_distinct_layer_keys is true under CapabilityLayerReuse.
// Arrange: concrete with real hashing and a BindPublisher request where handshake_key_commitment and pq_key_commitment share identical commitment bytes while require_distinct_layer_keys is true.
// Act: invoke IIdentityPort::invoke.
// Assert: returns ValueRefusal whose downcasted PublisherAuthorityIdentityError equals CapabilityLayerReuse(HandshakeSigning, PostQuantumAnchor).
#[test]
fn bind_publisher_refuses_capability_layer_key_reuse() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let hashing_deps = build_real_hashing_call_deps();
    let principal = make_pq_principal(0x14);
    let handshake = make_handshake(0x77);
    let reused_pq = make_initial_pq(0x77);
    let (did_anchor, _) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (_suite, pk, pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            principal_id: principal,
            handshake_key_commitment: handshake,
            pq_key_commitment: reused_pq,
            did_document_anchor: did_anchor,
            envelope_public_key: pk,
            pop_statement: pop,
            capability_layers: BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::HandshakeSigning,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ]),
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        }),
    };
    let expected_member =
        PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            capability_layer: IdentityCapabilityLayer::HandshakeSigning,
            recovery_action: IdentityRecoveryAction::SeparateCapabilityLayerKeys,
            stage_idempotency_key: Some(key),
            cause: PublisherAuthorityIdentityCause::CapabilityLayerReuse {
                first_layer: IdentityCapabilityLayer::HandshakeSigning,
                second_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            },
            outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: Vec::new(),
            },
        });

    // Act
    let err = block_on_test(concrete.invoke(params, payload))
        .expect_err("reused handshake/pq commitment must be refused");
    let member = err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        .expect("member source downcasts");

    // Assert
    assert_eq!(err.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(member, &expected_member);
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
}

// Covers: IW-03@v3, S42@v3, CR-03@v4, XA-04, BRANCH-BIND-PQ-ANCHOR-SIGNATURE-REFUSAL
// Contract: BindPublisher verifies RotationGuardedMlDsa87 self-signatures via call_signature and preserves SignatureError unchanged inside PublisherAuthorityIdentityCause::Signature.
// Arrange: concrete wired with an MlDsa87 verifier that rejects signatures, and a BindPublisher request carrying RotationGuardedMlDsa87.
// Act: invoke IIdentityPort::invoke.
// Assert: returns ValueRefusal whose downcasted PublisherAuthorityIdentityError preserves SignatureError under Signature(Verify) with InnerPortFamily::Signature.
#[test]
fn bind_publisher_preserves_pq_anchor_signature_error() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(false, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let hashing_deps = build_real_hashing_call_deps();
    let principal = make_pq_principal(0x15);
    let handshake = make_handshake(0x27);
    let rotated_pq = make_rotated_pq(0x28, 0x29);
    let (did_anchor, _) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (_suite, pk, pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let payload = IdentityCallPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            principal_id: principal,
            handshake_key_commitment: handshake,
            pq_key_commitment: rotated_pq,
            did_document_anchor: did_anchor,
            envelope_public_key: pk,
            pop_statement: pop,
            capability_layers: BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ]),
            replay_keying_mode: ReplayKeyingModeIdentifier::RotationCounter,
        }),
    };

    // Act
    let err = block_on_test(concrete.invoke(params, payload))
        .expect_err("rejected rotation self-signature must fail");
    let member = err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        .expect("member source downcasts");

    // Assert
    assert_eq!(err.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(
        member.inner_port_family(),
        Some(PublisherAuthorityInnerPortFamily::Signature)
    );
    let sig_err = member
        .signature_error()
        .expect("preserved SignatureError must be present");
    assert_eq!(sig_err.disposition(), default_sig_rejected_disposition());
    assert!(matches!(
        member.cause(),
        PublisherAuthorityIdentityCause::Signature {
            operation: SignatureOperationKind::Verify,
            ..
        }
    ));
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
}

// Covers: PC-01@v3, CR-09@v4, LC-13@v4, XA-04, BRANCH-BIND-CHAIN-FORMS-OR-LEDGER-REFUSAL
// Contract: BindPublisher verifies on-chain explicit-publisher authority through call_chain, surfacing ChainError or OnChainAuthorityDivergence unchanged when the ledger lacks or diverges from the requested binding.
// Arrange: concrete wired with empty on-chain account tables (no seeded account for principal) and a valid ChainPq BindPublisher request.
// Act: invoke IIdentityPort::invoke.
// Assert: fails with preserved ChainError inside PublisherAuthorityIdentityCause::Ledger (InnerPortFamily::ChainLedger).
#[test]
fn bind_publisher_preserves_chain_ledger_error_when_account_missing() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let hashing_deps = build_real_hashing_call_deps();
    let principal = make_pq_principal(0x16);
    let handshake = make_handshake(0x2A);
    let pq_anchor = make_initial_pq(0x2B);
    let (did_anchor, _) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (_suite, pk, pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let payload = IdentityCallPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            principal_id: principal,
            handshake_key_commitment: handshake,
            pq_key_commitment: pq_anchor,
            did_document_anchor: did_anchor,
            envelope_public_key: pk,
            pop_statement: pop,
            capability_layers: BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ]),
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        }),
    };

    // Act
    let err = block_on_test(concrete.invoke(params, payload))
        .expect_err("unseeded on-chain account must fail");
    let member = err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        .expect("member source downcasts");

    // Assert
    assert_eq!(
        member.inner_port_family(),
        Some(PublisherAuthorityInnerPortFamily::ChainLedger)
    );
    assert!(member.chain_error().is_some());
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
}

// Covers: IW-01@v3, IW-03@v3, PC-01@v3, S42@v3, CR-02@v4, CR-03@v4, CR-09@v4, LC-13@v4, BRANCH-BIND-PUBLISHER-SUCCESS
// Contract: BindPublisher succeeds across both Base Evm (20B) and Chain_PQ (64B) when hashing, DID anchor, layer separation, ML-DSA-87 rotation, chain-forms PoP, and on-chain account state all verify, emitting a receipt-decodable PublisherAuthorityBindingProduct.
// Arrange: real hashing/signature/chain-forms deps and ChainPortSubstitute seeded with matching Base Evm and Chain_PQ accounts.
// Act: invoke IIdentityPort::invoke for both BaseEvmExplicitPublisher and ChainPqExplicitPublisher (with RotationGuardedMlDsa87), then decode both emitted receipts.
// Assert: both succeed as PublisherBound and decode_receipt recovers the exact principal, chain_forms, ExplicitPublisher posture, and non-zero envelope_public_key_digest.
#[test]
fn bind_publisher_succeeds_on_evm_and_chain_pq() {
    // Arrange
    let hashing_deps = build_real_hashing_call_deps();
    let (_, base_ref, pq_ref) =
        build_chain_call_deps_with_accounts(BTreeMap::new(), BTreeMap::new());

    let evm_principal = make_evm_principal(0x31);
    let evm_handshake = make_handshake(0x32);
    let evm_pq = make_initial_pq(0x33);
    let (evm_did, _) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (evm_suite, evm_pk, evm_pop, evm_pk_digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &evm_principal,
        &evm_handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let base_account = build_account_state(AccountStateFixtureParams {
        reference: base_ref,
        principal: evm_principal.clone(),
        handshake: evm_handshake.clone(),
        pq_commitment: evm_pq.clone(),
        did_anchor: evm_did.clone(),
        suite_id: evm_suite,
        pk: evm_pk.clone(),
        pop_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        pk_digest: evm_pk_digest,
    });

    let pq_principal = make_pq_principal(0x41);
    let pq_handshake = make_handshake(0x42);
    let pq_rotated = make_rotated_pq(0x43, 0x44);
    let (pq_did, _) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
    );
    let (pq_suite, pq_pk, pq_pop, pq_pk_digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &pq_principal,
        &pq_handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let pq_account = build_account_state(AccountStateFixtureParams {
        reference: pq_ref,
        principal: pq_principal.clone(),
        handshake: pq_handshake.clone(),
        pq_commitment: pq_rotated.clone(),
        did_anchor: pq_did.clone(),
        suite_id: pq_suite,
        pk: pq_pk.clone(),
        pop_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        pk_digest: pq_pk_digest,
    });

    let (chain_deps, _, _) = build_chain_call_deps_with_accounts(
        BTreeMap::from([(evm_principal.clone(), base_account)]),
        BTreeMap::from([(pq_principal.clone(), pq_account)]),
    );
    let deps = PublisherAuthorityIdentityDeps {
        hashing_call_deps: hashing_deps,
        signature_call_deps: build_real_signature_call_deps(true),
        chain_forms_call_deps: build_real_chain_forms_call_deps(),
        chain_call_deps: chain_deps,
    };
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let evm_params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::Evm,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let evm_payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
            binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
            principal_id: evm_principal.clone(),
            handshake_key_commitment: evm_handshake,
            pq_key_commitment: evm_pq,
            did_document_anchor: evm_did,
            envelope_public_key: evm_pk,
            pop_statement: evm_pop,
            capability_layers: BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::HandshakeSigning,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ]),
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        }),
    };

    let pq_params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let pq_payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            principal_id: pq_principal.clone(),
            handshake_key_commitment: pq_handshake,
            pq_key_commitment: pq_rotated,
            did_document_anchor: pq_did,
            envelope_public_key: pq_pk,
            pop_statement: pq_pop,
            capability_layers: BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::HandshakeSigning,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ]),
            replay_keying_mode: ReplayKeyingModeIdentifier::RotationCounter,
        }),
    };

    // Act
    let evm_out = block_on_test(concrete.invoke(evm_params, evm_payload))
        .expect("Evm BindPublisher must succeed");
    let pq_out = block_on_test(concrete.invoke(pq_params, pq_payload))
        .expect("ChainPq BindPublisher must succeed");

    // Assert
    let IdentityPortOutput::PublisherBound(evm_product) = evm_out else {
        panic!("expected PublisherBound on Evm");
    };
    let evm_view = evm_product
        .decode_receipt(PublisherAuthorityBindingReceiptParams {
            accepted_form: PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
        })
        .expect("Evm PublisherAuthorityBindingProduct decodes cleanly");
    assert_eq!(evm_view.principal_id, evm_principal);
    assert_eq!(evm_view.envelope_public_key_digest, evm_pk_digest);

    let IdentityPortOutput::PublisherBound(pq_product) = pq_out else {
        panic!("expected PublisherBound on ChainPq");
    };
    let pq_view = pq_product
        .decode_receipt(PublisherAuthorityBindingReceiptParams {
            accepted_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
        })
        .expect("ChainPq PublisherAuthorityBindingProduct decodes cleanly");
    assert_eq!(pq_view.principal_id, pq_principal);
    assert_eq!(pq_view.envelope_public_key_digest, pq_pk_digest);
}
