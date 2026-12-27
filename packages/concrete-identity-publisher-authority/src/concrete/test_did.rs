//! Unit tests for `ConstructDid` and `VerifyDid` branches of [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use identity_port::declaration::{
    DidAnchorConstructionRequest, DidAnchorRecordFormDescriptor, DidAnchorRecordReceiptParams,
    DidAnchorVerificationRequest, IdentityCallPayload, IdentityCapabilityLayer,
    IdentityOperationKind, IdentityPlanParams, IdentityPortInput, IdentityPortOutput,
    IdentityPortParams,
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
    DidVerificationMethodEncoding, SignatureSchemeId,
};

use crate::error::{
    DidAnchorRejectionReason, PublisherAuthorityIdentityCause, PublisherAuthorityIdentityError,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParams,
};

use super::mock::{
    PublisherAuthorityIdentityConcreteOverrides, build_publisher_authority_identity_concrete,
};
use super::test_fixtures::{
    TEST_AKP_JCS_JSON, block_on_test, build_consistent_did_anchor,
    build_consistent_envelope_and_pop, build_default_deps_and_params, build_real_hashing_call_deps,
    hash_bytes64, make_handshake, make_initial_pq, make_pq_principal,
};

// Covers: IW-03@v3, S42@v3, CR-02@v4, CR-03@v4, XA-04, BRANCH-CONSTRUCT-DID-RECEIPT-OR-ANCHOR-REFUSAL
// Contract: ConstructDid refuses W3cCidRfc9964AkpProfile anchors whose akp_sha512_thumbprint diverges from call_hashing with DidAnchor(AkpThumbprintDivergence) under ValueRefusal.
// Arrange: concrete with real CtMerkle hashing and a ConstructDid request carrying the exact JCS digest but a wrong akp_sha512_thumbprint.
// Act: invoke IIdentityPort::invoke.
// Assert: returns ValueRefusal whose downcasted PublisherAuthorityIdentityError equals DidAnchor(AkpThumbprintDivergence).
#[test]
fn construct_did_refuses_divergent_akp_thumbprint() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let hashing_deps = build_real_hashing_call_deps();
    let jcs_digest = hash_bytes64(
        &hashing_deps,
        super::interface::DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG,
        TEST_AKP_JCS_JSON.as_bytes(),
    );
    let bad_thumbprint_anchor = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        view: DidDocumentAnchorView::W3cCidRfc9964AkpProfile(AkpDidDocumentAnchorView {
            jcs_anchor_digest: jcs_digest,
            authentication_scheme: SignatureSchemeId::MlDsa87,
            verification_method_encoding: DidVerificationMethodEncoding::JsonWebKeyAkp,
            akp_sha512_thumbprint: [0xAB_u8; BYTES64_IDENTIFIER_BYTES],
            key_agreement_suite:
                DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026,
            jcs_canonical_utf8_json: TEST_AKP_JCS_JSON.to_owned(),
        }),
    })
    .expect("structurally valid AKP anchor");
    let principal = make_pq_principal(0x51);
    let handshake = make_handshake(0x52);
    let pq_anchor = make_initial_pq(0x53);
    let (_suite, pk, _pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::ConstructDidAnchor,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::ConstructDid(DidAnchorConstructionRequest {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            principal_id: principal,
            did_document_anchor: bad_thumbprint_anchor,
            pq_anchor_commitment: pq_anchor,
            envelope_public_key: pk,
        }),
    };
    let expected_member =
        PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
            operation: IdentityOperationKind::ConstructDidAnchor,
            capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            recovery_action: IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            stage_idempotency_key: Some(key),
            cause: PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::AkpThumbprintDivergence,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            },
            outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: Vec::new(),
            },
        });

    // Act
    let err = block_on_test(concrete.invoke(params, payload))
        .expect_err("wrong AKP thumbprint must be refused");
    let member = err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        .expect("member source downcasts");

    // Assert
    assert_eq!(err.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(member, &expected_member);
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
}

// Covers: IW-03@v3, S42@v3, CR-02@v4, CR-03@v4, XA-04, BRANCH-CONSTRUCT-DID-SUCCESS, BRANCH-VERIFY-DID-SUCCESS, BRANCH-VERIFY-DID-RECEIPT-OR-MISMATCH-REFUSAL
// Contract: ConstructDid emits a receipt-decodable DidAnchorRecordProduct, VerifyDid accepts matching principal and on-chain JCS digest unchanged, and VerifyDid refuses mismatched principal or digest with PrincipalBindingMismatch / JcsDigestConflict.
// Arrange: concrete with real CtMerkle hashing and consistent W3cCidRfc9964AkpProfile DidDocumentAnchor.
// Act: invoke ConstructDid, invoke VerifyDid with matching principal and digest, then invoke VerifyDid with a mismatched principal and a mismatched digest.
// Assert: ConstructDid and matching VerifyDid succeed identically, mismatched principal yields DidAnchor(PrincipalBindingMismatch), and mismatched digest yields DidAnchor(JcsDigestConflict).
#[test]
fn construct_and_verify_did_round_trip_and_mismatch_refusals() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let hashing_deps = build_real_hashing_call_deps();
    let principal = make_pq_principal(0x54);
    let other_principal = make_pq_principal(0x55);
    let handshake = make_handshake(0x56);
    let pq_anchor = make_initial_pq(0x57);
    let (did_anchor, expected_digest) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (_suite, pk, _pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let construct_params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::ConstructDidAnchor,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let construct_payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::ConstructDid(DidAnchorConstructionRequest {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            principal_id: principal.clone(),
            did_document_anchor: did_anchor,
            pq_anchor_commitment: pq_anchor,
            envelope_public_key: pk,
        }),
    };
    let verify_params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::VerifyDidAnchor,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };

    // Act
    let construct_out = block_on_test(concrete.invoke(construct_params, construct_payload))
        .expect("ConstructDid must succeed");
    let IdentityPortOutput::DidConstructed(record) = construct_out else {
        panic!("expected DidConstructed output");
    };
    let decoded = record
        .decode_receipt(DidAnchorRecordReceiptParams {
            accepted_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
        })
        .expect("constructed DID record decodes cleanly");
    let verified = block_on_test(concrete.invoke(
        verify_params,
        IdentityCallPayload {
            idempotency_key: key,
            input: IdentityPortInput::VerifyDid(DidAnchorVerificationRequest {
                did_record: record.clone(),
                expected_principal_id: principal.clone(),
                expected_on_chain_jcs_digest: expected_digest,
            }),
        },
    ))
    .expect("VerifyDid with matching principal and digest must succeed");
    let wrong_principal_err = block_on_test(concrete.invoke(
        verify_params,
        IdentityCallPayload {
            idempotency_key: key,
            input: IdentityPortInput::VerifyDid(DidAnchorVerificationRequest {
                did_record: record.clone(),
                expected_principal_id: other_principal,
                expected_on_chain_jcs_digest: expected_digest,
            }),
        },
    ))
    .expect_err("mismatched principal must be refused");
    let wrong_digest_err = block_on_test(concrete.invoke(
        verify_params,
        IdentityCallPayload {
            idempotency_key: key,
            input: IdentityPortInput::VerifyDid(DidAnchorVerificationRequest {
                did_record: record.clone(),
                expected_principal_id: principal,
                expected_on_chain_jcs_digest: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        },
    ))
    .expect_err("mismatched on-chain JCS digest must be refused");

    // Assert
    assert_eq!(decoded.on_chain_jcs_digest, expected_digest);
    assert_eq!(verified, IdentityPortOutput::DidVerified(record));
    let expected_principal_member =
        PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
            operation: IdentityOperationKind::VerifyDidAnchor,
            capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            recovery_action: IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            stage_idempotency_key: Some(key),
            cause: PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::PrincipalBindingMismatch,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            },
            outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: Vec::new(),
            },
        });
    let expected_digest_member =
        PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
            operation: IdentityOperationKind::VerifyDidAnchor,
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
    assert_eq!(
        wrong_principal_err.downcast_member_source_ref::<PublisherAuthorityIdentityError>(),
        Some(&expected_principal_member)
    );
    assert_eq!(
        wrong_digest_err.downcast_member_source_ref::<PublisherAuthorityIdentityError>(),
        Some(&expected_digest_member)
    );
}
