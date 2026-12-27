//! Unit tests for [`super`] covering construction, inspectors, secret-free `Debug`, and pre-decode acceptance.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::call::ChainFormsCallDeps;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use identity_port::declaration::{
    EscrowIdentityCommitmentFormDescriptor, IdentityCallPayload, IdentityCapabilityLayer,
    IdentityIdentifier, IdentityOperationKind, IdentityPlanParams, IdentityPortInput,
    IdentityPortParams, IdentitySlotIdentifier, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor, PublisherAuthorityBindingRequest,
    ZeroMaintainerEscrowRequest,
};
use identity_port::error::{
    IdentityDisposition, IdentityError, IdentityRecoverableDisposition,
    IdentityRecoverableRefusalDetail, IdentityRecoverableRefusalErrorParams,
    IdentityRecoveryAction,
};
use identity_port::port::IIdentityPort;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
    arb_malformed_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, ReplayKeyingModeIdentifier,
};
use signature_port::call::SignatureCallDeps;

use crate::declaration::PublisherAuthorityIdentityDeclarationError;
use crate::error::{
    AuthorityBindingRejectionReason, PublisherAuthorityFailureCategory,
    PublisherAuthorityIdentityCause, PublisherAuthorityIdentityError,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParams,
};

use super::interface::{
    PublisherAuthorityIdentityConcrete, PublisherAuthorityIdentityConcreteNewFn,
    PublisherAuthorityIdentityDeps,
};
use super::mock::{
    PublisherAuthorityIdentityConcreteOverrides, build_publisher_authority_identity_concrete,
};
use super::test_fixtures::{
    block_on_test, build_consistent_did_anchor, build_consistent_envelope_and_pop,
    build_default_deps_and_params, build_real_hashing_call_deps, make_evm_principal,
    make_handshake, make_initial_pq, make_pq_principal,
};

const _: PublisherAuthorityIdentityConcreteNewFn = PublisherAuthorityIdentityConcrete::try_new;

// Covers: IW-01@v3, PC-01@v3, XA-04, BRANCH-CONCRETE-NEW-DECLARATION-REFUSAL
// Contract: try_new_for_expected_member refuses declaration failures ahead of storing collaborators, preserving Declaration(UnexpectedMemberIdentifier) under PreEffectFailure and InspectMemberDiagnostic.
// Arrange: complete inner deps, default params/payload, and expected PublisherAuthorityIdentityError for IdentityIdentifier::Escrow.
// Act: invoke try_new_for_expected_member with IdentityIdentifier::Escrow.
// Assert: returns Err equal to the exact expected PublisherAuthorityIdentityError carrying Declaration(UnexpectedMemberIdentifier).
#[test]
fn try_new_refuses_declaration_failure() {
    // Arrange
    let (deps, params, payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let expected = PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
        operation: IdentityOperationKind::BindPublisherAuthority,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
        stage_idempotency_key: None,
        cause: PublisherAuthorityIdentityCause::Declaration(
            PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
                expected: IdentityIdentifier::PublisherAuthority,
                actual: IdentityIdentifier::Escrow,
            },
        ),
        outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
            disposition: IdentityRecoverableDisposition::PreEffectFailure,
            unconsumed_single_use_inputs: Vec::new(),
        },
    });

    // Act
    let actual = PublisherAuthorityIdentityConcrete::try_new_for_expected_member(
        IdentityIdentifier::Escrow,
        deps,
        params,
        payload,
    )
    .expect_err("wrong expected member must be refused");

    // Assert
    assert_eq!(actual, expected);
}

// Covers: CR-02@v4, CR-03@v4, CR-09@v4, LC-13@v4, XA-04, BRANCH-CONCRETE-NEW-UNREGISTERED-INNER-DEPENDENCY
// Contract: PublisherAuthorityIdentityConcrete::try_new refuses incomplete inner-family dependency wiring across hashing, signature, chain-forms, and chain tables with PreEffectFailure and SelectAdmittedIdentityMember.
// Arrange: default valid deps and variants each missing one required inner family member (hashing, signature, chain-forms).
// Act: invoke PublisherAuthorityIdentityConcrete::try_new on each incomplete dependency bundle.
// Assert: every incomplete bundle fails with exact expected PreEffectFailure AuthorityBinding(OnChainAuthorityDivergence) error.
#[test]
fn try_new_refuses_unregistered_inner_dependencies() {
    // Arrange
    let (base_deps, params, payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let missing_hashing = PublisherAuthorityIdentityDeps {
        hashing_call_deps: HashingCallDeps {
            members: BTreeMap::new(),
        },
        ..base_deps.clone()
    };
    let missing_signature = PublisherAuthorityIdentityDeps {
        signature_call_deps: SignatureCallDeps {
            members: BTreeMap::new(),
        },
        ..base_deps.clone()
    };
    let missing_chain_forms = PublisherAuthorityIdentityDeps {
        chain_forms_call_deps: ChainFormsCallDeps {
            members: BTreeMap::new(),
        },
        ..base_deps
    };
    let expected_pq = PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
        operation: IdentityOperationKind::BindPublisherAuthority,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember,
        stage_idempotency_key: None,
        cause: PublisherAuthorityIdentityCause::AuthorityBinding {
            reason: AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            envelope_public_key_form: None,
            pop_statement_form: None,
        },
        outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
            disposition: IdentityRecoverableDisposition::PreEffectFailure,
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    let expected_evm =
        PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
            recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember,
            stage_idempotency_key: None,
            cause: PublisherAuthorityIdentityCause::AuthorityBinding {
                reason: AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                envelope_public_key_form: None,
                pop_statement_form: None,
            },
            outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::PreEffectFailure,
                unconsumed_single_use_inputs: Vec::new(),
            },
        });

    // Act
    let hash_err = PublisherAuthorityIdentityConcrete::try_new(missing_hashing, params, payload)
        .expect_err("missing hashing member must fail");
    let sig_err = PublisherAuthorityIdentityConcrete::try_new(missing_signature, params, payload)
        .expect_err("missing signature member must fail");
    let forms_err =
        PublisherAuthorityIdentityConcrete::try_new(missing_chain_forms, params, payload)
            .expect_err("missing chain-forms member must fail");

    // Assert
    assert_eq!(hash_err, expected_pq);
    assert_eq!(sig_err, expected_pq);
    assert_eq!(forms_err, expected_evm);
}

// Covers: IW-01@v3, PC-01@v3, S42@v3, XA-04, BRANCH-CONCRETE-NEW-ADMITTED-AND-INSPECTORS
// Contract: PublisherAuthorityIdentityConcrete::try_new admits complete wiring, exposes declaration() and params(), and formats secret-free Debug on both deps and concrete.
// Arrange: complete inner deps built via test_fixtures and default params/payload.
// Act: construct PublisherAuthorityIdentityConcrete via build_publisher_authority_identity_concrete, inspect declaration() and params(), and format Debug on deps and concrete.
// Assert: declaration projects PublisherAuthority/ExplicitPublisher, params matches CtMerkle, and Debug output names struct and metadata cleanly.
#[test]
fn try_new_admitted_and_inspectors_secret_free() {
    // Arrange
    let (deps, params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let deps_debug = format!("{deps:?}");

    // Act
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let concrete_debug = format!("{concrete:?}");

    // Assert
    assert_eq!(
        concrete.declaration().identifier(),
        IdentityIdentifier::PublisherAuthority
    );
    assert_eq!(
        concrete.declaration().authority_posture(),
        DeploymentAuthorityPosture::ExplicitPublisher
    );
    assert_eq!(concrete.params(), params);
    assert_eq!(
        concrete.params().hashing_identifier,
        HashingIdentifier::CtMerkle
    );
    assert!(deps_debug.contains("PublisherAuthorityIdentityDeps"));
    assert!(deps_debug.contains("CtMerkle"));
    assert!(concrete_debug.contains("PublisherAuthorityIdentityConcrete"));
}

// Covers: IW-01@v3, IW-03@v3, PC-01@v3, S42@v3, XA-04, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED
// Contract: IIdentityPort::invoke runs pre-decode admit_identity_composition ahead of decoding and maps cross-slot relation refusals onto SlotRelationRefusal and slot/operation refusals onto ReceiptFormRefusal under ValueRefusal.
// Arrange: constructed concrete, an unaccepted CommitZeroMaintainerEscrow request, and a BindPublisher request with mismatched principal width (EvmBytes20 on ChainPq).
// Act: invoke both refused calls through IIdentityPort::invoke on a current-thread tokio runtime.
// Assert: escrow call returns exact ReceiptFormRefusal(Principal) and mismatched principal width returns exact SlotRelationRefusal(ChainFormsMatchesPrincipalWidth) with zero unconsumed single-use inputs.
#[test]
fn invoke_refuses_unaccepted_composition_ahead_of_decode() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let escrow_params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let escrow_payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::CommitEscrow(ZeroMaintainerEscrowRequest {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            asset_root: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
            escrow_parameter_set: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ),
            source_provenance: "registry:pkg@1.0.0".to_owned(),
            upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
            superseded_dead_root: None,
        }),
    };
    let hashing_deps = build_real_hashing_call_deps();
    let evm_principal = make_evm_principal(0x11);
    let handshake = make_handshake(0x21);
    let pq_anchor = make_initial_pq(0x22);
    let (did_anchor, _) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
    );
    let (_suite, pk, pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &evm_principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let relation_params = IdentityPortParams {
        plan_params: IdentityPlanParams {
            operation: IdentityOperationKind::BindPublisherAuthority,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            require_distinct_layer_keys: true,
            allow_launch_stage_ed25519_handshake: false,
        },
    };
    let relation_payload = IdentityCallPayload {
        idempotency_key: key,
        input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            principal_id: evm_principal,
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
    let expected_escrow_err =
        IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
            recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
            detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::Principal,
            },
            unconsumed_single_use_inputs: Vec::new(),
        });
    let expected_relation_err =
        IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            operation: IdentityOperationKind::BindPublisherAuthority,
            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
            recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
            detail: IdentityRecoverableRefusalDetail::SlotRelationRefusal {
                violated_relation: IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
            },
            unconsumed_single_use_inputs: Vec::new(),
        });

    // Act
    let escrow_err = block_on_test(concrete.invoke(escrow_params, escrow_payload))
        .expect_err("escrow operation must be refused pre-decode");
    let relation_err = block_on_test(concrete.invoke(relation_params, relation_payload))
        .expect_err("principal width mismatch must be refused pre-decode");

    // Assert
    assert_eq!(escrow_err, expected_escrow_err);
    assert_eq!(relation_err, expected_relation_err);
    assert!(escrow_err.into_unconsumed_single_use_inputs().is_empty());
    assert!(relation_err.into_unconsumed_single_use_inputs().is_empty());
}

// Covers: IW-03@v3, S42@v3, XA-04, BRANCH-BIND-RECEIPT-DECODE-REFUSAL
// Contract: BindPublisher decodes every received product through its owning decode_receipt check and surfaces malformed product encodings as ValueRefusal carrying opaque PublisherAuthorityIdentityError::Receipt.
// Arrange: concrete with default deps and a BindPublisher request carrying a malformed ModuleLweCat5Recipient EnvelopePublicKeyProduct from proptest generator.
// Act: invoke IIdentityPort::invoke with the malformed envelope public key.
// Assert: returns ValueRefusal whose downcasted PublisherAuthorityIdentityError has ReceiptDecode category and zero unconsumed single-use inputs.
#[test]
fn bind_publisher_refuses_malformed_product_receipt() {
    // Arrange
    let (deps, _params, _payload) =
        build_default_deps_and_params(true, BTreeMap::new(), BTreeMap::new());
    let concrete = build_publisher_authority_identity_concrete(
        deps,
        PublisherAuthorityIdentityConcreteOverrides::default(),
    );
    let hashing_deps = build_real_hashing_call_deps();
    let principal = make_pq_principal(0x12);
    let handshake = make_handshake(0x23);
    let pq_anchor = make_initial_pq(0x24);
    let (did_anchor, _) = build_consistent_did_anchor(
        &hashing_deps,
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
    );
    let (_suite, _pk, pop, _digest) = build_consistent_envelope_and_pop(
        &hashing_deps,
        &principal,
        &handshake,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    );
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let malformed_pk = proptest::strategy::ValueTree::current(
        &proptest::strategy::Strategy::new_tree(
            &arb_malformed_envelope_public_key_product(
                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            ),
            &mut runner,
        )
        .expect("malformed strategy generates sample"),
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
            envelope_public_key: malformed_pk,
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
        .expect_err("malformed envelope public key must be refused");
    let member = err
        .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
        .expect("member source downcasts to PublisherAuthorityIdentityError");

    // Assert
    assert_eq!(err.disposition(), IdentityDisposition::ValueRefusal);
    assert_eq!(
        member.category(),
        PublisherAuthorityFailureCategory::ReceiptDecode
    );
    assert!(member.receipt_error().is_some());
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
}
