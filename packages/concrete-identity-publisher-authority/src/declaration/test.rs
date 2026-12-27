//! Unit tests for `concrete_identity_publisher_authority::declaration` (`IW-01`, `IW-03`, `PC-01`, `S42`).

use std::collections::BTreeSet;
use std::error::Error as StdError;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityDeclarationSetKind,
    IdentityFinalityMode, IdentityIdentifier, IdentityMemberDeclarationConstructorParams,
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOperationKind,
    IdentitySlotRelation, PublisherAuthorityBindingFormDescriptor,
    build_identity_member_declaration_constructor_params,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::{
    PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS, PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS,
    PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES, PUBLISHER_AUTHORITY_AUTHORITY_POSTURE,
    PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL, PUBLISHER_AUTHORITY_CAPABILITY_LAYERS,
    PUBLISHER_AUTHORITY_FINALITY_MODE, PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER,
    PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT, PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS,
    PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS, PublisherAuthorityIdentityDeclarationDepsOverrides,
    PublisherAuthorityIdentityDeclarationError, PublisherAuthorityIdentityDeclarationFn,
    PublisherAuthorityIdentityDeclarationParamsOverrides,
    PublisherAuthorityIdentityDeclarationPayloadOverrides, admit_member_declaration,
    build_publisher_authority_identity_declaration_deps,
    build_publisher_authority_identity_declaration_params,
    build_publisher_authority_identity_declaration_payload, declare_publisher_authority_identity,
    mock_declare_publisher_authority_identity,
};

fn assert_strictly_ascending<T: Ord>(items: &[T]) {
    assert!(!items.is_empty());
    for pair in items.windows(2) {
        assert!(pair[0] < pair[1]);
    }
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-DECLARATION-ADMIT-STATIC-PUBLISHER-AUTHORITY
/// Contract: Every closed static member-declaration array is strictly ascending in Ord order, excludes escrow/AnySchemeSigner/Q17g pairwise forms, and maps every secret-bearing capability layer to CustodyProtected.
/// Arrange: all PUBLISHER_AUTHORITY_* static constants.
/// Act: check strict Ord order, exclusion sets, recipient-delivery algebras, and custody classes.
/// Assert: every constant array is strictly ascending, disallowed variants are absent, and custody classes match IW-01.
#[test]
fn static_declaration_constants_are_strictly_ascending_and_enforce_exclusions() {
    // Arrange
    let envelope_pk_forms = PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS;
    let pop_forms = PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS;
    let capability_layers = PUBLISHER_AUTHORITY_CAPABILITY_LAYERS;

    // Act
    let all_envelope_forms_recipient_delivery = envelope_pk_forms
        .iter()
        .all(|pk_form| pk_form.envelope_algebra().is_recipient_delivery_algebra());
    let all_pop_forms_recipient_delivery = pop_forms
        .iter()
        .all(|pop_form| pop_form.envelope_algebra().is_recipient_delivery_algebra());
    let layer_custody_classes: Vec<(IdentityCapabilityLayer, Option<SecretCustodyClass>)> =
        capability_layers
            .iter()
            .copied()
            .map(|layer| (layer, layer.custody_class()))
            .collect();

    // Assert
    assert_eq!(
        PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER,
        IdentityIdentifier::PublisherAuthority
    );
    assert_eq!(
        PUBLISHER_AUTHORITY_AUTHORITY_POSTURE,
        DeploymentAuthorityPosture::ExplicitPublisher
    );
    assert_eq!(
        PUBLISHER_AUTHORITY_FINALITY_MODE,
        IdentityFinalityMode::NonIrreversible
    );
    const { assert!(PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL) };
    const { assert!(!PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT) };

    assert_strictly_ascending(&PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS);
    assert_strictly_ascending(&envelope_pk_forms);
    assert_strictly_ascending(&pop_forms);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES);
    assert_strictly_ascending(&PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS);
    assert_strictly_ascending(&capability_layers);

    assert!(
        !PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS
            .contains(&IdentityOperationKind::CommitZeroMaintainerEscrow)
    );
    assert!(
        !PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS
            .contains(&HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner)
    );
    assert!(
        !envelope_pk_forms.contains(&EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral)
    );
    assert!(
        !envelope_pk_forms
            .contains(&EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral)
    );
    assert!(all_envelope_forms_recipient_delivery);

    assert!(!pop_forms.contains(&PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding));
    assert!(!pop_forms.contains(&PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding));
    assert!(all_pop_forms_recipient_delivery);

    assert!(
        !PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS
            .contains(&IdentitySlotRelation::EscrowForbidsMaintainerCommitmentAndFinderRights)
    );

    assert_eq!(
        PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS,
        PrincipalIdFormDescriptor::ALL
    );
    assert_eq!(
        PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS,
        PublisherAuthorityBindingFormDescriptor::ALL
    );
    assert_eq!(
        PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS,
        [
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        ]
    );
    assert_eq!(
        PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS,
        DidDocumentAnchorFormDescriptor::ALL
    );
    assert_eq!(
        PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES,
        ReplayKeyingModeIdentifier::ALL
    );
    assert_eq!(capability_layers, IdentityCapabilityLayer::ALL);

    for (layer, custody_class) in layer_custody_classes {
        match layer {
            IdentityCapabilityLayer::PrincipalAccount => {
                assert_eq!(custody_class, None);
            }
            IdentityCapabilityLayer::ChainSigning
            | IdentityCapabilityLayer::HandshakeSigning
            | IdentityCapabilityLayer::PostQuantumAnchor
            | IdentityCapabilityLayer::RecipientEnvelopeKey
            | IdentityCapabilityLayer::KeyCustody
            | IdentityCapabilityLayer::AccountRecovery => {
                assert_eq!(custody_class, Some(SecretCustodyClass::CustodyProtected));
            }
        }
    }
}

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-DECLARATION-ADMIT-STATIC-PUBLISHER-AUTHORITY
/// Contract: declare_publisher_authority_identity assembles and validates the complete ExplicitPublisher IdentityMemberDeclaration from static constants and admitted settings with empty escrow and single-use sets.
/// Arrange: default fieldless deps, PublisherAuthority params, and admitted settings payload.
/// Act: invoke declare_publisher_authority_identity.
/// Assert: returns Ok with exact identifier, posture, operations, chain/principal/binding/handshake/PQ/DID/envelope/PoP/replay/slot-relation sets, empty escrow/attestation/single-use sets, NonIrreversible finality, and post-admission refusal flags.
#[test]
fn declare_publisher_authority_identity_admits_complete_static_declaration() {
    // Arrange
    let deps = build_publisher_authority_identity_declaration_deps(
        PublisherAuthorityIdentityDeclarationDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_declaration_params(
        PublisherAuthorityIdentityDeclarationParamsOverrides::default(),
    );
    let payload = build_publisher_authority_identity_declaration_payload(
        PublisherAuthorityIdentityDeclarationPayloadOverrides::default(),
    );

    // Act
    let declaration = declare_publisher_authority_identity(&deps, params, payload)
        .expect("static publisher-authority declaration must be admitted");

    // Assert
    assert_eq!(
        declaration.identifier(),
        IdentityIdentifier::PublisherAuthority
    );
    assert_eq!(
        declaration.authority_posture(),
        DeploymentAuthorityPosture::ExplicitPublisher
    );
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS)
    );
    assert_eq!(
        declaration.accepted_chain_forms(),
        &BTreeSet::from([
            SuiteChainFormsIdentifier::Evm,
            SuiteChainFormsIdentifier::ChainPq,
        ])
    );
    assert_eq!(
        declaration.accepted_principal_forms(),
        &BTreeSet::from(payload.settings.protocol_principal_forms())
    );
    assert_eq!(
        declaration.accepted_publisher_binding_forms(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS)
    );
    assert_eq!(
        declaration.accepted_handshake_forms(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS)
    );
    assert_eq!(
        declaration.accepted_pq_anchor_forms(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS)
    );
    assert_eq!(
        declaration.accepted_did_anchor_forms(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS)
    );
    assert_eq!(
        declaration.accepted_envelope_public_key_forms(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS)
    );
    assert_eq!(
        declaration.accepted_pop_statement_forms(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS)
    );
    assert!(declaration.accepted_escrow_forms().is_empty());
    assert!(
        declaration
            .accepted_upstream_attestation_presences()
            .is_empty()
    );
    assert_eq!(
        declaration.accepted_replay_keying_modes(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES)
    );
    assert_eq!(
        declaration.required_slot_relations(),
        &BTreeSet::from(PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS)
    );
    assert!(declaration.consumed_single_use_forms().is_empty());
    assert_eq!(
        declaration.finality_mode(),
        IdentityFinalityMode::NonIrreversible
    );
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(!declaration.refusal_can_follow_own_effect());
}

/// Covers: PC-01, S42, BRANCH-DECLARATION-REFUSE-WRONG-MEMBER-IDENTIFIER
/// Contract: declare_publisher_authority_identity refuses params.expected_member_identifier != PublisherAuthority with UnexpectedMemberIdentifier ahead of assembling constructor params.
/// Arrange: default deps and payload with params.expected_member_identifier overridden to Escrow.
/// Act: invoke declare_publisher_authority_identity.
/// Assert: returns Err(UnexpectedMemberIdentifier { expected: PublisherAuthority, actual: Escrow }).
#[test]
fn declare_publisher_authority_identity_refuses_wrong_member_identifier() {
    // Arrange
    let deps = build_publisher_authority_identity_declaration_deps(
        PublisherAuthorityIdentityDeclarationDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_declaration_params(
        PublisherAuthorityIdentityDeclarationParamsOverrides {
            expected_member_identifier: Some(IdentityIdentifier::Escrow),
        },
    );
    let payload = build_publisher_authority_identity_declaration_payload(
        PublisherAuthorityIdentityDeclarationPayloadOverrides::default(),
    );

    // Act
    let result = declare_publisher_authority_identity(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
                expected: IdentityIdentifier::PublisherAuthority,
                actual: IdentityIdentifier::Escrow,
            }
        )
    );
}

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-DECLARATION-PROPAGATE-PORT-INVARIANT-REFUSAL
/// Contract: port-level IdentityMemberDeclaration::try_new refusals propagate unchanged inside PublisherAuthorityIdentityDeclarationError::IdentityDeclaration.
/// Arrange: invalid IdentityMemberDeclarationConstructorParams carrying a consumed single-use form and another carrying AnySchemeSigner.
/// Act: pass both invalid parameter sets to admit_member_declaration.
/// Assert: each call returns Err(IdentityDeclaration(inner)) matching the exact IdentityDeclarationError produced by identity-port.
#[test]
fn admit_member_declaration_propagates_identity_declaration_error_unchanged() {
    // Arrange
    let single_use_invalid: IdentityMemberDeclarationConstructorParams =
        build_identity_member_declaration_constructor_params(
            IdentityMemberDeclarationConstructorParamsOverrides {
                consumed_single_use_forms: Some(BTreeSet::from([
                    SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        declared_byte_length: 128,
                    },
                ])),
                ..IdentityMemberDeclarationConstructorParamsOverrides::default()
            },
        );
    let handshake_invalid: IdentityMemberDeclarationConstructorParams =
        build_identity_member_declaration_constructor_params(
            IdentityMemberDeclarationConstructorParamsOverrides {
                accepted_handshake_forms: Some(BTreeSet::from([
                    HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                ])),
                ..IdentityMemberDeclarationConstructorParamsOverrides::default()
            },
        );

    // Act
    let single_use_result = admit_member_declaration(single_use_invalid);
    let handshake_result = admit_member_declaration(handshake_invalid);

    // Assert
    assert_eq!(
        single_use_result,
        Err(
            PublisherAuthorityIdentityDeclarationError::IdentityDeclaration(
                IdentityDeclarationError::SingleUseInputUnsupportedOnNonIrreversibleIdentityMember,
            )
        )
    );
    assert_eq!(
        handshake_result,
        Err(
            PublisherAuthorityIdentityDeclarationError::IdentityDeclaration(
                IdentityDeclarationError::DisallowedHandshakeFormInDeclaration {
                    handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                },
            )
        )
    );
}

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-DECLARATION-ERROR-DISPLAY, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// Contract: PublisherAuthorityIdentityDeclarationError is Send + Sync + 'static, renders secret-free Display text for both variants, returns None from source() on UnexpectedMemberIdentifier, and returns Some(inner) downcasting to IdentityDeclarationError on IdentityDeclaration.
/// Arrange: UnexpectedMemberIdentifier and IdentityDeclaration error values.
/// Act: format via Display and inspect StdError::source on both variants.
/// Assert: Display strings contain expected closed-set spellings, UnexpectedMemberIdentifier::source is None, and IdentityDeclaration::source downcasts to the exact inner IdentityDeclarationError.
#[test]
fn declaration_error_display_source_and_thread_safety() {
    // Arrange
    assert_send_sync_static::<PublisherAuthorityIdentityDeclarationError>();
    let wrong_member = PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
        expected: IdentityIdentifier::PublisherAuthority,
        actual: IdentityIdentifier::Escrow,
    };
    let inner_port_error = IdentityDeclarationError::EmptyDeclarationSet {
        set_kind: IdentityDeclarationSetKind::SupportedOperations,
    };
    let wrapped_port_error =
        PublisherAuthorityIdentityDeclarationError::IdentityDeclaration(inner_port_error.clone());

    // Act
    let wrong_member_display = wrong_member.to_string();
    let wrapped_display = wrapped_port_error.to_string();
    let wrong_member_source = wrong_member.source();
    let wrapped_source = wrapped_port_error.source();

    // Assert
    assert!(wrong_member_display.contains(IdentityIdentifier::PublisherAuthority.name()));
    assert!(wrong_member_display.contains(IdentityIdentifier::Escrow.name()));
    assert_eq!(wrapped_display, inner_port_error.to_string());
    assert!(wrong_member_source.is_none());
    let downcast_inner = wrapped_source
        .and_then(|source| source.downcast_ref::<IdentityDeclarationError>())
        .expect("IdentityDeclaration variant must expose inner IdentityDeclarationError source");
    assert_eq!(downcast_inner, &inner_port_error);
}

/// Covers: PC-01, S42, BRANCH-DECLARATION-ADMIT-STATIC-PUBLISHER-AUTHORITY
/// Contract: mock_declare_publisher_authority_identity matches PublisherAuthorityIdentityDeclarationFn and produces the exact same static IdentityMemberDeclaration as declare_publisher_authority_identity.
/// Arrange: fn pointer typed as PublisherAuthorityIdentityDeclarationFn, default deps/params/payload.
/// Act: invoke both mock_declare_publisher_authority_identity and declare_publisher_authority_identity.
/// Assert: both return identical Ok(IdentityMemberDeclaration).
#[test]
fn mock_declare_matches_fn_signature_and_static_declaration() {
    // Arrange
    let mock_fn: PublisherAuthorityIdentityDeclarationFn =
        mock_declare_publisher_authority_identity;
    let real_fn: PublisherAuthorityIdentityDeclarationFn = declare_publisher_authority_identity;
    let deps = build_publisher_authority_identity_declaration_deps(
        PublisherAuthorityIdentityDeclarationDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_declaration_params(
        PublisherAuthorityIdentityDeclarationParamsOverrides::default(),
    );
    let payload = build_publisher_authority_identity_declaration_payload(
        PublisherAuthorityIdentityDeclarationPayloadOverrides::default(),
    );

    // Act
    let mocked = mock_fn(&deps, params, payload);
    let actual = real_fn(&deps, params, payload);

    // Assert
    assert_eq!(mocked, actual);
}
