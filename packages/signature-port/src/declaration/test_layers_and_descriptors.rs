//! Unit tests proving `SignatureLayerRole`, `SignatureContextPolicy`, `SignatureReplayBinding`, and all five closed `*FormDescriptor` contracts (`CR-03`, `LC08`, `S40`, `X33`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    EIP712_HASH_BYTES, IntentNonceConstructorParamsOverrides,
    VoucherNonceConstructorParamsOverrides, build_intent_nonce, build_voucher_nonce,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::{
    DigitalSignatureFormDescriptor, MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
    MAX_SIGNATURE_MESSAGE_BYTES, MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, MIN_SIGNATURE_MESSAGE_BYTES,
    ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureContextPolicy, SignatureDeclarationDomain,
    SignatureDeclarationError, SignatureInheritedProperty, SignatureInputSlot,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureReplayBinding, SignatureReplayBindingKind,
    SignatureSlotInheritance, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-LAYER-ROLE-SCHEME-ADMISSION
/// Contract: SignatureLayerRole::admits_scheme enforces zero Secp256k1 authority on rotation/migration and Chain_PQ native intents, isolates EcdsaP256/EcdsaP384 on UpstreamIngestAttestation, and restricts DID/handshake/contract-signer layers to their declared schemes.
/// Arrange: all eight SignatureLayerRole variants paired with their exact expected admitted SignatureSchemeId sets.
/// Act: evaluate layer.admits_scheme(scheme) over every (SignatureLayerRole, SignatureSchemeId) pair.
/// Assert: admits_scheme returns true if and only if scheme belongs to the layer's declared admission set.
#[test]
fn layer_role_admits_exact_declared_schemes_per_layer() {
    // Arrange
    let expected_table: &[(SignatureLayerRole, &[SignatureSchemeId])] = &[
        (
            SignatureLayerRole::HandshakeAndContent,
            &[
                SignatureSchemeId::MlDsa87,
                SignatureSchemeId::MlDsa65,
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
                SignatureSchemeId::Ed25519,
            ],
        ),
        (
            SignatureLayerRole::DidRfc9964Profile,
            &[SignatureSchemeId::MlDsa87, SignatureSchemeId::MlDsa65],
        ),
        (
            SignatureLayerRole::ClaimVoucherAttestation,
            &[
                SignatureSchemeId::MlDsa87,
                SignatureSchemeId::Ed25519,
                SignatureSchemeId::Secp256k1,
                SignatureSchemeId::EcdsaP256,
                SignatureSchemeId::EcdsaP384,
            ],
        ),
        (
            SignatureLayerRole::BaseChainAccountAndIntent,
            &SignatureSchemeId::ALL,
        ),
        (
            SignatureLayerRole::ChainPqNativeIntent,
            &[SignatureSchemeId::MlDsa87],
        ),
        (
            SignatureLayerRole::ChainPqContractSigner,
            &[
                SignatureSchemeId::MlDsa87,
                SignatureSchemeId::MlDsa65,
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            ],
        ),
        (
            SignatureLayerRole::PqAnchorRotationAndMigration,
            &[SignatureSchemeId::MlDsa87],
        ),
        (
            SignatureLayerRole::UpstreamIngestAttestation,
            &[SignatureSchemeId::EcdsaP256, SignatureSchemeId::EcdsaP384],
        ),
    ];

    for (layer, expected_schemes) in expected_table {
        for scheme in SignatureSchemeId::ALL {
            // Act
            let actual = layer.admits_scheme(scheme);

            // Assert
            assert_eq!(
                actual,
                expected_schemes.contains(&scheme),
                "layer {} scheme {}",
                layer.name(),
                scheme.name()
            );
        }
    }
} // layer_role_admits_exact_declared_schemes_per_layer

/// Covers: CR-03@v4, LC08, X33@v2, BRANCH-LAYER-CONTEXT-REPLAY-AND-SECRET-POLICY
/// Contract: admits_context_policy, required_replay_keying_mode, required_secret_material_kind, and context_byte_bounds enforce non-empty vs external-standard 0-byte context, explicit replay modes, and PostQuantumAnchorKey isolation.
/// Arrange: all eight SignatureLayerRole variants and both SignatureContextPolicy variants.
/// Act: query admits_context_policy across schemes and policies, required_replay_keying_mode, required_secret_material_kind, and context_byte_bounds.
/// Assert: RequiredNonEmpty bounds are 1..=255, EmptyExternalStandard bounds are 0..=0 (admitted solely on DidRfc9964Profile, UpstreamIngestAttestation, and Secp256k1 on BaseChainAccountAndIntent), replay modes match X33, and PostQuantumAnchorKey applies solely to PqAnchorRotationAndMigration.
#[test]
fn layer_context_replay_and_secret_material_policies_hold() {
    // Arrange
    let non_empty_bounds = SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds();
    let empty_bounds = SignatureContextPolicy::EmptyExternalStandard.context_byte_bounds();

    // Act
    let did_empty_mldsa = SignatureLayerRole::DidRfc9964Profile.admits_context_policy(
        SignatureSchemeId::MlDsa87,
        SignatureContextPolicy::EmptyExternalStandard,
    );
    let did_non_empty_mldsa = SignatureLayerRole::DidRfc9964Profile.admits_context_policy(
        SignatureSchemeId::MlDsa87,
        SignatureContextPolicy::RequiredNonEmpty,
    );
    let base_empty_secp = SignatureLayerRole::BaseChainAccountAndIntent.admits_context_policy(
        SignatureSchemeId::Secp256k1,
        SignatureContextPolicy::EmptyExternalStandard,
    );
    let base_empty_mldsa = SignatureLayerRole::BaseChainAccountAndIntent.admits_context_policy(
        SignatureSchemeId::MlDsa87,
        SignatureContextPolicy::EmptyExternalStandard,
    );
    let ingest_empty_p256 = SignatureLayerRole::UpstreamIngestAttestation.admits_context_policy(
        SignatureSchemeId::EcdsaP256,
        SignatureContextPolicy::EmptyExternalStandard,
    );
    let handshake_empty_mldsa = SignatureLayerRole::HandshakeAndContent.admits_context_policy(
        SignatureSchemeId::MlDsa87,
        SignatureContextPolicy::EmptyExternalStandard,
    );

    // Assert
    assert_eq!(
        non_empty_bounds.min_bytes(),
        MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES
    );
    assert_eq!(
        non_empty_bounds.max_bytes(),
        MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES
    );
    assert_eq!(empty_bounds.min_bytes(), 0);
    assert_eq!(empty_bounds.max_bytes(), 0);
    assert!(did_empty_mldsa);
    assert!(!did_non_empty_mldsa);
    assert!(base_empty_secp);
    assert!(!base_empty_mldsa);
    assert!(ingest_empty_p256);
    assert!(!handshake_empty_mldsa);

    assert_eq!(
        SignatureLayerRole::HandshakeAndContent.required_replay_keying_mode(),
        None
    );
    assert_eq!(
        SignatureLayerRole::DidRfc9964Profile.required_replay_keying_mode(),
        None
    );
    assert_eq!(
        SignatureLayerRole::UpstreamIngestAttestation.required_replay_keying_mode(),
        None
    );
    assert_eq!(
        SignatureLayerRole::ClaimVoucherAttestation.required_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::VoucherIdentifier)
    );
    assert_eq!(
        SignatureLayerRole::BaseChainAccountAndIntent.required_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::IntentCounter)
    );
    assert_eq!(
        SignatureLayerRole::ChainPqNativeIntent.required_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::IntentCounter)
    );
    assert_eq!(
        SignatureLayerRole::ChainPqContractSigner.required_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::IntentCounter)
    );
    assert_eq!(
        SignatureLayerRole::PqAnchorRotationAndMigration.required_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::RotationCounter)
    );

    for layer in SignatureLayerRole::ALL {
        let expected_secret_kind = if layer == SignatureLayerRole::PqAnchorRotationAndMigration {
            SecretMaterialKind::PostQuantumAnchorKey
        } else {
            SecretMaterialKind::IdentitySigningKey
        };
        assert_eq!(layer.required_secret_material_kind(), expected_secret_kind);
    }
} // layer_context_replay_and_secret_material_policies_hold

/// Covers: X33@v2, BRANCH-REPLAY-BINDING-PROJECTIONS, BRANCH-REPLAY-BINDING-ZERO-ROTATION-NONCE, BRANCH-REPLAY-BINDING-LAYER-MISMATCH, BRANCH-REPLAY-BINDING-LAYER-ADMITTED
/// Contract: SignatureReplayBinding projects kind and replay_keying_mode, refuses ExplicitRotationCounter(0), refuses layer mode mismatches, and admits matching bindings across all layer roles.
/// Arrange: LayerScopedNoCounter, ExplicitIntentCounter(42), ExplicitVoucherIdentifier(7), ExplicitRotationCounter(0), and ExplicitRotationCounter(9).
/// Act: evaluate kind(), replay_keying_mode(), and validate_for_layer across matching and mismatched layers.
/// Assert: projections match each variant, zero rotation counter returns ZeroExplicitRotationNonce, mismatched layers return ReplayBindingDisallowedForLayer, and matching layers return Ok(binding).
#[test]
fn replay_binding_projects_modes_and_enforces_layer_and_nonzero_rotation_invariants() {
    // Arrange
    let no_counter = SignatureReplayBinding::LayerScopedNoCounter;
    let intent_counter = SignatureReplayBinding::ExplicitIntentCounter(build_intent_nonce(
        IntentNonceConstructorParamsOverrides {
            replay_mode: None,
            counter: Some(42),
        },
    ));
    let voucher_id = SignatureReplayBinding::ExplicitVoucherIdentifier(build_voucher_nonce(
        VoucherNonceConstructorParamsOverrides {
            replay_mode: None,
            nonce: Some(7),
        },
    ));
    let zero_rotation = SignatureReplayBinding::ExplicitRotationCounter(0);
    let valid_rotation = SignatureReplayBinding::ExplicitRotationCounter(9);

    // Act
    let zero_rot_res =
        zero_rotation.validate_for_layer(SignatureLayerRole::PqAnchorRotationAndMigration);
    let mismatch_on_handshake =
        intent_counter.validate_for_layer(SignatureLayerRole::HandshakeAndContent);
    let mismatch_on_rotation =
        no_counter.validate_for_layer(SignatureLayerRole::PqAnchorRotationAndMigration);
    let admitted_handshake = no_counter.validate_for_layer(SignatureLayerRole::HandshakeAndContent);
    let admitted_intent =
        intent_counter.validate_for_layer(SignatureLayerRole::BaseChainAccountAndIntent);
    let admitted_voucher =
        voucher_id.validate_for_layer(SignatureLayerRole::ClaimVoucherAttestation);
    let admitted_rotation =
        valid_rotation.validate_for_layer(SignatureLayerRole::PqAnchorRotationAndMigration);

    // Assert
    assert_eq!(
        no_counter.kind(),
        SignatureReplayBindingKind::LayerScopedNoCounter
    );
    assert_eq!(no_counter.replay_keying_mode(), None);
    assert_eq!(
        intent_counter.kind(),
        SignatureReplayBindingKind::ExplicitIntentCounter
    );
    assert_eq!(
        intent_counter.replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::IntentCounter)
    );
    assert_eq!(
        voucher_id.kind(),
        SignatureReplayBindingKind::ExplicitVoucherIdentifier
    );
    assert_eq!(
        voucher_id.replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::VoucherIdentifier)
    );
    assert_eq!(
        valid_rotation.kind(),
        SignatureReplayBindingKind::ExplicitRotationCounter
    );
    assert_eq!(
        valid_rotation.replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::RotationCounter)
    );

    assert_eq!(
        zero_rot_res,
        Err(SignatureDeclarationError::ZeroExplicitRotationNonce)
    );
    assert_eq!(
        mismatch_on_handshake,
        Err(SignatureDeclarationError::ReplayBindingDisallowedForLayer {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            expected_mode: None,
            actual_kind: SignatureReplayBindingKind::ExplicitIntentCounter,
        })
    );
    assert_eq!(
        mismatch_on_rotation,
        Err(SignatureDeclarationError::ReplayBindingDisallowedForLayer {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            expected_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
            actual_kind: SignatureReplayBindingKind::LayerScopedNoCounter,
        })
    );
    assert_eq!(admitted_handshake, Ok(no_counter));
    assert_eq!(admitted_intent, Ok(intent_counter));
    assert_eq!(admitted_voucher, Ok(voucher_id));
    assert_eq!(admitted_rotation, Ok(valid_rotation));
} // replay_binding_projects_modes_and_enforces_layer_and_nonzero_rotation_invariants

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTIONS@v2, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN
/// Contract: all five closed *FormDescriptor types round-trip spellings and nonzero u8 wire codes, refuse unknown names/codes under their exact SignatureDeclarationDomain, and project deterministic wrapper descriptors, width bounds, scheme admission, and strictly ascending output_inheritance tables.
/// Arrange: ALL slices of all five *FormDescriptor enums, boundary unknown tokens, and expected inheritance slices.
/// Act: inspect projections, for_scheme mappings, wrapper descriptors, output_inheritance tables, and boundary admissions across all five descriptor types.
/// Assert: every projection and round-trip matches its declared specification and every unknown spelling or 0_u8 wire code fails closed under the descriptor's domain.
#[test]
fn form_descriptors_project_static_metadata_inheritance_and_boundary_admissions() {
    // Arrange
    let pq_anchor_form = SigningKeyFormDescriptor::MlDsa87PqAnchorSeed;
    let eip712_msg_form = SignatureMessageFormDescriptor::BaseChainEip712DigestIntent;

    macro_rules! verify_form_domain {
        ($ty:ty, $domain:expr) => {
            for &form in <$ty>::ALL.iter() {
                assert_eq!(<$ty>::try_from_name(form.name()), Ok(form));
                assert_eq!(<$ty>::try_from(form.name()), Ok(form));
                assert_eq!(<$ty>::try_from_wire_code(form.wire_code()), Ok(form));
                assert_eq!(<$ty>::try_from(form.wire_code()), Ok(form));
            }
            assert_eq!(
                <$ty>::try_from_wire_code(0_u8),
                Err(SignatureDeclarationError::UnknownU8WireCode {
                    domain: $domain,
                    wire_code: 0_u8,
                })
            );
            assert_eq!(
                <$ty>::try_from_name("unknown_form_descriptor"),
                Err(SignatureDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: "unknown_form_descriptor".to_owned(),
                })
            );
        };
    }

    // Act
    let sig_inheritance = DigitalSignatureFormDescriptor::MlDsa87.output_inheritance();
    let ver_inheritance = SignatureVerificationFormDescriptor::MlDsa87.output_inheritance();

    // Assert
    verify_form_domain!(
        SigningKeyFormDescriptor,
        SignatureDeclarationDomain::SigningKeyForm
    );
    verify_form_domain!(
        VerifyingKeyFormDescriptor,
        SignatureDeclarationDomain::VerifyingKeyForm
    );
    verify_form_domain!(
        SignatureMessageFormDescriptor,
        SignatureDeclarationDomain::MessageTranscriptForm
    );
    verify_form_domain!(
        DigitalSignatureFormDescriptor,
        SignatureDeclarationDomain::DigitalSignatureForm
    );
    verify_form_domain!(
        SignatureVerificationFormDescriptor,
        SignatureVerificationFormDescriptor::ALL
            .first()
            .map(|_| SignatureDeclarationDomain::VerificationReceiptForm)
            .expect("ALL non-empty")
    );

    assert_eq!(pq_anchor_form.scheme_id(), SignatureSchemeId::MlDsa87);
    assert_eq!(
        pq_anchor_form.material_kind(),
        SecretMaterialKind::PostQuantumAnchorKey
    );
    assert_eq!(
        pq_anchor_form.usage_isolation(),
        SignatureKeyUsageIsolation::SingleSchemeIsolated
    );
    assert_eq!(
        pq_anchor_form.key_byte_length(),
        ML_DSA_SEED_SIGNING_KEY_BYTES
    );
    assert_eq!(
        pq_anchor_form.raw_key_secret_form_descriptor(),
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
        }
    );
    assert_eq!(
        pq_anchor_form.single_use_form_descriptor(),
        SingleUseFormDescriptor::Unscoped {
            secret_form: pq_anchor_form.secret_form_descriptor(),
        }
    );

    for scheme in SignatureSchemeId::ALL {
        let vk_f = VerifyingKeyFormDescriptor::for_scheme(scheme);
        let sig_f = DigitalSignatureFormDescriptor::for_scheme(scheme);
        let ver_f = SignatureVerificationFormDescriptor::for_scheme(scheme);
        assert_eq!(vk_f.scheme_id(), scheme);
        assert_eq!(
            vk_f.usage_isolation(),
            SignatureKeyUsageIsolation::for_scheme(scheme)
        );
        assert!(vk_f.max_encoded_bytes() > vk_f.public_key_byte_bounds().max_bytes());
        assert_eq!(sig_f.scheme_id(), scheme);
        assert_eq!(
            sig_f.usage_isolation(),
            SignatureKeyUsageIsolation::for_scheme(scheme)
        );
        assert!(sig_f.max_encoded_bytes() > sig_f.signature_byte_bounds().max_bytes());
        assert_eq!(ver_f.scheme_id(), scheme);
        assert!(ver_f.max_encoded_bytes() >= 70);
    }

    assert!(eip712_msg_form.admits_scheme(SignatureSchemeId::Secp256k1));
    assert!(!eip712_msg_form.admits_scheme(SignatureSchemeId::MlDsa87));
    assert_eq!(
        eip712_msg_form.required_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::IntentCounter)
    );
    assert_eq!(
        eip712_msg_form.message_byte_bounds().min_bytes(),
        EIP712_HASH_BYTES
    );
    assert_eq!(
        eip712_msg_form.message_byte_bounds().max_bytes(),
        EIP712_HASH_BYTES
    );
    assert_eq!(eip712_msg_form.max_encoded_bytes(), 53);
    for msg_form in SignatureMessageFormDescriptor::ALL {
        if msg_form != eip712_msg_form {
            assert_eq!(
                msg_form.message_byte_bounds().min_bytes(),
                MIN_SIGNATURE_MESSAGE_BYTES
            );
            assert_eq!(
                msg_form.message_byte_bounds().max_bytes(),
                MAX_SIGNATURE_MESSAGE_BYTES
            );
            assert!(msg_form.max_encoded_bytes() > MAX_SIGNATURE_MESSAGE_BYTES);
        }
    }

    assert_eq!(sig_inheritance.operation, SignatureOperationKind::Sign);
    assert_eq!(
        sig_inheritance.inherited_fields,
        &[
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::SchemeId,
                source_slot: SignatureInputSlot::SigningKey,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::UsageIsolation,
                source_slot: SignatureInputSlot::SigningKey,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::SignerKeyCommitment,
                source_slot: SignatureInputSlot::SigningKey,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::LayerRole,
                source_slot: SignatureInputSlot::MessageTranscript,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::ContextPolicy,
                source_slot: SignatureInputSlot::MessageTranscript,
            },
        ]
    );
    for pair in sig_inheritance.inherited_fields.windows(2) {
        assert!(pair[0] < pair[1]);
    }

    assert_eq!(ver_inheritance.operation, SignatureOperationKind::Verify);
    assert_eq!(
        ver_inheritance.inherited_fields,
        &[
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::SchemeId,
                source_slot: SignatureInputSlot::VerifyingKey,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::VerifiedKeyCommitment,
                source_slot: SignatureInputSlot::VerifyingKey,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::LayerRole,
                source_slot: SignatureInputSlot::MessageTranscript,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::ContextPolicy,
                source_slot: SignatureInputSlot::MessageTranscript,
            },
            SignatureSlotInheritance {
                property: SignatureInheritedProperty::ReplayBinding,
                source_slot: SignatureInputSlot::MessageTranscript,
            },
        ]
    );
    for pair in ver_inheritance.inherited_fields.windows(2) {
        assert!(pair[0] < pair[1]);
    }
} // form_descriptors_project_static_metadata_inheritance_and_boundary_admissions
