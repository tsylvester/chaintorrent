//! Unit tests for [`super`] custody/input/output projections and secret-free refusal formatting.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    DigitalSignatureFormDescriptor, MAX_DECLARED_COMPONENT_EXCLUSIONS, SignatureCollaboratorSet,
    SignatureContextPolicy, SignatureIdentifier, SignatureInheritedProperty, SignatureInputSlot,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureOutputFormInheritance, SignatureSlotInheritance,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};

use super::{
    SignatureCompositionRefusal, SignatureEmittedOutputForm, SignatureInputForms,
    SignatureProtocolFormBinding, SignatureSignInputFormsOverrides, SignatureSigningCustodyForm,
    SignatureVerifyInputFormsOverrides, build_signature_sign_input_forms,
    build_signature_verify_input_forms,
};

/// Covers: CR-03, BRANCH-CUSTODY-FORM-PERSISTENT
/// Contract: for_persistent_key constructs Persistent custody with the key's secret_form_descriptor, returning Some(secret_form) on secret_form() and None on single_use_form().
/// Arrange: SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded (4,969-byte PostQuantumAnchorKey encoded frame).
/// Act: invoke SignatureSigningCustodyForm::for_persistent_key and inspect secret_form() and single_use_form().
/// Assert: equals Persistent { secret_form: PostQuantumAnchorKey { declared_byte_length: 4_969 } }, secret_form() returns Some(expected), and single_use_form() returns None.
#[test]
fn persistent_custody_form_projects_secret_form_and_omits_single_use_form() {
    // Arrange
    let key_form = SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded;
    let expected_secret = SecretFormDescriptor::PostQuantumAnchorKey {
        declared_byte_length: 4_969,
    };

    // Act
    let custody = SignatureSigningCustodyForm::for_persistent_key(key_form);

    // Assert
    assert_eq!(
        custody,
        SignatureSigningCustodyForm::Persistent {
            secret_form: expected_secret,
        }
    );
    assert_eq!(custody.secret_form(), Some(expected_secret));
    assert_eq!(custody.single_use_form(), None);
} // persistent_custody_form_projects_secret_form_and_omits_single_use_form

/// Covers: CR-03, BRANCH-CUSTODY-FORM-SINGLE-USE
/// Contract: for_single_use_key constructs Unscoped secret SingleUse custody and delegates secret_form() to SingleUseFormDescriptor::secret_form while returning Some(single_use_form) on single_use_form().
/// Arrange: SigningKeyFormDescriptor::CompositeMlDsa87P384Seed (281-byte IdentitySigningKey frame) and a PublicUnscoped SingleUseFormDescriptor.
/// Act: invoke SignatureSigningCustodyForm::for_single_use_key and inspect secret_form() and single_use_form() on both secret and public SingleUse variants.
/// Assert: secret single-use returns Unscoped wrapping IdentitySigningKey(281) on both projections, while PublicUnscoped returns None on secret_form() and Some(public_single_use) on single_use_form().
#[test]
fn single_use_custody_form_projects_single_use_and_optional_secret_form() {
    // Arrange
    let key_form = SigningKeyFormDescriptor::CompositeMlDsa87P384Seed;
    let expected_secret = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 281,
    };
    let expected_single_use = SingleUseFormDescriptor::Unscoped {
        secret_form: expected_secret,
    };
    let public_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 64,
    };
    let public_custody = SignatureSigningCustodyForm::SingleUse {
        single_use_form: public_single_use,
    };

    // Act
    let secret_custody = SignatureSigningCustodyForm::for_single_use_key(key_form);

    // Assert
    assert_eq!(
        secret_custody,
        SignatureSigningCustodyForm::SingleUse {
            single_use_form: expected_single_use,
        }
    );
    assert_eq!(secret_custody.secret_form(), Some(expected_secret));
    assert_eq!(secret_custody.single_use_form(), Some(expected_single_use));
    assert_eq!(public_custody.secret_form(), None);
    assert_eq!(public_custody.single_use_form(), Some(public_single_use));
} // single_use_custody_form_projects_single_use_and_optional_secret_form

/// Covers: CR-03, BRANCH-INPUT-AND-OUTPUT-FORM-PROJECTIONS
/// Contract: SignatureInputForms::operation and SignatureEmittedOutputForm::{operation, scheme_id, output_inheritance} map closed Sign/DigitalSignature and Verify/VerificationReceipt variants accurately.
/// Arrange: built Sign and Verify SignatureInputForms and DigitalSignature(CompositeMlDsa65P384) plus VerificationReceipt(EcdsaP384) emitted forms.
/// Act: evaluate operation() on both input forms and operation(), scheme_id(), and output_inheritance() on both emitted forms.
/// Assert: Sign and DigitalSignature yield SignatureOperationKind::Sign, Verify and VerificationReceipt yield SignatureOperationKind::Verify, and scheme_id() and static inheritance slices match exact independent expectations.
#[test]
fn input_and_emitted_output_forms_project_operation_scheme_and_inheritance() {
    // Arrange
    let sign_inputs = SignatureInputForms::Sign(build_signature_sign_input_forms(
        SignatureSignInputFormsOverrides::default(),
    ));
    let verify_inputs = SignatureInputForms::Verify(build_signature_verify_input_forms(
        SignatureVerifyInputFormsOverrides::default(),
    ));
    let emitted_signature = SignatureEmittedOutputForm::DigitalSignature(
        DigitalSignatureFormDescriptor::CompositeMlDsa65P384,
    );
    let emitted_verification = SignatureEmittedOutputForm::VerificationReceipt(
        SignatureVerificationFormDescriptor::EcdsaP384,
    );
    const EXPECTED_SIGN_FIELDS: [SignatureSlotInheritance; 5] = [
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
    ];
    const EXPECTED_VERIFY_FIELDS: [SignatureSlotInheritance; 5] = [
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
    ];

    // Act
    let sign_op = sign_inputs.operation();
    let verify_op = verify_inputs.operation();
    let sig_inheritance = emitted_signature.output_inheritance();
    let ver_inheritance = emitted_verification.output_inheritance();

    // Assert
    assert_eq!(sign_op, SignatureOperationKind::Sign);
    assert_eq!(verify_op, SignatureOperationKind::Verify);
    assert_eq!(emitted_signature.operation(), SignatureOperationKind::Sign);
    assert_eq!(
        emitted_signature.scheme_id(),
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
    );
    assert_eq!(
        sig_inheritance,
        SignatureOutputFormInheritance {
            operation: SignatureOperationKind::Sign,
            inherited_fields: &EXPECTED_SIGN_FIELDS,
        }
    );
    assert_eq!(
        emitted_verification.operation(),
        SignatureOperationKind::Verify
    );
    assert_eq!(
        emitted_verification.scheme_id(),
        SignatureSchemeId::EcdsaP384
    );
    assert_eq!(
        ver_inheritance,
        SignatureOutputFormInheritance {
            operation: SignatureOperationKind::Verify,
            inherited_fields: &EXPECTED_VERIFY_FIELDS,
        }
    );
} // input_and_emitted_output_forms_project_operation_scheme_and_inheritance

/// Covers: CR-03, S40, X33, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every closed SignatureCompositionRefusal variant formats a secret-free Display diagnostic from canonical .name() spellings, wrapper Display summaries, and integer bounds, and Error::source returns None.
/// Arrange: table of all twenty-four closed SignatureCompositionRefusal variants (plus SingleUse custody and companion binding sub-cases) paired with expected canonical substrings.
/// Act: format each refusal via Display::to_string and query std::error::Error::source.
/// Assert: every formatted message is non-empty, contains its expected canonical identifier or descriptor spelling, omits raw hex/commitment markers, and reports source().is_none().
#[test]
fn composition_refusal_display_is_secret_free_and_source_is_none_across_all_variants() {
    // Arrange
    let cases: [(&str, SignatureCompositionRefusal, &str); 30] = [
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: collaborator_set_mismatch",
            SignatureCompositionRefusal::CollaboratorSetMismatch {
                member_identifier: SignatureIdentifier::MlDsa87,
                scheme_id: SignatureSchemeId::MlDsa87,
                expected_set: SignatureCollaboratorSet::RandomSource,
                actual_set: SignatureCollaboratorSet::None,
            },
            "random_source",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: operation_mismatch",
            SignatureCompositionRefusal::OperationMismatch {
                planned_operation: SignatureOperationKind::Sign,
                actual_operation: SignatureOperationKind::Verify,
            },
            "verify",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: pq_rotation_authority_denied",
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
                member_identifier: SignatureIdentifier::Secp256k1,
                scheme_id: SignatureSchemeId::Secp256k1,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
            "pq_anchor_rotation_and_migration",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: scheme_disallowed_for_layer",
            SignatureCompositionRefusal::SchemeDisallowedForLayer {
                member_identifier: SignatureIdentifier::Secp256k1,
                scheme_id: SignatureSchemeId::Secp256k1,
                layer_role: SignatureLayerRole::HandshakeAndContent,
            },
            "handshake_and_content",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: context_policy_disallowed",
            SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id: SignatureSchemeId::MlDsa87,
                layer_role: SignatureLayerRole::DidRfc9964Profile,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
            },
            "required_non_empty",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: signing_key_scheme_or_isolation_mismatch",
            SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch {
                expected_scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                actual_scheme: SignatureSchemeId::MlDsa87,
                expected_isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
                actual_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            },
            "composite_exclusive_no_component_reuse",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: signing_key_material_kind_mismatch",
            SignatureCompositionRefusal::SigningKeyMaterialKindMismatch {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                expected_kind: SecretMaterialKind::PostQuantumAnchorKey,
                actual_kind: SecretMaterialKind::IdentitySigningKey,
            },
            "post_quantum_anchor_key",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: unaccepted_signing_key_form",
            SignatureCompositionRefusal::UnacceptedSigningKeyForm {
                member_identifier: SignatureIdentifier::MlDsa87,
                form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentityExpanded,
            },
            "ml_dsa_87_identity_expanded",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: memory_only_signing_custody_forbidden",
            SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden {
                custody_class: SecretCustodyClass::MemoryOnly,
            },
            "memory_only",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: invalid_single_use_signing_scope",
            SignatureCompositionRefusal::InvalidSingleUseSigningScope {
                actual_scope: SingleUseScope::AssetScope,
            },
            "asset_scope",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: invalid_single_use_signing_payload_kind",
            SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind {
                actual_kind: SingleUsePayloadKind::Public,
            },
            "public",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: signing_custody_descriptor_mismatch_persistent",
            SignatureCompositionRefusal::SigningCustodyDescriptorMismatch {
                signing_key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
                actual_custody_form: SignatureSigningCustodyForm::Persistent {
                    secret_form: SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 32,
                    },
                },
            },
            "wrapping_key:custody_protected:32B",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: signing_custody_descriptor_mismatch_single_use",
            SignatureCompositionRefusal::SigningCustodyDescriptorMismatch {
                signing_key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
                actual_custody_form: SignatureSigningCustodyForm::SingleUse {
                    single_use_form: SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::IdentitySigningKey {
                            declared_byte_length: 32,
                        },
                    },
                },
            },
            "unscoped:identity_signing_key:custody_protected:32B",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: unaccepted_verifying_key_form",
            SignatureCompositionRefusal::UnacceptedVerifyingKeyForm {
                member_identifier: SignatureIdentifier::Secp256k1,
                expected_scheme: SignatureSchemeId::Secp256k1,
                form_descriptor: VerifyingKeyFormDescriptor::Ed25519,
            },
            "verifying_key_ed25519",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: unaccepted_digital_signature_form",
            SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
                member_identifier: SignatureIdentifier::MlDsa87,
                expected_scheme: SignatureSchemeId::MlDsa87,
                expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                form_descriptor: DigitalSignatureFormDescriptor::MlDsa65,
            },
            "digital_signature_ml_dsa_65",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: message_layer_or_context_mismatch_with_modes",
            SignatureCompositionRefusal::MessageLayerOrContextMismatch {
                planned_layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                message_layer_role: SignatureLayerRole::HandshakeAndContent,
                planned_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                message_context_policy: SignatureContextPolicy::EmptyExternalStandard,
                planned_replay_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
                message_replay_mode: None,
            },
            "rotation_counter",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: unaccepted_message_form",
            SignatureCompositionRefusal::UnacceptedMessageForm {
                member_identifier: SignatureIdentifier::P256,
                form_descriptor: SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
            },
            "upstream_ingest_empty_context",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: incompatible_binding_handshake",
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role: SignatureLayerRole::HandshakeAndContent,
                scheme_id: SignatureSchemeId::Ed25519,
                binding: SignatureProtocolFormBinding::HandshakeCommitment(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
            },
            "handshake_key_commitment_pq_or_hybrid",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: incompatible_binding_pq_anchor",
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role: SignatureLayerRole::HandshakeAndContent,
                scheme_id: SignatureSchemeId::MlDsa87,
                binding: SignatureProtocolFormBinding::PqAnchorCommitment(
                    PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                ),
            },
            "pq_key_commitment_rotation_guarded_ml_dsa_87",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: incompatible_binding_did_anchor",
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role: SignatureLayerRole::DidRfc9964Profile,
                scheme_id: SignatureSchemeId::MlDsa87,
                binding: SignatureProtocolFormBinding::DidAnchor(
                    DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                ),
            },
            "did_document_anchor_on_chain_jcs_digest",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: incompatible_binding_signed_intent",
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role: SignatureLayerRole::HandshakeAndContent,
                scheme_id: SignatureSchemeId::MlDsa87,
                binding: SignatureProtocolFormBinding::SignedIntent(
                    SignedIntentFormDescriptor::PqNativeMlDsa87,
                ),
            },
            "signed_intent_pq_native_ml_dsa_87",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: incompatible_binding_claim_voucher",
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role: SignatureLayerRole::ClaimVoucherAttestation,
                scheme_id: SignatureSchemeId::Secp256k1,
                binding: SignatureProtocolFormBinding::ClaimVoucher(
                    ClaimVoucherFormDescriptor::PqPureMlDsa87,
                ),
            },
            "claim_voucher_pq_pure_ml_dsa_87",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: incompatible_binding_principal_width",
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                scheme_id: SignatureSchemeId::Secp256k1,
                binding: SignatureProtocolFormBinding::PrincipalWidth(
                    PrincipalIdFormDescriptor::ProtocolBytes64,
                ),
            },
            "principal_id_protocol_bytes64",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: zero_provenance_commitment",
            SignatureCompositionRefusal::ZeroProvenanceCommitment,
            "zero",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: too_many_provenance_commitments",
            SignatureCompositionRefusal::TooManyProvenanceCommitments {
                actual_count: 65,
                max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
            },
            "65",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: provenance_signer_commitment_mismatch",
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            },
            "verify",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: missing_composite_component_provenance",
            SignatureCompositionRefusal::MissingCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
            "composite_mldsa87_ecdsa_p384_sha512",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: unexpected_composite_component_provenance",
            SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::Ed25519,
            },
            "ed25519",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: duplicate_composite_component_provenance",
            SignatureCompositionRefusal::DuplicateCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            },
            "composite_mldsa65_ecdsa_p384_sha512",
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE: composite_component_key_reuse_forbidden",
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            },
            "composite_exclusive_no_component_reuse",
        ),
    ];

    for (case_name, refusal, expected_token) in cases {
        // Act
        let rendered = refusal.to_string();
        let source = refusal.source();

        // Assert
        assert!(
            !rendered.is_empty(),
            "{case_name}: Display output must be non-empty"
        );
        assert!(
            rendered.contains(expected_token),
            "{case_name}: expected '{expected_token}' in '{rendered}'"
        );
        assert!(
            !rendered.contains("0x"),
            "{case_name}: Display output must omit raw hex or commitment markers"
        );
        assert!(
            source.is_none(),
            "{case_name}: Error::source must return None"
        );
    }
} // composition_refusal_display_is_secret_free_and_source_is_none_across_all_variants
