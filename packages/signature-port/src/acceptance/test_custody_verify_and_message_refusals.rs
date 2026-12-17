//! Unit tests for [`super::accept_signature_forms`] `Sign` custody-wrapper, `Verify` input-slot, and shared `MessageTranscript` refusals.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    DigitalSignatureFormDescriptor, SignatureByteWidthBoundsConstructorParamsOverrides,
    SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMemberDeclarationParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParamsInputOverrides, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor, build_signature_byte_width_bounds,
    build_signature_member_declaration, build_signature_stage_plan_params,
};

use super::{
    SignatureAcceptanceDepsOverrides, SignatureAcceptanceParamsOverrides,
    SignatureAcceptancePayloadOverrides, SignatureCompositionRefusal, SignatureInputForms,
    SignatureSignInputFormsOverrides, SignatureSigningCustodyForm,
    SignatureVerifyInputFormsOverrides, accept_signature_forms, build_signature_acceptance_deps,
    build_signature_acceptance_params, build_signature_acceptance_payload,
    build_signature_sign_input_forms, build_signature_verify_input_forms,
};

/// Covers: CR-03, BRANCH-ACCEPT-SIGN-SINGLE-USE-SCOPE-REFUSED, BRANCH-ACCEPT-SIGN-SINGLE-USE-PAYLOAD-KIND-REFUSED, BRANCH-ACCEPT-SIGN-MEMORY-ONLY-CUSTODY-REFUSED, BRANCH-ACCEPT-SIGN-CUSTODY-DESCRIPTOR-MISMATCH
/// Contract: accept_signature_forms refuses scoped or public single-use wrappers, memory-only secrets, and mismatched wrapper descriptors on the Sign custody slot ahead of receipt decode.
/// Arrange: table of Sign custody overrides covering AssetScope, EntitlementScope, PublicUnscoped, persistent and single-use MemoryOnly secrets, and persistent and single-use CustodyProtected descriptor mismatches.
/// Act: invoke accept_signature_forms on each row against default MlDsa87 Sign parameters.
/// Assert: each row returns the exact whole SignatureCompositionRefusal variant for its custody violation.
#[test]
fn accept_signature_forms_refuses_invalid_signing_custody_forms() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let protected_secret = SigningKeyFormDescriptor::MlDsa87IdentitySeed.secret_form_descriptor();
    let wrong_length_custody = SignatureSigningCustodyForm::Persistent {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 4_969,
        },
    };
    let wrong_kind_single_use = SignatureSigningCustodyForm::SingleUse {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 105,
            },
        },
    };
    let cases = [
        (
            "BRANCH-ACCEPT-SIGN-SINGLE-USE-SCOPE-REFUSED: asset_scope",
            SignatureSigningCustodyForm::SingleUse {
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: protected_secret,
                },
            },
            SignatureCompositionRefusal::InvalidSingleUseSigningScope {
                actual_scope: SingleUseScope::AssetScope,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-SINGLE-USE-SCOPE-REFUSED: entitlement_scope",
            SignatureSigningCustodyForm::SingleUse {
                single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: protected_secret,
                },
            },
            SignatureCompositionRefusal::InvalidSingleUseSigningScope {
                actual_scope: SingleUseScope::EntitlementScope,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-SINGLE-USE-PAYLOAD-KIND-REFUSED: public_unscoped",
            SignatureSigningCustodyForm::SingleUse {
                single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 105,
                },
            },
            SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind {
                actual_kind: SingleUsePayloadKind::Public,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-MEMORY-ONLY-CUSTODY-REFUSED: persistent_piece_group_key",
            SignatureSigningCustodyForm::Persistent {
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 105,
                },
            },
            SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden {
                custody_class: SecretCustodyClass::MemoryOnly,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-MEMORY-ONLY-CUSTODY-REFUSED: unscoped_single_use_decrypted_credential",
            SignatureSigningCustodyForm::SingleUse {
                single_use_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 105,
                    },
                },
            },
            SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden {
                custody_class: SecretCustodyClass::MemoryOnly,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-CUSTODY-DESCRIPTOR-MISMATCH: persistent_wrong_declared_length",
            wrong_length_custody,
            SignatureCompositionRefusal::SigningCustodyDescriptorMismatch {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                actual_custody_form: wrong_length_custody,
            },
        ),
        (
            "BRANCH-ACCEPT-SIGN-CUSTODY-DESCRIPTOR-MISMATCH: single_use_wrong_material_kind",
            wrong_kind_single_use,
            SignatureCompositionRefusal::SigningCustodyDescriptorMismatch {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                actual_custody_form: wrong_kind_single_use,
            },
        ),
    ];

    for (case_name, signing_custody_form, expected_refusal) in cases {
        let params =
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default());
        let payload = build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
            input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides {
                    signing_custody_form: Some(signing_custody_form),
                    ..SignatureSignInputFormsOverrides::default()
                },
            ))),
            ..SignatureAcceptancePayloadOverrides::default()
        });

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_refuses_invalid_signing_custody_forms

/// Covers: CR-03, S40, X33, BRANCH-ACCEPT-VERIFY-UNACCEPTED-VERIFYING-KEY-FORM, BRANCH-ACCEPT-VERIFY-UNACCEPTED-SIGNATURE-FORM, BRANCH-ACCEPT-MESSAGE-LAYER-OR-CONTEXT-MISMATCH, BRANCH-ACCEPT-UNACCEPTED-MESSAGE-FORM
/// Contract: accept_signature_forms refuses foreign verifying-key or signature forms on Verify, message forms disagreeing with planned layer/context/replay mode, and message forms excluded from accepted_message_forms.
/// Arrange: table isolating foreign VerifyingKeyFormDescriptor, foreign DigitalSignatureFormDescriptor, MessageTranscript layer/context mismatch, and excluded UpstreamIngestEmptyContext on P256.
/// Act: invoke accept_signature_forms on each row.
/// Assert: each row returns the exact whole SignatureCompositionRefusal variant for its branch.
#[test]
fn accept_signature_forms_refuses_verify_slot_and_message_transcript_mismatches() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let zero_bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(0),
            max_bytes: Some(0),
        });
    let verify_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let cases = [
        (
            "BRANCH-ACCEPT-VERIFY-UNACCEPTED-VERIFYING-KEY-FORM: foreign verifying key on mldsa87",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(verify_plan.clone()),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Verify(
                    build_signature_verify_input_forms(SignatureVerifyInputFormsOverrides {
                        verifying_key_form: Some(VerifyingKeyFormDescriptor::Secp256k1),
                        message_form: Some(
                            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
                        ),
                        signature_form: Some(DigitalSignatureFormDescriptor::MlDsa87),
                    }),
                )),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::UnacceptedVerifyingKeyForm {
                member_identifier: SignatureIdentifier::MlDsa87,
                expected_scheme: SignatureSchemeId::MlDsa87,
                form_descriptor: VerifyingKeyFormDescriptor::Secp256k1,
            },
        ),
        (
            "BRANCH-ACCEPT-VERIFY-UNACCEPTED-SIGNATURE-FORM: foreign signature form on mldsa87",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(verify_plan),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Verify(
                    build_signature_verify_input_forms(SignatureVerifyInputFormsOverrides {
                        verifying_key_form: Some(VerifyingKeyFormDescriptor::MlDsa87),
                        message_form: Some(
                            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
                        ),
                        signature_form: Some(DigitalSignatureFormDescriptor::CompositeMlDsa87P384),
                    }),
                )),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
                member_identifier: SignatureIdentifier::MlDsa87,
                expected_scheme: SignatureSchemeId::MlDsa87,
                expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                form_descriptor: DigitalSignatureFormDescriptor::CompositeMlDsa87P384,
            },
        ),
        (
            "BRANCH-ACCEPT-MESSAGE-LAYER-OR-CONTEXT-MISMATCH: did empty context message on handshake stage",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
                    SignatureSignInputFormsOverrides {
                        message_form: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
                        ..SignatureSignInputFormsOverrides::default()
                    },
                ))),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::MessageLayerOrContextMismatch {
                planned_layer_role: SignatureLayerRole::HandshakeAndContent,
                message_layer_role: SignatureLayerRole::DidRfc9964Profile,
                planned_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                message_context_policy: SignatureContextPolicy::EmptyExternalStandard,
                planned_replay_mode: None,
                message_replay_mode: None,
            },
        ),
        (
            "BRANCH-ACCEPT-UNACCEPTED-MESSAGE-FORM: message form excluded by member declaration",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::P256),
                        scheme_id: Some(SignatureSchemeId::EcdsaP256),
                        accepted_message_forms: Some(BTreeSet::from([
                            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
                        ])),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
                        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                        declared_context_bounds: Some(zero_bounds),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
                input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
                    SignatureSignInputFormsOverrides {
                        signing_key_form: Some(SigningKeyFormDescriptor::EcdsaP256IdentityScalar),
                        message_form: Some(
                            SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
                        ),
                        ..SignatureSignInputFormsOverrides::default()
                    },
                ))),
                ..SignatureAcceptancePayloadOverrides::default()
            }),
            SignatureCompositionRefusal::UnacceptedMessageForm {
                member_identifier: SignatureIdentifier::P256,
                form_descriptor: SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_refuses_verify_slot_and_message_transcript_mismatches
