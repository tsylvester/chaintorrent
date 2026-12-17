//! Unit tests for [`super`] canonical derived `Ord` ordering and `Sign` / `Verify` acceptance success paths.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    CompositeComponentKeyCommitmentsOverrides, DigitalSignatureFormDescriptor,
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureCollaboratorSet,
    SignatureContextPolicy, SignatureIdentifier, SignatureInheritedProperty, SignatureInputSlot,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclarationParamsOverrides,
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureOutputFormInheritance,
    SignatureSlotInheritance, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
    build_composite_component_key_commitments, build_signature_byte_width_bounds,
    build_signature_member_declaration, build_signature_stage_plan_params,
};

use super::{
    AcceptSignatureFormsFn, SignatureAcceptanceDeps, SignatureAcceptanceDepsOverrides,
    SignatureAcceptanceParamsOverrides, SignatureAcceptancePayloadOverrides,
    SignatureAcceptedForms, SignatureAcceptedFormsOverrides, SignatureEmittedOutputForm,
    SignatureInputForms, SignatureKeyProvenanceOverrides, SignatureProtocolFormBinding,
    SignatureSignInputFormsOverrides, SignatureSigningCustodyForm,
    SignatureVerifyInputFormsOverrides, accept_signature_forms, build_signature_acceptance_deps,
    build_signature_acceptance_params, build_signature_acceptance_payload,
    build_signature_accepted_forms, build_signature_key_provenance,
    build_signature_sign_input_forms, build_signature_verify_input_forms,
    mock_accept_signature_forms,
};

/// Covers: CR-03, S40, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks every closed enum in strictly ascending declared variant order and orders carried fields and ordered form bundles deterministically across BTreeSet.
/// Arrange: samples of all nine Ord types in acceptance across distinct variants and single-field variations.
/// Act: compare adjacent variants and single-field variations via Ord and collect reversed samples into BTreeSet.
/// Assert: every variant sequence and single-field variation orders strictly ascending and BTreeSet iteration reproduces canonical order.
#[test]
fn closed_set_enums_and_ordered_bundles_follow_canonical_derived_ord() {
    // Arrange
    let deps_a = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let deps_b = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let custody_persistent_low = SignatureSigningCustodyForm::for_persistent_key(
        SigningKeyFormDescriptor::MlDsa87IdentitySeed,
    );
    let custody_persistent_high = SignatureSigningCustodyForm::for_persistent_key(
        SigningKeyFormDescriptor::MlDsa87IdentityExpanded,
    );
    let custody_single_use = SignatureSigningCustodyForm::for_single_use_key(
        SigningKeyFormDescriptor::MlDsa87IdentitySeed,
    );
    let sign_low = build_signature_sign_input_forms(SignatureSignInputFormsOverrides::default());
    let sign_high = build_signature_sign_input_forms(SignatureSignInputFormsOverrides {
        message_form: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
        ..SignatureSignInputFormsOverrides::default()
    });
    let verify_low =
        build_signature_verify_input_forms(SignatureVerifyInputFormsOverrides::default());
    let verify_high = build_signature_verify_input_forms(SignatureVerifyInputFormsOverrides {
        message_form: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
        ..SignatureVerifyInputFormsOverrides::default()
    });
    let input_variants = [
        SignatureInputForms::Sign(sign_low),
        SignatureInputForms::Sign(sign_high),
        SignatureInputForms::Verify(verify_low),
        SignatureInputForms::Verify(verify_high),
    ];
    let binding_variants = [
        SignatureProtocolFormBinding::HandshakeCommitment(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ),
        SignatureProtocolFormBinding::HandshakeCommitment(
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ),
        SignatureProtocolFormBinding::PqAnchorCommitment(
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ),
        SignatureProtocolFormBinding::DidAnchor(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        SignatureProtocolFormBinding::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        SignatureProtocolFormBinding::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
        SignatureProtocolFormBinding::PrincipalWidth(PrincipalIdFormDescriptor::EvmBytes20),
        SignatureProtocolFormBinding::PrincipalWidth(PrincipalIdFormDescriptor::ProtocolBytes64),
    ];
    let params_low = build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
        collaborator_set: Some(SignatureCollaboratorSet::None),
        ..SignatureAcceptanceParamsOverrides::default()
    });
    let params_high =
        build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default());
    let emitted_variants = [
        SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::MlDsa87),
        SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::Ed25519),
        SignatureEmittedOutputForm::VerificationReceipt(
            SignatureVerificationFormDescriptor::MlDsa87,
        ),
        SignatureEmittedOutputForm::VerificationReceipt(
            SignatureVerificationFormDescriptor::Ed25519,
        ),
    ];
    let accepted_low = build_signature_accepted_forms(SignatureAcceptedFormsOverrides::default());
    let accepted_high = build_signature_accepted_forms(SignatureAcceptedFormsOverrides {
        member_identifier: Some(SignatureIdentifier::MlDsa65),
        ..SignatureAcceptedFormsOverrides::default()
    });

    // Act
    let deps_set: Vec<SignatureAcceptanceDeps> =
        BTreeSet::from([deps_b, deps_a]).into_iter().collect();
    let ordered_bindings: Vec<SignatureProtocolFormBinding> = binding_variants
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_inputs: Vec<SignatureInputForms> = input_variants
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_emitted: Vec<SignatureEmittedOutputForm> = emitted_variants
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_accepted: Vec<SignatureAcceptedForms> =
        BTreeSet::from([accepted_high, accepted_low])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(deps_set, vec![deps_a]);
    assert!(custody_persistent_low < custody_persistent_high);
    assert!(custody_persistent_high < custody_single_use);
    assert!(sign_low < sign_high);
    assert!(verify_low < verify_high);
    assert!(params_low < params_high);
    assert_eq!(ordered_bindings, binding_variants);
    assert_eq!(ordered_inputs, input_variants);
    assert_eq!(ordered_emitted, emitted_variants);
    assert_eq!(ordered_accepted, vec![accepted_low, accepted_high]);
} // closed_set_enums_and_ordered_bundles_follow_canonical_derived_ord

/// Covers: CR-03, S40, X33, BRANCH-ACCEPT-SIGN-SUCCESS
/// Contract: accept_signature_forms admits valid persistent and Unscoped single-use Sign inputs with compatible protocol binding and composite provenance, returning DigitalSignature emitted form and inheritance.
/// Arrange: CompositeMlDsa87P384 Sign stage on ChainPqContractSigner with Unscoped secret SingleUse custody, AnySchemeSigner binding, and disjoint composite provenance, plus mock_accept_signature_forms typed as AcceptSignatureFormsFn.
/// Act: invoke accept_signature_forms on the composite Sign stage and invoke mock_accept_signature_forms on default inputs.
/// Assert: returns Ok(SignatureAcceptedForms) with DigitalSignature(CompositeMlDsa87P384), RandomSource collaborator set, IntentCounter replay mode, and Sign inheritance, and mock_accept_signature_forms returns default MlDsa87 accepted forms.
#[test]
fn accept_signature_forms_admits_valid_sign_stage_with_single_use_custody_and_composite_provenance()
{
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(8),
            max_bytes: Some(64),
        });
    let params = build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
        declaration: Some(build_signature_member_declaration(
            SignatureMemberDeclarationParamsOverrides {
                member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
                scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                ..SignatureMemberDeclarationParamsOverrides::default()
            },
        )),
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Sign),
                layer_role: Some(SignatureLayerRole::ChainPqContractSigner),
                context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                declared_context_bounds: Some(bounds),
                disallowed_component_commitments: Some(BTreeSet::from([
                    [0x99; BYTES64_IDENTIFIER_BYTES]
                ])),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
        collaborator_set: Some(SignatureCollaboratorSet::RandomSource),
    });
    let payload = build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
        input_forms: Some(SignatureInputForms::Sign(build_signature_sign_input_forms(
            SignatureSignInputFormsOverrides {
                signing_key_form: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
                signing_custody_form: Some(SignatureSigningCustodyForm::for_single_use_key(
                    SigningKeyFormDescriptor::CompositeMlDsa87P384Seed,
                )),
                message_form: Some(
                    SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext,
                ),
            },
        ))),
        protocol_binding: Some(Some(SignatureProtocolFormBinding::HandshakeCommitment(
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        ))),
        provenance: Some(Some(build_signature_key_provenance(
            SignatureKeyProvenanceOverrides {
                active_key_commitment: Some([0x11; BYTES64_IDENTIFIER_BYTES]),
                composite_components: Some(Some(build_composite_component_key_commitments(
                    CompositeComponentKeyCommitmentsOverrides::default(),
                ))),
                peer_standalone_key_commitments: Some(BTreeSet::from([
                    [0x77; BYTES64_IDENTIFIER_BYTES]
                ])),
                peer_composite_component_commitments: Some(BTreeSet::from([
                    [0x88; BYTES64_IDENTIFIER_BYTES]
                ])),
                ..SignatureKeyProvenanceOverrides::default()
            },
        ))),
    });
    let mock_fn: AcceptSignatureFormsFn = mock_accept_signature_forms;

    // Act
    let outcome = accept_signature_forms(&deps, params, payload);
    let mock_outcome = mock_fn(
        &deps,
        build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
        build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides::default()),
    );

    // Assert
    assert_eq!(
        outcome,
        Ok(SignatureAcceptedForms {
            member_identifier: SignatureIdentifier::CompositeMlDsa87P384,
            scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            collaborator_set: SignatureCollaboratorSet::RandomSource,
            key_usage_isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            layer_role: SignatureLayerRole::ChainPqContractSigner,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            declared_context_bounds: bounds,
            required_replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            emitted_form: SignatureEmittedOutputForm::DigitalSignature(
                DigitalSignatureFormDescriptor::CompositeMlDsa87P384,
            ),
            output_inheritance: SignatureOutputFormInheritance {
                operation: SignatureOperationKind::Sign,
                inherited_fields: &[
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
                ],
            },
        })
    );
    assert_eq!(
        mock_outcome,
        Ok(build_signature_accepted_forms(
            SignatureAcceptedFormsOverrides::default()
        ))
    );
} // accept_signature_forms_admits_valid_sign_stage_with_single_use_custody_and_composite_provenance

/// Covers: CR-03, S40, X33, BRANCH-ACCEPT-VERIFY-SUCCESS
/// Contract: accept_signature_forms admits Verify stages with explicit VerifyingKeyFormDescriptor (including Secp256k1 on BaseChainAccountAndIntent without public-key recovery), returning VerificationReceipt emitted form and replay-bound inheritance.
/// Arrange: Secp256k1 Verify stage on BaseChainAccountAndIntent under EmptyExternalStandard (BaseChainEip712DigestIntent), SignedIntent(EvmEip712) binding, and matching active/signer provenance commitments.
/// Act: invoke accept_signature_forms on the Secp256k1 Verify stage.
/// Assert: returns Ok(SignatureAcceptedForms) with VerificationReceipt(Secp256k1), None collaborator set, IntentCounter replay mode, and Verify inheritance.
#[test]
fn accept_signature_forms_admits_valid_secp256k1_verify_stage_with_explicit_verifying_key() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let zero_bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(0),
            max_bytes: Some(0),
        });
    let params = build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
        declaration: Some(build_signature_member_declaration(
            SignatureMemberDeclarationParamsOverrides {
                member_identifier: Some(SignatureIdentifier::Secp256k1),
                scheme_id: Some(SignatureSchemeId::Secp256k1),
                ..SignatureMemberDeclarationParamsOverrides::default()
            },
        )),
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                declared_context_bounds: Some(zero_bounds),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
        collaborator_set: Some(SignatureCollaboratorSet::None),
    });
    let payload = build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
        input_forms: Some(SignatureInputForms::Verify(
            build_signature_verify_input_forms(SignatureVerifyInputFormsOverrides {
                verifying_key_form: Some(VerifyingKeyFormDescriptor::Secp256k1),
                message_form: Some(SignatureMessageFormDescriptor::BaseChainEip712DigestIntent),
                signature_form: Some(DigitalSignatureFormDescriptor::Secp256k1),
            }),
        )),
        protocol_binding: Some(Some(SignatureProtocolFormBinding::SignedIntent(
            SignedIntentFormDescriptor::EvmEip712,
        ))),
        provenance: Some(Some(build_signature_key_provenance(
            SignatureKeyProvenanceOverrides {
                active_key_commitment: Some([0x22; BYTES64_IDENTIFIER_BYTES]),
                signature_signer_commitment: Some(Some([0x22; BYTES64_IDENTIFIER_BYTES])),
                peer_standalone_key_commitments: Some(BTreeSet::from([
                    [0x22; BYTES64_IDENTIFIER_BYTES]
                ])),
                ..SignatureKeyProvenanceOverrides::default()
            },
        ))),
    });

    // Act
    let outcome = accept_signature_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Ok(SignatureAcceptedForms {
            member_identifier: SignatureIdentifier::Secp256k1,
            scheme_id: SignatureSchemeId::Secp256k1,
            collaborator_set: SignatureCollaboratorSet::None,
            key_usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            context_policy: SignatureContextPolicy::EmptyExternalStandard,
            declared_context_bounds: zero_bounds,
            required_replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            emitted_form: SignatureEmittedOutputForm::VerificationReceipt(
                SignatureVerificationFormDescriptor::Secp256k1,
            ),
            output_inheritance: SignatureOutputFormInheritance {
                operation: SignatureOperationKind::Verify,
                inherited_fields: &[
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
                ],
            },
        })
    );
} // accept_signature_forms_admits_valid_secp256k1_verify_stage_with_explicit_verifying_key
