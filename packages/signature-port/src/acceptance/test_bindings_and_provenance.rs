//! Unit tests for [`super::accept_signature_forms`] companion [`super::SignatureProtocolFormBinding`] refusals and DAG [`super::SignatureKeyProvenance`] (`S40`) non-reuse refusals.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CompositeComponentKeyCommitmentsOverrides, DigitalSignatureFormDescriptor,
    MAX_DECLARED_COMPONENT_EXCLUSIONS, SignatureByteWidthBoundsConstructorParamsOverrides,
    SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMemberDeclarationParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParamsInputOverrides, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor, build_composite_component_key_commitments,
    build_signature_byte_width_bounds, build_signature_member_declaration,
    build_signature_stage_plan_params,
};

use super::{
    SignatureAcceptanceDepsOverrides, SignatureAcceptanceParamsOverrides,
    SignatureAcceptancePayloadOverrides, SignatureCompositionRefusal, SignatureInputForms,
    SignatureKeyProvenanceOverrides, SignatureProtocolFormBinding,
    SignatureSignInputFormsOverrides, SignatureVerifyInputFormsOverrides, accept_signature_forms,
    build_signature_acceptance_deps, build_signature_acceptance_params,
    build_signature_acceptance_payload, build_signature_key_provenance,
    build_signature_sign_input_forms, build_signature_verify_input_forms,
};

/// Covers: CR-03, X33, BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE
/// Contract: accept_signature_forms refuses every closed SignatureProtocolFormBinding variant when paired with an incompatible (layer_role, scheme_id) or digest-only DID form.
/// Arrange: table covering classical Ed25519 under PostQuantumOrHybridHandshake, AnySchemeSigner on HandshakeAndContent, PqAnchorCommitment outside PqAnchorRotationAndMigration, DidAnchor(OnChainJcsDigest) on DidRfc9964Profile, SignedIntent cross-layer pairings, ClaimVoucher(PqPureMlDsa87) on classical Secp256k1, and EvmBytes20/ProtocolBytes64 PrincipalWidth mismatches.
/// Act: invoke accept_signature_forms on each incompatible companion binding.
/// Assert: every row returns Err(SignatureCompositionRefusal::IncompatibleProtocolFormBinding) carrying the exact layer_role, scheme_id, and binding.
#[test]
fn accept_signature_forms_refuses_incompatible_protocol_form_bindings() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let zero_bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(0),
            max_bytes: Some(0),
        });
    let cases = [
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: classical ed25519 under pq_or_hybrid handshake",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::Ed25519),
                        scheme_id: Some(SignatureSchemeId::Ed25519),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides {
                    signing_key_form: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
                    ..SignatureSignInputFormsOverrides::default()
                },
            )),
            SignatureProtocolFormBinding::HandshakeCommitment(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            SignatureLayerRole::HandshakeAndContent,
            SignatureSchemeId::Ed25519,
        ),
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: any_scheme_signer on handshake layer",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides::default(),
            )),
            SignatureProtocolFormBinding::HandshakeCommitment(
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            ),
            SignatureLayerRole::HandshakeAndContent,
            SignatureSchemeId::MlDsa87,
        ),
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: pq_anchor_commitment outside rotation layer",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides::default(),
            )),
            SignatureProtocolFormBinding::PqAnchorCommitment(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ),
            SignatureLayerRole::HandshakeAndContent,
            SignatureSchemeId::MlDsa87,
        ),
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: on_chain_jcs_digest did_anchor lacks verification method encoding",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                        declared_context_bounds: Some(zero_bounds),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides {
                    message_form: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
                    ..SignatureSignInputFormsOverrides::default()
                },
            )),
            SignatureProtocolFormBinding::DidAnchor(
                DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            ),
            SignatureLayerRole::DidRfc9964Profile,
            SignatureSchemeId::MlDsa87,
        ),
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: pq_native_mldsa87 signed_intent on base_chain_account_and_intent",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides {
                    message_form: Some(
                        SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
                    ),
                    ..SignatureSignInputFormsOverrides::default()
                },
            )),
            SignatureProtocolFormBinding::SignedIntent(SignedIntentFormDescriptor::PqNativeMlDsa87),
            SignatureLayerRole::BaseChainAccountAndIntent,
            SignatureSchemeId::MlDsa87,
        ),
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: pq_pure_mldsa87 claim_voucher on secp256k1",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(build_signature_member_declaration(
                    SignatureMemberDeclarationParamsOverrides {
                        member_identifier: Some(SignatureIdentifier::Secp256k1),
                        scheme_id: Some(SignatureSchemeId::Secp256k1),
                        ..SignatureMemberDeclarationParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides {
                    signing_key_form: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    message_form: Some(SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext),
                    ..SignatureSignInputFormsOverrides::default()
                },
            )),
            SignatureProtocolFormBinding::ClaimVoucher(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            SignatureLayerRole::ClaimVoucherAttestation,
            SignatureSchemeId::Secp256k1,
        ),
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: evm_bytes20 principal_width on chain_pq_native_intent",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        layer_role: Some(SignatureLayerRole::ChainPqNativeIntent),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides {
                    message_form: Some(
                        SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext,
                    ),
                    ..SignatureSignInputFormsOverrides::default()
                },
            )),
            SignatureProtocolFormBinding::PrincipalWidth(PrincipalIdFormDescriptor::EvmBytes20),
            SignatureLayerRole::ChainPqNativeIntent,
            SignatureSchemeId::MlDsa87,
        ),
        (
            "BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE: protocol_bytes64 principal_width on base_chain_account_and_intent",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides {
                    message_form: Some(
                        SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
                    ),
                    ..SignatureSignInputFormsOverrides::default()
                },
            )),
            SignatureProtocolFormBinding::PrincipalWidth(
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ),
            SignatureLayerRole::BaseChainAccountAndIntent,
            SignatureSchemeId::MlDsa87,
        ),
    ];

    for (case_name, params, input_forms, binding, layer_role, scheme_id) in cases {
        let payload = build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            protocol_binding: Some(Some(binding)),
            ..SignatureAcceptancePayloadOverrides::default()
        });

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                    layer_role,
                    scheme_id,
                    binding,
                }
            ),
            "{case_name}"
        );
    }
} // accept_signature_forms_refuses_incompatible_protocol_form_bindings

/// Covers: CR-03, S40, BRANCH-ACCEPT-PROVENANCE-ZERO-COMMITMENT, BRANCH-ACCEPT-PROVENANCE-TOO-MANY-COMMITMENTS, BRANCH-ACCEPT-PROVENANCE-SIGNER-MISMATCH
/// Contract: accept_signature_forms refuses all-zero provenance commitments, peer sets exceeding MAX_DECLARED_COMPONENT_EXCLUSIONS (64), signer commitments on Sign, and mismatched signer commitments on Verify.
/// Arrange: table covering zero active/signer/composite/peer commitments, 65-entry peer standalone and composite sets, Sign with Some(signer_commitment), and Verify with signer_commitment != active_key_commitment.
/// Act: invoke accept_signature_forms on each row.
/// Assert: each row returns the exact whole SignatureCompositionRefusal variant for its provenance violation.
#[test]
fn accept_signature_forms_refuses_zero_oversized_and_signer_mismatched_provenance() {
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let zero_commitment = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let oversized_set: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]> = (1_u8..=65_u8)
        .map(|byte| [byte; BYTES64_IDENTIFIER_BYTES])
        .collect();
    let verify_params = build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
        ..SignatureAcceptanceParamsOverrides::default()
    });
    let verify_inputs = SignatureInputForms::Verify(build_signature_verify_input_forms(
        SignatureVerifyInputFormsOverrides {
            verifying_key_form: Some(VerifyingKeyFormDescriptor::MlDsa87),
            message_form: Some(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
            signature_form: Some(DigitalSignatureFormDescriptor::MlDsa87),
        },
    ));
    let sign_inputs = SignatureInputForms::Sign(build_signature_sign_input_forms(
        SignatureSignInputFormsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-ACCEPT-PROVENANCE-ZERO-COMMITMENT: zero active_key_commitment",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            sign_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                active_key_commitment: Some(zero_commitment),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::ZeroProvenanceCommitment,
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-ZERO-COMMITMENT: zero signature_signer_commitment",
            verify_params.clone(),
            verify_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                signature_signer_commitment: Some(Some(zero_commitment)),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::ZeroProvenanceCommitment,
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-ZERO-COMMITMENT: zero composite p384_component_commitment",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            sign_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                composite_components: Some(Some(build_composite_component_key_commitments(
                    CompositeComponentKeyCommitmentsOverrides {
                        p384_component_commitment: Some(zero_commitment),
                        ..CompositeComponentKeyCommitmentsOverrides::default()
                    },
                ))),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::ZeroProvenanceCommitment,
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-ZERO-COMMITMENT: zero peer_composite_component_commitment",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            sign_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                peer_composite_component_commitments: Some(BTreeSet::from([zero_commitment])),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::ZeroProvenanceCommitment,
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-TOO-MANY-COMMITMENTS: 65 peer_standalone_key_commitments",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            sign_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                peer_standalone_key_commitments: Some(oversized_set.clone()),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::TooManyProvenanceCommitments {
                actual_count: 65,
                max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-TOO-MANY-COMMITMENTS: 65 peer_composite_component_commitments",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            sign_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                peer_composite_component_commitments: Some(oversized_set),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::TooManyProvenanceCommitments {
                actual_count: 65,
                max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-SIGNER-MISMATCH: signature_signer_commitment present on Sign",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            sign_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                signature_signer_commitment: Some(Some([0x31; BYTES64_IDENTIFIER_BYTES])),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Sign,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-SIGNER-MISMATCH: Verify signer disagrees with active_key_commitment",
            verify_params,
            verify_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                active_key_commitment: Some([0x31; BYTES64_IDENTIFIER_BYTES]),
                signature_signer_commitment: Some(Some([0x32; BYTES64_IDENTIFIER_BYTES])),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            },
        ),
    ];

    for (case_name, params, input_forms, provenance, expected_refusal) in cases {
        let payload = build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            provenance: Some(Some(provenance)),
            ..SignatureAcceptancePayloadOverrides::default()
        });

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_refuses_zero_oversized_and_signer_mismatched_provenance

/// Covers: S40, BRANCH-ACCEPT-PROVENANCE-MISSING-COMPOSITE-COMPONENTS, BRANCH-ACCEPT-PROVENANCE-UNEXPECTED-COMPOSITE-COMPONENTS, BRANCH-ACCEPT-PROVENANCE-DUPLICATE-COMPOSITE-COMPONENTS, BRANCH-ACCEPT-COMPOSITE-COMPONENT-REUSE-REFUSED
/// Contract: accept_signature_forms enforces composite component provenance presence/absence, internal distinctness, and bidirectional RFC 10073 component-key non-reuse across standalone and composite stages.
/// Arrange: table covering composite stage missing components, standalone stage with components, composite stage with duplicate components, standalone stage reusing disallowed or peer-composite component commitment, and composite stage reusing standalone or peer-composite commitment.
/// Act: invoke accept_signature_forms on each row.
/// Assert: each row returns the exact whole SignatureCompositionRefusal variant for its S40 violation.
#[test]
fn accept_signature_forms_enforces_s40_composite_component_provenance_and_bidirectional_non_reuse()
{
    // Arrange
    let deps = build_signature_acceptance_deps(SignatureAcceptanceDepsOverrides::default());
    let shared_commitment = [0xA5; BYTES64_IDENTIFIER_BYTES];
    let composite_decl =
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
            scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let composite_inputs = SignatureInputForms::Sign(build_signature_sign_input_forms(
        SignatureSignInputFormsOverrides {
            signing_key_form: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
            ..SignatureSignInputFormsOverrides::default()
        },
    ));
    let standalone_inputs = SignatureInputForms::Sign(build_signature_sign_input_forms(
        SignatureSignInputFormsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-ACCEPT-PROVENANCE-MISSING-COMPOSITE-COMPONENTS: composite stage without components",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(composite_decl.clone()),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            composite_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                composite_components: Some(None),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::MissingCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-UNEXPECTED-COMPOSITE-COMPONENTS: standalone stage with components",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            standalone_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                composite_components: Some(Some(build_composite_component_key_commitments(
                    CompositeComponentKeyCommitmentsOverrides::default(),
                ))),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::MlDsa87,
            },
        ),
        (
            "BRANCH-ACCEPT-PROVENANCE-DUPLICATE-COMPOSITE-COMPONENTS: mldsa equals p384 component",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(composite_decl.clone()),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            composite_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                composite_components: Some(Some(build_composite_component_key_commitments(
                    CompositeComponentKeyCommitmentsOverrides {
                        mldsa_component_commitment: Some(shared_commitment),
                        p384_component_commitment: Some(shared_commitment),
                    },
                ))),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::DuplicateCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
        (
            "BRANCH-ACCEPT-COMPOSITE-COMPONENT-REUSE-REFUSED: standalone key in stage disallowed_component_commitments",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        disallowed_component_commitments: Some(BTreeSet::from([shared_commitment])),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            standalone_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                active_key_commitment: Some(shared_commitment),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: SignatureSchemeId::MlDsa87,
                isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            },
        ),
        (
            "BRANCH-ACCEPT-COMPOSITE-COMPONENT-REUSE-REFUSED: standalone key in peer_composite_component_commitments",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides::default()),
            standalone_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                active_key_commitment: Some(shared_commitment),
                peer_composite_component_commitments: Some(BTreeSet::from([shared_commitment])),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: SignatureSchemeId::MlDsa87,
                isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            },
        ),
        (
            "BRANCH-ACCEPT-COMPOSITE-COMPONENT-REUSE-REFUSED: composite p384 component reuses peer_standalone_key_commitments",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(composite_decl.clone()),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            composite_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                composite_components: Some(Some(build_composite_component_key_commitments(
                    CompositeComponentKeyCommitmentsOverrides {
                        p384_component_commitment: Some(shared_commitment),
                        ..CompositeComponentKeyCommitmentsOverrides::default()
                    },
                ))),
                peer_standalone_key_commitments: Some(BTreeSet::from([shared_commitment])),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            },
        ),
        (
            "BRANCH-ACCEPT-COMPOSITE-COMPONENT-REUSE-REFUSED: composite mldsa component reuses peer_composite_component_commitments",
            build_signature_acceptance_params(SignatureAcceptanceParamsOverrides {
                declaration: Some(composite_decl),
                ..SignatureAcceptanceParamsOverrides::default()
            }),
            composite_inputs,
            build_signature_key_provenance(SignatureKeyProvenanceOverrides {
                composite_components: Some(Some(build_composite_component_key_commitments(
                    CompositeComponentKeyCommitmentsOverrides {
                        mldsa_component_commitment: Some(shared_commitment),
                        ..CompositeComponentKeyCommitmentsOverrides::default()
                    },
                ))),
                peer_composite_component_commitments: Some(BTreeSet::from([shared_commitment])),
                ..SignatureKeyProvenanceOverrides::default()
            }),
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            },
        ),
    ];

    for (case_name, params, input_forms, provenance, expected_refusal) in cases {
        let payload = build_signature_acceptance_payload(SignatureAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            provenance: Some(Some(provenance)),
            ..SignatureAcceptancePayloadOverrides::default()
        });

        // Act
        let outcome = accept_signature_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_signature_forms_enforces_s40_composite_component_provenance_and_bidirectional_non_reuse
