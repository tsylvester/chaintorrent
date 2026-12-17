//! Unit tests proving `ISignaturePort` dynamic dispatch across `&dyn ISignaturePort`, `Box<dyn ISignaturePort>`, and `Arc<dyn ISignaturePort>` for all eight declared signature schemes without address derivation or subset-only public-key recovery (`CR-03`).

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    IntentNonce, IntentNonceConstructorParams, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use crate::declaration::{
    DigitalSignatureFormDescriptor, SignatureIdentifier, SignatureMemberDeclarationParamsOverrides,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureReplayBinding, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationFormDescriptor, SignatureVerificationReceiptParams,
    SignatureVerificationView, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor,
    build_signature_member_declaration, build_signature_message_product,
    build_signature_stage_plan_params, build_signing_key_product,
    build_single_use_signing_material, build_verifying_key_product,
};

use super::test::{ContractCheckingSignaturePort, assert_send_future, poll_ready};
use super::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};

/// Covers: CR-03
/// Contract: ISignaturePort dispatches sign and verify dynamically through &dyn ISignaturePort, Box<dyn ISignaturePort>, and Arc<dyn ISignaturePort> across all eight declared signature schemes without address derivation or public-key recovery, deriving InnerFamilyCall child idempotency keys solely on hedged RandomSource schemes and emitting signature-byte-free verification receipts.
/// Arrange: table of all eight (SignatureIdentifier, SignatureSchemeId, SigningKeyFormDescriptor, SignatureMessageFormDescriptor) members spanning PQ anchor rotation, DID empty context, Chain_PQ composite contract signing, handshake, claim voucher, Base EIP-712 Secp256k1 intent, and P-256/P-384 upstream ingest.
/// Act: invoke sign via &dyn ISignaturePort and verify via Box<dyn ISignaturePort> and Arc<dyn ISignaturePort>, polling each returned Send future and decoding the verification receipt.
/// Assert: every member emits its scheme's DigitalSignatureProduct, Box<dyn ISignaturePort> and Arc<dyn ISignaturePort> emit equal signature-byte-free SignatureVerificationProduct receipts carrying verified_key_commitment and the case's independent SignatureReplayBinding, and only the four RandomSource members derive an InnerFamilyCall child StageIdempotencyKey.
#[test]
fn isignature_port_dispatches_dynamically_across_ref_box_and_arc_for_all_eight_schemes() {
    // Arrange
    let expected_intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: 0,
    })
    .expect("0-indexed IntentNonce with IntentCounter replay mode is valid");
    let expected_voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        nonce: 1,
    })
    .expect("1-indexed VoucherNonce with VoucherIdentifier replay mode is valid");
    let cases = [
        (
            "ml_dsa_87_pq_rotation",
            SignatureIdentifier::MlDsa87,
            SignatureSchemeId::MlDsa87,
            SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            SignatureReplayBinding::ExplicitRotationCounter(1),
            true,
            true,
        ),
        (
            "ml_dsa_65_did_rfc9964",
            SignatureIdentifier::MlDsa65,
            SignatureSchemeId::MlDsa65,
            SigningKeyFormDescriptor::MlDsa65IdentitySeed,
            SignatureMessageFormDescriptor::DidRfc9964EmptyContext,
            SignatureReplayBinding::LayerScopedNoCounter,
            false,
            true,
        ),
        (
            "composite_mldsa87_p384_contract_signer",
            SignatureIdentifier::CompositeMlDsa87P384,
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            SigningKeyFormDescriptor::CompositeMlDsa87P384Seed,
            SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext,
            SignatureReplayBinding::ExplicitIntentCounter(expected_intent_nonce),
            true,
            true,
        ),
        (
            "composite_mldsa65_p384_handshake",
            SignatureIdentifier::CompositeMlDsa65P384,
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            SigningKeyFormDescriptor::CompositeMlDsa65P384Seed,
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            SignatureReplayBinding::LayerScopedNoCounter,
            false,
            true,
        ),
        (
            "ed25519_claim_voucher",
            SignatureIdentifier::Ed25519,
            SignatureSchemeId::Ed25519,
            SigningKeyFormDescriptor::Ed25519IdentitySeed,
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            SignatureReplayBinding::ExplicitVoucherIdentifier(expected_voucher_nonce),
            true,
            false,
        ),
        (
            "secp256k1_base_eip712_intent",
            SignatureIdentifier::Secp256k1,
            SignatureSchemeId::Secp256k1,
            SigningKeyFormDescriptor::Secp256k1IdentityScalar,
            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
            SignatureReplayBinding::ExplicitIntentCounter(expected_intent_nonce),
            false,
            false,
        ),
        (
            "p256_upstream_ingest_empty_context",
            SignatureIdentifier::P256,
            SignatureSchemeId::EcdsaP256,
            SigningKeyFormDescriptor::EcdsaP256IdentityScalar,
            SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
            SignatureReplayBinding::LayerScopedNoCounter,
            true,
            false,
        ),
        (
            "p384_upstream_ingest_non_empty_context",
            SignatureIdentifier::P384,
            SignatureSchemeId::EcdsaP384,
            SigningKeyFormDescriptor::EcdsaP384IdentityScalar,
            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
            SignatureReplayBinding::LayerScopedNoCounter,
            false,
            false,
        ),
    ];

    for (
        case_name,
        member_identifier,
        scheme_id,
        key_form,
        msg_form,
        expected_replay_binding,
        use_single_use_slot,
        expects_child_key,
    ) in cases
    {
        let declaration =
            build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
                member_identifier: Some(member_identifier),
                scheme_id: Some(scheme_id),
                ..SignatureMemberDeclarationParamsOverrides::default()
            });
        let concrete = ContractCheckingSignaturePort::new(declaration.clone(), None);
        let port_ref: &dyn ISignaturePort = &concrete;
        let boxed_port: Box<dyn ISignaturePort> = Box::new(ContractCheckingSignaturePort::new(
            declaration.clone(),
            None,
        ));
        let shared_port: Arc<dyn ISignaturePort> =
            Arc::new(ContractCheckingSignaturePort::new(declaration, None));

        let sign_params = build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Sign),
                    layer_role: Some(msg_form.layer_role()),
                    context_policy: Some(msg_form.context_policy()),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        });
        let verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Verify),
                    layer_role: Some(msg_form.layer_role()),
                    context_policy: Some(msg_form.context_policy()),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        });
        let signing_material = if use_single_use_slot {
            SigningMaterialSlot::SingleUse(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: None,
                },
            ))
        } else {
            SigningMaterialSlot::Persistent(build_signing_key_product(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: None,
                },
            ))
        };
        let message = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(msg_form),
            view: None,
        });
        let sign_payload = build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(signing_material),
                message: Some(message.clone()),
            })),
        });
        let verifying_key = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(VerifyingKeyFormDescriptor::for_scheme(scheme_id)),
            view: None,
        });

        // Act
        let signature = poll_ready(assert_send_future(port_ref.sign(sign_params, sign_payload)))
            .unwrap_or_else(|err| panic!("{case_name}: expected sign Ok, got {err}"));
        let verify_payload = build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(verifying_key),
                    message: Some(message),
                    signature: Some(signature.clone()),
                },
            )),
        });
        let boxed_verification = poll_ready(assert_send_future(
            boxed_port.verify(verify_params.clone(), verify_payload.clone()),
        ))
        .unwrap_or_else(|err| panic!("{case_name}: expected boxed verify Ok, got {err}"));
        let arc_verification = poll_ready(assert_send_future(
            shared_port.verify(verify_params, verify_payload),
        ))
        .unwrap_or_else(|err| panic!("{case_name}: expected arc verify Ok, got {err}"));
        let verification_view = arc_verification
            .decode_receipt(SignatureVerificationReceiptParams {
                accepted_form: SignatureVerificationFormDescriptor::for_scheme(scheme_id),
            })
            .expect("verification receipt decodes cleanly");

        // Assert
        assert_eq!(
            signature.form_descriptor(),
            DigitalSignatureFormDescriptor::for_scheme(scheme_id),
            "{case_name}: unexpected emitted signature form"
        );
        assert_eq!(
            boxed_verification, arc_verification,
            "{case_name}: Box<dyn ISignaturePort> and Arc<dyn ISignaturePort> verification outputs must match"
        );
        assert_eq!(
            verification_view,
            SignatureVerificationView {
                scheme_id,
                layer_role: msg_form.layer_role(),
                context_policy: msg_form.context_policy(),
                verified_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
                replay_binding: expected_replay_binding,
            },
            "{case_name}: verification receipt view mismatch"
        );
        let recorded_children = concrete.recorded_child_keys();
        assert_eq!(
            recorded_children.len(),
            usize::from(expects_child_key),
            "{case_name}: unexpected derived child key count"
        );
        if expects_child_key {
            assert_eq!(
                recorded_children[0].scope_kind(),
                IdempotencyScopeKind::InnerFamilyCall,
                "{case_name}: hedged scheme must derive InnerFamilyCall child key"
            );
        }
    }
} // isignature_port_dispatches_dynamically_across_ref_box_and_arc_for_all_eight_schemes
