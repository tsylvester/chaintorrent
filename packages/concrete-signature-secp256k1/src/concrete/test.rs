//! Unit tests and concrete-specific cryptographic keypair derivation helpers for deterministic `RFC 6979` `secp256k1` concrete construction, accessors, ordering, dynamic dispatch, and `telemetry-capture` span/event assertions (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{KEY_COMMITMENT_DOMAIN_TAG, SignatureSchemeId};
use signature_port::declaration::{
    DigitalSignatureProduct, DigitalSignatureReceiptParams, SignatureIdentifier,
    SignatureLayerRole, SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyViewOverrides,
    build_signature_message_product, build_signature_stage_plan_params,
    build_single_use_signing_material, build_verifying_key_product, build_verifying_key_view,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};
use tiny_keccak::{CShake, Hasher};

use crate::concrete::{
    SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES, SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG,
    SECP256K1_TRACING_TARGET, Secp256k1Concrete, Secp256k1ConcreteOverrides,
    Secp256k1ConcreteParams, Secp256k1ConcreteParamsOverrides, build_secp256k1_concrete,
    build_secp256k1_concrete_params,
};
use crate::declaration::{
    SECP256K1_COLLABORATOR_SET, SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID,
    SECP256K1_SIGNING_KEY_SCALAR_BYTES, Secp256k1DeclarationOverrides, build_secp256k1_declaration,
};

const SECP256K1_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn poll_ready<T>(mut fut: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("pure in-process secp256k1 future must complete immediately"),
    }
}

pub(super) fn draw_seeded<T: std::fmt::Debug>(
    seed: [u8; 32],
    strategy: proptest::strategy::BoxedStrategy<T>,
) -> T {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    strategy
        .new_tree(&mut runner)
        .expect("seeded proptest value tree")
        .current()
}

pub(super) fn compute_test_key_commitment(
    public_key_bytes: &[u8],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let preimage = SignatureSchemeId::Secp256k1
        .frame_commitment_preimage(public_key_bytes)
        .expect("secp256k1 public key preimage frames");
    let mut hasher = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    hasher.update(&preimage);
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    hasher.finalize(&mut out);
    out
}

pub(super) fn negate_s_mod_n(low_s: &[u8]) -> [u8; 32] {
    let mut high_s = [0_u8; 32];
    let mut borrow: i16 = 0;
    for idx in (0..32).rev() {
        let diff = i16::from(SECP256K1_ORDER_N[idx])
            .wrapping_sub(i16::from(low_s[idx]))
            .wrapping_sub(borrow);
        if diff < 0 {
            high_s[idx] = u8::try_from(diff.wrapping_add(256)).expect("byte in 0..256");
            borrow = 1;
        } else {
            high_s[idx] = u8::try_from(diff).expect("byte in 0..256");
            borrow = 0;
        }
    }
    high_s
}

pub(super) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[derive(Clone)]
pub(super) struct Secp256k1TestKeypair {
    pub(super) scalar_bytes: [u8; SECP256K1_SIGNING_KEY_SCALAR_BYTES],
    pub(super) compressed_pk: Vec<u8>,
    pub(super) raw_xy_pk: Vec<u8>,
    pub(super) uncompressed_pk: Vec<u8>,
    pub(super) compressed_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) raw_xy_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) uncompressed_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

impl Secp256k1TestKeypair {
    pub(super) fn from_scalar(scalar_bytes: [u8; SECP256K1_SIGNING_KEY_SCALAR_BYTES]) -> Self {
        let sk = k256::ecdsa::SigningKey::from_slice(&scalar_bytes).expect("valid test scalar");
        let vk = sk.verifying_key();
        let compressed_pk = vk.to_sec1_point(true).as_bytes().to_vec();
        let uncompressed_pk = vk.to_sec1_point(false).as_bytes().to_vec();
        let raw_xy_pk = uncompressed_pk[1..].to_vec();
        let compressed_commitment = compute_test_key_commitment(&compressed_pk);
        let raw_xy_commitment = compute_test_key_commitment(&raw_xy_pk);
        let uncompressed_commitment = compute_test_key_commitment(&uncompressed_pk);
        Self {
            scalar_bytes,
            compressed_pk,
            raw_xy_pk,
            uncompressed_pk,
            compressed_commitment,
            raw_xy_commitment,
            uncompressed_commitment,
        }
    }
}

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-SECP256K1-CONCRETE, BRANCH-CONCRETE-DECLARATION-AND-SETTINGS-ACCESS, BRANCH-CONCRETE-PARAMS-TOTAL-ORDER
/// Contract: Secp256k1Concrete::new seals Secp256k1Declaration with zero mutable state or entropy collaborators, exposes exact settings/declaration/member_declaration projections, satisfies Send + Sync + 'static, and Secp256k1ConcreteParams orders deterministically under Ord consistent with Eq and BTreeSet membership.
/// Arrange: admitted Secp256k1Declaration and builders for Secp256k1ConcreteParams and Secp256k1Concrete.
/// Act: compare Secp256k1ConcreteParams values in a BTreeSet, construct Secp256k1Concrete via ::new and build_secp256k1_concrete, and inspect constants and accessors.
/// Assert: constants match exact wire values, params compare Equal and deduplicate in BTreeSet, Send + Sync + 'static holds, and settings()/declaration()/member_declaration() match the sealed declaration.
#[test]
fn concrete_constructor_accessors_constants_and_params_total_order() {
    // Arrange
    assert_send_sync_static::<Secp256k1Concrete>();
    assert_send_sync_static::<Secp256k1ConcreteParams>();
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let params_a = build_secp256k1_concrete_params(Secp256k1ConcreteParamsOverrides {
        declaration: Some(declaration.clone()),
    });
    let params_b = build_secp256k1_concrete_params(Secp256k1ConcreteParamsOverrides::default());

    // Act
    let cmp_order = params_a.cmp(&params_b);
    let unique_params = BTreeSet::from([params_a.clone(), params_b]);
    let concrete_direct = Secp256k1Concrete::new(params_a);
    let concrete_built = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let dyn_port: Arc<dyn ISignaturePort> = Arc::new(concrete_direct.clone());

    // Assert
    assert_eq!(SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG, b"CT-SECP256K1-CTX-V1");
    assert_eq!(
        SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES,
        [0_u8, 1_u8, 27_u8, 28_u8]
    );
    assert_eq!(
        SECP256K1_TRACING_TARGET,
        "concrete_signature_secp256k1::concrete"
    );
    assert_eq!(cmp_order, Ordering::Equal);
    assert_eq!(unique_params.len(), 1);
    assert_eq!(concrete_direct, concrete_built);
    assert_eq!(concrete_direct.settings(), declaration.settings());
    assert_eq!(concrete_direct.declaration(), &declaration);
    assert_eq!(
        concrete_direct.member_declaration(),
        declaration.member_declaration()
    );
    assert_eq!(
        concrete_direct.member_declaration().member_identifier(),
        SECP256K1_MEMBER_IDENTIFIER
    );
    assert_eq!(
        concrete_direct.member_declaration().collaborator_set(),
        SECP256K1_COLLABORATOR_SET
    );
    assert_eq!(
        concrete_direct.member_declaration().member_identifier(),
        SignatureIdentifier::Secp256k1
    );
    assert_eq!(Arc::strong_count(&dyn_port), 1);
} // concrete_constructor_accessors_constants_and_params_total_order

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-SIGN-SUCCESS-PERSISTENT-AND-SINGLE-USE, BRANCH-VERIFY-SUCCESS
/// Contract: ISignaturePort::sign and ISignaturePort::verify run inside a concrete_signature_secp256k1 span on SECP256K1_TRACING_TARGET carrying hex run_key, stage_id, member_identifier = "secp256k1", and operation, emit one structured secret-free INFO event with duration_micros and form/scheme metadata, and never leak raw secret scalar bytes or key commitments.
/// Arrange: Secp256k1Concrete behind &dyn ISignaturePort, a real k256 keypair whose scalar is an ASCII sentinel ("SECP256K1-TRACING-SECRET-SENTIN!"), BaseChainExplicitContextIntent message, StageIdempotencyKey, and armed telemetry_capture guard targeting SECP256K1_TRACING_TARGET.
/// Act: execute sign and verify through &dyn ISignaturePort while telemetry capture is armed, then finish the guard.
/// Assert: two INFO spans ("concrete_signature_secp256k1") with balanced enter_count == exit_count >= 1 carry exact hex run_key, stage_id, member_identifier = "secp256k1", and operation = "sign"/"verify"; two INFO events link to their parent spans with outcome = "ok", duration_micros, emitted_form, scheme_id, layer_role, context_policy, plus usage_isolation on sign and replay_binding_kind on verify; and neither spans nor events contain the ASCII secret sentinel, commitment hex, or signature hex.
#[test]
fn telemetry_capture_records_required_spans_and_secret_free_success_events() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let secret_sentinel: [u8; 32] = *b"SECP256K1-TRACING-SECRET-SENTIN!";
    let keypair = Secp256k1TestKeypair::from_scalar(secret_sentinel);
    let commitment_hex = hex_lower(&keypair.compressed_commitment);
    let secret_hex = hex_lower(&secret_sentinel);
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected_run_key = hex_lower(stage_key.correlation_id());
    let expected_stage_id = hex_lower(stage_key.stage_identity_digest());
    let message = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let sign_params = build_signature_sign_params(SignatureSignParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let signing_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            view: Some(signature_port::declaration::build_signing_key_view(
                SigningKeyViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    public_key_commitment: Some(keypair.compressed_commitment),
                    signing_key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )),
                    ..SigningKeyViewOverrides::default()
                },
            )),
            ..SigningKeyConstructorParamsOverrides::default()
        });
    let verifying_key = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_pk.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![SECP256K1_TRACING_TARGET.to_owned()]),
        ..ArmCaptureParamsOverrides::default()
    }));

    // Act
    let sig_product: DigitalSignatureProduct = poll_ready(port.sign(
        sign_params,
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(signing_material)),
                message: Some(message.clone()),
            })),
        }),
    ))
    .expect("sign succeeds");
    let verify_receipt = poll_ready(port.verify(
        verify_params,
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(verifying_key),
                    message: Some(message),
                    signature: Some(sig_product.clone()),
                },
            )),
        }),
    ))
    .expect("verify succeeds");
    let captured = guard.finish();

    // Assert
    let sig_view = sig_product
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: sig_product.form_descriptor(),
        })
        .expect("decode emitted signature");
    let sig_hex = hex_lower(&sig_view.signature_bytes);
    assert_eq!(
        verify_receipt.form_descriptor().name(),
        "signature_verification_secp256k1"
    );
    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.events.len(), 2);

    let sign_span = &captured.spans[0];
    assert_eq!(sign_span.target, SECP256K1_TRACING_TARGET);
    assert_eq!(sign_span.name, "concrete_signature_secp256k1");
    assert_eq!(sign_span.level, tracing::Level::INFO);
    assert!(sign_span.enter_count >= 1);
    assert_eq!(sign_span.enter_count, sign_span.exit_count);
    assert_eq!(sign_span.field("run_key"), Some(expected_run_key.as_str()));
    assert_eq!(
        sign_span.field("stage_id"),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(sign_span.field("member_identifier"), Some("secp256k1"));
    assert_eq!(sign_span.field("operation"), Some("sign"));

    let sign_event = &captured.events[0];
    assert_eq!(sign_event.target, SECP256K1_TRACING_TARGET);
    assert_eq!(sign_event.level, tracing::Level::INFO);
    assert_eq!(sign_event.parent_span_id, Some(sign_span.id));
    assert_eq!(sign_event.field("outcome"), Some("ok"));
    assert!(sign_event.field("duration_micros").is_some());
    assert_eq!(
        sign_event.field("emitted_form"),
        Some("digital_signature_secp256k1")
    );
    assert_eq!(sign_event.field("scheme_id"), Some("secp256k1"));
    assert_eq!(
        sign_event.field("usage_isolation"),
        Some("single_scheme_isolated")
    );
    assert_eq!(
        sign_event.field("layer_role"),
        Some("base_chain_account_and_intent")
    );
    assert_eq!(
        sign_event.field("context_policy"),
        Some("required_non_empty")
    );

    let verify_span = &captured.spans[1];
    assert_eq!(verify_span.target, SECP256K1_TRACING_TARGET);
    assert_eq!(verify_span.name, "concrete_signature_secp256k1");
    assert_eq!(verify_span.level, tracing::Level::INFO);
    assert!(verify_span.enter_count >= 1);
    assert_eq!(verify_span.enter_count, verify_span.exit_count);
    assert_eq!(
        verify_span.field("run_key"),
        Some(expected_run_key.as_str())
    );
    assert_eq!(
        verify_span.field("stage_id"),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(verify_span.field("member_identifier"), Some("secp256k1"));
    assert_eq!(verify_span.field("operation"), Some("verify"));

    let verify_event = &captured.events[1];
    assert_eq!(verify_event.target, SECP256K1_TRACING_TARGET);
    assert_eq!(verify_event.level, tracing::Level::INFO);
    assert_eq!(verify_event.parent_span_id, Some(verify_span.id));
    assert_eq!(verify_event.field("outcome"), Some("ok"));
    assert!(verify_event.field("duration_micros").is_some());
    assert_eq!(
        verify_event.field("emitted_form"),
        Some("signature_verification_secp256k1")
    );
    assert_eq!(verify_event.field("scheme_id"), Some("secp256k1"));
    assert_eq!(
        verify_event.field("layer_role"),
        Some("base_chain_account_and_intent")
    );
    assert_eq!(
        verify_event.field("context_policy"),
        Some("required_non_empty")
    );
    assert_eq!(
        verify_event.field("replay_binding_kind"),
        Some("explicit_intent_counter")
    );

    let rendered = format!("{captured:?}");
    assert!(!rendered.contains("SECP256K1-TRACING-SECRET-SENTIN!"));
    assert!(!rendered.contains(&secret_hex));
    assert!(!rendered.contains(&commitment_hex));
    assert!(!rendered.contains(&sig_hex));
} // telemetry_capture_records_required_spans_and_secret_free_success_events
