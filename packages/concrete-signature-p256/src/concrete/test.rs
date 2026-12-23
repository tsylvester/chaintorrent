//! Shared cryptographic keypair derivation helpers, constructor / accessor / canonical `Ord` /
//! secret-free `Debug` tests, and `telemetry-capture` instrumentation tests for [`super`]
//! (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use p256::ecdsa::SigningKey;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    KEY_COMMITMENT_DOMAIN_TAG, SignatureSchemeId,
};
use signature_port::declaration::{
    DigitalSignatureReceiptParamsOverrides, ECDSA_P256_SIGNING_KEY_BYTES,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageViewOverrides, SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyViewOverrides,
    build_digital_signature_receipt_params, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params, build_signing_key_product,
    build_signing_key_view, build_verifying_key_product, build_verifying_key_view,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};
use tiny_keccak::{CShake, Hasher as _};

use crate::declaration::{
    P256_COLLABORATOR_SET, P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNATURE_FORM,
    P256_SIGNING_KEY_FORM, P256_VERIFICATION_FORM, P256_VERIFYING_KEY_FORM,
    P256DeclarationParamsOverrides, build_p256_declaration,
};
use crate::settings::{P256SettingsOverrides, build_p256_settings};

use super::{
    P256SignatureConcrete, P256SignatureConcreteParams, P256SignatureConcreteParamsOverrides,
    build_p256_signature_concrete, build_p256_signature_concrete_params,
};

pub(super) const CONCRETE_TELEMETRY_TARGET: &str = "concrete_signature_p256::concrete";

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => {
            unreachable!("pure in-process P-256 concrete future must complete in one poll")
        }
    }
}

pub(super) fn draw_first<S: Strategy>(strategy: S, seed_byte: u8) -> S::Value {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    match strategy.new_tree(&mut runner) {
        Ok(tree) => tree.current(),
        Err(err) => unreachable!("deterministic proptest draw failed: {err}"),
    }
}

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub(super) fn decode_hex(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let (chunks, remainder) = clean.as_chunks::<2>();
    assert!(remainder.is_empty(), "hex string must have even length");
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let hi = decode_nibble(pair[0]);
        let lo = decode_nibble(pair[1]);
        out.push(hi.wrapping_shl(4) | lo);
    }
    out
}

fn decode_nibble(ascii: u8) -> u8 {
    match ascii {
        b'0'..=b'9' => ascii.saturating_sub(b'0'),
        b'a'..=b'f' => ascii.saturating_sub(b'a').saturating_add(10),
        b'A'..=b'F' => ascii.saturating_sub(b'A').saturating_add(10),
        other => unreachable!("invalid hex character byte {other}"),
    }
}

pub(super) fn compute_ct_key_commitment(public_key_bytes: &[u8]) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let preimage = match SignatureSchemeId::EcdsaP256.frame_commitment_preimage(public_key_bytes) {
        Ok(bytes) => bytes,
        Err(err) => unreachable!("valid P-256 SEC1 key failed commitment preimage framing: {err}"),
    };
    let mut sponge = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    sponge.update(&preimage);
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    sponge.finalize(&mut out);
    out
}

pub(super) struct P256TestKeypair {
    pub(super) scalar_bytes: [u8; ECDSA_P256_SIGNING_KEY_BYTES],
    pub(super) compressed_public_key: Vec<u8>,
    pub(super) uncompressed_public_key: Vec<u8>,
    pub(super) compressed_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) uncompressed_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

impl P256TestKeypair {
    pub(super) fn from_scalar(scalar_bytes: [u8; ECDSA_P256_SIGNING_KEY_BYTES]) -> Self {
        let signing_key = match SigningKey::from_bytes(&scalar_bytes.into()) {
            Ok(key) => key,
            Err(err) => unreachable!("test scalar must be valid P-256 scalar: {err}"),
        };
        let verifying_key = signing_key.verifying_key();
        let compressed_public_key = verifying_key.to_sec1_point(true).as_bytes().to_vec();
        let uncompressed_public_key = verifying_key.to_sec1_point(false).as_bytes().to_vec();
        assert_eq!(
            compressed_public_key.len(),
            ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
        );
        assert_eq!(
            uncompressed_public_key.len(),
            ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        );
        let compressed_commitment = compute_ct_key_commitment(&compressed_public_key);
        let uncompressed_commitment = compute_ct_key_commitment(&uncompressed_public_key);
        Self {
            scalar_bytes,
            compressed_public_key,
            uncompressed_public_key,
            compressed_commitment,
            uncompressed_commitment,
        }
    }

    pub(super) fn default_test_keypair() -> Self {
        let mut scalar = [0_u8; ECDSA_P256_SIGNING_KEY_BYTES];
        for (idx, slot) in scalar.iter_mut().enumerate() {
            let byte = u8::try_from(idx).unwrap_or(0_u8);
            *slot = 0x11_u8.wrapping_add(byte.wrapping_mul(0x07_u8));
        }
        Self::from_scalar(scalar)
    }
}

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-NEW-P256-SIGNATURE-CONCRETE, BRANCH-ACCESS-SETTINGS-AND-DECLARATION
/// Contract: P256SignatureConcrete::new infallibly constructs P256Declaration from admitted P256Settings with zero runtime checks, and settings(), declaration(), and member_declaration() project the sealed metadata identically.
/// Arrange: admitted P256Settings from build_p256_settings and expected P256Declaration from build_p256_declaration.
/// Act: construct P256SignatureConcrete::new and build_p256_signature_concrete, and query settings(), declaration(), and member_declaration().
/// Assert: P256SignatureConcrete is Send + Sync + 'static, concrete == built, settings() matches admitted settings, declaration() equals expected_declaration, and member_declaration() carries SignatureIdentifier::P256 and SignatureCollaboratorSet::None.
#[test]
fn constructor_and_accessors_seal_admitted_settings_and_declaration() {
    // Arrange
    assert_send_sync_static::<P256SignatureConcrete>();
    assert_send_sync_static::<P256SignatureConcreteParams>();
    let settings = build_p256_settings(P256SettingsOverrides::default());
    let expected_declaration = build_p256_declaration(P256DeclarationParamsOverrides {
        settings: Some(settings),
    });
    let params = build_p256_signature_concrete_params(P256SignatureConcreteParamsOverrides {
        settings: Some(settings),
    });

    // Act
    let concrete = P256SignatureConcrete::new(params);
    let built = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());

    // Assert
    assert_eq!(concrete, built);
    assert_eq!(concrete.clone(), concrete);
    assert_eq!(concrete.settings(), settings);
    assert_eq!(concrete.declaration(), &expected_declaration);
    assert_eq!(
        concrete.member_declaration(),
        expected_declaration.member_declaration(),
    );
    assert_eq!(
        concrete.member_declaration().member_identifier(),
        P256_MEMBER_IDENTIFIER,
    );
    assert_eq!(
        concrete.member_declaration().collaborator_set(),
        P256_COLLABORATOR_SET,
    );
} // constructor_and_accessors_seal_admitted_settings_and_declaration

/// Covers: CR-03, LC08, BRANCH-CONCRETE-PARAMS-CANONICAL-ORDER
/// Contract: P256SignatureConcreteParams orders deterministically by admitted P256Settings under PartialOrd/Ord, deduplicates inside BTreeSet, and produces consistent hashes.
/// Arrange: two P256SignatureConcreteParams values over admitted P256Settings.
/// Act: compare with PartialOrd and Ord, compute hashes, and collect into BTreeSet and BTreeMap.
/// Assert: partial_cmp == Some(Ordering::Equal), cmp == Ordering::Equal, hashes are equal, and BTreeSet and BTreeMap hold length 1.
#[test]
fn concrete_params_obeys_canonical_ord_and_hash() {
    // Arrange
    let first =
        build_p256_signature_concrete_params(P256SignatureConcreteParamsOverrides::default());
    let second =
        build_p256_signature_concrete_params(P256SignatureConcreteParamsOverrides::default());

    // Act
    let partial = first.partial_cmp(&second);
    let total = first.cmp(&second);
    let hash_first = hash_of(&first);
    let hash_second = hash_of(&second);
    let set = BTreeSet::from([first, second]);
    let map = BTreeMap::from([(first, 1_u8), (second, 2_u8)]);

    // Assert
    assert_eq!(partial, Some(Ordering::Equal));
    assert_eq!(total, Ordering::Equal);
    assert_eq!(hash_first, hash_second);
    assert_eq!(set.len(), 1);
    assert_eq!(map.len(), 1);
    assert_eq!(map.get(&first), Some(&2_u8));
} // concrete_params_obeys_canonical_ord_and_hash

/// Covers: CR-03, LC08, BRANCH-CONCRETE-DEBUG-SECRET-FREE
/// Contract: Debug formatting on P256SignatureConcrete renders only the sealed P256Declaration metadata without RustCrypto vendor names or secret material.
/// Arrange: constructed P256SignatureConcrete via build_p256_signature_concrete.
/// Act: format concrete and concrete.declaration() via std::fmt::Debug.
/// Assert: Debug text names P256SignatureConcrete, embeds declaration Debug metadata, and omits vendor type identifiers ("SecretKey", "ecdsa::", "p256::", "CShake").
#[test]
fn concrete_debug_renders_sealed_declaration_metadata_without_vendor_types() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());

    // Act
    let rendered = format!("{concrete:?}");
    let decl_rendered = format!("{:?}", concrete.declaration());

    // Assert
    assert!(rendered.contains("P256SignatureConcrete"));
    assert!(rendered.contains(&decl_rendered));
    assert!(!rendered.contains("SecretKey"));
    assert!(!rendered.contains("ecdsa::"));
    assert!(!rendered.contains("p256::"));
    assert!(!rendered.contains("CShake"));
} // concrete_debug_renders_sealed_declaration_metadata_without_vendor_types

/// Covers: CR-03, LC08, BRANCH-SIGN-PERSISTENT-SUCCESS, BRANCH-VERIFY-SUCCESS
/// Contract: every ISignaturePort::sign and ISignaturePort::verify invocation executes inside p256_signature_concrete with hex run_key/stage_id, member_identifier = "p256", operation, balanced enter_count >= 1 and enter_count == exit_count, and emits one secret-free INFO outcome event carrying duration_micros and emitted_form without leaking raw secret scalar, public key, signature, or commitment hex.
/// Arrange: built P256SignatureConcrete, valid P-256 test keypair, UpstreamIngestEmptyContext npm attestation message, and distinct Sign and Verify StageIdempotencyKey values.
/// Act: arm telemetry_capture::capture::arm, invoke ISignaturePort::sign and ISignaturePort::verify on the arming thread, and finish capture.
/// Assert: two INFO spans named "p256_signature_concrete" (enter_count >= 1 and enter_count == exit_count) carry exact hex run_key/stage_id, member_identifier == "p256", and operations "sign"/"verify"; two INFO events link to their parent spans, carry duration_micros, member_identifier, operation, and exact emitted_form names; and no span or event field contains scalar, public-key, signature, or commitment hex.
#[test]
fn sign_and_verify_emit_secret_free_spans_and_ok_outcome_events_via_telemetry_capture() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = P256TestKeypair::default_test_keypair();
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                message_bytes: Some(b"@chaintorrent/pkg@1.0.0:sha512-telemetry-check".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let sign_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let verify_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let sign_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x21_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let verify_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x41_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let signing_key = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNING_KEY_FORM),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            public_key_commitment: Some(keypair.compressed_commitment),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()),
                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let verifying_key = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_public_key.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
    });

    // Act
    let sign_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![String::from(CONCRETE_TELEMETRY_TARGET)]),
        max_records: Some(32),
    }));
    let sign_outcome = poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(sign_plan),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: Some(sign_key),
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(signing_key)),
                message: Some(msg.clone()),
            })),
        }),
    ));
    let sign_telemetry = sign_guard.finish();
    let Ok(signature) = sign_outcome else {
        unreachable!("valid P-256 sign must succeed for telemetry check");
    };
    let verify_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![String::from(CONCRETE_TELEMETRY_TARGET)]),
        max_records: Some(32),
    }));
    let verify_outcome = poll_ready(port.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(verify_plan),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: Some(verify_key),
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(verifying_key),
                    message: Some(msg),
                    signature: Some(signature.clone()),
                },
            )),
        }),
    ));
    let verify_telemetry = verify_guard.finish();
    assert!(verify_outcome.is_ok());

    // Assert
    let scalar_hex = encode_lower_hex(&keypair.scalar_bytes);
    let pk_hex = encode_lower_hex(&keypair.compressed_public_key);
    let commitment_hex = encode_lower_hex(&keypair.compressed_commitment);
    let sig_view = match signature.decode_receipt(build_digital_signature_receipt_params(
        DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(P256_SIGNATURE_FORM),
        },
    )) {
        Ok(view) => view,
        Err(err) => unreachable!("emitted signature failed receipt decode: {err}"),
    };
    let sig_hex = encode_lower_hex(&sig_view.signature_bytes);

    let checks = [
        (
            &sign_telemetry,
            sign_key,
            SignatureOperationKind::Sign.name(),
            P256_SIGNATURE_FORM.name(),
        ),
        (
            &verify_telemetry,
            verify_key,
            SignatureOperationKind::Verify.name(),
            P256_VERIFICATION_FORM.name(),
        ),
    ];

    for (telemetry, expected_key, expected_op, expected_emitted_form) in checks {
        assert_eq!(telemetry.spans.len(), 1);
        let span = &telemetry.spans[0];
        assert_eq!(span.name, "p256_signature_concrete");
        assert_eq!(span.level, tracing::Level::INFO);
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
        assert_eq!(
            span.field("run_key"),
            Some(encode_lower_hex(expected_key.correlation_id()).as_str()),
        );
        assert_eq!(
            span.field("stage_id"),
            Some(encode_lower_hex(expected_key.stage_identity_digest()).as_str()),
        );
        assert_eq!(
            span.field("member_identifier"),
            Some(P256_MEMBER_IDENTIFIER.name()),
        );
        assert_eq!(span.field("operation"), Some(expected_op));

        assert_eq!(telemetry.events.len(), 1);
        let event = &telemetry.events[0];
        assert_eq!(event.level, tracing::Level::INFO);
        assert_eq!(event.parent_span_id, Some(span.id));
        assert!(event.field("duration_micros").is_some());
        assert_eq!(
            event.field("member_identifier"),
            Some(P256_MEMBER_IDENTIFIER.name()),
        );
        assert_eq!(event.field("operation"), Some(expected_op));
        assert_eq!(event.field("emitted_form"), Some(expected_emitted_form));

        for field_value in span.fields.values().chain(event.fields.values()) {
            assert!(!field_value.contains(&scalar_hex));
            assert!(!field_value.contains(&pk_hex));
            assert!(!field_value.contains(&commitment_hex));
            assert!(!field_value.contains(&sig_hex));
        }
    }
} // sign_and_verify_emit_secret_free_spans_and_ok_outcome_events_via_telemetry_capture
