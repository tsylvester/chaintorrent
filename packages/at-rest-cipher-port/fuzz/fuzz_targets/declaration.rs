//! Coverage-guided `libfuzzer-sys` fuzz target for `at_rest_cipher_port::declaration` untrusted boundary intakes (`CR-07`, `IW-05`).

#![no_main]

use at_rest_cipher_port::declaration::{
    AES_256_GCM_NONCE_BYTES, AT_REST_PLAINTEXT_FORM_WIRE_BYTES, AtRestAssociatedDataContext,
    AtRestCipherDomain, AtRestCipherEncodingVersion, AtRestCipherFinalityMode,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCipherSuiteIdentifier,
    AtRestCiphertextConstructorParams, AtRestCiphertextFormDescriptor, AtRestCiphertextFormKind,
    AtRestCiphertextProduct, AtRestCiphertextReceiptParams, AtRestCiphertextView,
    AtRestContextFormDescriptor, AtRestContextReceiptParams, AtRestCrashRepetitionPolicy,
    AtRestCustodyPurpose, AtRestErasureReason, AtRestErasureReceiptConstructorParams,
    AtRestErasureReceiptFormDescriptor, AtRestErasureReceiptFormKind, AtRestErasureReceiptProduct,
    AtRestErasureReceiptReceiptParams, AtRestErasureReceiptView, AtRestInnerDependencyKind,
    AtRestKeyBindingMode, AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind,
    AtRestSlotRelationRule, BYTES64_IDENTIFIER_BYTES, DeviceCustodyRole,
    arb_at_rest_associated_data_context_for_form, arb_at_rest_ciphertext_product_for_form,
    arb_at_rest_erasure_receipt_product_for_form, arb_malformed_at_rest_associated_data_context,
    arb_malformed_at_rest_ciphertext_product, arb_malformed_at_rest_erasure_receipt_product,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA7_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(cell) = seed.get_mut(slot) {
            *cell ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

macro_rules! check_closed_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
            }
        )*
    };
}

fn exercise_identifiers_and_plaintext_wire(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                AtRestCipherDomain,
                AtRestCipherEncodingVersion,
                AtRestCipherIdentifier,
                AtRestCipherSuiteIdentifier,
                AtRestCipherOperation,
                DeviceCustodyRole,
                AtRestCustodyPurpose,
                AtRestKeyBindingMode,
                AtRestPlaintextTargetKind,
                AtRestErasureReason,
                AtRestCipherFinalityMode,
                AtRestCrashRepetitionPolicy,
                AtRestSlotRelationRule,
                AtRestInnerDependencyKind,
                AtRestCiphertextFormKind,
                AtRestErasureReceiptFormKind,
                AtRestContextFormDescriptor,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                AtRestCipherDomain,
                AtRestCipherEncodingVersion,
                AtRestCipherIdentifier,
                AtRestCipherSuiteIdentifier,
                AtRestCipherOperation,
                DeviceCustodyRole,
                AtRestCustodyPurpose,
                AtRestKeyBindingMode,
                AtRestPlaintextTargetKind,
                AtRestErasureReason,
                AtRestCipherFinalityMode,
                AtRestCrashRepetitionPolicy,
                AtRestSlotRelationRule,
                AtRestInnerDependencyKind,
                AtRestCiphertextFormKind,
                AtRestErasureReceiptFormKind,
                AtRestContextFormDescriptor,
            ]
        );
    }

    let wire = read_fixed_array::<AT_REST_PLAINTEXT_FORM_WIRE_BYTES>(data, 0);
    if let Ok(pt_form) = AtRestPlaintextFormDescriptor::decode_wire_bytes(wire) {
        assert_eq!(pt_form.encode_wire_bytes(), Ok(wire));
    }
}

fn exercise_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let payload = data.get(2..).unwrap_or(data);
    let id_a = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0);
    let id_b = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 16);
    let id_c = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 32);
    let nonce = read_fixed_array::<AES_256_GCM_NONCE_BYTES>(payload, 48);

    let ctx_form = select_from_slice(
        &AtRestContextFormDescriptor::ALL,
        s0,
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
    );
    let pt_candidate = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 32,
        },
    };
    if let Ok(ct_form) = AtRestCiphertextFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        ctx_form,
        pt_candidate,
    ) {
        let ct_view = AtRestCiphertextView {
            form_descriptor: ct_form,
            ciphertext_custody_id: id_a,
            key_slot_id: id_b,
            aad_commitment_digest: id_c,
            nonce,
            ciphertext_and_tag: payload.to_vec(),
        };
        if let Ok(ct_prod) = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
            form_descriptor: ct_form,
            view: ct_view.clone(),
        }) {
            assert_eq!(
                ct_prod.decode_receipt(AtRestCiphertextReceiptParams {
                    accepted_form: ct_form,
                }),
                Ok(ct_view)
            );
        }
    }

    let er_form = AtRestErasureReceiptFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        ctx_form,
    );
    let reason = select_from_slice(
        &AtRestErasureReason::ALL,
        s1,
        AtRestErasureReason::CompensationPurged,
    );
    let er_view = AtRestErasureReceiptView {
        form_descriptor: er_form,
        erased_ciphertext_custody_id: id_a,
        erased_key_slot_id: id_b,
        aad_commitment_digest: id_c,
        erasure_reason: reason,
        key_material_zeroized: s1.checked_rem(2) == Some(1),
    };
    if let Ok(er_prod) =
        AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
            form_descriptor: er_form,
            view: er_view,
        })
    {
        assert_eq!(
            er_prod.decode_receipt(AtRestErasureReceiptReceiptParams {
                accepted_form: er_form,
            }),
            Ok(er_view)
        );
    }
}

fn exercise_seeded_generators(data: &[u8]) {
    let selector = data.first().copied().unwrap_or(0);
    let ctx_form = select_from_slice(
        &AtRestContextFormDescriptor::ALL,
        selector,
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
    );
    let mut runner = TestRunner::new_with_rng(
        Config::with_cases(1),
        TestRng::from_seed(RngAlgorithm::ChaCha, &derive_seed_32(data)),
    );

    if let Ok(tree) = arb_at_rest_associated_data_context_for_form(ctx_form).new_tree(&mut runner) {
        let valid_ctx: AtRestAssociatedDataContext = tree.current();
        assert!(
            valid_ctx
                .decode_receipt(AtRestContextReceiptParams {
                    accepted_form: ctx_form,
                })
                .is_ok()
        );
    }
    if let Ok(tree) = arb_malformed_at_rest_associated_data_context(ctx_form).new_tree(&mut runner)
    {
        let bad_ctx = tree.current();
        assert!(
            bad_ctx
                .decode_receipt(AtRestContextReceiptParams {
                    accepted_form: ctx_form,
                })
                .is_err()
        );
    }

    let er_form = AtRestErasureReceiptFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        ctx_form,
    );
    if let Ok(tree) = arb_at_rest_erasure_receipt_product_for_form(er_form).new_tree(&mut runner) {
        let valid_er = tree.current();
        assert!(
            valid_er
                .decode_receipt(AtRestErasureReceiptReceiptParams {
                    accepted_form: er_form,
                })
                .is_ok()
        );
    }
    if let Ok(tree) = arb_malformed_at_rest_erasure_receipt_product(er_form).new_tree(&mut runner) {
        let bad_er = tree.current();
        assert!(
            bad_er
                .decode_receipt(AtRestErasureReceiptReceiptParams {
                    accepted_form: er_form,
                })
                .is_err()
        );
    }

    if let Ok(ct_form) = AtRestCiphertextFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
    ) {
        if let Ok(tree) = arb_at_rest_ciphertext_product_for_form(ct_form).new_tree(&mut runner) {
            let valid_ct = tree.current();
            assert!(
                valid_ct
                    .decode_receipt(AtRestCiphertextReceiptParams {
                        accepted_form: ct_form,
                    })
                    .is_ok()
            );
        }
        if let Ok(tree) = arb_malformed_at_rest_ciphertext_product(ct_form).new_tree(&mut runner) {
            let bad_ct = tree.current();
            assert!(
                bad_ct
                    .decode_receipt(AtRestCiphertextReceiptParams {
                        accepted_form: ct_form,
                    })
                    .is_err()
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    exercise_identifiers_and_plaintext_wire(data);
    exercise_product_intakes(data);
    exercise_seeded_generators(data);
});
