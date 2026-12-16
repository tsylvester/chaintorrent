//! Seeded `proptest` valid-form and shrinking malformed-encoding receipt-decoder fuzz runner for `declaration`.

use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureReceiptParams, SignatureDeclarationError, SignatureMessageConstructorParams,
    SignatureMessageFormDescriptor, SignatureMessageProduct, SignatureMessageReceiptParams,
    SignatureVerificationConstructorParams, SignatureVerificationFormDescriptor,
    SignatureVerificationProduct, SignatureVerificationReceiptParams, SigningKeyConstructorParams,
    SigningKeyFormDescriptor, SigningKeyProduct, SigningKeyReceiptParams, SingleUseSigningMaterial,
    VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor, VerifyingKeyProduct,
    VerifyingKeyReceiptParams, arb_digital_signature_product_for_form,
    arb_malformed_digital_signature_product, arb_malformed_signature_message_product,
    arb_malformed_signature_verification_product, arb_malformed_signing_key_product,
    arb_malformed_single_use_signing_material, arb_malformed_verifying_key_product,
    arb_signature_message_product_for_form, arb_signature_verification_product_for_form,
    arb_signing_key_product_for_form, arb_single_use_signing_material_for_form,
    arb_verifying_key_product_for_form,
};

fn select_form<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn check_strategy_pair<P, V>(
    runner: &mut TestRunner,
    malformed: BoxedStrategy<P>,
    valid: BoxedStrategy<P>,
    decode: impl Fn(&P) -> Result<V, SignatureDeclarationError>,
    reencode: impl Fn(V) -> Result<P, SignatureDeclarationError>,
) where
    P: std::fmt::Debug + PartialEq + 'static,
{
    if let Ok(tree) = malformed.new_tree(runner) {
        assert!(decode(&tree.current()).is_err());
    }
    if let Ok(tree) = valid.new_tree(runner) {
        let product = tree.current();
        let decoded = decode(&product);
        if let Ok(view) = decoded {
            assert_eq!(reencode(view), Ok(product));
        } else {
            assert!(decoded.is_ok());
        }
    }
}

pub(crate) fn exercise_seeded_receipt_decoders(data: &[u8], seed: &[u8; 32]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let sk_form = select_form(
        &SigningKeyFormDescriptor::ALL,
        s0,
        SigningKeyFormDescriptor::MlDsa87IdentitySeed,
    );
    let vk_form = select_form(
        &VerifyingKeyFormDescriptor::ALL,
        s1,
        VerifyingKeyFormDescriptor::MlDsa87,
    );
    let msg_form = select_form(
        &SignatureMessageFormDescriptor::ALL,
        s2,
        SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
    );
    let sig_form = select_form(
        &DigitalSignatureFormDescriptor::ALL,
        s0,
        DigitalSignatureFormDescriptor::MlDsa87,
    );
    let ver_form = select_form(
        &SignatureVerificationFormDescriptor::ALL,
        s1,
        SignatureVerificationFormDescriptor::MlDsa87,
    );

    check_strategy_pair(
        &mut runner,
        arb_malformed_signing_key_product(sk_form),
        arb_signing_key_product_for_form(sk_form),
        |p| {
            p.decode_receipt(SigningKeyReceiptParams {
                accepted_form: sk_form,
            })
        },
        |view| {
            SigningKeyProduct::try_new(SigningKeyConstructorParams {
                form_descriptor: sk_form,
                view,
            })
        },
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_single_use_signing_material(sk_form),
        arb_single_use_signing_material_for_form(sk_form),
        |p| {
            p.decode_receipt(SigningKeyReceiptParams {
                accepted_form: sk_form,
            })
        },
        |view| {
            SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
                form_descriptor: sk_form,
                view,
            })
        },
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_verifying_key_product(vk_form),
        arb_verifying_key_product_for_form(vk_form),
        |p| {
            p.decode_receipt(VerifyingKeyReceiptParams {
                accepted_form: vk_form,
            })
        },
        |view| {
            VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
                form_descriptor: vk_form,
                view,
            })
        },
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_signature_message_product(msg_form),
        arb_signature_message_product_for_form(msg_form),
        |p| {
            p.decode_receipt(SignatureMessageReceiptParams {
                accepted_form: msg_form,
            })
        },
        |view| {
            SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
                form_descriptor: msg_form,
                view,
            })
        },
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_digital_signature_product(sig_form),
        arb_digital_signature_product_for_form(sig_form),
        |p| {
            p.decode_receipt(DigitalSignatureReceiptParams {
                accepted_form: sig_form,
            })
        },
        |view| {
            DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
                form_descriptor: sig_form,
                view,
            })
        },
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_signature_verification_product(ver_form),
        arb_signature_verification_product_for_form(ver_form),
        |p| {
            p.decode_receipt(SignatureVerificationReceiptParams {
                accepted_form: ver_form,
            })
        },
        |view| {
            SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
                form_descriptor: ver_form,
                view,
            })
        },
    );
}
