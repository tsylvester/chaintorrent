//! Coverage-guided `libfuzzer-sys` fuzz target for
//! `protocol_products::envelope_and_pop_forms` untrusted intakes
//! (`CR-04@v2`, `IW-05@v2`, `LC-08@v2`, `S32@v2`, `XA-01@v2`).

#![no_main]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseScope,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{CredentialForm, PAIRING_SCALAR_BYTES};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsDomain, EnvelopeFormsEncodingVersion,
    EnvelopeFormsError, EnvelopeProduct, EnvelopeProductConstructorParams,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeProductReceiptParams, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParams,
    EnvelopeSecretKeyProductConstructorParamsOverrides, EnvelopeSecretKeyProductReceiptParams,
    EnvelopeSecretKeyView, EnvelopeView, PopStatementFormDescriptor, PopStatementProduct,
    PopStatementProductConstructorParams, PopStatementProductConstructorParamsOverrides,
    PopStatementProductReceiptParams, PopStatementView, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParams, WrapCoinsProductConstructorParamsOverrides,
    WrapCoinsProductReceiptParams, WrapCoinsView, arb_envelope_product_for_form,
    arb_envelope_public_key_product_for_form, arb_envelope_secret_key_product_for_form,
    arb_malformed_envelope_product, arb_malformed_envelope_public_key_product,
    arb_malformed_envelope_secret_key_product, arb_malformed_pop_statement_product,
    arb_malformed_wrap_coins_product, arb_pop_statement_product_for_form,
    arb_wrap_coins_product_for_form, build_envelope_product_constructor_params,
    build_envelope_public_key_product_constructor_params,
    build_envelope_secret_key_product_constructor_params,
    build_pop_statement_product_constructor_params, build_wrap_coins_product_constructor_params,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xEF_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_all<T: Copy, const N: usize>(all: &[T; N], selector: u8) -> T {
    let idx = usize::from(selector).checked_rem(N).unwrap_or(0);
    all.get(idx).copied().unwrap_or(all[0])
}

const fn commit_params(mode: SingleUseCommitMode) -> SingleUseCommitParams {
    SingleUseCommitParams { mode }
}

fn read_padded_vec(data: &[u8], len: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![fill; len];
    let copy_len = data.len().min(len);
    out[..copy_len].copy_from_slice(&data[..copy_len]);
    out
}

macro_rules! check_closed_boundaries {
    ($data:expr, [ $($id:ident),* $(,)? ], [ $($fd:ident),* $(,)? ]) => {{
        for &b in $data.iter().take(16) {
            $( if let Ok(v) = $id::try_from_wire_code(b) { assert_eq!(v.wire_code(), b); } )*
            $( if let Ok(f) = $fd::try_from_wire_code(b) { let _ = f.schema(); } )*
        }
        if let Ok(t) = std::str::from_utf8($data) {
            $( if let Ok(v) = $id::try_from_name(t) { assert_eq!(v.name(), t); } )*
        }
    }};
}

fn exercise_boundary_identifiers(data: &[u8]) {
    let sample_secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: PAIRING_SCALAR_BYTES,
    };
    check_closed_boundaries!(
        data,
        [
            EnvelopeFormsDomain,
            EnvelopeFormsEncodingVersion,
            EnvelopeAlgebraIdentifier,
            EnvelopePublicKeyFormDescriptor,
            EnvelopeSecretKeyFormDescriptor,
            PopStatementFormDescriptor,
            EnvelopeProductFormDescriptor,
            WrapCoinsFormDescriptor,
        ],
        [
            EnvelopePublicKeyFormDescriptor,
            EnvelopeSecretKeyFormDescriptor,
            PopStatementFormDescriptor,
            EnvelopeProductFormDescriptor,
            WrapCoinsFormDescriptor,
        ]
    );
    for &b in data.iter().take(16) {
        if let Ok(alg) = EnvelopeAlgebraIdentifier::try_from_wire_code(b) {
            assert!(alg.uses_lattice_algebra() || alg.uses_pairing_algebra());
            assert_ne!(
                alg.is_recipient_delivery_algebra(),
                alg.is_pairwise_device_pairing_algebra()
            );
            assert_eq!(
                EnvelopePublicKeyFormDescriptor::from_algebra(alg).envelope_algebra(),
                alg
            );
            assert_eq!(
                EnvelopeSecretKeyFormDescriptor::from_algebra(alg).envelope_algebra(),
                alg
            );
            assert_eq!(
                PopStatementFormDescriptor::from_algebra(alg).envelope_algebra(),
                alg
            );
            for cf in CredentialForm::ALL {
                if alg.admits_credential_form(cf) {
                    assert_eq!(EnvelopeAlgebraIdentifier::for_credential_form(cf), alg);
                }
            }
        }
        if let Ok(sk_form) = EnvelopeSecretKeyFormDescriptor::try_from_wire_code(b) {
            assert_eq!(
                sk_form.custody_class() == SecretCustodyClass::CustodyProtected,
                sk_form.envelope_algebra().is_recipient_delivery_algebra()
            );
        }
        if let Ok(env_form) = EnvelopeProductFormDescriptor::try_from_wire_code(b) {
            assert_eq!(
                WrapCoinsFormDescriptor::from_envelope_form(env_form).envelope_form(),
                env_form
            );
        }
        if let Ok(wc_form) = WrapCoinsFormDescriptor::try_from_wire_code(b) {
            assert_eq!(
                wc_form
                    .single_use_form_descriptor(sample_secret_form)
                    .scope(),
                wc_form.single_use_scope()
            );
        }
    }
}

#[derive(Clone, Copy)]
enum FuzzSecretKind {
    RecipientKey,
    PairwiseKeyOrCoin,
    WitnessCoin,
}

fn overwrite_arr<const N: usize>(target: &mut [u8; N], payload: &[u8], offset: usize) {
    if let Some(slice) = payload.get(offset..) {
        let copy_len = slice.len().min(N);
        target[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
}

fn fuzz_len(base_len: usize, mode: u8) -> usize {
    if mode & 1 == 0 {
        base_len
    } else {
        usize::from(mode)
    }
}

fn overwrite_vec(target: &mut Vec<u8>, payload: &[u8], mode: u8, fill: u8) {
    *target = read_padded_vec(payload, fuzz_len(target.len(), mode), fill);
}

fn overwrite_secret(
    target: &mut SecretWrapper,
    kind: FuzzSecretKind,
    payload: &[u8],
    mode: u8,
    fill: u8,
) {
    let len = fuzz_len(target.form_descriptor().declared_byte_length(), mode);
    let secret_bytes = read_padded_vec(payload, len, fill);
    let declared_byte_length = secret_bytes.len();
    let form_descriptor = match kind {
        FuzzSecretKind::RecipientKey => SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length,
        },
        FuzzSecretKind::PairwiseKeyOrCoin => SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length,
        },
        FuzzSecretKind::WitnessCoin => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
    };
    if let Ok(sw) = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    }) {
        *target = sw;
    }
}

macro_rules! overwrite_elgamal_pk {
    ($v:expr, $payload:expr) => {{
        overwrite_arr(&mut $v.pk1_g1, $payload, 0);
        overwrite_arr(&mut $v.pk2_g2, $payload, 4);
    }};
}

fn mutate_pk_view(view: &mut EnvelopePublicKeyView, payload: &[u8], s0: u8, s1: u8) {
    match view {
        EnvelopePublicKeyView::ModuleLweCat5Recipient(v)
        | EnvelopePublicKeyView::ModuleLweCat3Recipient(v) => {
            overwrite_arr(&mut v.matrix_seed_b, payload, 0);
            overwrite_vec(&mut v.public_vector_t_b, payload, s0, s1);
        }
        EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => overwrite_elgamal_pk!(v, payload),
        EnvelopePublicKeyView::ElGamalBn254Recipient(v) => overwrite_elgamal_pk!(v, payload),
        EnvelopePublicKeyView::AlternativeDDualRecipient(v) => {
            overwrite_arr(&mut v.matrix_seed_b, payload, 0);
            overwrite_vec(&mut v.public_vector_t_b, payload, s0, s1);
            overwrite_elgamal_pk!(v, payload);
        }
        EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(v) => {
            overwrite_vec(&mut v.encapsulation_key_ek, payload, s0, s1);
        }
        EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(v) => {
            overwrite_vec(&mut v.encapsulation_key_ek, payload, s0, s1);
            overwrite_vec(&mut v.p384_public_key_sec1, payload, s1, s0);
        }
    }
}

fn mutate_sk_view(view: &mut EnvelopeSecretKeyView, payload: &[u8], s0: u8, s1: u8) {
    let (rk, pk) = (
        FuzzSecretKind::RecipientKey,
        FuzzSecretKind::PairwiseKeyOrCoin,
    );
    match view {
        EnvelopeSecretKeyView::ModuleLweCat5Recipient(v)
        | EnvelopeSecretKeyView::ModuleLweCat3Recipient(v) => {
            overwrite_secret(&mut v.short_secret_s_b, rk, payload, s0, s1);
        }
        EnvelopeSecretKeyView::ElGamalBls12_381Recipient(v)
        | EnvelopeSecretKeyView::ElGamalBn254Recipient(v) => {
            overwrite_secret(&mut v.scalar_x, rk, payload, s0, s1);
            overwrite_secret(&mut v.scalar_y, rk, payload, s1, s0);
        }
        EnvelopeSecretKeyView::AlternativeDDualRecipient(v) => {
            overwrite_secret(&mut v.short_secret_s_b, rk, payload, s0, s1);
            overwrite_secret(&mut v.scalar_x, rk, payload, s0, s1);
            overwrite_secret(&mut v.scalar_y, rk, payload, s1, s0);
        }
        EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(v) => {
            overwrite_secret(&mut v.decapsulation_key_dk, pk, payload, s0, s1);
        }
        EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(v) => {
            overwrite_secret(&mut v.decapsulation_key_dk, pk, payload, s0, s1);
            overwrite_secret(&mut v.p384_secret_scalar, pk, payload, s1, s0);
        }
    }
}

macro_rules! overwrite_schnorr_pop {
    ($v:expr, $payload:expr) => {{
        overwrite_arr(&mut $v.public_key_digest, $payload, 0);
        overwrite_arr(&mut $v.commitment_r1_g1, $payload, 0);
        overwrite_arr(&mut $v.response_s1, $payload, 2);
        overwrite_arr(&mut $v.commitment_r2_g2, $payload, 4);
        overwrite_arr(&mut $v.response_s2, $payload, 6);
    }};
}

fn mutate_pop_view(view: &mut PopStatementView, payload: &[u8], s0: u8, s1: u8) {
    match view {
        PopStatementView::MlweCat5T1ShortKeyPop(v) | PopStatementView::MlweCat3T1ShortKeyPop(v) => {
            overwrite_arr(&mut v.public_key_digest, payload, 0);
            overwrite_vec(&mut v.t1_pop_proof_bytes, payload, s0, s1);
        }
        PopStatementView::SchnorrBls12_381Pop(v) => overwrite_schnorr_pop!(v, payload),
        PopStatementView::SchnorrBn254Pop(v) => overwrite_schnorr_pop!(v, payload),
        PopStatementView::AlternativeDDualPop(v) => {
            overwrite_vec(&mut v.t1_pop_proof_bytes, payload, s0, s1);
            overwrite_schnorr_pop!(v, payload);
        }
        PopStatementView::MlKem1024PairwiseDeviceBinding(v)
        | PopStatementView::MlKem1024P384PairwiseDeviceBinding(v) => {
            overwrite_arr(&mut v.ephemeral_public_key_digest, payload, 0);
            overwrite_arr(&mut v.session_commitment_digest, payload, 4);
            overwrite_vec(&mut v.reader_mldsa87_signature, payload, s0, s1);
        }
    }
}

macro_rules! overwrite_elgamal_ct {
    ($v:expr, $payload:expr) => {{
        overwrite_arr(&mut $v.c1_g1, $payload, 0);
        overwrite_arr(&mut $v.c2_g1, $payload, 2);
        overwrite_arr(&mut $v.d1_g2, $payload, 4);
        overwrite_arr(&mut $v.d2_g2, $payload, 6);
    }};
}

macro_rules! overwrite_elgamal_env {
    ($v:expr, $payload:expr, $s0:expr, $cf:expr) => {{
        if $s0 & 2 != 0 {
            $v.credential_form = $cf;
        }
        overwrite_elgamal_ct!($v, $payload);
    }};
}

fn mutate_env_view(view: &mut EnvelopeView, payload: &[u8], s0: u8, s1: u8) {
    let cf = select_all(&CredentialForm::ALL, s1);
    match view {
        EnvelopeView::C12MpCat5AssetMlwe(v) | EnvelopeView::C12MpCat3AssetMlwe(v) => {
            overwrite_arr(&mut v.recipient_public_key_digest, payload, 0);
            overwrite_vec(&mut v.kem_ciphertext_ct_kem, payload, s0, s1);
            overwrite_vec(&mut v.payload_stream_ct_pay, payload, s1, s0);
        }
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => {
            overwrite_elgamal_env!(v, payload, s0, cf);
        }
        EnvelopeView::BonehBoyenBn254AssetElGamal(v)
        | EnvelopeView::BonehBoyenBn254EntitlementElGamal(v) => {
            overwrite_elgamal_env!(v, payload, s0, cf);
        }
        EnvelopeView::AlternativeDDualEntitlement(v) => {
            overwrite_vec(&mut v.kem_ciphertext_ct_kem, payload, s0, s1);
            overwrite_vec(&mut v.payload_stream_ct_pay, payload, s1, s0);
            overwrite_elgamal_ct!(v, payload);
        }
        EnvelopeView::MlKem1024PairwiseSecretSync(v) => {
            overwrite_vec(&mut v.mlkem_ciphertext_ct, payload, s0, s1);
            overwrite_arr(&mut v.aes_gcm_nonce, payload, 0);
            overwrite_vec(&mut v.wrapped_envelope_secrets_ciphertext, payload, s1, s0);
        }
        EnvelopeView::MlKem1024P384PairwiseSecretSync(v) => {
            overwrite_vec(&mut v.mlkem_ciphertext_ct, payload, s0, s1);
            overwrite_vec(&mut v.p384_ephemeral_public_key_sec1, payload, s1, s0);
            overwrite_arr(&mut v.aes_gcm_nonce, payload, 0);
            overwrite_vec(&mut v.wrapped_envelope_secrets_ciphertext, payload, s0, s1);
        }
    }
}

fn mutate_wc_view(view: &mut WrapCoinsView, payload: &[u8], s0: u8, s1: u8) {
    let (wc, pk) = (
        FuzzSecretKind::WitnessCoin,
        FuzzSecretKind::PairwiseKeyOrCoin,
    );
    let cf = select_all(&CredentialForm::ALL, s0);
    match view {
        WrapCoinsView::C12MpCat5AssetMlwe(v) | WrapCoinsView::C12MpCat3AssetMlwe(v) => {
            overwrite_secret(&mut v.lattice_wrap_coins, wc, payload, s0, s1);
        }
        WrapCoinsView::BonehBoyenBls12_381AssetElGamal(v)
        | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(v)
        | WrapCoinsView::BonehBoyenBn254AssetElGamal(v)
        | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(v) => {
            if s1 & 2 != 0 {
                v.credential_form = cf;
            }
            overwrite_secret(&mut v.coin_rho, wc, payload, s0, s1);
            overwrite_secret(&mut v.coin_sigma, wc, payload, s1, s0);
        }
        WrapCoinsView::AlternativeDDualEntitlement(v) => {
            overwrite_secret(&mut v.lattice_wrap_coins, wc, payload, s0, s1);
            overwrite_secret(&mut v.coin_rho, wc, payload, s0, s1);
            overwrite_secret(&mut v.coin_sigma, wc, payload, s1, s0);
        }
        WrapCoinsView::MlKem1024PairwiseSecretSync(v) => {
            overwrite_arr(&mut v.transcript_digest, payload, 0);
            overwrite_secret(&mut v.hedged_mlkem_coin_m, pk, payload, s0, s1);
        }
        WrapCoinsView::MlKem1024P384PairwiseSecretSync(v) => {
            overwrite_arr(&mut v.transcript_digest, payload, 0);
            overwrite_secret(&mut v.hedged_mlkem_coin_m, pk, payload, s0, s1);
            overwrite_secret(&mut v.p384_ephemeral_scalar, pk, payload, s1, s0);
        }
    }
}

macro_rules! verify_mutated_public_product {
    (
        $form_ty:ident, $build:ident, $ovr:ident, $mut_fn:ident,
        $prod:ident, $rcpt:ident, $p:expr, $s0:expr, $s1:expr
    ) => {{
        let form = select_all(&$form_ty::ALL, $s0);
        let mut params = $build($ovr {
            form_descriptor: Some(form),
            view: None,
        });
        $mut_fn(&mut params.view, $p, $s0, $s1);
        let expected = params.view.clone();
        if let Ok(prod) = $prod::try_new(params) {
            assert_eq!(
                prod.decode_receipt($rcpt {
                    accepted_form: form
                }),
                Ok(expected)
            );
        }
    }};
}

fn exercise_direct_products(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let payload = data.get(2..).unwrap_or(data);

    verify_mutated_public_product!(
        EnvelopePublicKeyFormDescriptor,
        build_envelope_public_key_product_constructor_params,
        EnvelopePublicKeyProductConstructorParamsOverrides,
        mutate_pk_view,
        EnvelopePublicKeyProduct,
        EnvelopePublicKeyProductReceiptParams,
        payload,
        s0,
        s1
    );
    verify_mutated_public_product!(
        PopStatementFormDescriptor,
        build_pop_statement_product_constructor_params,
        PopStatementProductConstructorParamsOverrides,
        mutate_pop_view,
        PopStatementProduct,
        PopStatementProductReceiptParams,
        payload,
        s0,
        s1
    );
    verify_mutated_public_product!(
        EnvelopeProductFormDescriptor,
        build_envelope_product_constructor_params,
        EnvelopeProductConstructorParamsOverrides,
        mutate_env_view,
        EnvelopeProduct,
        EnvelopeProductReceiptParams,
        payload,
        s0,
        s1
    );

    let sk_form = select_all(&EnvelopeSecretKeyFormDescriptor::ALL, s1);
    let mut sk_params = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(sk_form),
            view: None,
        },
    );
    mutate_sk_view(&mut sk_params.view, payload, s0, s1);
    let sk_view = sk_params.view.clone();
    if let Ok(sk_prod) = EnvelopeSecretKeyProduct::try_new(sk_params) {
        assert_eq!(
            sk_prod.expose_for_custody().is_ok(),
            sk_form.envelope_algebra().is_recipient_delivery_algebra()
        );
        assert_eq!(
            sk_prod.decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                accepted_form: sk_form,
            }),
            Ok(sk_view)
        );
    }

    let wc_form = select_all(&WrapCoinsFormDescriptor::ALL, s1);
    let mut wc_params =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(wc_form),
            view: None,
        });
    mutate_wc_view(&mut wc_params.view, payload, s0, s1);
    let wc_view = wc_params.view.clone();
    if let Ok(wc_prod) = WrapCoinsProduct::try_new(wc_params) {
        assert!(wc_prod.expose_for_custody().is_err());
        assert_eq!(
            wc_prod.admit_holder_assisted_grant().is_ok(),
            wc_form.single_use_scope() == SingleUseScope::AssetScope
        );
        assert_eq!(
            wc_prod.decode_receipt(WrapCoinsProductReceiptParams {
                accepted_form: wc_form,
            }),
            Ok(wc_view)
        );
        if let Err(refused) =
            wc_prod.commit(commit_params(SingleUseCommitMode::DurableStoreCustody))
        {
            let _ = refused.reason();
            assert!(
                refused
                    .into_unconsumed()
                    .commit(commit_params(SingleUseCommitMode::OutputEmission))
                    .is_ok()
            );
        }
    }
}

fn check_strategy_pair<P, V>(
    runner: &mut TestRunner,
    malformed: BoxedStrategy<P>,
    valid: BoxedStrategy<P>,
    decode: impl Fn(&P) -> Result<V, EnvelopeFormsError>,
    reencode: impl Fn(V) -> Result<P, EnvelopeFormsError>,
) where
    P: std::fmt::Debug + PartialEq + 'static,
{
    if let Ok(tree) = malformed.new_tree(runner) {
        assert!(decode(&tree.current()).is_err());
    }
    if let Ok(tree) = valid.new_tree(runner) {
        let product = tree.current();
        let view = decode(&product);
        if let Ok(v) = view {
            assert_eq!(reencode(v), Ok(product));
        } else {
            assert!(view.is_ok());
        }
    }
}

macro_rules! check_product_strategy_pairs {
    (
        $runner:expr;
        $(
            $form:expr => $mal:ident, $val:ident => $prod:ident, $ctor:ident, $rcpt:ident
        );* $(;)?
    ) => {
        $(
            check_strategy_pair(
                $runner,
                $mal($form),
                $val($form),
                |p| p.decode_receipt($rcpt { accepted_form: $form }),
                |view| $prod::try_new($ctor { form_descriptor: $form, view }),
            );
        )*
    };
}

fn exercise_seeded_receipt_decoders(data: &[u8], seed: &[u8; 32]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let pkf = select_all(&EnvelopePublicKeyFormDescriptor::ALL, s0);
    let skf = select_all(&EnvelopeSecretKeyFormDescriptor::ALL, s1);
    let popf = select_all(&PopStatementFormDescriptor::ALL, s0);
    let envf = select_all(&EnvelopeProductFormDescriptor::ALL, s1);
    let wcf = select_all(&WrapCoinsFormDescriptor::ALL, s0);

    check_product_strategy_pairs!(
        &mut runner;
        pkf => arb_malformed_envelope_public_key_product,
            arb_envelope_public_key_product_for_form =>
            EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams,
            EnvelopePublicKeyProductReceiptParams;
        skf => arb_malformed_envelope_secret_key_product,
            arb_envelope_secret_key_product_for_form =>
            EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParams,
            EnvelopeSecretKeyProductReceiptParams;
        popf => arb_malformed_pop_statement_product, arb_pop_statement_product_for_form =>
            PopStatementProduct, PopStatementProductConstructorParams,
            PopStatementProductReceiptParams;
        envf => arb_malformed_envelope_product, arb_envelope_product_for_form =>
            EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductReceiptParams;
        wcf => arb_malformed_wrap_coins_product, arb_wrap_coins_product_for_form =>
            WrapCoinsProduct, WrapCoinsProductConstructorParams, WrapCoinsProductReceiptParams;
    );
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers(data);
    exercise_direct_products(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
