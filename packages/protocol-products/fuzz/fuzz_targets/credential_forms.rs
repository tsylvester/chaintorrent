//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::credential_forms` untrusted intakes (`CD-08@v2`, `CR-07@v2`, `CR-08@v3`, `XA-01@v3`).

#![no_main]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseScope,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, AlternativeDCredentialMaterialView,
    AlternativeDIssuanceSecretMaterialView, AlternativeDMintWitnessMaterialView,
    AlternativeDParameterSetMaterialView, AlternativeDTransferWitnessMaterialView,
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, BonehBoyenBls12_381CredentialMaterialView,
    BonehBoyenBls12_381ParameterSetMaterialView, BonehBoyenBn254CredentialMaterialView,
    BonehBoyenBn254ParameterSetMaterialView, BonehBoyenIssuanceSecretMaterialView,
    BonehBoyenMintWitnessMaterialView, BonehBoyenTransferWitnessMaterialView,
    C12MpCredentialMaterialView, C12MpIssuanceSecretMaterialView, C12MpMintWitnessMaterialView,
    C12MpParameterSetMaterialView, C12MpTransferWitnessMaterialView, CredentialForm,
    CredentialFormsDomain, CredentialFormsEncodingVersion, CredentialFormsError, CredentialProduct,
    CredentialProductConstructorParams, CredentialProductFormDescriptor,
    CredentialProductReceiptParams, CredentialView, IdentityScope, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParams,
    IssuanceSecretProductReceiptParams, IssuanceSecretView, MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    MIN_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParams,
    ParameterSetProductReceiptParams, ParameterSetView, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParams,
    ReissueWitnessProductReceiptParams, ReissueWitnessView, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParams, SingleUseCredentialProductReceiptParams,
    WitnessOrigin, arb_credential_product_for_form, arb_issuance_secret_product_for_form,
    arb_malformed_credential_product, arb_malformed_issuance_secret_product,
    arb_malformed_parameter_set_product, arb_malformed_reissue_witness_product,
    arb_malformed_single_use_credential_product, arb_parameter_set_product_for_form,
    arb_reissue_witness_product_for_form, arb_single_use_credential_product_for_form,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xCF_u8; 32];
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

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

fn read_padded_vec(data: &[u8], len: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![fill; len];
    let copy_len = data.len().min(len);
    out[..copy_len].copy_from_slice(&data[..copy_len]);
    out
}

macro_rules! for_each_closed_identifier {
    ($mac:ident, $arg:expr) => {
        $mac!(
            $arg,
            [
                CredentialFormsDomain,
                CredentialFormsEncodingVersion,
                IdentityScope,
                AlgebraicCapabilityChoice,
                CredentialForm,
                WitnessOrigin,
                ParameterSetFormDescriptor,
                IssuanceSecretFormDescriptor,
                CredentialProductFormDescriptor,
                ReissueWitnessFormDescriptor,
            ]
        );
    };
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

fn exercise_boundary_identifiers(data: &[u8]) {
    let secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: PAIRING_SCALAR_BYTES,
    };
    for &b in data.iter().take(16) {
        for_each_closed_identifier!(check_closed_wire_codes, b);
        if let Ok(scope) = IdentityScope::try_from_wire_code(b) {
            let su_scope = scope.to_single_use_scope();
            assert_eq!(
                IdentityScope::try_from_single_use_scope(su_scope),
                Ok(scope)
            );
            assert_eq!(
                scope.to_single_use_form_descriptor(secret_form).scope(),
                su_scope
            );
            assert_eq!(
                scope.admits_holder_assisted_grant(),
                scope == IdentityScope::Asset
            );
        }
        if let Ok(cap) = AlgebraicCapabilityChoice::try_from_wire_code(b) {
            assert!(cap.uses_lattice_algebra() || cap.uses_pairing_algebra());
            for scope in IdentityScope::ALL {
                let _ = CredentialForm::resolve(cap, scope);
            }
        }
        if let Ok(cf) = CredentialForm::try_from_wire_code(b) {
            assert_eq!(
                CredentialForm::resolve(cf.capability_choice(), cf.identity_scope()),
                Ok(cf)
            );
        }
    }
    assert_eq!(
        IdentityScope::try_from_single_use_scope(SingleUseScope::Unscoped),
        Err(CredentialFormsError::UnscopedSingleUseScopeNotAdmitted)
    );

    if let Ok(t) = std::str::from_utf8(data) {
        for_each_closed_identifier!(check_closed_names, t);
    }
}

fn wrap_secret_form(
    form_descriptor: SecretFormDescriptor,
    secret_bytes: Vec<u8>,
) -> Option<SecretWrapper> {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    })
    .ok()
}

fn wrap_issuance_secret(secret_bytes: Vec<u8>) -> Option<SecretWrapper> {
    let declared_byte_length = secret_bytes.len();
    wrap_secret_form(
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        secret_bytes,
    )
}

fn wrap_credential_secret(secret_bytes: Vec<u8>) -> Option<SecretWrapper> {
    let declared_byte_length = secret_bytes.len();
    wrap_secret_form(
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        secret_bytes,
    )
}

fn wrap_witness_secret(secret_bytes: Vec<u8>) -> Option<SecretWrapper> {
    let declared_byte_length = secret_bytes.len();
    wrap_secret_form(
        SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        secret_bytes,
    )
}

macro_rules! map_form_variants {
    ($form:expr, $form_ty:ident, $view_ty:ident, [ $( ($variant:ident, $val:expr) ),* $(,)? ]) => {
        match $form {
            $( $form_ty::$variant => $view_ty::$variant($val), )*
        }
    };
}

macro_rules! map_seven_form_view {
    ($form:expr, $form_ty:ident, $view_ty:ident, $c12:expr, $bls:expr, $bn:expr, $alt:expr) => {
        map_form_variants!(
            $form,
            $form_ty,
            $view_ty,
            [
                (C12MpCat5Asset, $c12),
                (C12MpCat3Asset, $c12),
                (BonehBoyenBls12_381Asset, $bls),
                (BonehBoyenBls12_381Entitlement, $bls),
                (BonehBoyenBn254Asset, $bn),
                (BonehBoyenBn254Entitlement, $bn),
                (AlternativeDDualEntitlement, $alt),
            ]
        )
    };
}

macro_rules! map_witness_form_view {
    ($form:expr, $c12_mint:expr, $c12_transfer:expr, $bb_mint:expr, $bb_transfer:expr, $alt_mint:expr, $alt_transfer:expr) => {
        map_form_variants!(
            $form,
            ReissueWitnessFormDescriptor,
            ReissueWitnessView,
            [
                (C12MpCat5AssetMint, $c12_mint),
                (C12MpCat3AssetMint, $c12_mint),
                (C12MpCat5AssetTransfer, $c12_transfer),
                (C12MpCat3AssetTransfer, $c12_transfer),
                (BonehBoyenBls12_381AssetMint, $bb_mint),
                (BonehBoyenBls12_381EntitlementMint, $bb_mint),
                (BonehBoyenBn254AssetMint, $bb_mint),
                (BonehBoyenBn254EntitlementMint, $bb_mint),
                (BonehBoyenBls12_381AssetTransfer, $bb_transfer),
                (BonehBoyenBls12_381EntitlementTransfer, $bb_transfer),
                (BonehBoyenBn254AssetTransfer, $bb_transfer),
                (BonehBoyenBn254EntitlementTransfer, $bb_transfer),
                (AlternativeDDualEntitlementMint, $alt_mint),
                (AlternativeDDualEntitlementTransfer, $alt_transfer),
            ]
        )
    };
}

fn exercise_direct_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let payload = data.get(2..).unwrap_or(data);
    let digest_raw = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0);
    let Ok(digest) = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes: digest_raw },
    }) else {
        return;
    };

    let bls_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(payload, 0);
    let bls_g2 = read_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(payload, 0);
    let bn_g1 = read_fixed_array::<BN254_EIP196_G1_BYTES>(payload, 0);
    let bn_g2 = read_fixed_array::<BN254_EIP197_G2_BYTES>(payload, 0);
    let c12_param = C12MpParameterSetMaterialView {
        parameter_set_digest: digest.clone(),
        matrix_a_bytes: read_padded_vec(payload, MIN_C12_MP_MATRIX_A_BYTES, s0),
        target_syndrome_u_bytes: read_padded_vec(payload, MIN_C12_MP_SYNDROME_U_BYTES, s1),
        public_hint_z_pub_bytes: read_padded_vec(payload, MIN_C12_MP_HINT_Z_PUB_BYTES, s0),
    };
    let bls_param = BonehBoyenBls12_381ParameterSetMaterialView {
        parameter_set_digest: digest.clone(),
        g1: bls_g1,
        u0: bls_g1,
        u1: bls_g1,
        g2: bls_g2,
        hpub: bls_g2,
    };
    let bn_param = BonehBoyenBn254ParameterSetMaterialView {
        parameter_set_digest: digest.clone(),
        g1: bn_g1,
        u0: bn_g1,
        u1: bn_g1,
        g2: bn_g2,
        hpub: bn_g2,
    };
    let param_form = select_all(&ParameterSetFormDescriptor::ALL, s0);
    let alt_param = AlternativeDParameterSetMaterialView {
        parameter_set_digest: digest.clone(),
        matrix_a_bytes: c12_param.matrix_a_bytes.clone(),
        target_syndrome_u_bytes: c12_param.target_syndrome_u_bytes.clone(),
        public_hint_z_pub_bytes: c12_param.public_hint_z_pub_bytes.clone(),
        g1: bls_g1,
        u0: bls_g1,
        u1: bls_g1,
        g2: bls_g2,
        hpub: bls_g2,
    };
    let param_view = map_seven_form_view!(
        param_form,
        ParameterSetFormDescriptor,
        ParameterSetView,
        c12_param,
        bls_param,
        bn_param,
        alt_param
    );
    if let Ok(param_product) = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor: param_form,
        view: param_view.clone(),
    }) {
        assert_eq!(
            param_product.decode_receipt(ParameterSetProductReceiptParams {
                accepted_form: param_form,
            }),
            Ok(param_view)
        );
    }

    let scalar_vec = read_padded_vec(payload, PAIRING_SCALAR_BYTES, s1);
    let trapdoor_vec = read_padded_vec(payload, MIN_C12_MP_TRAPDOOR_T0_BYTES, s0);
    let iss_form = select_all(&IssuanceSecretFormDescriptor::ALL, s1);
    if let Some(trapdoor_t0) = wrap_issuance_secret(trapdoor_vec)
        && let Some(master_scalar_alpha) = wrap_issuance_secret(scalar_vec.clone())
    {
        let c12_iss = C12MpIssuanceSecretMaterialView {
            parameter_set_digest: digest.clone(),
            trapdoor_t0: trapdoor_t0.clone(),
        };
        let bb_iss = BonehBoyenIssuanceSecretMaterialView {
            parameter_set_digest: digest.clone(),
            master_scalar_alpha: master_scalar_alpha.clone(),
        };
        let alt_iss = AlternativeDIssuanceSecretMaterialView {
            parameter_set_digest: digest.clone(),
            trapdoor_t0,
            master_scalar_alpha,
        };
        let iss_view = map_seven_form_view!(
            iss_form,
            IssuanceSecretFormDescriptor,
            IssuanceSecretView,
            c12_iss,
            bb_iss.clone(),
            bb_iss,
            alt_iss
        );
        if let Ok(iss_product) =
            IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
                form_descriptor: iss_form,
                view: iss_view.clone(),
            })
        {
            assert!(iss_product.expose_for_custody().is_ok());
            assert_eq!(
                iss_product.decode_receipt(IssuanceSecretProductReceiptParams {
                    accepted_form: iss_form,
                }),
                Ok(iss_view)
            );
            assert!(
                iss_product
                    .commit(commit_params(SingleUseCommitMode::DurableStoreCustody))
                    .is_ok()
            );
        }
    }

    let erest_vec = read_padded_vec(payload, MIN_C12_MP_CREDENTIAL_E_REST_BYTES, s0);
    let cred_form = select_all(&CredentialProductFormDescriptor::ALL, s0);
    if let Some(e_rest) = wrap_credential_secret(erest_vec.clone())
        && let Some(bls_a) = wrap_credential_secret(bls_g1.to_vec())
        && let Some(bls_b) = wrap_credential_secret(bls_g2.to_vec())
        && let Some(bn_a) = wrap_credential_secret(bn_g1.to_vec())
        && let Some(bn_b) = wrap_credential_secret(bn_g2.to_vec())
    {
        let c12_cred = C12MpCredentialMaterialView {
            parameter_set_digest: digest.clone(),
            e_rest: e_rest.clone(),
        };
        let bls_cred = BonehBoyenBls12_381CredentialMaterialView {
            parameter_set_digest: digest.clone(),
            point_a_g1: bls_a.clone(),
            point_b_g2: bls_b.clone(),
        };
        let bn_cred = BonehBoyenBn254CredentialMaterialView {
            parameter_set_digest: digest.clone(),
            point_a_g1: bn_a,
            point_b_g2: bn_b,
        };
        let alt_cred = AlternativeDCredentialMaterialView {
            parameter_set_digest: digest.clone(),
            e_rest,
            point_a_g1: bls_a,
            point_b_g2: bls_b,
        };
        let cred_view = map_seven_form_view!(
            cred_form,
            CredentialProductFormDescriptor,
            CredentialView,
            c12_cred,
            bls_cred,
            bn_cred,
            alt_cred
        );
        if let Ok(cred) = CredentialProduct::try_new(CredentialProductConstructorParams {
            form_descriptor: cred_form,
            view: cred_view.clone(),
        }) {
            assert!(cred.expose_for_custody().is_err());
            assert_eq!(
                cred.decode_receipt(CredentialProductReceiptParams {
                    accepted_form: cred_form,
                }),
                Ok(cred_view.clone())
            );
            if let Ok(su_cred) = cred.into_single_use() {
                assert!(su_cred.expose_for_custody().is_err());
                assert_eq!(
                    su_cred.decode_receipt(SingleUseCredentialProductReceiptParams {
                        accepted_form: cred_form,
                    }),
                    Ok(cred_view.clone())
                );
                assert_eq!(
                    su_cred.admit_holder_assisted_grant().is_ok(),
                    cred_form.identity_scope() == IdentityScope::Asset
                );
                if let Err(refused) =
                    su_cred.commit(commit_params(SingleUseCommitMode::DurableStoreCustody))
                {
                    let recovered = refused.into_unconsumed();
                    assert!(
                        recovered
                            .commit(commit_params(SingleUseCommitMode::OutputEmission))
                            .is_ok()
                    );
                }
            }
            let _ =
                SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
                    form_descriptor: cred_form,
                    view: cred_view,
                });
        }
    }

    let coset_vec = read_padded_vec(payload, MIN_C12_MP_COSET_PERTURBATION_R_BYTES, s1);
    let wit_form = select_all(&ReissueWitnessFormDescriptor::ALL, s1);
    if let Some(w_erest) = wrap_witness_secret(erest_vec)
        && let Some(w_coset) = wrap_witness_secret(coset_vec)
        && let Some(w_alpha) = wrap_witness_secret(scalar_vec.clone())
        && let Some(w_r) = wrap_witness_secret(scalar_vec.clone())
        && let Some(w_s) = wrap_witness_secret(scalar_vec)
    {
        let c12_mint = C12MpMintWitnessMaterialView {
            parameter_set_digest: digest.clone(),
            credential_e_rest: w_erest.clone(),
        };
        let c12_transfer = C12MpTransferWitnessMaterialView {
            parameter_set_digest: digest.clone(),
            credential_e_rest: w_erest.clone(),
            coset_perturbation_r: w_coset.clone(),
        };
        let bb_mint = BonehBoyenMintWitnessMaterialView {
            parameter_set_digest: digest.clone(),
            master_scalar_alpha: w_alpha.clone(),
            issuance_scalar_r: w_r.clone(),
        };
        let bb_transfer = BonehBoyenTransferWitnessMaterialView {
            parameter_set_digest: digest.clone(),
            rerandomization_scalar_s: w_s.clone(),
        };
        let alt_mint = AlternativeDMintWitnessMaterialView {
            parameter_set_digest: digest.clone(),
            credential_e_rest: w_erest.clone(),
            master_scalar_alpha: w_alpha,
            issuance_scalar_r: w_r,
        };
        let alt_transfer = AlternativeDTransferWitnessMaterialView {
            parameter_set_digest: digest,
            credential_e_rest: w_erest,
            coset_perturbation_r: w_coset,
            rerandomization_scalar_s: w_s,
        };
        let wit_view = map_witness_form_view!(
            wit_form,
            c12_mint,
            c12_transfer,
            bb_mint,
            bb_transfer,
            alt_mint,
            alt_transfer
        );
        if let Ok(wit_product) =
            ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                form_descriptor: wit_form,
                view: wit_view.clone(),
            })
        {
            assert!(wit_product.expose_for_custody().is_err());
            assert_eq!(
                wit_product.decode_receipt(ReissueWitnessProductReceiptParams {
                    accepted_form: wit_form,
                }),
                Ok(wit_view)
            );
            assert!(
                wit_product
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
    decode: impl Fn(&P) -> Result<V, CredentialFormsError>,
    reencode: impl Fn(V) -> Result<P, CredentialFormsError>,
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
    ($runner:expr; $( $form:expr => $mal:ident, $val:ident => $prod:ident, $ctor:ident, $rcpt:ident );* $(;)?) => {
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
    let pf = select_all(&ParameterSetFormDescriptor::ALL, s0);
    let isf = select_all(&IssuanceSecretFormDescriptor::ALL, s1);
    let cf = select_all(&CredentialProductFormDescriptor::ALL, s0);
    let wf = select_all(&ReissueWitnessFormDescriptor::ALL, s1);

    check_product_strategy_pairs!(
        &mut runner;
        pf => arb_malformed_parameter_set_product, arb_parameter_set_product_for_form =>
            ParameterSetProduct, ParameterSetProductConstructorParams, ParameterSetProductReceiptParams;
        isf => arb_malformed_issuance_secret_product, arb_issuance_secret_product_for_form =>
            IssuanceSecretProduct, IssuanceSecretProductConstructorParams, IssuanceSecretProductReceiptParams;
        cf => arb_malformed_credential_product, arb_credential_product_for_form =>
            CredentialProduct, CredentialProductConstructorParams, CredentialProductReceiptParams;
        cf => arb_malformed_single_use_credential_product, arb_single_use_credential_product_for_form =>
            SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams, SingleUseCredentialProductReceiptParams;
        wf => arb_malformed_reissue_witness_product, arb_reissue_witness_product_for_form =>
            ReissueWitnessProduct, ReissueWitnessProductConstructorParams, ReissueWitnessProductReceiptParams;
    );
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers(data);
    exercise_direct_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
