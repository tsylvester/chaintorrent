//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::capsule_and_key_forms` untrusted intakes (`CR-06@v2`, `CR-07@v2`, `CR-08@v2`, `R01`, `XA-01@v2`).

#![no_main]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, AlternativeDCapsuleMaterialView,
    BonehBoyenBls12_381CapsuleMaterialView, BonehBoyenBn254CapsuleMaterialView,
    C12MpCapsuleMaterialView, CapsuleAndKeyFormsDomain, CapsuleAndKeyFormsEncodingVersion,
    CapsuleAndKeyFormsError, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductConstructorParams, CapsuleProductReceiptParams, CapsuleView,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProduct, EncapsulatedKeyProductConstructorParams,
    EncapsulatedKeyProductReceiptParams, EncapsulatedKeyView, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParams, PieceGroupKeyProductReceiptParams, PieceGroupKeyView,
    SidecarEntryFormDescriptor, SidecarEntryProduct, SidecarEntryProductConstructorParams,
    SidecarEntryProductReceiptParams, SidecarEntryView, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProduct, SingleUseEncapsulatedKeyProductConstructorParams,
    SingleUseEncapsulatedKeyProductReceiptParams, SingleUsePieceGroupKeyProduct,
    SingleUsePieceGroupKeyProductConstructorParams, SingleUsePieceGroupKeyProductReceiptParams,
    WrappedPieceGroupKeyFormDescriptor, WrappedPieceGroupKeyProduct,
    WrappedPieceGroupKeyProductConstructorParams, WrappedPieceGroupKeyProductReceiptParams,
    WrappedPieceGroupKeyView, arb_capsule_product_for_form, arb_encapsulated_key_product_for_form,
    arb_malformed_capsule_product, arb_malformed_encapsulated_key_product,
    arb_malformed_piece_group_key_product, arb_malformed_sidecar_entry_product,
    arb_malformed_single_use_encapsulated_key_product,
    arb_malformed_single_use_piece_group_key_product,
    arb_malformed_wrapped_piece_group_key_product, arb_piece_group_key_product_for_form,
    arb_sidecar_entry_product_for_form, arb_single_use_encapsulated_key_product_for_form,
    arb_single_use_piece_group_key_product_for_form, arb_wrapped_piece_group_key_product_for_form,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndex, GroupIndexConstructorParams};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xCA_u8; 32];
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
                CapsuleAndKeyFormsDomain,
                CapsuleAndKeyFormsEncodingVersion,
                SidecarWrapSuiteIdentifier,
                CapsuleFormDescriptor,
                EncapsulatedKeyFormDescriptor,
                PieceGroupKeyFormDescriptor,
                WrappedPieceGroupKeyFormDescriptor,
                SidecarEntryFormDescriptor,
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
    for &b in data.iter().take(16) {
        for_each_closed_identifier!(check_closed_wire_codes, b);
        if let Ok(suite) = SidecarWrapSuiteIdentifier::try_from_wire_code(b) {
            for cf in CredentialForm::ALL {
                assert_eq!(
                    SidecarEntryFormDescriptor::resolve(cf, suite).is_ok(),
                    suite.admits_credential_form(cf)
                );
            }
            for layout in CounterLayout::ALL {
                let resolved = WrappedPieceGroupKeyFormDescriptor::resolve(suite, layout);
                assert_eq!(resolved.wrap_suite(), suite);
                assert_eq!(resolved.counter_layout(), layout);
            }
        }
        if let Ok(desc) = SidecarEntryFormDescriptor::try_from_wire_code(b) {
            assert_eq!(
                SidecarEntryFormDescriptor::resolve(desc.credential_form(), desc.wrap_suite()),
                Ok(desc)
            );
            assert!(desc.schema().is_ok());
        }
    }

    if let Ok(t) = std::str::from_utf8(data) {
        for_each_closed_identifier!(check_closed_names, t);
    }
}

#[derive(Clone, Copy)]
enum FuzzSecretKind {
    DerivedKey,
    PieceGroupKey,
}

fn wrap_secret(kind: FuzzSecretKind, secret_bytes: Vec<u8>) -> Option<SecretWrapper> {
    let declared_byte_length = secret_bytes.len();
    let form_descriptor = match kind {
        FuzzSecretKind::DerivedKey => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        FuzzSecretKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
    };
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    })
    .ok()
}

fn build_fuzz_capsule_view(
    form: CapsuleFormDescriptor,
    digest: ParameterSetDigest,
    payload: &[u8],
    s0: u8,
    s1: u8,
) -> CapsuleView {
    let bls_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(payload, 0);
    let bls_g2 = read_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(payload, 0);
    let bn_g1 = read_fixed_array::<BN254_EIP196_G1_BYTES>(payload, 0);
    let bn_g2 = read_fixed_array::<BN254_EIP197_G2_BYTES>(payload, 0);
    let c_a_bytes = read_padded_vec(payload, MIN_C12_MP_CAPSULE_C_A_BYTES, s0);
    let c_u_bytes = read_padded_vec(payload, MIN_C12_MP_CAPSULE_C_U_BYTES, s1);

    match form {
        CapsuleFormDescriptor::C12MpCat5Asset => {
            CapsuleView::C12MpCat5Asset(C12MpCapsuleMaterialView {
                parameter_set_digest: digest,
                c_a_bytes,
                c_u_bytes,
            })
        }
        CapsuleFormDescriptor::C12MpCat3Asset => {
            CapsuleView::C12MpCat3Asset(C12MpCapsuleMaterialView {
                parameter_set_digest: digest,
                c_a_bytes,
                c_u_bytes,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset => {
            CapsuleView::BonehBoyenBls12_381Asset(BonehBoyenBls12_381CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: bls_g2,
                point_v_g1: bls_g1,
                point_w_g1: bls_g1,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => {
            CapsuleView::BonehBoyenBls12_381Entitlement(BonehBoyenBls12_381CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: bls_g2,
                point_v_g1: bls_g1,
                point_w_g1: bls_g1,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBn254Asset => {
            CapsuleView::BonehBoyenBn254Asset(BonehBoyenBn254CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: bn_g2,
                point_v_g1: bn_g1,
                point_w_g1: bn_g1,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBn254Entitlement => {
            CapsuleView::BonehBoyenBn254Entitlement(BonehBoyenBn254CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: bn_g2,
                point_v_g1: bn_g1,
                point_w_g1: bn_g1,
            })
        }
        CapsuleFormDescriptor::AlternativeDDualEntitlement => {
            CapsuleView::AlternativeDDualEntitlement(AlternativeDCapsuleMaterialView {
                parameter_set_digest: digest,
                c_a_bytes,
                c_u_bytes,
                point_u_g2: bls_g2,
                point_v_g1: bls_g1,
                point_w_g1: bls_g1,
            })
        }
    }
}

fn exercise_direct_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let payload = data.get(2..).unwrap_or(data);
    let digest_raw = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0);
    let dep_raw = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 8);
    let Ok(digest) = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes: digest_raw },
    }) else {
        return;
    };
    let Ok(deployment_id) = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes: dep_raw },
    }) else {
        return;
    };
    let raw_group_index = u64::from_le_bytes(read_fixed_array::<8>(payload, 0));
    let Ok(group_index) = GroupIndex::try_new(GroupIndexConstructorParams {
        index: raw_group_index,
    }) else {
        return;
    };

    let cap_form = select_all(&CapsuleFormDescriptor::ALL, s0);
    let cap_view = build_fuzz_capsule_view(cap_form, digest.clone(), payload, s0, s1);
    if let Ok(cap_product) = CapsuleProduct::try_new(CapsuleProductConstructorParams {
        form_descriptor: cap_form,
        view: cap_view.clone(),
    }) {
        assert_eq!(
            cap_product.decode_receipt(CapsuleProductReceiptParams {
                accepted_form: cap_form,
            }),
            Ok(cap_view)
        );
    }

    let ek_form = select_all(&EncapsulatedKeyFormDescriptor::ALL, s1);
    let ek_bytes = read_padded_vec(payload, ek_form.key_byte_length(), s0);
    if let Some(key_material) = wrap_secret(FuzzSecretKind::DerivedKey, ek_bytes) {
        let ek_view = EncapsulatedKeyView {
            form_descriptor: ek_form,
            parameter_set_digest: digest.clone(),
            key_material,
        };
        if let Ok(ek_product) =
            EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
                form_descriptor: ek_form,
                view: ek_view.clone(),
            })
        {
            assert!(ek_product.expose_for_custody().is_err());
            assert_eq!(
                ek_product.decode_receipt(EncapsulatedKeyProductReceiptParams {
                    accepted_form: ek_form,
                }),
                Ok(ek_view.clone())
            );
            if let Ok(su_ek) = ek_product.into_single_use() {
                assert!(su_ek.expose_for_custody().is_err());
                assert_eq!(
                    su_ek.decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                        accepted_form: ek_form,
                    }),
                    Ok(ek_view.clone())
                );
                if let Err(refused) =
                    su_ek.commit(commit_params(SingleUseCommitMode::DurableStoreCustody))
                {
                    let recovered = refused.into_unconsumed();
                    assert!(
                        recovered
                            .commit(commit_params(SingleUseCommitMode::OutputEmission))
                            .is_ok()
                    );
                }
            }
            let _ = SingleUseEncapsulatedKeyProduct::try_new(
                SingleUseEncapsulatedKeyProductConstructorParams {
                    form_descriptor: ek_form,
                    view: ek_view,
                },
            );
        }
    }

    let pgk_form = select_all(&PieceGroupKeyFormDescriptor::ALL, s0);
    let pgk_bytes = read_padded_vec(payload, AES_256_PIECE_GROUP_KEY_BYTES, s1);
    if let Some(key_material) = wrap_secret(FuzzSecretKind::PieceGroupKey, pgk_bytes) {
        let pgk_view = PieceGroupKeyView {
            deployment_id: deployment_id.clone(),
            group_index,
            counter_layout: pgk_form.counter_layout(),
            key_material,
        };
        if let Ok(pgk_product) =
            PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
                form_descriptor: pgk_form,
                view: pgk_view.clone(),
            })
        {
            assert!(pgk_product.expose_for_custody().is_err());
            assert_eq!(
                pgk_product.decode_receipt(PieceGroupKeyProductReceiptParams {
                    accepted_form: pgk_form,
                }),
                Ok(pgk_view.clone())
            );
            if let Ok(su_pgk) = pgk_product.into_single_use() {
                assert!(su_pgk.expose_for_custody().is_err());
                assert_eq!(
                    su_pgk.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                        accepted_form: pgk_form,
                    }),
                    Ok(pgk_view.clone())
                );
                if let Err(refused) =
                    su_pgk.commit(commit_params(SingleUseCommitMode::DurableStoreCustody))
                {
                    let recovered = refused.into_unconsumed();
                    assert!(
                        recovered
                            .commit(commit_params(SingleUseCommitMode::OutputEmission))
                            .is_ok()
                    );
                }
            }
            let _ = SingleUsePieceGroupKeyProduct::try_new(
                SingleUsePieceGroupKeyProductConstructorParams {
                    form_descriptor: pgk_form,
                    view: pgk_view,
                },
            );
        }
    }

    let wrapped_form = select_all(&WrappedPieceGroupKeyFormDescriptor::ALL, s1);
    let wrapped_key_bytes = read_fixed_array::<AES_256_PIECE_GROUP_KEY_BYTES>(payload, 0);
    let wrapped_view = WrappedPieceGroupKeyView {
        wrap_suite: wrapped_form.wrap_suite(),
        counter_layout: wrapped_form.counter_layout(),
        deployment_id: deployment_id.clone(),
        parameter_set_digest: digest.clone(),
        group_index,
        wrapped_key_bytes,
    };
    if let Ok(wrapped_product) =
        WrappedPieceGroupKeyProduct::try_new(WrappedPieceGroupKeyProductConstructorParams {
            form_descriptor: wrapped_form,
            view: wrapped_view.clone(),
        })
    {
        assert_eq!(
            wrapped_product.decode_receipt(WrappedPieceGroupKeyProductReceiptParams {
                accepted_form: wrapped_form,
            }),
            Ok(wrapped_view)
        );
    }

    let sidecar_form = select_all(&SidecarEntryFormDescriptor::ALL, s0);
    let sidecar_layout = select_all(&CounterLayout::ALL, s1);
    let sidecar_capsule =
        build_fuzz_capsule_view(sidecar_form.capsule_form(), digest, payload, s0, s1);
    let sidecar_view = SidecarEntryView {
        wrap_suite: sidecar_form.wrap_suite(),
        counter_layout: sidecar_layout,
        deployment_id,
        group_index,
        capsule: sidecar_capsule,
        wrapped_key_bytes,
    };
    if let Ok(sidecar_product) =
        SidecarEntryProduct::try_new(SidecarEntryProductConstructorParams {
            form_descriptor: sidecar_form,
            view: sidecar_view.clone(),
        })
    {
        assert_eq!(
            sidecar_product.decode_receipt(SidecarEntryProductReceiptParams {
                accepted_form: sidecar_form,
            }),
            Ok(sidecar_view.clone())
        );
        assert!(sidecar_view.extract_capsule().is_ok());
        assert!(sidecar_view.extract_wrapped_piece_group_key().is_ok());
    }
}

fn check_strategy_pair<P, V>(
    runner: &mut TestRunner,
    malformed: BoxedStrategy<P>,
    valid: BoxedStrategy<P>,
    decode: impl Fn(&P) -> Result<V, CapsuleAndKeyFormsError>,
    reencode: impl Fn(V) -> Result<P, CapsuleAndKeyFormsError>,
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
    let cf = select_all(&CapsuleFormDescriptor::ALL, s0);
    let ekf = select_all(&EncapsulatedKeyFormDescriptor::ALL, s1);
    let pgkf = select_all(&PieceGroupKeyFormDescriptor::ALL, s0);
    let wkf = select_all(&WrappedPieceGroupKeyFormDescriptor::ALL, s1);
    let sef = select_all(&SidecarEntryFormDescriptor::ALL, s0);

    check_product_strategy_pairs!(
        &mut runner;
        cf => arb_malformed_capsule_product, arb_capsule_product_for_form =>
            CapsuleProduct, CapsuleProductConstructorParams, CapsuleProductReceiptParams;
        ekf => arb_malformed_encapsulated_key_product, arb_encapsulated_key_product_for_form =>
            EncapsulatedKeyProduct, EncapsulatedKeyProductConstructorParams, EncapsulatedKeyProductReceiptParams;
        ekf => arb_malformed_single_use_encapsulated_key_product, arb_single_use_encapsulated_key_product_for_form =>
            SingleUseEncapsulatedKeyProduct, SingleUseEncapsulatedKeyProductConstructorParams, SingleUseEncapsulatedKeyProductReceiptParams;
        pgkf => arb_malformed_piece_group_key_product, arb_piece_group_key_product_for_form =>
            PieceGroupKeyProduct, PieceGroupKeyProductConstructorParams, PieceGroupKeyProductReceiptParams;
        pgkf => arb_malformed_single_use_piece_group_key_product, arb_single_use_piece_group_key_product_for_form =>
            SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams, SingleUsePieceGroupKeyProductReceiptParams;
        wkf => arb_malformed_wrapped_piece_group_key_product, arb_wrapped_piece_group_key_product_for_form =>
            WrappedPieceGroupKeyProduct, WrappedPieceGroupKeyProductConstructorParams, WrappedPieceGroupKeyProductReceiptParams;
        sef => arb_malformed_sidecar_entry_product, arb_sidecar_entry_product_for_form =>
            SidecarEntryProduct, SidecarEntryProductConstructorParams, SidecarEntryProductReceiptParams;
    );
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers(data);
    exercise_direct_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
