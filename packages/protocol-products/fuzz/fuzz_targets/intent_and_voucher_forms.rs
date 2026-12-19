//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::intent_and_voucher_forms` untrusted intakes (`BS32@v3`, `LC-13@v2`, `PC-03@v2`, `X33@v2`, `XA-01@v3`).

#![no_main]

use std::sync::Once;

use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherView, Caip2ChainId, Caip2ChainIdConstructorParams,
    Caip2ChainIdNarrowing, Caip2ChainNamespace, ChainPqCaip2ChainId,
    ChainPqCaip2ChainIdConstructorParams, ClaimProofClassIdentifier, ClaimVoucherConstructorParams,
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, ClaimVoucherProductOverrides,
    ClaimVoucherReceiptParams, ClaimVoucherView, EIP712_HASH_BYTES, Eip155Caip2ChainId,
    Eip155Caip2ChainIdConstructorParams, EvmSignedIntentView, IntentActionKind,
    IntentAndVoucherDomain, IntentAndVoucherEncodingVersion, IntentAndVoucherFormsError,
    IntentAndVoucherFormsRegressionCaseOverrides, IntentNonce, IntentNonceConstructorParams,
    IntentVoucherConformanceDepsOverrides, IntentVoucherConformanceParamsOverrides,
    IntentVoucherConformancePayloadOverrides, PqClaimVoucherView, PqSignedIntentView,
    SignedIntentConstructorParams, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentProductOverrides, SignedIntentReceiptParams, SignedIntentView, VoucherNonce,
    VoucherNonceConstructorParams, arb_caip2_chain_id, arb_chain_pq_caip2_chain_id,
    arb_claim_voucher_product_for_form, arb_eip155_caip2_chain_id,
    arb_malformed_claim_voucher_product, arb_malformed_signed_intent_product,
    arb_signed_intent_product_for_form, build_claim_voucher_product_from_custody,
    build_intent_and_voucher_forms_regression_case, build_intent_voucher_conformance_deps,
    build_intent_voucher_conformance_params, build_intent_voucher_conformance_payload,
    build_signed_intent_product_from_custody, run_intent_and_voucher_form_conformance,
    signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps = build_intent_voucher_conformance_deps(IntentVoucherConformanceDepsOverrides);
        let params =
            build_intent_voucher_conformance_params(IntentVoucherConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            });
        let payload = build_intent_voucher_conformance_payload(
            IntentVoucherConformancePayloadOverrides::default(),
        );
        assert!(run_intent_and_voucher_form_conformance(&deps, params, payload).is_ok());
        let fuzz_fixture = build_intent_and_voucher_forms_regression_case(
            IntentAndVoucherFormsRegressionCaseOverrides::default(),
        );
        if let Ok(text) = std::str::from_utf8(&fuzz_fixture.raw_input) {
            assert!(Caip2ChainId::try_from_caip2_text(text).is_err());
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x9A_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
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

fn read_u64_be(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(read_fixed_array::<8>(data, offset))
}

fn read_padded_vec(data: &[u8], len: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![fill; len];
    let copy_len = data.len().min(len);
    out[..copy_len].copy_from_slice(&data[..copy_len]);
    out
}

macro_rules! check_closed_u8_wire_codes {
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

fn exercise_identifiers_caip2_and_nonces(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_u8_wire_codes!(
            b,
            [
                IntentAndVoucherDomain,
                IntentAndVoucherEncodingVersion,
                Caip2ChainNamespace,
                IntentActionKind,
                ClaimProofClassIdentifier,
                SignedIntentFormDescriptor,
                ClaimVoucherFormDescriptor,
            ]
        );
    }

    if let Ok(t) = std::str::from_utf8(data) {
        check_closed_names!(
            t,
            [
                IntentAndVoucherDomain,
                IntentAndVoucherEncodingVersion,
                Caip2ChainNamespace,
                IntentActionKind,
                ClaimProofClassIdentifier,
                SignedIntentFormDescriptor,
                ClaimVoucherFormDescriptor,
            ]
        );
        if let Ok(parsed) = Caip2ChainId::try_from_caip2_text(t) {
            assert_eq!(parsed.as_caip2_text(), t);
            assert!(parsed.chain_id() >= 1);
            assert_eq!(parsed.nonzero_chain_id().get(), parsed.chain_id());
            assert_eq!(
                Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: parsed.namespace(),
                    chain_id: parsed.chain_id(),
                }),
                Ok(parsed.clone())
            );
            let narrowed = parsed.clone().into_narrowing();
            assert_eq!(narrowed.namespace(), parsed.namespace());
            assert_eq!(narrowed.as_caip2_chain_id(), &parsed);
            assert_eq!(narrowed.into_caip2_chain_id(), parsed);
        }
        for form in SignedIntentFormDescriptor::ALL {
            if let Ok(admitted) = form.admit_caip2_chain_id(t) {
                assert_eq!(admitted.namespace(), form.caip2_namespace());
            }
        }
    }

    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let raw_num = read_u64_be(data, 2);
    let namespace = select_from_slice(&Caip2ChainNamespace::ALL, s0, Caip2ChainNamespace::Eip155);
    if let Ok(caip2) = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace,
        chain_id: raw_num,
    }) {
        assert_eq!(
            Caip2ChainId::try_from_caip2_text(caip2.as_caip2_text()),
            Ok(caip2.clone())
        );
        let narrowed = caip2.clone().into_narrowing();
        assert_eq!(narrowed.namespace(), namespace);
        assert_eq!(narrowed.as_caip2_chain_id(), &caip2);
        assert_eq!(narrowed.into_caip2_chain_id(), caip2);
    }
    if let Ok(eip155) =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: raw_num })
    {
        assert_eq!(eip155.namespace(), Caip2ChainNamespace::Eip155);
        assert_eq!(eip155.nonzero_chain_id().get(), raw_num);
        assert_eq!(
            Caip2ChainId::try_from_caip2_text(eip155.as_caip2_text()),
            Ok(eip155.clone().into_caip2_chain_id())
        );
        assert_eq!(
            eip155.clone().into_caip2_chain_id().into_narrowing(),
            Caip2ChainIdNarrowing::Eip155(eip155)
        );
    } else {
        assert_eq!(raw_num, 0);
    }
    if let Ok(pq) =
        ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams { chain_id: raw_num })
    {
        assert_eq!(pq.namespace(), Caip2ChainNamespace::ChainPq);
        assert_eq!(pq.nonzero_chain_id().get(), raw_num);
        assert_eq!(
            Caip2ChainId::try_from_caip2_text(pq.as_caip2_text()),
            Ok(pq.clone().into_caip2_chain_id())
        );
        assert_eq!(
            pq.clone().into_caip2_chain_id().into_narrowing(),
            Caip2ChainIdNarrowing::ChainPq(pq)
        );
    } else {
        assert_eq!(raw_num, 0);
    }

    let replay_mode = select_from_slice(
        &ReplayKeyingModeIdentifier::ALL,
        s1,
        ReplayKeyingModeIdentifier::IntentCounter,
    );
    if let Ok(intent_nonce) = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode,
        counter: raw_num,
    }) {
        assert_eq!(
            intent_nonce.replay_mode(),
            ReplayKeyingModeIdentifier::IntentCounter
        );
        let _ = intent_nonce.checked_next();
    }
    if let Ok(voucher_nonce) = VoucherNonce::try_new(VoucherNonceConstructorParams {
        replay_mode,
        nonce: raw_num,
    }) {
        assert_eq!(
            voucher_nonce.replay_mode(),
            ReplayKeyingModeIdentifier::VoucherIdentifier
        );
        assert!(voucher_nonce.nonce() >= 1);
    }
}

fn exercise_raw_custody_and_direct_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let payload = data.get(3..).unwrap_or(data);
    let intent_form = select_from_slice(
        &SignedIntentFormDescriptor::ALL,
        s0,
        SignedIntentFormDescriptor::EvmEip712,
    );
    let voucher_form = select_from_slice(
        &ClaimVoucherFormDescriptor::ALL,
        s1,
        ClaimVoucherFormDescriptor::BaseDualSigned,
    );

    if (MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH).contains(&payload.len()) {
        if let Ok(custody) = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: payload.len(),
            },
            material: SingleUseMaterial::Public(payload.to_vec()),
        }) {
            let raw_intent =
                build_signed_intent_product_from_custody(SignedIntentProductOverrides {
                    form_descriptor: Some(intent_form),
                    custody: Some(custody),
                });
            if let Ok(view) = raw_intent.decode_receipt(SignedIntentReceiptParams {
                accepted_form: intent_form,
            }) {
                assert!(view.caip2_chain_id().is_ok());
                assert!(view.encode_unsigned_frame().is_ok());
                assert_eq!(
                    SignedIntentProduct::try_new(SignedIntentConstructorParams {
                        form_descriptor: intent_form,
                        view,
                    }),
                    Ok(raw_intent)
                );
            }
        }
        if let Ok(custody) = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: payload.len(),
            },
            material: SingleUseMaterial::Public(payload.to_vec()),
        }) {
            let raw_voucher =
                build_claim_voucher_product_from_custody(ClaimVoucherProductOverrides {
                    form_descriptor: Some(voucher_form),
                    custody: Some(custody),
                });
            if let Ok(view) = raw_voucher.decode_receipt(ClaimVoucherReceiptParams {
                accepted_form: voucher_form,
            }) {
                assert!(view.encode_unsigned_voucher_preimage().is_ok());
                assert_eq!(
                    ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                        form_descriptor: voucher_form,
                        view,
                    }),
                    Ok(raw_voucher)
                );
            }
        }
    }

    let action_kind = select_from_slice(&IntentActionKind::ALL, s2, IntentActionKind::Lock);
    let scheme = select_from_slice(&SignatureSchemeId::ALL, s0, SignatureSchemeId::Ed25519);
    let sig_bounds = signature_byte_bounds_for_scheme(scheme);
    let Ok(intent_nonce) = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: read_u64_be(payload, 0),
    }) else {
        return;
    };

    let intent_view = match intent_form {
        SignedIntentFormDescriptor::EvmEip712 => SignedIntentView::EvmEip712(EvmSignedIntentView {
            chain_id: read_u64_be(payload, 8),
            target_contract: read_fixed_array::<EVM_PRINCIPAL_ID_BYTES>(payload, 16),
            acting_identity: read_fixed_array::<EVM_PRINCIPAL_ID_BYTES>(payload, 36),
            action_kind,
            intent_nonce,
            expires_at_unix_seconds: read_u64_be(payload, 56),
            eip712_domain_separator: read_fixed_array::<EIP712_HASH_BYTES>(payload, 64),
            eip712_struct_hash: read_fixed_array::<EIP712_HASH_BYTES>(payload, 96),
            call_payload: payload.to_vec(),
            signer_scheme: scheme,
            signer_key_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0),
            signature_bytes: read_padded_vec(payload, sig_bounds.min_bytes, s1),
        }),
        SignedIntentFormDescriptor::PqNativeMlDsa87 => {
            SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
                chain_id: read_u64_be(payload, 8),
                target_contract: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0),
                acting_identity: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 16),
                action_kind,
                intent_nonce,
                expires_at_unix_seconds: read_u64_be(payload, 32),
                unsigned_intent_digest: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 40),
                call_payload: payload.to_vec(),
                signer_scheme: scheme,
                signer_key_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 8),
                signature_bytes: read_padded_vec(payload, ML_DSA_87_SIGNATURE_BYTES, s1),
            })
        }
    };
    if let Ok(intent_product) = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: intent_form,
        view: intent_view.clone(),
    }) {
        assert_eq!(
            intent_product.decode_receipt(SignedIntentReceiptParams {
                accepted_form: intent_form,
            }),
            Ok(intent_view)
        );
        if let Err(refused) = intent_product.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        }) {
            let recovered = refused.into_unconsumed();
            assert!(
                recovered
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    })
                    .is_ok()
            );
        }
    }

    let Ok(voucher_nonce) = VoucherNonce::try_new(VoucherNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        nonce: read_u64_be(payload, 0),
    }) else {
        return;
    };
    let Ok(claim_set_root) = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: read_fixed_array::<MERKLE_ROOT_BYTE_LENGTH>(payload, 0),
    }) else {
        return;
    };
    let proof_class = select_from_slice(
        &ClaimProofClassIdentifier::ALL,
        s2,
        ClaimProofClassIdentifier::Provenance,
    );
    let voucher_view = match voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            ClaimVoucherView::BaseDualSigned(BaseDualSignedClaimVoucherView {
                chain_id: read_u64_be(payload, 8),
                registry_contract: read_fixed_array::<EVM_PRINCIPAL_ID_BYTES>(payload, 16),
                voucher_nonce,
                verifier_key_id: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0),
                claimant_identity: read_fixed_array::<EVM_PRINCIPAL_ID_BYTES>(payload, 36),
                claimant_pq_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 8),
                claimant_param_set_digest: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(
                    payload, 16,
                ),
                proof_class,
                claim_set_root,
                issued_at_unix_seconds: read_u64_be(payload, 40),
                expires_at_unix_seconds: read_u64_be(payload, 48),
                pq_verifier_scheme: SignatureSchemeId::MlDsa87,
                pq_verifier_key_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(
                    payload, 24,
                ),
                mldsa87_signature: read_padded_vec(payload, ML_DSA_87_SIGNATURE_BYTES, s0),
                classical_verifier_key_id: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(
                    payload, 32,
                ),
                classical_verifier_scheme: scheme,
                classical_verifier_key_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(
                    payload, 40,
                ),
                classical_signature: read_padded_vec(payload, sig_bounds.min_bytes, s2),
            })
        }
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
            ClaimVoucherView::PqPureMlDsa87(PqClaimVoucherView {
                chain_id: read_u64_be(payload, 8),
                registry_contract: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0),
                voucher_nonce,
                verifier_key_id: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 8),
                claimant_identity: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 16),
                claimant_pq_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 24),
                claimant_param_set_digest: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(
                    payload, 32,
                ),
                proof_class,
                claim_set_root,
                issued_at_unix_seconds: read_u64_be(payload, 40),
                expires_at_unix_seconds: read_u64_be(payload, 48),
                pq_verifier_scheme: scheme,
                pq_verifier_key_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(
                    payload, 40,
                ),
                mldsa87_signature: read_padded_vec(payload, ML_DSA_87_SIGNATURE_BYTES, s0),
            })
        }
    };
    if let Ok(voucher_product) = ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
        form_descriptor: voucher_form,
        view: voucher_view.clone(),
    }) {
        assert_eq!(
            voucher_product.decode_receipt(ClaimVoucherReceiptParams {
                accepted_form: voucher_form,
            }),
            Ok(voucher_view)
        );
        assert!(
            voucher_product
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .is_ok()
        );
    }
}

fn check_strategy_pair<P, V>(
    runner: &mut TestRunner,
    malformed: BoxedStrategy<P>,
    valid: BoxedStrategy<P>,
    decode: impl Fn(&P) -> Result<V, IntentAndVoucherFormsError>,
    reencode: impl Fn(V) -> Result<P, IntentAndVoucherFormsError>,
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
    let intent_form = select_from_slice(
        &SignedIntentFormDescriptor::ALL,
        s0,
        SignedIntentFormDescriptor::EvmEip712,
    );
    let voucher_form = select_from_slice(
        &ClaimVoucherFormDescriptor::ALL,
        s1,
        ClaimVoucherFormDescriptor::BaseDualSigned,
    );

    if let Ok(tree) = arb_caip2_chain_id().new_tree(&mut runner) {
        let sample = tree.current();
        assert_eq!(
            Caip2ChainId::try_from_caip2_text(sample.as_caip2_text()),
            Ok(sample.clone())
        );
        assert_eq!(
            sample.clone().into_narrowing().into_caip2_chain_id(),
            sample
        );
    }
    if let Ok(tree) = arb_eip155_caip2_chain_id().new_tree(&mut runner) {
        let sample = tree.current();
        assert_eq!(sample.namespace(), Caip2ChainNamespace::Eip155);
        assert_eq!(
            sample.clone().into_caip2_chain_id().into_narrowing(),
            Caip2ChainIdNarrowing::Eip155(sample)
        );
    }
    if let Ok(tree) = arb_chain_pq_caip2_chain_id().new_tree(&mut runner) {
        let sample = tree.current();
        assert_eq!(sample.namespace(), Caip2ChainNamespace::ChainPq);
        assert_eq!(
            sample.clone().into_caip2_chain_id().into_narrowing(),
            Caip2ChainIdNarrowing::ChainPq(sample)
        );
    }

    check_strategy_pair(
        &mut runner,
        arb_malformed_signed_intent_product(intent_form),
        arb_signed_intent_product_for_form(intent_form),
        |product| {
            product.decode_receipt(SignedIntentReceiptParams {
                accepted_form: intent_form,
            })
        },
        |view| {
            SignedIntentProduct::try_new(SignedIntentConstructorParams {
                form_descriptor: intent_form,
                view,
            })
        },
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_claim_voucher_product(voucher_form),
        arb_claim_voucher_product_for_form(voucher_form),
        |product| {
            product.decode_receipt(ClaimVoucherReceiptParams {
                accepted_form: voucher_form,
            })
        },
        |view| {
            ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                form_descriptor: voucher_form,
                view,
            })
        },
    );
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let seed = derive_seed_32(data);
    exercise_identifiers_caip2_and_nonces(data);
    exercise_raw_custody_and_direct_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
