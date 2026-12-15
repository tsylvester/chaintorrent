//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::delivery_statements` untrusted intakes (`CD-01@v2`, `CD-02@v2`, `CR-09@v2`, `S32@v2`, `XA-01@v2`).

#![no_main]

use std::sync::Once;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{
    BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope, PAIRING_SCALAR_BYTES,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParams, DeliveryProofConstructorParamsOverrides,
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryProofReceiptParams,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementConstructorParams,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementReceiptParams, DeliveryStatementVersion,
    DeliveryStatementView, DeliveryStatementsConformanceCheck,
    DeliveryStatementsConformanceDepsOverrides, DeliveryStatementsConformanceParamsOverrides,
    DeliveryStatementsConformancePayloadOverrides, DeliveryStatementsDomain,
    DeliveryStatementsEncodingVersion, DeliveryStatementsProductSample,
    DeliveryStatementsRegressionCaseOverrides, RelatedDeliveryStatementProofPairOverrides,
    VerifierForm, arb_delivery_proof_product_for_form, arb_delivery_statement_product_for_form,
    arb_malformed_delivery_proof_product, arb_malformed_delivery_statement_product,
    arb_mismatched_delivery_statement_proof_pair,
    arb_related_delivery_statement_proof_pair_for_form, build_delivery_proof_constructor_params,
    build_delivery_proof_product, build_delivery_statement_constructor_params,
    build_delivery_statements_conformance_deps, build_delivery_statements_conformance_params,
    build_delivery_statements_conformance_payload, build_delivery_statements_regression_case,
    build_related_delivery_statement_proof_pair, run_delivery_statements_conformance,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps =
            build_delivery_statements_conformance_deps(DeliveryStatementsConformanceDepsOverrides);
        let params = build_delivery_statements_conformance_params(
            DeliveryStatementsConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            },
        );
        let payload = build_delivery_statements_conformance_payload(
            DeliveryStatementsConformancePayloadOverrides {
                regression_cases: Some(vec![
                    build_delivery_statements_regression_case(
                        DeliveryStatementsRegressionCaseOverrides::default(),
                    ),
                    build_delivery_statements_regression_case(
                        DeliveryStatementsRegressionCaseOverrides {
                            check: Some(
                                DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip,
                            ),
                            sample: Some(DeliveryStatementsProductSample::DeliveryProof(
                                build_delivery_proof_product(
                                    DeliveryProofConstructorParamsOverrides::default(),
                                ),
                            )),
                        },
                    ),
                    build_delivery_statements_regression_case(
                        DeliveryStatementsRegressionCaseOverrides {
                            check: Some(
                                DeliveryStatementsConformanceCheck::RelatedStatementProofPairValid,
                            ),
                            sample: Some(DeliveryStatementsProductSample::StatementProofPair(
                                build_related_delivery_statement_proof_pair(
                                    RelatedDeliveryStatementProofPairOverrides::default(),
                                ),
                            )),
                        },
                    ),
                ]),
            },
        );
        assert!(run_delivery_statements_conformance(&deps, params, payload).is_ok());
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xD5_u8; 32];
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

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

fn read_u16_be(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(read_fixed_array::<2>(data, offset))
}

fn read_u64_be(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(read_fixed_array::<8>(data, offset))
}

fn overwrite_arr<const N: usize>(target: &mut [u8; N], payload: &[u8], offset: usize) {
    if let Some(slice) = payload.get(offset..) {
        let copy_len = slice.len().min(N);
        target[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
}

macro_rules! check_closed_u8_identifiers {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
                assert_eq!($ty::try_from($b), Ok(v));
                assert_eq!($ty::try_from_name(v.name()), Ok(v));
            }
        )*
    };
}

macro_rules! check_closed_u16_identifiers {
    ($w:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($w) {
                assert_eq!(v.wire_code(), $w);
                assert_eq!($ty::try_from($w), Ok(v));
                assert_eq!($ty::try_from_name(v.name()), Ok(v));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
                assert_eq!($ty::try_from($t), Ok(v));
            }
        )*
    };
}

fn exercise_boundary_identifiers_and_descriptors(data: &[u8]) {
    for (idx, &b) in data.iter().take(16).enumerate() {
        check_closed_u8_identifiers!(
            b,
            [
                DeliveryStatementsDomain,
                DeliveryStatementsEncodingVersion,
                VerifierForm,
                DeliveryStatementFormDescriptor,
                DeliveryProofFormDescriptor,
            ]
        );
        if let Ok(stmt_form) = DeliveryStatementFormDescriptor::try_from_wire_code(b) {
            assert!(stmt_form.schema().is_ok());
            assert_eq!(
                stmt_form.expected_proof_form().verifier_form(),
                stmt_form.verifier_form()
            );
        }
        if let Ok(proof_form) = DeliveryProofFormDescriptor::try_from_wire_code(b) {
            assert!(proof_form.schema().is_ok());
        }
        let w = read_u16_be(data, idx);
        check_closed_u16_identifiers!(w, [DeliveryStatementVersion, DeliveryPurpose]);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                DeliveryStatementsDomain,
                DeliveryStatementsEncodingVersion,
                VerifierForm,
                DeliveryStatementVersion,
                DeliveryPurpose,
                DeliveryStatementFormDescriptor,
                DeliveryProofFormDescriptor,
            ]
        );
    }

    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let vf = select_all(&VerifierForm::ALL, s0);
    let cf = select_all(&CredentialForm::ALL, s1);
    let purpose = select_all(&DeliveryPurpose::ALL, s2);

    match DeliveryStatementFormDescriptor::resolve(vf, cf, purpose) {
        Ok(resolved_stmt) => {
            assert_eq!(resolved_stmt.verifier_form(), vf);
            assert_eq!(resolved_stmt.credential_form(), cf);
            assert!(resolved_stmt.admits_purpose(purpose));
            if purpose == DeliveryPurpose::Grant {
                assert_eq!(resolved_stmt.identity_scope(), IdentityScope::Asset);
            }
        }
        Err(_) => {
            assert!(
                !vf.admits_credential_form(cf)
                    || (purpose == DeliveryPurpose::Grant && !cf.admits_holder_assisted_grant())
            );
        }
    }

    match DeliveryProofFormDescriptor::resolve(vf, purpose) {
        Ok(resolved_proof) => {
            assert_eq!(resolved_proof.verifier_form(), vf);
            assert!(resolved_proof.admits_purpose(purpose));
        }
        Err(_) => {
            assert!(purpose == DeliveryPurpose::Grant && vf.is_conjunctive_hybrid());
        }
    }
}

fn mutate_statement_view(view: &mut DeliveryStatementView, payload: &[u8], s2: u8) {
    let purpose = select_all(&DeliveryPurpose::ALL, s2);
    match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(m)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(m)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(m)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(m) => {
            m.common.purpose = purpose;
            m.common.chain_id = read_u64_be(payload, 0);
            m.common.expiry_unix_seconds = read_u64_be(payload, 8);
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(m) => {
            m.common.purpose = purpose;
            m.common.chain_id = read_u64_be(payload, 0);
            m.common.expiry_unix_seconds = read_u64_be(payload, 8);
            overwrite_arr(&mut m.previous_envelope_digest, payload, 16);
        }
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(m)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(m)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(m)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(m) => {
            m.common.purpose = purpose;
            m.common.chain_id = read_u64_be(payload, 0);
            m.common.expiry_unix_seconds = read_u64_be(payload, 8);
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(m)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(m) => {
            m.common.purpose = purpose;
            m.common.chain_id = read_u64_be(payload, 0);
            m.common.expiry_unix_seconds = read_u64_be(payload, 8);
            overwrite_arr(&mut m.shared_t3_context_digest, payload, 16);
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(m)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(m) => {
            m.common.purpose = purpose;
            m.common.chain_id = read_u64_be(payload, 0);
            m.common.expiry_unix_seconds = read_u64_be(payload, 8);
            overwrite_arr(&mut m.shared_t3_context_digest, payload, 16);
            overwrite_arr(&mut m.previous_envelope_digest, payload, 80);
        }
    }
}

fn mutate_proof_view(view: &mut DeliveryProofView, payload: &[u8], s2: u8) {
    let purpose = select_all(&DeliveryPurpose::ALL, s2);
    match view {
        DeliveryProofView::SchnorrG2DirectMint(m) => {
            m.purpose = purpose;
            overwrite_arr::<PAIRING_SCALAR_BYTES>(&mut m.schnorr_scalars[0], payload, 0);
        }
        DeliveryProofView::SchnorrG2DirectTransfer(m) => {
            m.purpose = purpose;
            overwrite_arr::<PAIRING_SCALAR_BYTES>(&mut m.schnorr_scalars[0], payload, 0);
        }
        DeliveryProofView::SchnorrBn254G2FirstMessageMint(m) => {
            m.purpose = purpose;
            overwrite_arr::<PAIRING_SCALAR_BYTES>(&mut m.schnorr_scalars[0], payload, 0);
            overwrite_arr::<BN254_EIP197_G2_BYTES>(&mut m.g2_first_messages[0], payload, 32);
        }
        DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(m) => {
            m.purpose = purpose;
            overwrite_arr::<PAIRING_SCALAR_BYTES>(&mut m.schnorr_scalars[0], payload, 0);
            overwrite_arr::<BN254_EIP197_G2_BYTES>(&mut m.g2_first_messages[0], payload, 32);
        }
        DeliveryProofView::Lnp22VeCat5RegimeB(m)
        | DeliveryProofView::Lnp22VeCat5RegimeA(m)
        | DeliveryProofView::Lnp22VeCat3RegimeB(m)
        | DeliveryProofView::Lnp22VeCat3RegimeA(m) => {
            m.purpose = purpose;
            overwrite_arr::<BYTES64_IDENTIFIER_BYTES>(
                &mut m.round_challenge_digests[0],
                payload,
                0,
            );
            let copy_len = payload
                .len()
                .min(m.abdlop_commitment_and_opening_bytes.len());
            m.abdlop_commitment_and_opening_bytes[..copy_len].copy_from_slice(&payload[..copy_len]);
        }
        DeliveryProofView::AlternativeDConjunctiveRegimeBMint(m)
        | DeliveryProofView::AlternativeDConjunctiveRegimeAMint(m) => {
            m.purpose = purpose;
            overwrite_arr::<BYTES64_IDENTIFIER_BYTES>(&mut m.shared_t3_context_digest, payload, 0);
            overwrite_arr::<PAIRING_SCALAR_BYTES>(&mut m.schnorr_scalars[0], payload, 64);
            overwrite_arr::<BYTES64_IDENTIFIER_BYTES>(
                &mut m.round_challenge_digests[0],
                payload,
                96,
            );
        }
        DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(m)
        | DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(m) => {
            m.purpose = purpose;
            overwrite_arr::<BYTES64_IDENTIFIER_BYTES>(&mut m.shared_t3_context_digest, payload, 0);
            overwrite_arr::<PAIRING_SCALAR_BYTES>(&mut m.schnorr_scalars[0], payload, 64);
            overwrite_arr::<BYTES64_IDENTIFIER_BYTES>(
                &mut m.round_challenge_digests[0],
                payload,
                96,
            );
        }
    }
}

fn exercise_direct_mutated_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let payload = data.get(3..).unwrap_or(data);
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let digest_params = build_product_keyed_digest_params(
        &secret,
        b"fuzz-delivery-statements-key",
        payload,
        ProductKeyedDigestParamsOverrides,
    );

    let stmt_form = select_all(&DeliveryStatementFormDescriptor::ALL, s0);
    let other_stmt_form = select_all(
        &DeliveryStatementFormDescriptor::ALL,
        s0.checked_add(1).unwrap_or(0),
    );
    let mut stmt_params =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(stmt_form),
            view: None,
        });
    mutate_statement_view(&mut stmt_params.view, payload, s2);
    let expected_stmt_view = stmt_params.view.clone();
    let built_stmt_opt = DeliveryStatementProduct::try_new(stmt_params).ok();
    if let Some(ref stmt_prod) = built_stmt_opt {
        assert_eq!(stmt_prod.form_descriptor(), stmt_form);
        assert_eq!(
            stmt_prod.decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: stmt_form,
            }),
            Ok(expected_stmt_view)
        );
        if other_stmt_form != stmt_form {
            assert!(
                stmt_prod
                    .decode_receipt(DeliveryStatementReceiptParams {
                        accepted_form: other_stmt_form,
                    })
                    .is_err()
            );
        }
        let _ = stmt_prod.keyed_digest(digest_params);
    }

    let proof_form = select_all(&DeliveryProofFormDescriptor::ALL, s1);
    let other_proof_form = select_all(
        &DeliveryProofFormDescriptor::ALL,
        s1.checked_add(1).unwrap_or(0),
    );
    let mut proof_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(proof_form),
            view: None,
        });
    mutate_proof_view(&mut proof_params.view, payload, s2);
    let expected_proof_view = proof_params.view.clone();
    if let Ok(proof_prod) = DeliveryProofProduct::try_new(proof_params) {
        assert_eq!(proof_prod.form_descriptor(), proof_form);
        assert_eq!(
            proof_prod.decode_receipt(DeliveryProofReceiptParams {
                accepted_form: proof_form,
                expected_statement: None,
            }),
            Ok(expected_proof_view)
        );
        if other_proof_form != proof_form {
            assert!(
                proof_prod
                    .decode_receipt(DeliveryProofReceiptParams {
                        accepted_form: other_proof_form,
                        expected_statement: None,
                    })
                    .is_err()
            );
        }
        if let Some(ref stmt_prod) = built_stmt_opt {
            let _ = proof_prod.decode_receipt(DeliveryProofReceiptParams {
                accepted_form: proof_form,
                expected_statement: Some(stmt_prod),
            });
        }
        let _ = proof_prod.keyed_digest(digest_params);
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
    let stmt_form = select_all(&DeliveryStatementFormDescriptor::ALL, s0);
    let proof_form = select_all(&DeliveryProofFormDescriptor::ALL, s1);

    if let Ok(tree) = arb_malformed_delivery_statement_product(stmt_form).new_tree(&mut runner) {
        let bad_stmt = tree.current();
        assert!(
            bad_stmt
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: stmt_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_delivery_statement_product_for_form(stmt_form).new_tree(&mut runner) {
        let valid_stmt = tree.current();
        let decoded = valid_stmt.decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: stmt_form,
        });
        assert!(decoded.is_ok());
        if let Ok(view) = decoded {
            assert_eq!(
                DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
                    form_descriptor: stmt_form,
                    view,
                }),
                Ok(valid_stmt)
            );
        }
    }

    if let Ok(tree) = arb_malformed_delivery_proof_product(proof_form).new_tree(&mut runner) {
        let bad_proof = tree.current();
        assert!(
            bad_proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: proof_form,
                    expected_statement: None,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_delivery_proof_product_for_form(proof_form).new_tree(&mut runner) {
        let valid_proof = tree.current();
        let decoded = valid_proof.decode_receipt(DeliveryProofReceiptParams {
            accepted_form: proof_form,
            expected_statement: None,
        });
        assert!(decoded.is_ok());
        if let Ok(view) = decoded {
            assert_eq!(
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor: proof_form,
                    view,
                }),
                Ok(valid_proof)
            );
        }
    }

    let bad_pair_strategy = arb_mismatched_delivery_statement_proof_pair(stmt_form);
    if let Ok(tree) = bad_pair_strategy.new_tree(&mut runner) {
        let bad_pair = tree.current();
        assert!(
            bad_pair
                .proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: bad_pair.proof.form_descriptor(),
                    expected_statement: Some(&bad_pair.statement),
                })
                .is_err()
        );
    }
    let valid_pair_strategy = arb_related_delivery_statement_proof_pair_for_form(stmt_form);
    if let Ok(tree) = valid_pair_strategy.new_tree(&mut runner) {
        let valid_pair = tree.current();
        assert!(
            valid_pair
                .proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: valid_pair.proof.form_descriptor(),
                    expected_statement: Some(&valid_pair.statement),
                })
                .is_ok()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers_and_descriptors(data);
    exercise_direct_mutated_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
