//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::deployment_identity` untrusted intakes (`IC-05@v2`, `IC-09@v2`, `FF-04`, `LC-04`, `LC-10@v2`, `LI-01@v2`, `XA-01@v2`).

#![no_main]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, CompatibilitySuiteId,
    CompatibilitySuiteIdConstructorParams, CompatibilitySuiteIdFormDescriptor,
    CompatibilitySuiteIdReceiptParams, CompatibilitySuiteIdView, ContentTermsFormDescriptor,
    ContentTermsPolicyIdentifier, ContentTermsProduct, ContentTermsProductConstructorParams,
    ContentTermsProductReceiptParams, ContentTermsView, DeploymentId,
    DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    DeploymentIdView, DeploymentIdentityDomain, DeploymentIdentityEncodingVersion,
    DeploymentIdentityError, DigestBytes64PaymentAssetView, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParams, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexReceiptParams,
    IntervalIndexView, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
    PaymentAssetId, PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor,
    PaymentAssetIdReceiptParams, PaymentAssetIdView, PaymentAssetKindIdentifier, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView,
    SettlementTierIdentifier, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
    arb_compatibility_suite_id, arb_content_terms_product_for_form, arb_deployment_id,
    arb_entitlement_id_for_form, arb_interval_index_for_form, arb_malformed_compatibility_suite_id,
    arb_malformed_content_terms_product, arb_malformed_deployment_id, arb_malformed_entitlement_id,
    arb_malformed_interval_index, arb_malformed_parameter_set_digest,
    arb_malformed_payment_asset_id, arb_malformed_principal_id,
    arb_malformed_single_use_deployment_id, arb_parameter_set_digest,
    arb_payment_asset_id_for_form, arb_principal_id_for_form, arb_single_use_deployment_id,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xD1_u8; 32];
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
        check_closed_wire_codes!(
            b,
            [
                DeploymentIdentityDomain,
                DeploymentIdentityEncodingVersion,
                SettlementTierIdentifier,
                PaymentAssetKindIdentifier,
                ContentTermsPolicyIdentifier,
                DeploymentIdFormDescriptor,
                CompatibilitySuiteIdFormDescriptor,
                ParameterSetDigestFormDescriptor,
                PrincipalIdFormDescriptor,
                EntitlementIdFormDescriptor,
                IntervalIndexFormDescriptor,
                PaymentAssetIdFormDescriptor,
                ContentTermsFormDescriptor,
            ]
        );
        if let Ok(v) = SettlementTierIdentifier::try_from_wire_code(b) {
            assert!(v.satisfies_minimum(SettlementTierIdentifier::Included));
            let _ = v.validate_for_deployment_pricing(b.checked_rem(2) == Some(1));
        }
    }

    if let Ok(t) = std::str::from_utf8(data) {
        check_closed_names!(
            t,
            [
                DeploymentIdentityDomain,
                DeploymentIdentityEncodingVersion,
                SettlementTierIdentifier,
                PaymentAssetKindIdentifier,
                ContentTermsPolicyIdentifier,
                DeploymentIdFormDescriptor,
                CompatibilitySuiteIdFormDescriptor,
                ParameterSetDigestFormDescriptor,
                PrincipalIdFormDescriptor,
                EntitlementIdFormDescriptor,
                IntervalIndexFormDescriptor,
                PaymentAssetIdFormDescriptor,
                ContentTermsFormDescriptor,
            ]
        );
    }
}

fn exercise_direct_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let payload = data.get(2..).unwrap_or(data);
    let bytes64 = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0);
    let bytes32 = read_fixed_array::<EVM_UINT256_ENTITLEMENT_ID_BYTES>(payload, 0);
    let bytes20 = read_fixed_array::<EVM_PRINCIPAL_ID_BYTES>(payload, 0);

    if let Ok(dep) = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes: bytes64 },
    }) {
        assert_eq!(
            dep.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }),
            Ok(DeploymentIdView { bytes: bytes64 })
        );
    }

    if let Ok(single_use) = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes: bytes64 },
    }) {
        let borrowed_view = single_use.decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        });
        assert_eq!(borrowed_view, Ok(DeploymentIdView { bytes: bytes64 }));
        let mode = match s1.checked_rem(3).unwrap_or(0) {
            0 => SingleUseCommitMode::DurableStoreCustody,
            1 => SingleUseCommitMode::OutputEmission,
            _ => SingleUseCommitMode::HolderAssistedGrantEmission,
        };
        match single_use.commit(SingleUseCommitParams { mode }) {
            Ok(outcome) => {
                assert_eq!(
                    outcome
                        .deployment_id
                        .decode_receipt(DeploymentIdReceiptParams {
                            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        }),
                    borrowed_view
                );
            }
            Err(commit_err) => {
                let recovered = commit_err.into_unconsumed();
                assert!(
                    recovered
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::DurableStoreCustody,
                        })
                        .is_ok()
                );
            }
        }
    }

    if let Ok(suite) = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes: bytes64 },
    }) {
        assert_eq!(
            suite.decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            }),
            Ok(CompatibilitySuiteIdView { bytes: bytes64 })
        );
    }

    if let Ok(param_digest) = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes: bytes64 },
    }) {
        assert_eq!(
            param_digest.decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            }),
            Ok(ParameterSetDigestView { bytes: bytes64 })
        );
    }

    let principal_form = select_from_slice(
        &PrincipalIdFormDescriptor::ALL,
        s0,
        PrincipalIdFormDescriptor::EvmBytes20,
    );
    let principal_view = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: bytes20 })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: bytes64 })
        }
    };
    if let Ok(principal) = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: principal_form,
        view: principal_view,
    }) {
        assert_eq!(
            principal.decode_receipt(PrincipalIdReceiptParams {
                accepted_form: principal_form,
            }),
            Ok(principal_view)
        );
    }

    let entitlement_form = select_from_slice(
        &EntitlementIdFormDescriptor::ALL,
        s1,
        EntitlementIdFormDescriptor::EvmUint256,
    );
    let entitlement_view = match entitlement_form {
        EntitlementIdFormDescriptor::EvmUint256 => {
            EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes: bytes32 })
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => {
            EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView { bytes: bytes64 })
        }
    };
    if let Ok(entitlement) = EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: entitlement_form,
        view: entitlement_view,
    }) {
        assert_eq!(
            entitlement.decode_receipt(EntitlementIdReceiptParams {
                accepted_form: entitlement_form,
            }),
            Ok(entitlement_view)
        );
    }

    let interval_val = u64::from_le_bytes(read_fixed_array::<8>(payload, 0));
    let interval_form = select_from_slice(
        &IntervalIndexFormDescriptor::ALL,
        s0,
        IntervalIndexFormDescriptor::UnconstrainedU64,
    );
    if let Ok(interval) = IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: interval_form,
        view: IntervalIndexView {
            interval: interval_val,
        },
    }) {
        assert_eq!(
            interval.decode_receipt(IntervalIndexReceiptParams {
                accepted_form: interval_form,
            }),
            Ok(IntervalIndexView {
                interval: interval_val,
            })
        );
    }

    if let Ok(utf8_tail) = std::str::from_utf8(payload.get(64..).unwrap_or(payload)) {
        let asset_form = select_from_slice(
            &PaymentAssetIdFormDescriptor::ALL,
            s0,
            PaymentAssetIdFormDescriptor::Digest,
        );
        let asset_view = match asset_form {
            PaymentAssetIdFormDescriptor::Digest => {
                PaymentAssetIdView::Digest(DigestBytes64PaymentAssetView { asset_id: bytes64 })
            }
            PaymentAssetIdFormDescriptor::Caip19Native => {
                PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
                    asset_kind: PaymentAssetKindIdentifier::Native,
                    asset_id: bytes64,
                    caip19_asset_type: utf8_tail.to_owned(),
                })
            }
            PaymentAssetIdFormDescriptor::Caip19ContractAsset => {
                PaymentAssetIdView::Caip19ContractAsset(Caip19PaymentAssetView {
                    asset_kind: PaymentAssetKindIdentifier::ContractAsset,
                    asset_id: bytes64,
                    caip19_asset_type: utf8_tail.to_owned(),
                })
            }
        };
        if let Ok(asset) = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
            form_descriptor: asset_form,
            view: asset_view.clone(),
        }) {
            assert_eq!(
                asset.decode_receipt(PaymentAssetIdReceiptParams {
                    accepted_form: asset_form,
                }),
                Ok(asset_view)
            );
        }

        let terms_form = select_from_slice(
            &ContentTermsFormDescriptor::ALL,
            s1,
            ContentTermsFormDescriptor::RightsHolder,
        );
        let mid = utf8_tail.len().checked_div(2).unwrap_or(0);
        let (lic_part, terms_part) = if utf8_tail.is_char_boundary(mid) {
            utf8_tail.split_at(mid)
        } else {
            (utf8_tail, utf8_tail)
        };
        let terms_view = ContentTermsView {
            policy: terms_form.policy(),
            spdx_or_license_id: lic_part.to_owned(),
            terms_digest: bytes64,
            terms_text: terms_part.to_owned(),
            obligates_entitlement_for_use: s0.checked_rem(2) == Some(1),
            obligates_license_per_distributed_copy: s1.checked_rem(2) == Some(1),
        };
        if let Ok(terms) = ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
            form_descriptor: terms_form,
            view: terms_view.clone(),
        }) {
            assert_eq!(
                terms.decode_receipt(ContentTermsProductReceiptParams {
                    accepted_form: terms_form,
                }),
                Ok(terms_view)
            );
        }
    }
}

fn check_strategy_pair<P, V>(
    runner: &mut TestRunner,
    malformed: BoxedStrategy<P>,
    valid: BoxedStrategy<P>,
    decode: impl Fn(&P) -> Result<V, DeploymentIdentityError>,
    reencode: impl Fn(V) -> Result<P, DeploymentIdentityError>,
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

    let dep_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    check_strategy_pair(
        &mut runner,
        arb_malformed_deployment_id(dep_form),
        arb_deployment_id(),
        |p| {
            p.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep_form,
            })
        },
        |view| {
            DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: dep_form,
                view,
            })
        },
    );

    if let Ok(tree) = arb_malformed_single_use_deployment_id(dep_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_single_use_deployment_id().new_tree(&mut runner) {
        let single_use = tree.current();
        assert!(
            single_use
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_form,
                })
                .is_ok()
        );
        assert!(
            single_use
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                })
                .is_ok()
        );
    }

    let suite_form = CompatibilitySuiteIdFormDescriptor::CanonicalBytes64;
    check_strategy_pair(
        &mut runner,
        arb_malformed_compatibility_suite_id(suite_form),
        arb_compatibility_suite_id(),
        |p| {
            p.decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: suite_form,
            })
        },
        |view| {
            CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
                form_descriptor: suite_form,
                view,
            })
        },
    );

    let param_form = ParameterSetDigestFormDescriptor::CanonicalBytes64;
    check_strategy_pair(
        &mut runner,
        arb_malformed_parameter_set_digest(param_form),
        arb_parameter_set_digest(),
        |p| {
            p.decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: param_form,
            })
        },
        |view| {
            ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                form_descriptor: param_form,
                view,
            })
        },
    );

    let principal_form = select_from_slice(
        &PrincipalIdFormDescriptor::ALL,
        s0,
        PrincipalIdFormDescriptor::EvmBytes20,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_principal_id(principal_form),
        arb_principal_id_for_form(principal_form),
        |p| {
            p.decode_receipt(PrincipalIdReceiptParams {
                accepted_form: principal_form,
            })
        },
        |view| {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: principal_form,
                view,
            })
        },
    );

    let entitlement_form = select_from_slice(
        &EntitlementIdFormDescriptor::ALL,
        s1,
        EntitlementIdFormDescriptor::EvmUint256,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_entitlement_id(entitlement_form),
        arb_entitlement_id_for_form(entitlement_form),
        |p| {
            p.decode_receipt(EntitlementIdReceiptParams {
                accepted_form: entitlement_form,
            })
        },
        |view| {
            EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor: entitlement_form,
                view,
            })
        },
    );

    let interval_form = select_from_slice(
        &IntervalIndexFormDescriptor::ALL,
        s0,
        IntervalIndexFormDescriptor::GenesisZero,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_interval_index(interval_form),
        arb_interval_index_for_form(interval_form),
        |p| {
            p.decode_receipt(IntervalIndexReceiptParams {
                accepted_form: interval_form,
            })
        },
        |view| {
            IntervalIndex::try_new(IntervalIndexConstructorParams {
                form_descriptor: interval_form,
                view,
            })
        },
    );

    let asset_form = select_from_slice(
        &PaymentAssetIdFormDescriptor::ALL,
        s1,
        PaymentAssetIdFormDescriptor::Digest,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_payment_asset_id(asset_form),
        arb_payment_asset_id_for_form(asset_form),
        |p| {
            p.decode_receipt(PaymentAssetIdReceiptParams {
                accepted_form: asset_form,
            })
        },
        |view| {
            PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
                form_descriptor: asset_form,
                view,
            })
        },
    );

    let terms_form = select_from_slice(
        &ContentTermsFormDescriptor::ALL,
        s0,
        ContentTermsFormDescriptor::RightsHolder,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_content_terms_product(terms_form),
        arb_content_terms_product_for_form(terms_form),
        |p| {
            p.decode_receipt(ContentTermsProductReceiptParams {
                accepted_form: terms_form,
            })
        },
        |view| {
            ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
                form_descriptor: terms_form,
                view,
            })
        },
    );
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers(data);
    exercise_direct_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
