//! Multi-sample seeded `proptest` form builders (`arb_*`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, CompatibilitySuiteId,
    CompatibilitySuiteIdConstructorParams, CompatibilitySuiteIdFormDescriptor,
    CompatibilitySuiteIdView, ContentTermsFormDescriptor, ContentTermsPolicyIdentifier,
    ContentTermsProduct, ContentTermsProductConstructorParams, ContentTermsView, DeploymentId,
    DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdView,
    DigestBytes64PaymentAssetView, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexView,
    MAX_CONTENT_TERMS_TEXT_BYTES, MAX_LICENSE_IDENTIFIER_BYTES, MIN_CONTENT_TERMS_TEXT_BYTES,
    MIN_LICENSE_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView, PaymentAssetId,
    PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64EntitlementView,
    ProtocolBytes64PrincipalView, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
};

const CAIP_NAMESPACE_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
const CAIP_REFERENCE_ALPHABET: &[u8] =
    b"-_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const CAIP_ASSET_REF_ALPHABET: &[u8] =
    b"-.%abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const LICENSE_EDGE_ALPHABET: &[u8] =
    b"!#$%&()*+,-./0123456789:;=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";
const LICENSE_INTERIOR_ALPHABET: &[u8] =
    b" !#$%&()*+,-./0123456789:;=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";

fn arb_non_zero_fixed_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
    let mut low_extreme = [0_u8; N];
    if let Some(last) = low_extreme.last_mut() {
        *last = 1_u8;
    }
    let mut high_bit_extreme = [0_u8; N];
    if let Some(first) = high_bit_extreme.first_mut() {
        *first = 0x80_u8;
    }
    let max_extreme = [u8::MAX; N];
    let interior = (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(
        move |(non_zero_idx, non_zero_byte, raw)| {
            let mut arr = [0_u8; N];
            arr.copy_from_slice(&raw);
            arr[non_zero_idx] = non_zero_byte;
            arr
        },
    );
    prop_oneof![
        Just(low_extreme),
        Just(high_bit_extreme),
        Just(max_extreme),
        interior,
    ]
    .boxed()
}

fn arb_ascii_segment(
    alphabet: &'static [u8],
    min_len: usize,
    max_len: usize,
) -> BoxedStrategy<String> {
    collection::vec(0_usize..alphabet.len(), min_len..=max_len)
        .prop_map(move |indices| {
            let bytes: Vec<u8> = indices.into_iter().map(|idx| alphabet[idx]).collect();
            String::from_utf8(bytes).expect("ASCII alphabet indices always form valid UTF-8")
        })
        .boxed()
}

fn arb_valid_caip19_string() -> BoxedStrategy<String> {
    let min_extreme = "abc:1/def:2".to_owned();
    let max_extreme = format!(
        "{}:{}/{}:{}",
        "a".repeat(8),
        "1".repeat(32),
        "b".repeat(8),
        "c".repeat(128)
    );
    let word_32_boundary = "eip155:1/erc20:0x1234567890abcde".to_owned();
    let word_33_boundary = "eip155:1/erc20:0x1234567890abcdef".to_owned();
    let interior = (
        arb_ascii_segment(CAIP_NAMESPACE_ALPHABET, 3, 8),
        arb_ascii_segment(CAIP_REFERENCE_ALPHABET, 1, 32),
        arb_ascii_segment(CAIP_NAMESPACE_ALPHABET, 3, 8),
        arb_ascii_segment(CAIP_ASSET_REF_ALPHABET, 1, 128),
    )
        .prop_map(|(ns, reference, asset_ns, asset_ref)| {
            format!("{ns}:{reference}/{asset_ns}:{asset_ref}")
        });
    prop_oneof![
        Just(min_extreme),
        Just(max_extreme),
        Just(word_32_boundary),
        Just(word_33_boundary),
        interior,
    ]
    .boxed()
}

fn arb_valid_license_id_string() -> BoxedStrategy<String> {
    let min_extreme = "X".repeat(MIN_LICENSE_IDENTIFIER_BYTES);
    let max_extreme = "L".repeat(MAX_LICENSE_IDENTIFIER_BYTES);
    let internal_space = "MIT OR Apache-2.0".to_owned();
    let interior = (
        0_usize..LICENSE_EDGE_ALPHABET.len(),
        collection::vec(
            0_usize..LICENSE_INTERIOR_ALPHABET.len(),
            0..=(MAX_LICENSE_IDENTIFIER_BYTES - 2),
        ),
        0_usize..LICENSE_EDGE_ALPHABET.len(),
    )
        .prop_map(|(first_idx, mid_indices, last_idx)| {
            let mut bytes = Vec::with_capacity(mid_indices.len() + 2);
            bytes.push(LICENSE_EDGE_ALPHABET[first_idx]);
            for idx in mid_indices {
                bytes.push(LICENSE_INTERIOR_ALPHABET[idx]);
            }
            bytes.push(LICENSE_EDGE_ALPHABET[last_idx]);
            String::from_utf8(bytes).expect("printable ASCII license bytes are valid UTF-8")
        });
    prop_oneof![
        Just(min_extreme),
        Just(max_extreme),
        Just(internal_space),
        interior,
    ]
    .boxed()
}

fn arb_valid_terms_text_string() -> BoxedStrategy<String> {
    let min_extreme = "T".repeat(MIN_CONTENT_TERMS_TEXT_BYTES);
    let max_extreme = "R".repeat(MAX_CONTENT_TERMS_TEXT_BYTES);
    let unicode_sample = "§1 Rights-holder commercial terms — non-transferable without valid entitlement.\n§2 Per-copy license required.".to_owned();
    let interior = arb_ascii_segment(LICENSE_EDGE_ALPHABET, 1, 256);
    prop_oneof![
        Just(min_extreme),
        Just(max_extreme),
        Just(unicode_sample),
        interior,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`DeploymentId`].
pub fn arb_deployment_id() -> BoxedStrategy<DeploymentId> {
    arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()
        .prop_map(|bytes| {
            DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes },
            })
            .expect("non-zero 64-byte DeploymentId encodes validly")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for move-only [`SingleUseDeploymentId`] (`FF-04`).
pub fn arb_single_use_deployment_id() -> BoxedStrategy<SingleUseDeploymentId> {
    arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()
        .prop_map(|bytes| {
            SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes },
            })
            .expect("non-zero 64-byte SingleUseDeploymentId encodes validly")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`CompatibilitySuiteId`].
pub fn arb_compatibility_suite_id() -> BoxedStrategy<CompatibilitySuiteId> {
    arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()
        .prop_map(|bytes| {
            CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
                form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                view: CompatibilitySuiteIdView { bytes },
            })
            .expect("non-zero 64-byte CompatibilitySuiteId encodes validly")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`ParameterSetDigest`].
pub fn arb_parameter_set_digest() -> BoxedStrategy<ParameterSetDigest> {
    arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()
        .prop_map(|bytes| {
            ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                view: ParameterSetDigestView { bytes },
            })
            .expect("non-zero 64-byte ParameterSetDigest encodes validly")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`PrincipalId`] under a specific [`PrincipalIdFormDescriptor`].
pub fn arb_principal_id_for_form(
    form_descriptor: PrincipalIdFormDescriptor,
) -> BoxedStrategy<PrincipalId> {
    match form_descriptor {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            arb_non_zero_fixed_bytes::<EVM_PRINCIPAL_ID_BYTES>()
                .prop_map(|bytes| {
                    PrincipalId::try_new(PrincipalIdConstructorParams {
                        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
                    })
                    .expect("non-zero 20-byte EVM PrincipalId encodes validly")
                })
                .boxed()
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => arb_non_zero_fixed_bytes::<
            BYTES64_IDENTIFIER_BYTES,
        >()
        .prop_map(|bytes| {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
            })
            .expect("non-zero 64-byte protocol PrincipalId encodes validly")
        })
        .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`PrincipalIdFormDescriptor`] variant.
pub fn arb_principal_id() -> BoxedStrategy<PrincipalId> {
    let arms: Vec<BoxedStrategy<PrincipalId>> = PrincipalIdFormDescriptor::ALL
        .into_iter()
        .map(arb_principal_id_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`EntitlementId`] under a specific [`EntitlementIdFormDescriptor`].
pub fn arb_entitlement_id_for_form(
    form_descriptor: EntitlementIdFormDescriptor,
) -> BoxedStrategy<EntitlementId> {
    match form_descriptor {
        EntitlementIdFormDescriptor::EvmUint256 => {
            arb_non_zero_fixed_bytes::<EVM_UINT256_ENTITLEMENT_ID_BYTES>()
                .prop_map(|bytes| {
                    EntitlementId::try_new(EntitlementIdConstructorParams {
                        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
                        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes }),
                    })
                    .expect("non-zero 32-byte EVM EntitlementId encodes validly")
                })
                .boxed()
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => arb_non_zero_fixed_bytes::<
            BYTES64_IDENTIFIER_BYTES,
        >()
        .prop_map(|bytes| {
            EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
                view: EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView { bytes }),
            })
            .expect("non-zero 64-byte protocol EntitlementId encodes validly")
        })
        .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`EntitlementIdFormDescriptor`] variant.
pub fn arb_entitlement_id() -> BoxedStrategy<EntitlementId> {
    let arms: Vec<BoxedStrategy<EntitlementId>> = EntitlementIdFormDescriptor::ALL
        .into_iter()
        .map(arb_entitlement_id_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`IntervalIndex`] under a specific [`IntervalIndexFormDescriptor`].
pub fn arb_interval_index_for_form(
    form_descriptor: IntervalIndexFormDescriptor,
) -> BoxedStrategy<IntervalIndex> {
    let interval_strategy: BoxedStrategy<u64> = match form_descriptor {
        IntervalIndexFormDescriptor::GenesisZero => Just(0_u64).boxed(),
        IntervalIndexFormDescriptor::PostGenesisPositive => {
            prop_oneof![Just(1_u64), Just(u64::MAX), 1_u64..=u64::MAX].boxed()
        }
        IntervalIndexFormDescriptor::UnconstrainedU64 => {
            prop_oneof![Just(0_u64), Just(1_u64), Just(u64::MAX), any::<u64>()].boxed()
        }
    };
    interval_strategy
        .prop_map(move |interval| {
            IntervalIndex::try_new(IntervalIndexConstructorParams {
                form_descriptor,
                view: IntervalIndexView { interval },
            })
            .expect("generated interval satisfies IntervalIndexFormDescriptor")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`IntervalIndexFormDescriptor`] variant.
pub fn arb_interval_index() -> BoxedStrategy<IntervalIndex> {
    let arms: Vec<BoxedStrategy<IntervalIndex>> = IntervalIndexFormDescriptor::ALL
        .into_iter()
        .map(arb_interval_index_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`PaymentAssetId`] under a specific [`PaymentAssetIdFormDescriptor`].
pub fn arb_payment_asset_id_for_form(
    form_descriptor: PaymentAssetIdFormDescriptor,
) -> BoxedStrategy<PaymentAssetId> {
    match form_descriptor {
        PaymentAssetIdFormDescriptor::Digest => {
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()
                .prop_map(|asset_id| {
                    PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
                        form_descriptor: PaymentAssetIdFormDescriptor::Digest,
                        view: PaymentAssetIdView::Digest(DigestBytes64PaymentAssetView {
                            asset_id,
                        }),
                    })
                    .expect("non-zero 64-byte Digest PaymentAssetId encodes validly")
                })
                .boxed()
        }
        PaymentAssetIdFormDescriptor::Caip19Native => (
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_valid_caip19_string(),
        )
            .prop_map(|(asset_id, caip19_asset_type)| {
                PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
                    form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
                    view: PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
                        asset_kind: PaymentAssetKindIdentifier::Native,
                        asset_id,
                        caip19_asset_type,
                    }),
                })
                .expect("valid CAIP-19 Native PaymentAssetId encodes validly")
            })
            .boxed(),
        PaymentAssetIdFormDescriptor::Caip19ContractAsset => (
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_valid_caip19_string(),
        )
            .prop_map(|(asset_id, caip19_asset_type)| {
                PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
                    form_descriptor: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
                    view: PaymentAssetIdView::Caip19ContractAsset(Caip19PaymentAssetView {
                        asset_kind: PaymentAssetKindIdentifier::ContractAsset,
                        asset_id,
                        caip19_asset_type,
                    }),
                })
                .expect("valid CAIP-19 ContractAsset PaymentAssetId encodes validly")
            })
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`PaymentAssetIdFormDescriptor`] variant.
pub fn arb_payment_asset_id() -> BoxedStrategy<PaymentAssetId> {
    let arms: Vec<BoxedStrategy<PaymentAssetId>> = PaymentAssetIdFormDescriptor::ALL
        .into_iter()
        .map(arb_payment_asset_id_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`ContentTermsProduct`] under a specific [`ContentTermsFormDescriptor`].
pub fn arb_content_terms_product_for_form(
    form_descriptor: ContentTermsFormDescriptor,
) -> BoxedStrategy<ContentTermsProduct> {
    let obligations_strategy: BoxedStrategy<[bool; 2]> = match form_descriptor {
        ContentTermsFormDescriptor::RightsHolder => prop_oneof![
            Just([false, false]),
            Just([true, false]),
            Just([false, true]),
            Just([true, true]),
        ]
        .boxed(),
        ContentTermsFormDescriptor::ProjectPackage => Just([true, true]).boxed(),
    };
    let policy: ContentTermsPolicyIdentifier = form_descriptor.policy();
    (
        arb_valid_license_id_string(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_valid_terms_text_string(),
        obligations_strategy,
    )
        .prop_map(
            move |(spdx_or_license_id, terms_digest, terms_text, [entitlement_req, copy_req])| {
                ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
                    form_descriptor,
                    view: ContentTermsView {
                        policy,
                        spdx_or_license_id,
                        terms_digest,
                        terms_text,
                        obligates_entitlement_for_use: entitlement_req,
                        obligates_license_per_distributed_copy: copy_req,
                    },
                })
                .expect("valid ContentTermsProduct encodes validly")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`ContentTermsFormDescriptor`] variant.
pub fn arb_content_terms_product() -> BoxedStrategy<ContentTermsProduct> {
    let arms: Vec<BoxedStrategy<ContentTermsProduct>> = ContentTermsFormDescriptor::ALL
        .into_iter()
        .map(arb_content_terms_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
