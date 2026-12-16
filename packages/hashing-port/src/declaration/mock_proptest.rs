//! Multi-sample deterministic seeded `proptest` form builders and sample-batch emitters for input and slice-range
//! single-family boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputView, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputView, HashingSingleUseInputForm,
    HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
    HashingSingleUseInputView, HashingSliceRangeForm, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES,
};

const DEFAULT_SAMPLE_SEED: [u8; 32] = [0x48_u8; 32];

/// Deterministic seeded sample-batch parameters for `build_hashing_*_form_samples`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingFormSampleParams {
    /// Number of seeded `proptest` interior samples appended after deterministic boundary samples.
    pub seeded_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` sample generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_hashing_form_sample_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingFormSampleParamsOverrides {
    /// Optional replacement `seeded_cases`.
    pub seeded_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`HashingFormSampleParams`] with documented defaults (`4` seeded cases).
pub fn build_hashing_form_sample_params(
    overrides: HashingFormSampleParamsOverrides,
) -> HashingFormSampleParams {
    HashingFormSampleParams {
        seeded_cases: overrides.seeded_cases.unwrap_or(4),
        seed: overrides.seed.unwrap_or(DEFAULT_SAMPLE_SEED),
    }
}

pub(super) fn synthesize_patterned_bytes(pattern: &[u8], target_len: usize) -> Vec<u8> {
    if target_len == 0 {
        return Vec::new();
    }
    if pattern.is_empty() {
        return vec![0x5A_u8; target_len];
    }
    let mut out = Vec::with_capacity(target_len);
    while out.len() < target_len {
        let rem = target_len - out.len();
        let take = rem.min(pattern.len());
        out.extend_from_slice(&pattern[..take]);
    }
    out
}

pub(super) fn append_seeded_samples<T: std::fmt::Debug>(
    out: &mut Vec<T>,
    strategy: BoxedStrategy<T>,
    params: HashingFormSampleParams,
) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: params.seeded_cases,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    for _ in 0..params.seeded_cases {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("valid hashing product strategy constructs a value tree");
        out.push(tree.current());
    }
}

/// Seeded `proptest` strategy emitting valid [`HashingByteInputProduct`] instances for `form`, covering `0`-byte,
/// `1`-byte, leaf (`1_024` / `4_096`), ceiling, and interior byte lengths.
pub fn arb_hashing_byte_input_product(
    form: HashingByteInputForm,
) -> BoxedStrategy<HashingByteInputProduct> {
    let max_len = usize::try_from(form.max_payload_bytes)
        .unwrap_or(MAX_HASHING_PUBLIC_INPUT_BYTES)
        .min(MAX_HASHING_PUBLIC_INPUT_BYTES);
    let leaf_1k = 1_024_usize.min(max_len);
    let leaf_4k = 4_096_usize.min(max_len);
    let strategy_cap = max_len.min(65_536);
    let len_strategy = prop_oneof![
        Just(0_usize),
        Just(1_usize.min(max_len)),
        Just(leaf_1k),
        Just(leaf_4k),
        Just(strategy_cap),
        0_usize..=strategy_cap,
    ];
    (len_strategy, collection::vec(any::<u8>(), 1..=32))
        .prop_map(move |(target_len, pattern)| {
            let payload_bytes = synthesize_patterned_bytes(&pattern, target_len);
            HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                form,
                view: HashingByteInputView {
                    input_role: form.input_role,
                    payload_bytes,
                },
            })
            .expect("arb_hashing_byte_input_product payloads satisfy form bounds")
        })
        .boxed()
}

/// Emits deterministic boundary samples (`0`-byte, `1`-byte, leaf, and ceiling) followed by seeded `proptest`
/// interior instances for `form`.
pub fn build_hashing_byte_input_form_samples(
    form: HashingByteInputForm,
    params: HashingFormSampleParams,
) -> Vec<HashingByteInputProduct> {
    let max_len = usize::try_from(form.max_payload_bytes)
        .unwrap_or(MAX_HASHING_PUBLIC_INPUT_BYTES)
        .min(MAX_HASHING_PUBLIC_INPUT_BYTES);
    let mut lengths = vec![
        0_usize,
        1_usize.min(max_len),
        1_024_usize.min(max_len),
        4_096_usize.min(max_len),
        max_len,
    ];
    lengths.sort_unstable();
    lengths.dedup();
    let mut samples: Vec<HashingByteInputProduct> = lengths
        .into_iter()
        .map(|len| {
            HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                form,
                view: HashingByteInputView {
                    input_role: form.input_role,
                    payload_bytes: synthesize_patterned_bytes(b"ct-byte-sample", len),
                },
            })
            .expect("boundary byte-input sample satisfies form bounds")
        })
        .collect();
    append_seeded_samples(&mut samples, arb_hashing_byte_input_product(form), params);
    samples
}

/// Seeded `proptest` strategy emitting valid [`HashingSecretInputProduct`] instances for `form`.
pub fn arb_hashing_secret_input_product(
    form: HashingSecretInputForm,
) -> BoxedStrategy<HashingSecretInputProduct> {
    let declared = form
        .secret_form
        .declared_byte_length()
        .clamp(1, MAX_HASHING_SECRET_INPUT_BYTES);
    collection::vec(any::<u8>(), 1..=32)
        .prop_map(move |pattern| {
            let secret_bytes = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form.secret_form),
                secret_bytes: Some(synthesize_patterned_bytes(&pattern, declared)),
            });
            HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                form,
                view: HashingSecretInputView { secret_bytes },
            })
            .expect("arb_hashing_secret_input_product secret matches form.secret_form")
        })
        .boxed()
}

/// Emits deterministic boundary fill patterns followed by seeded `proptest` samples for `form`.
pub fn build_hashing_secret_input_form_samples(
    form: HashingSecretInputForm,
    params: HashingFormSampleParams,
) -> Vec<HashingSecretInputProduct> {
    let declared = form
        .secret_form
        .declared_byte_length()
        .clamp(1, MAX_HASHING_SECRET_INPUT_BYTES);
    let mut samples: Vec<HashingSecretInputProduct> = [0x01_u8, 0x7F_u8, 0xFF_u8]
        .into_iter()
        .map(|fill| {
            let secret_bytes = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form.secret_form),
                secret_bytes: Some(vec![fill; declared]),
            });
            HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                form,
                view: HashingSecretInputView { secret_bytes },
            })
            .expect("boundary secret-input sample satisfies form bounds")
        })
        .collect();
    append_seeded_samples(&mut samples, arb_hashing_secret_input_product(form), params);
    samples
}

fn single_use_wrapper_from_pattern(
    single_use_form: SingleUseFormDescriptor,
    pattern: &[u8],
) -> SingleUseWrapper {
    let declared = single_use_form
        .declared_byte_length()
        .clamp(1, MAX_HASHING_SINGLE_USE_INPUT_BYTES);
    let bytes = synthesize_patterned_bytes(pattern, declared);
    let material = match single_use_form {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => SingleUseMaterial::Secret(
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(bytes),
            }),
        ),
        SingleUseFormDescriptor::PublicUnscoped { .. } => SingleUseMaterial::Public(bytes),
    };
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(single_use_form),
        material: Some(material),
    })
}

/// Seeded `proptest` strategy emitting valid move-only [`HashingSingleUseInputProduct`] instances for `form`.
pub fn arb_hashing_single_use_input_product(
    form: HashingSingleUseInputForm,
) -> BoxedStrategy<HashingSingleUseInputProduct> {
    collection::vec(any::<u8>(), 1..=32)
        .prop_map(move |pattern| {
            let single_use_input = single_use_wrapper_from_pattern(form.single_use_form, &pattern);
            HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
                form,
                view: HashingSingleUseInputView { single_use_input },
            })
            .expect("arb_hashing_single_use_input_product wrapper matches form.single_use_form")
        })
        .boxed()
}

/// Emits deterministic boundary fill patterns followed by seeded `proptest` samples for `form`.
pub fn build_hashing_single_use_input_form_samples(
    form: HashingSingleUseInputForm,
    params: HashingFormSampleParams,
) -> Vec<HashingSingleUseInputProduct> {
    let mut samples: Vec<HashingSingleUseInputProduct> = [0x01_u8, 0xA5_u8, 0xFF_u8]
        .into_iter()
        .map(|fill| {
            let single_use_input = single_use_wrapper_from_pattern(form.single_use_form, &[fill]);
            HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
                form,
                view: HashingSingleUseInputView { single_use_input },
            })
            .expect("boundary single-use sample satisfies form bounds")
        })
        .collect();
    append_seeded_samples(
        &mut samples,
        arb_hashing_single_use_input_product(form),
        params,
    );
    samples
}

/// Seeded `proptest` strategy emitting valid [`HashingSliceRangeProduct`] instances for `form`, covering `0`-byte,
/// `1`-byte, leaf, ceiling, and `u64::MAX - slice_byte_length` boundary extremes.
pub fn arb_hashing_slice_range_product(
    form: HashingSliceRangeForm,
) -> BoxedStrategy<HashingSliceRangeProduct> {
    let max_len = form.max_slice_bytes;
    let leaf_1k = 1_024_u32.min(max_len);
    let leaf_4k = 4_096_u32.min(max_len);
    let len_strategy = prop_oneof![
        Just(0_u32),
        Just(1_u32.min(max_len)),
        Just(leaf_1k),
        Just(leaf_4k),
        Just(max_len),
        0_u32..=max_len,
    ];
    len_strategy
        .prop_flat_map(move |slice_byte_length| {
            let max_start = u64::MAX - u64::from(slice_byte_length);
            let start_strategy = prop_oneof![
                Just(0_u64),
                Just(4_096_u64.min(max_start)),
                Just(max_start),
                0_u64..=max_start,
            ];
            start_strategy.prop_map(move |slice_start| {
                HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                    form,
                    view: HashingSliceRangeView {
                        slice_start,
                        slice_byte_length,
                    },
                })
                .expect("arb_hashing_slice_range_product range satisfies checked u64 bounds")
            })
        })
        .boxed()
}

/// Emits deterministic boundary samples (`0`-byte, `1`-byte, leaf, ceiling, and max `u64` offset) followed by seeded
/// `proptest` interior instances for `form`.
pub fn build_hashing_slice_range_form_samples(
    form: HashingSliceRangeForm,
    params: HashingFormSampleParams,
) -> Vec<HashingSliceRangeProduct> {
    let max_len = form.max_slice_bytes;
    let boundary_views = [
        HashingSliceRangeView {
            slice_start: 0,
            slice_byte_length: 0,
        },
        HashingSliceRangeView {
            slice_start: 0,
            slice_byte_length: 1_u32.min(max_len),
        },
        HashingSliceRangeView {
            slice_start: 4_096,
            slice_byte_length: 4_096_u32.min(max_len),
        },
        HashingSliceRangeView {
            slice_start: u64::MAX - u64::from(max_len),
            slice_byte_length: max_len,
        },
    ];
    let mut samples: Vec<HashingSliceRangeProduct> = boundary_views
        .into_iter()
        .map(|view| {
            HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                form,
                view,
            })
            .expect("boundary slice-range sample satisfies checked u64 bounds")
        })
        .collect();
    append_seeded_samples(&mut samples, arb_hashing_slice_range_product(form), params);
    samples
}
