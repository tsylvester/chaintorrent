//! Multi-sample seeded product form builders and valid `proptest` strategies for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::strategy::{Union, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    EntropyDrawFormDescriptor, EntropyDrawProduct, EntropyDrawView, EntropyRequestFormDescriptor,
    EntropyRequestProduct, EntropyRequestView, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH,
};
use super::mock::{
    EncodeEntropyDrawParamsOverrides, EncodeEntropyRequestParamsOverrides,
    build_entropy_draw_product, build_entropy_request_product,
};

fn seeded_runner(seed: u64) -> TestRunner {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seed.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0xA5, 0x5A, 0xC3, 0x3C, s0, s3, s5, s7,
    ];
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(Config::default(), rng)
}

pub(super) fn draw_width_strategy() -> BoxedStrategy<usize> {
    Union::new([
        Just(MIN_ENTROPY_DRAW_BYTE_LENGTH).boxed(),
        Just(MAX_ENTROPY_DRAW_BYTE_LENGTH).boxed(),
        (2_usize..MAX_ENTROPY_DRAW_BYTE_LENGTH).boxed(),
    ])
    .boxed()
}

/// Shrinking strategy emitting valid [`EntropyRequestProduct`] instances across bounds and interior widths.
pub fn valid_entropy_request_product_strategy() -> BoxedStrategy<EntropyRequestProduct> {
    draw_width_strategy()
        .prop_map(|draw_byte_length| {
            let form_descriptor = EntropyRequestFormDescriptor::FreshDraw { draw_byte_length };
            build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: Some(EntropyRequestView { draw_byte_length }),
            })
        })
        .boxed()
}

/// Shrinking strategy emitting valid [`EntropyDrawProduct`] instances across bounds and interior widths.
pub fn valid_entropy_draw_product_strategy() -> BoxedStrategy<EntropyDrawProduct> {
    draw_width_strategy()
        .prop_flat_map(|draw_byte_length| {
            collection::vec(any::<u8>(), draw_byte_length).prop_map(move |bytes| {
                let form_descriptor =
                    EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length };
                let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: draw_byte_length,
                    }),
                    secret_bytes: Some(bytes),
                });
                build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: Some(EntropyDrawView {
                        random_bytes: wrapper,
                    }),
                })
            })
        })
        .boxed()
}

/// Deterministically emits valid [`EntropyRequestProduct`] samples covering lower/upper bounds and `interior_sample_count` seeded interior widths.
pub fn build_seeded_entropy_request_form_samples(
    seed: u64,
    interior_sample_count: usize,
) -> Vec<EntropyRequestProduct> {
    let mut samples = Vec::with_capacity(interior_sample_count.saturating_add(2));
    for boundary_width in [MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH] {
        let form = EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: boundary_width,
        };
        let product = build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
            form_descriptor: Some(form),
            view: Some(EntropyRequestView {
                draw_byte_length: boundary_width,
            }),
        });
        samples.push(product);
    }
    let mut runner = seeded_runner(seed);
    let strategy = (2_usize..MAX_ENTROPY_DRAW_BYTE_LENGTH).prop_map(|draw_byte_length| {
        let form = EntropyRequestFormDescriptor::FreshDraw { draw_byte_length };
        build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
            form_descriptor: Some(form),
            view: Some(EntropyRequestView { draw_byte_length }),
        })
    });
    for _ in 0..interior_sample_count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("interior request width strategy always produces a value tree");
        samples.push(tree.current());
    }
    samples
}

/// Deterministically emits valid [`EntropyDrawProduct`] samples covering lower/upper bounds and `interior_sample_count` seeded interior widths.
pub fn build_seeded_entropy_draw_form_samples(
    seed: u64,
    interior_sample_count: usize,
) -> Vec<EntropyDrawProduct> {
    let mut samples = Vec::with_capacity(interior_sample_count.saturating_add(2));
    for (boundary_width, fill) in [
        (MIN_ENTROPY_DRAW_BYTE_LENGTH, 0x00_u8),
        (MAX_ENTROPY_DRAW_BYTE_LENGTH, 0xFF_u8),
    ] {
        let form = EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: boundary_width,
        };
        let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: boundary_width,
            }),
            secret_bytes: Some(vec![fill; boundary_width]),
        });
        let product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
            form_descriptor: Some(form),
            view: Some(EntropyDrawView {
                random_bytes: wrapper,
            }),
        });
        samples.push(product);
    }
    let mut runner = seeded_runner(seed);
    let strategy = (2_usize..MAX_ENTROPY_DRAW_BYTE_LENGTH).prop_flat_map(|draw_byte_length| {
        collection::vec(any::<u8>(), draw_byte_length).prop_map(move |bytes| {
            let form = EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length };
            let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: draw_byte_length,
                }),
                secret_bytes: Some(bytes),
            });
            build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(form),
                view: Some(EntropyDrawView {
                    random_bytes: wrapper,
                }),
            })
        })
    });
    for _ in 0..interior_sample_count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("interior draw strategy always produces a value tree");
        samples.push(tree.current());
    }
    samples
}
