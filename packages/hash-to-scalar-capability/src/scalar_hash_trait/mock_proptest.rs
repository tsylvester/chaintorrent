//! Multi-sample boundary/interior `ScalarHashDomainTag` and `ScalarFieldElement` `proptest` generators and
//! persisted conformance fixtures.

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrame, FieldFrameConstructorParams,
    FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, build_field_frame,
    build_field_frame_schema,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, SCALAR_FIELD_BYTE_LENGTH, ScalarFieldElement,
    ScalarFieldElementConstructorParams, ScalarFieldModulusId, ScalarHashDomainTag,
    ScalarHashDomainTagConstructorParams,
};
use super::mock::{ScalarHashDomainTagConstructorParamsOverrides, build_scalar_hash_domain_tag};
use super::mock_conformance::ScalarHashConformanceRegressionCase;

/// Composes a shrinking `proptest` strategy emitting valid `ScalarHashDomainTag` values across `1`-byte minimum
/// length, `MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` maximum length, and seeded interior lengths over visible printable
/// ASCII bytes `0x21..=0x7E`.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-PROPTEST-DOMAIN-TAG-STRATEGY
/// // Contract: arb_scalar_hash_domain_tag emits valid visible-ASCII ScalarHashDomainTag samples within 1..=128 bytes.
/// // Arrange: seeded TestRunner (8 cases, failure_persistence None) and arb_scalar_hash_domain_tag().
/// // Act: run the strategy across 8 deterministic samples.
/// // Assert: TestRunner completes Ok(()) with every sample length in 1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES.
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, arb_scalar_hash_domain_tag,
/// };
/// use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
///
/// // Arrange
/// let strategy = arb_scalar_hash_domain_tag();
/// let mut runner = TestRunner::new_with_rng(
///     Config { cases: 8, failure_persistence: None, ..Config::default() },
///     TestRng::from_seed(RngAlgorithm::ChaCha, &[0x11_u8; 32]),
/// );
///
/// // Act
/// let outcome = runner.run(&strategy, |tag| {
///     if !(1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES).contains(&tag.byte_len()) {
///         return Err(TestCaseError::fail("out-of-bounds domain tag length"));
///     }
///     Ok(())
/// });
///
/// // Assert
/// assert_eq!(outcome, Ok(()));
/// ```
pub fn arb_scalar_hash_domain_tag() -> BoxedStrategy<ScalarHashDomainTag> {
    let min_arm = (0x21_u8..=0x7E_u8).prop_map(|byte| vec![byte]).boxed();
    let max_arm = collection::vec(0x21_u8..=0x7E_u8, MAX_SCALAR_HASH_DOMAIN_TAG_BYTES).boxed();
    let interior_arm =
        collection::vec(0x21_u8..=0x7E_u8, 1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES).boxed();
    prop_oneof![min_arm, max_arm, interior_arm]
        .prop_map(|bytes| {
            let tag = String::from_utf8(bytes)
                .expect("0x21..=0x7E visible printable ASCII bytes are valid UTF-8");
            ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams { tag }).expect(
                "1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES visible ASCII bytes satisfy ScalarHashDomainTag",
            )
        })
        .boxed()
}

/// Composes a shrinking `proptest` strategy emitting valid `ScalarFieldElement` values for `modulus_id` across
/// additive identity `0`, multiplicative identity `1`, upper boundary `r - 1`, and seeded interior `[0, r)` samples.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-PROPTEST-SCALAR-ELEMENT-STRATEGY
/// // Contract: arb_scalar_field_element emits canonical reduced ScalarFieldElement samples scoped to modulus_id.
/// // Arrange: seeded TestRunner (8 cases, failure_persistence None) and arb_scalar_field_element(ScalarFieldModulusId::Bn254).
/// // Act: run the strategy across 8 deterministic Bn254 samples.
/// // Assert: TestRunner completes Ok(()) with every sample reduced below BN254_SCALAR_MODULUS_BE.
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     BN254_SCALAR_MODULUS_BE, ScalarFieldModulusId, arb_scalar_field_element,
/// };
/// use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
///
/// // Arrange
/// let strategy = arb_scalar_field_element(ScalarFieldModulusId::Bn254);
/// let mut runner = TestRunner::new_with_rng(
///     Config { cases: 8, failure_persistence: None, ..Config::default() },
///     TestRng::from_seed(RngAlgorithm::ChaCha, &[0x22_u8; 32]),
/// );
///
/// // Act
/// let outcome = runner.run(&strategy, |scalar| {
///     if scalar.modulus_id() != ScalarFieldModulusId::Bn254 || *scalar.as_be_bytes() >= BN254_SCALAR_MODULUS_BE {
///         return Err(TestCaseError::fail("invalid scalar sample"));
///     }
///     Ok(())
/// });
///
/// // Assert
/// assert_eq!(outcome, Ok(()));
/// ```
pub fn arb_scalar_field_element(
    modulus_id: ScalarFieldModulusId,
) -> BoxedStrategy<ScalarFieldElement> {
    let modulus_be = modulus_id.modulus_be_bytes();
    let zero = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    let mut one = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    one[SCALAR_FIELD_BYTE_LENGTH.saturating_sub(1)] = 1_u8;
    let max_reduced = subtract_be_bytes(modulus_be, one);

    let interior_arm = any::<[u8; SCALAR_FIELD_BYTE_LENGTH]>()
        .prop_map(move |raw| reduce_be_mod_prime(raw, modulus_be))
        .boxed();

    prop_oneof![Just(zero), Just(one), Just(max_reduced), interior_arm]
        .prop_map(move |canonical_be_bytes| {
            ScalarFieldElement::try_new(ScalarFieldElementConstructorParams {
                modulus_id,
                canonical_be_bytes,
            })
            .expect("reduced [0, r) 32-byte big-endian value satisfies ScalarFieldElement")
        })
        .boxed()
}

pub(super) fn subtract_be_bytes(
    lhs: [u8; SCALAR_FIELD_BYTE_LENGTH],
    rhs: [u8; SCALAR_FIELD_BYTE_LENGTH],
) -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
    let mut out = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    let mut borrow: u16 = 0;
    for rev_offset in 0..SCALAR_FIELD_BYTE_LENGTH {
        let idx = (SCALAR_FIELD_BYTE_LENGTH.saturating_sub(1)).saturating_sub(rev_offset);
        let lhs_word = u16::from(lhs[idx]);
        let rhs_plus_borrow = u16::from(rhs[idx]).saturating_add(borrow);
        if lhs_word >= rhs_plus_borrow {
            let diff = lhs_word.saturating_sub(rhs_plus_borrow);
            out[idx] = u8::try_from(diff).expect("non-negative byte difference fits in u8");
            borrow = 0;
        } else {
            let lifted = lhs_word.saturating_add(256);
            let diff = lifted.saturating_sub(rhs_plus_borrow);
            out[idx] = u8::try_from(diff).expect("borrowed byte difference fits in u8");
            borrow = 1;
        }
    }
    out
}

pub(super) fn reduce_be_mod_prime(
    mut candidate: [u8; SCALAR_FIELD_BYTE_LENGTH],
    modulus_be: [u8; SCALAR_FIELD_BYTE_LENGTH],
) -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
    while candidate >= modulus_be {
        candidate = subtract_be_bytes(candidate, modulus_be);
    }
    candidate
}

pub(super) fn sample_min_frame_for_schema(schema: &FieldFrameSchema) -> FieldFrame {
    let fields = schema
        .descriptors()
        .iter()
        .map(|descriptor| match *descriptor {
            FieldDescriptor::Bool => FieldValue::Bool(false),
            FieldDescriptor::Uint8 => FieldValue::Uint8(0),
            FieldDescriptor::Uint16 => FieldValue::Uint16(0),
            FieldDescriptor::Uint32 => FieldValue::Uint32(0),
            FieldDescriptor::Uint64 => FieldValue::Uint64(0),
            FieldDescriptor::Uint256 => FieldValue::Uint256([0_u8; 32]),
            FieldDescriptor::Bytes20 => FieldValue::Bytes20([0_u8; 20]),
            FieldDescriptor::Bytes32 => FieldValue::Bytes32([0_u8; 32]),
            FieldDescriptor::Bytes64 => FieldValue::Bytes64([0_u8; 64]),
            FieldDescriptor::Bytes(bounds) => FieldValue::Bytes(vec![0_u8; bounds.min_bytes]),
        })
        .collect();
    FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("min-boundary sample satisfies FieldFrame invariants")
}

pub(super) fn sample_max_frame_for_schema(schema: &FieldFrameSchema) -> FieldFrame {
    let cap_per_dynamic = schema.max_encoded_bytes().checked_div(4).unwrap_or(0);
    let fields = schema
        .descriptors()
        .iter()
        .map(|descriptor| match *descriptor {
            FieldDescriptor::Bool => FieldValue::Bool(true),
            FieldDescriptor::Uint8 => FieldValue::Uint8(u8::MAX),
            FieldDescriptor::Uint16 => FieldValue::Uint16(u16::MAX),
            FieldDescriptor::Uint32 => FieldValue::Uint32(u32::MAX),
            FieldDescriptor::Uint64 => FieldValue::Uint64(u64::MAX),
            FieldDescriptor::Uint256 => FieldValue::Uint256([0xFF_u8; 32]),
            FieldDescriptor::Bytes20 => FieldValue::Bytes20([0xFF_u8; 20]),
            FieldDescriptor::Bytes32 => FieldValue::Bytes32([0xFF_u8; 32]),
            FieldDescriptor::Bytes64 => FieldValue::Bytes64([0xFF_u8; 64]),
            FieldDescriptor::Bytes(bounds) => {
                let target_len = bounds.max_bytes.min(cap_per_dynamic).max(bounds.min_bytes);
                FieldValue::Bytes(vec![0xAB_u8; target_len])
            }
        })
        .collect();
    FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("max-boundary sample satisfies FieldFrame invariants")
}

pub(super) fn default_scalar_hash_conformance_schemas() -> Vec<FieldFrameSchema> {
    vec![
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bool,
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint16,
                FieldDescriptor::Uint32,
                FieldDescriptor::Uint64,
                FieldDescriptor::Uint256,
                FieldDescriptor::Bytes20,
                FieldDescriptor::Bytes32,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: 0,
                    max_bytes: 64,
                }),
            ]),
            max_encoded_bytes: Some(4096),
        }),
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: 1,
                    max_bytes: 48,
                }),
                FieldDescriptor::Uint256,
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: 0,
                    max_bytes: 33,
                }),
            ]),
            max_encoded_bytes: Some(2048),
        }),
    ]
}

pub(super) fn in_folder_scalar_hash_regression_cases() -> Vec<ScalarHashConformanceRegressionCase> {
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: 48,
            }),
        ]),
        max_encoded_bytes: Some(2048),
    });
    let min_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("!")),
    });
    let max_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some("~".repeat(MAX_SCALAR_HASH_DOMAIN_TAG_BYTES)),
    });
    let hierarchical_tag =
        build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
            tag: Some(String::from(
                "chaintorrent/v1/hash-to-scalar/regression/transcript",
            )),
        });

    vec![
        ScalarHashConformanceRegressionCase {
            modulus_id: ScalarFieldModulusId::Bn254,
            domain_tag: min_tag,
            raw_bytes: Vec::new(),
            schema: schema.clone(),
            frame: build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Bool(false),
                    FieldValue::Uint64(0),
                    FieldValue::Bytes32([0x00_u8; 32]),
                    FieldValue::Bytes(Vec::new()),
                ]),
            }),
        },
        ScalarHashConformanceRegressionCase {
            modulus_id: ScalarFieldModulusId::Bls12381,
            domain_tag: max_tag,
            raw_bytes: vec![0xFF_u8; 64],
            schema: schema.clone(),
            frame: build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Bool(true),
                    FieldValue::Uint64(u64::MAX),
                    FieldValue::Bytes32([0xFF_u8; 32]),
                    FieldValue::Bytes(vec![0xA5_u8; 33]),
                ]),
            }),
        },
        ScalarHashConformanceRegressionCase {
            modulus_id: ScalarFieldModulusId::Bn254,
            domain_tag: hierarchical_tag.clone(),
            raw_bytes: vec![0x00, 0x01, 0x02, 0x03, 0x7F, 0x80, 0xFE, 0xFF],
            schema: schema.clone(),
            frame: build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Bool(true),
                    FieldValue::Uint64(0x0102_0304_0506_0708),
                    FieldValue::Bytes32([0x5C_u8; 32]),
                    FieldValue::Bytes(vec![0x11_u8; 17]),
                ]),
            }),
        },
        ScalarHashConformanceRegressionCase {
            modulus_id: ScalarFieldModulusId::Bls12381,
            domain_tag: hierarchical_tag,
            raw_bytes: vec![0x42_u8; 32],
            schema,
            frame: build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Bool(false),
                    FieldValue::Uint64(99),
                    FieldValue::Bytes32([0x33_u8; 32]),
                    FieldValue::Bytes(vec![0x99_u8; 48]),
                ]),
            }),
        },
    ]
}
