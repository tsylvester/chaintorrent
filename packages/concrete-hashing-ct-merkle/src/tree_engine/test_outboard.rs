//! Unit tests proving `BuildOutboard` across `0`-byte root leaves, single-leaf objects, power-of-two and
//! non-power-of-two multi-leaf trees, unkeyed `cSHAKE256-512` and keyed `KMAC256` modes, and capacity/length
//! refusals for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use tiny_keccak::{CShake, Hasher, Kmac};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_CSHAKE_FUNCTION_NAME,
    CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_IS_ROOT_FLAG_BYTE,
    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_BYTES, CT_MERKLE_LEAF_NODE_DOMAIN_BYTE,
    CT_MERKLE_MAX_OUTBOARD_BYTES, CT_MERKLE_NON_ROOT_FLAG_BYTE, CT_MERKLE_PARENT_NODE_BYTES,
    CT_MERKLE_PARENT_NODE_DOMAIN_BYTE, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
    CT_MERKLE_VERIFICATION_SECRET_BYTES,
};
use crate::error::CtMerkleError;

use super::execute_ct_merkle_tree_engine;
use super::interface::{
    CtMerkleBuildOutboardPayload, CtMerkleBuiltOutboard, ExecuteCtMerkleTreeEngineDeps,
    ExecuteCtMerkleTreeEngineParams, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};
use super::mock::{
    CtMerkleBuildOutboardPayloadOverrides, ExecuteCtMerkleTreeEngineDepsOverrides,
    ExecuteCtMerkleTreeEngineParamsOverrides, build_ct_merkle_build_outboard_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};
use super::test::deterministic_pattern;

fn reference_unkeyed_leaf(
    leaf_index: u64,
    is_root: bool,
    total_len: u64,
    bytes: &[u8],
) -> [u8; 64] {
    let mut h = CShake::v256(
        CT_MERKLE_CSHAKE_FUNCTION_NAME,
        CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
    );
    h.update(&[CT_MERKLE_LEAF_NODE_DOMAIN_BYTE]);
    if is_root {
        h.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
        h.update(&total_len.to_le_bytes());
    } else {
        h.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
    }
    h.update(&leaf_index.to_le_bytes());
    h.update(
        &u32::try_from(bytes.len())
            .expect("leaf fits u32")
            .to_le_bytes(),
    );
    h.update(bytes);
    let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
    h.finalize(&mut out);
    out
}

fn reference_unkeyed_parent(
    is_root: bool,
    total_len: u64,
    left: &[u8; 64],
    right: &[u8; 64],
) -> [u8; 64] {
    let mut h = CShake::v256(
        CT_MERKLE_CSHAKE_FUNCTION_NAME,
        CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
    );
    h.update(&[CT_MERKLE_PARENT_NODE_DOMAIN_BYTE]);
    if is_root {
        h.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
        h.update(&total_len.to_le_bytes());
    } else {
        h.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
    }
    h.update(left);
    h.update(right);
    let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
    h.finalize(&mut out);
    out
}

fn reference_keyed_leaf(
    verification_secret: &[u8],
    leaf_index: u64,
    is_root: bool,
    total_len: u64,
    bytes: &[u8],
) -> [u8; 64] {
    let mut tree_key = [0_u8; CT_MERKLE_DERIVED_TREE_KEY_BYTES];
    let mut kdf = Kmac::v256(verification_secret, CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION);
    kdf.update(b"");
    kdf.finalize(&mut tree_key);

    let mut h = Kmac::v256(&tree_key, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION);
    h.update(&[CT_MERKLE_LEAF_NODE_DOMAIN_BYTE]);
    if is_root {
        h.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
        h.update(&total_len.to_le_bytes());
    } else {
        h.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
    }
    h.update(&leaf_index.to_le_bytes());
    h.update(
        &u32::try_from(bytes.len())
            .expect("leaf fits u32")
            .to_le_bytes(),
    );
    h.update(bytes);
    let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
    h.finalize(&mut out);
    out
}

pub(super) fn run_build_outboard(
    deps: &ExecuteCtMerkleTreeEngineDeps,
    params: ExecuteCtMerkleTreeEngineParams,
    payload: CtMerkleBuildOutboardPayload<'_>,
) -> CtMerkleBuiltOutboard {
    let ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(built) =
        execute_ct_merkle_tree_engine(
            deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::BuildOutboard(payload),
        )
        .expect("valid BuildOutboard succeeds")
    else {
        panic!("expected BuiltOutboard return variant");
    };
    built
}

/// Covers: CR-02@v2, EC-02, BRANCH-BUILD-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED
/// Contract: BuildOutboard refuses declared_total_bytes disagreeing with object_bytes.len() with ObjectLengthMismatch and refuses declared_total_bytes exceeding CT_MERKLE_MAX_OUTBOARD_BYTES with OutboardExceedsCapacity.
/// Arrange: a 128-byte object paired with declared_total_bytes 256, and an empty object paired with declared_total_bytes for 16_377 leaves (requiring 2_096_136 outboard bytes > CT_MERKLE_MAX_OUTBOARD_BYTES).
/// Act: dispatch both BuildOutboard payloads through execute_ct_merkle_tree_engine.
/// Assert: the first returns Err(CtMerkleError::ObjectLengthMismatch) and the second returns Err(CtMerkleError::OutboardExceedsCapacity).
#[test]
fn build_outboard_refuses_object_length_mismatch_and_capacity_overflow() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let object_bytes = deterministic_pattern(128, 0x11);
    let oversized_leaves: u64 = 16_377;
    let oversized_total_bytes =
        oversized_leaves * u64::try_from(CT_MERKLE_LEAF_BYTES).expect("fits");
    let expected_oversized_outboard =
        usize::try_from(oversized_leaves - 1).expect("fits") * CT_MERKLE_PARENT_NODE_BYTES + 8;
    let mismatch_payload =
        ExecuteCtMerkleTreeEnginePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            None,
            &object_bytes,
            CtMerkleBuildOutboardPayloadOverrides {
                declared_total_bytes: Some(256),
                ..Default::default()
            },
        ));
    let capacity_payload =
        ExecuteCtMerkleTreeEnginePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            None,
            b"",
            CtMerkleBuildOutboardPayloadOverrides {
                declared_total_bytes: Some(oversized_total_bytes),
                ..Default::default()
            },
        ));

    // Act
    let mismatch_result = execute_ct_merkle_tree_engine(&deps, params, mismatch_payload);
    let capacity_result = execute_ct_merkle_tree_engine(&deps, params, capacity_payload);

    // Assert
    assert_eq!(
        mismatch_result,
        Err(CtMerkleError::ObjectLengthMismatch {
            declared_total_bytes: 256,
            actual_object_bytes: 128,
        })
    );
    assert_eq!(
        capacity_result,
        Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: expected_oversized_outboard,
        })
    );
} // build_outboard_refuses_object_length_mismatch_and_capacity_overflow

/// Covers: CR-02@v2, SW-04, BRANCH-BUILD-OUTBOARD-ZERO-BYTE-AND-SINGLE-LEAF
/// Contract: BuildOutboard hashes 0-byte and single-leaf (<= 4_096 B) objects as single root leaves with u64le(total_byte_length) length binding under UnkeyedCshake256_512 and KeyedKmac256_512, emitting non-zero roots and 8-byte outboards.
/// Arrange: 0-byte, 17-byte, and 4_096-byte inputs alongside a 32-byte VerificationSecret and independent tiny-keccak reference leaf hashes.
/// Act: dispatch BuildOutboard for each case under unkeyed and keyed modes.
/// Assert: returned roots match the independent reference hashes (and keyed != unkeyed, and 0-byte root is non-zero), total_leaf_count is 1, and outboard_bytes equals total_byte_length.to_le_bytes().
#[test]
fn build_outboard_commits_zero_byte_and_single_leaf_objects_matching_independent_reference() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        ..Default::default()
    });
    let empty: &[u8] = b"";
    let small = deterministic_pattern(17, 0x05);
    let full_leaf = deterministic_pattern(CT_MERKLE_LEAF_BYTES, 0x09);

    // Act
    let built_empty_unkeyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            empty,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let built_empty_keyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            Some(&secret),
            empty,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let built_small = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &small,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let built_full_keyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            Some(&secret),
            &full_leaf,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        built_empty_unkeyed.root.to_bytes(),
        reference_unkeyed_leaf(0, true, 0, empty)
    );
    assert_ne!(built_empty_unkeyed.root.to_bytes(), [0_u8; 64]);
    assert_eq!(built_empty_unkeyed.total_byte_length, 0);
    assert_eq!(built_empty_unkeyed.total_leaf_count, 1);
    assert_eq!(built_empty_unkeyed.outboard_bytes, 0_u64.to_le_bytes());

    assert_eq!(
        built_empty_keyed.root.to_bytes(),
        reference_keyed_leaf(secret.expose_secret_bytes(), 0, true, 0, empty)
    );
    assert_ne!(built_empty_keyed.root, built_empty_unkeyed.root);
    assert_eq!(built_empty_keyed.outboard_bytes, 0_u64.to_le_bytes());

    assert_eq!(
        built_small.root.to_bytes(),
        reference_unkeyed_leaf(0, true, 17, &small)
    );
    assert_eq!(built_small.total_leaf_count, 1);
    assert_eq!(built_small.outboard_bytes, 17_u64.to_le_bytes());

    assert_eq!(
        built_full_keyed.root.to_bytes(),
        reference_keyed_leaf(
            secret.expose_secret_bytes(),
            0,
            true,
            u64::try_from(CT_MERKLE_LEAF_BYTES).expect("fits"),
            &full_leaf
        )
    );
    assert_eq!(built_full_keyed.total_leaf_count, 1);
    assert_eq!(
        built_full_keyed.outboard_bytes,
        u64::try_from(CT_MERKLE_LEAF_BYTES)
            .expect("fits")
            .to_le_bytes()
    );
} // build_outboard_commits_zero_byte_and_single_leaf_objects_matching_independent_reference

/// Covers: CR-02@v2, SW-04, BRANCH-BUILD-OUTBOARD-MULTI-LEAF
/// Contract: BuildOutboard constructs left-balanced pre-order Bao outboards across power-of-two and non-power-of-two multi-leaf objects with exact 3.125% (8 + (leaves - 1) * 128) byte layout and exact CV_leaf/CV_parent domain separation.
/// Arrange: a 3-leaf non-power-of-two object (2 * 4096 + 333 = 8_525 B) with independently computed reference pre-order nodes and root, plus a 4-leaf (16_384 B) object under KeyedKmac256_512.
/// Act: dispatch BuildOutboard for both objects.
/// Assert: the 3-leaf root and entire 264-byte pre-order outboard match the independent reference byte-for-byte, and the 4-leaf keyed outboard has 3 * 128 + 8 = 392 bytes and differs from unkeyed.
#[test]
fn build_outboard_produces_exact_left_balanced_preorder_tree_for_multi_leaf_objects() {
    // Arrange
    let total_three_len = 2 * CT_MERKLE_LEAF_BYTES + 333;
    let total_three_u64 = u64::try_from(total_three_len).expect("fits");
    let three_leaf_obj = deterministic_pattern(total_three_len, 0x3A);
    let cv_l0 = reference_unkeyed_leaf(0, false, total_three_u64, &three_leaf_obj[0..4_096]);
    let cv_l1 = reference_unkeyed_leaf(1, false, total_three_u64, &three_leaf_obj[4_096..8_192]);
    let cv_l2 = reference_unkeyed_leaf(2, false, total_three_u64, &three_leaf_obj[8_192..]);
    let cv_left = reference_unkeyed_parent(false, total_three_u64, &cv_l0, &cv_l1);
    let expected_root = reference_unkeyed_parent(true, total_three_u64, &cv_left, &cv_l2);
    let mut expected_outboard = Vec::with_capacity(8 + 2 * CT_MERKLE_PARENT_NODE_BYTES);
    expected_outboard.extend_from_slice(&total_three_u64.to_le_bytes());
    expected_outboard.extend_from_slice(&cv_left);
    expected_outboard.extend_from_slice(&cv_l2);
    expected_outboard.extend_from_slice(&cv_l0);
    expected_outboard.extend_from_slice(&cv_l1);

    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let four_leaf_obj = deterministic_pattern(4 * CT_MERKLE_LEAF_BYTES, 0x77);
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        ..Default::default()
    });

    // Act
    let built_three = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &three_leaf_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let built_four_unkeyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &four_leaf_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let built_four_keyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            Some(&secret),
            &four_leaf_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(built_three.root.to_bytes(), expected_root);
    assert_eq!(built_three.total_byte_length, total_three_u64);
    assert_eq!(built_three.total_leaf_count, 3);
    assert_eq!(built_three.outboard_bytes, expected_outboard);
    assert_eq!(built_four_keyed.total_leaf_count, 4);
    assert_eq!(
        built_four_keyed.outboard_bytes.len(),
        8 + 3 * CT_MERKLE_PARENT_NODE_BYTES
    );
    assert_ne!(built_four_keyed.root, built_four_unkeyed.root);
} // build_outboard_produces_exact_left_balanced_preorder_tree_for_multi_leaf_objects
