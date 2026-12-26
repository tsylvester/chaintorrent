//! Unit tests and concrete-specific cryptographic keypair derivation helpers for deterministic `RFC 6979` `secp256k1` concrete construction, accessors, ordering, and dynamic dispatch (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{KEY_COMMITMENT_DOMAIN_TAG, SignatureSchemeId};
use signature_port::declaration::SignatureIdentifier;
use signature_port::port::ISignaturePort;
use tiny_keccak::{CShake, Hasher};

use crate::concrete::{
    SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES, SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG,
    Secp256k1Concrete, Secp256k1ConcreteOverrides, Secp256k1ConcreteParams,
    Secp256k1ConcreteParamsOverrides, build_secp256k1_concrete, build_secp256k1_concrete_params,
};
use crate::declaration::{
    SECP256K1_COLLABORATOR_SET, SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SIGNING_KEY_SCALAR_BYTES,
    Secp256k1DeclarationOverrides, build_secp256k1_declaration,
};

const SECP256K1_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn poll_ready<T>(mut fut: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("pure in-process secp256k1 future must complete immediately"),
    }
}

pub(super) fn draw_seeded<T: std::fmt::Debug>(
    seed: [u8; 32],
    strategy: proptest::strategy::BoxedStrategy<T>,
) -> T {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    strategy
        .new_tree(&mut runner)
        .expect("seeded proptest value tree")
        .current()
}

pub(super) fn compute_test_key_commitment(
    public_key_bytes: &[u8],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let preimage = SignatureSchemeId::Secp256k1
        .frame_commitment_preimage(public_key_bytes)
        .expect("secp256k1 public key preimage frames");
    let mut hasher = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    hasher.update(&preimage);
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    hasher.finalize(&mut out);
    out
}

pub(super) fn negate_s_mod_n(low_s: &[u8]) -> [u8; 32] {
    let mut high_s = [0_u8; 32];
    let mut borrow: i16 = 0;
    for idx in (0..32).rev() {
        let diff = i16::from(SECP256K1_ORDER_N[idx])
            .wrapping_sub(i16::from(low_s[idx]))
            .wrapping_sub(borrow);
        if diff < 0 {
            high_s[idx] = u8::try_from(diff.wrapping_add(256)).expect("byte in 0..256");
            borrow = 1;
        } else {
            high_s[idx] = u8::try_from(diff).expect("byte in 0..256");
            borrow = 0;
        }
    }
    high_s
}

#[derive(Clone)]
pub(super) struct Secp256k1TestKeypair {
    pub(super) scalar_bytes: [u8; SECP256K1_SIGNING_KEY_SCALAR_BYTES],
    pub(super) compressed_pk: Vec<u8>,
    pub(super) raw_xy_pk: Vec<u8>,
    pub(super) uncompressed_pk: Vec<u8>,
    pub(super) compressed_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) raw_xy_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) uncompressed_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

impl Secp256k1TestKeypair {
    pub(super) fn from_scalar(scalar_bytes: [u8; SECP256K1_SIGNING_KEY_SCALAR_BYTES]) -> Self {
        let sk = k256::ecdsa::SigningKey::from_slice(&scalar_bytes).expect("valid test scalar");
        let vk = sk.verifying_key();
        let compressed_pk = vk.to_sec1_point(true).as_bytes().to_vec();
        let uncompressed_pk = vk.to_sec1_point(false).as_bytes().to_vec();
        let raw_xy_pk = uncompressed_pk[1..].to_vec();
        let compressed_commitment = compute_test_key_commitment(&compressed_pk);
        let raw_xy_commitment = compute_test_key_commitment(&raw_xy_pk);
        let uncompressed_commitment = compute_test_key_commitment(&uncompressed_pk);
        Self {
            scalar_bytes,
            compressed_pk,
            raw_xy_pk,
            uncompressed_pk,
            compressed_commitment,
            raw_xy_commitment,
            uncompressed_commitment,
        }
    }
}

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-NEW-SECP256K1-CONCRETE, BRANCH-CONCRETE-DECLARATION-AND-SETTINGS-ACCESS, BRANCH-CONCRETE-PARAMS-TOTAL-ORDER
/// Contract: Secp256k1Concrete::new seals Secp256k1Declaration with zero mutable state or entropy collaborators, exposes exact settings/declaration/member_declaration projections, satisfies Send + Sync + 'static, and Secp256k1ConcreteParams orders deterministically under Ord consistent with Eq and BTreeSet membership.
/// Arrange: admitted Secp256k1Declaration and builders for Secp256k1ConcreteParams and Secp256k1Concrete.
/// Act: compare Secp256k1ConcreteParams values in a BTreeSet, construct Secp256k1Concrete via ::new and build_secp256k1_concrete, and inspect constants and accessors.
/// Assert: constants match exact wire values, params compare Equal and deduplicate in BTreeSet, Send + Sync + 'static holds, and settings()/declaration()/member_declaration() match the sealed declaration.
#[test]
fn concrete_constructor_accessors_constants_and_params_total_order() {
    // Arrange
    assert_send_sync_static::<Secp256k1Concrete>();
    assert_send_sync_static::<Secp256k1ConcreteParams>();
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let params_a = build_secp256k1_concrete_params(Secp256k1ConcreteParamsOverrides {
        declaration: Some(declaration.clone()),
    });
    let params_b = build_secp256k1_concrete_params(Secp256k1ConcreteParamsOverrides::default());

    // Act
    let cmp_order = params_a.cmp(&params_b);
    let unique_params = BTreeSet::from([params_a.clone(), params_b]);
    let concrete_direct = Secp256k1Concrete::new(params_a);
    let concrete_built = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let dyn_port: Arc<dyn ISignaturePort> = Arc::new(concrete_direct.clone());

    // Assert
    assert_eq!(SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG, b"CT-SECP256K1-CTX-V1");
    assert_eq!(
        SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES,
        [0_u8, 1_u8, 27_u8, 28_u8]
    );
    assert_eq!(cmp_order, Ordering::Equal);
    assert_eq!(unique_params.len(), 1);
    assert_eq!(concrete_direct, concrete_built);
    assert_eq!(concrete_direct.settings(), declaration.settings());
    assert_eq!(concrete_direct.declaration(), &declaration);
    assert_eq!(
        concrete_direct.member_declaration(),
        declaration.member_declaration()
    );
    assert_eq!(
        concrete_direct.member_declaration().member_identifier(),
        SECP256K1_MEMBER_IDENTIFIER
    );
    assert_eq!(
        concrete_direct.member_declaration().collaborator_set(),
        SECP256K1_COLLABORATOR_SET
    );
    assert_eq!(
        concrete_direct.member_declaration().member_identifier(),
        SignatureIdentifier::Secp256k1
    );
    assert_eq!(Arc::strong_count(&dyn_port), 1);
} // concrete_constructor_accessors_constants_and_params_total_order
