//! Multi-sample seeded `proptest` valid-form builders (`arb_*_for_form` and `arb_*`) across all six single-family boundary products in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    EIP712_HASH_BYTES, IntentNonceConstructorParamsOverrides,
    VoucherNonceConstructorParamsOverrides, build_intent_nonce, build_voucher_nonce,
};
use protocol_products::key_commitment::{
    COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES, COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ED25519_PUBLIC_KEY_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES,
    ReplayKeyingModeIdentifier, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId,
};

use super::interface::{
    DigitalSignatureFormDescriptor, MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
    MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, MIN_SIGNATURE_MESSAGE_BYTES, SignatureContextPolicy,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureReplayBinding, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};
use super::interface_error::{
    DigitalSignatureProductStrategy, InternalByteVecStrategy, SignatureMessageProductStrategy,
    SignatureVerificationProductStrategy, SigningKeyProductStrategy,
    SingleUseSigningMaterialStrategy, VerifyingKeyProductStrategy,
};
use super::interface_products::{
    CompositeComponentKeyCommitments, DigitalSignatureConstructorParams, DigitalSignatureProduct,
    DigitalSignatureView, SignatureMessageConstructorParams, SignatureMessageProduct,
    SignatureMessageView, SignatureVerificationConstructorParams, SignatureVerificationProduct,
    SignatureVerificationView, SigningKeyConstructorParams, SigningKeyProduct, SigningKeyView,
    SingleUseSigningMaterial, VerifyingKeyConstructorParams, VerifyingKeyProduct, VerifyingKeyView,
};

pub(super) fn arb_non_zero_bytes64() -> BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let mut low = [0_u8; BYTES64_IDENTIFIER_BYTES];
    low[BYTES64_IDENTIFIER_BYTES - 1] = 1_u8;
    let mut high = [0_u8; BYTES64_IDENTIFIER_BYTES];
    high[0] = 0x80_u8;
    let max = [u8::MAX; BYTES64_IDENTIFIER_BYTES];
    let interior = (
        0_usize..BYTES64_IDENTIFIER_BYTES,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), BYTES64_IDENTIFIER_BYTES),
    )
        .prop_map(|(idx, nz, raw)| {
            let mut arr = [0_u8; BYTES64_IDENTIFIER_BYTES];
            arr.copy_from_slice(&raw);
            arr[idx] = nz;
            arr
        });
    prop_oneof![Just(low), Just(high), Just(max), interior].boxed()
}

pub(super) fn arb_non_zero_vec_exact(len: usize) -> InternalByteVecStrategy {
    let mut low = vec![0_u8; len];
    low[len - 1] = 1_u8;
    let max = vec![u8::MAX; len];
    let interior = (
        0_usize..len,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), len),
    )
        .prop_map(|(idx, nz, mut buf)| {
            buf[idx] = nz;
            buf
        });
    prop_oneof![Just(low), Just(max), interior].boxed()
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CommitmentBundleSample {
    pub(super) outer: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) components: Option<CompositeComponentKeyCommitments>,
}

pub(super) fn arb_commitment_bundle(
    isolation: SignatureKeyUsageIsolation,
) -> BoxedStrategy<CommitmentBundleSample> {
    match isolation {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => arb_non_zero_bytes64()
            .prop_map(|outer| CommitmentBundleSample {
                outer,
                components: None,
            })
            .boxed(),
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => (
            arb_non_zero_bytes64(),
            arb_non_zero_bytes64(),
            arb_non_zero_bytes64(),
        )
            .prop_map(|(outer, mut mldsa, mut p384)| {
                if mldsa == outer {
                    mldsa[0] = mldsa[0].wrapping_add(1).max(1);
                }
                if p384 == outer || p384 == mldsa {
                    p384[0] = outer[0].wrapping_add(2).max(1);
                    if p384 == mldsa {
                        p384[1] = mldsa[1].wrapping_add(1).max(1);
                    }
                }
                CommitmentBundleSample {
                    outer,
                    components: Some(CompositeComponentKeyCommitments {
                        mldsa_component_commitment: mldsa,
                        p384_component_commitment: p384,
                    }),
                }
            })
            .boxed(),
    }
}

pub(super) fn arb_replay_binding_for_layer(
    layer_role: SignatureLayerRole,
) -> BoxedStrategy<SignatureReplayBinding> {
    match layer_role.required_replay_keying_mode() {
        None => Just(SignatureReplayBinding::LayerScopedNoCounter).boxed(),
        Some(ReplayKeyingModeIdentifier::IntentCounter) => {
            prop_oneof![Just(0_u64), Just(1_u64), Just(u64::MAX), 2_u64..u64::MAX]
                .prop_map(|counter| {
                    SignatureReplayBinding::ExplicitIntentCounter(build_intent_nonce(
                        IntentNonceConstructorParamsOverrides {
                            replay_mode: None,
                            counter: Some(counter),
                        },
                    ))
                })
                .boxed()
        }
        Some(ReplayKeyingModeIdentifier::VoucherIdentifier) => {
            prop_oneof![Just(1_u64), Just(u64::MAX), 2_u64..u64::MAX]
                .prop_map(|nonce| {
                    SignatureReplayBinding::ExplicitVoucherIdentifier(build_voucher_nonce(
                        VoucherNonceConstructorParamsOverrides {
                            replay_mode: None,
                            nonce: Some(nonce),
                        },
                    ))
                })
                .boxed()
        }
        Some(ReplayKeyingModeIdentifier::RotationCounter) => {
            prop_oneof![Just(1_u64), Just(u64::MAX), 2_u64..u64::MAX]
                .prop_map(SignatureReplayBinding::ExplicitRotationCounter)
                .boxed()
        }
    }
}

pub(super) fn arb_domain_context_for_policy(
    policy: SignatureContextPolicy,
) -> InternalByteVecStrategy {
    match policy {
        SignatureContextPolicy::EmptyExternalStandard => Just(Vec::new()).boxed(),
        SignatureContextPolicy::RequiredNonEmpty => prop_oneof![
            collection::vec(any::<u8>(), MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES),
            collection::vec(any::<u8>(), MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES),
            collection::vec(any::<u8>(), 2..MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,),
        ]
        .boxed(),
    }
}

pub(super) fn arb_message_payload_bytes_for_form(
    form_descriptor: SignatureMessageFormDescriptor,
) -> InternalByteVecStrategy {
    match form_descriptor {
        SignatureMessageFormDescriptor::BaseChainEip712DigestIntent => prop_oneof![
            Just(vec![0_u8; EIP712_HASH_BYTES]),
            Just(vec![u8::MAX; EIP712_HASH_BYTES]),
            collection::vec(any::<u8>(), EIP712_HASH_BYTES),
        ]
        .boxed(),
        SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
        | SignatureMessageFormDescriptor::DidRfc9964EmptyContext
        | SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext
        | SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
        | SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext
        | SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext
        | SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext
        | SignatureMessageFormDescriptor::UpstreamIngestEmptyContext
        | SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext => prop_oneof![
            collection::vec(any::<u8>(), MIN_SIGNATURE_MESSAGE_BYTES),
            collection::vec(any::<u8>(), 2..=512),
            collection::vec(any::<u8>(), 513..=4_096),
        ]
        .boxed(),
    }
}

fn arb_public_key_bytes_for_scheme(scheme_id: SignatureSchemeId) -> InternalByteVecStrategy {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => arb_non_zero_vec_exact(ML_DSA_87_PUBLIC_KEY_BYTES),
        SignatureSchemeId::MlDsa65 => arb_non_zero_vec_exact(ML_DSA_65_PUBLIC_KEY_BYTES),
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
            arb_non_zero_vec_exact(COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES)
        }
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
            arb_non_zero_vec_exact(COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES)
        }
        SignatureSchemeId::Ed25519 => arb_non_zero_vec_exact(ED25519_PUBLIC_KEY_BYTES),
        SignatureSchemeId::Secp256k1 => prop_oneof![
            arb_non_zero_vec_exact(SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES),
            arb_non_zero_vec_exact(SECP256K1_RAW_PUBLIC_KEY_BYTES),
            arb_non_zero_vec_exact(SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES),
        ]
        .boxed(),
        SignatureSchemeId::EcdsaP256 => prop_oneof![
            arb_non_zero_vec_exact(ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES),
            arb_non_zero_vec_exact(ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES),
        ]
        .boxed(),
        SignatureSchemeId::EcdsaP384 => prop_oneof![
            arb_non_zero_vec_exact(ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES),
            arb_non_zero_vec_exact(ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES),
        ]
        .boxed(),
    }
}

/// Multi-sample seeded `proptest` valid-form builder for [`SigningKeyProduct`] under `form_descriptor`.
pub fn arb_signing_key_product_for_form(
    form_descriptor: SigningKeyFormDescriptor,
) -> SigningKeyProductStrategy {
    let scheme_id = form_descriptor.scheme_id();
    let usage_isolation = form_descriptor.usage_isolation();
    let key_len = form_descriptor.key_byte_length();
    let raw_secret_form = form_descriptor.raw_key_secret_form_descriptor();
    (
        arb_commitment_bundle(usage_isolation),
        arb_non_zero_vec_exact(key_len),
    )
        .prop_map(move |(bundle, key_bytes)| {
            let signing_key_material =
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(raw_secret_form),
                    secret_bytes: Some(key_bytes),
                });
            SigningKeyProduct::try_new(SigningKeyConstructorParams {
                form_descriptor,
                view: SigningKeyView {
                    scheme_id,
                    usage_isolation,
                    public_key_commitment: bundle.outer,
                    composite_component_commitments: bundle.components,
                    signing_key_material,
                },
            })
            .expect("valid SigningKeyProduct strategy sample satisfies all invariants")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder spanning all closed [`SigningKeyFormDescriptor`] variants.
pub fn arb_signing_key_product() -> SigningKeyProductStrategy {
    Union::new(
        SigningKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_signing_key_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder for move-only [`SingleUseSigningMaterial`] under `form_descriptor`.
pub fn arb_single_use_signing_material_for_form(
    form_descriptor: SigningKeyFormDescriptor,
) -> SingleUseSigningMaterialStrategy {
    let scheme_id = form_descriptor.scheme_id();
    let usage_isolation = form_descriptor.usage_isolation();
    let key_len = form_descriptor.key_byte_length();
    let raw_secret_form = form_descriptor.raw_key_secret_form_descriptor();
    (
        arb_commitment_bundle(usage_isolation),
        arb_non_zero_vec_exact(key_len),
    )
        .prop_map(move |(bundle, key_bytes)| {
            let signing_key_material =
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(raw_secret_form),
                    secret_bytes: Some(key_bytes),
                });
            SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
                form_descriptor,
                view: SigningKeyView {
                    scheme_id,
                    usage_isolation,
                    public_key_commitment: bundle.outer,
                    composite_component_commitments: bundle.components,
                    signing_key_material,
                },
            })
            .expect("valid SingleUseSigningMaterial strategy sample satisfies all invariants")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder spanning all closed [`SigningKeyFormDescriptor`] variants for [`SingleUseSigningMaterial`].
pub fn arb_single_use_signing_material() -> SingleUseSigningMaterialStrategy {
    Union::new(
        SigningKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_single_use_signing_material_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder for [`VerifyingKeyProduct`] under `form_descriptor`.
pub fn arb_verifying_key_product_for_form(
    form_descriptor: VerifyingKeyFormDescriptor,
) -> VerifyingKeyProductStrategy {
    let scheme_id = form_descriptor.scheme_id();
    let usage_isolation = form_descriptor.usage_isolation();
    (
        arb_commitment_bundle(usage_isolation),
        arb_public_key_bytes_for_scheme(scheme_id),
    )
        .prop_map(move |(bundle, public_key_bytes)| {
            VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
                form_descriptor,
                view: VerifyingKeyView {
                    scheme_id,
                    usage_isolation,
                    key_commitment: bundle.outer,
                    composite_component_commitments: bundle.components,
                    public_key_bytes,
                },
            })
            .expect("valid VerifyingKeyProduct strategy sample satisfies all invariants")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder spanning all closed [`VerifyingKeyFormDescriptor`] variants.
pub fn arb_verifying_key_product() -> VerifyingKeyProductStrategy {
    Union::new(
        VerifyingKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_verifying_key_product_for_form),
    )
    .boxed()
}

fn arb_admitted_message_form_for_scheme(
    scheme_id: SignatureSchemeId,
) -> BoxedStrategy<SignatureMessageFormDescriptor> {
    let admitted: Vec<BoxedStrategy<SignatureMessageFormDescriptor>> =
        SignatureMessageFormDescriptor::ALL
            .into_iter()
            .filter(|msg_form| msg_form.admits_scheme(scheme_id))
            .map(|msg_form| Just(msg_form).boxed())
            .collect();
    Union::new(admitted).boxed()
}

fn arb_signature_bytes_for_form(form: DigitalSignatureFormDescriptor) -> InternalByteVecStrategy {
    let bounds = form.signature_byte_bounds();
    let min_b = bounds.min_bytes();
    let max_b = bounds.max_bytes();
    if min_b == max_b {
        arb_non_zero_vec_exact(min_b)
    } else if max_b == min_b + 1 {
        prop_oneof![arb_non_zero_vec_exact(min_b), arb_non_zero_vec_exact(max_b)].boxed()
    } else {
        let interior = ((min_b + 1)..max_b).prop_flat_map(arb_non_zero_vec_exact);
        prop_oneof![
            arb_non_zero_vec_exact(min_b),
            arb_non_zero_vec_exact(max_b),
            interior,
        ]
        .boxed()
    }
}

/// Multi-sample seeded `proptest` valid-form builder for [`SignatureMessageProduct`] under `form_descriptor`.
pub fn arb_signature_message_product_for_form(
    form_descriptor: SignatureMessageFormDescriptor,
) -> SignatureMessageProductStrategy {
    let layer_role = form_descriptor.layer_role();
    let context_policy = form_descriptor.context_policy();
    (
        arb_domain_context_for_policy(context_policy),
        arb_replay_binding_for_layer(layer_role),
        arb_message_payload_bytes_for_form(form_descriptor),
    )
        .prop_map(move |(domain_context, replay_binding, message_bytes)| {
            SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
                form_descriptor,
                view: SignatureMessageView {
                    layer_role,
                    context_policy,
                    domain_context,
                    replay_binding,
                    message_bytes,
                },
            })
            .expect("valid SignatureMessageProduct strategy sample satisfies all invariants")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder spanning all closed [`SignatureMessageFormDescriptor`] variants.
pub fn arb_signature_message_product() -> SignatureMessageProductStrategy {
    Union::new(
        SignatureMessageFormDescriptor::ALL
            .into_iter()
            .map(arb_signature_message_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder for [`DigitalSignatureProduct`] under `form_descriptor`.
pub fn arb_digital_signature_product_for_form(
    form_descriptor: DigitalSignatureFormDescriptor,
) -> DigitalSignatureProductStrategy {
    let scheme_id = form_descriptor.scheme_id();
    let usage_isolation = form_descriptor.usage_isolation();
    (
        arb_admitted_message_form_for_scheme(scheme_id),
        arb_non_zero_bytes64(),
        arb_signature_bytes_for_form(form_descriptor),
    )
        .prop_map(move |(msg_form, signer_key_commitment, signature_bytes)| {
            DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
                form_descriptor,
                view: DigitalSignatureView {
                    scheme_id,
                    usage_isolation,
                    layer_role: msg_form.layer_role(),
                    context_policy: msg_form.context_policy(),
                    signer_key_commitment,
                    signature_bytes,
                },
            })
            .expect("valid DigitalSignatureProduct strategy sample satisfies all invariants")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder spanning all closed [`DigitalSignatureFormDescriptor`] variants.
pub fn arb_digital_signature_product() -> DigitalSignatureProductStrategy {
    Union::new(
        DigitalSignatureFormDescriptor::ALL
            .into_iter()
            .map(arb_digital_signature_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder for [`SignatureVerificationProduct`] under `form_descriptor`.
pub fn arb_signature_verification_product_for_form(
    form_descriptor: SignatureVerificationFormDescriptor,
) -> SignatureVerificationProductStrategy {
    let scheme_id = form_descriptor.scheme_id();
    arb_admitted_message_form_for_scheme(scheme_id)
        .prop_flat_map(move |msg_form| {
            let layer_role = msg_form.layer_role();
            let context_policy = msg_form.context_policy();
            (
                arb_non_zero_bytes64(),
                arb_replay_binding_for_layer(layer_role),
            )
                .prop_map(move |(verified_key_commitment, replay_binding)| {
                    SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
                        form_descriptor,
                        view: SignatureVerificationView {
                            scheme_id,
                            layer_role,
                            context_policy,
                            verified_key_commitment,
                            replay_binding,
                        },
                    })
                    .expect(
                        "valid SignatureVerificationProduct strategy sample satisfies all invariants",
                    )
                })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder spanning all closed [`SignatureVerificationFormDescriptor`] variants.
pub fn arb_signature_verification_product() -> SignatureVerificationProductStrategy {
    Union::new(
        SignatureVerificationFormDescriptor::ALL
            .into_iter()
            .map(arb_signature_verification_product_for_form),
    )
    .boxed()
}
