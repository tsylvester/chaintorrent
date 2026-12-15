//! Multi-sample seeded `proptest` form builders (`arb_*`) for [`super`].

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    Bytes64Strategy, DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier,
    DidVerificationMethodEncoding, HandshakeKeyCommitmentFormDescriptor,
    MAX_DID_DOCUMENT_JCS_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    MULTICODEC_MLDSA65_PUB_CODE, MULTICODEC_MLDSA87_PUB_CODE, PqKeyCommitmentFormDescriptor,
    RawEncodingStrategy, SignatureSchemeId, StringStrategy, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsProfileDescriptorFormDescriptor,
};
use super::interface_error::{
    DidDocumentAnchorStrategy, HandshakeKeyCommitmentStrategy, PqKeyCommitmentStrategy,
    TlsProfileDescriptorStrategy,
};
use super::interface_products::{
    AkpDidDocumentAnchorView, DidDocumentAnchor, DidDocumentAnchorConstructorParams,
    DidDocumentAnchorView, HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentView, InitialPqKeyCommitmentView, MultikeyDidDocumentAnchorView,
    OnChainDidDocumentAnchorView, PinnedTlsProfileView, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView,
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParams, TlsProfileDescriptorView,
    WebPkiTlsProfileView,
};
use super::mock_did_and_tls::{canonical_akp_did_jcs, canonical_multikey_did_jcs};

const JCS_TOKEN_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn arb_non_zero_bytes64() -> Bytes64Strategy {
    let mut low_extreme = [0_u8; BYTES64_IDENTIFIER_BYTES];
    low_extreme[BYTES64_IDENTIFIER_BYTES.saturating_sub(1)] = 1_u8;
    let mut high_bit_extreme = [0_u8; BYTES64_IDENTIFIER_BYTES];
    high_bit_extreme[0] = 0x80_u8;
    let max_extreme = [u8::MAX; BYTES64_IDENTIFIER_BYTES];
    let interior = (0_usize..BYTES64_IDENTIFIER_BYTES).prop_flat_map(|non_zero_idx| {
        (1_u8..=u8::MAX).prop_flat_map(move |non_zero_byte| {
            collection::vec(any::<u8>(), BYTES64_IDENTIFIER_BYTES).prop_map(move |raw| {
                let mut arr = [0_u8; BYTES64_IDENTIFIER_BYTES];
                arr.copy_from_slice(&raw);
                arr[non_zero_idx] = non_zero_byte;
                arr
            })
        })
    });
    prop_oneof![
        Just(low_extreme),
        Just(high_bit_extreme),
        Just(max_extreme),
        interior,
    ]
    .boxed()
}

fn arb_non_zero_exact_vec(exact_len: usize) -> RawEncodingStrategy {
    let mut low_extreme = vec![0_u8; exact_len];
    if let Some(last) = low_extreme.last_mut() {
        *last = 1_u8;
    }
    let mut high_bit_extreme = vec![0_u8; exact_len];
    if let Some(first) = high_bit_extreme.first_mut() {
        *first = 0x80_u8;
    }
    let max_extreme = vec![u8::MAX; exact_len];
    let interior = (0_usize..exact_len).prop_flat_map(move |non_zero_idx| {
        (1_u8..=u8::MAX).prop_flat_map(move |non_zero_byte| {
            collection::vec(any::<u8>(), 32).prop_map(move |tile| {
                let mut buf = Vec::with_capacity(exact_len);
                for pos in 0..exact_len {
                    let tile_idx = pos.checked_rem(tile.len()).unwrap_or(0);
                    buf.push(tile[tile_idx]);
                }
                buf[non_zero_idx] = non_zero_byte;
                buf
            })
        })
    });
    prop_oneof![
        Just(low_extreme),
        Just(high_bit_extreme),
        Just(max_extreme),
        interior,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`HandshakeKeyCommitment`] under `form_descriptor`.
pub fn arb_handshake_key_commitment_for_form(
    form_descriptor: HandshakeKeyCommitmentFormDescriptor,
) -> HandshakeKeyCommitmentStrategy {
    let admitted_schemes: Vec<SignatureSchemeId> = SignatureSchemeId::ALL
        .into_iter()
        .filter(|scheme| form_descriptor.admits_scheme(*scheme))
        .collect();
    let scheme_count = admitted_schemes.len();
    (0_usize..scheme_count)
        .prop_flat_map(move |idx| {
            let scheme_id = admitted_schemes[idx];
            arb_non_zero_bytes64().prop_map(move |commitment| {
                HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
                    form_descriptor,
                    view: HandshakeKeyCommitmentView {
                        scheme_id,
                        commitment,
                    },
                })
                .expect("admitted SignatureSchemeId and non-zero commitment encode validly")
            })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`HandshakeKeyCommitmentFormDescriptor`] variant.
pub fn arb_handshake_key_commitment() -> HandshakeKeyCommitmentStrategy {
    let arms: Vec<HandshakeKeyCommitmentStrategy> = HandshakeKeyCommitmentFormDescriptor::ALL
        .into_iter()
        .map(arb_handshake_key_commitment_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`PqKeyCommitment`] under `form_descriptor`.
pub fn arb_pq_key_commitment_for_form(
    form_descriptor: PqKeyCommitmentFormDescriptor,
) -> PqKeyCommitmentStrategy {
    match form_descriptor {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => arb_non_zero_bytes64()
            .prop_map(|commitment| {
                PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
                    form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                        scheme_id: SignatureSchemeId::MlDsa87,
                        commitment,
                    }),
                })
                .expect("non-zero ML-DSA-87 initial PqKeyCommitment encodes validly")
            })
            .boxed(),
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            let nonce_strategy = prop_oneof![Just(1_u64), Just(u64::MAX), 1_u64..=u64::MAX].boxed();
            arb_non_zero_bytes64()
                .prop_flat_map(move |previous_commitment| {
                    let nonce_s = nonce_strategy.clone();
                    arb_non_zero_bytes64().prop_flat_map(move |candidate_new| {
                        let mut new_commitment = candidate_new;
                        if new_commitment == previous_commitment {
                            new_commitment[0] = new_commitment[0].wrapping_add(1);
                            if new_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                                new_commitment[0] = 1_u8;
                            }
                        }
                        let nonce_inner = nonce_s.clone();
                        nonce_inner.prop_flat_map(move |explicit_rotation_nonce| {
                            arb_non_zero_exact_vec(ML_DSA_87_PUBLIC_KEY_BYTES).prop_flat_map(
                                move |authorizing_mldsa87_public_key| {
                                    arb_non_zero_exact_vec(ML_DSA_87_SIGNATURE_BYTES).prop_map(
                                        move |mldsa87_self_signature| {
                                            PqKeyCommitment::try_new(
                                                PqKeyCommitmentConstructorParams {
                                                    form_descriptor:
                                                        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                                                    view: PqKeyCommitmentView::RotationGuarded(
                                                        RotationGuardedPqKeyCommitmentView {
                                                            scheme_id: SignatureSchemeId::MlDsa87,
                                                            previous_commitment,
                                                            new_commitment,
                                                            explicit_rotation_nonce,
                                                            authorizing_mldsa87_public_key:
                                                                authorizing_mldsa87_public_key
                                                                    .clone(),
                                                            mldsa87_self_signature,
                                                        },
                                                    ),
                                                },
                                            )
                                            .expect("valid rotation-guarded ML-DSA-87 PqKeyCommitment encodes validly")
                                        },
                                    )
                                },
                            )
                        })
                    })
                })
                .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`PqKeyCommitmentFormDescriptor`] variant.
pub fn arb_pq_key_commitment() -> PqKeyCommitmentStrategy {
    let arms: Vec<PqKeyCommitmentStrategy> = PqKeyCommitmentFormDescriptor::ALL
        .into_iter()
        .map(arb_pq_key_commitment_for_form)
        .collect();
    Union::new(arms).boxed()
}

fn arb_jcs_token(min_len: usize, max_len: usize) -> StringStrategy {
    collection::vec(0_usize..JCS_TOKEN_ALPHABET.len(), min_len..=max_len)
        .prop_map(|indices| {
            let bytes: Vec<u8> = indices
                .into_iter()
                .map(|idx| JCS_TOKEN_ALPHABET[idx])
                .collect();
            String::from_utf8(bytes).expect("ASCII token indices always form valid UTF-8")
        })
        .boxed()
}

fn arb_valid_akp_jcs_for_scheme(scheme: SignatureSchemeId) -> StringStrategy {
    let min_doc = canonical_akp_did_jcs(scheme, "A");
    let word_32_doc = canonical_akp_did_jcs(scheme, "ABCDEFGHIJKLMNOP");
    let word_33_doc = canonical_akp_did_jcs(scheme, "ABCDEFGHIJKLMNOPQ");
    let empty_base_len = canonical_akp_did_jcs(scheme, "").len();
    let max_doc = canonical_akp_did_jcs(
        scheme,
        &"K".repeat(MAX_DID_DOCUMENT_JCS_BYTES.saturating_sub(empty_base_len)),
    );
    let interior =
        arb_jcs_token(2, 128).prop_map(move |token| canonical_akp_did_jcs(scheme, &token));
    prop_oneof![
        Just(min_doc),
        Just(word_32_doc),
        Just(word_33_doc),
        Just(max_doc),
        interior,
    ]
    .boxed()
}

fn arb_valid_multikey_jcs() -> StringStrategy {
    let min_doc = canonical_multikey_did_jcs("zA");
    let word_32_doc = canonical_multikey_did_jcs("zABCDEFGHIJKLMNO");
    let word_33_doc = canonical_multikey_did_jcs("zABCDEFGHIJKLMNOP");
    let empty_base_len = canonical_multikey_did_jcs("z").len();
    let max_fill = format!(
        "z{}",
        "M".repeat(MAX_DID_DOCUMENT_JCS_BYTES.saturating_sub(empty_base_len))
    );
    let max_doc = canonical_multikey_did_jcs(&max_fill);
    let interior =
        arb_jcs_token(2, 128).prop_map(|token| canonical_multikey_did_jcs(&format!("z{token}")));
    prop_oneof![
        Just(min_doc),
        Just(word_32_doc),
        Just(word_33_doc),
        Just(max_doc),
        interior,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`DidDocumentAnchor`] under `form_descriptor`.
pub fn arb_did_document_anchor_for_form(
    form_descriptor: DidDocumentAnchorFormDescriptor,
) -> DidDocumentAnchorStrategy {
    match form_descriptor {
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest => arb_non_zero_bytes64()
            .prop_map(|jcs_anchor_digest| {
                DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
                    form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                    view: DidDocumentAnchorView::OnChainJcsDigest(OnChainDidDocumentAnchorView {
                        jcs_anchor_digest,
                    }),
                })
                .expect("non-zero OnChainJcsDigest DidDocumentAnchor encodes validly")
            })
            .boxed(),
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
            prop_oneof![
                Just(SignatureSchemeId::MlDsa87),
                Just(SignatureSchemeId::MlDsa65),
            ]
            .prop_flat_map(|authentication_scheme| {
                arb_non_zero_bytes64().prop_flat_map(move |jcs_anchor_digest| {
                    arb_non_zero_bytes64().prop_flat_map(move |akp_sha512_thumbprint| {
                        arb_valid_akp_jcs_for_scheme(authentication_scheme).prop_map(
                            move |jcs_canonical_utf8_json| {
                                DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
                                    form_descriptor:
                                        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                                    view: DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                                        AkpDidDocumentAnchorView {
                                            jcs_anchor_digest,
                                            authentication_scheme,
                                            verification_method_encoding:
                                                DidVerificationMethodEncoding::JsonWebKeyAkp,
                                            akp_sha512_thumbprint,
                                            key_agreement_suite:
                                                DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026,
                                            jcs_canonical_utf8_json,
                                        },
                                    ),
                                })
                                .expect("valid W3cCidRfc9964AkpProfile DidDocumentAnchor encodes validly")
                            },
                        )
                    })
                })
            })
            .boxed()
        }
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
            prop_oneof![
                Just(SignatureSchemeId::MlDsa87),
                Just(SignatureSchemeId::MlDsa65),
            ]
            .prop_flat_map(|authentication_scheme| {
                let multicodec_prefix = match authentication_scheme {
                    SignatureSchemeId::MlDsa65 => MULTICODEC_MLDSA65_PUB_CODE,
                    SignatureSchemeId::MlDsa87
                    | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                    | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                    | SignatureSchemeId::Ed25519
                    | SignatureSchemeId::Secp256k1
                    | SignatureSchemeId::EcdsaP256
                    | SignatureSchemeId::EcdsaP384 => MULTICODEC_MLDSA87_PUB_CODE,
                };
                arb_non_zero_bytes64().prop_flat_map(move |jcs_anchor_digest| {
                    arb_valid_multikey_jcs().prop_map(move |jcs_canonical_utf8_json| {
                        DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
                            form_descriptor:
                                DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                            view: DidDocumentAnchorView::W3cCidMultikeyDocument(
                                MultikeyDidDocumentAnchorView {
                                    jcs_anchor_digest,
                                    authentication_scheme,
                                    verification_method_encoding:
                                        DidVerificationMethodEncoding::Multikey,
                                    multicodec_prefix,
                                    key_agreement_suite:
                                        DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026,
                                    jcs_canonical_utf8_json,
                                },
                            ),
                        })
                        .expect("valid W3cCidMultikeyDocument DidDocumentAnchor encodes validly")
                    })
                })
            })
            .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`DidDocumentAnchorFormDescriptor`] variant.
pub fn arb_did_document_anchor() -> DidDocumentAnchorStrategy {
    let arms: Vec<DidDocumentAnchorStrategy> = DidDocumentAnchorFormDescriptor::ALL
        .into_iter()
        .map(arb_did_document_anchor_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`TlsProfileDescriptor`] under `form_descriptor`.
pub fn arb_tls_profile_descriptor_for_form(
    form_descriptor: TlsProfileDescriptorFormDescriptor,
) -> TlsProfileDescriptorStrategy {
    let fallback_strategy = prop_oneof![
        Just(TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024),
        Just(TlsKeyExchangeGroupIdentifier::X25519MlKem768),
    ];
    match form_descriptor {
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => fallback_strategy
            .prop_flat_map(move |fallback_floor_group| {
                arb_non_zero_bytes64().prop_map(move |pinned_mldsa87_key_commitment| {
                    TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
                        form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                        view: TlsProfileDescriptorView::PinnedMlDsa87Channel(
                            PinnedTlsProfileView {
                                primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
                                fallback_floor_group,
                                cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
                                peer_authentication_mode: form_descriptor
                                    .peer_authentication_mode(),
                                classical_only_ecdhe_enabled: false,
                                kyber_draft_enabled: false,
                                fips203_ek_validation_required: true,
                                hedged_encapsulation_rng_required: true,
                                zero_rtt_early_data_enabled: false,
                                pinned_peer_scheme: SignatureSchemeId::MlDsa87,
                                pinned_mldsa87_key_commitment,
                            },
                        ),
                    })
                    .expect("valid PinnedMlDsa87Channel TlsProfileDescriptor encodes validly")
                })
            })
            .boxed(),
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => fallback_strategy
            .prop_map(move |fallback_floor_group| {
                TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
                    form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
                        primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
                        fallback_floor_group,
                        cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
                        peer_authentication_mode: form_descriptor.peer_authentication_mode(),
                        classical_only_ecdhe_enabled: false,
                        kyber_draft_enabled: false,
                        fips203_ek_validation_required: true,
                        hedged_encapsulation_rng_required: true,
                        zero_rtt_early_data_enabled: false,
                    }),
                })
                .expect("valid WebPkiBrowserEndpoint TlsProfileDescriptor encodes validly")
            })
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`TlsProfileDescriptorFormDescriptor`] variant.
pub fn arb_tls_profile_descriptor() -> TlsProfileDescriptorStrategy {
    let arms: Vec<TlsProfileDescriptorStrategy> = TlsProfileDescriptorFormDescriptor::ALL
        .into_iter()
        .map(arb_tls_profile_descriptor_for_form)
        .collect();
    Union::new(arms).boxed()
}
