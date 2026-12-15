//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::key_commitment` untrusted intakes (`IW-03@v2`, `S42@v2`, `X33@v2`, `XA-01@v2`, `XA-11@v2`).

#![no_main]

use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    AkpDidDocumentAnchorViewOverrides, DidDocumentAnchor,
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    DidDocumentAnchorReceiptParamsOverrides, DidDocumentAnchorView, DidKeyAgreementSuiteIdentifier,
    DidVerificationMethodEncoding, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentReceiptParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    InitialPqKeyCommitmentViewOverrides, KEY_COMMITMENT_DOMAIN_TAG,
    KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES, KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES,
    KeyCommitmentConformanceDepsOverrides, KeyCommitmentConformanceParamsOverrides,
    KeyCommitmentConformancePayloadOverrides, KeyCommitmentDomain, KeyCommitmentEncodingVersion,
    KeyCommitmentError, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    MultikeyDidDocumentAnchorViewOverrides, OnChainDidDocumentAnchorViewOverrides,
    PinnedTlsProfileViewOverrides, PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParamsOverrides, PqKeyCommitmentView,
    RFC9964_AKP_THUMBPRINT_BYTES, ReplayKeyingModeIdentifier,
    RotationGuardedPqKeyCommitmentViewOverrides, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParamsOverrides, TlsProfileDescriptorView,
    WebPkiTlsProfileViewOverrides, arb_did_document_anchor_for_form,
    arb_handshake_key_commitment_for_form, arb_malformed_did_document_anchor,
    arb_malformed_handshake_key_commitment, arb_malformed_pq_key_commitment,
    arb_malformed_tls_profile_descriptor, arb_pq_key_commitment_for_form,
    arb_tls_profile_descriptor_for_form, build_akp_did_document_anchor_view,
    build_did_document_anchor_constructor_params, build_did_document_anchor_receipt_params,
    build_handshake_key_commitment_constructor_params,
    build_handshake_key_commitment_receipt_params, build_handshake_key_commitment_view,
    build_initial_pq_key_commitment_view, build_key_commitment_conformance_deps,
    build_key_commitment_conformance_params, build_key_commitment_conformance_payload,
    build_multikey_did_document_anchor_view, build_on_chain_did_document_anchor_view,
    build_pinned_tls_profile_view, build_pq_key_commitment_constructor_params,
    build_pq_key_commitment_receipt_params, build_rotation_guarded_pq_key_commitment_view,
    build_tls_profile_descriptor_constructor_params, build_tls_profile_descriptor_receipt_params,
    build_webpki_tls_profile_view, run_key_commitment_form_conformance,
};

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps = build_key_commitment_conformance_deps(KeyCommitmentConformanceDepsOverrides);
        let params =
            build_key_commitment_conformance_params(KeyCommitmentConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            });
        let payload = build_key_commitment_conformance_payload(
            KeyCommitmentConformancePayloadOverrides::default(),
        );
        assert!(run_key_commitment_form_conformance(&deps, params, payload).is_ok());
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xC7_u8; 32];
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

fn read_tiled_vec(data: &[u8], exact_len: usize) -> Vec<u8> {
    if data.is_empty() {
        return vec![0_u8; exact_len];
    }
    let mut out = Vec::with_capacity(exact_len);
    for pos in 0..exact_len {
        let idx = pos.checked_rem(data.len()).unwrap_or(0);
        out.push(data[idx]);
    }
    out
}

macro_rules! check_closed_u8_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_u16_wire_codes {
    ($w:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($w) {
                assert_eq!(v.wire_code(), $w);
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

fn exercise_boundary_identifiers_and_preimages(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_u8_wire_codes!(
            b,
            [
                KeyCommitmentDomain,
                KeyCommitmentEncodingVersion,
                ReplayKeyingModeIdentifier,
                DidVerificationMethodEncoding,
                DidKeyAgreementSuiteIdentifier,
                TlsPeerAuthenticationMode,
                HandshakeKeyCommitmentFormDescriptor,
                PqKeyCommitmentFormDescriptor,
                DidDocumentAnchorFormDescriptor,
                TlsProfileDescriptorFormDescriptor,
            ]
        );
    }

    for chunk in data.chunks(2).take(16) {
        let word = u16::from_be_bytes([
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
        ]);
        check_closed_u16_wire_codes!(
            word,
            [
                SignatureSchemeId,
                TlsKeyExchangeGroupIdentifier,
                TlsCipherSuiteIdentifier,
            ]
        );
    }

    if let Ok(t) = std::str::from_utf8(data) {
        check_closed_names!(
            t,
            [
                KeyCommitmentDomain,
                KeyCommitmentEncodingVersion,
                SignatureSchemeId,
                ReplayKeyingModeIdentifier,
                DidVerificationMethodEncoding,
                DidKeyAgreementSuiteIdentifier,
                TlsKeyExchangeGroupIdentifier,
                TlsCipherSuiteIdentifier,
                TlsPeerAuthenticationMode,
                HandshakeKeyCommitmentFormDescriptor,
                PqKeyCommitmentFormDescriptor,
                DidDocumentAnchorFormDescriptor,
                TlsProfileDescriptorFormDescriptor,
            ]
        );
    }

    let s0 = data.first().copied().unwrap_or(0);
    let payload = data.get(1..).unwrap_or(data);
    let scheme = select_from_slice(&SignatureSchemeId::ALL, s0, SignatureSchemeId::MlDsa87);
    if let Ok(preimage) = scheme.frame_commitment_preimage(payload) {
        let header_len = KEY_COMMITMENT_DOMAIN_TAG
            .len()
            .saturating_add(KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES)
            .saturating_add(KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES);
        assert_eq!(preimage.len(), header_len.saturating_add(payload.len()));
        assert_eq!(&preimage[..16], KEY_COMMITMENT_DOMAIN_TAG);
        assert_eq!(&preimage[16..18], &scheme.wire_code().to_be_bytes());
        assert_eq!(&preimage[22..], payload);
    }
}

fn exercise_direct_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let payload = data.get(3..).unwrap_or(data);
    let bytes64_a = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0);
    let bytes64_b = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 64);
    let thumbprint = read_fixed_array::<RFC9964_AKP_THUMBPRINT_BYTES>(payload, 128);

    let hs_form = select_from_slice(
        &HandshakeKeyCommitmentFormDescriptor::ALL,
        s0,
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
    );
    let scheme = select_from_slice(&SignatureSchemeId::ALL, s1, SignatureSchemeId::MlDsa87);
    let hs_view = build_handshake_key_commitment_view(HandshakeKeyCommitmentViewOverrides {
        scheme_id: Some(scheme),
        commitment: Some(bytes64_a),
    });
    if let Ok(hs) =
        HandshakeKeyCommitment::try_new(build_handshake_key_commitment_constructor_params(
            HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(hs_form),
                view: Some(hs_view),
            },
        ))
    {
        assert_eq!(
            hs.decode_receipt(build_handshake_key_commitment_receipt_params(
                HandshakeKeyCommitmentReceiptParamsOverrides {
                    accepted_form: Some(hs_form),
                }
            )),
            Ok(hs_view)
        );
    }

    let pq_form = select_from_slice(
        &PqKeyCommitmentFormDescriptor::ALL,
        s0,
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    );
    let pq_view = match pq_form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: Some(scheme),
                commitment: Some(bytes64_a),
            }),
        ),
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            let nonce = u64::from_le_bytes(read_fixed_array::<8>(payload, 0));
            PqKeyCommitmentView::RotationGuarded(build_rotation_guarded_pq_key_commitment_view(
                RotationGuardedPqKeyCommitmentViewOverrides {
                    scheme_id: Some(scheme),
                    previous_commitment: Some(bytes64_a),
                    new_commitment: Some(bytes64_b),
                    explicit_rotation_nonce: Some(nonce),
                    authorizing_mldsa87_public_key: Some(read_tiled_vec(
                        payload,
                        ML_DSA_87_PUBLIC_KEY_BYTES,
                    )),
                    mldsa87_self_signature: Some(read_tiled_vec(
                        payload,
                        ML_DSA_87_SIGNATURE_BYTES,
                    )),
                },
            ))
        }
    };
    if let Ok(pq) = PqKeyCommitment::try_new(build_pq_key_commitment_constructor_params(
        PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(pq_form),
            view: Some(pq_view.clone()),
        },
    )) {
        assert_eq!(
            pq.decode_receipt(build_pq_key_commitment_receipt_params(
                PqKeyCommitmentReceiptParamsOverrides {
                    accepted_form: Some(pq_form),
                }
            )),
            Ok(pq_view)
        );
    }

    if let Ok(jcs_text) = std::str::from_utf8(payload) {
        let did_form = select_from_slice(
            &DidDocumentAnchorFormDescriptor::ALL,
            s1,
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        );
        let did_suite = select_from_slice(
            &DidKeyAgreementSuiteIdentifier::ALL,
            s2,
            DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026,
        );
        let did_encoding = select_from_slice(
            &DidVerificationMethodEncoding::ALL,
            s0,
            DidVerificationMethodEncoding::JsonWebKeyAkp,
        );
        let prefix = u16::from_be_bytes(read_fixed_array::<2>(payload, 0));
        let did_view = match did_form {
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest => {
                DidDocumentAnchorView::OnChainJcsDigest(build_on_chain_did_document_anchor_view(
                    OnChainDidDocumentAnchorViewOverrides {
                        jcs_anchor_digest: Some(bytes64_a),
                    },
                ))
            }
            DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
                DidDocumentAnchorView::W3cCidRfc9964AkpProfile(build_akp_did_document_anchor_view(
                    AkpDidDocumentAnchorViewOverrides {
                        jcs_anchor_digest: Some(bytes64_a),
                        authentication_scheme: Some(scheme),
                        verification_method_encoding: Some(did_encoding),
                        akp_sha512_thumbprint: Some(thumbprint),
                        key_agreement_suite: Some(did_suite),
                        jcs_canonical_utf8_json: Some(jcs_text.to_owned()),
                    },
                ))
            }
            DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
                DidDocumentAnchorView::W3cCidMultikeyDocument(
                    build_multikey_did_document_anchor_view(
                        MultikeyDidDocumentAnchorViewOverrides {
                            jcs_anchor_digest: Some(bytes64_a),
                            authentication_scheme: Some(scheme),
                            verification_method_encoding: Some(did_encoding),
                            multicodec_prefix: Some(prefix),
                            key_agreement_suite: Some(did_suite),
                            jcs_canonical_utf8_json: Some(jcs_text.to_owned()),
                        },
                    ),
                )
            }
        };
        if let Ok(did) = DidDocumentAnchor::try_new(build_did_document_anchor_constructor_params(
            DidDocumentAnchorConstructorParamsOverrides {
                form_descriptor: Some(did_form),
                view: Some(did_view.clone()),
            },
        )) {
            assert_eq!(
                did.decode_receipt(build_did_document_anchor_receipt_params(
                    DidDocumentAnchorReceiptParamsOverrides {
                        accepted_form: Some(did_form),
                    }
                )),
                Ok(did_view)
            );
        }
    }

    let tls_form = select_from_slice(
        &TlsProfileDescriptorFormDescriptor::ALL,
        s2,
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
    );
    let primary_group = select_from_slice(
        &TlsKeyExchangeGroupIdentifier::ALL,
        s0,
        TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
    );
    let fallback_group = select_from_slice(
        &TlsKeyExchangeGroupIdentifier::ALL,
        s1,
        TlsKeyExchangeGroupIdentifier::X25519MlKem768,
    );
    let auth_mode = select_from_slice(
        &TlsPeerAuthenticationMode::ALL,
        s2,
        TlsPeerAuthenticationMode::PinnedPureMlDsa87,
    );
    let classical_flag = (s0 & 1) != 0;
    let kyber_flag = (s0 & 2) != 0;
    let fips_flag = (s0 & 4) != 0;
    let hedged_flag = (s0 & 8) != 0;
    let zero_rtt_flag = (s0 & 16) != 0;
    let tls_view = match tls_form {
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            TlsProfileDescriptorView::PinnedMlDsa87Channel(build_pinned_tls_profile_view(
                PinnedTlsProfileViewOverrides {
                    primary_group: Some(primary_group),
                    fallback_floor_group: Some(fallback_group),
                    cipher_suite: Some(TlsCipherSuiteIdentifier::TlsAes256GcmSha384),
                    peer_authentication_mode: Some(auth_mode),
                    classical_only_ecdhe_enabled: Some(classical_flag),
                    kyber_draft_enabled: Some(kyber_flag),
                    fips203_ek_validation_required: Some(fips_flag),
                    hedged_encapsulation_rng_required: Some(hedged_flag),
                    zero_rtt_early_data_enabled: Some(zero_rtt_flag),
                    pinned_peer_scheme: Some(scheme),
                    pinned_mldsa87_key_commitment: Some(bytes64_a),
                },
            ))
        }
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            TlsProfileDescriptorView::WebPkiBrowserEndpoint(build_webpki_tls_profile_view(
                WebPkiTlsProfileViewOverrides {
                    primary_group: Some(primary_group),
                    fallback_floor_group: Some(fallback_group),
                    cipher_suite: Some(TlsCipherSuiteIdentifier::TlsAes256GcmSha384),
                    peer_authentication_mode: Some(auth_mode),
                    classical_only_ecdhe_enabled: Some(classical_flag),
                    kyber_draft_enabled: Some(kyber_flag),
                    fips203_ek_validation_required: Some(fips_flag),
                    hedged_encapsulation_rng_required: Some(hedged_flag),
                    zero_rtt_early_data_enabled: Some(zero_rtt_flag),
                },
            ))
        }
    };
    if let Ok(tls) = TlsProfileDescriptor::try_new(build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(tls_form),
            view: Some(tls_view),
        },
    )) {
        assert_eq!(
            tls.decode_receipt(build_tls_profile_descriptor_receipt_params(
                TlsProfileDescriptorReceiptParamsOverrides {
                    accepted_form: Some(tls_form),
                }
            )),
            Ok(tls_view)
        );
    }
}

fn check_strategy_pair<P, V>(
    runner: &mut TestRunner,
    malformed: BoxedStrategy<P>,
    valid: BoxedStrategy<P>,
    decode: impl Fn(&P) -> Result<V, KeyCommitmentError>,
    reencode: impl Fn(V) -> Result<P, KeyCommitmentError>,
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

    let hs_form = select_from_slice(
        &HandshakeKeyCommitmentFormDescriptor::ALL,
        s0,
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_handshake_key_commitment(hs_form),
        arb_handshake_key_commitment_for_form(hs_form),
        |p| {
            p.decode_receipt(build_handshake_key_commitment_receipt_params(
                HandshakeKeyCommitmentReceiptParamsOverrides {
                    accepted_form: Some(hs_form),
                },
            ))
        },
        |view| {
            HandshakeKeyCommitment::try_new(build_handshake_key_commitment_constructor_params(
                HandshakeKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(hs_form),
                    view: Some(view),
                },
            ))
        },
    );

    let pq_form = select_from_slice(
        &PqKeyCommitmentFormDescriptor::ALL,
        s1,
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_pq_key_commitment(pq_form),
        arb_pq_key_commitment_for_form(pq_form),
        |p| {
            p.decode_receipt(build_pq_key_commitment_receipt_params(
                PqKeyCommitmentReceiptParamsOverrides {
                    accepted_form: Some(pq_form),
                },
            ))
        },
        |view| {
            PqKeyCommitment::try_new(build_pq_key_commitment_constructor_params(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(pq_form),
                    view: Some(view),
                },
            ))
        },
    );

    let did_form = select_from_slice(
        &DidDocumentAnchorFormDescriptor::ALL,
        s0,
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_did_document_anchor(did_form),
        arb_did_document_anchor_for_form(did_form),
        |p| {
            p.decode_receipt(build_did_document_anchor_receipt_params(
                DidDocumentAnchorReceiptParamsOverrides {
                    accepted_form: Some(did_form),
                },
            ))
        },
        |view| {
            DidDocumentAnchor::try_new(build_did_document_anchor_constructor_params(
                DidDocumentAnchorConstructorParamsOverrides {
                    form_descriptor: Some(did_form),
                    view: Some(view),
                },
            ))
        },
    );

    let tls_form = select_from_slice(
        &TlsProfileDescriptorFormDescriptor::ALL,
        s1,
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
    );
    check_strategy_pair(
        &mut runner,
        arb_malformed_tls_profile_descriptor(tls_form),
        arb_tls_profile_descriptor_for_form(tls_form),
        |p| {
            p.decode_receipt(build_tls_profile_descriptor_receipt_params(
                TlsProfileDescriptorReceiptParamsOverrides {
                    accepted_form: Some(tls_form),
                },
            ))
        },
        |view| {
            TlsProfileDescriptor::try_new(build_tls_profile_descriptor_constructor_params(
                TlsProfileDescriptorConstructorParamsOverrides {
                    form_descriptor: Some(tls_form),
                    view: Some(view),
                },
            ))
        },
    );
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers_and_preimages(data);
    exercise_direct_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
