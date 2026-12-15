//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::swarm_locators` untrusted intakes (`SW-01@v2`, `SW-02@v2`, `XA-01@v2`, `BS20`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerEndpoint, CandidatePeerEndpointKind,
    CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DecodeCandidatePeerParams,
    DecodeSwarmLocatorParams, DiscoverySourceId, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH,
    Ipv4PeerEndpoint, Ipv6PeerEndpoint, MerkleStreamLocatorView, OVERLAY_ENDPOINT_ID_BYTES,
    OverlayRelayPeerEndpoint, PeerIpReachability, SwarmCodecKind, SwarmLocatorDomain,
    SwarmLocatorEncodingVersion, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorScope,
    SwarmLocatorTargetView, SwarmLocatorView, arb_candidate_peer_product,
    arb_candidate_peer_product_for_form, arb_malformed_candidate_peer_product,
    arb_malformed_candidate_peer_product_for_form, arb_malformed_swarm_locator_product,
    arb_malformed_swarm_locator_product_for_form, arb_swarm_locator_product,
    arb_swarm_locator_product_for_form,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5B_u8; 32];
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
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_wire_code($byte) {
                assert_eq!(variant.wire_code(), $byte);
                assert_eq!($ty::try_from($byte), Ok(variant));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_name($text) {
                assert_eq!(variant.name(), $text);
                assert_eq!($ty::try_from($text), Ok(variant));
            }
        )*
    };
}

fn exercise_boundary_identifiers_and_endpoints(data: &[u8]) {
    for &byte in data.iter().take(16) {
        check_closed_wire_codes!(
            byte,
            [
                SwarmLocatorDomain,
                SwarmLocatorEncodingVersion,
                SwarmCodecKind,
                SwarmLocatorKind,
                SwarmLocatorScope,
                DiscoverySourceId,
                CandidatePeerPolicy,
                CandidatePeerEndpointKind,
                PeerIpReachability,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                SwarmLocatorDomain,
                SwarmLocatorEncodingVersion,
                SwarmCodecKind,
                SwarmLocatorKind,
                SwarmLocatorScope,
                DiscoverySourceId,
                CandidatePeerPolicy,
                CandidatePeerEndpointKind,
                PeerIpReachability,
            ]
        );
    }

    let port = u16::from_be_bytes(read_fixed_array::<2>(data, 0));
    let ipv4 = Ipv4PeerEndpoint {
        octets: read_fixed_array::<IPV4_OCTET_LENGTH>(data, 2),
        port,
    };
    let ipv6 = Ipv6PeerEndpoint {
        octets: read_fixed_array::<IPV6_OCTET_LENGTH>(data, 6),
        port,
    };
    let _ = ipv4.reachability();
    let _ = ipv6.reachability();

    let policy = select_from_slice(
        &CandidatePeerPolicy::ALL,
        data.first().copied().unwrap_or(0),
        CandidatePeerPolicy::GlobalUnicastAdmitted,
    );
    let v4_ep = CandidatePeerEndpoint::Ipv4(ipv4);
    let v6_ep = CandidatePeerEndpoint::Ipv6(ipv6);
    assert_eq!(v4_ep.kind(), CandidatePeerEndpointKind::Ipv4);
    assert_eq!(v6_ep.kind(), CandidatePeerEndpointKind::Ipv6);
    let _ = v4_ep.satisfies_policy(policy);
    let _ = v6_ep.satisfies_policy(policy);

    if let Ok(uri_text) = std::str::from_utf8(data.get(22..).unwrap_or(&[])) {
        let overlay_ep = CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
            endpoint_id: read_fixed_array::<OVERLAY_ENDPOINT_ID_BYTES>(data, 2),
            relay_uri: uri_text.to_owned(),
        });
        assert_eq!(overlay_ep.kind(), CandidatePeerEndpointKind::OverlayRelay);
        let _ = overlay_ep.satisfies_policy(policy);

        let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        root_bytes[0] = 0x55_u8;
        if let Ok(object_root) = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: root_bytes,
        }) {
            let bt_form = SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            };
            if let Ok(product) =
                SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                    form: bt_form,
                    view: SwarmLocatorView {
                        target: SwarmLocatorTargetView::RootOnly { object_root },
                        addressing: SwarmLocatorPayloadView::BitTorrentV1(
                            BitTorrentV1LocatorView {
                                btih: read_fixed_array::<BTIH_V1_BYTE_LENGTH>(data, 2),
                                magnet_uri: uri_text.to_owned(),
                            },
                        ),
                    },
                })
            {
                assert!(
                    product
                        .decode_receipt(DecodeSwarmLocatorParams {
                            accepted_form: bt_form,
                        })
                        .is_ok()
                );
            }

            let ms_form = SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            };
            if let Ok(product) =
                SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                    form: ms_form,
                    view: SwarmLocatorView {
                        target: SwarmLocatorTargetView::RootOnly { object_root },
                        addressing: SwarmLocatorPayloadView::MerkleStreamNative(
                            MerkleStreamLocatorView {
                                relay_hint_uri: Some(uri_text.to_owned()),
                            },
                        ),
                    },
                })
            {
                assert!(
                    product
                        .decode_receipt(DecodeSwarmLocatorParams {
                            accepted_form: ms_form,
                        })
                        .is_ok()
                );
            }

            let peer_form = CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            };
            if let Ok(product) =
                CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                    form: peer_form,
                    view: CandidatePeerView {
                        source_id: DiscoverySourceId::Dht,
                        object_root,
                        endpoint: overlay_ep,
                    },
                })
            {
                assert!(
                    product
                        .decode_receipt(DecodeCandidatePeerParams {
                            accepted_form: peer_form,
                        })
                        .is_ok()
                );
            }
        }
    }
}

fn exercise_seeded_product_decoders(data: &[u8], seed: &[u8; 32]) {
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

    let locator_form = select_from_slice(
        &SwarmLocatorForm::ALL,
        s0,
        SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    );
    if let Ok(tree) =
        arb_malformed_swarm_locator_product_for_form(locator_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: locator_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_swarm_locator_product().new_tree(&mut runner) {
        let mal = tree.current();
        let mal_form = mal.form();
        assert!(
            mal.decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: mal_form,
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_swarm_locator_product_for_form(locator_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: locator_form,
        }) {
            assert_eq!(
                SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                    form: locator_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }
    if let Ok(tree) = arb_swarm_locator_product().new_tree(&mut runner) {
        let valid = tree.current();
        let form = valid.form();
        if let Ok(decoded) = valid.decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: form,
        }) {
            assert_eq!(
                SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                    form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let peer_form = select_from_slice(
        &CandidatePeerForm::ALL,
        s1,
        CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    );
    if let Ok(tree) = arb_malformed_candidate_peer_product_for_form(peer_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeCandidatePeerParams {
                    accepted_form: peer_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_candidate_peer_product().new_tree(&mut runner) {
        let mal = tree.current();
        let mal_form = mal.form();
        assert!(
            mal.decode_receipt(DecodeCandidatePeerParams {
                accepted_form: mal_form,
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_candidate_peer_product_for_form(peer_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeCandidatePeerParams {
            accepted_form: peer_form,
        }) {
            assert_eq!(
                CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                    form: peer_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }
    if let Ok(tree) = arb_candidate_peer_product().new_tree(&mut runner) {
        let valid = tree.current();
        let form = valid.form();
        if let Ok(decoded) = valid.decode_receipt(DecodeCandidatePeerParams {
            accepted_form: form,
        }) {
            assert_eq!(
                CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                    form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers_and_endpoints(data);
    exercise_seeded_product_decoders(data, &seed);
});
