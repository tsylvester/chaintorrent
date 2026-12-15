//! Multi-sample deterministic seeded `proptest` product-form builders and sample-batch emitters for
//! [`CandidatePeerProduct`].

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::merkle_commitment::{MerkleRootConstructorParamsOverrides, build_merkle_root};

use super::interface::{
    CandidatePeerEndpoint, CandidatePeerPolicy, DiscoverySourceId, IPV4_OCTET_LENGTH,
    IPV6_OCTET_LENGTH, Ipv4PeerEndpoint, Ipv6PeerEndpoint, MIN_RELAY_HINT_URI_BYTES,
    OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint, PeerIpReachability,
};
use super::interface_products::{
    CandidatePeerForm, CandidatePeerProduct, CandidatePeerProductConstructorParams,
    CandidatePeerView,
};
use super::mock::SwarmFormSampleParams;
use super::mock_proptest::{
    LOWER_ALPHA_DIGITS, arb_merkle_root_for_scheme, arb_non_zero_fixed_bytes, draw_seeded_samples,
    max_length_relay_hint_uri,
};

fn arb_discovery_source_id() -> BoxedStrategy<DiscoverySourceId> {
    prop_oneof![
        Just(DiscoverySourceId::Local),
        Just(DiscoverySourceId::Dht),
        Just(DiscoverySourceId::Pex),
        Just(DiscoverySourceId::Tracker),
        Just(DiscoverySourceId::SeederMap),
    ]
    .boxed()
}

fn arb_admitted_port() -> BoxedStrategy<u16> {
    prop_oneof![Just(1_u16), Just(65_535_u16), 1_u16..=65_535_u16].boxed()
}

fn arb_global_unicast_ipv4_endpoint() -> BoxedStrategy<Ipv4PeerEndpoint> {
    let octets_strategy = prop_oneof![
        Just([1, 1, 1, 1]),
        Just([8, 8, 8, 8]),
        Just([172, 32, 0, 1]),
        Just([198, 20, 0, 1]),
        (1_u8..=9_u8, any::<u8>(), any::<u8>(), any::<u8>()).prop_map(|(a, b, c, d)| [a, b, c, d]),
    ];
    (octets_strategy, arb_admitted_port())
        .prop_map(|(octets, port)| {
            let endpoint = Ipv4PeerEndpoint { octets, port };
            debug_assert_eq!(endpoint.reachability(), PeerIpReachability::GlobalUnicast);
            endpoint
        })
        .boxed()
}

fn arb_global_unicast_ipv6_endpoint() -> BoxedStrategy<Ipv6PeerEndpoint> {
    let mut low_2000 = [0_u8; IPV6_OCTET_LENGTH];
    low_2000[0] = 0x20;
    low_2000[15] = 0x01;
    let mut after_2001_23 = [0_u8; IPV6_OCTET_LENGTH];
    after_2001_23[0] = 0x20;
    after_2001_23[1] = 0x01;
    after_2001_23[2] = 0x02;
    after_2001_23[15] = 0x01;
    let mut high_3fff_1000 = [0_u8; IPV6_OCTET_LENGTH];
    high_3fff_1000[0] = 0x3F;
    high_3fff_1000[1] = 0xFF;
    high_3fff_1000[2] = 0x10;
    high_3fff_1000[15] = 0x01;

    let octets_strategy = prop_oneof![
        Just(low_2000),
        Just(after_2001_23),
        Just(high_3fff_1000),
        (0x24_u8..=0x3E_u8, collection::vec(any::<u8>(), 15)).prop_map(|(head, tail)| {
            let mut arr = [0_u8; IPV6_OCTET_LENGTH];
            arr[0] = head;
            arr[1..].copy_from_slice(&tail);
            arr
        }),
    ];
    (octets_strategy, arb_admitted_port())
        .prop_map(|(octets, port)| {
            let endpoint = Ipv6PeerEndpoint { octets, port };
            debug_assert_eq!(endpoint.reachability(), PeerIpReachability::GlobalUnicast);
            endpoint
        })
        .boxed()
}

fn arb_overlay_endpoint_for_policy(
    policy: CandidatePeerPolicy,
) -> BoxedStrategy<OverlayRelayPeerEndpoint> {
    match policy {
        CandidatePeerPolicy::ObservedUnfiltered => {
            let id_strategy = prop_oneof![
                Just([0_u8; OVERLAY_ENDPOINT_ID_BYTES]),
                arb_non_zero_fixed_bytes::<OVERLAY_ENDPOINT_ID_BYTES>(),
            ];
            let uri_strategy = prop_oneof![
                Just(String::from("0123456789")),
                Just(max_length_relay_hint_uri()),
                (MIN_RELAY_HINT_URI_BYTES..=128_usize).prop_map(|len| "x".repeat(len)),
            ];
            (id_strategy, uri_strategy)
                .prop_map(|(endpoint_id, relay_uri)| OverlayRelayPeerEndpoint {
                    endpoint_id,
                    relay_uri,
                })
                .boxed()
        }
        CandidatePeerPolicy::LocalNetworkAdmitted => {
            let id_strategy = arb_non_zero_fixed_bytes::<OVERLAY_ENDPOINT_ID_BYTES>();
            let uri_strategy = prop_oneof![
                Just(String::from("iroh://a.b")),
                Just(String::from("https://localhost:8443/relay")),
                Just(String::from("quic://node.local:4433")),
                Just(String::from("https://192.168.1.10:443")),
                Just(String::from("quic://[fe80::1]:4433")),
                Just(max_length_relay_hint_uri()),
            ];
            (id_strategy, uri_strategy)
                .prop_map(|(endpoint_id, relay_uri)| OverlayRelayPeerEndpoint {
                    endpoint_id,
                    relay_uri,
                })
                .boxed()
        }
        CandidatePeerPolicy::GlobalUnicastAdmitted => {
            let id_strategy = arb_non_zero_fixed_bytes::<OVERLAY_ENDPOINT_ID_BYTES>();
            let uri_strategy = prop_oneof![
                Just(String::from("iroh://a.b")),
                Just(String::from("quic://1.1.1.1:4433")),
                Just(String::from("https://[2606:4700:4700::1111]:443")),
                Just(max_length_relay_hint_uri()),
                (
                    collection::vec(0_usize..LOWER_ALPHA_DIGITS.len(), 1..=16),
                    1_u16..=65_535_u16,
                )
                    .prop_map(|(indices, port)| {
                        let label: String = indices
                            .into_iter()
                            .map(|idx| char::from(LOWER_ALPHA_DIGITS[idx]))
                            .collect();
                        format!("https://relay{label}.example:{port}")
                    }),
            ];
            (id_strategy, uri_strategy)
                .prop_map(|(endpoint_id, relay_uri)| OverlayRelayPeerEndpoint {
                    endpoint_id,
                    relay_uri,
                })
                .boxed()
        }
    }
}

fn arb_candidate_peer_endpoint_for_policy(
    policy: CandidatePeerPolicy,
) -> BoxedStrategy<CandidatePeerEndpoint> {
    match policy {
        CandidatePeerPolicy::ObservedUnfiltered => {
            let ipv4_any =
                (any::<[u8; IPV4_OCTET_LENGTH]>(), any::<u16>()).prop_map(|(octets, port)| {
                    CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint { octets, port })
                });
            let ipv6_any = (
                collection::vec(any::<u8>(), IPV6_OCTET_LENGTH),
                any::<u16>(),
            )
                .prop_map(|(raw, port)| {
                    let mut octets = [0_u8; IPV6_OCTET_LENGTH];
                    octets.copy_from_slice(&raw);
                    CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint { octets, port })
                });
            prop_oneof![
                Just(CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                    octets: [0, 0, 0, 0],
                    port: 0,
                })),
                Just(CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                    octets: [0_u8; IPV6_OCTET_LENGTH],
                    port: 0,
                })),
                ipv4_any,
                ipv6_any,
                arb_overlay_endpoint_for_policy(policy)
                    .prop_map(CandidatePeerEndpoint::OverlayRelay),
            ]
            .boxed()
        }
        CandidatePeerPolicy::LocalNetworkAdmitted => {
            let local_ipv4 = (
                prop_oneof![
                    Just([127, 0, 0, 1]),
                    Just([10, 0, 0, 1]),
                    Just([172, 16, 0, 1]),
                    Just([192, 168, 1, 1]),
                    Just([169, 254, 1, 1]),
                ],
                arb_admitted_port(),
            )
                .prop_map(|(octets, port)| {
                    CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint { octets, port })
                });
            let mut v6_loopback = [0_u8; IPV6_OCTET_LENGTH];
            v6_loopback[15] = 1;
            let mut v6_ula = [0_u8; IPV6_OCTET_LENGTH];
            v6_ula[0] = 0xFD;
            v6_ula[15] = 1;
            let mut v6_link = [0_u8; IPV6_OCTET_LENGTH];
            v6_link[0] = 0xFE;
            v6_link[1] = 0x80;
            v6_link[15] = 1;
            let local_ipv6 = (
                prop_oneof![Just(v6_loopback), Just(v6_ula), Just(v6_link)],
                arb_admitted_port(),
            )
                .prop_map(|(octets, port)| {
                    CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint { octets, port })
                });
            prop_oneof![
                local_ipv4,
                local_ipv6,
                arb_global_unicast_ipv4_endpoint().prop_map(CandidatePeerEndpoint::Ipv4),
                arb_global_unicast_ipv6_endpoint().prop_map(CandidatePeerEndpoint::Ipv6),
                arb_overlay_endpoint_for_policy(policy)
                    .prop_map(CandidatePeerEndpoint::OverlayRelay),
            ]
            .boxed()
        }
        CandidatePeerPolicy::GlobalUnicastAdmitted => prop_oneof![
            arb_global_unicast_ipv4_endpoint().prop_map(CandidatePeerEndpoint::Ipv4),
            arb_global_unicast_ipv6_endpoint().prop_map(CandidatePeerEndpoint::Ipv6),
            arb_overlay_endpoint_for_policy(policy).prop_map(CandidatePeerEndpoint::OverlayRelay),
        ]
        .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder for [`CandidatePeerProduct`] under `form`.
pub fn arb_candidate_peer_product_for_form(
    form: CandidatePeerForm,
) -> BoxedStrategy<CandidatePeerProduct> {
    (
        arb_discovery_source_id(),
        arb_merkle_root_for_scheme(form.scheme_id()),
        arb_candidate_peer_endpoint_for_policy(form.policy()),
    )
        .prop_map(move |(source_id, object_root, endpoint)| {
            CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                form,
                view: CandidatePeerView {
                    source_id,
                    object_root,
                    endpoint,
                },
            })
            .expect("generated CandidatePeerView satisfies CandidatePeerProduct::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering all `12` [`CandidatePeerForm::ALL`] variants.
pub fn arb_candidate_peer_product() -> BoxedStrategy<CandidatePeerProduct> {
    let arms: Vec<BoxedStrategy<CandidatePeerProduct>> = CandidatePeerForm::ALL
        .into_iter()
        .map(arb_candidate_peer_product_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Emits deterministic boundary extremes plus `params.seeded_cases` seeded interior [`CandidatePeerProduct`] instances for `form`.
pub fn build_candidate_peer_form_samples(
    form: CandidatePeerForm,
    params: SwarmFormSampleParams,
) -> Vec<CandidatePeerProduct> {
    let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(form.scheme_id()),
        bytes: None,
    });
    let mut v6_global = [0_u8; IPV6_OCTET_LENGTH];
    v6_global[0] = 0x20;
    v6_global[15] = 0x01;
    let mut v6_loopback = [0_u8; IPV6_OCTET_LENGTH];
    v6_loopback[15] = 0x01;
    let mut v6_mapped = [0_u8; IPV6_OCTET_LENGTH];
    v6_mapped[10] = 0xFF;
    v6_mapped[11] = 0xFF;
    v6_mapped[12..16].copy_from_slice(&[192, 0, 2, 1]);
    let mut min_overlay_id = [0_u8; OVERLAY_ENDPOINT_ID_BYTES];
    if let Some(last) = min_overlay_id.last_mut() {
        *last = 1_u8;
    }

    let boundary_endpoints: Vec<CandidatePeerEndpoint> = match form.policy() {
        CandidatePeerPolicy::ObservedUnfiltered => vec![
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [0, 0, 0, 0],
                port: 0,
            }),
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [255, 255, 255, 255],
                port: 65_535,
            }),
            CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets: v6_mapped,
                port: 0,
            }),
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: String::from("0123456789"),
            }),
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0xFF_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: max_length_relay_hint_uri(),
            }),
        ],
        CandidatePeerPolicy::LocalNetworkAdmitted => vec![
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [127, 0, 0, 1],
                port: 1,
            }),
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [192, 168, 1, 1],
                port: 65_535,
            }),
            CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets: v6_loopback,
                port: 1,
            }),
            CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets: v6_global,
                port: 65_535,
            }),
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: min_overlay_id,
                relay_uri: String::from("iroh://a.b"),
            }),
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0xFF_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: max_length_relay_hint_uri(),
            }),
        ],
        CandidatePeerPolicy::GlobalUnicastAdmitted => vec![
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [1, 1, 1, 1],
                port: 1,
            }),
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [8, 8, 8, 8],
                port: 65_535,
            }),
            CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets: v6_global,
                port: 1,
            }),
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: min_overlay_id,
                relay_uri: String::from("iroh://a.b"),
            }),
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0xFF_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: max_length_relay_hint_uri(),
            }),
        ],
    };

    let sources = DiscoverySourceId::ALL;
    let mut samples: Vec<CandidatePeerProduct> = boundary_endpoints
        .into_iter()
        .enumerate()
        .map(|(idx, endpoint)| {
            let source_id = sources[idx.checked_rem(sources.len()).unwrap_or(0)];
            CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                form,
                view: CandidatePeerView {
                    source_id,
                    object_root,
                    endpoint,
                },
            })
            .expect("boundary CandidatePeerView encodes into CandidatePeerProduct")
        })
        .collect();
    let strategy = arb_candidate_peer_product_for_form(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}
