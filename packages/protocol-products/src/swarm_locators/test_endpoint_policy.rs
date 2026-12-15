//! Unit tests for [`CandidatePeerEndpoint::kind`] and [`CandidatePeerEndpoint::satisfies_policy`].

#![allow(clippy::expect_used, clippy::panic)]

use super::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerPolicy,
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, MAX_RELAY_HINT_URI_BYTES,
    OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpointOverrides, PeerIpReachability,
    SwarmLocatorsError, build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
    build_overlay_relay_peer_endpoint,
};

/// Covers: SW-02@v2, BRANCH-ENDPOINT-KIND-PROJECTION, BRANCH-ENDPOINT-POLICY-OBSERVED-UNFILTERED, BRANCH-ENDPOINT-POLICY-SOCKET-ZERO-PORT-REFUSED, BRANCH-ENDPOINT-POLICY-DISALLOWED-IP-REACHABILITY, BRANCH-ENDPOINT-POLICY-OVERLAY-ALL-ZERO-ID-REFUSED, BRANCH-ENDPOINT-POLICY-OVERLAY-INVALID-URI-REFUSED, BRANCH-ENDPOINT-POLICY-ADMITTED
/// Contract: CandidatePeerEndpoint projects kind() and enforces ObservedUnfiltered, LocalNetworkAdmitted, and GlobalUnicastAdmitted across socket ports, IP reachability, non-zero overlay endpoint_id, and overlay URI authority/port/length rules.
/// Arrange: direct builder fixtures for zero-port/bogon/private/loopback/global IPv4 & IPv6 endpoints and short/overlong/zero-id/malformed/local/global OverlayRelay endpoints.
/// Act: evaluate kind() and satisfies_policy across ObservedUnfiltered, LocalNetworkAdmitted, and GlobalUnicastAdmitted.
/// Assert: ObservedUnfiltered admits bogon/port-0 sockets and 10..=1024B overlays while refusing <10B and >1024B overlays; admitted policies enforce ZeroPeerPort, DisallowedPeerIpReachability, AllZeroOverlayEndpointId, InvalidOverlayRelayUri, and Ok(kind).
#[test]
fn candidate_peer_endpoint_projects_kind_and_enforces_observed_local_and_global_policies() {
    // Arrange
    let zero_port_bogon_v4 =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([0, 0, 0, 0]),
            port: Some(0),
        }));
    let zero_port_global_v6 =
        CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
            port: Some(0),
            ..Default::default()
        }));
    let bogon_v4 =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([100, 64, 0, 1]),
            ..Default::default()
        }));
    let lan_v4 = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        octets: Some([192, 168, 1, 50]),
        ..Default::default()
    }));
    let loopback_v6 =
        CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
            octets: Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ..Default::default()
        }));
    let global_v4 = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let global_v6 = CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(
        Ipv6PeerEndpointOverrides::default(),
    ));

    let short_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("iroh://ab")),
            ..Default::default()
        },
    ));
    let overlong_len = MAX_RELAY_HINT_URI_BYTES.saturating_add(1);
    let overlong_uri = "x".repeat(overlong_len);
    let overlong_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(overlong_uri),
            ..Default::default()
        },
    ));
    let zero_id_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            endpoint_id: Some([0_u8; OVERLAY_ENDPOINT_ID_BYTES]),
            ..Default::default()
        },
    ));
    let fragment_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("https://relay.example.com:443#frag")),
            ..Default::default()
        },
    ));
    let leading_zero_port_overlay = CandidatePeerEndpoint::OverlayRelay(
        build_overlay_relay_peer_endpoint(OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("https://relay.example.com:0443")),
            ..Default::default()
        }),
    );
    let localhost_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("https://localhost:8443/derp")),
            ..Default::default()
        },
    ));
    let dot_local_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("quic://peer.local:4433")),
            ..Default::default()
        },
    ));
    let lan_ip_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("https://192.168.1.1:443")),
            ..Default::default()
        },
    ));
    let bogon_ip_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("https://192.0.2.1:443")),
            ..Default::default()
        },
    ));
    let global_dns_overlay = CandidatePeerEndpoint::OverlayRelay(
        build_overlay_relay_peer_endpoint(OverlayRelayPeerEndpointOverrides::default()),
    );
    let global_ip_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            relay_uri: Some(String::from("quic://[2606:4700:4700::1111]:4433")),
            ..Default::default()
        },
    ));

    // Act
    let k_v4 = global_v4.kind();
    let k_v6 = global_v6.kind();
    let k_ov = global_dns_overlay.kind();

    let obs_bogon_zero =
        zero_port_bogon_v4.satisfies_policy(CandidatePeerPolicy::ObservedUnfiltered);
    let obs_zero_id = zero_id_overlay.satisfies_policy(CandidatePeerPolicy::ObservedUnfiltered);
    let obs_short = short_overlay.satisfies_policy(CandidatePeerPolicy::ObservedUnfiltered);
    let obs_overlong = overlong_overlay.satisfies_policy(CandidatePeerPolicy::ObservedUnfiltered);

    let loc_zero_v4 =
        zero_port_bogon_v4.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let glob_zero_v6 =
        zero_port_global_v6.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let loc_bogon = bogon_v4.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let loc_lan = lan_v4.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let loc_loopback = loopback_v6.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let glob_lan = lan_v4.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let glob_loopback = loopback_v6.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let glob_v4_ok = global_v4.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let glob_v6_ok = global_v6.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);

    let loc_zero_id = zero_id_overlay.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let glob_frag = fragment_overlay.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let glob_lead_zero =
        leading_zero_port_overlay.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let loc_localhost =
        localhost_overlay.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let glob_localhost =
        localhost_overlay.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let loc_dot_local =
        dot_local_overlay.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let glob_dot_local =
        dot_local_overlay.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let loc_lan_ip_ov = lan_ip_overlay.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let glob_lan_ip_ov =
        lan_ip_overlay.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let loc_bogon_ip_ov =
        bogon_ip_overlay.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted);
    let glob_dns_ok =
        global_dns_overlay.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
    let glob_ip_ok = global_ip_overlay.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);

    // Assert
    assert_eq!(k_v4, CandidatePeerEndpointKind::Ipv4);
    assert_eq!(k_v6, CandidatePeerEndpointKind::Ipv6);
    assert_eq!(k_ov, CandidatePeerEndpointKind::OverlayRelay);

    assert_eq!(obs_bogon_zero, Ok(CandidatePeerEndpointKind::Ipv4));
    assert_eq!(obs_zero_id, Ok(CandidatePeerEndpointKind::OverlayRelay));
    assert_eq!(
        obs_short,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 9 })
    );
    assert_eq!(
        obs_overlong,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri {
            byte_length: overlong_len,
        })
    );

    assert_eq!(loc_zero_v4, Err(SwarmLocatorsError::ZeroPeerPort));
    assert_eq!(glob_zero_v6, Err(SwarmLocatorsError::ZeroPeerPort));
    assert_eq!(
        loc_bogon,
        Err(SwarmLocatorsError::DisallowedPeerIpReachability {
            policy: CandidatePeerPolicy::LocalNetworkAdmitted,
            actual_reachability: PeerIpReachability::Bogon,
        })
    );
    assert_eq!(loc_lan, Ok(CandidatePeerEndpointKind::Ipv4));
    assert_eq!(loc_loopback, Ok(CandidatePeerEndpointKind::Ipv6));
    assert_eq!(
        glob_lan,
        Err(SwarmLocatorsError::DisallowedPeerIpReachability {
            policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            actual_reachability: PeerIpReachability::PrivateOrLan,
        })
    );
    assert_eq!(
        glob_loopback,
        Err(SwarmLocatorsError::DisallowedPeerIpReachability {
            policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            actual_reachability: PeerIpReachability::Loopback,
        })
    );
    assert_eq!(glob_v4_ok, Ok(CandidatePeerEndpointKind::Ipv4));
    assert_eq!(glob_v6_ok, Ok(CandidatePeerEndpointKind::Ipv6));

    assert_eq!(
        loc_zero_id,
        Err(SwarmLocatorsError::AllZeroOverlayEndpointId)
    );
    assert_eq!(
        glob_frag,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 34 })
    );
    assert_eq!(
        glob_lead_zero,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 30 })
    );
    assert_eq!(loc_localhost, Ok(CandidatePeerEndpointKind::OverlayRelay));
    assert_eq!(
        glob_localhost,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 27 })
    );
    assert_eq!(loc_dot_local, Ok(CandidatePeerEndpointKind::OverlayRelay));
    assert_eq!(
        glob_dot_local,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 22 })
    );
    assert_eq!(loc_lan_ip_ov, Ok(CandidatePeerEndpointKind::OverlayRelay));
    assert_eq!(
        glob_lan_ip_ov,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 23 })
    );
    assert_eq!(
        loc_bogon_ip_ov,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 21 })
    );
    assert_eq!(glob_dns_ok, Ok(CandidatePeerEndpointKind::OverlayRelay));
    assert_eq!(glob_ip_ok, Ok(CandidatePeerEndpointKind::OverlayRelay));
} // candidate_peer_endpoint_projects_kind_and_enforces_observed_local_and_global_policies
