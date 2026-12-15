//! Unit tests for IANA IPv4 and IPv6 reachability classifiers.

#![allow(clippy::expect_used, clippy::panic)]

use super::{
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, PeerIpReachability,
    build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
};

struct Ipv4ReachabilityRow {
    label: &'static str,
    endpoint: super::Ipv4PeerEndpoint,
    expected: PeerIpReachability,
}

struct Ipv6ReachabilityRow {
    label: &'static str,
    endpoint: super::Ipv6PeerEndpoint,
    expected: PeerIpReachability,
}

/// Covers: SW-02@v2, BRANCH-IPV4-REACHABILITY-CLASSIFICATION
/// Contract: Ipv4PeerEndpoint::reachability classifies loopback, RFC 1918/3927 private/LAN, all IANA special-purpose bogon blocks, and adjacent global-unicast boundaries accurately.
/// Arrange: table of direct build_ipv4_peer_endpoint fixtures spanning 127/8, 10/8, 172.16/12 (+ 172.15 & 172.32), 192.168/16, 169.254/16, 0/8, 100.64/10 (+ 100.63 & 100.128), 192.0.0/24, 192.0.2/24, 192.88.99/24, 198.18/15 (+ 198.20), 198.51.100/24, 203.0.113/24, 224/4, 240/4, 255.255.255.255, and global unicast.
/// Act: evaluate Ipv4PeerEndpoint::reachability on each row.
/// Assert: every row matches its expected PeerIpReachability classification.
#[test]
fn ipv4_peer_endpoint_reachability_classifies_all_iana_blocks_and_boundaries() {
    // Arrange
    let rows = [
        Ipv4ReachabilityRow {
            label: "127.0.0.1 loopback",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([127, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Loopback,
        },
        Ipv4ReachabilityRow {
            label: "127.255.255.254 loopback upper",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([127, 255, 255, 254]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Loopback,
        },
        Ipv4ReachabilityRow {
            label: "10.0.0.1 private",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([10, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv4ReachabilityRow {
            label: "172.15.255.255 global below 172.16/12",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([172, 15, 255, 255]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv4ReachabilityRow {
            label: "172.16.0.1 private",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([172, 16, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv4ReachabilityRow {
            label: "172.31.255.254 private upper",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([172, 31, 255, 254]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv4ReachabilityRow {
            label: "172.32.0.1 global above 172.16/12",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([172, 32, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv4ReachabilityRow {
            label: "192.168.1.1 private",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([192, 168, 1, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv4ReachabilityRow {
            label: "169.254.10.20 link-local",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([169, 254, 10, 20]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv4ReachabilityRow {
            label: "0.0.0.0 unspecified bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([0, 0, 0, 0]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "100.63.255.255 global below CGNAT",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([100, 63, 255, 255]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv4ReachabilityRow {
            label: "100.64.0.1 CGNAT bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([100, 64, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "100.127.255.254 CGNAT upper bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([100, 127, 255, 254]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "100.128.0.1 global above CGNAT",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([100, 128, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv4ReachabilityRow {
            label: "192.0.0.1 IETF protocol assignments bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([192, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "192.0.1.1 global between 192.0.0/24 and 192.0.2/24",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([192, 0, 1, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv4ReachabilityRow {
            label: "192.0.2.1 TEST-NET-1 bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([192, 0, 2, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "192.88.99.1 deprecated 6to4 relay bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([192, 88, 99, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "198.18.0.1 benchmarking bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([198, 18, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "198.19.255.254 benchmarking upper bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([198, 19, 255, 254]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "198.20.0.1 global above benchmarking",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([198, 20, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv4ReachabilityRow {
            label: "198.51.100.1 TEST-NET-2 bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([198, 51, 100, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "203.0.113.1 TEST-NET-3 bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([203, 0, 113, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "224.0.0.1 multicast bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([224, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "240.0.0.1 reserved bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([240, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "255.255.255.255 limited broadcast bogon",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([255, 255, 255, 255]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv4ReachabilityRow {
            label: "8.8.8.8 global unicast",
            endpoint: build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([8, 8, 8, 8]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
    ];

    // Act & Assert
    for row in rows {
        // Act
        let actual = row.endpoint.reachability();

        // Assert
        assert_eq!(actual, row.expected, "case {}", row.label);
    }
} // ipv4_peer_endpoint_reachability_classifies_all_iana_blocks_and_boundaries

/// Covers: SW-02@v2, BRANCH-IPV6-REACHABILITY-CLASSIFICATION
/// Contract: Ipv6PeerEndpoint::reachability classifies ::1, fc00::/7, fe80::/10, allocated 2000::/3 outside special-purpose blocks, and all special-purpose/unallocated bogon blocks.
/// Arrange: table of direct build_ipv6_peer_endpoint fixtures covering ::1, fc00::/7, fe80::/10, 2000::1, 2001:0200::1, 3fff:1000::1, 2001::/23, 2001:20::/28, 2001:db8::/32, 2002::/16, 3fff::/20, 5f00::/16, ::, ::ffff:0:0/96, ::ffff:0:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, and ff00::/8.
/// Act: evaluate Ipv6PeerEndpoint::reachability on each row.
/// Assert: every row matches its expected PeerIpReachability classification.
#[test]
fn ipv6_peer_endpoint_reachability_classifies_all_iana_blocks_and_special_exclusions() {
    // Arrange
    let rows = [
        Ipv6ReachabilityRow {
            label: "::1 loopback",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Loopback,
        },
        Ipv6ReachabilityRow {
            label: "fc00::1 ULA private",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0xFC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv6ReachabilityRow {
            label: "fdff::1 ULA upper private",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0xFD, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv6ReachabilityRow {
            label: "fe80::1 link-local",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv6ReachabilityRow {
            label: "febf::1 link-local upper",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0xFE, 0xBF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::PrivateOrLan,
        },
        Ipv6ReachabilityRow {
            label: "fec0::1 deprecated site-local bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0xFE, 0xC0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "2000::1 global unicast",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv6ReachabilityRow {
            label: "2001:0000::1 Teredo / IETF 2001::/23 bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x20, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "2001:01ff::1 upper 2001::/23 bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x20, 0x01, 0x01, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "2001:0200::1 global above 2001::/23 (note RFC 5180 is /48 inside 2001:2::, outside listed /23)",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x20, 0x01, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv6ReachabilityRow {
            label: "2001:20::1 ORCHIDv2 bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x20, 0x01, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "2001:db8::1 documentation bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "2002::1 6to4 bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "3fff:0fff::1 RFC 9637 documentation bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x3F, 0xFF, 0x0F, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "3fff:1000::1 global above 3fff::/20",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x3F, 0xFF, 0x10, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::GlobalUnicast,
        },
        Ipv6ReachabilityRow {
            label: "5f00::1 SRv6 SID bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x5F, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: ":: unspecified bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0_u8; 16]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "::ffff:1.1.1.1 IPv4-mapped bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 1, 1, 1, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "::ffff:0:1.1.1.1 IPv4-translated bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 1, 1, 1, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "64:ff9b::1 NAT64 bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "64:ff9b:1::1 local-use NAT64 bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0, 0x64, 0xFF, 0x9B, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "100::1 discard bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
        Ipv6ReachabilityRow {
            label: "ff02::1 multicast bogon",
            endpoint: build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ..Default::default()
            }),
            expected: PeerIpReachability::Bogon,
        },
    ];

    // Act & Assert
    for row in rows {
        // Act
        let actual = row.endpoint.reachability();

        // Assert
        assert_eq!(actual, row.expected, "case {}", row.label);
    }
} // ipv6_peer_endpoint_reachability_classifies_all_iana_blocks_and_special_exclusions
