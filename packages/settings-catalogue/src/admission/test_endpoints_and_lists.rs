//! Unit tests for validated endpoint URLs, quorum RPC lists, tracker lists, schedule windows, and firewall port ranges in [`super`].

#![allow(clippy::expect_used)]

use firewall_port::declaration::FirewallPortSelectionMode;

use crate::declaration::{
    MAX_DISCOVERY_TRACKER_URLS, MAX_QUORUM_RPC_ENDPOINTS, MAX_SEEDING_SCHEDULE_WINDOWS,
    SeedingScheduleWindowConstructorParamsOverrides, SettingIdentifier, SettingValueDomainKind,
    SettingsBoundFieldKind, SettingsLoopbackPortConstructorParamsOverrides,
    build_seeding_schedule_window, build_settings_loopback_port,
};
use crate::error::{SettingsConstraintViolationKind, SettingsLocalRefusalCause};

use super::test::expected_setting_local_error;

use super::{
    LoopbackHostKind, LoopbackHttpFromPortParamsOverrides, MAX_ENDPOINT_URL_BYTES,
    SingleFirewallPortRangeParamsOverrides, SingleScheduleWindowParamsOverrides,
    SingleTrackerUrlParamsOverrides, ValidatedExplicitFirewallPortRange,
    ValidatedExplicitFirewallPortRangeConstructorParamsOverrides, ValidatedFirewallPortSelection,
    ValidatedHttpsEndpointUrl, ValidatedHttpsEndpointUrlConstructorParamsOverrides,
    ValidatedLoopbackHttpUrl, ValidatedLoopbackHttpUrlConstructorParamsOverrides,
    ValidatedRpcEndpointList, ValidatedRpcEndpointListConstructorParamsOverrides,
    ValidatedScheduleWindowList, ValidatedScheduleWindowListConstructorParamsOverrides,
    ValidatedServiceEndpointFromKindParamsOverrides, ValidatedServiceEndpointKind,
    ValidatedServiceEndpointUrl, ValidatedServiceEndpointUrlConstructorParamsOverrides,
    ValidatedTrackerUrlList, ValidatedTrackerUrlListConstructorParamsOverrides,
    build_https_service_endpoint_params, build_loopback_http_from_port_params,
    build_single_firewall_port_range_params, build_single_schedule_window_params,
    build_single_tracker_url_params,
    build_validated_explicit_firewall_port_range_constructor_params,
    build_validated_https_endpoint_url, build_validated_https_endpoint_url_constructor_params,
    build_validated_loopback_http_url, build_validated_loopback_http_url_constructor_params,
    build_validated_rpc_endpoint_list_constructor_params,
    build_validated_schedule_window_list_constructor_params,
    build_validated_service_endpoint_from_kind_params,
    build_validated_service_endpoint_url_constructor_params,
    build_validated_tracker_url_list_constructor_params,
};

/// Covers: ST-03@v2, ST-08, XA-01, XA-11, BRANCH-ENDPOINT-URL-SECRET-CREDENTIALS-REFUSED, BRANCH-ENDPOINT-URL-INVALID-OR-OUT-OF-BOUNDS, BRANCH-ENDPOINT-URL-VALID
/// Contract: HTTPS, loopback HTTP, and service endpoint URLs refuse authority userinfo credentials as SecretMaterialRefused, refuse invalid schemes/hosts/privileged ports/lengths/fragments/control bytes as InvalidEndpointOrRegistryUrl, and admit valid endpoints via try_new and infallible typed-params constructors.
/// Arrange: credential-bearing URLs, invalid remote/loopback/service URLs, valid URLs, and infallible typed-params structs.
/// Act: invoke try_new and infallible constructors across all three URL types.
/// Assert: credential URLs return SecretMaterialRefused, invalid URLs return InvalidEndpointOrRegistryUrl, and valid URLs preserve as_str/Display/host/port/kind.
#[test]
fn endpoint_urls_refuse_credentials_and_malformed_inputs_and_admit_valid_endpoints() {
    // Arrange
    let secret_https_err = expected_setting_local_error(
        SettingIdentifier::ChainArchiveEndpoint,
        SettingsLocalRefusalCause::SecretMaterialRefused {
            material_kind: None,
            custody_class: None,
        },
    );
    let secret_loopback_err = expected_setting_local_error(
        SettingIdentifier::SeedHostRqbitHttpEndpoint,
        SettingsLocalRefusalCause::SecretMaterialRefused {
            material_kind: None,
            custody_class: None,
        },
    );
    let invalid_loopback_err = expected_setting_local_error(
        SettingIdentifier::SeedHostRqbitHttpEndpoint,
        SettingsLocalRefusalCause::ConstraintViolation {
            setting: SettingIdentifier::SeedHostRqbitHttpEndpoint,
            violation: SettingsConstraintViolationKind::InvalidEndpointOrRegistryUrl,
            expected_domain: Some(SettingValueDomainKind::OptionalEndpointUrl),
            bound_field: None,
        },
    );
    let over_max_https = format!("https://example.com/{}", "a".repeat(MAX_ENDPOINT_URL_BYTES));

    // Act & Assert: credential userinfo refused on HTTPS and loopback HTTP
    let https_cred =
        ValidatedHttpsEndpointUrl::try_new(build_validated_https_endpoint_url_constructor_params(
            ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                setting: Some(SettingIdentifier::ChainArchiveEndpoint),
                raw_url: Some("https://user:pass@archive.example/v1".to_owned()),
            },
        ));
    assert_eq!(https_cred, Err(secret_https_err));

    let loopback_cred =
        ValidatedLoopbackHttpUrl::try_new(build_validated_loopback_http_url_constructor_params(
            ValidatedLoopbackHttpUrlConstructorParamsOverrides {
                setting: Some(SettingIdentifier::SeedHostRqbitHttpEndpoint),
                raw_url: Some("http://admin:secret@127.0.0.1:3030".to_owned()),
            },
        ));
    assert_eq!(loopback_cred, Err(secret_loopback_err));

    // Act & Assert: invalid HTTPS URLs
    for bad in [
        "https://a.b",
        over_max_https.as_str(),
        "http://archive.example/v1",
        "https:///path",
        "https://archive.example/v1#frag",
        "https://archive.example/v1 with space",
        "https://archive.example/v1\n",
    ] {
        let err = ValidatedHttpsEndpointUrl::try_new(
            build_validated_https_endpoint_url_constructor_params(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                    setting: Some(SettingIdentifier::ChainArchiveEndpoint),
                    raw_url: Some(bad.to_owned()),
                },
            ),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::ChainArchiveEndpoint,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::ChainArchiveEndpoint,
                    violation: SettingsConstraintViolationKind::InvalidEndpointOrRegistryUrl,
                    expected_domain: Some(SettingValueDomainKind::EndpointUrl),
                    bound_field: None,
                },
            ))
        );
    }

    // Act & Assert: invalid loopback HTTP and service URLs
    for bad_loopback in [
        "http://example.com:3030",
        "http://127.0.0.1:80",
        "http://127.0.0.1",
        "http://127.0.0.1:notaport",
        "http://[::1]:443/api",
        "https://127.0.0.1:3030",
        "http://localhost:3030#frag",
    ] {
        let err = ValidatedLoopbackHttpUrl::try_new(
            build_validated_loopback_http_url_constructor_params(
                ValidatedLoopbackHttpUrlConstructorParamsOverrides {
                    setting: Some(SettingIdentifier::SeedHostRqbitHttpEndpoint),
                    raw_url: Some(bad_loopback.to_owned()),
                },
            ),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::SeedHostRqbitHttpEndpoint,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::SeedHostRqbitHttpEndpoint,
                    violation: SettingsConstraintViolationKind::InvalidEndpointOrRegistryUrl,
                    expected_domain: Some(SettingValueDomainKind::OptionalEndpointUrl),
                    bound_field: None,
                },
            ))
        );
    }

    let bad_scheme_service = ValidatedServiceEndpointUrl::try_new(
        build_validated_service_endpoint_url_constructor_params(
            ValidatedServiceEndpointUrlConstructorParamsOverrides {
                setting: Some(SettingIdentifier::SeedHostRqbitHttpEndpoint),
                raw_url: Some("ws://127.0.0.1:3030".to_owned()),
            },
        ),
    );
    assert_eq!(bad_scheme_service, Err(invalid_loopback_err));

    // Act & Assert: valid URLs and infallible constructors
    let https = build_validated_https_endpoint_url(
        ValidatedHttpsEndpointUrlConstructorParamsOverrides::default(),
    );
    assert_eq!(https.as_str(), "https://archive.chaintorrent.example/v1");
    assert_eq!(https.to_string(), https.as_str());

    let loopback_v4 = build_validated_loopback_http_url(
        ValidatedLoopbackHttpUrlConstructorParamsOverrides::default(),
    );
    assert_eq!(loopback_v4.host(), LoopbackHostKind::Ipv4Loopback);
    assert_eq!(loopback_v4.port().get(), 3_030);
    assert_eq!(loopback_v4.as_str(), "http://127.0.0.1:3030");

    let loopback_v6 = ValidatedLoopbackHttpUrl::from_loopback_port(
        build_loopback_http_from_port_params(LoopbackHttpFromPortParamsOverrides {
            host: Some(LoopbackHostKind::Ipv6Loopback),
            port: Some(build_settings_loopback_port(
                SettingsLoopbackPortConstructorParamsOverrides { port: Some(8_080) },
            )),
        }),
    );
    assert_eq!(loopback_v6.as_str(), "http://[::1]:8080");
    assert_eq!(loopback_v6.to_string(), "http://[::1]:8080");

    let service_https = ValidatedServiceEndpointUrl::from_https(
        build_https_service_endpoint_params(Default::default()),
    );
    assert_eq!(service_https.as_str(), https.as_str());
    assert_eq!(
        service_https.kind(),
        &ValidatedServiceEndpointKind::HttpsRemote(https)
    );

    let service_loopback = ValidatedServiceEndpointUrl::from_validated(
        build_validated_service_endpoint_from_kind_params(
            ValidatedServiceEndpointFromKindParamsOverrides {
                kind: Some(ValidatedServiceEndpointKind::LoopbackHttp(loopback_v6)),
            },
        ),
    );
    assert_eq!(service_loopback.as_str(), "http://[::1]:8080");
    assert_eq!(service_loopback.to_string(), "http://[::1]:8080");

    let service_try_https = ValidatedServiceEndpointUrl::try_new(
        build_validated_service_endpoint_url_constructor_params(
            ValidatedServiceEndpointUrlConstructorParamsOverrides {
                setting: Some(SettingIdentifier::SeedHostRqbitHttpEndpoint),
                raw_url: Some("https://rqbit.chaintorrent.example/api".to_owned()),
            },
        ),
    )
    .expect("remote HTTPS service URL must succeed");
    assert_eq!(
        service_try_https.as_str(),
        "https://rqbit.chaintorrent.example/api"
    );
} // endpoint_urls_refuse_credentials_and_malformed_inputs_and_admit_valid_endpoints

/// Covers: ST-03@v2, ST-08, XA-01, BRANCH-QUORUM-RPC-LIST-INVALID, BRANCH-QUORUM-RPC-LIST-VALID, BRANCH-TRACKER-LIST-INVALID, BRANCH-TRACKER-LIST-VALID, BRANCH-SCHEDULE-LIST-INVALID, BRANCH-SCHEDULE-LIST-VALID, BRANCH-FIREWALL-PORT-RANGE-INVALID, BRANCH-FIREWALL-PORT-RANGE-VALID
/// Contract: RPC lists enforce 3..=16 distinct sorted HTTPS endpoints, tracker lists enforce 0..=32 distinct sorted URLs, schedule lists enforce 0..=16 strictly ascending non-overlapping windows, and firewall port ranges enforce 1..=64 span with exact mode projection.
/// Arrange: invalid and valid inputs for RPC list, tracker list, schedule list, and firewall port range/selection.
/// Act: invoke try_new and infallible constructors/projectors across all four types.
/// Assert: invalid cases fail with exact SettingsConstraintViolationKind and bound fields; valid cases preserve canonical sorted order and exact counts/modes.
#[test]
fn bounded_lists_and_firewall_port_ranges_enforce_invariants() {
    // Arrange: RPC list
    let u1 =
        build_validated_https_endpoint_url(ValidatedHttpsEndpointUrlConstructorParamsOverrides {
            setting: Some(SettingIdentifier::ChainRpcEndpoints),
            raw_url: Some("https://rpc-a.example/v1".to_owned()),
        });
    let u2 =
        build_validated_https_endpoint_url(ValidatedHttpsEndpointUrlConstructorParamsOverrides {
            setting: Some(SettingIdentifier::ChainRpcEndpoints),
            raw_url: Some("https://rpc-b.example/v1".to_owned()),
        });
    let u3 =
        build_validated_https_endpoint_url(ValidatedHttpsEndpointUrlConstructorParamsOverrides {
            setting: Some(SettingIdentifier::ChainRpcEndpoints),
            raw_url: Some("https://rpc-c.example/v1".to_owned()),
        });
    let too_many_rpc: Vec<ValidatedHttpsEndpointUrl> = (0..=MAX_QUORUM_RPC_ENDPOINTS)
        .map(|idx| {
            build_validated_https_endpoint_url(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                    setting: Some(SettingIdentifier::ChainRpcEndpoints),
                    raw_url: Some(format!("https://rpc-{idx}.example/v1")),
                },
            )
        })
        .collect();

    // Act & Assert: RPC list invalid & valid
    for bad_rpc in [
        vec![u1.clone(), u2.clone()],
        vec![u1.clone(), u1.clone(), u2.clone()],
        too_many_rpc,
    ] {
        let err = ValidatedRpcEndpointList::try_new(
            build_validated_rpc_endpoint_list_constructor_params(
                ValidatedRpcEndpointListConstructorParamsOverrides {
                    endpoints: Some(bad_rpc),
                },
            ),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::ChainRpcEndpoints,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::ChainRpcEndpoints,
                    violation: SettingsConstraintViolationKind::QuorumEndpointListInvalid,
                    expected_domain: Some(SettingValueDomainKind::RpcEndpointList),
                    bound_field: Some(SettingsBoundFieldKind::QuorumEndpointCount),
                },
            ))
        );
    }
    let valid_rpc =
        ValidatedRpcEndpointList::try_new(build_validated_rpc_endpoint_list_constructor_params(
            ValidatedRpcEndpointListConstructorParamsOverrides {
                endpoints: Some(vec![u3.clone(), u1.clone(), u2.clone()]),
            },
        ))
        .expect("3 distinct RPC endpoints must succeed");
    assert_eq!(valid_rpc.len(), 3);
    assert!(!valid_rpc.is_empty());
    assert_eq!(valid_rpc.endpoints(), &[u1.clone(), u2.clone(), u3]);

    // Arrange & Act & Assert: tracker list
    let too_many_trackers: Vec<ValidatedHttpsEndpointUrl> = (0..=MAX_DISCOVERY_TRACKER_URLS)
        .map(|idx| {
            build_validated_https_endpoint_url(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                    setting: Some(SettingIdentifier::DiscoveryTrackerUrls),
                    raw_url: Some(format!("https://tracker-{idx}.example/announce")),
                },
            )
        })
        .collect();
    for bad_trackers in [vec![u1.clone(), u1.clone()], too_many_trackers] {
        let err =
            ValidatedTrackerUrlList::try_new(build_validated_tracker_url_list_constructor_params(
                ValidatedTrackerUrlListConstructorParamsOverrides {
                    urls: Some(bad_trackers),
                },
            ));
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::DiscoveryTrackerUrls,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::DiscoveryTrackerUrls,
                    violation: SettingsConstraintViolationKind::OutOfBounds,
                    expected_domain: Some(SettingValueDomainKind::TrackerUrlList),
                    bound_field: None,
                },
            ))
        );
    }
    assert!(ValidatedTrackerUrlList::empty().urls().is_empty());
    let single_tracker = ValidatedTrackerUrlList::from_single(build_single_tracker_url_params(
        SingleTrackerUrlParamsOverrides {
            url: Some(u1.clone()),
        },
    ));
    assert_eq!(single_tracker.urls(), std::slice::from_ref(&u1));
    let valid_trackers =
        ValidatedTrackerUrlList::try_new(build_validated_tracker_url_list_constructor_params(
            ValidatedTrackerUrlListConstructorParamsOverrides {
                urls: Some(vec![u2.clone(), u1.clone()]),
            },
        ))
        .expect("2 distinct tracker URLs must succeed");
    assert_eq!(valid_trackers.urls(), &[u1, u2]);

    // Arrange & Act & Assert: schedule list
    let w1 = build_seeding_schedule_window(SeedingScheduleWindowConstructorParamsOverrides {
        start_minute_of_day: Some(60),
        end_minute_of_day: Some(120),
    });
    let w_overlap =
        build_seeding_schedule_window(SeedingScheduleWindowConstructorParamsOverrides {
            start_minute_of_day: Some(100),
            end_minute_of_day: Some(180),
        });
    let w2 = build_seeding_schedule_window(SeedingScheduleWindowConstructorParamsOverrides {
        start_minute_of_day: Some(120),
        end_minute_of_day: Some(240),
    });
    let too_many_windows: Vec<_> = (0..=MAX_SEEDING_SCHEDULE_WINDOWS)
        .map(|idx| {
            let start = u16::try_from(idx.saturating_mul(20)).expect("small index fits u16");
            build_seeding_schedule_window(SeedingScheduleWindowConstructorParamsOverrides {
                start_minute_of_day: Some(start),
                end_minute_of_day: Some(start.saturating_add(10)),
            })
        })
        .collect();
    for bad_windows in [vec![w1, w_overlap], vec![w2, w1], too_many_windows] {
        let err = ValidatedScheduleWindowList::try_new(
            build_validated_schedule_window_list_constructor_params(
                ValidatedScheduleWindowListConstructorParamsOverrides {
                    windows: Some(bad_windows),
                },
            ),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::SeedingScheduleWindows,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::SeedingScheduleWindows,
                    violation: SettingsConstraintViolationKind::ScheduleWindowCollectionInvalid,
                    expected_domain: Some(SettingValueDomainKind::ScheduleWindowList),
                    bound_field: None,
                },
            ))
        );
    }
    assert!(ValidatedScheduleWindowList::empty().windows().is_empty());
    let single_window =
        ValidatedScheduleWindowList::from_single(build_single_schedule_window_params(
            SingleScheduleWindowParamsOverrides { window: Some(w1) },
        ));
    assert_eq!(single_window.windows(), &[w1]);
    let valid_windows = ValidatedScheduleWindowList::try_new(
        build_validated_schedule_window_list_constructor_params(
            ValidatedScheduleWindowListConstructorParamsOverrides {
                windows: Some(vec![w1, w2]),
            },
        ),
    )
    .expect("adjacent non-overlapping windows must succeed");
    assert_eq!(valid_windows.windows(), &[w1, w2]);

    // Arrange & Act & Assert: firewall port range & selection
    let p_start = build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
        port: Some(40_000),
    });
    let p_inverted = build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
        port: Some(39_999),
    });
    let p_too_wide = build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
        port: Some(40_064),
    });
    let p_exact_max =
        build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
            port: Some(40_063),
        });
    for (start, end) in [(p_start, p_inverted), (p_start, p_too_wide)] {
        let err = ValidatedExplicitFirewallPortRange::try_new(
            build_validated_explicit_firewall_port_range_constructor_params(
                ValidatedExplicitFirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(start),
                    end_port: Some(end),
                },
            ),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::SeedingListeningPortMode,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::SeedingListeningPortMode,
                    violation: SettingsConstraintViolationKind::OutOfBounds,
                    expected_domain: Some(SettingValueDomainKind::FirewallPortSelection),
                    bound_field: Some(SettingsBoundFieldKind::LoopbackPort),
                },
            ))
        );
    }
    let single_range = ValidatedExplicitFirewallPortRange::from_single_port(
        build_single_firewall_port_range_params(SingleFirewallPortRangeParamsOverrides {
            port: Some(p_start),
        }),
    );
    assert_eq!(single_range.start_port(), p_start);
    assert_eq!(single_range.end_port(), p_start);
    assert_eq!(single_range.port_count(), 1);
    let max_range = ValidatedExplicitFirewallPortRange::try_new(
        build_validated_explicit_firewall_port_range_constructor_params(
            ValidatedExplicitFirewallPortRangeConstructorParamsOverrides {
                start_port: Some(p_start),
                end_port: Some(p_exact_max),
            },
        ),
    )
    .expect("exact 64-port span must succeed");
    assert_eq!(max_range.port_count(), 64);
    assert_eq!(
        ValidatedFirewallPortSelection::Random.mode(),
        FirewallPortSelectionMode::Random
    );
    assert_eq!(
        ValidatedFirewallPortSelection::ExplicitPort { port: p_start }.mode(),
        FirewallPortSelectionMode::ExplicitPort
    );
    assert_eq!(
        ValidatedFirewallPortSelection::ExplicitRange { range: max_range }.mode(),
        FirewallPortSelectionMode::ExplicitRange
    );
} // bounded_lists_and_firewall_port_ranges_enforce_invariants
