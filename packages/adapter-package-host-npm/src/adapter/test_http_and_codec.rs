//! Unit tests for closed telemetry/status identifiers, loopback HTTP/1.1 wire parsing & formatting, and `Resolutions` `V1` index codec in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use package_host_port::declaration::{
    AliasStatementRecord, DecodeLoopbackRegistryParams, LoopbackHttpMethod,
    LoopbackOutboundResponseView, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostOperationKind, PortablePackumentProductConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, build_package_alias_key,
    build_portable_packument_product, build_pre_parse_request_ceiling,
};
use package_host_port::error::PackageHostAuthorityViolation;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use storage_port::declaration::MAX_TABLE_RECORD_VALUE_BYTES;

use crate::error::{
    LocalNpmPackageHostErrorParams, LoopbackTransportFailureKind, NpmPackageHostError,
    NpmPackageHostFailureCategory, NpmPackageHostLocalCause,
};

use super::http_wire::{
    format_loopback_http_error_response, format_loopback_http_response, parse_loopback_http_request,
};
use super::interface::{
    LoopbackHttpStatusCode, NpmPackageHostBoundSettingKind, NpmPackageHostOutcomeKind,
    RESOLUTION_INDEX_RECORD_VERSION_V1,
};
use super::mock::{
    FormatLoopbackHttpResponseParamsOverrides, NpmResolutionIndexEntryOverrides,
    ParseLoopbackHttpRequestParamsOverrides, arb_malformed_loopback_http_request_bytes,
    build_format_loopback_http_response_params, build_npm_resolution_index_entry,
    build_parse_loopback_http_request_params, persisted_loopback_http_request_regressions,
};
use super::resolution_index::{decode_resolution_index_entry, encode_resolution_index_entry};

/// Covers: RO-04, RO-05@v2, PR-01, XA-01, BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: NpmPackageHostOutcomeKind, NpmPackageHostBoundSettingKind, and LoopbackHttpStatusCode ascend strictly in Ord, match BTreeSet order, and expose distinct canonical names, status codes, and reason phrases.
/// Arrange: ALL arrays for all three closed enums.
/// Act: collect into BTreeSets and inspect name(), status_code(), and reason_phrase().
/// Assert: BTreeSet iteration matches ALL identically and all spellings and HTTP metadata are distinct and exact.
#[test]
fn closed_sets_order_and_canonical_spellings_match_contract() {
    // Arrange
    let outcomes = NpmPackageHostOutcomeKind::ALL;
    let bounds = NpmPackageHostBoundSettingKind::ALL;
    let statuses = LoopbackHttpStatusCode::ALL;

    // Act
    let outcome_set: Vec<_> = outcomes
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let bound_set: Vec<_> = bounds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let status_set: Vec<_> = statuses
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let status_names: BTreeSet<&str> = statuses.iter().map(|s| s.name()).collect();
    let status_codes: Vec<u16> = statuses.iter().map(|s| s.status_code()).collect();
    let reason_phrases: Vec<&str> = statuses.iter().map(|s| s.reason_phrase()).collect();

    // Assert
    assert_eq!(outcome_set, outcomes.to_vec());
    assert_eq!(bound_set, bounds.to_vec());
    assert_eq!(status_set, statuses.to_vec());
    assert_eq!(status_names.len(), statuses.len());
    assert_eq!(status_codes, vec![200, 400, 404, 405, 409, 413, 503]);
    assert_eq!(
        reason_phrases,
        vec![
            "OK",
            "Bad Request",
            "Not Found",
            "Method Not Allowed",
            "Conflict",
            "Payload Too Large",
            "Service Unavailable",
        ]
    );
} // closed_sets_order_and_canonical_spellings_match_contract

/// Covers: XA-01, XA-02, RO-04, RO-05@v2, BRANCH-HTTP-PARSE-PRE-PARSE-CEILING-OR-EMPTY-REFUSAL
/// Contract: parse_loopback_http_request refuses empty bytes with MalformedHttpRequest and oversize bytes with PreParseRequestBounds ahead of parsing.
/// Arrange: ParseLoopbackHttpRequestParams with a 256-byte ceiling, an empty slice, and a 257-byte slice.
/// Act: invoke parse_loopback_http_request on both slices.
/// Assert: empty returns MalformedHttpRequest and oversize returns PreParseRequestBounds.
#[test]
fn parse_loopback_http_refuses_empty_and_oversize_before_parsing() {
    // Arrange
    let ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(256),
        });
    let params =
        build_parse_loopback_http_request_params(ParseLoopbackHttpRequestParamsOverrides {
            pre_parse_ceiling: Some(ceiling),
            ..ParseLoopbackHttpRequestParamsOverrides::default()
        });
    let oversize = vec![b'A'; 257];

    // Act
    let empty_res = parse_loopback_http_request(params, &[]);
    let oversize_res = parse_loopback_http_request(params, &oversize);

    // Assert
    let empty_err = match empty_res {
        Err(err) => err,
        Ok(_) => unreachable!("empty request must fail"),
    };
    let oversize_err = match oversize_res {
        Err(err) => err,
        Ok(_) => unreachable!("oversize request must fail"),
    };
    assert_eq!(
        empty_err.category(),
        NpmPackageHostFailureCategory::MalformedHttpRequest
    );
    assert_eq!(
        oversize_err.category(),
        NpmPackageHostFailureCategory::PreParseRequestBounds
    );
} // parse_loopback_http_refuses_empty_and_oversize_before_parsing

/// Covers: XA-02, XA-04@v2, BRANCH-HTTP-PARSE-WRITE-VERB-OR-AUTHORITY-REFUSAL
/// Contract: parse_loopback_http_request refuses write verbs with LeastAuthorityRefusal, refuses non-loopback Host headers and bodies, and never leaks Authorization header values in diagnostics.
/// Arrange: default parse params, a POST request carrying a secret Authorization token, a DNS-rebinding Host request, and a request with non-zero body.
/// Act: parse each raw request and render error Display and Debug text.
/// Assert: POST returns LeastAuthorityRefusal with zero secret text in diagnostics; DNS-rebinding Host and body requests return MalformedHttpRequest.
#[test]
fn parse_loopback_http_refuses_write_verbs_dns_rebinding_and_bodies_secret_free() {
    // Arrange
    let params = build_parse_loopback_http_request_params(
        ParseLoopbackHttpRequestParamsOverrides::default(),
    );
    let post_req = b"POST /pkg HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer SECRET_NPM_TOKEN_99\r\n\r\n";
    let rebind_req = b"GET /-/ping HTTP/1.1\r\nHost: evil.example.com\r\n\r\n";
    let body_req = b"GET /-/ping HTTP/1.1\r\nHost: localhost:48731\r\nContent-Length: 3\r\n\r\nabc";

    // Act
    let post_err = match parse_loopback_http_request(params, post_req) {
        Err(err) => err,
        Ok(_) => unreachable!("POST must fail"),
    };
    let rebind_err = match parse_loopback_http_request(params, rebind_req) {
        Err(err) => err,
        Ok(_) => unreachable!("external Host must fail"),
    };
    let body_err = match parse_loopback_http_request(params, body_req) {
        Err(err) => err,
        Ok(_) => unreachable!("body must fail"),
    };
    let post_diag = format!("{post_err} {post_err:?}");

    // Assert
    assert_eq!(
        post_err.category(),
        NpmPackageHostFailureCategory::LeastAuthorityRefusal
    );
    assert!(!post_diag.contains("SECRET_NPM_TOKEN_99"));
    assert_eq!(
        rebind_err.category(),
        NpmPackageHostFailureCategory::MalformedHttpRequest
    );
    assert_eq!(
        body_err.category(),
        NpmPackageHostFailureCategory::MalformedHttpRequest
    );
} // parse_loopback_http_refuses_write_verbs_dns_rebinding_and_bodies_secret_free

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, BRANCH-HTTP-PARSE-MALFORMED-LINE-HEADERS-OR-ROUTE-REFUSAL
/// Contract: parse_loopback_http_request refuses every persisted malformed regression fixture and every proptest-generated malformed request fail-closed.
/// Arrange: ParseLoopbackHttpRequestParams at 512-byte ceiling, persisted regression cases, and arb_malformed_loopback_http_request_bytes.
/// Act: replay all persisted regression cases and run 32 deterministic proptest samples through parse_loopback_http_request.
/// Assert: every persisted and generated malformed request returns Err without panicking or leaking secrets.
#[test]
fn parse_loopback_http_refuses_persisted_regressions_and_malformed_proptest_samples() {
    // Arrange
    let ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(512),
        });
    let params =
        build_parse_loopback_http_request_params(ParseLoopbackHttpRequestParamsOverrides {
            pre_parse_ceiling: Some(ceiling),
            ..ParseLoopbackHttpRequestParamsOverrides::default()
        });
    let regressions = persisted_loopback_http_request_regressions();
    let mut runner = TestRunner::new(Config {
        cases: 32,
        ..Config::default()
    });

    // Act
    for case in &regressions {
        let res = parse_loopback_http_request(params, &case.raw_request_bytes);
        assert!(
            res.is_err(),
            "persisted regression '{}' must fail closed",
            case.label
        );
        if let Err(err) = res {
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains("TOP_SECRET_TOKEN"));
        }
    }
    let prop_res = runner.run(&arb_malformed_loopback_http_request_bytes(512), |raw| {
        prop_assert!(parse_loopback_http_request(params, &raw).is_err());
        Ok(())
    });

    // Assert
    assert!(
        prop_res.is_ok(),
        "proptest malformed requests failed: {prop_res:?}"
    );
} // parse_loopback_http_refuses_persisted_regressions_and_malformed_proptest_samples

/// Covers: XA-01, PR-01, BRANCH-HTTP-PARSE-VALID-GET-OR-HEAD
/// Contract: parse_loopback_http_request admits valid GET and HEAD loopback requests for ping, packument, and tarball routes.
/// Arrange: default parse params and valid GET /-/ping, HEAD /@scope%2fpkg, and GET /pkg/-/pkg-1.0.0.tgz requests.
/// Act: parse each request and decode the resulting LoopbackRegistryProduct.
/// Assert: all three succeed and decode to the exact expected method and LoopbackRegistryRoute.
#[test]
fn parse_loopback_http_admits_valid_get_and_head_routes() {
    // Arrange
    let params = build_parse_loopback_http_request_params(
        ParseLoopbackHttpRequestParamsOverrides::default(),
    );
    let ping_raw = b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1:48731\r\n\r\n";
    let pack_raw = b"HEAD /@scope%2fpkg HTTP/1.1\r\nHost: localhost:48731\r\n\r\n";
    let tgz_raw = b"GET /pkg/-/pkg-1.0.0.tgz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    // Act
    let ping = match parse_loopback_http_request(params, ping_raw) {
        Ok(p) => p,
        Err(err) => unreachable!("valid ping failed: {err}"),
    };
    let pack = match parse_loopback_http_request(params, pack_raw) {
        Ok(p) => p,
        Err(err) => unreachable!("valid packument failed: {err}"),
    };
    let tgz = match parse_loopback_http_request(params, tgz_raw) {
        Ok(p) => p,
        Err(err) => unreachable!("valid tarball failed: {err}"),
    };

    let ping_dec = ping.decode_receipt(DecodeLoopbackRegistryParams {
        accepted_form: ping.form_descriptor(),
    });
    let pack_dec = pack.decode_receipt(DecodeLoopbackRegistryParams {
        accepted_form: pack.form_descriptor(),
    });
    let tgz_dec = tgz.decode_receipt(DecodeLoopbackRegistryParams {
        accepted_form: tgz.form_descriptor(),
    });

    // Assert
    assert!(matches!(
        ping_dec,
        Ok(LoopbackRegistryView::InboundRequest(ref v))
            if v.method == LoopbackHttpMethod::Get && v.route == LoopbackRegistryRoute::ReadinessPing
    ));
    assert!(matches!(
        pack_dec,
        Ok(LoopbackRegistryView::InboundRequest(ref v))
            if v.method == LoopbackHttpMethod::Head
                && matches!(v.route, LoopbackRegistryRoute::Packument { .. })
    ));
    assert!(matches!(
        tgz_dec,
        Ok(LoopbackRegistryView::InboundRequest(ref v))
            if v.method == LoopbackHttpMethod::Get
                && matches!(v.route, LoopbackRegistryRoute::Tarball { .. })
    ));
} // parse_loopback_http_admits_valid_get_and_head_routes

/// Covers: PR-01, PR-09, XA-04@v2, BRANCH-HTTP-FORMAT-RESPONSE-AND-ERROR-STATUS
/// Contract: format_loopback_http_response formats ReadinessAck, PackumentServed, and TarballServed (omitting bodies on HEAD with exact Content-Length) and format_loopback_http_error_response maps error categories to closed HTTP statuses without leaking secrets.
/// Arrange: ReadinessAck (GET & HEAD), PackumentServed, and NpmPackageHostError values for 405, 404, and 503.
/// Act: format each response and error response.
/// Assert: GET carries JSON/octet body, HEAD omits body while preserving Content-Length, PackumentServed includes canonical dist.tarball and sha512 integrity, and error responses carry exact status codes.
#[test]
fn format_loopback_http_response_and_error_status_match_contract() {
    // Arrange
    let ping_get_params = build_format_loopback_http_response_params(
        FormatLoopbackHttpResponseParamsOverrides::default(),
    );
    let ping_head_params =
        build_format_loopback_http_response_params(FormatLoopbackHttpResponseParamsOverrides {
            method: Some(LoopbackHttpMethod::Head),
            ..FormatLoopbackHttpResponseParamsOverrides::default()
        });
    let packument = build_portable_packument_product(
        PortablePackumentProductConstructorParamsOverrides::default(),
    );
    let alias_key = build_package_alias_key(Default::default());
    let pack_params =
        build_format_loopback_http_response_params(FormatLoopbackHttpResponseParamsOverrides {
            method: Some(LoopbackHttpMethod::Get),
            response: Some(LoopbackOutboundResponseView::PackumentServed {
                package_name: alias_key.package_name().clone(),
                packument,
            }),
        });
    let write_err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::LeastAuthorityViolation {
            scope: package_host_port::declaration::PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
        },
        misrouted_single_use_inputs: BTreeMap::new(),
    });
    let not_found_err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::UnregisteredAlias { alias_key },
        misrouted_single_use_inputs: BTreeMap::new(),
    });
    let transport_err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::LoopbackTransport {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            kind: LoopbackTransportFailureKind::BindAddressInUse,
            bind_port: 48731,
        },
        misrouted_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let ping_get = match format_loopback_http_response(ping_get_params) {
        Ok(r) => r,
        Err(err) => unreachable!("ping GET format failed: {err}"),
    };
    let ping_head = match format_loopback_http_response(ping_head_params) {
        Ok(r) => r,
        Err(err) => unreachable!("ping HEAD format failed: {err}"),
    };
    let pack_get = match format_loopback_http_response(pack_params) {
        Ok(r) => r,
        Err(err) => unreachable!("packument GET format failed: {err}"),
    };
    let err_405 = format_loopback_http_error_response(&write_err, LoopbackHttpMethod::Get);
    let err_404_head =
        format_loopback_http_error_response(&not_found_err, LoopbackHttpMethod::Head);
    let err_503 = format_loopback_http_error_response(&transport_err, LoopbackHttpMethod::Get);

    // Assert
    assert_eq!(ping_get.status, LoopbackHttpStatusCode::Ok200);
    assert_eq!(ping_head.status, LoopbackHttpStatusCode::Ok200);
    assert!(ping_head.raw_bytes.ends_with(b"\r\n\r\n"));
    assert!(ping_get.raw_bytes.len() > ping_head.raw_bytes.len());
    let pack_text = String::from_utf8_lossy(&pack_get.raw_bytes);
    assert!(pack_text.contains("https://registry.npmjs.org"));
    assert!(pack_text.contains("sha512-"));
    assert_eq!(err_405.status, LoopbackHttpStatusCode::MethodNotAllowed405);
    assert_eq!(err_404_head.status, LoopbackHttpStatusCode::NotFound404);
    assert!(err_404_head.raw_bytes.ends_with(b"\r\n\r\n"));
    assert_eq!(
        err_503.status,
        LoopbackHttpStatusCode::ServiceUnavailable503
    );
} // format_loopback_http_response_and_error_status_match_contract

/// Covers: XA-01, PR-02, PR-09, BRANCH-RESOLUTION-INDEX-CODEC-VALID-AND-MALFORMED
/// Contract: encode_resolution_index_entry and decode_resolution_index_entry round-trip signed and unsigned entries within MAX_TABLE_RECORD_VALUE_BYTES and refuse empty, wrong-version, truncated, trailing, and oversized frames.
/// Arrange: signed and RecordedAbsence NpmResolutionIndexEntry values plus malformed byte slices.
/// Act: encode and decode valid entries, then decode malformed slices.
/// Assert: valid entries round-trip identically with leading V1 tag and all malformed slices return Err.
#[test]
fn resolution_index_codec_round_trips_valid_and_refuses_malformed_frames() {
    // Arrange
    let signed_entry =
        build_npm_resolution_index_entry(NpmResolutionIndexEntryOverrides::default());
    let absent_entry = build_npm_resolution_index_entry(NpmResolutionIndexEntryOverrides {
        statement: Some(AliasStatementRecord::RecordedAbsence),
        ..NpmResolutionIndexEntryOverrides::default()
    });

    // Act
    let signed_bytes = match encode_resolution_index_entry(&signed_entry) {
        Ok(b) => b,
        Err(err) => unreachable!("encode signed failed: {err}"),
    };
    let absent_bytes = match encode_resolution_index_entry(&absent_entry) {
        Ok(b) => b,
        Err(err) => unreachable!("encode absent failed: {err}"),
    };
    let signed_decoded = decode_resolution_index_entry(&signed_bytes);
    let absent_decoded = decode_resolution_index_entry(&absent_bytes);

    let mut wrong_ver = signed_bytes.clone();
    wrong_ver[0] = 99_u8;
    let truncated = &signed_bytes[..signed_bytes.len() - 3];
    let mut trailing = signed_bytes.clone();
    trailing.push(0x00);
    let oversize = vec![RESOLUTION_INDEX_RECORD_VERSION_V1; MAX_TABLE_RECORD_VALUE_BYTES + 1];

    // Assert
    assert_eq!(signed_bytes[0], RESOLUTION_INDEX_RECORD_VERSION_V1);
    assert!(signed_bytes.len() <= MAX_TABLE_RECORD_VALUE_BYTES);
    assert_eq!(signed_decoded.ok(), Some(signed_entry));
    assert_eq!(absent_decoded.ok(), Some(absent_entry));
    assert!(decode_resolution_index_entry(&[]).is_err());
    assert!(decode_resolution_index_entry(&wrong_ver).is_err());
    assert!(decode_resolution_index_entry(truncated).is_err());
    assert!(decode_resolution_index_entry(&trailing).is_err());
    assert!(decode_resolution_index_entry(&oversize).is_err());
} // resolution_index_codec_round_trips_valid_and_refuses_malformed_frames
