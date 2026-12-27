//! Unit tests for `decode_ut_pex_message`, `PexDiscoveryAdapter::try_new`, and accessors & `Debug`.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
};

use crate::error::{
    PexDiscoveryError, PexDiscoveryErrorKind, PexInnerClockErrorParams,
    PexProtocolFramingErrorParams, PexProtocolRefusalReason,
};
use crate::settings::{
    PexDiscoverySettings, PexDiscoverySettingsOverrides, build_pex_discovery_settings,
};

use super::{
    BEP10_EXTENDED_MESSAGE_ID, BEP10_HANDSHAKE_EXTENSION_ID, DecodeUtPexMessageDeps,
    DecodeUtPexMessageFn, DecodeUtPexMessageParams, DecodeUtPexMessagePayload,
    MAX_BENCODE_NESTING_DEPTH, PexDiscoveryAdapter, PexDiscoveryAdapterConstructorParams,
    StubPexExchangeController, build_decode_ut_pex_message_deps,
    build_decode_ut_pex_message_params, decode_ut_pex_message, encode_ut_pex_frame,
    mock_decode_ut_pex_message,
};

fn build_clock_deps_with_scope(
    scope: ClockAuthorityScope,
    forms: BTreeSet<ClockRequestForm>,
) -> CallClockDeps {
    let declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: scope,
        accepted_request_forms: forms,
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("valid clock declaration");
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
        ..Default::default()
    });
    CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration,
                port: Box::new(substitute),
            },
        )]),
    }
}

/// Covers: SW-02@v3, XA-04@v4, BRANCH-PEX-FRAME-EXCEEDS-MAX-BYTES
/// Contract: decode_ut_pex_message refuses frames exceeding max_pex_message_bytes ahead of header or bencode parsing.
/// Arrange: a 513-byte buffer and DecodeUtPexMessageParams with max_pex_message_bytes = 512.
/// Act: invoke decode_ut_pex_message.
/// Assert: returns exact Err(PexDiscoveryError::protocol_framing) with FrameExceedsMaxByteLength and observed_byte_length Some(513).
#[test]
fn decode_ut_pex_message_refuses_frame_exceeding_max_bytes() {
    // Arrange
    let deps = build_decode_ut_pex_message_deps(Default::default());
    let params = DecodeUtPexMessageParams {
        max_pex_message_bytes: 512,
    };
    let oversized = vec![BEP10_EXTENDED_MESSAGE_ID; 513];
    let expected = PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams {
        reason: PexProtocolRefusalReason::FrameExceedsMaxByteLength,
        observed_byte_length: Some(513),
    });

    // Act
    let result = decode_ut_pex_message(
        &deps,
        params,
        DecodeUtPexMessagePayload {
            raw_frame: &oversized,
        },
    );

    // Assert
    assert_eq!(result, Err(expected));
} // decode_ut_pex_message_refuses_frame_exceeding_max_bytes

/// Covers: SW-02@v3, XA-04@v4, BRANCH-PEX-FRAME-INVALID-EXTENSION-HEADER
/// Contract: decode_ut_pex_message refuses frames shorter than 2 bytes, with message_id != 20, or with ext_id == 0.
/// Arrange: four invalid headers (empty, 1-byte, wrong message ID 19, handshake ext ID 0).
/// Act: invoke decode_ut_pex_message for each invalid header.
/// Assert: every case returns exact Err(PexDiscoveryError::protocol_framing) with InvalidExtensionHeader and matching observed_byte_length.
#[test]
fn decode_ut_pex_message_refuses_invalid_extension_headers() {
    // Arrange
    let deps = build_decode_ut_pex_message_deps(Default::default());
    let params = build_decode_ut_pex_message_params(Default::default());
    let cases: [&[u8]; 4] = [
        &[],
        &[BEP10_EXTENDED_MESSAGE_ID],
        &[19_u8, 1_u8, b'd', b'e'],
        &[
            BEP10_EXTENDED_MESSAGE_ID,
            BEP10_HANDSHAKE_EXTENSION_ID,
            b'd',
            b'e',
        ],
    ];

    // Act & Assert
    for raw_frame in cases {
        let expected = PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams {
            reason: PexProtocolRefusalReason::InvalidExtensionHeader,
            observed_byte_length: Some(raw_frame.len()),
        });
        let result = decode_ut_pex_message(&deps, params, DecodeUtPexMessagePayload { raw_frame });
        assert_eq!(result, Err(expected));
    }
} // decode_ut_pex_message_refuses_invalid_extension_headers

/// Covers: SW-02@v3, XA-04@v4, BRANCH-PEX-FRAME-MALFORMED-BENCODE
/// Contract: decode_ut_pex_message refuses non-dict roots, truncated bencode, nesting past MAX_BENCODE_NESTING_DEPTH, non-byte-string added/added6, and trailing bytes.
/// Arrange: five malformed bencode frames including a 17-deep nested list exceeding MAX_BENCODE_NESTING_DEPTH.
/// Act: invoke decode_ut_pex_message on each frame.
/// Assert: every case returns exact Err(PexDiscoveryError::protocol_framing) with MalformedBencode and exact raw_frame byte length.
#[test]
fn decode_ut_pex_message_refuses_malformed_bencode_frames() {
    // Arrange
    let deps = build_decode_ut_pex_message_deps(Default::default());
    let params = build_decode_ut_pex_message_params(Default::default());
    let mut over_nested = vec![BEP10_EXTENDED_MESSAGE_ID, 1_u8, b'd', b'1', b':', b'a'];
    let overflow_depth = MAX_BENCODE_NESTING_DEPTH.saturating_add(1);
    over_nested.extend(std::iter::repeat_n(b'l', overflow_depth));
    over_nested.extend(std::iter::repeat_n(b'e', overflow_depth));
    over_nested.push(b'e');

    let cases: Vec<Vec<u8>> = vec![
        vec![BEP10_EXTENDED_MESSAGE_ID, 1_u8, b'l', b'e'],
        vec![
            BEP10_EXTENDED_MESSAGE_ID,
            1_u8,
            b'd',
            b'5',
            b':',
            b'a',
            b'd',
            b'd',
            b'e',
            b'd',
            b'i',
            b'1',
            b'e',
            b'e',
        ],
        vec![
            BEP10_EXTENDED_MESSAGE_ID,
            1_u8,
            b'd',
            b'6',
            b':',
            b'a',
            b'd',
            b'd',
            b'e',
            b'd',
            b'6',
            b'l',
            b'e',
            b'e',
        ],
        vec![BEP10_EXTENDED_MESSAGE_ID, 1_u8, b'd', b'e', b'X'],
        over_nested,
    ];

    // Act & Assert
    for frame in &cases {
        let expected = PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams {
            reason: PexProtocolRefusalReason::MalformedBencode,
            observed_byte_length: Some(frame.len()),
        });
        let result = decode_ut_pex_message(
            &deps,
            params,
            DecodeUtPexMessagePayload { raw_frame: frame },
        );
        assert_eq!(result, Err(expected));
    }
} // decode_ut_pex_message_refuses_malformed_bencode_frames

/// Covers: SW-02@v3, XA-04@v4, BRANCH-PEX-FRAME-MALFORMED-COMPACT-PEER-LIST
/// Contract: decode_ut_pex_message refuses added lengths not divisible by 6 and added6 lengths not divisible by 18.
/// Arrange: one frame with 5-byte added list and one frame with 17-byte added6 list.
/// Act: invoke decode_ut_pex_message on both frames.
/// Assert: both return exact Err(PexDiscoveryError::protocol_framing) with MalformedCompactPeerList and observed_byte_length equal to the offending list length.
#[test]
fn decode_ut_pex_message_refuses_unaligned_compact_peer_lists() {
    // Arrange
    let deps = build_decode_ut_pex_message_deps(Default::default());
    let params = build_decode_ut_pex_message_params(Default::default());
    let bad_v4 = b"\x14\x01d5:added5:12345e";
    let bad_v6 = b"\x14\x01d6:added617:0123456789abcdefge";

    // Act
    let v4_result = decode_ut_pex_message(
        &deps,
        params,
        DecodeUtPexMessagePayload { raw_frame: bad_v4 },
    );
    let v6_result = decode_ut_pex_message(
        &deps,
        params,
        DecodeUtPexMessagePayload { raw_frame: bad_v6 },
    );

    // Assert
    assert_eq!(
        v4_result,
        Err(PexDiscoveryError::protocol_framing(
            PexProtocolFramingErrorParams {
                reason: PexProtocolRefusalReason::MalformedCompactPeerList,
                observed_byte_length: Some(5),
            }
        ))
    );
    assert_eq!(
        v6_result,
        Err(PexDiscoveryError::protocol_framing(
            PexProtocolFramingErrorParams {
                reason: PexProtocolRefusalReason::MalformedCompactPeerList,
                observed_byte_length: Some(17),
            }
        ))
    );
} // decode_ut_pex_message_refuses_unaligned_compact_peer_lists

/// Covers: SW-02@v3, BRANCH-PEX-FRAME-DECODED
/// Contract: decode_ut_pex_message decodes IPv4 added and IPv6 added6 compact lists in wire order and admits empty dictionaries.
/// Arrange: one frame carrying two IPv4 peers and one IPv6 peer plus one empty dictionary frame and a function-pointer check against mock_decode_ut_pex_message.
/// Act: invoke decode_ut_pex_message on both frames and verify DecodeUtPexMessageFn signature compatibility.
/// Assert: endpoints match wire order with exact big-endian ports and the empty dictionary returns an empty Vec.
#[test]
fn decode_ut_pex_message_decodes_ipv4_ipv6_and_empty_dict() {
    // Arrange
    let deps = DecodeUtPexMessageDeps {};
    let params = build_decode_ut_pex_message_params(Default::default());
    let expected_endpoints = vec![
        CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [198, 51, 100, 1],
            port: 6_881,
        }),
        CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [203, 0, 113, 9],
            port: 51_413,
        }),
        CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
            octets: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 6_889,
        }),
    ];
    let frame = encode_ut_pex_frame(&expected_endpoints);
    let empty_dict = [BEP10_EXTENDED_MESSAGE_ID, 1_u8, b'd', b'e'];
    let fn_ptr: DecodeUtPexMessageFn = decode_ut_pex_message;
    let mock_ptr: DecodeUtPexMessageFn = mock_decode_ut_pex_message;

    // Act
    let decoded = fn_ptr(
        &deps,
        params,
        DecodeUtPexMessagePayload { raw_frame: &frame },
    );
    let empty = decode_ut_pex_message(
        &deps,
        params,
        DecodeUtPexMessagePayload {
            raw_frame: &empty_dict,
        },
    );
    let mocked = mock_ptr(
        &deps,
        params,
        DecodeUtPexMessagePayload {
            raw_frame: &empty_dict,
        },
    );

    // Assert
    assert_eq!(decoded, Ok(expected_endpoints));
    assert_eq!(empty, Ok(Vec::new()));
    assert!(mocked.is_ok());
} // decode_ut_pex_message_decodes_ipv4_ipv6_and_empty_dict

/// Covers: XA-04@v4, XA-10@v3, BRANCH-PEX-ADAPTER-NEW-UNSELECTED-CLOCK
/// Contract: PexDiscoveryAdapter::try_new refuses an absent ClockIdentifier in clock_deps.members with InnerClock carrying UnselectedIdentifier.
/// Arrange: empty CallClockDeps and default PexDiscoverySettings.
/// Act: invoke PexDiscoveryAdapter::try_new.
/// Assert: returns exact Err(PexDiscoveryError::inner_clock) with MonotonicSample and ClockRefusalDetail::UnselectedIdentifier.
#[test]
fn adapter_try_new_refuses_unselected_clock_identifier() {
    // Arrange
    let controller = StubPexExchangeController::new_empty();
    let expected = PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
        operation: ClockOperationKind::MonotonicSample,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            }),
        }),
    });

    // Act
    let result = PexDiscoveryAdapter::try_new(PexDiscoveryAdapterConstructorParams {
        settings: PexDiscoverySettings::defaults(),
        clock_identifier: ClockIdentifier::OsClock,
        clock_deps: CallClockDeps {
            members: BTreeMap::new(),
        },
        exchange_transport: Box::new(controller.into_transport()),
    });

    // Assert
    assert_eq!(result.unwrap_err(), expected);
} // adapter_try_new_refuses_unselected_clock_identifier

/// Covers: XA-04@v4, XA-10@v3, BRANCH-PEX-ADAPTER-NEW-CLOCK-ACCEPTANCE-REFUSED
/// Contract: PexDiscoveryAdapter::try_new refuses a clock handle whose scope or accepted forms do not admit MonotonicSample or RetryBackoffWait(bounds).
/// Arrange: retry-enabled settings paired with a MonotonicReadOnly clock handle lacking RetryBackoffWait.
/// Act: invoke PexDiscoveryAdapter::try_new.
/// Assert: returns Err(PexDiscoveryError) with InnerClock, MonotonicSample, and ReceiptFormRefusal on RequestInput.
#[test]
fn adapter_try_new_refuses_under_authorized_clock_handle() {
    // Arrange
    let controller = StubPexExchangeController::new_empty();
    let read_only_clock = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadOnly,
        BTreeSet::from([ClockRequestForm::MonotonicSample]),
    );
    let expected = PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
        operation: ClockOperationKind::MonotonicSample,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        }),
    });

    // Act
    let result = PexDiscoveryAdapter::try_new(PexDiscoveryAdapterConstructorParams {
        settings: PexDiscoverySettings::defaults(),
        clock_identifier: ClockIdentifier::OsClock,
        clock_deps: read_only_clock,
        exchange_transport: Box::new(controller.into_transport()),
    });

    // Assert
    let err = result.unwrap_err();
    assert_eq!(err, expected);
    assert_eq!(err.kind(), PexDiscoveryErrorKind::InnerClock);
    assert!(err.source().is_some());
} // adapter_try_new_refuses_under_authorized_clock_handle

/// Covers: SW-02@v3, XA-10@v3, BRANCH-PEX-ADAPTER-NEW-ZERO-RETRY-MONOTONIC-READ-ONLY, BRANCH-PEX-ADAPTER-INSPECT-AND-DEBUG
/// Contract: PexDiscoveryAdapter::try_new with max_retry_attempts == 0 sets retry_backoff_bounds = None and required_clock_scope = MonotonicReadOnly and formats secret-free Debug metadata.
/// Arrange: settings with max_retry_attempts = 0 and a MonotonicReadOnly clock handle.
/// Act: construct PexDiscoveryAdapter::try_new, inspect all accessors, and format via Debug.
/// Assert: retry_backoff_bounds is None, required_clock_scope is MonotonicReadOnly, settings and declaration match, and Debug omits secret/handle internals.
#[test]
fn adapter_try_new_zero_retry_uses_monotonic_read_only_and_formats_debug() {
    // Arrange
    let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let read_only_clock = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadOnly,
        BTreeSet::from([ClockRequestForm::MonotonicSample]),
    );
    let controller = StubPexExchangeController::new_empty();

    // Act
    let adapter = PexDiscoveryAdapter::try_new(PexDiscoveryAdapterConstructorParams {
        settings,
        clock_identifier: ClockIdentifier::OsClock,
        clock_deps: read_only_clock,
        exchange_transport: Box::new(controller.into_transport()),
    })
    .expect("zero-retry adapter constructs with MonotonicReadOnly clock");
    let rendered_debug = format!("{adapter:?}");

    // Assert
    assert_eq!(adapter.settings(), settings);
    assert_eq!(
        adapter.declaration().max_candidates_per_query(),
        settings.max_candidates_per_query().get()
    );
    assert_eq!(adapter.retry_backoff_bounds(), None);
    assert_eq!(
        adapter.required_clock_scope(),
        ClockAuthorityScope::MonotonicReadOnly
    );
    assert!(rendered_debug.contains("PexDiscoveryAdapter"));
    assert!(rendered_debug.contains("MonotonicReadOnly"));
    assert!(rendered_debug.contains(".."));
} // adapter_try_new_zero_retry_uses_monotonic_read_only_and_formats_debug

/// Covers: SW-02@v3, XA-10@v3, BRANCH-PEX-ADAPTER-NEW-RETRY-ENABLED-MONOTONIC-READ-AND-WAIT
/// Contract: PexDiscoveryAdapter::try_new with max_retry_attempts >= 1 stores Some(RetryBackoffBounds) and MonotonicReadAndWait.
/// Arrange: default settings (max_retry_attempts = 3) and a MonotonicReadAndWait clock handle advertising both MonotonicSample and RetryBackoffWait(bounds).
/// Act: construct PexDiscoveryAdapter::try_new and inspect retry_backoff_bounds and required_clock_scope.
/// Assert: retry_backoff_bounds equals Some(expected_bounds) and required_clock_scope equals MonotonicReadAndWait.
#[test]
fn adapter_try_new_retry_enabled_uses_monotonic_read_and_wait() {
    // Arrange
    let settings = PexDiscoverySettings::defaults();
    let expected_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: settings.retry_initial_backoff_millis(),
        max_ceiling_millis: settings.retry_backoff_ceiling_millis(),
        max_attempts: u32::from(settings.max_retry_attempts()),
    })
    .expect("valid retry backoff bounds");
    let clock_deps = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadAndWait,
        BTreeSet::from([
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::RetryBackoffWait(expected_bounds),
        ]),
    );
    let controller = StubPexExchangeController::new_empty();

    // Act
    let adapter = PexDiscoveryAdapter::try_new(PexDiscoveryAdapterConstructorParams {
        settings,
        clock_identifier: ClockIdentifier::OsClock,
        clock_deps,
        exchange_transport: Box::new(controller.into_transport()),
    })
    .expect("retry-enabled adapter constructs with MonotonicReadAndWait clock");

    // Assert
    assert_eq!(adapter.retry_backoff_bounds(), Some(expected_bounds));
    assert_eq!(
        adapter.required_clock_scope(),
        ClockAuthorityScope::MonotonicReadAndWait
    );
} // adapter_try_new_retry_enabled_uses_monotonic_read_and_wait
