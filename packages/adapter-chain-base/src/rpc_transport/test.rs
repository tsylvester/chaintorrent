//! Unit tests for [`super`] closed-set identifiers, request validation/encoding, TLS policy, transport configuration, and HTTP/TLS classifiers.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::{
    TlsProfileDescriptorFormDescriptor, arb_malformed_tls_profile_descriptor,
};
use serde_json::json;

use crate::error::{
    BaseChainErrorDetail, BaseHttpStatusCode, BaseRpcTransportReason, BaseTlsRefusalReason,
};
use crate::settings::{
    BaseChainAdapterSettings, BaseChainAdapterSettingsOverrides, BaseEndpointRole,
    BaseRetryAndDeadlineSettingsConstructorParamsOverrides,
    ValidatedBaseChainAdapterSettingsParamsOverrides, build_base_chain_adapter_settings,
    build_base_retry_and_deadline_settings, build_validated_base_chain_adapter_settings_params,
};

use super::{
    BaseHttpRetryDisposition, BaseJsonRpcMethod, BaseJsonRpcRequest,
    BaseJsonRpcRequestConstructorParams, BaseJsonRpcRequestConstructorParamsOverrides,
    BaseRpcBlockTag, BaseRpcTransportConfig, BaseRpcTransportDomain, BaseRpcTransportDomainError,
    BaseTlsChannelPolicy, BaseTlsNegotiationVerdict, JSON_RPC_VERSION_LITERAL,
    MAX_RPC_REQUEST_PARAMS_BYTES, build_base_json_rpc_request,
    build_base_json_rpc_request_constructor_params, classify_http_status, classify_tls_negotiation,
};

// Covers: XA-01@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
// Contract: all five closed-set identifiers maintain strictly ascending derived Ord and distinct nonzero wire codes and round-trip boundary admission while failing closed on unknown names or zero/out-of-range wire codes.
// Arrange: ALL slices for BaseRpcTransportDomain, BaseJsonRpcMethod, BaseRpcBlockTag, BaseHttpRetryDisposition, and BaseTlsNegotiationVerdict.
// Act: verify ascending Ord/wire_code, BTreeSet ordering, round-trip try_from_name/TryFrom<&str>/try_from_wire_code/TryFrom<u8>, and unknown/zero refusals.
// Assert: every valid variant round-trips and every unknown spelling or zero/out-of-range wire code returns the exact BaseRpcTransportDomainError.
#[test]
fn closed_set_identifiers_order_and_boundary_admissions() {
    // Arrange
    fn check_closed_set<T>(
        all: &[T],
        domain: BaseRpcTransportDomain,
        name_fn: fn(T) -> &'static str,
        code_fn: fn(T) -> u8,
        from_name: fn(&str) -> Result<T, BaseRpcTransportDomainError>,
        from_code: fn(u8) -> Result<T, BaseRpcTransportDomainError>,
    ) where
        T: Copy
            + Ord
            + std::fmt::Debug
            + TryFrom<&'static str, Error = BaseRpcTransportDomainError>
            + TryFrom<u8, Error = BaseRpcTransportDomainError>,
    {
        assert!(!all.is_empty());
        for pair in all.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(code_fn(pair[0]) < code_fn(pair[1]));
        }
        let ordered: Vec<T> = all
            .iter()
            .rev()
            .copied()
            .collect::<BTreeSet<T>>()
            .into_iter()
            .collect();
        assert_eq!(ordered.as_slice(), all);
        for (idx, &variant) in all.iter().enumerate() {
            let expected_code = u8::try_from(idx.saturating_add(1)).expect("closed set fits in u8");
            assert_eq!(code_fn(variant), expected_code);
            let spelling = name_fn(variant);
            assert!(!spelling.is_empty());
            assert_eq!(from_name(spelling), Ok(variant));
            assert_eq!(T::try_from(spelling), Ok(variant));
            assert_eq!(from_code(expected_code), Ok(variant));
            assert_eq!(T::try_from(expected_code), Ok(variant));
        }
        assert_eq!(
            from_name(""),
            Err(BaseRpcTransportDomainError::UnknownName { domain })
        );
        assert_eq!(
            from_name("UNKNOWN_VARIANT"),
            Err(BaseRpcTransportDomainError::UnknownName { domain })
        );
        assert_eq!(
            from_code(0_u8),
            Err(BaseRpcTransportDomainError::UnrecognizedWireCode {
                domain,
                wire_code: 0_u8,
            })
        );
        assert_eq!(
            from_code(255_u8),
            Err(BaseRpcTransportDomainError::UnrecognizedWireCode {
                domain,
                wire_code: 255_u8,
            })
        );
    }

    // Act & Assert
    check_closed_set(
        &BaseRpcTransportDomain::ALL,
        BaseRpcTransportDomain::Domain,
        BaseRpcTransportDomain::name,
        BaseRpcTransportDomain::wire_code,
        BaseRpcTransportDomain::try_from_name,
        BaseRpcTransportDomain::try_from_wire_code,
    );
    check_closed_set(
        &BaseJsonRpcMethod::ALL,
        BaseRpcTransportDomain::RpcMethod,
        BaseJsonRpcMethod::name,
        BaseJsonRpcMethod::wire_code,
        BaseJsonRpcMethod::try_from_name,
        BaseJsonRpcMethod::try_from_wire_code,
    );
    check_closed_set(
        &BaseRpcBlockTag::ALL,
        BaseRpcTransportDomain::BlockTag,
        BaseRpcBlockTag::name,
        BaseRpcBlockTag::wire_code,
        BaseRpcBlockTag::try_from_name,
        BaseRpcBlockTag::try_from_wire_code,
    );
    check_closed_set(
        &BaseHttpRetryDisposition::ALL,
        BaseRpcTransportDomain::HttpRetryClass,
        BaseHttpRetryDisposition::name,
        BaseHttpRetryDisposition::wire_code,
        BaseHttpRetryDisposition::try_from_name,
        BaseHttpRetryDisposition::try_from_wire_code,
    );
    check_closed_set(
        &BaseTlsNegotiationVerdict::ALL,
        BaseRpcTransportDomain::TlsNegotiationOutcome,
        BaseTlsNegotiationVerdict::name,
        BaseTlsNegotiationVerdict::wire_code,
        BaseTlsNegotiationVerdict::try_from_name,
        BaseTlsNegotiationVerdict::try_from_wire_code,
    );
}

// Covers: XA-06@v3, BRANCH-METHOD-CAPABILITY-AND-BLOCK-TAG-PROJECTION
// Contract: BaseJsonRpcMethod classifies archive-history capability and idempotent reads across all 12 methods, and BaseRpcBlockTag maps SettlementTierIdentifier exhaustively.
// Arrange: all 12 BaseJsonRpcMethod variants and all 4 SettlementTierIdentifier variants.
// Act: query requires_archive_history, is_idempotent_read, and BaseRpcBlockTag::from_settlement_tier.
// Assert: historical lookup methods require archive history, all 12 are idempotent reads, and settlement tiers map to Latest/Safe/Finalized.
#[test]
fn method_capabilities_and_settlement_tier_block_tag_projection() {
    // Arrange & Act & Assert
    for &method in &BaseJsonRpcMethod::ALL {
        assert!(method.is_idempotent_read());
        let expected_archive = matches!(
            method,
            BaseJsonRpcMethod::GetBlockByHash
                | BaseJsonRpcMethod::GetLogs
                | BaseJsonRpcMethod::GetTransactionByHash
                | BaseJsonRpcMethod::GetTransactionReceipt
        );
        assert_eq!(method.requires_archive_history(), expected_archive);
    }

    assert_eq!(
        BaseRpcBlockTag::from_settlement_tier(SettlementTierIdentifier::Included),
        BaseRpcBlockTag::Latest
    );
    assert_eq!(
        BaseRpcBlockTag::from_settlement_tier(SettlementTierIdentifier::Soft),
        BaseRpcBlockTag::Safe
    );
    assert_eq!(
        BaseRpcBlockTag::from_settlement_tier(SettlementTierIdentifier::Hard),
        BaseRpcBlockTag::Finalized
    );
    assert_eq!(
        BaseRpcBlockTag::from_settlement_tier(SettlementTierIdentifier::Settled),
        BaseRpcBlockTag::Finalized
    );
}

// Covers: XA-01@v2, BRANCH-REQUEST-ZERO-ID-REFUSED, BRANCH-REQUEST-NON-ARRAY-PARAMS-REFUSED, BRANCH-REQUEST-PARAMS-OVERSIZED-REFUSED, BRANCH-REQUEST-VALID-AND-WIRE-ENCODE
// Contract: BaseJsonRpcRequest::try_new refuses zero request_id, non-array params_json, and oversized params_json, and valid requests encode canonical JSON-RPC 2.0 wire bytes.
// Arrange: zero-id, object-params, oversized-params, and valid BaseJsonRpcRequestConstructorParams fixtures.
// Act: call BaseJsonRpcRequest::try_new on each case and encode_wire_json_bytes on the valid request.
// Assert: invalid inputs return exact BaseRpcTransportDomainError variants; valid request encodes canonical JSON-RPC 2.0 payload with matching id, method, and params.
#[test]
fn json_rpc_request_validation_and_wire_encoding() {
    // Arrange
    let zero_id = build_base_json_rpc_request_constructor_params(
        BaseJsonRpcRequestConstructorParamsOverrides {
            request_id: Some(0_u64),
            ..Default::default()
        },
    );
    let non_array = BaseJsonRpcRequestConstructorParams {
        request_id: 7_u64,
        method: BaseJsonRpcMethod::BlockNumber,
        params_json: json!({"bad": true}),
        endpoint_role: BaseEndpointRole::QuorumRpc,
    };
    let oversized_string = "a".repeat(MAX_RPC_REQUEST_PARAMS_BYTES);
    let oversized_params = BaseJsonRpcRequestConstructorParams {
        request_id: 9_u64,
        method: BaseJsonRpcMethod::Call,
        params_json: json!([oversized_string]),
        endpoint_role: BaseEndpointRole::QuorumRpc,
    };
    let valid_req = build_base_json_rpc_request(BaseJsonRpcRequestConstructorParamsOverrides {
        request_id: Some(42_u64),
        method: Some(BaseJsonRpcMethod::GetBlockByNumber),
        params_json: Some(json!(["finalized", false])),
        endpoint_role: Some(BaseEndpointRole::QuorumRpc),
    });

    // Act
    let zero_err = BaseJsonRpcRequest::try_new(zero_id);
    let non_array_err = BaseJsonRpcRequest::try_new(non_array);
    let oversized_err = BaseJsonRpcRequest::try_new(oversized_params);
    let wire_bytes = valid_req
        .encode_wire_json_bytes()
        .expect("validated request encodes canonically");
    let parsed: serde_json::Value =
        serde_json::from_slice(&wire_bytes).expect("wire bytes are valid JSON");

    // Assert
    assert_eq!(zero_err, Err(BaseRpcTransportDomainError::ZeroRequestId));
    assert_eq!(
        non_array_err,
        Err(BaseRpcTransportDomainError::NonArrayRequestParams)
    );
    assert!(matches!(
        oversized_err,
        Err(BaseRpcTransportDomainError::RequestParamsExceedMaximum {
            actual_bytes,
            max_bytes,
        }) if actual_bytes > MAX_RPC_REQUEST_PARAMS_BYTES && max_bytes == MAX_RPC_REQUEST_PARAMS_BYTES
    ));
    assert_eq!(valid_req.request_id(), 42_u64);
    assert_eq!(valid_req.method(), BaseJsonRpcMethod::GetBlockByNumber);
    assert_eq!(valid_req.endpoint_role(), BaseEndpointRole::QuorumRpc);
    assert_eq!(valid_req.params_json(), &json!(["finalized", false]));
    assert_eq!(parsed["jsonrpc"], json!(JSON_RPC_VERSION_LITERAL));
    assert_eq!(parsed["id"], json!(42_u64));
    assert_eq!(parsed["method"], json!("eth_getBlockByNumber"));
    assert_eq!(parsed["params"], json!(["finalized", false]));
}

// Covers: XA-11@v2, XA-10@v3, XA-06@v3, BRANCH-TLS-POLICY-RECEIPT-REFUSED, BRANCH-TLS-POLICY-AND-CONFIG-VALID
// Contract: BaseTlsChannelPolicy::try_from_settings rejects malformed TLS profile receipts with BaseChainErrorDetail::TlsHandshake, and BaseRpcTransportConfig::try_new binds valid TLS, freshness, and optional retry-backoff bounds plus endpoint resolution.
// Arrange: valid BaseChainAdapterSettings (both with retries enabled and retries disabled) and settings carrying malformed TlsProfileDescriptors from arb_malformed_tls_profile_descriptor.
// Act: invoke BaseTlsChannelPolicy::try_from_settings and BaseRpcTransportConfig::try_new, and resolve endpoints.
// Assert: malformed TLS profiles return Err(BaseChainErrorDetail::TlsHandshake { endpoint_role: QuorumRpc, .. }); valid settings succeed with Some/None retry_backoff_bounds and accurate endpoint resolution.
#[test]
fn tls_policy_and_transport_config_validation() {
    // Arrange
    let valid_settings =
        build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides::default());

    // Act
    let config = BaseRpcTransportConfig::try_new(valid_settings.clone())
        .expect("valid settings construct transport config");

    // Assert
    assert_eq!(
        config.tls_policy().profile_form(),
        valid_settings.tls_profile_form()
    );
    assert_eq!(
        config.freshness_window_bounds().effective_window_millis(),
        valid_settings.retry_and_deadline().call_deadline_millis()
    );
    assert!(config.retry_backoff_bounds().is_some());
    assert!(
        config
            .resolve_endpoint(BaseEndpointRole::QuorumRpc, 0_usize)
            .is_ok()
    );
    assert!(
        config
            .resolve_endpoint(BaseEndpointRole::ArchiveHistory, 0_usize)
            .is_ok()
    );
    assert_eq!(
        config.resolve_endpoint(BaseEndpointRole::QuorumRpc, 99_usize),
        Err(BaseRpcTransportDomainError::EndpointIndexOutOfBounds {
            role: BaseEndpointRole::QuorumRpc,
            endpoint_index: 99_usize,
            endpoint_count: valid_settings.rpc_endpoints().endpoints().len(),
        })
    );

    let zero_retry_settings =
        build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides {
            retry_and_deadline: Some(build_base_retry_and_deadline_settings(
                BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(0_u8),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let zero_retry_config = BaseRpcTransportConfig::try_new(zero_retry_settings)
        .expect("zero-retry settings construct transport config");
    assert_eq!(zero_retry_config.retry_backoff_bounds(), None);

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 16,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x3A_u8; 32]),
    );
    let strategy = arb_malformed_tls_profile_descriptor(
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    );
    for _ in 0..16 {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("malformed TLS profile strategy yields sample");
        let malformed_profile = tree.current();
        let bad_settings = BaseChainAdapterSettings::from_validated(
            build_validated_base_chain_adapter_settings_params(
                ValidatedBaseChainAdapterSettingsParamsOverrides {
                    tls_profile: Some(malformed_profile),
                    ..Default::default()
                },
            ),
        );
        let policy_err = BaseTlsChannelPolicy::try_from_settings(&bad_settings);
        assert!(matches!(
            policy_err.err().as_deref(),
            Some(BaseChainErrorDetail::TlsHandshake {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                ..
            })
        ));
        let config_err = BaseRpcTransportConfig::try_new(bad_settings);
        assert!(matches!(
            config_err.err().as_deref(),
            Some(BaseChainErrorDetail::TlsHandshake {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                ..
            })
        ));
    }
}

// Covers: XA-11@v2, XA-10@v3, XA-01@v2, BRANCH-CLASSIFY-TLS-ADMITTED, BRANCH-CLASSIFY-TLS-REFUSED, BRANCH-CLASSIFY-HTTP-STATUS-INVALID-CODE, BRANCH-CLASSIFY-HTTP-STATUS-ACCEPTED-SUCCESS, BRANCH-CLASSIFY-HTTP-STATUS-TRANSIENT-RETRYABLE, BRANCH-CLASSIFY-HTTP-STATUS-TERMINAL-REJECTION
// Contract: classify_tls_negotiation admits AdmittedPqHybrid and maps all 5 rejection verdicts 1-to-1 to BaseTlsRefusalReason; classify_http_status refuses out-of-range codes and classifies 2xx, transient retryable, and terminal client rejections.
// Arrange: all 6 BaseTlsNegotiationVerdict variants and representative invalid, 2xx, transient, and terminal HTTP status codes.
// Act: invoke classify_tls_negotiation and classify_http_status across all cases.
// Assert: exact Ok/Err outcomes and exact BaseTlsRefusalReason / BaseHttpRetryDisposition mappings.
#[test]
fn tls_and_http_status_classifiers() {
    // Arrange
    let refusal_pairs = [
        (
            BaseTlsNegotiationVerdict::RejectedZeroRtt,
            BaseTlsRefusalReason::ZeroRttEarlyDataOffered,
        ),
        (
            BaseTlsNegotiationVerdict::RejectedClassicalOnlyGroup,
            BaseTlsRefusalReason::ClassicalOnlyGroupNegotiated,
        ),
        (
            BaseTlsNegotiationVerdict::RejectedFips203Ek,
            BaseTlsRefusalReason::Fips203EncapsulationKeyInvalid,
        ),
        (
            BaseTlsNegotiationVerdict::RejectedPeerAuth,
            BaseTlsRefusalReason::PeerAuthenticationRejected,
        ),
        (
            BaseTlsNegotiationVerdict::RejectedProtocolViolation,
            BaseTlsRefusalReason::HandshakeProtocolViolation,
        ),
    ];

    // Act & Assert
    assert_eq!(
        classify_tls_negotiation(
            BaseEndpointRole::QuorumRpc,
            BaseTlsNegotiationVerdict::AdmittedPqHybrid
        ),
        Ok(())
    );
    for (verdict, expected_reason) in refusal_pairs {
        assert_eq!(
            classify_tls_negotiation(BaseEndpointRole::ArchiveHistory, verdict),
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role: BaseEndpointRole::ArchiveHistory,
                reason: expected_reason,
            }))
        );
    }

    for invalid_code in [0_u16, 99_u16, 600_u16, u16::MAX] {
        assert_eq!(
            classify_http_status(BaseEndpointRole::QuorumRpc, invalid_code, 1_u8),
            Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseRpcTransportReason::HttpStatusRejected,
                attempts_made: 1_u8,
                http_status_code: None,
                json_rpc_code: None,
            }))
        );
    }

    for ok_code in [200_u16, 204_u16, 299_u16] {
        assert_eq!(
            classify_http_status(BaseEndpointRole::QuorumRpc, ok_code, 1_u8),
            Ok((
                BaseHttpStatusCode::try_new(ok_code).expect("valid HTTP code"),
                BaseHttpRetryDisposition::AcceptedSuccess
            ))
        );
    }

    for retry_code in [
        408_u16, 425_u16, 429_u16, 500_u16, 502_u16, 503_u16, 599_u16,
    ] {
        assert_eq!(
            classify_http_status(BaseEndpointRole::QuorumRpc, retry_code, 2_u8),
            Ok((
                BaseHttpStatusCode::try_new(retry_code).expect("valid HTTP code"),
                BaseHttpRetryDisposition::TransientRetryable
            ))
        );
    }

    for terminal_code in [
        100_u16, 301_u16, 400_u16, 401_u16, 403_u16, 404_u16, 422_u16,
    ] {
        assert_eq!(
            classify_http_status(BaseEndpointRole::ArchiveHistory, terminal_code, 1_u8),
            Ok((
                BaseHttpStatusCode::try_new(terminal_code).expect("valid HTTP code"),
                BaseHttpRetryDisposition::TerminalClientRejection
            ))
        );
    }
}
