//! Validated request/response/TLS/config value objects, HTTP/TLS classifiers, and bounded JSON-RPC `2.0` response decoder for [`super`].

use clock_port::declaration::{
    FreshnessWindowBounds, FreshnessWindowBoundsParams, RetryBackoffBounds,
    RetryBackoffBoundsParams,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
    TlsProfileDescriptorView,
};
use serde_json::{Map, Value};

use crate::error::{
    BaseChainErrorDetail, BaseHttpStatusCode, BaseRpcTransportReason, BaseTlsRefusalReason,
};
use crate::settings::{BaseChainAdapterSettings, BaseEndpointRole, HttpsRpcEndpointUrl};

use super::interface::{
    BaseHttpRetryDisposition, BaseJsonRpcMethod, BaseJsonRpcRequest,
    BaseJsonRpcRequestConstructorParams, BaseJsonRpcRequestReturn, BaseJsonRpcResponse,
    BaseRpcTransportConfig, BaseRpcTransportConfigReturn, BaseRpcTransportDomainError,
    BaseTlsChannelPolicy, BaseTlsChannelPolicyReturn, BaseTlsNegotiationVerdict,
    ClassifyHttpStatusReturn, ClassifyTlsNegotiationReturn, DecodeJsonRpcResponseParams,
    DecodeJsonRpcResponseReturn, JSON_RPC_VERSION_LITERAL, MAX_RPC_REQUEST_PARAMS_BYTES,
    MAX_RPC_RESPONSE_BYTES, MAX_RPC_RESPONSE_JSON_DEPTH, MAX_RPC_RESPONSE_OBJECT_KEYS,
    MAX_RPC_RESPONSE_STRING_BYTES,
};

impl BaseJsonRpcRequest {
    /// Validates `request_id >= 1`, array `params_json`, and `MAX_RPC_REQUEST_PARAMS_BYTES` ceiling (`XA-01@v2`).
    pub fn try_new(params: BaseJsonRpcRequestConstructorParams) -> BaseJsonRpcRequestReturn {
        if params.request_id == 0_u64 {
            return Err(BaseRpcTransportDomainError::ZeroRequestId);
        }
        if !params.params_json.is_array() {
            return Err(BaseRpcTransportDomainError::NonArrayRequestParams);
        }
        let encoded_params = serde_json::to_vec(&params.params_json).map_err(|_| {
            BaseRpcTransportDomainError::RequestParamsExceedMaximum {
                actual_bytes: usize::MAX,
                max_bytes: MAX_RPC_REQUEST_PARAMS_BYTES,
            }
        })?;
        if encoded_params.len() > MAX_RPC_REQUEST_PARAMS_BYTES {
            return Err(BaseRpcTransportDomainError::RequestParamsExceedMaximum {
                actual_bytes: encoded_params.len(),
                max_bytes: MAX_RPC_REQUEST_PARAMS_BYTES,
            });
        }
        Ok(Self {
            request_id: params.request_id,
            method: params.method,
            params_json: params.params_json,
            endpoint_role: params.endpoint_role,
        })
    }

    /// Validated non-zero JSON-RPC correlation identifier.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Validated closed JSON-RPC method identifier.
    #[must_use]
    pub const fn method(&self) -> BaseJsonRpcMethod {
        self.method
    }

    /// Borrows the validated JSON-RPC `2.0` positional array parameters.
    #[must_use]
    pub const fn params_json(&self) -> &Value {
        &self.params_json
    }

    /// Target endpoint role (`QuorumRpc` or `ArchiveHistory`).
    #[must_use]
    pub const fn endpoint_role(&self) -> BaseEndpointRole {
        self.endpoint_role
    }

    /// Serializes canonical JSON-RPC `2.0` wire bytes `{"jsonrpc":"2.0","id":...,"method":...,"params":...}`.
    pub fn encode_wire_json_bytes(&self) -> Result<Vec<u8>, BaseRpcTransportDomainError> {
        let mut envelope = Map::with_capacity(4);
        envelope.insert(
            String::from("jsonrpc"),
            Value::String(String::from(JSON_RPC_VERSION_LITERAL)),
        );
        envelope.insert(String::from("id"), Value::from(self.request_id));
        envelope.insert(
            String::from("method"),
            Value::String(String::from(self.method.name())),
        );
        envelope.insert(String::from("params"), self.params_json.clone());
        serde_json::to_vec(&Value::Object(envelope)).map_err(|_| {
            BaseRpcTransportDomainError::RequestParamsExceedMaximum {
                actual_bytes: usize::MAX,
                max_bytes: MAX_RPC_REQUEST_PARAMS_BYTES,
            }
        })
    }
}

impl BaseJsonRpcResponse {
    /// Validated non-zero JSON-RPC correlation identifier matching the outbound request.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Borrows the validated `"result"` JSON value.
    #[must_use]
    pub const fn result_json(&self) -> &Value {
        &self.result_json
    }

    /// Observed wall-clock Unix timestamp in milliseconds recorded on completion (`XA-06@v3`).
    #[must_use]
    pub const fn observed_wall_clock_unix_millis(&self) -> u64 {
        self.observed_wall_clock_unix_millis
    }

    /// Number of bounded wire attempts made before receiving this response.
    #[must_use]
    pub const fn attempts_made(&self) -> u8 {
        self.attempts_made
    }

    /// Endpoint role served by this response.
    #[must_use]
    pub const fn endpoint_role(&self) -> BaseEndpointRole {
        self.endpoint_role
    }

    /// Zero-based endpoint index served by this response.
    #[must_use]
    pub const fn endpoint_index(&self) -> usize {
        self.endpoint_index
    }
}

const fn map_key_commitment_error_to_tls_reason(
    error: &KeyCommitmentError,
) -> BaseTlsRefusalReason {
    match error {
        KeyCommitmentError::ZeroRttEarlyDataEnabled => {
            BaseTlsRefusalReason::ZeroRttEarlyDataOffered
        }
        KeyCommitmentError::ClassicalOnlyEcdheEnabled
        | KeyCommitmentError::KyberDraftEnabled
        | KeyCommitmentError::NonCategory5PrimaryTlsGroup { .. } => {
            BaseTlsRefusalReason::ClassicalOnlyGroupNegotiated
        }
        KeyCommitmentError::Fips203EkValidationDisabled => {
            BaseTlsRefusalReason::Fips203EncapsulationKeyInvalid
        }
        KeyCommitmentError::TlsPeerAuthenticationModeMismatch { .. }
        | KeyCommitmentError::NonMlDsa87PinnedTlsPeerScheme { .. }
        | KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment => {
            BaseTlsRefusalReason::PeerAuthenticationRejected
        }
        KeyCommitmentError::CanonicalCodec(_)
        | KeyCommitmentError::SecretWrapper(_)
        | KeyCommitmentError::EmptyProductEncoding
        | KeyCommitmentError::UnsupportedEncodingVersion { .. }
        | KeyCommitmentError::UnknownIdentifierName { .. }
        | KeyCommitmentError::UnknownU8WireCode { .. }
        | KeyCommitmentError::UnknownU16WireCode { .. }
        | KeyCommitmentError::DigestContextExceedsMaximum { .. }
        | KeyCommitmentError::DigestTranscriptLengthOverflow { .. }
        | KeyCommitmentError::PreimageFrameLengthOverflow { .. }
        | KeyCommitmentError::PublicKeyLengthOutOfBounds { .. }
        | KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth { .. }
        | KeyCommitmentError::HandshakeKeyCommitmentFormMismatch { .. }
        | KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm { .. }
        | KeyCommitmentError::ZeroHandshakeKeyCommitment
        | KeyCommitmentError::PqKeyCommitmentFormMismatch { .. }
        | KeyCommitmentError::NonMlDsa87PqAnchorScheme { .. }
        | KeyCommitmentError::ZeroPqKeyCommitment
        | KeyCommitmentError::ZeroPreviousPqKeyCommitment
        | KeyCommitmentError::UnchangedRotatedPqKeyCommitment
        | KeyCommitmentError::ZeroExplicitRotationNonce
        | KeyCommitmentError::InvalidRotationMlDsa87PublicKeyLength { .. }
        | KeyCommitmentError::ZeroRotationMlDsa87PublicKey
        | KeyCommitmentError::InvalidRotationMlDsa87SignatureLength { .. }
        | KeyCommitmentError::ZeroRotationMlDsa87Signature
        | KeyCommitmentError::DidDocumentAnchorFormMismatch { .. }
        | KeyCommitmentError::ZeroDidDocumentAnchorDigest
        | KeyCommitmentError::InvalidDidAuthenticationScheme { .. }
        | KeyCommitmentError::DidVerificationMethodEncodingMismatch { .. }
        | KeyCommitmentError::ZeroRfc9964AkpThumbprint
        | KeyCommitmentError::InvalidMultikeyMulticodecPrefix { .. }
        | KeyCommitmentError::UnsupportedDidKeyAgreementSuite { .. }
        | KeyCommitmentError::InvalidDidDocumentJcsUtf8 { .. }
        | KeyCommitmentError::NonCanonicalDidDocumentJcs { .. }
        | KeyCommitmentError::DidDocumentContainsPrivateKeyMaterial
        | KeyCommitmentError::DidVerificationMethodMixesRepresentations
        | KeyCommitmentError::DidDocumentMissingRequiredProfileClaims
        | KeyCommitmentError::TlsProfileDescriptorFormMismatch { .. }
        | KeyCommitmentError::HedgedEncapsulationRngDisabled => {
            BaseTlsRefusalReason::HandshakeProtocolViolation
        }
    }
}

fn validate_tls_profile_view(view: &TlsProfileDescriptorView) -> Result<(), BaseTlsRefusalReason> {
    let (
        primary_group,
        fallback_floor_group,
        cipher_suite,
        classical_only_ecdhe_enabled,
        kyber_draft_enabled,
        fips203_ek_validation_required,
        hedged_encapsulation_rng_required,
        zero_rtt_early_data_enabled,
    ) = match *view {
        TlsProfileDescriptorView::PinnedMlDsa87Channel(ref inner) => (
            inner.primary_group,
            inner.fallback_floor_group,
            inner.cipher_suite,
            inner.classical_only_ecdhe_enabled,
            inner.kyber_draft_enabled,
            inner.fips203_ek_validation_required,
            inner.hedged_encapsulation_rng_required,
            inner.zero_rtt_early_data_enabled,
        ),
        TlsProfileDescriptorView::WebPkiBrowserEndpoint(ref inner) => (
            inner.primary_group,
            inner.fallback_floor_group,
            inner.cipher_suite,
            inner.classical_only_ecdhe_enabled,
            inner.kyber_draft_enabled,
            inner.fips203_ek_validation_required,
            inner.hedged_encapsulation_rng_required,
            inner.zero_rtt_early_data_enabled,
        ),
    };

    if zero_rtt_early_data_enabled {
        return Err(BaseTlsRefusalReason::ZeroRttEarlyDataOffered);
    }
    if classical_only_ecdhe_enabled
        || kyber_draft_enabled
        || primary_group != TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024
        || !matches!(
            fallback_floor_group,
            TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024
                | TlsKeyExchangeGroupIdentifier::X25519MlKem768
        )
    {
        return Err(BaseTlsRefusalReason::ClassicalOnlyGroupNegotiated);
    }
    if !fips203_ek_validation_required {
        return Err(BaseTlsRefusalReason::Fips203EncapsulationKeyInvalid);
    }
    if !hedged_encapsulation_rng_required
        || cipher_suite != TlsCipherSuiteIdentifier::TlsAes256GcmSha384
    {
        return Err(BaseTlsRefusalReason::HandshakeProtocolViolation);
    }
    Ok(())
}

impl BaseTlsChannelPolicy {
    /// Re-validates `settings.tls_profile()` via `decode_receipt` and enforces every `XA-11@v2` invariant.
    pub fn try_from_settings(settings: &BaseChainAdapterSettings) -> BaseTlsChannelPolicyReturn {
        let profile_form = settings.tls_profile_form();
        let profile_view = settings
            .tls_profile()
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: profile_form,
            })
            .map_err(|error| {
                Box::new(BaseChainErrorDetail::TlsHandshake {
                    endpoint_role: BaseEndpointRole::QuorumRpc,
                    reason: map_key_commitment_error_to_tls_reason(&error),
                })
            })?;
        validate_tls_profile_view(&profile_view).map_err(|reason| {
            Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason,
            })
        })?;
        Ok(Self {
            profile_form,
            profile_view,
        })
    }

    /// Validated `TlsProfileDescriptorFormDescriptor`.
    #[must_use]
    pub const fn profile_form(&self) -> TlsProfileDescriptorFormDescriptor {
        self.profile_form
    }

    /// Borrows the decoded `XA-11@v2` `TlsProfileDescriptorView`.
    #[must_use]
    pub const fn profile_view(&self) -> &TlsProfileDescriptorView {
        &self.profile_view
    }
}

impl BaseRpcTransportConfig {
    /// Constructs a validated transport config binding `BaseTlsChannelPolicy`, `FreshnessWindowBounds`, and optional `RetryBackoffBounds`.
    pub fn try_new(settings: BaseChainAdapterSettings) -> BaseRpcTransportConfigReturn {
        let tls_policy = BaseTlsChannelPolicy::try_from_settings(&settings)?;
        let retry_and_deadline = settings.retry_and_deadline();
        let freshness_window_bounds = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
            declared_window_millis: retry_and_deadline.call_deadline_millis(),
            stricter_local_cap_millis: None,
        })
        .map_err(|_| {
            Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseRpcTransportReason::CallDeadlineExpired,
                attempts_made: 0_u8,
                http_status_code: None,
                json_rpc_code: None,
            })
        })?;
        let retry_backoff_bounds = if retry_and_deadline.max_retry_attempts() >= 1_u8 {
            let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                base_delay_millis: retry_and_deadline.retry_base_backoff_millis(),
                max_ceiling_millis: retry_and_deadline.retry_max_backoff_millis(),
                max_attempts: u32::from(retry_and_deadline.max_retry_attempts()),
            })
            .map_err(|_| {
                Box::new(BaseChainErrorDetail::RpcTransport {
                    endpoint_role: BaseEndpointRole::QuorumRpc,
                    reason: BaseRpcTransportReason::RetryBudgetExhausted,
                    attempts_made: 0_u8,
                    http_status_code: None,
                    json_rpc_code: None,
                })
            })?;
            Some(bounds)
        } else {
            None
        };
        Ok(Self {
            settings,
            tls_policy,
            freshness_window_bounds,
            retry_backoff_bounds,
        })
    }

    /// Borrows the admitted `BaseChainAdapterSettings`.
    #[must_use]
    pub const fn settings(&self) -> &BaseChainAdapterSettings {
        &self.settings
    }

    /// Borrows the validated `XA-11@v2` TLS channel policy.
    #[must_use]
    pub const fn tls_policy(&self) -> &BaseTlsChannelPolicy {
        &self.tls_policy
    }

    /// Validated per-call `XA-06@v3` freshness window bounds.
    #[must_use]
    pub const fn freshness_window_bounds(&self) -> FreshnessWindowBounds {
        self.freshness_window_bounds
    }

    /// Optional validated `XA-10@v3` retry-backoff bounds (`None` when `max_retry_attempts == 0`).
    #[must_use]
    pub const fn retry_backoff_bounds(&self) -> Option<RetryBackoffBounds> {
        self.retry_backoff_bounds
    }

    /// Resolves a configured HTTPS endpoint URL by `(role, endpoint_index)`.
    pub fn resolve_endpoint(
        &self,
        role: BaseEndpointRole,
        endpoint_index: usize,
    ) -> Result<&HttpsRpcEndpointUrl, BaseRpcTransportDomainError> {
        let list = match role {
            BaseEndpointRole::QuorumRpc => self.settings.rpc_endpoints().endpoints(),
            BaseEndpointRole::ArchiveHistory => self.settings.archive_endpoints().endpoints(),
        };
        list.get(endpoint_index)
            .ok_or(BaseRpcTransportDomainError::EndpointIndexOutOfBounds {
                role,
                endpoint_index,
                endpoint_count: list.len(),
            })
    }
}

/// Admits [`BaseTlsNegotiationVerdict::AdmittedPqHybrid`] and maps every rejection 1-to-1 into [`BaseChainErrorDetail::TlsHandshake`] (`XA-11@v2`).
pub fn classify_tls_negotiation(
    endpoint_role: BaseEndpointRole,
    verdict: BaseTlsNegotiationVerdict,
) -> ClassifyTlsNegotiationReturn {
    match verdict {
        BaseTlsNegotiationVerdict::AdmittedPqHybrid => Ok(()),
        BaseTlsNegotiationVerdict::RejectedZeroRtt => {
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role,
                reason: BaseTlsRefusalReason::ZeroRttEarlyDataOffered,
            }))
        }
        BaseTlsNegotiationVerdict::RejectedClassicalOnlyGroup => {
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role,
                reason: BaseTlsRefusalReason::ClassicalOnlyGroupNegotiated,
            }))
        }
        BaseTlsNegotiationVerdict::RejectedFips203Ek => {
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role,
                reason: BaseTlsRefusalReason::Fips203EncapsulationKeyInvalid,
            }))
        }
        BaseTlsNegotiationVerdict::RejectedPeerAuth => {
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role,
                reason: BaseTlsRefusalReason::PeerAuthenticationRejected,
            }))
        }
        BaseTlsNegotiationVerdict::RejectedProtocolViolation => {
            Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                endpoint_role,
                reason: BaseTlsRefusalReason::HandshakeProtocolViolation,
            }))
        }
    }
}

/// Validates `status_code` into [`BaseHttpStatusCode`] (`100..=599`) and classifies retry eligibility (`XA-10@v3`).
pub fn classify_http_status(
    endpoint_role: BaseEndpointRole,
    status_code: u16,
    attempts_made: u8,
) -> ClassifyHttpStatusReturn {
    let validated = BaseHttpStatusCode::try_new(status_code).map_err(|_| {
        Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role,
            reason: BaseRpcTransportReason::HttpStatusRejected,
            attempts_made,
            http_status_code: None,
            json_rpc_code: None,
        })
    })?;
    let disposition = match validated.as_u16() {
        200_u16..=299_u16 => BaseHttpRetryDisposition::AcceptedSuccess,
        408_u16 | 425_u16 | 429_u16 | 500_u16..=599_u16 => {
            BaseHttpRetryDisposition::TransientRetryable
        }
        _ => BaseHttpRetryDisposition::TerminalClientRejection,
    };
    Ok((validated, disposition))
}

fn validate_json_structure_limits(root: &Value) -> bool {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1_usize)];
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_RPC_RESPONSE_JSON_DEPTH {
            return false;
        }
        match current {
            Value::String(text) => {
                if text.len() > MAX_RPC_RESPONSE_STRING_BYTES {
                    return false;
                }
            }
            Value::Array(items) => {
                let Some(next_depth) = depth.checked_add(1_usize) else {
                    return false;
                };
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(entries) => {
                if entries.len() > MAX_RPC_RESPONSE_OBJECT_KEYS {
                    return false;
                }
                let Some(next_depth) = depth.checked_add(1_usize) else {
                    return false;
                };
                for (key, value) in entries {
                    if key.len() > MAX_RPC_RESPONSE_STRING_BYTES {
                        return false;
                    }
                    stack.push((value, next_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    true
}

/// Decodes and validates raw JSON-RPC `2.0` response bytes strictly within pre-parse byte and structural ceilings (`XA-01@v2`).
pub fn decode_json_rpc_response_bytes(
    params: DecodeJsonRpcResponseParams,
    raw_bytes: &[u8],
) -> DecodeJsonRpcResponseReturn {
    if params.max_response_bytes == 0_usize
        || params.max_response_bytes > MAX_RPC_RESPONSE_BYTES
        || raw_bytes.len() > params.max_response_bytes
    {
        return Err(Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role: params.endpoint_role,
            reason: BaseRpcTransportReason::ResponsePayloadOversized,
            attempts_made: params.attempts_made,
            http_status_code: params.http_status_code,
            json_rpc_code: None,
        }));
    }

    let protocol_err = |json_rpc_code: Option<i64>| {
        Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role: params.endpoint_role,
            reason: BaseRpcTransportReason::JsonRpcProtocolError,
            attempts_made: params.attempts_made,
            http_status_code: params.http_status_code,
            json_rpc_code,
        })
    };

    let parsed: Value = serde_json::from_slice(raw_bytes).map_err(|_| protocol_err(None))?;
    if !validate_json_structure_limits(&parsed) {
        return Err(protocol_err(None));
    }

    let Value::Object(mut root) = parsed else {
        return Err(protocol_err(None));
    };

    let version_ok = root
        .get("jsonrpc")
        .and_then(Value::as_str)
        .is_some_and(|version| version == JSON_RPC_VERSION_LITERAL);
    let id_ok = root
        .get("id")
        .and_then(Value::as_u64)
        .is_some_and(|observed_id| observed_id == params.expected_request_id);
    if !version_ok || !id_ok {
        return Err(protocol_err(None));
    }

    let maybe_result = root.remove("result");
    let maybe_error = root.remove("error");

    match (maybe_result, maybe_error) {
        (Some(result_value), None) => Ok(result_value),
        (_, Some(error_value)) => {
            let json_rpc_code = error_value
                .as_object()
                .and_then(|obj| obj.get("code"))
                .and_then(Value::as_i64);
            Err(protocol_err(json_rpc_code))
        }
        (None, None) => Err(protocol_err(None)),
    }
}
