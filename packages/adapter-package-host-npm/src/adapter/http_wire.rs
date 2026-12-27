//! Handle-free loopback HTTP/1.1 request parser, response formatter, secret-free error response mapper, and verified-tarball `package.json` extractor for [`super`].

use std::collections::BTreeMap;

use package_host_port::declaration::{
    AssembledPackumentView, DecodePortablePackumentParams, LoopbackHttpMethod,
    LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    MAX_PACKAGE_JSON_BYTES, PackageHostDeclarationError, PackageHostOperationKind,
    PortablePackumentView, RawLoopbackRequestParams, UpstreamRegistryAvailability,
};
use package_host_port::error::{PackageHostAuthorityViolation, PackumentSynthesisFailureReason};
use serde_json::{Map, Value};

use crate::error::{
    LocalNpmPackageHostErrorParams, NpmPackageHostError, NpmPackageHostFailureCategory,
    NpmPackageHostLocalCause,
};

use super::interface::{
    FormatLoopbackHttpResponseParams, FormattedLoopbackHttpResponse, LoopbackHttpStatusCode,
    MAX_HTTP_RESPONSE_HEADER_BYTES, MAX_LOOPBACK_RAW_HTTP_RESPONSE_BYTES,
    NPM_PACKAGE_HOST_TRACE_TARGET, NpmPackageHostBoundSettingKind, ParseLoopbackHttpRequestParams,
    ParseLoopbackHttpRequestReturn,
};

const WRITE_OR_DISALLOWED_VERBS: [&str; 7] = [
    "PUT", "POST", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE",
];

fn malformed_http_error(raw_byte_length: usize) -> NpmPackageHostError {
    NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::MalformedHttpRequest {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            raw_byte_length,
        },
        misrouted_single_use_inputs: BTreeMap::new(),
    })
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn is_valid_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (host_part, port_part) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed, None),
    };
    let host_ok = host_part == "127.0.0.1" || host_part.eq_ignore_ascii_case("localhost");
    if !host_ok {
        return false;
    }
    match port_part {
        None => true,
        Some(port_str) => !port_str.is_empty() && port_str.parse::<u16>().is_ok(),
    }
}

/// Parses and validates raw inbound loopback HTTP/1.1 bytes ahead of UTF-8 or route parsing (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, BRANCH-HTTP-PARSE-VALID-GET-OR-HEAD, BRANCH-HTTP-PARSE-WRITE-VERB-OR-AUTHORITY-REFUSAL
/// // Contract: parse_loopback_http_request admits bounded loopback GET /-/ping requests and refuses write HTTP verbs fail-closed.
/// // Arrange: ParseLoopbackHttpRequestParams with a 1_024-byte ceiling, a valid GET /-/ping request, and a PUT request.
/// // Act: parse both raw byte slices via parse_loopback_http_request.
/// // Assert: GET succeeds and returns a LoopbackRegistryProduct, while PUT fails with LeastAuthorityRefusal.
/// use adapter_package_host_npm::adapter::{
///     ParseLoopbackHttpRequestParams, parse_loopback_http_request,
/// };
/// use adapter_package_host_npm::error::NpmPackageHostFailureCategory;
/// use package_host_port::declaration::{
///     PackageHostAuthorityScope, PackageNamespaceIdentifier, PreParseRequestCeiling,
///     PreParseRequestCeilingConstructorParams,
/// };
///
/// // Arrange
/// let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 1_024,
/// })?;
/// let params = ParseLoopbackHttpRequestParams {
///     pre_parse_ceiling: ceiling,
///     authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///     namespace: PackageNamespaceIdentifier::Npm,
/// };
/// let valid_req = b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1:48731\r\n\r\n";
/// let write_req = b"PUT /pkg HTTP/1.1\r\nHost: 127.0.0.1:48731\r\n\r\n";
///
/// // Act
/// let ok_product = parse_loopback_http_request(params, valid_req)?;
/// let put_err = parse_loopback_http_request(params, write_req)
///     .expect_err("write verb must be refused");
///
/// // Assert
/// assert_eq!(
///     ok_product.form_descriptor().namespace(),
///     PackageNamespaceIdentifier::Npm
/// );
/// assert_eq!(
///     put_err.category(),
///     NpmPackageHostFailureCategory::LeastAuthorityRefusal
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn parse_loopback_http_request(
    params: ParseLoopbackHttpRequestParams,
    raw_request_bytes: &[u8],
) -> ParseLoopbackHttpRequestReturn {
    if let Err(decl_err) = params.pre_parse_ceiling.admit_raw_bytes(raw_request_bytes) {
        if let PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
            actual_bytes, ..
        } = decl_err
        {
            tracing::warn!(
                target: NPM_PACKAGE_HOST_TRACE_TARGET,
                bound_setting = NpmPackageHostBoundSettingKind::PreParseRequestCeilingBytes.name(),
                limit = params.pre_parse_ceiling.max_bytes(),
                actual_bytes,
                "package_host_bound_or_deadline",
            );
            return Err(NpmPackageHostError::from_local(
                LocalNpmPackageHostErrorParams {
                    cause: NpmPackageHostLocalCause::PreParseRequestBounds {
                        actual_bytes,
                        ceiling: params.pre_parse_ceiling,
                    },
                    misrouted_single_use_inputs: BTreeMap::new(),
                },
            ));
        }
        if matches!(decl_err, PackageHostDeclarationError::EmptyRawRequest) {
            return Err(malformed_http_error(0));
        }
        return Err(NpmPackageHostError::from_local(
            LocalNpmPackageHostErrorParams {
                cause: NpmPackageHostLocalCause::PortDeclaration(decl_err),
                misrouted_single_use_inputs: BTreeMap::new(),
            },
        ));
    }

    let raw_len = raw_request_bytes.len();
    let Ok(text) = std::str::from_utf8(raw_request_bytes) else {
        return Err(malformed_http_error(raw_len));
    };
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Err(malformed_http_error(raw_len));
    };
    if !body.is_empty() {
        return Err(malformed_http_error(raw_len));
    }

    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Err(malformed_http_error(raw_len));
    };
    let mut parts = request_line.split(' ');
    let (Some(method), Some(_target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed_http_error(raw_len));
    };
    if version != "HTTP/1.1" {
        return Err(malformed_http_error(raw_len));
    }

    if WRITE_OR_DISALLOWED_VERBS.contains(&method) {
        return Err(NpmPackageHostError::from_local(
            LocalNpmPackageHostErrorParams {
                cause: NpmPackageHostLocalCause::LeastAuthorityViolation {
                    scope: params.authority_scope,
                    violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
                },
                misrouted_single_use_inputs: BTreeMap::new(),
            },
        ));
    }
    if method != "GET" && method != "HEAD" {
        return Err(malformed_http_error(raw_len));
    }

    let mut host_header: Option<&str> = None;
    for header_line in lines {
        let Some((name, value)) = header_line.split_once(':') else {
            return Err(malformed_http_error(raw_len));
        };
        if !is_valid_http_header_name(name) {
            return Err(malformed_http_error(raw_len));
        }
        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(malformed_http_error(raw_len));
            }
            host_header = Some(value.trim());
        } else if name.eq_ignore_ascii_case("content-length") {
            match value.trim().parse::<usize>() {
                Ok(0) => {}
                _ => return Err(malformed_http_error(raw_len)),
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(malformed_http_error(raw_len));
        }
    }

    let Some(host_val) = host_header else {
        return Err(malformed_http_error(raw_len));
    };
    if !is_valid_loopback_host_header(host_val) {
        return Err(malformed_http_error(raw_len));
    }

    let form_descriptor = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: params.namespace,
        authority_scope: params.authority_scope,
        pre_parse_ceiling: params.pre_parse_ceiling,
    };
    LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
        form_descriptor,
        raw_bytes: raw_request_bytes,
    })
    .map_err(|decl_err| {
        NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
            cause: NpmPackageHostLocalCause::PortDeclaration(decl_err),
            misrouted_single_use_inputs: BTreeMap::new(),
        })
    })
}

fn assemble_packument_json_body(
    assembled: &AssembledPackumentView,
) -> Result<Vec<u8>, NpmPackageHostError> {
    let mut dist_tags_map = Map::new();
    for (tag, version) in &assembled.dist_tags {
        dist_tags_map.insert(
            tag.as_str().to_owned(),
            Value::String(version.as_str().to_owned()),
        );
    }

    let mut versions_map = Map::new();
    for (version, record) in &assembled.versions {
        let parsed: Value = serde_json::from_slice(&record.package_json_bytes).map_err(|_| {
            NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
                cause: NpmPackageHostLocalCause::PackumentSynthesis {
                    package_name: assembled.package_name.clone(),
                    upstream_availability: UpstreamRegistryAvailability::Available,
                    reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
                },
                misrouted_single_use_inputs: BTreeMap::new(),
            })
        })?;
        let Value::Object(mut version_obj) = parsed else {
            return Err(NpmPackageHostError::from_local(
                LocalNpmPackageHostErrorParams {
                    cause: NpmPackageHostLocalCause::PackumentSynthesis {
                        package_name: assembled.package_name.clone(),
                        upstream_availability: UpstreamRegistryAvailability::Available,
                        reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
                    },
                    misrouted_single_use_inputs: BTreeMap::new(),
                },
            ));
        };
        let mut dist_obj = Map::new();
        dist_obj.insert(
            "tarball".to_owned(),
            Value::String(record.canonical_tarball_url.as_str().to_owned()),
        );
        dist_obj.insert(
            "integrity".to_owned(),
            Value::String(record.integrity.to_sri_string()),
        );
        version_obj.insert("dist".to_owned(), Value::Object(dist_obj));
        versions_map.insert(version.as_str().to_owned(), Value::Object(version_obj));
    }

    let mut root = Map::new();
    root.insert(
        "name".to_owned(),
        Value::String(assembled.package_name.as_str().to_owned()),
    );
    root.insert("dist-tags".to_owned(), Value::Object(dist_tags_map));
    root.insert("versions".to_owned(), Value::Object(versions_map));

    serde_json::to_vec(&Value::Object(root)).map_err(|_| {
        NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
            cause: NpmPackageHostLocalCause::PackumentSynthesis {
                package_name: assembled.package_name.clone(),
                upstream_availability: UpstreamRegistryAvailability::Available,
                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
            },
            misrouted_single_use_inputs: BTreeMap::new(),
        })
    })
}

fn serialize_http_response(
    status: LoopbackHttpStatusCode,
    content_type: &str,
    body: &[u8],
    method: LoopbackHttpMethod,
) -> Result<FormattedLoopbackHttpResponse, NpmPackageHostError> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status.status_code(),
        status.reason_phrase(),
        content_type,
        body.len(),
    );
    let header_bytes = header.as_bytes();
    if header_bytes.len() > MAX_HTTP_RESPONSE_HEADER_BYTES {
        return Err(malformed_http_error(header_bytes.len()));
    }
    let body_emit_len = match method {
        LoopbackHttpMethod::Get => body.len(),
        LoopbackHttpMethod::Head => 0,
    };
    let Some(total_len) = header_bytes.len().checked_add(body_emit_len) else {
        return Err(malformed_http_error(usize::MAX));
    };
    if total_len > MAX_LOOPBACK_RAW_HTTP_RESPONSE_BYTES {
        return Err(malformed_http_error(total_len));
    }
    let mut raw_bytes = Vec::with_capacity(total_len);
    raw_bytes.extend_from_slice(header_bytes);
    if method == LoopbackHttpMethod::Get {
        raw_bytes.extend_from_slice(body);
    }
    Ok(FormattedLoopbackHttpResponse { status, raw_bytes })
}

/// Serializes an outbound [`LoopbackOutboundResponseView`] into bounded HTTP/1.1 wire bytes (`PR-01`, `PR-09`).
pub fn format_loopback_http_response(
    params: FormatLoopbackHttpResponseParams,
) -> Result<FormattedLoopbackHttpResponse, NpmPackageHostError> {
    match params.response {
        LoopbackOutboundResponseView::ReadinessAck {
            namespace,
            authority_scope,
        } => {
            let body = format!(
                r#"{{"ok":true,"namespace":"{}","authority_scope":"{}"}}"#,
                namespace.name(),
                authority_scope.name(),
            );
            serialize_http_response(
                LoopbackHttpStatusCode::Ok200,
                "application/json",
                body.as_bytes(),
                params.method,
            )
        }
        LoopbackOutboundResponseView::PackumentServed {
            package_name,
            packument,
        } => {
            let decoded = packument
                .decode_receipt(DecodePortablePackumentParams {
                    accepted_form: packument.form_descriptor(),
                })
                .map_err(|decl_err| {
                    NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
                        cause: NpmPackageHostLocalCause::PortDeclaration(decl_err),
                        misrouted_single_use_inputs: BTreeMap::new(),
                    })
                })?;
            let PortablePackumentView::AssembledPackument(assembled) = decoded else {
                return Err(NpmPackageHostError::from_local(
                    LocalNpmPackageHostErrorParams {
                        cause: NpmPackageHostLocalCause::PackumentSynthesis {
                            package_name,
                            upstream_availability: UpstreamRegistryAvailability::Available,
                            reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
                        },
                        misrouted_single_use_inputs: BTreeMap::new(),
                    },
                ));
            };
            let body = assemble_packument_json_body(&assembled)?;
            serialize_http_response(
                LoopbackHttpStatusCode::Ok200,
                "application/json",
                &body,
                params.method,
            )
        }
        LoopbackOutboundResponseView::TarballServed { tarball_bytes, .. } => {
            serialize_http_response(
                LoopbackHttpStatusCode::Ok200,
                "application/octet-stream",
                &tarball_bytes,
                params.method,
            )
        }
    }
}

/// Maps any [`NpmPackageHostError`] onto a bounded secret-free HTTP/1.1 error response (`XA-04@v2`, `PR-01`).
#[must_use]
pub fn format_loopback_http_error_response(
    error: &NpmPackageHostError,
    method: LoopbackHttpMethod,
) -> FormattedLoopbackHttpResponse {
    let status = match error.category() {
        NpmPackageHostFailureCategory::PreParseRequestBounds => {
            LoopbackHttpStatusCode::PayloadTooLarge413
        }
        NpmPackageHostFailureCategory::MalformedHttpRequest
        | NpmPackageHostFailureCategory::DeclarationRefusal => {
            LoopbackHttpStatusCode::BadRequest400
        }
        NpmPackageHostFailureCategory::LeastAuthorityRefusal => {
            if matches!(
                error.local_cause(),
                Some(NpmPackageHostLocalCause::LeastAuthorityViolation {
                    violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
                    ..
                })
            ) {
                LoopbackHttpStatusCode::MethodNotAllowed405
            } else {
                LoopbackHttpStatusCode::BadRequest400
            }
        }
        NpmPackageHostFailureCategory::UnregisteredAlias => LoopbackHttpStatusCode::NotFound404,
        NpmPackageHostFailureCategory::CompetingAliasRoots
        | NpmPackageHostFailureCategory::VerifiedTarballMismatch => {
            LoopbackHttpStatusCode::Conflict409
        }
        NpmPackageHostFailureCategory::PackumentSynthesis => {
            if matches!(
                error.local_cause(),
                Some(NpmPackageHostLocalCause::PackumentSynthesis {
                    reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
                    ..
                })
            ) {
                LoopbackHttpStatusCode::NotFound404
            } else {
                LoopbackHttpStatusCode::Conflict409
            }
        }
        NpmPackageHostFailureCategory::LoopbackTransport
        | NpmPackageHostFailureCategory::CallDeadlineExceeded
        | NpmPackageHostFailureCategory::ConcurrencyLimitReached
        | NpmPackageHostFailureCategory::InnerHashing
        | NpmPackageHostFailureCategory::InnerStorage
        | NpmPackageHostFailureCategory::InnerCas => LoopbackHttpStatusCode::ServiceUnavailable503,
    };

    let body = format!(
        r#"{{"error":"{}","disposition":"{}"}}"#,
        error.category().name(),
        error.disposition().name(),
    );
    let body_bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status.status_code(),
        status.reason_phrase(),
        body_bytes.len(),
    );
    let mut raw_bytes = header.into_bytes();
    if method == LoopbackHttpMethod::Get {
        raw_bytes.extend_from_slice(body_bytes);
    }
    FormattedLoopbackHttpResponse { status, raw_bytes }
}

fn parse_octal_size(field: &[u8]) -> Option<usize> {
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let text = std::str::from_utf8(&trimmed).ok()?.trim();
    if text.is_empty() {
        return Some(0);
    }
    usize::from_str_radix(text, 8).ok()
}

fn read_tar_nul_str(field: &[u8]) -> Option<&str> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(field.get(..end)?).ok()
}

fn validate_trimmed_package_json(candidate: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(candidate).ok()?.trim();
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PACKAGE_JSON_BYTES {
        return None;
    }
    if !text.starts_with('{') || !text.ends_with('}') {
        return None;
    }
    let parsed: Value = serde_json::from_slice(bytes).ok()?;
    if !parsed.is_object() {
        return None;
    }
    Some(bytes.to_vec())
}

/// Extracts a verified `package.json` JSON object exclusively from verified tarball bytes with zero local metadata store (`PR-09`).
pub(super) fn extract_package_json_from_verified_tarball(tarball_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut offset = 0_usize;
    while let Some(header_end) = offset.checked_add(512) {
        let Some(header) = tarball_bytes.get(offset..header_end) else {
            break;
        };
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name = read_tar_nul_str(header.get(0..100)?)?;
        let prefix = if header.get(257..262) == Some(b"ustar") {
            read_tar_nul_str(header.get(345..500)?)?
        } else {
            ""
        };
        let full_path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let normalized = full_path.trim_start_matches("./");
        let size = parse_octal_size(header.get(124..136)?)?;
        let data_end = header_end.checked_add(size)?;
        let payload = tarball_bytes.get(header_end..data_end)?;
        if (normalized == "package/package.json" || normalized == "package.json")
            && let Some(valid_json) = validate_trimmed_package_json(payload)
        {
            return Some(valid_json);
        }
        let blocks = size.div_ceil(512);
        let padded = blocks.checked_mul(512)?;
        offset = header_end.checked_add(padded)?;
    }

    validate_trimmed_package_json(tarball_bytes)
}
