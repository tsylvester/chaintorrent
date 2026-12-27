//! `test-support` `*Overrides` structs, `build_*` builders, shrinking malformed loopback HTTP request `proptest` generator, and persisted regression fixtures for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use cas_port::call::CasCallDeps;
use cas_port::declaration::CasIdentifier;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use package_host_port::declaration::{
    AliasStatementRecord, DistTagName, DistTagNameConstructorParamsOverrides, LoopbackHttpMethod,
    LoopbackOutboundResponseView, PackageAliasKey, PackageHostAuthorityScope,
    PackageHostStagePlanParams, PackageHostStagePlanParamsOverrides, PackageIntegrityDigest,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNamespaceIdentifier,
    PreParseRequestCeiling, PreParseRequestCeilingConstructorParamsOverrides,
    SignedAliasStatementConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_dist_tag_name, build_package_alias_key, build_package_host_stage_plan_params,
    build_package_integrity_digest, build_pre_parse_request_ceiling, build_signed_alias_statement,
};
use proptest::prelude::*;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};
use storage_port::call::StorageCallDeps;
use storage_port::declaration::StorageIdentifier;

use crate::declaration::{
    NpmPackageHostDeclarationBundle, NpmPackageHostDeclarationBundleOverrides,
    build_npm_package_host_declaration_bundle,
};

use super::interface::{
    FormatLoopbackHttpResponseParams, FormattedLoopbackHttpResponse, LoopbackHttpStatusCode,
    NpmPackageHostAdapterConstructorParams, NpmPackageHostInnerDeps, NpmResolutionIndexEntry,
    ParseLoopbackHttpRequestParams, StartLoopbackListenerParams,
};

/// Optional field overrides for [`build_npm_package_host_inner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmPackageHostInnerDepsOverrides {
    /// Optional replacement inner `hashing-port` identifier.
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement inner `storage-port` identifier.
    pub storage_identifier: Option<StorageIdentifier>,
    /// Optional replacement inner `cas-port` identifier.
    pub cas_identifier: Option<CasIdentifier>,
}

/// Builds [`NpmPackageHostInnerDeps`] from handed inner family dependency tables ahead of `overrides`.
#[must_use]
pub fn build_npm_package_host_inner_deps(
    hashing_deps: HashingCallDeps,
    storage_deps: StorageCallDeps,
    cas_deps: CasCallDeps,
    overrides: NpmPackageHostInnerDepsOverrides,
) -> NpmPackageHostInnerDeps {
    NpmPackageHostInnerDeps {
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        hashing_deps,
        storage_identifier: overrides
            .storage_identifier
            .unwrap_or(StorageIdentifier::Redb),
        storage_deps,
        cas_identifier: overrides
            .cas_identifier
            .unwrap_or(CasIdentifier::Filesystem),
        cas_deps,
    }
}

/// Optional field overrides for [`build_npm_package_host_adapter_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmPackageHostAdapterConstructorParamsOverrides {
    /// Optional replacement pre-fold declaration bundle.
    pub declaration_bundle: Option<NpmPackageHostDeclarationBundle>,
}

/// Builds [`NpmPackageHostAdapterConstructorParams`] from handed `inner_deps` ahead of `overrides`.
#[must_use]
pub fn build_npm_package_host_adapter_constructor_params(
    inner_deps: NpmPackageHostInnerDeps,
    overrides: NpmPackageHostAdapterConstructorParamsOverrides,
) -> NpmPackageHostAdapterConstructorParams {
    NpmPackageHostAdapterConstructorParams {
        declaration_bundle: overrides.declaration_bundle.unwrap_or_else(|| {
            build_npm_package_host_declaration_bundle(
                NpmPackageHostDeclarationBundleOverrides::default(),
            )
        }),
        inner_deps,
    }
}

/// Optional field overrides for [`build_parse_loopback_http_request_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParseLoopbackHttpRequestParamsOverrides {
    /// Optional replacement pre-parse request byte ceiling.
    pub pre_parse_ceiling: Option<PreParseRequestCeiling>,
    /// Optional replacement read-only authority scope.
    pub authority_scope: Option<PackageHostAuthorityScope>,
    /// Optional replacement target package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
}

/// Builds valid [`ParseLoopbackHttpRequestParams`].
#[must_use]
pub fn build_parse_loopback_http_request_params(
    overrides: ParseLoopbackHttpRequestParamsOverrides,
) -> ParseLoopbackHttpRequestParams {
    ParseLoopbackHttpRequestParams {
        pre_parse_ceiling: overrides.pre_parse_ceiling.unwrap_or_else(|| {
            build_pre_parse_request_ceiling(
                PreParseRequestCeilingConstructorParamsOverrides::default(),
            )
        }),
        authority_scope: overrides
            .authority_scope
            .unwrap_or(PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
    }
}

/// Optional field overrides for [`build_format_loopback_http_response_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormatLoopbackHttpResponseParamsOverrides {
    /// Optional replacement read-only HTTP method.
    pub method: Option<LoopbackHttpMethod>,
    /// Optional replacement outbound response view.
    pub response: Option<LoopbackOutboundResponseView>,
}

/// Builds valid [`FormatLoopbackHttpResponseParams`].
#[must_use]
pub fn build_format_loopback_http_response_params(
    overrides: FormatLoopbackHttpResponseParamsOverrides,
) -> FormatLoopbackHttpResponseParams {
    FormatLoopbackHttpResponseParams {
        method: overrides.method.unwrap_or(LoopbackHttpMethod::Get),
        response: overrides
            .response
            .unwrap_or(LoopbackOutboundResponseView::ReadinessAck {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            }),
    }
}

/// Optional field overrides for [`build_formatted_loopback_http_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormattedLoopbackHttpResponseOverrides {
    /// Optional replacement HTTP/1.1 status code.
    pub status: Option<LoopbackHttpStatusCode>,
    /// Optional replacement raw serialized HTTP/1.1 response bytes.
    pub raw_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`FormattedLoopbackHttpResponse`].
#[must_use]
pub fn build_formatted_loopback_http_response(
    overrides: FormattedLoopbackHttpResponseOverrides,
) -> FormattedLoopbackHttpResponse {
    let default_body =
        br#"{"ok":true,"namespace":"npm","authority_scope":"read_only_resolution_and_cas_serve"}"#;
    let default_raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        default_body.len(),
        String::from_utf8_lossy(default_body),
    )
    .into_bytes();
    FormattedLoopbackHttpResponse {
        status: overrides.status.unwrap_or(LoopbackHttpStatusCode::Ok200),
        raw_bytes: overrides.raw_bytes.unwrap_or(default_raw),
    }
}

/// Optional field overrides for [`build_start_loopback_listener_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StartLoopbackListenerParamsOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<PackageHostStagePlanParams>,
    /// Optional replacement base execution-scoped idempotency key.
    pub base_execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Builds valid [`StartLoopbackListenerParams`].
#[must_use]
pub fn build_start_loopback_listener_params(
    overrides: StartLoopbackListenerParamsOverrides,
) -> StartLoopbackListenerParams {
    StartLoopbackListenerParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides::default())
        }),
        base_execution_key: overrides.base_execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_npm_resolution_index_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmResolutionIndexEntryOverrides {
    /// Optional replacement canonical `(namespace, package_name, version)` alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement Option C1 plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement canonical `64`-byte deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement W3C SRI `sha512` tarball integrity digest.
    pub integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement signed alias statement or recorded absence.
    pub statement: Option<AliasStatementRecord>,
    /// Optional replacement mutable `dist-tags` set.
    pub dist_tags: Option<BTreeSet<DistTagName>>,
}

/// Builds a valid [`NpmResolutionIndexEntry`] storing zero `package.json` metadata (`PR-09`).
#[must_use]
pub fn build_npm_resolution_index_entry(
    overrides: NpmResolutionIndexEntryOverrides,
) -> NpmResolutionIndexEntry {
    let alias_key = overrides.alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
    });
    let integrity = overrides.integrity.unwrap_or_else(|| {
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default())
    });
    let statement = overrides.statement.unwrap_or_else(|| {
        AliasStatementRecord::SignedStatement(build_signed_alias_statement(
            SignedAliasStatementConstructorParamsOverrides {
                covered_alias: Some(alias_key.clone()),
                covered_integrity: Some(integrity),
                ..SignedAliasStatementConstructorParamsOverrides::default()
            },
        ))
    });
    let dist_tags = overrides.dist_tags.unwrap_or_else(|| {
        BTreeSet::from([build_dist_tag_name(
            DistTagNameConstructorParamsOverrides::default(),
        )])
    });
    NpmResolutionIndexEntry {
        alias_key,
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        integrity,
        statement,
        dist_tags,
    }
}

/// Persisted malformed loopback HTTP request regression fixture replayed by unit tests and fuzzers (`XA-01`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackHttpRequestRegressionCase {
    /// Stable secret-free descriptive label naming the malformed wire shape.
    pub label: &'static str,
    /// Raw untrusted loopback HTTP request bytes expected to fail closed.
    pub raw_request_bytes: Vec<u8>,
}

/// Returns the persisted malformed loopback HTTP request regression fixtures (`XA-01`, `XA-02`).
#[must_use]
pub fn persisted_loopback_http_request_regressions() -> Vec<LoopbackHttpRequestRegressionCase> {
    vec![
        LoopbackHttpRequestRegressionCase {
            label: "empty_request",
            raw_request_bytes: Vec::new(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "invalid_utf8_bytes",
            raw_request_bytes: vec![0xFF, 0xFE, 0x00, 0x01],
        },
        LoopbackHttpRequestRegressionCase {
            label: "missing_crlf_terminator",
            raw_request_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "write_verb_put",
            raw_request_bytes: b"PUT /pkg HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "write_verb_post_with_auth_header",
            raw_request_bytes: b"POST /pkg HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer TOP_SECRET_TOKEN\r\n\r\n".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "dns_rebinding_external_host",
            raw_request_bytes: b"GET /-/ping HTTP/1.1\r\nHost: evil.example.com\r\n\r\n".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "nonzero_content_length",
            raw_request_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\n".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "transfer_encoding_chunked",
            raw_request_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "nonzero_body_bytes",
            raw_request_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nbody".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "path_traversal_target",
            raw_request_bytes: b"GET /../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "http_1_0_version",
            raw_request_bytes: b"GET /-/ping HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
        },
        LoopbackHttpRequestRegressionCase {
            label: "duplicate_host_header",
            raw_request_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: localhost\r\n\r\n".to_vec(),
        },
    ]
}

/// Shrinking `proptest` generator emitting malformed or unauthorized loopback HTTP request byte vectors (`XA-01`, `XA-02`).
pub fn arb_malformed_loopback_http_request_bytes(
    max_ceiling_bytes: u32,
) -> impl Strategy<Value = Vec<u8>> {
    let oversize_len = usize::try_from(max_ceiling_bytes)
        .unwrap_or(256)
        .saturating_add(1);
    prop_oneof![
        Just(Vec::new()),
        Just(vec![b'G'; oversize_len]),
        prop::sample::select(vec![
            "PUT", "POST", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE",
        ])
        .prop_map(|verb| {
            format!("{verb} /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes()
        }),
        prop::sample::select(vec![
            "evil.example.com",
            "192.168.1.1:4873",
            "127.0.0.2:4873",
            "[::1]:4873",
            "localhost.evil.com",
        ])
        .prop_map(|host| { format!("GET /-/ping HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes() }),
        (1_usize..=64_usize).prop_map(|len| {
            format!("GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len}\r\n\r\n")
                .into_bytes()
        }),
        prop::collection::vec(0x80_u8..=0xFF_u8, 1..=32),
        prop::sample::select(vec![
            "/-/ping?x=1",
            "/../secret",
            "/UPPERCASE",
            "/@scope/pkg/-/wrong-1.0.0.tgz",
            "/",
        ])
        .prop_map(|target| {
            format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes()
        }),
    ]
}
