//! Unit tests for closed-set identifiers, `HttpsRpcEndpointUrl`, `BaseRpcEndpointList`, and `BaseArchiveEndpointList` (`XA-01@v2`, `XA-11@v2`).

use chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT;

use super::{
    BaseArchiveEndpointList, BaseArchiveEndpointListConstructorParams, BaseEndpointRole,
    BaseNumericBoundField, BaseRpcEndpointList, BaseRpcEndpointListConstructorParams,
    BaseSettingKey, BaseSettingsDomain, BaseSettingsRefusal, BaseSettingsSchemaVersion,
    HttpsRpcEndpointUrl, HttpsRpcEndpointUrlConstructorParams,
    HttpsRpcEndpointUrlConstructorParamsOverrides, MAX_ARCHIVE_ENDPOINTS, MAX_ENDPOINT_URL_BYTES,
    MAX_RPC_ENDPOINTS, MIN_ARCHIVE_ENDPOINTS, MIN_ENDPOINT_URL_BYTES, MIN_RPC_ENDPOINTS,
    build_https_rpc_endpoint_url,
};

/// Covers: XA-01@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed identifier exposes strictly ascending ALL/Ord order, distinct snake-case spellings, and nonzero 1..=N wire codes that round-trip via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>.
/// Arrange: ALL slices of BaseSettingsDomain, BaseSettingsSchemaVersion, BaseSettingKey, BaseEndpointRole, and BaseNumericBoundField.
/// Act: inspect name(), wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across all five closed sets.
/// Assert: every variant round-trips cleanly with strictly ascending Ord and 1..=N wire codes.
#[test]
fn closed_identifiers_round_trip_names_and_wire_codes_in_ascending_order() {
    // Arrange
    let domains = BaseSettingsDomain::ALL;
    let versions = BaseSettingsSchemaVersion::ALL;
    let keys = BaseSettingKey::ALL;
    let roles = BaseEndpointRole::ALL;
    let fields = BaseNumericBoundField::ALL;

    // Act
    let domain_ok: Vec<_> = domains
        .iter()
        .map(|&v| {
            (
                BaseSettingsDomain::try_from_name(v.name()),
                BaseSettingsDomain::try_from(v.name()),
                BaseSettingsDomain::try_from_wire_code(v.wire_code()),
                BaseSettingsDomain::try_from(v.wire_code()),
            )
        })
        .collect();
    let version_ok: Vec<_> = versions
        .iter()
        .map(|&v| {
            (
                BaseSettingsSchemaVersion::try_from_name(v.name()),
                BaseSettingsSchemaVersion::try_from(v.name()),
                BaseSettingsSchemaVersion::try_from_wire_code(v.wire_code()),
                BaseSettingsSchemaVersion::try_from(v.wire_code()),
            )
        })
        .collect();
    let key_ok: Vec<_> = keys
        .iter()
        .map(|&v| {
            (
                BaseSettingKey::try_from_name(v.name()),
                BaseSettingKey::try_from(v.name()),
                BaseSettingKey::try_from_wire_code(v.wire_code()),
                BaseSettingKey::try_from(v.wire_code()),
            )
        })
        .collect();
    let role_ok: Vec<_> = roles
        .iter()
        .map(|&v| {
            (
                BaseEndpointRole::try_from_name(v.name()),
                BaseEndpointRole::try_from(v.name()),
                BaseEndpointRole::try_from_wire_code(v.wire_code()),
                BaseEndpointRole::try_from(v.wire_code()),
            )
        })
        .collect();
    let field_ok: Vec<_> = fields
        .iter()
        .map(|&v| {
            (
                BaseNumericBoundField::try_from_name(v.name()),
                BaseNumericBoundField::try_from(v.name()),
                BaseNumericBoundField::try_from_wire_code(v.wire_code()),
                BaseNumericBoundField::try_from(v.wire_code()),
            )
        })
        .collect();

    // Assert
    for (idx, (&v, (n1, n2, c1, c2))) in domains.iter().zip(domain_ok).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
    assert!(domains.windows(2).all(|w| w[0] < w[1]));
    for (idx, (&v, (n1, n2, c1, c2))) in versions.iter().zip(version_ok).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
    for (idx, (&v, (n1, n2, c1, c2))) in keys.iter().zip(key_ok).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
    assert!(keys.windows(2).all(|w| w[0] < w[1]));
    for (idx, (&v, (n1, n2, c1, c2))) in roles.iter().zip(role_ok).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
    assert!(roles.windows(2).all(|w| w[0] < w[1]));
    for (idx, (&v, (n1, n2, c1, c2))) in fields.iter().zip(field_ok).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
    assert!(fields.windows(2).all(|w| w[0] < w[1]));
} // closed_identifiers_round_trip_names_and_wire_codes_in_ascending_order

/// Covers: XA-01@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: closed identifier boundary admissions fail closed on unknown spellings, reserved 0_u8 wire code, and out-of-range wire codes.
/// Arrange: unknown text inputs and reserved/out-of-range u8 codes for each closed identifier domain.
/// Act: call try_from_name and try_from_wire_code across all five domains.
/// Assert: each returns the exact typed BaseSettingsRefusal::UnknownIdentifierName or UnknownWireCode.
#[test]
fn closed_identifiers_refuse_unknown_names_zero_and_out_of_range_wire_codes() {
    // Arrange
    let bad_name = "V1";

    // Act
    let d_name = BaseSettingsDomain::try_from_name("");
    let d_zero = BaseSettingsDomain::try_from_wire_code(0);
    let d_hi = BaseSettingsDomain::try_from_wire_code(6);
    let v_name = BaseSettingsSchemaVersion::try_from_name(bad_name);
    let v_zero = BaseSettingsSchemaVersion::try_from_wire_code(0);
    let v_hi = BaseSettingsSchemaVersion::try_from_wire_code(2);
    let k_name = BaseSettingKey::try_from_name("unknown_key");
    let k_zero = BaseSettingKey::try_from_wire_code(0);
    let k_hi = BaseSettingKey::try_from_wire_code(15);
    let r_name = BaseEndpointRole::try_from_name("QUORUM_RPC");
    let r_zero = BaseEndpointRole::try_from_wire_code(0);
    let r_hi = BaseEndpointRole::try_from_wire_code(3);
    let f_name = BaseNumericBoundField::try_from_name("unknown_field");
    let f_zero = BaseNumericBoundField::try_from_wire_code(0);
    let f_hi = BaseNumericBoundField::try_from_wire_code(10);

    // Assert
    assert_eq!(
        d_name,
        Err(BaseSettingsRefusal::UnknownIdentifierName {
            domain: BaseSettingsDomain::Domain,
        })
    );
    assert_eq!(
        d_zero,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        d_hi,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::Domain,
            wire_code: 6,
        })
    );
    assert_eq!(
        v_name,
        Err(BaseSettingsRefusal::UnknownIdentifierName {
            domain: BaseSettingsDomain::SchemaVersion,
        })
    );
    assert_eq!(
        v_zero,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::SchemaVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        v_hi,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::SchemaVersion,
            wire_code: 2,
        })
    );
    assert_eq!(
        k_name,
        Err(BaseSettingsRefusal::UnknownIdentifierName {
            domain: BaseSettingsDomain::SettingKey,
        })
    );
    assert_eq!(
        k_zero,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::SettingKey,
            wire_code: 0,
        })
    );
    assert_eq!(
        k_hi,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::SettingKey,
            wire_code: 15,
        })
    );
    assert_eq!(
        r_name,
        Err(BaseSettingsRefusal::UnknownIdentifierName {
            domain: BaseSettingsDomain::EndpointRole,
        })
    );
    assert_eq!(
        r_zero,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::EndpointRole,
            wire_code: 0,
        })
    );
    assert_eq!(
        r_hi,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::EndpointRole,
            wire_code: 3,
        })
    );
    assert_eq!(
        f_name,
        Err(BaseSettingsRefusal::UnknownIdentifierName {
            domain: BaseSettingsDomain::NumericBoundField,
        })
    );
    assert_eq!(
        f_zero,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::NumericBoundField,
            wire_code: 0,
        })
    );
    assert_eq!(
        f_hi,
        Err(BaseSettingsRefusal::UnknownWireCode {
            domain: BaseSettingsDomain::NumericBoundField,
            wire_code: 10,
        })
    );
} // closed_identifiers_refuse_unknown_names_zero_and_out_of_range_wire_codes

/// Covers: XA-01@v2, XA-11@v2, BRANCH-ENDPOINT-URL-LENGTH-OUT-OF-BOUNDS, BRANCH-ENDPOINT-URL-NON-HTTPS-REFUSAL, BRANCH-ENDPOINT-URL-FORBIDDEN-CHARS-OR-AUTHORITY-REFUSAL, BRANCH-ENDPOINT-URL-VALID
/// Contract: HttpsRpcEndpointUrl::try_new enforces MIN..=MAX length, mandatory https:// scheme, non-empty ASCII host, and zero forbidden chars.
/// Arrange: too-short, oversized, http://, credentialed, query, fragment, whitespace, empty-host, and valid HTTPS URLs.
/// Act: invoke HttpsRpcEndpointUrl::try_new on each candidate.
/// Assert: invalid candidates return exact refusal variants and valid candidate returns Ok with matching role and as_str.
#[test]
fn https_rpc_endpoint_url_enforces_length_scheme_authority_and_character_rules() {
    // Arrange
    let role = BaseEndpointRole::QuorumRpc;
    let too_short = "https://a".to_owned();
    let too_long = format!("https://{}.invalid", "a".repeat(MAX_ENDPOINT_URL_BYTES));
    let http_url = "http://rpc.base.invalid".to_owned();
    let cred_url = "https://user:pass@rpc.base.invalid".to_owned();
    let query_url = "https://rpc.base.invalid/?key=secret".to_owned();
    let frag_url = "https://rpc.base.invalid/#frag".to_owned();
    let space_url = "https://rpc.base.invalid/ path".to_owned();
    let empty_host = "https:///path-only".to_owned();
    let valid_url = "https://a.b".to_owned();

    // Act
    let short_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: too_short.clone(),
    });
    let long_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: too_long.clone(),
    });
    let http_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: http_url,
    });
    let cred_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: cred_url,
    });
    let query_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: query_url,
    });
    let frag_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: frag_url,
    });
    let space_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: space_url,
    });
    let empty_host_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: empty_host.clone(),
    });
    let valid_res = HttpsRpcEndpointUrl::try_new(HttpsRpcEndpointUrlConstructorParams {
        role,
        url: valid_url.clone(),
    });

    // Assert
    assert_eq!(too_short.len(), MIN_ENDPOINT_URL_BYTES - 1);
    assert_eq!(
        short_res,
        Err(BaseSettingsRefusal::InvalidEndpointUrl {
            role,
            byte_length: too_short.len(),
        })
    );
    assert_eq!(
        long_res,
        Err(BaseSettingsRefusal::InvalidEndpointUrl {
            role,
            byte_length: too_long.len(),
        })
    );
    assert_eq!(
        http_res,
        Err(BaseSettingsRefusal::NonHttpsEndpointScheme { role })
    );
    assert_eq!(
        cred_res,
        Err(BaseSettingsRefusal::EndpointUrlContainsForbiddenChars { role })
    );
    assert_eq!(
        query_res,
        Err(BaseSettingsRefusal::EndpointUrlContainsForbiddenChars { role })
    );
    assert_eq!(
        frag_res,
        Err(BaseSettingsRefusal::EndpointUrlContainsForbiddenChars { role })
    );
    assert_eq!(
        space_res,
        Err(BaseSettingsRefusal::EndpointUrlContainsForbiddenChars { role })
    );
    assert_eq!(
        empty_host_res,
        Err(BaseSettingsRefusal::InvalidEndpointUrl {
            role,
            byte_length: empty_host.len(),
        })
    );
    let ok_url = valid_res.expect("valid https url must succeed");
    assert_eq!(ok_url.role(), role);
    assert_eq!(ok_url.as_str(), valid_url.as_str());
} // https_rpc_endpoint_url_enforces_length_scheme_authority_and_character_rules

/// Covers: XA-01@v2, XA-11@v2, BRANCH-ENDPOINT-LIST-COUNT-OUT-OF-BOUNDS, BRANCH-ENDPOINT-LIST-ROLE-MISMATCH, BRANCH-ENDPOINT-LIST-DUPLICATE-URL, BRANCH-ENDPOINT-LIST-VALID
/// Contract: BaseRpcEndpointList and BaseArchiveEndpointList enforce cardinality bounds, role homogeneity, pairwise URL uniqueness, and BoundedQuorumEndpointCount.
/// Arrange: undersized, oversized, wrong-role, duplicate, and valid endpoint vectors for both RPC and archive lists.
/// Act: call BaseRpcEndpointList::try_new and BaseArchiveEndpointList::try_new across all cases.
/// Assert: invalid lists return exact refusals and valid lists expose endpoints() and quorum_endpoint_count().
#[test]
fn endpoint_lists_enforce_bounds_role_uniqueness_and_quorum_count() {
    // Arrange
    let r1 = build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
        role: Some(BaseEndpointRole::QuorumRpc),
        url: Some("https://r1.base.invalid".to_owned()),
    });
    let r2 = build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
        role: Some(BaseEndpointRole::QuorumRpc),
        url: Some("https://r2.base.invalid".to_owned()),
    });
    let r3 = build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
        role: Some(BaseEndpointRole::QuorumRpc),
        url: Some("https://r3.base.invalid".to_owned()),
    });
    let a1 = build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
        role: Some(BaseEndpointRole::ArchiveHistory),
        url: Some("https://a1.base.invalid".to_owned()),
    });
    let too_many_rpc: Vec<_> = (0..=MAX_RPC_ENDPOINTS)
        .map(|i| {
            build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                role: Some(BaseEndpointRole::QuorumRpc),
                url: Some(format!("https://r{i}.base.invalid")),
            })
        })
        .collect();
    let too_many_arch: Vec<_> = (0..=MAX_ARCHIVE_ENDPOINTS)
        .map(|i| {
            build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
                role: Some(BaseEndpointRole::ArchiveHistory),
                url: Some(format!("https://a{i}.base.invalid")),
            })
        })
        .collect();

    // Act
    let rpc_short = BaseRpcEndpointList::try_new(BaseRpcEndpointListConstructorParams {
        endpoints: vec![r1.clone(), r2.clone()],
    });
    let rpc_long = BaseRpcEndpointList::try_new(BaseRpcEndpointListConstructorParams {
        endpoints: too_many_rpc,
    });
    let rpc_role = BaseRpcEndpointList::try_new(BaseRpcEndpointListConstructorParams {
        endpoints: vec![r1.clone(), r2.clone(), a1.clone()],
    });
    let rpc_dup = BaseRpcEndpointList::try_new(BaseRpcEndpointListConstructorParams {
        endpoints: vec![r1.clone(), r1.clone(), r3.clone()],
    });
    let rpc_ok = BaseRpcEndpointList::try_new(BaseRpcEndpointListConstructorParams {
        endpoints: vec![r1.clone(), r2, r3],
    });
    let arch_empty = BaseArchiveEndpointList::try_new(BaseArchiveEndpointListConstructorParams {
        endpoints: vec![],
    });
    let arch_long = BaseArchiveEndpointList::try_new(BaseArchiveEndpointListConstructorParams {
        endpoints: too_many_arch,
    });
    let arch_role = BaseArchiveEndpointList::try_new(BaseArchiveEndpointListConstructorParams {
        endpoints: vec![r1],
    });
    let arch_dup = BaseArchiveEndpointList::try_new(BaseArchiveEndpointListConstructorParams {
        endpoints: vec![a1.clone(), a1.clone()],
    });
    let arch_ok = BaseArchiveEndpointList::try_new(BaseArchiveEndpointListConstructorParams {
        endpoints: vec![a1],
    });

    // Assert
    assert_eq!(
        rpc_short,
        Err(BaseSettingsRefusal::EndpointListLengthOutOfBounds {
            role: BaseEndpointRole::QuorumRpc,
            actual_count: 2,
            min_count: MIN_RPC_ENDPOINTS,
            max_count: MAX_RPC_ENDPOINTS,
        })
    );
    assert_eq!(
        rpc_long,
        Err(BaseSettingsRefusal::EndpointListLengthOutOfBounds {
            role: BaseEndpointRole::QuorumRpc,
            actual_count: MAX_RPC_ENDPOINTS + 1,
            min_count: MIN_RPC_ENDPOINTS,
            max_count: MAX_RPC_ENDPOINTS,
        })
    );
    assert_eq!(
        rpc_role,
        Err(BaseSettingsRefusal::EndpointRoleMismatch {
            expected_role: BaseEndpointRole::QuorumRpc,
            actual_role: BaseEndpointRole::ArchiveHistory,
        })
    );
    assert_eq!(
        rpc_dup,
        Err(BaseSettingsRefusal::DuplicateEndpointUrl {
            role: BaseEndpointRole::QuorumRpc,
        })
    );
    let valid_rpc = rpc_ok.expect("valid rpc list");
    assert_eq!(valid_rpc.endpoints().len(), 3);
    assert_eq!(
        valid_rpc.quorum_endpoint_count().endpoint_count(),
        MIN_QUORUM_ENDPOINT_COUNT
    );

    assert_eq!(
        arch_empty,
        Err(BaseSettingsRefusal::EndpointListLengthOutOfBounds {
            role: BaseEndpointRole::ArchiveHistory,
            actual_count: 0,
            min_count: MIN_ARCHIVE_ENDPOINTS,
            max_count: MAX_ARCHIVE_ENDPOINTS,
        })
    );
    assert_eq!(
        arch_long,
        Err(BaseSettingsRefusal::EndpointListLengthOutOfBounds {
            role: BaseEndpointRole::ArchiveHistory,
            actual_count: MAX_ARCHIVE_ENDPOINTS + 1,
            min_count: MIN_ARCHIVE_ENDPOINTS,
            max_count: MAX_ARCHIVE_ENDPOINTS,
        })
    );
    assert_eq!(
        arch_role,
        Err(BaseSettingsRefusal::EndpointRoleMismatch {
            expected_role: BaseEndpointRole::ArchiveHistory,
            actual_role: BaseEndpointRole::QuorumRpc,
        })
    );
    assert_eq!(
        arch_dup,
        Err(BaseSettingsRefusal::DuplicateEndpointUrl {
            role: BaseEndpointRole::ArchiveHistory,
        })
    );
    assert_eq!(arch_ok.expect("valid archive list").endpoints().len(), 1);
} // endpoint_lists_enforce_bounds_role_uniqueness_and_quorum_count
