//! Unit tests for closed domain, scheme, replay-keying, DID, and TLS identifier spellings, wire codes, boundary admissions, and boundary refusals.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use super::{
    DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding, KeyCommitmentDomain,
    KeyCommitmentEncodingVersion, KeyCommitmentError, ReplayKeyingModeIdentifier,
    SignatureSchemeId, TLS_CIPHER_SUITE_AES_256_GCM_SHA384_CODE,
    TLS_GROUP_SECP384R1_MLKEM1024_CODE, TLS_GROUP_X25519_MLKEM768_CODE, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
};

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-IDENTIFIER-SPELLING@v2, BRANCH-IDENTIFIER-WIRE-CODE@v2
/// Contract: every closed variant across all nine identifier types maps to its distinct canonical spelling (and W3C DID verification-method type string on DidKeyAgreementSuiteIdentifier) and distinct nonzero u8 or u16 wire code.
/// Arrange: ALL slices of KeyCommitmentDomain, KeyCommitmentEncodingVersion, SignatureSchemeId, ReplayKeyingModeIdentifier, DidVerificationMethodEncoding, DidKeyAgreementSuiteIdentifier, TlsKeyExchangeGroupIdentifier, TlsCipherSuiteIdentifier, and TlsPeerAuthenticationMode.
/// Act: collect name(), did_type_value(), and wire_code() across every variant of all nine closed identifier types.
/// Assert: every closed set has exact distinct lowercase snake-case spellings, expected W3C DID type values, and exact distinct nonzero wire codes.
#[test]
fn closed_identifiers_expose_distinct_spellings_did_types_and_nonzero_wire_codes() {
    // Arrange
    let domains = KeyCommitmentDomain::ALL;
    let versions = KeyCommitmentEncodingVersion::ALL;
    let schemes = SignatureSchemeId::ALL;
    let replay_modes = ReplayKeyingModeIdentifier::ALL;
    let did_encodings = DidVerificationMethodEncoding::ALL;
    let did_suites = DidKeyAgreementSuiteIdentifier::ALL;
    let tls_groups = TlsKeyExchangeGroupIdentifier::ALL;
    let tls_ciphers = TlsCipherSuiteIdentifier::ALL;
    let tls_auth_modes = TlsPeerAuthenticationMode::ALL;

    // Act
    let domain_names: Vec<&'static str> =
        domains.into_iter().map(KeyCommitmentDomain::name).collect();
    let unique_domain_names: BTreeSet<&'static str> = domain_names.iter().copied().collect();
    let domain_codes: Vec<u8> = domains
        .into_iter()
        .map(KeyCommitmentDomain::wire_code)
        .collect();
    let version_names: Vec<&'static str> = versions
        .into_iter()
        .map(KeyCommitmentEncodingVersion::name)
        .collect();
    let version_codes: Vec<u8> = versions
        .into_iter()
        .map(KeyCommitmentEncodingVersion::wire_code)
        .collect();
    let scheme_names: Vec<&'static str> =
        schemes.into_iter().map(SignatureSchemeId::name).collect();
    let scheme_codes: Vec<u16> = schemes
        .into_iter()
        .map(SignatureSchemeId::wire_code)
        .collect();
    let replay_names: Vec<&'static str> = replay_modes
        .into_iter()
        .map(ReplayKeyingModeIdentifier::name)
        .collect();
    let replay_codes: Vec<u8> = replay_modes
        .into_iter()
        .map(ReplayKeyingModeIdentifier::wire_code)
        .collect();
    let encoding_names: Vec<&'static str> = did_encodings
        .into_iter()
        .map(DidVerificationMethodEncoding::name)
        .collect();
    let encoding_codes: Vec<u8> = did_encodings
        .into_iter()
        .map(DidVerificationMethodEncoding::wire_code)
        .collect();
    let suite_names: Vec<&'static str> = did_suites
        .into_iter()
        .map(DidKeyAgreementSuiteIdentifier::name)
        .collect();
    let suite_did_types: Vec<&'static str> = did_suites
        .into_iter()
        .map(DidKeyAgreementSuiteIdentifier::did_type_value)
        .collect();
    let suite_codes: Vec<u8> = did_suites
        .into_iter()
        .map(DidKeyAgreementSuiteIdentifier::wire_code)
        .collect();
    let group_names: Vec<&'static str> = tls_groups
        .into_iter()
        .map(TlsKeyExchangeGroupIdentifier::name)
        .collect();
    let group_codes: Vec<u16> = tls_groups
        .into_iter()
        .map(TlsKeyExchangeGroupIdentifier::wire_code)
        .collect();
    let cipher_names: Vec<&'static str> = tls_ciphers
        .into_iter()
        .map(TlsCipherSuiteIdentifier::name)
        .collect();
    let cipher_codes: Vec<u16> = tls_ciphers
        .into_iter()
        .map(TlsCipherSuiteIdentifier::wire_code)
        .collect();
    let auth_names: Vec<&'static str> = tls_auth_modes
        .into_iter()
        .map(TlsPeerAuthenticationMode::name)
        .collect();
    let auth_codes: Vec<u8> = tls_auth_modes
        .into_iter()
        .map(TlsPeerAuthenticationMode::wire_code)
        .collect();

    // Assert
    assert_eq!(unique_domain_names.len(), 13);
    assert_eq!(
        domain_names,
        vec![
            "domain",
            "encoding_version",
            "signature_scheme",
            "replay_keying_mode",
            "did_verification_method_encoding",
            "did_key_agreement_suite",
            "tls_key_exchange_group",
            "tls_cipher_suite",
            "tls_peer_authentication_mode",
            "handshake_key_commitment_form",
            "pq_key_commitment_form",
            "did_document_anchor_form",
            "tls_profile_descriptor_form",
        ]
    );
    assert_eq!(domain_codes, (1_u8..=13_u8).collect::<Vec<u8>>());
    assert_eq!(version_names, vec!["v1"]);
    assert_eq!(version_codes, vec![1_u8]);
    assert_eq!(
        scheme_names,
        vec![
            "ml_dsa_87",
            "ml_dsa_65",
            "composite_mldsa87_ecdsa_p384_sha512",
            "composite_mldsa65_ecdsa_p384_sha512",
            "ed25519",
            "secp256k1",
            "ecdsa_p256",
            "ecdsa_p384",
        ]
    );
    assert_eq!(
        scheme_codes,
        (0x0001_u16..=0x0008_u16).collect::<Vec<u16>>()
    );
    assert_eq!(
        replay_names,
        vec!["intent_counter", "voucher_identifier", "rotation_counter"]
    );
    assert_eq!(replay_codes, vec![1_u8, 2_u8, 3_u8]);
    assert_eq!(encoding_names, vec!["json_web_key_akp", "multikey"]);
    assert_eq!(encoding_codes, vec![1_u8, 2_u8]);
    assert_eq!(
        suite_names,
        vec![
            "chaintorrent_module_lwe_envelope_key_2026",
            "multikey_mlkem_1024"
        ]
    );
    assert_eq!(
        suite_did_types,
        vec!["ChainTorrentModuleLweEnvelopeKey2026", "Multikey"]
    );
    assert_eq!(suite_codes, vec![1_u8, 2_u8]);
    assert_eq!(group_names, vec!["x25519_mlkem768", "secp384r1_mlkem1024"]);
    assert_eq!(
        group_codes,
        vec![
            TLS_GROUP_X25519_MLKEM768_CODE,
            TLS_GROUP_SECP384R1_MLKEM1024_CODE
        ]
    );
    assert_eq!(cipher_names, vec!["tls_aes_256_gcm_sha384"]);
    assert_eq!(cipher_codes, vec![TLS_CIPHER_SUITE_AES_256_GCM_SHA384_CODE]);
    assert_eq!(
        auth_names,
        vec!["pinned_pure_ml_dsa_87", "webpki_hybrid_chain"]
    );
    assert_eq!(auth_codes, vec![1_u8, 2_u8]);
} // closed_identifiers_expose_distinct_spellings_did_types_and_nonzero_wire_codes

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-U8-WIRE-CODE-ADMIT-KNOWN@v2, BRANCH-U16-WIRE-CODE-ADMIT-KNOWN
/// Contract: try_from_name (and TryFrom<&str>) plus try_from_wire_code (and TryFrom<u8>/TryFrom<u16>) admit every declared variant across all nine closed identifier types.
/// Arrange: ALL slices of the six u8-coded and three u16-coded identifier sets.
/// Act: round-trip every variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8/u16>.
/// Assert: every boundary admission returns Ok(variant).
#[test]
fn closed_identifiers_admit_every_known_name_and_wire_code() {
    // Arrange
    let domains = KeyCommitmentDomain::ALL;
    let versions = KeyCommitmentEncodingVersion::ALL;
    let schemes = SignatureSchemeId::ALL;
    let replay_modes = ReplayKeyingModeIdentifier::ALL;
    let did_encodings = DidVerificationMethodEncoding::ALL;
    let did_suites = DidKeyAgreementSuiteIdentifier::ALL;
    let tls_groups = TlsKeyExchangeGroupIdentifier::ALL;
    let tls_ciphers = TlsCipherSuiteIdentifier::ALL;
    let tls_auth_modes = TlsPeerAuthenticationMode::ALL;

    // Act
    let domain_ok = domains.into_iter().all(|v| {
        KeyCommitmentDomain::try_from_name(v.name()) == Ok(v)
            && KeyCommitmentDomain::try_from(v.name()) == Ok(v)
            && KeyCommitmentDomain::try_from_wire_code(v.wire_code()) == Ok(v)
            && KeyCommitmentDomain::try_from(v.wire_code()) == Ok(v)
    });
    let version_ok = versions.into_iter().all(|v| {
        KeyCommitmentEncodingVersion::try_from_name(v.name()) == Ok(v)
            && KeyCommitmentEncodingVersion::try_from(v.name()) == Ok(v)
            && KeyCommitmentEncodingVersion::try_from_wire_code(v.wire_code()) == Ok(v)
            && KeyCommitmentEncodingVersion::try_from(v.wire_code()) == Ok(v)
    });
    let scheme_ok = schemes.into_iter().all(|v| {
        SignatureSchemeId::try_from_name(v.name()) == Ok(v)
            && SignatureSchemeId::try_from(v.name()) == Ok(v)
            && SignatureSchemeId::try_from_wire_code(v.wire_code()) == Ok(v)
            && SignatureSchemeId::try_from(v.wire_code()) == Ok(v)
    });
    let replay_ok = replay_modes.into_iter().all(|v| {
        ReplayKeyingModeIdentifier::try_from_name(v.name()) == Ok(v)
            && ReplayKeyingModeIdentifier::try_from(v.name()) == Ok(v)
            && ReplayKeyingModeIdentifier::try_from_wire_code(v.wire_code()) == Ok(v)
            && ReplayKeyingModeIdentifier::try_from(v.wire_code()) == Ok(v)
    });
    let encoding_ok = did_encodings.into_iter().all(|v| {
        DidVerificationMethodEncoding::try_from_name(v.name()) == Ok(v)
            && DidVerificationMethodEncoding::try_from(v.name()) == Ok(v)
            && DidVerificationMethodEncoding::try_from_wire_code(v.wire_code()) == Ok(v)
            && DidVerificationMethodEncoding::try_from(v.wire_code()) == Ok(v)
    });
    let suite_ok = did_suites.into_iter().all(|v| {
        DidKeyAgreementSuiteIdentifier::try_from_name(v.name()) == Ok(v)
            && DidKeyAgreementSuiteIdentifier::try_from(v.name()) == Ok(v)
            && DidKeyAgreementSuiteIdentifier::try_from_wire_code(v.wire_code()) == Ok(v)
            && DidKeyAgreementSuiteIdentifier::try_from(v.wire_code()) == Ok(v)
    });
    let group_ok = tls_groups.into_iter().all(|v| {
        TlsKeyExchangeGroupIdentifier::try_from_name(v.name()) == Ok(v)
            && TlsKeyExchangeGroupIdentifier::try_from(v.name()) == Ok(v)
            && TlsKeyExchangeGroupIdentifier::try_from_wire_code(v.wire_code()) == Ok(v)
            && TlsKeyExchangeGroupIdentifier::try_from(v.wire_code()) == Ok(v)
    });
    let cipher_ok = tls_ciphers.into_iter().all(|v| {
        TlsCipherSuiteIdentifier::try_from_name(v.name()) == Ok(v)
            && TlsCipherSuiteIdentifier::try_from(v.name()) == Ok(v)
            && TlsCipherSuiteIdentifier::try_from_wire_code(v.wire_code()) == Ok(v)
            && TlsCipherSuiteIdentifier::try_from(v.wire_code()) == Ok(v)
    });
    let auth_ok = tls_auth_modes.into_iter().all(|v| {
        TlsPeerAuthenticationMode::try_from_name(v.name()) == Ok(v)
            && TlsPeerAuthenticationMode::try_from(v.name()) == Ok(v)
            && TlsPeerAuthenticationMode::try_from_wire_code(v.wire_code()) == Ok(v)
            && TlsPeerAuthenticationMode::try_from(v.wire_code()) == Ok(v)
    });

    // Assert
    assert!(domain_ok);
    assert!(version_ok);
    assert!(scheme_ok);
    assert!(replay_ok);
    assert!(encoding_ok);
    assert!(suite_ok);
    assert!(group_ok);
    assert!(cipher_ok);
    assert!(auth_ok);
} // closed_identifiers_admit_every_known_name_and_wire_code

/// Covers: X33@v2, XA-01@v2, XA-11@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN@v2, BRANCH-U16-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: try_from_name and try_from_wire_code refuse unrecognized spellings (including unrecognized encoding-version names, X33@v2 signature-byte nullifier modes, and XA-11@v2 classical/draft TLS names) and zero/unapproved u8 or u16 wire codes (including classical ECDHE 0x0017/0x0018/0x001D and Kyber768Draft00 0x6399/0x639A).
/// Arrange: invalid spellings and invalid u8/u16 wire codes across all nine closed identifier types.
/// Act: invoke try_from_name and try_from_wire_code on each invalid input.
/// Assert: every call returns exact Err(UnknownIdentifierName), Err(UnknownU8WireCode), or Err(UnknownU16WireCode) scoped to the owning KeyCommitmentDomain.
#[test]
fn closed_identifiers_refuse_unknown_names_and_unapproved_wire_codes() {
    // Arrange
    let bad_replay_nullifier = "signature_byte_nullifier";
    let bad_tls_kyber_draft = "x25519_kyber768_draft00";
    let classical_p256_group_code = 0x0017_u16;
    let classical_p384_group_code = 0x0018_u16;
    let classical_x25519_group_code = 0x001D_u16;
    let kyber_draft_code_a = 0x6399_u16;
    let kyber_draft_code_b = 0x639A_u16;
    let aes128_cipher_code = 0x1301_u16;

    // Act
    let domain_name_err = KeyCommitmentDomain::try_from_name("unknown_domain");
    let version_name_err = KeyCommitmentEncodingVersion::try_from_name("v2");
    let scheme_name_err = SignatureSchemeId::try_from_name("rsa_pss_2048");
    let replay_name_err = ReplayKeyingModeIdentifier::try_from_name(bad_replay_nullifier);
    let encoding_name_err = DidVerificationMethodEncoding::try_from_name("x509");
    let suite_name_err = DidKeyAgreementSuiteIdentifier::try_from_name("x25519_key_agreement_2020");
    let group_name_err = TlsKeyExchangeGroupIdentifier::try_from_name(bad_tls_kyber_draft);
    let cipher_name_err = TlsCipherSuiteIdentifier::try_from_name("tls_aes_128_gcm_sha256");
    let auth_name_err = TlsPeerAuthenticationMode::try_from_name("anonymous_tls");

    let domain_zero_err = KeyCommitmentDomain::try_from_wire_code(0);
    let domain_high_err = KeyCommitmentDomain::try_from_wire_code(14);
    let version_zero_err = KeyCommitmentEncodingVersion::try_from_wire_code(0);
    let version_high_err = KeyCommitmentEncodingVersion::try_from_wire_code(2);
    let replay_zero_err = ReplayKeyingModeIdentifier::try_from_wire_code(0);
    let replay_high_err = ReplayKeyingModeIdentifier::try_from_wire_code(4);
    let encoding_high_err = DidVerificationMethodEncoding::try_from_wire_code(3);
    let suite_high_err = DidKeyAgreementSuiteIdentifier::try_from_wire_code(3);
    let auth_zero_err = TlsPeerAuthenticationMode::try_from_wire_code(0);

    let scheme_zero_err = SignatureSchemeId::try_from_wire_code(0);
    let scheme_high_err = SignatureSchemeId::try_from_wire_code(9);
    let group_zero_err = TlsKeyExchangeGroupIdentifier::try_from_wire_code(0);
    let group_p256_err =
        TlsKeyExchangeGroupIdentifier::try_from_wire_code(classical_p256_group_code);
    let group_p384_err =
        TlsKeyExchangeGroupIdentifier::try_from_wire_code(classical_p384_group_code);
    let group_x25519_err =
        TlsKeyExchangeGroupIdentifier::try_from_wire_code(classical_x25519_group_code);
    let group_kyber_a_err = TlsKeyExchangeGroupIdentifier::try_from_wire_code(kyber_draft_code_a);
    let group_kyber_b_err = TlsKeyExchangeGroupIdentifier::try_from_wire_code(kyber_draft_code_b);
    let cipher_zero_err = TlsCipherSuiteIdentifier::try_from_wire_code(0);
    let cipher_aes128_err = TlsCipherSuiteIdentifier::try_from_wire_code(aes128_cipher_code);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        version_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::EncodingVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        scheme_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::SignatureScheme,
            unrecognized_name: "rsa_pss_2048".to_owned(),
        })
    );
    assert_eq!(
        replay_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::ReplayKeyingMode,
            unrecognized_name: "signature_byte_nullifier".to_owned(),
        })
    );
    assert_eq!(
        encoding_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::DidVerificationMethodEncoding,
            unrecognized_name: "x509".to_owned(),
        })
    );
    assert_eq!(
        suite_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::DidKeyAgreementSuite,
            unrecognized_name: "x25519_key_agreement_2020".to_owned(),
        })
    );
    assert_eq!(
        group_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            unrecognized_name: "x25519_kyber768_draft00".to_owned(),
        })
    );
    assert_eq!(
        cipher_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::TlsCipherSuite,
            unrecognized_name: "tls_aes_128_gcm_sha256".to_owned(),
        })
    );
    assert_eq!(
        auth_name_err,
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::TlsPeerAuthenticationMode,
            unrecognized_name: "anonymous_tls".to_owned(),
        })
    );
    assert_eq!(
        domain_zero_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        domain_high_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::Domain,
            wire_code: 14,
        })
    );
    assert_eq!(
        version_zero_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::EncodingVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        version_high_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::EncodingVersion,
            wire_code: 2,
        })
    );
    assert_eq!(
        replay_zero_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::ReplayKeyingMode,
            wire_code: 0,
        })
    );
    assert_eq!(
        replay_high_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::ReplayKeyingMode,
            wire_code: 4,
        })
    );
    assert_eq!(
        encoding_high_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::DidVerificationMethodEncoding,
            wire_code: 3,
        })
    );
    assert_eq!(
        suite_high_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::DidKeyAgreementSuite,
            wire_code: 3,
        })
    );
    assert_eq!(
        auth_zero_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::TlsPeerAuthenticationMode,
            wire_code: 0,
        })
    );
    assert_eq!(
        scheme_zero_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::SignatureScheme,
            wire_code: 0,
        })
    );
    assert_eq!(
        scheme_high_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::SignatureScheme,
            wire_code: 9,
        })
    );
    assert_eq!(
        group_zero_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0,
        })
    );
    assert_eq!(
        group_p256_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0x0017,
        })
    );
    assert_eq!(
        group_p384_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0x0018,
        })
    );
    assert_eq!(
        group_x25519_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0x001D,
        })
    );
    assert_eq!(
        group_kyber_a_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0x6399,
        })
    );
    assert_eq!(
        group_kyber_b_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0x639A,
        })
    );
    assert_eq!(
        cipher_zero_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsCipherSuite,
            wire_code: 0,
        })
    );
    assert_eq!(
        cipher_aes128_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsCipherSuite,
            wire_code: 0x1301,
        })
    );
} // closed_identifiers_refuse_unknown_names_and_unapproved_wire_codes
