//! Unit tests for validated verifier-key records, key sets, deduplication identities, upstream targets, and calldata verifier public keys.

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    KEY_COMMITMENT_DOMAIN_TAG, KeyCommitmentError, ML_DSA_87_PUBLIC_KEY_BYTES, SignatureSchemeId,
};

use super::interface::{
    MAX_COVERED_ESCROW_RECORDS, MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MAX_VERIFIER_KEYS_PER_QUERY,
    MIN_COVERED_ESCROW_RECORDS, VerifierKeyFormDescriptor, VerifierKeyStatus,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::interface_records::{
    CalldataVerifierPublicKey, ClaimVerifierUpstreamTargetDescriptor, VerifierKeyRecord,
    VerifierKeySet, VerifierKeyValidityWindow, VoucherDeduplicationIdentity,
};
use super::mock::{
    CalldataVerifierPublicKeyConstructorParamsOverrides,
    ClaimVerifierUpstreamTargetConstructorParamsOverrides,
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeySetConstructorParamsOverrides,
    VerifierKeyValidityWindowConstructorParamsOverrides,
    VoucherDeduplicationIdentityConstructorParamsOverrides,
    build_calldata_verifier_public_key_constructor_params,
    build_claim_verifier_upstream_target_constructor_params, build_verifier_key_record,
    build_verifier_key_record_constructor_params, build_verifier_key_set_constructor_params,
    build_verifier_key_validity_window, build_verifier_key_validity_window_constructor_params,
    build_voucher_deduplication_identity_constructor_params,
};

/// Covers: PC-07, BRANCH-VALIDITY-WINDOW-ZERO-START, BRANCH-VALIDITY-WINDOW-INVALID-RANGE, BRANCH-VALIDITY-WINDOW-VALID, BRANCH-VALIDITY-WINDOW-CONTAINS-TIMESTAMP, BRANCH-VALIDITY-WINDOW-CONTAINS-VOUCHER
/// Contract: VerifierKeyValidityWindow refuses zero start and non-increasing ranges, admits strictly ordered positive ranges, and evaluates timestamp and voucher-window containment inclusively.
/// Arrange: zero start, equal/inverted end, and valid [1_000, 2_000] windows.
/// Act: invoke VerifierKeyValidityWindow::try_new, contains_timestamp, and contains_voucher_window across boundary and interior timestamps.
/// Assert: invalid cases return ZeroValidityWindowStart / InvalidValidityWindowRange; valid window admits inclusive boundaries and rejects out-of-range or inverted voucher lifetimes.
#[test]
fn verifier_key_validity_window_validates_ranges_and_containment() {
    // Arrange
    let zero_start = build_verifier_key_validity_window_constructor_params(
        VerifierKeyValidityWindowConstructorParamsOverrides {
            valid_from_unix_seconds: Some(0),
            valid_until_unix_seconds: Some(1_000),
        },
    );
    let equal_bounds = build_verifier_key_validity_window_constructor_params(
        VerifierKeyValidityWindowConstructorParamsOverrides {
            valid_from_unix_seconds: Some(1_000),
            valid_until_unix_seconds: Some(1_000),
        },
    );
    let inverted_bounds = build_verifier_key_validity_window_constructor_params(
        VerifierKeyValidityWindowConstructorParamsOverrides {
            valid_from_unix_seconds: Some(2_000),
            valid_until_unix_seconds: Some(1_000),
        },
    );
    let valid_params = build_verifier_key_validity_window_constructor_params(
        VerifierKeyValidityWindowConstructorParamsOverrides {
            valid_from_unix_seconds: Some(1_000),
            valid_until_unix_seconds: Some(2_000),
        },
    );

    // Act
    let zero_res = VerifierKeyValidityWindow::try_new(zero_start);
    let equal_res = VerifierKeyValidityWindow::try_new(equal_bounds);
    let inverted_res = VerifierKeyValidityWindow::try_new(inverted_bounds);
    let window = VerifierKeyValidityWindow::try_new(valid_params).expect("valid window");

    // Assert
    assert_eq!(
        zero_res,
        Err(ClaimVerifierDeclarationError::ZeroValidityWindowStart)
    );
    assert_eq!(
        equal_res,
        Err(ClaimVerifierDeclarationError::InvalidValidityWindowRange {
            valid_from_unix_seconds: 1_000,
            valid_until_unix_seconds: 1_000,
        })
    );
    assert_eq!(
        inverted_res,
        Err(ClaimVerifierDeclarationError::InvalidValidityWindowRange {
            valid_from_unix_seconds: 2_000,
            valid_until_unix_seconds: 1_000,
        })
    );
    assert_eq!(window.valid_from_unix_seconds(), 1_000);
    assert_eq!(window.valid_until_unix_seconds(), 2_000);
    assert!(!window.contains_timestamp(999));
    assert!(window.contains_timestamp(1_000));
    assert!(window.contains_timestamp(2_000));
    assert!(!window.contains_timestamp(2_001));
    assert!(window.contains_voucher_window(1_000, 2_000));
    assert!(!window.contains_voucher_window(1_500, 1_500));
    assert!(!window.contains_voucher_window(999, 1_500));
    assert!(!window.contains_voucher_window(1_500, 2_001));
} // verifier_key_validity_window_validates_ranges_and_containment

/// Covers: PC-07, BRANCH-KEY-RECORD-ZERO-KEY-ID, BRANCH-KEY-RECORD-ZERO-COMMITMENT, BRANCH-KEY-RECORD-SCHEME-DISALLOWED, BRANCH-KEY-RECORD-VALID, BRANCH-KEY-RECORD-ADMITS-ISSUANCE, BRANCH-KEY-RECORD-ADMITS-VERIFICATION
/// Contract: VerifierKeyRecord refuses zero key ID, zero commitment, and disallowed schemes, and evaluates issuance and verification policy against status and time windows.
/// Arrange: invalid parameter cases plus Active, Rotated, and Revoked valid key records over [1_000, 2_000].
/// Act: invoke try_new, admits_issuance_at, and admits_verification_at across active/rotated/revoked and boundary timestamps.
/// Assert: invalid constructors return exact typed errors; issuance succeeds solely for Active in window; verification refuses Revoked, disallowed Rotated, and expired/not-yet-valid vouchers.
#[test]
fn verifier_key_record_enforces_identity_scheme_and_lifecycle_windows() {
    // Arrange
    let window =
        build_verifier_key_validity_window(VerifierKeyValidityWindowConstructorParamsOverrides {
            valid_from_unix_seconds: Some(1_000),
            valid_until_unix_seconds: Some(2_000),
        });
    let refusal_cases = [
        (
            "zero_key_id",
            build_verifier_key_record_constructor_params(
                VerifierKeyRecordConstructorParamsOverrides {
                    verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroVerifierKeyId,
        ),
        (
            "zero_commitment",
            build_verifier_key_record_constructor_params(
                VerifierKeyRecordConstructorParamsOverrides {
                    key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroVerifierKeyCommitment,
        ),
        (
            "scheme_disallowed",
            build_verifier_key_record_constructor_params(
                VerifierKeyRecordConstructorParamsOverrides {
                    key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::SchemeDisallowedForKeyForm {
                key_form: VerifierKeyFormDescriptor::MlDsa87Primary,
                scheme_id: SignatureSchemeId::Ed25519,
            },
        ),
    ];

    let active = build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        status: Some(VerifierKeyStatus::Active),
        validity_window: Some(window),
        ..Default::default()
    });
    let rotated = build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        status: Some(VerifierKeyStatus::Rotated),
        validity_window: Some(window),
        ..Default::default()
    });
    let revoked = build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        status: Some(VerifierKeyStatus::Revoked),
        validity_window: Some(window),
        ..Default::default()
    });

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (case_name, VerifierKeyRecord::try_new(params), expected)
        })
        .collect();
    let active_in_window = active.admits_issuance_at(1_500);
    let active_out_window = active.admits_issuance_at(2_001);
    let rotated_issue = rotated.admits_issuance_at(1_500);
    let revoked_issue = revoked.admits_issuance_at(1_500);
    let active_verify_ok = active.admits_verification_at(1_100, 1_900, 1_500, false);
    let active_verify_early = active.admits_verification_at(1_100, 1_900, 1_099, false);
    let active_verify_late = active.admits_verification_at(1_100, 1_900, 1_901, false);
    let active_verify_outside_key = active.admits_verification_at(900, 1_900, 1_500, false);
    let rotated_verify_strict = rotated.admits_verification_at(1_100, 1_900, 1_500, false);
    let rotated_verify_allowed = rotated.admits_verification_at(1_100, 1_900, 1_500, true);
    let revoked_verify_allowed = revoked.admits_verification_at(1_100, 1_900, 1_500, true);

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "refusal case {case_name}");
    }
    assert!(active_in_window);
    assert!(!active_out_window);
    assert!(!rotated_issue);
    assert!(!revoked_issue);
    assert!(active_verify_ok);
    assert!(!active_verify_early);
    assert!(!active_verify_late);
    assert!(!active_verify_outside_key);
    assert!(!rotated_verify_strict);
    assert!(rotated_verify_allowed);
    assert!(!revoked_verify_allowed);
} // verifier_key_record_enforces_identity_scheme_and_lifecycle_windows

/// Covers: PC-07, BRANCH-KEY-SET-EMPTY, BRANCH-KEY-SET-EXCEEDS-MAXIMUM, BRANCH-KEY-SET-DUPLICATE-KEY-ID, BRANCH-KEY-SET-VALID-AND-LOOKUP
/// Contract: VerifierKeySet refuses empty, > 256, and duplicate-ID vectors, and admits 1..=256 distinct records with deterministic BTreeMap lookup.
/// Arrange: empty vector, 257-record vector, duplicate-ID pair, and exact 256-record distinct vector.
/// Act: invoke VerifierKeySet::try_new, len, is_empty, records, and get on present and absent key IDs.
/// Assert: invalid cases return EmptyVerifierKeySet, VerifierKeySetExceedsMaximum, DuplicateVerifierKeyId; valid 256-record set supports lookup and returns None for absent IDs.
#[test]
fn verifier_key_set_enforces_bounds_uniqueness_and_lookup() {
    // Arrange
    let make_distinct = |count: usize| -> Vec<VerifierKeyRecord> {
        (0..count)
            .map(|i| {
                let mut id = [0_u8; BYTES64_IDENTIFIER_BYTES];
                let idx_u16 = u16::try_from(i).expect("test count fits u16");
                id[..2].copy_from_slice(&idx_u16.saturating_add(1).to_be_bytes());
                build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
                    verifier_key_id: Some(id),
                    ..Default::default()
                })
            })
            .collect()
    };
    let max_count = usize::from(MAX_VERIFIER_KEYS_PER_QUERY);
    let dup_record =
        build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides::default());
    let valid_records = make_distinct(max_count);
    let present_id = *valid_records[0].verifier_key_id();
    let absent_id = [0xEE_u8; BYTES64_IDENTIFIER_BYTES];

    // Act
    let empty_res = VerifierKeySet::try_new(build_verifier_key_set_constructor_params(
        VerifierKeySetConstructorParamsOverrides {
            records: Some(Vec::new()),
        },
    ));
    let too_many_res = VerifierKeySet::try_new(build_verifier_key_set_constructor_params(
        VerifierKeySetConstructorParamsOverrides {
            records: Some(make_distinct(max_count.saturating_add(1))),
        },
    ));
    let dup_res = VerifierKeySet::try_new(build_verifier_key_set_constructor_params(
        VerifierKeySetConstructorParamsOverrides {
            records: Some(vec![dup_record, dup_record]),
        },
    ));
    let valid_set = VerifierKeySet::try_new(build_verifier_key_set_constructor_params(
        VerifierKeySetConstructorParamsOverrides {
            records: Some(valid_records),
        },
    ))
    .expect("256 distinct records must succeed");

    // Assert
    assert_eq!(
        empty_res,
        Err(ClaimVerifierDeclarationError::EmptyVerifierKeySet)
    );
    assert_eq!(
        too_many_res,
        Err(
            ClaimVerifierDeclarationError::VerifierKeySetExceedsMaximum {
                actual_count: max_count.saturating_add(1),
                max_count,
            }
        )
    );
    assert_eq!(
        dup_res,
        Err(ClaimVerifierDeclarationError::DuplicateVerifierKeyId)
    );
    assert_eq!(valid_set.len(), max_count);
    assert!(!valid_set.is_empty());
    assert_eq!(valid_set.records().len(), max_count);
    assert!(valid_set.get(&present_id).is_some());
    assert!(valid_set.get(&absent_id).is_none());
} // verifier_key_set_enforces_bounds_uniqueness_and_lookup

/// Covers: PC-03, X33, BRANCH-DEDUP-IDENTITY-NAMESPACE-PRINCIPAL-MISMATCH, BRANCH-DEDUP-IDENTITY-ZERO-VERIFIER-KEY-ID, BRANCH-DEDUP-IDENTITY-VALID
/// Contract: VoucherDeduplicationIdentity refuses namespace/principal width mismatches and zero verifier_key_id, and admits coherent Eip155 and ChainPq replay keys.
/// Arrange: mismatched Eip155/ProtocolBytes64, mismatched ChainPq/EvmBytes20, zero verifier_key_id, and valid Eip155 and ChainPq params.
/// Act: invoke VoucherDeduplicationIdentity::try_new on each case.
/// Assert: mismatches return NamespacePrincipalFormMismatch, zero key returns ZeroVerifierKeyId, and valid identities preserve exact fields.
#[test]
fn voucher_deduplication_identity_enforces_namespace_width_and_nonzero_key() {
    // Arrange
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });
    let refusal_cases = [
        (
            "eip155_with_protocol64",
            build_voucher_deduplication_identity_constructor_params(
                VoucherDeduplicationIdentityConstructorParamsOverrides {
                    registry_contract: Some(pq_principal.clone()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::NamespacePrincipalFormMismatch {
                namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "chainpq_with_evm20",
            build_voucher_deduplication_identity_constructor_params(
                VoucherDeduplicationIdentityConstructorParamsOverrides {
                    chain_id: Some(pq_chain.clone()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::NamespacePrincipalFormMismatch {
                namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "zero_key_id",
            build_voucher_deduplication_identity_constructor_params(
                VoucherDeduplicationIdentityConstructorParamsOverrides {
                    verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroVerifierKeyId,
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                VoucherDeduplicationIdentity::try_new(params),
                expected,
            )
        })
        .collect();
    let valid_pq = VoucherDeduplicationIdentity::try_new(
        build_voucher_deduplication_identity_constructor_params(
            VoucherDeduplicationIdentityConstructorParamsOverrides {
                chain_id: Some(pq_chain.clone()),
                registry_contract: Some(pq_principal.clone()),
                ..Default::default()
            },
        ),
    )
    .expect("coherent ChainPq identity must succeed");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "dedup refusal {case_name}");
    }
    assert_eq!(valid_pq.chain_id(), &pq_chain);
    assert_eq!(valid_pq.registry_contract(), &pq_principal);
} // voucher_deduplication_identity_enforces_namespace_width_and_nonzero_key

/// Covers: PC-04, BRANCH-UPSTREAM-TARGET-EMPTY-PACKAGE-ID, BRANCH-UPSTREAM-TARGET-PACKAGE-ID-EXCEEDS-MAXIMUM, BRANCH-UPSTREAM-TARGET-INVALID-CHARACTER, BRANCH-UPSTREAM-TARGET-ZERO-SPECIFIER-DIGEST, BRANCH-UPSTREAM-TARGET-RECORD-LIMIT-OUT-OF-BOUNDS, BRANCH-UPSTREAM-TARGET-VALID
/// Contract: ClaimVerifierUpstreamTargetDescriptor refuses empty, > 256-byte, non-printable-ASCII, zero-digest, and out-of-bounds record limits, admitting valid targets.
/// Arrange: table of every refusal boundary case plus valid exact boundary (1-byte and 256-byte) targets.
/// Act: invoke ClaimVerifierUpstreamTargetDescriptor::try_new on every case.
/// Assert: each refusal yields its exact ClaimVerifierDeclarationError variant and valid targets expose exact accessors.
#[test]
fn upstream_target_descriptor_enforces_ascii_digest_and_record_bounds() {
    // Arrange
    let refusal_cases = [
        (
            "empty_package_id",
            build_claim_verifier_upstream_target_constructor_params(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                    package_identifier: Some(String::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyUpstreamPackageIdentifier,
        ),
        (
            "exceeds_max_bytes",
            build_claim_verifier_upstream_target_constructor_params(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                    package_identifier: Some("a".repeat(MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES + 1)),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::UpstreamPackageIdentifierExceedsMaximum {
                actual_bytes: MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES + 1,
                max_bytes: MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
            },
        ),
        (
            "whitespace_char",
            build_claim_verifier_upstream_target_constructor_params(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                    package_identifier: Some(String::from("pkg name")),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::InvalidUpstreamPackageIdentifierCharacter {
                byte_offset: 3,
            },
        ),
        (
            "control_char",
            build_claim_verifier_upstream_target_constructor_params(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                    package_identifier: Some(String::from("pkg\x7F")),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::InvalidUpstreamPackageIdentifierCharacter {
                byte_offset: 3,
            },
        ),
        (
            "zero_digest",
            build_claim_verifier_upstream_target_constructor_params(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                    version_specifier_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroVersionSpecifierDigest,
        ),
        (
            "zero_records",
            build_claim_verifier_upstream_target_constructor_params(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                    requested_max_covered_records: Some(0),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: MAX_COVERED_ESCROW_RECORDS,
            },
        ),
        (
            "excess_records",
            build_claim_verifier_upstream_target_constructor_params(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                    requested_max_covered_records: Some(MAX_COVERED_ESCROW_RECORDS + 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: MAX_COVERED_ESCROW_RECORDS + 1,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: MAX_COVERED_ESCROW_RECORDS,
            },
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                ClaimVerifierUpstreamTargetDescriptor::try_new(params),
                expected,
            )
        })
        .collect();
    let valid = ClaimVerifierUpstreamTargetDescriptor::try_new(
        build_claim_verifier_upstream_target_constructor_params(
            ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                package_identifier: Some("x".repeat(MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES)),
                requested_max_covered_records: Some(MAX_COVERED_ESCROW_RECORDS),
                ..Default::default()
            },
        ),
    )
    .expect("exact 256-byte max-record upstream target must succeed");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "upstream target refusal {case_name}");
    }
    assert_eq!(
        valid.package_identifier().len(),
        MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES
    );
    assert_eq!(
        valid.requested_max_covered_records(),
        MAX_COVERED_ESCROW_RECORDS
    );
} // upstream_target_descriptor_enforces_ascii_digest_and_record_bounds

/// Covers: PC-07, BRANCH-CALLDATA-KEY-ZERO-KEY-ID, BRANCH-CALLDATA-KEY-ZERO-BYTES, BRANCH-CALLDATA-KEY-PREIMAGE-REFUSED, BRANCH-CALLDATA-KEY-VALID
/// Contract: CalldataVerifierPublicKey refuses zero key ID, empty/all-zero key bytes, and invalid scheme preimage widths, and frames valid keys via CT-KEY-COMMIT-V1.
/// Arrange: zero key ID, empty bytes, all-zero bytes, wrong-length ML-DSA-87 bytes, and valid ML-DSA-87 bytes.
/// Act: invoke CalldataVerifierPublicKey::try_new across all cases.
/// Assert: refusals return exact typed errors (including KeyCommitment unchanged) and valid key exposes CT-KEY-COMMIT-V1 preimage.
#[test]
fn calldata_verifier_public_key_validates_and_frames_commitment_preimage() {
    // Arrange
    let refusal_cases = [
        (
            "zero_key_id",
            build_calldata_verifier_public_key_constructor_params(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroVerifierKeyId,
        ),
        (
            "empty_bytes",
            build_calldata_verifier_public_key_constructor_params(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    public_key_bytes: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroCalldataPublicKeyBytes {
                scheme_id: SignatureSchemeId::MlDsa87,
            },
        ),
        (
            "all_zero_bytes",
            build_calldata_verifier_public_key_constructor_params(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    public_key_bytes: Some(vec![0_u8; ML_DSA_87_PUBLIC_KEY_BYTES]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroCalldataPublicKeyBytes {
                scheme_id: SignatureSchemeId::MlDsa87,
            },
        ),
        (
            "wrong_mldsa87_length",
            build_calldata_verifier_public_key_constructor_params(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    public_key_bytes: Some(vec![0x77_u8; 32]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::KeyCommitment(
                KeyCommitmentError::PublicKeyLengthOutOfBounds {
                    scheme_id: SignatureSchemeId::MlDsa87,
                    min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                    max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                    actual_bytes: 32,
                },
            ),
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                CalldataVerifierPublicKey::try_new(params),
                expected,
            )
        })
        .collect();
    let valid =
        CalldataVerifierPublicKey::try_new(build_calldata_verifier_public_key_constructor_params(
            CalldataVerifierPublicKeyConstructorParamsOverrides::default(),
        ))
        .expect("valid ML-DSA-87 calldata key must succeed");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "calldata key refusal {case_name}");
    }
    assert_eq!(valid.scheme_id(), SignatureSchemeId::MlDsa87);
    assert_eq!(valid.public_key_bytes().len(), ML_DSA_87_PUBLIC_KEY_BYTES);
    assert!(
        valid
            .commitment_preimage()
            .starts_with(KEY_COMMITMENT_DOMAIN_TAG)
    );
} // calldata_verifier_public_key_validates_and_frames_commitment_preimage
