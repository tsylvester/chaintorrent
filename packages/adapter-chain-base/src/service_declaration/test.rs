//! Unit tests for closed-set identifiers, `BaseEndpointProbeError`, and `BaseEndpointProbeSnapshot` (`IC-05`, `LC-01`, `LC-03`, `FF-04`, `LI-01`, `R10`, `LC-11`, `LC08`, `S23`, `R-14`, `X33@v2`, `XA-04`, `XA-11@v2`).

use std::num::NonZeroU64;

use chain_port::error::{
    ServiceDeclarationRefusal, ValidInvalidContractBinding, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams,
};
use chain_port::ledger_views::{
    BaseSettlementReferenceOverrides, ChainIdentifier, build_base_settlement_reference,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};

use crate::settings::{
    BASE_MAINNET_CHAIN_ID, BaseEndpointRole, HttpsRpcEndpointUrlConstructorParamsOverrides,
    build_https_rpc_endpoint_url,
};

use super::{
    BaseCapabilityCheckKind, BaseEndpointProbeError, BaseEndpointProbeErrorConstructorParams,
    BaseEndpointProbeFailureKind, BaseEndpointProbeSnapshot,
    BaseEndpointProbeSnapshotConstructorParamsOverrides, BaseProbeDomain,
    BaseProbeDomainAdmissionError, ValidatedBaseEndpointProbeSnapshotParamsOverrides,
    build_base_endpoint_probe_snapshot_constructor_params,
    build_validated_base_endpoint_probe_snapshot_params,
};

/// Covers: IC-05, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: BaseProbeDomain, BaseEndpointProbeFailureKind, and BaseCapabilityCheckKind expose strictly ascending ALL/Ord order, distinct snake-case spellings, and nonzero 1..=N wire codes round-tripping via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>.
/// Arrange: ALL slices of BaseProbeDomain, BaseEndpointProbeFailureKind, and BaseCapabilityCheckKind.
/// Act: evaluate name(), wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across every variant.
/// Assert: every variant round-trips cleanly with strictly ascending derived Ord and 1..=N wire codes.
#[test]
fn closed_identifiers_round_trip_names_and_wire_codes_in_ascending_order() {
    // Arrange
    let domains = BaseProbeDomain::ALL;
    let failures = BaseEndpointProbeFailureKind::ALL;
    let checks = BaseCapabilityCheckKind::ALL;

    // Act
    let domain_results: Vec<_> = domains
        .iter()
        .map(|&v| {
            (
                BaseProbeDomain::try_from_name(v.name()),
                BaseProbeDomain::try_from(v.name()),
                BaseProbeDomain::try_from_wire_code(v.wire_code()),
                BaseProbeDomain::try_from(v.wire_code()),
            )
        })
        .collect();
    let failure_results: Vec<_> = failures
        .iter()
        .map(|&v| {
            (
                BaseEndpointProbeFailureKind::try_from_name(v.name()),
                BaseEndpointProbeFailureKind::try_from(v.name()),
                BaseEndpointProbeFailureKind::try_from_wire_code(v.wire_code()),
                BaseEndpointProbeFailureKind::try_from(v.wire_code()),
            )
        })
        .collect();
    let check_results: Vec<_> = checks
        .iter()
        .map(|&v| {
            (
                BaseCapabilityCheckKind::try_from_name(v.name()),
                BaseCapabilityCheckKind::try_from(v.name()),
                BaseCapabilityCheckKind::try_from_wire_code(v.wire_code()),
                BaseCapabilityCheckKind::try_from(v.wire_code()),
            )
        })
        .collect();

    // Assert
    assert_eq!(domains.len(), 3);
    assert_eq!(failures.len(), 5);
    assert_eq!(checks.len(), 9);
    assert!(domains.windows(2).all(|w| w[0] < w[1]));
    assert!(failures.windows(2).all(|w| w[0] < w[1]));
    assert!(checks.windows(2).all(|w| w[0] < w[1]));
    for (idx, (&v, (n1, n2, c1, c2))) in domains.iter().zip(domain_results).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
    for (idx, (&v, (n1, n2, c1, c2))) in failures.iter().zip(failure_results).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
    for (idx, (&v, (n1, n2, c1, c2))) in checks.iter().zip(check_results).enumerate() {
        assert_eq!(v.wire_code(), u8::try_from(idx + 1).expect("fits u8"));
        assert_eq!(n1, Ok(v));
        assert_eq!(n2, Ok(v));
        assert_eq!(c1, Ok(v));
        assert_eq!(c2, Ok(v));
    }
} // closed_identifiers_round_trip_names_and_wire_codes_in_ascending_order

/// Covers: IC-05, XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unknown, empty, uppercase, or padded spellings and reserved 0_u8 or out-of-range wire codes fail closed with typed BaseProbeDomainAdmissionError.
/// Arrange: invalid spellings ("", "DOMAIN", " unknown ") and invalid wire codes (0_u8 and N+1) for each closed identifier.
/// Act: invoke try_from_name and try_from_wire_code across all three closed identifiers.
/// Assert: each refusal carries the exact owning BaseProbeDomain and offending wire_code without leaking untrusted text.
#[test]
fn closed_identifiers_refuse_unknown_names_and_reserved_or_out_of_range_wire_codes() {
    // Arrange
    let bad_names = ["", "DOMAIN", " unreachable ", "unknown_variant"];

    // Act
    let domain_name_errs: Vec<_> = bad_names
        .iter()
        .map(|s| BaseProbeDomain::try_from_name(s))
        .collect();
    let failure_name_err = BaseEndpointProbeFailureKind::try_from_name("UNREACHABLE");
    let check_name_err = BaseCapabilityCheckKind::try_from_name("pricing");
    let domain_zero = BaseProbeDomain::try_from_wire_code(0_u8);
    let domain_oob = BaseProbeDomain::try_from_wire_code(4_u8);
    let failure_zero = BaseEndpointProbeFailureKind::try_from_wire_code(0_u8);
    let failure_oob = BaseEndpointProbeFailureKind::try_from_wire_code(6_u8);
    let check_zero = BaseCapabilityCheckKind::try_from_wire_code(0_u8);
    let check_oob = BaseCapabilityCheckKind::try_from_wire_code(10_u8);

    // Assert
    for err in domain_name_errs {
        assert_eq!(
            err,
            Err(BaseProbeDomainAdmissionError::UnknownName {
                domain: BaseProbeDomain::Domain,
            })
        );
    }
    assert_eq!(
        failure_name_err,
        Err(BaseProbeDomainAdmissionError::UnknownName {
            domain: BaseProbeDomain::ProbeFailure,
        })
    );
    assert_eq!(
        check_name_err,
        Err(BaseProbeDomainAdmissionError::UnknownName {
            domain: BaseProbeDomain::CapabilityCheck,
        })
    );
    assert_eq!(
        domain_zero,
        Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
            domain: BaseProbeDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_oob,
        Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
            domain: BaseProbeDomain::Domain,
            wire_code: 4_u8,
        })
    );
    assert_eq!(
        failure_zero,
        Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
            domain: BaseProbeDomain::ProbeFailure,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        failure_oob,
        Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
            domain: BaseProbeDomain::ProbeFailure,
            wire_code: 6_u8,
        })
    );
    assert_eq!(
        check_zero,
        Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
            domain: BaseProbeDomain::CapabilityCheck,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        check_oob,
        Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
            domain: BaseProbeDomain::CapabilityCheck,
            wire_code: 10_u8,
        })
    );
} // closed_identifiers_refuse_unknown_names_and_reserved_or_out_of_range_wire_codes

/// Covers: IC-05, XA-04, BRANCH-PROBE-ERROR-CONSTRUCT
/// Contract: BaseEndpointProbeError::try_new admits None or 100..=599 HTTP status codes, refuses 0/99/600 with InvalidHttpStatusCode, and from_kind sets http_status_code to None.
/// Arrange: valid constructor params (None, Some(100), Some(503), Some(599)) and invalid status codes (0, 99, 600).
/// Act: construct BaseEndpointProbeError via try_new and from_kind and format Display.
/// Assert: valid codes succeed with exact accessors and secret-free Display; invalid codes return InvalidHttpStatusCode { status_code }.
#[test]
fn probe_error_try_new_and_from_kind_validate_http_status_codes_and_display_secret_free() {
    // Arrange
    let from_kind_err =
        BaseEndpointProbeError::from_kind(BaseEndpointProbeFailureKind::TlsRejected);
    let valid_min = BaseEndpointProbeErrorConstructorParams {
        failure_kind: BaseEndpointProbeFailureKind::Unreachable,
        http_status_code: Some(100_u16),
    };
    let valid_max = BaseEndpointProbeErrorConstructorParams {
        failure_kind: BaseEndpointProbeFailureKind::MalformedPayload,
        http_status_code: Some(599_u16),
    };
    let valid_none = BaseEndpointProbeErrorConstructorParams {
        failure_kind: BaseEndpointProbeFailureKind::DeadlineElapsed,
        http_status_code: None,
    };

    // Act
    let ok_min = BaseEndpointProbeError::try_new(valid_min);
    let ok_max = BaseEndpointProbeError::try_new(valid_max);
    let ok_none = BaseEndpointProbeError::try_new(valid_none);
    let err_zero = BaseEndpointProbeError::try_new(BaseEndpointProbeErrorConstructorParams {
        failure_kind: BaseEndpointProbeFailureKind::Unreachable,
        http_status_code: Some(0_u16),
    });
    let err_low = BaseEndpointProbeError::try_new(BaseEndpointProbeErrorConstructorParams {
        failure_kind: BaseEndpointProbeFailureKind::Unreachable,
        http_status_code: Some(99_u16),
    });
    let err_high = BaseEndpointProbeError::try_new(BaseEndpointProbeErrorConstructorParams {
        failure_kind: BaseEndpointProbeFailureKind::Unreachable,
        http_status_code: Some(600_u16),
    });

    // Assert
    assert_eq!(
        from_kind_err.failure_kind(),
        BaseEndpointProbeFailureKind::TlsRejected
    );
    assert_eq!(from_kind_err.http_status_code(), None);
    assert!(from_kind_err.to_string().contains("tls_rejected"));

    let min_val = ok_min.expect("HTTP 100 must admit");
    assert_eq!(min_val.http_status_code(), Some(100_u16));
    assert!(min_val.to_string().contains("100"));

    let max_val = ok_max.expect("HTTP 599 must admit");
    assert_eq!(max_val.http_status_code(), Some(599_u16));

    let none_val = ok_none.expect("None status code must admit");
    assert_eq!(none_val.http_status_code(), None);
    assert_eq!(
        none_val.failure_kind(),
        BaseEndpointProbeFailureKind::DeadlineElapsed
    );

    assert_eq!(
        err_zero,
        Err(BaseProbeDomainAdmissionError::InvalidHttpStatusCode { status_code: 0_u16 })
    );
    assert_eq!(
        err_low,
        Err(BaseProbeDomainAdmissionError::InvalidHttpStatusCode {
            status_code: 99_u16
        })
    );
    assert_eq!(
        err_high,
        Err(BaseProbeDomainAdmissionError::InvalidHttpStatusCode {
            status_code: 600_u16
        })
    );
} // probe_error_try_new_and_from_kind_validate_http_status_codes_and_display_secret_free

/// Covers: R-14, IC-05, BRANCH-SNAPSHOT-TRY-NEW-INVALID-ENDPOINT-OR-CONTRACTS
/// Contract: BaseEndpointProbeSnapshot::try_new refuses ArchiveHistory endpoints, zero observed_chain_id, identical Registry/AdapterRegistry contracts, and non-20-byte principals.
/// Arrange: four invalid BaseEndpointProbeSnapshotConstructorParams fixtures violating endpoint role, chain ID, contract distinctness, and contract principal width.
/// Act: invoke BaseEndpointProbeSnapshot::try_new on each fixture.
/// Assert: returns exact ServiceDeclarationRefusal variants (CapabilityPolicyViolation, ChainIdMismatch, ContractBindingInvalid).
#[test]
fn snapshot_try_new_refuses_non_quorum_role_zero_chain_id_and_invalid_contracts() {
    // Arrange
    let archive_endpoint =
        build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
            role: Some(BaseEndpointRole::ArchiveHistory),
            url: Some("https://base-archive-1.example.invalid".to_owned()),
        });
    let bad_role_params = build_base_endpoint_probe_snapshot_constructor_params(
        BaseEndpointProbeSnapshotConstructorParamsOverrides {
            endpoint: Some(archive_endpoint),
            ..BaseEndpointProbeSnapshotConstructorParamsOverrides::default()
        },
    );
    let zero_chain_params = build_base_endpoint_probe_snapshot_constructor_params(
        BaseEndpointProbeSnapshotConstructorParamsOverrides {
            observed_chain_id: Some(0),
            ..BaseEndpointProbeSnapshotConstructorParamsOverrides::default()
        },
    );
    let base_valid = build_base_endpoint_probe_snapshot_constructor_params(
        BaseEndpointProbeSnapshotConstructorParamsOverrides::default(),
    );
    let duplicate_contract = base_valid.registry_contract.clone();
    let dup_contract_params = build_base_endpoint_probe_snapshot_constructor_params(
        BaseEndpointProbeSnapshotConstructorParamsOverrides {
            registry_contract: Some(duplicate_contract.clone()),
            adapter_registry_contract: Some(duplicate_contract.clone()),
            ..BaseEndpointProbeSnapshotConstructorParamsOverrides::default()
        },
    );
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let wrong_width_params = build_base_endpoint_probe_snapshot_constructor_params(
        BaseEndpointProbeSnapshotConstructorParamsOverrides {
            registry_contract: Some(pq_principal),
            ..BaseEndpointProbeSnapshotConstructorParamsOverrides::default()
        },
    );

    // Act
    let role_res = BaseEndpointProbeSnapshot::try_new(bad_role_params);
    let chain_res = BaseEndpointProbeSnapshot::try_new(zero_chain_params);
    let dup_res = BaseEndpointProbeSnapshot::try_new(dup_contract_params);
    let width_res = BaseEndpointProbeSnapshot::try_new(wrong_width_params);

    // Assert
    assert_eq!(
        role_res,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                    release_form: None,
                    hash_card_form: None,
                    declaration_error: None,
                },
                member_source: None,
            }
        ))
    );
    assert_eq!(
        chain_res,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: ChainIdentifier::Base,
                    observed_chain_id: Some(0),
                },
                member_source: None,
            }
        ))
    );
    assert_eq!(
        dup_res,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ContractBindingInvalid(
                    ValidInvalidContractBinding::RejectedPrincipal {
                        contract_principal: duplicate_contract,
                    },
                ),
                member_source: None,
            }
        ))
    );
    assert_eq!(
        width_res,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ContractBindingInvalid(
                    ValidInvalidContractBinding::UnconfiguredSlot {
                        chain_identifier: ChainIdentifier::Base,
                    },
                ),
                member_source: None,
            }
        ))
    );
} // snapshot_try_new_refuses_non_quorum_role_zero_chain_id_and_invalid_contracts

/// Covers: R-14, LC-01, LC-03, FF-04, LI-01, R10, LC-11, LC08, S23, X33@v2, XA-11@v2, BRANCH-SNAPSHOT-TRY-NEW-VALID, BRANCH-SNAPSHOT-FROM-VALIDATED-AND-CONSENSUS-KEY
/// Contract: BaseEndpointProbeSnapshot::try_new and from_validated construct identical snapshots for matching inputs, and capability_consensus_key excludes endpoint and observed_head_reference so healthy nodes at adjacent block heights agree.
/// Arrange: two snapshots at different quorum RPC URLs and adjacent block heights (100 vs 101) with identical capabilities.
/// Act: construct one via try_new and one via from_validated and project capability_consensus_key on both.
/// Assert: getters match declared fields, and both snapshots yield identical BaseCapabilityConsensusKey despite distinct endpoints and head heights.
#[test]
fn snapshot_try_new_from_validated_and_consensus_key_exclude_endpoint_and_head_reference() {
    // Arrange
    let head_100 = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(100),
        ..BaseSettlementReferenceOverrides::default()
    });
    let head_101 = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(101),
        ..BaseSettlementReferenceOverrides::default()
    });
    let url_2 = build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
        role: Some(BaseEndpointRole::QuorumRpc),
        url: Some("https://base-rpc-2.example.invalid".to_owned()),
    });
    let try_new_params = build_base_endpoint_probe_snapshot_constructor_params(
        BaseEndpointProbeSnapshotConstructorParamsOverrides {
            observed_head_reference: Some(head_100),
            ..BaseEndpointProbeSnapshotConstructorParamsOverrides::default()
        },
    );
    let validated_params = build_validated_base_endpoint_probe_snapshot_params(
        ValidatedBaseEndpointProbeSnapshotParamsOverrides {
            endpoint: Some(url_2),
            observed_chain_id: Some(
                NonZeroU64::new(BASE_MAINNET_CHAIN_ID).expect("mainnet chain id non-zero"),
            ),
            observed_head_reference: Some(head_101),
            ..ValidatedBaseEndpointProbeSnapshotParamsOverrides::default()
        },
    );

    // Act
    let snap_a = BaseEndpointProbeSnapshot::try_new(try_new_params)
        .expect("valid Stage-1 Base snapshot params must admit");
    let snap_b = BaseEndpointProbeSnapshot::from_validated(validated_params);
    let key_a = snap_a.capability_consensus_key();
    let key_b = snap_b.capability_consensus_key();

    // Assert
    assert_eq!(snap_a.observed_chain_id(), BASE_MAINNET_CHAIN_ID);
    assert_eq!(snap_a.observed_head_reference(), &head_100);
    assert_eq!(snap_b.observed_head_reference(), &head_101);
    assert_ne!(snap_a.endpoint(), snap_b.endpoint());
    assert_eq!(key_a, key_b);
    assert!(snap_a.confidential_paid_catalogs_disabled());
    assert!(snap_a.requires_mandatory_content_terms());
    assert!(snap_a.requires_day_one_pq_key_commitment());
    assert!(snap_a.requires_mldsa87_rotation_self_signature());
    assert!(snap_a.rip7212_p256_attestation_verifier_enabled());
    assert!(snap_a.direct_entitlement_transfer_and_approval_disabled());
    assert!(snap_a.reentrancy_and_envelope_recording_enforced());
    assert!(snap_a.dynamic_unbounded_supply_enabled());
    assert!(snap_a.state_locked_deployment_id_allocation_enabled());
} // snapshot_try_new_from_validated_and_consensus_key_exclude_endpoint_and_head_reference
