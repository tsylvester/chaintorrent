//! Unit tests for closed-set identifiers, [`BaseHttpStatusCode`], [`BaseChainError`] construction/accessors, and disposition mapping in [`super`].

use std::collections::BTreeSet;
use std::mem::size_of;

use chain_port::declaration::{ChainInputSlot, ChainOperation};
use chain_port::error::{
    ChainCauseInput, ChainDisposition, ChainErrorOverrides, ChainReceiptSlot,
    build_sample_chain_member_error,
};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockDisposition, ClockErrorConstructorParamsOverrides};
use envelope_port::error::{EnvelopeDisposition, EnvelopeErrorConstructorParamsOverrides};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingPostCustodyDisposition,
    HashingRecoverableDisposition, build_hashing_synthetic_member_error,
};
use proof_port::error::{
    DeliveryProofErrorOverrides, DeliveryProofFailureEnvelope, DeliveryProofUnconsumedInputs,
    build_delivery_proof_sample_member_error,
};
use signature_port::error::{SignatureDisposition, SignatureErrorConstructorParamsOverrides};

use crate::service_declaration::BaseCapabilityCheckKind;
use crate::settings::BaseEndpointRole;

use super::{
    BaseAbiDecodeReason, BaseArchiveRecoveryReason, BaseChainError,
    BaseChainErrorConstructorParamsOverrides, BaseChainErrorDetail, BaseChainErrorKind,
    BaseErrorDomain, BaseErrorDomainAdmissionError, BaseHttpStatusCode,
    BaseHttpStatusCodeOverrides, BaseRpcTransportReason, BaseSingleUseRecoveryDisallowedError,
    BaseTlsRefusalReason, build_base_chain_error, build_base_clock_chain_error,
    build_base_delivery_proof_chain_error, build_base_envelope_chain_error,
    build_base_hashing_chain_error, build_base_http_status_code, build_base_inner_chain_error,
    build_base_signature_chain_error,
};

fn assert_strictly_ascending_closed_set<T>(all: &[T], wire_code_of: fn(T) -> u8)
where
    T: Copy + Ord + std::fmt::Debug,
{
    let set: BTreeSet<T> = all.iter().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_of(pair[0]) < wire_code_of(pair[1]));
    }
    for (idx, item) in all.iter().copied().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).ok();
        assert_eq!(Some(wire_code_of(item)), expected_code);
    }
}

/// Covers: XA-04, XA-10@v3, XA-11@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every owned closed-set enum's ALL slice is strictly ascending under derived Ord and wire_code, and BTreeSet iteration reproduces ALL.
/// Arrange: ALL slices of BaseErrorDomain, BaseChainErrorKind, BaseTlsRefusalReason, BaseRpcTransportReason, BaseAbiDecodeReason, and BaseArchiveRecoveryReason.
/// Act: collect each ALL slice into a BTreeSet and compare adjacent Ord and wire_code values.
/// Assert: every BTreeSet reproduces ALL verbatim and every adjacent pair is strictly ascending with wire codes 1..=N.
#[test]
fn closed_set_all_slices_are_strictly_ascending_under_ord_and_wire_code() {
    // Arrange
    let domains = BaseErrorDomain::ALL;
    let kinds = BaseChainErrorKind::ALL;
    let tls_reasons = BaseTlsRefusalReason::ALL;
    let rpc_reasons = BaseRpcTransportReason::ALL;
    let abi_reasons = BaseAbiDecodeReason::ALL;
    let archive_reasons = BaseArchiveRecoveryReason::ALL;

    // Act & Assert
    assert_strictly_ascending_closed_set(&domains, BaseErrorDomain::wire_code);
    assert_strictly_ascending_closed_set(&kinds, BaseChainErrorKind::wire_code);
    assert_strictly_ascending_closed_set(&tls_reasons, BaseTlsRefusalReason::wire_code);
    assert_strictly_ascending_closed_set(&rpc_reasons, BaseRpcTransportReason::wire_code);
    assert_strictly_ascending_closed_set(&abi_reasons, BaseAbiDecodeReason::wire_code);
    assert_strictly_ascending_closed_set(&archive_reasons, BaseArchiveRecoveryReason::wire_code);
} // closed_set_all_slices_are_strictly_ascending_under_ord_and_wire_code

fn assert_identifier_round_trip<T>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    wire_code_of: fn(T) -> u8,
    try_from_name: fn(&str) -> Result<T, BaseErrorDomainAdmissionError>,
    try_from_wire_code: fn(u8) -> Result<T, BaseErrorDomainAdmissionError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = BaseErrorDomainAdmissionError>
        + TryFrom<u8, Error = BaseErrorDomainAdmissionError>,
{
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for &item in all {
        let name = name_of(item);
        let code = wire_code_of(item);
        assert!(!name.is_empty());
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        assert!(seen_names.insert(name));
        assert_ne!(code, 0_u8);
        assert!(seen_codes.insert(code));
        assert_eq!(try_from_name(name), Ok(item));
        assert_eq!(T::try_from(name), Ok(item));
        assert_eq!(try_from_wire_code(code), Ok(item));
        assert_eq!(T::try_from(code), Ok(item));
    }
}

fn assert_refuses_invalid_admissions<T>(
    domain: BaseErrorDomain,
    max_code: u8,
    bad_names: &[&str],
    try_from_name: fn(&str) -> Result<T, BaseErrorDomainAdmissionError>,
    try_from_wire_code: fn(u8) -> Result<T, BaseErrorDomainAdmissionError>,
) where
    T: Eq + std::fmt::Debug,
{
    for &bad in bad_names {
        assert_eq!(
            try_from_name(bad),
            Err(BaseErrorDomainAdmissionError::UnknownName { domain })
        );
    }
    for wire_code in [0_u8, max_code.saturating_add(1), u8::MAX] {
        assert_eq!(
            try_from_wire_code(wire_code),
            Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode { domain, wire_code })
        );
    }
}

/// Covers: XA-04, XA-10@v3, XA-11@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every variant across all six closed-set enums maps to a distinct lowercase snake-case spelling and nonzero wire code and round-trips try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>.
/// Arrange: ALL slices of all six closed-set enums.
/// Act: project name() and wire_code() and round-trip through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every spelling is unique non-empty snake-case, every wire_code is nonzero and unique, and all four admission entry points return Ok(variant).
#[test]
fn closed_set_identifiers_round_trip_spellings_and_wire_codes() {
    // Arrange
    let domains = BaseErrorDomain::ALL;
    let kinds = BaseChainErrorKind::ALL;
    let tls_reasons = BaseTlsRefusalReason::ALL;
    let rpc_reasons = BaseRpcTransportReason::ALL;
    let abi_reasons = BaseAbiDecodeReason::ALL;
    let archive_reasons = BaseArchiveRecoveryReason::ALL;

    // Act & Assert
    assert_identifier_round_trip(
        &domains,
        BaseErrorDomain::name,
        BaseErrorDomain::wire_code,
        BaseErrorDomain::try_from_name,
        BaseErrorDomain::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &kinds,
        BaseChainErrorKind::name,
        BaseChainErrorKind::wire_code,
        BaseChainErrorKind::try_from_name,
        BaseChainErrorKind::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &tls_reasons,
        BaseTlsRefusalReason::name,
        BaseTlsRefusalReason::wire_code,
        BaseTlsRefusalReason::try_from_name,
        BaseTlsRefusalReason::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &rpc_reasons,
        BaseRpcTransportReason::name,
        BaseRpcTransportReason::wire_code,
        BaseRpcTransportReason::try_from_name,
        BaseRpcTransportReason::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &abi_reasons,
        BaseAbiDecodeReason::name,
        BaseAbiDecodeReason::wire_code,
        BaseAbiDecodeReason::try_from_name,
        BaseAbiDecodeReason::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &archive_reasons,
        BaseArchiveRecoveryReason::name,
        BaseArchiveRecoveryReason::wire_code,
        BaseArchiveRecoveryReason::try_from_name,
        BaseArchiveRecoveryReason::try_from_wire_code,
    );
} // closed_set_identifiers_round_trip_spellings_and_wire_codes

/// Covers: XA-04, XA-10@v3, XA-11@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unknown, empty, uppercase, or padded spellings and reserved 0_u8 or out-of-range wire codes fail closed with typed BaseErrorDomainAdmissionError.
/// Arrange: invalid spellings ("", "DOMAIN", " domain ", "unknown_spelling") and invalid wire codes (0_u8, N+1, 255_u8) across all six domains.
/// Act: invoke try_from_name and try_from_wire_code on each closed-set enum.
/// Assert: each returns the exact UnknownName { domain } or UnrecognizedWireCode { domain, wire_code } error.
#[test]
fn closed_set_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = ["", "DOMAIN", " domain ", "unknown_spelling"];

    // Act & Assert
    assert_refuses_invalid_admissions(
        BaseErrorDomain::Domain,
        6_u8,
        &bad_names,
        BaseErrorDomain::try_from_name,
        BaseErrorDomain::try_from_wire_code,
    );
    assert_refuses_invalid_admissions(
        BaseErrorDomain::FailureKind,
        12_u8,
        &bad_names,
        BaseChainErrorKind::try_from_name,
        BaseChainErrorKind::try_from_wire_code,
    );
    assert_refuses_invalid_admissions(
        BaseErrorDomain::TlsRefusalReason,
        5_u8,
        &bad_names,
        BaseTlsRefusalReason::try_from_name,
        BaseTlsRefusalReason::try_from_wire_code,
    );
    assert_refuses_invalid_admissions(
        BaseErrorDomain::RpcTransportReason,
        6_u8,
        &bad_names,
        BaseRpcTransportReason::try_from_name,
        BaseRpcTransportReason::try_from_wire_code,
    );
    assert_refuses_invalid_admissions(
        BaseErrorDomain::AbiDecodeReason,
        4_u8,
        &bad_names,
        BaseAbiDecodeReason::try_from_name,
        BaseAbiDecodeReason::try_from_wire_code,
    );
    assert_refuses_invalid_admissions(
        BaseErrorDomain::ArchiveRecoveryReason,
        4_u8,
        &bad_names,
        BaseArchiveRecoveryReason::try_from_name,
        BaseArchiveRecoveryReason::try_from_wire_code,
    );
} // closed_set_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-10@v3, BRANCH-HTTP-STATUS-CODE-OUT-OF-RANGE, BRANCH-HTTP-STATUS-CODE-VALID
/// Contract: BaseHttpStatusCode::try_new admits 100..=599 and refuses codes below 100 or above 599 with InvalidHttpStatusCode.
/// Arrange: boundary codes 0, 99, 100, 503, 599, 600, and u16::MAX.
/// Act: invoke BaseHttpStatusCode::try_new on each code and read as_u16() on admitted witnesses.
/// Assert: 100, 503, and 599 succeed with matching as_u16(); 0, 99, 600, and u16::MAX fail closed with exact InvalidHttpStatusCode.
#[test]
fn http_status_code_witness_enforces_inclusive_100_to_599_bounds() {
    // Arrange
    let rejected_codes = [0_u16, 99_u16, 600_u16, u16::MAX];
    let admitted_codes = [100_u16, 503_u16, 599_u16];

    // Act & Assert
    for code in rejected_codes {
        assert_eq!(
            BaseHttpStatusCode::try_new(code),
            Err(BaseErrorDomainAdmissionError::InvalidHttpStatusCode { status_code: code })
        );
    }
    for code in admitted_codes {
        let witness = BaseHttpStatusCode::try_new(code);
        assert_eq!(witness.map(BaseHttpStatusCode::as_u16), Ok(code));
    }
    assert_eq!(
        build_base_http_status_code(BaseHttpStatusCodeOverrides {
            status_code: Some(429_u16),
        })
        .as_u16(),
        429_u16
    );
} // http_status_code_witness_enforces_inclusive_100_to_599_bounds

/// Covers: XA-04, XA-10@v3, BRANCH-ERROR-NEW-AND-ACCESSORS
/// Contract: BaseChainError::new boxes (operation, detail) into a pointer-sized Send + Sync + 'static error exposing exact operation, kind, detail, and consuming into_detail.
/// Arrange: a built RpcTransport BaseChainError on ReadDeploymentAndLocators with HTTP 429 and JSON-RPC code -32005.
/// Act: verify size_of::<BaseChainError>() == size_of::<usize>(), Send + Sync + 'static, operation(), kind(), detail(), and into_detail().
/// Assert: BaseChainError is pointer-sized, Send + Sync + 'static, and all accessors plus into_detail return the exact operation, kind, and detail.
#[test]
fn base_chain_error_is_pointer_sized_thread_safe_and_exposes_accessors() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<BaseChainError>();
    assert_send_sync_static::<BaseErrorDomainAdmissionError>();
    assert_send_sync_static::<BaseSingleUseRecoveryDisallowedError>();
    let expected_status = build_base_http_status_code(BaseHttpStatusCodeOverrides {
        status_code: Some(429_u16),
    });
    let error = build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
        operation: Some(ChainOperation::ReadDeploymentAndLocators),
        detail: Some(BaseChainErrorDetail::RpcTransport {
            endpoint_role: BaseEndpointRole::ArchiveHistory,
            reason: BaseRpcTransportReason::HttpStatusRejected,
            attempts_made: 2_u8,
            http_status_code: Some(expected_status),
            json_rpc_code: Some(-32005_i64),
        }),
    });

    // Act
    let pointer_sized = size_of::<BaseChainError>() == size_of::<usize>();
    let operation = error.operation();
    let kind = error.kind();
    let detail_kind = error.detail().kind();
    let owned_detail = error.into_detail();

    // Assert
    assert!(pointer_sized);
    assert_eq!(operation, ChainOperation::ReadDeploymentAndLocators);
    assert_eq!(kind, BaseChainErrorKind::RpcTransportFailed);
    assert_eq!(detail_kind, BaseChainErrorKind::RpcTransportFailed);
    assert_eq!(
        owned_detail,
        BaseChainErrorDetail::RpcTransport {
            endpoint_role: BaseEndpointRole::ArchiveHistory,
            reason: BaseRpcTransportReason::HttpStatusRejected,
            attempts_made: 2_u8,
            http_status_code: Some(expected_status),
            json_rpc_code: Some(-32005_i64),
        }
    );
} // base_chain_error_is_pointer_sized_thread_safe_and_exposes_accessors

/// Covers: XA-04, XA-10@v3, XA-11@v2, BRANCH-DISPOSITION-LOCAL-ADAPTER-VARIANTS
/// Contract: recommended_chain_disposition maps TlsHandshake and RpcTransport to PreEffectFailure and AbiDecode, ArchiveRecovery, AccessScopeOrReceipt, and CapabilityDrift to ValueRefusal.
/// Arrange: six built BaseChainError instances covering every local adapter BaseChainErrorDetail variant.
/// Act: evaluate kind() and recommended_chain_disposition() on each error.
/// Assert: TlsHandshake and RpcTransport map to PreEffectFailure; AbiDecode, ArchiveRecovery, AccessScopeOrReceipt, and CapabilityDrift map to ValueRefusal.
#[test]
fn recommended_disposition_maps_all_six_local_adapter_variants() {
    // Arrange
    let cases = [
        (
            build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
                detail: Some(BaseChainErrorDetail::TlsHandshake {
                    endpoint_role: BaseEndpointRole::QuorumRpc,
                    reason: BaseTlsRefusalReason::ZeroRttEarlyDataOffered,
                }),
                ..BaseChainErrorConstructorParamsOverrides::default()
            }),
            BaseChainErrorKind::TlsHandshakeRefused,
            ChainDisposition::PreEffectFailure,
        ),
        (
            build_base_chain_error(BaseChainErrorConstructorParamsOverrides::default()),
            BaseChainErrorKind::RpcTransportFailed,
            ChainDisposition::PreEffectFailure,
        ),
        (
            build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
                detail: Some(BaseChainErrorDetail::AbiDecode {
                    reason: BaseAbiDecodeReason::MalformedAbiPayload,
                    payload_byte_length: 64,
                }),
                ..BaseChainErrorConstructorParamsOverrides::default()
            }),
            BaseChainErrorKind::AbiDecodeRefused,
            ChainDisposition::ValueRefusal,
        ),
        (
            build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
                detail: Some(BaseChainErrorDetail::ArchiveRecovery {
                    reason: BaseArchiveRecoveryReason::EnvelopeEventMissing,
                }),
                ..BaseChainErrorConstructorParamsOverrides::default()
            }),
            BaseChainErrorKind::ArchiveRecoveryRefused,
            ChainDisposition::ValueRefusal,
        ),
        (
            build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
                detail: Some(BaseChainErrorDetail::AccessScopeOrReceipt {
                    slot: Some(ChainReceiptSlot::Input(
                        ChainInputSlot::SingleAttemptContext,
                    )),
                }),
                ..BaseChainErrorConstructorParamsOverrides::default()
            }),
            BaseChainErrorKind::AccessScopeOrReceiptRefused,
            ChainDisposition::ValueRefusal,
        ),
        (
            build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
                detail: Some(BaseChainErrorDetail::CapabilityDrift {
                    check: BaseCapabilityCheckKind::PqKeyAnchor,
                }),
                ..BaseChainErrorConstructorParamsOverrides::default()
            }),
            BaseChainErrorKind::RuntimeCapabilityDrift,
            ChainDisposition::ValueRefusal,
        ),
    ];

    // Act & Assert
    for (error, expected_kind, expected_disposition) in cases {
        assert_eq!(error.kind(), expected_kind);
        assert_eq!(error.recommended_chain_disposition(), expected_disposition);
    }
} // recommended_disposition_maps_all_six_local_adapter_variants

/// Covers: XA-04, BRANCH-DISPOSITION-INNER-PORT-VARIANTS
/// Contract: recommended_chain_disposition maps every inner family-port error's disposition 1-to-1 onto ChainDisposition across all six inner ports and all four dispositions.
/// Arrange: built BaseChainError instances for Clock, Hashing, Signature, Envelope, DeliveryProof, and Chain across ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: evaluate kind() and recommended_chain_disposition() on every instance.
/// Assert: every instance reports its exact Inner* kind and exact 1-to-1 matching ChainDisposition.
#[test]
fn recommended_disposition_maps_all_six_inner_ports_one_to_one() {
    // Arrange
    use ChainDisposition as Ch;
    let op = ChainOperation::EvaluateAuthorization;
    let clock_cases = [
        (ClockDisposition::ValueRefusal, Ch::ValueRefusal),
        (ClockDisposition::PreEffectFailure, Ch::PreEffectFailure),
        (
            ClockDisposition::SettledPostEffectFailure,
            Ch::SettledPostEffectFailure,
        ),
        (
            ClockDisposition::AmbiguousInFlightFailure,
            Ch::AmbiguousInFlightFailure,
        ),
    ];
    let hashing_origins = [
        (
            HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(Default::default())),
                unconsumed_single_use_inputs: Vec::new(),
            },
            Ch::ValueRefusal,
        ),
        (
            HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(Default::default())),
                unconsumed_single_use_inputs: Vec::new(),
            },
            Ch::PreEffectFailure,
        ),
        (
            HashingErrorOrigin::PostCustodyMember {
                disposition: HashingPostCustodyDisposition::SettledPostEffect,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            },
            Ch::SettledPostEffectFailure,
        ),
        (
            HashingErrorOrigin::PostCustodyMember {
                disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            },
            Ch::AmbiguousInFlightFailure,
        ),
    ];
    let sig_cases = [
        (SignatureDisposition::ValueRefusal, Ch::ValueRefusal),
        (SignatureDisposition::PreEffectFailure, Ch::PreEffectFailure),
        (
            SignatureDisposition::SettledPostEffectFailure,
            Ch::SettledPostEffectFailure,
        ),
        (
            SignatureDisposition::AmbiguousInFlightFailure,
            Ch::AmbiguousInFlightFailure,
        ),
    ];
    let env_cases = [
        (EnvelopeDisposition::ValueRefusal, Ch::ValueRefusal),
        (EnvelopeDisposition::PreEffectFailure, Ch::PreEffectFailure),
        (
            EnvelopeDisposition::SettledPostEffectFailure,
            Ch::SettledPostEffectFailure,
        ),
        (
            EnvelopeDisposition::AmbiguousInFlightFailure,
            Ch::AmbiguousInFlightFailure,
        ),
    ];
    let proof_envelopes = [
        (
            DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                source: Box::new(build_delivery_proof_sample_member_error(Default::default())),
                unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
            },
            ChainDisposition::ValueRefusal,
        ),
        (
            DeliveryProofFailureEnvelope::PreEffectWithMember {
                source: Box::new(build_delivery_proof_sample_member_error(Default::default())),
                unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
            },
            ChainDisposition::PreEffectFailure,
        ),
        (
            DeliveryProofFailureEnvelope::SettledPostEffectWithMember {
                source: Box::new(build_delivery_proof_sample_member_error(Default::default())),
            },
            ChainDisposition::SettledPostEffectFailure,
        ),
        (
            DeliveryProofFailureEnvelope::AmbiguousInFlightWithMember {
                source: Box::new(build_delivery_proof_sample_member_error(Default::default())),
            },
            ChainDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let chain_cases = ChainDisposition::ALL;

    // Act & Assert
    for (disp, expected) in clock_cases {
        let err = build_base_clock_chain_error(
            op,
            ClockOperationKind::WallClockSample,
            ClockErrorConstructorParamsOverrides {
                disposition: Some(disp),
                ..ClockErrorConstructorParamsOverrides::default()
            },
        );
        assert_eq!(err.kind(), BaseChainErrorKind::InnerClock);
        assert_eq!(err.recommended_chain_disposition(), expected);
    }
    for (origin, expected) in hashing_origins {
        let err = build_base_hashing_chain_error(
            op,
            HashingErrorConstructorParamsOverrides {
                origin: Some(origin),
            },
        );
        assert_eq!(err.kind(), BaseChainErrorKind::InnerHashing);
        assert_eq!(err.recommended_chain_disposition(), expected);
    }
    for (disp, expected) in sig_cases {
        let err = build_base_signature_chain_error(
            op,
            SignatureErrorConstructorParamsOverrides {
                disposition: Some(disp),
                ..SignatureErrorConstructorParamsOverrides::default()
            },
        );
        assert_eq!(err.kind(), BaseChainErrorKind::InnerSignature);
        assert_eq!(err.recommended_chain_disposition(), expected);
    }
    for (disp, expected) in env_cases {
        let err = build_base_envelope_chain_error(
            op,
            EnvelopeErrorConstructorParamsOverrides {
                disposition: Some(disp),
                ..EnvelopeErrorConstructorParamsOverrides::default()
            },
        );
        assert_eq!(err.kind(), BaseChainErrorKind::InnerEnvelope);
        assert_eq!(err.recommended_chain_disposition(), expected);
    }
    for (envelope, expected) in proof_envelopes {
        let err = build_base_delivery_proof_chain_error(
            op,
            DeliveryProofErrorOverrides {
                envelope: Some(envelope),
                ..DeliveryProofErrorOverrides::default()
            },
        );
        assert_eq!(err.kind(), BaseChainErrorKind::InnerDeliveryProof);
        assert_eq!(err.recommended_chain_disposition(), expected);
    }
    for expected in chain_cases {
        let err = build_base_inner_chain_error(
            op,
            ChainErrorOverrides {
                disposition: Some(expected),
                cause: Some(ChainCauseInput::MemberSource(Box::new(
                    build_sample_chain_member_error(Default::default()),
                ))),
                ..ChainErrorOverrides::default()
            },
        );
        assert_eq!(err.kind(), BaseChainErrorKind::InnerChain);
        assert_eq!(err.recommended_chain_disposition(), expected);
    }
} // recommended_disposition_maps_all_six_inner_ports_one_to_one
