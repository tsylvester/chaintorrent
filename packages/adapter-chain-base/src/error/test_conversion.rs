//! Unit tests for `ChainError` conversion, single-use input recovery, lossless `Error::source` chaining, equality, and secret-free diagnostics in [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use chain_port::declaration::{ChainInputSlot, ChainOperation};
use chain_port::error::{
    ChainDisposition, ChainError, ChainRecoveredSingleUseInputOverrides,
    build_chain_recovered_single_use_input,
};
use chain_port::ledger_views::ChainIdentifier;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockDisposition, ClockError, ClockErrorConstructorParamsOverrides};
use envelope_port::error::{EnvelopeError, EnvelopeErrorConstructorParamsOverrides};
use hashing_port::error::{HashingError, HashingErrorConstructorParamsOverrides};
use proof_port::error::{DeliveryProofError, DeliveryProofErrorOverrides};
use signature_port::error::{SignatureError, SignatureErrorConstructorParamsOverrides};

use crate::service_declaration::BaseCapabilityCheckKind;
use crate::settings::BaseEndpointRole;

use super::{
    BaseAbiDecodeReason, BaseArchiveRecoveryReason, BaseChainError,
    BaseChainErrorConstructorParamsOverrides, BaseChainErrorDetail, BaseChainErrorKind,
    BaseErrorDomain, BaseErrorDomainAdmissionError, BaseIntoChainErrorParamsOverrides,
    BaseIntoChainErrorWithRecoveryParamsOverrides, BaseSingleUseRecoveryDisallowedPartsOverrides,
    BaseTlsRefusalReason, build_base_chain_error, build_base_clock_chain_error,
    build_base_delivery_proof_chain_error, build_base_envelope_chain_error,
    build_base_hashing_chain_error, build_base_inner_chain_error,
    build_base_into_chain_error_params, build_base_into_chain_error_with_recovery_params,
    build_base_signature_chain_error, build_base_single_use_recovery_disallowed_error,
    build_base_single_use_recovery_disallowed_parts,
};

/// Covers: XA-04, XA-10@v3, BRANCH-INTO-CHAIN-ERROR-PRE-EFFECT
/// Contract: into_chain_error maps ValueRefusal and PreEffectFailure BaseChainError values into PreEffectMember ChainError with ChainIdentifier::Base, recovered_input: None, and downcastable BaseChainError source.
/// Arrange: a ValueRefusal (AbiDecode) BaseChainError and a PreEffectFailure (RpcTransport) BaseChainError.
/// Act: convert both via into_chain_error with default BaseIntoChainErrorParams.
/// Assert: both ChainErrors carry ChainIdentifier::Base, matching disposition, zero unconsumed inputs, and downcast_member_source_ref recovers the exact BaseChainError.
#[test]
fn into_chain_error_wraps_pre_effect_dispositions_with_downcastable_source() {
    // Arrange
    let value_refusal_err = build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
        operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
        detail: Some(BaseChainErrorDetail::AbiDecode {
            reason: BaseAbiDecodeReason::OutOfRangeWordValue,
            payload_byte_length: 32,
        }),
    });
    let pre_effect_err = build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
        operation: Some(ChainOperation::EvaluateAuthorization),
        ..BaseChainErrorConstructorParamsOverrides::default()
    });

    // Act
    let value_chain_err = value_refusal_err.into_chain_error(build_base_into_chain_error_params(
        BaseIntoChainErrorParamsOverrides::default(),
    ));
    let pre_chain_err = pre_effect_err.into_chain_error(build_base_into_chain_error_params(
        BaseIntoChainErrorParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(value_chain_err.member(), Some(ChainIdentifier::Base));
    assert_eq!(
        value_chain_err.disposition(),
        ChainDisposition::ValueRefusal
    );
    assert_eq!(
        value_chain_err.operation(),
        ChainOperation::ReadAssetSupplyAndParameterSets
    );
    assert!(value_chain_err.unconsumed_single_use_inputs().is_empty());
    assert_eq!(
        value_chain_err.downcast_member_source_ref::<BaseChainError>(),
        Some(&build_base_chain_error(
            BaseChainErrorConstructorParamsOverrides {
                operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
                detail: Some(BaseChainErrorDetail::AbiDecode {
                    reason: BaseAbiDecodeReason::OutOfRangeWordValue,
                    payload_byte_length: 32,
                }),
            }
        ))
    );

    assert_eq!(pre_chain_err.member(), Some(ChainIdentifier::Base));
    assert_eq!(
        pre_chain_err.disposition(),
        ChainDisposition::PreEffectFailure
    );
    assert!(pre_chain_err.unconsumed_single_use_inputs().is_empty());
    assert_eq!(
        pre_chain_err.downcast_member_source_ref::<BaseChainError>(),
        Some(&build_base_chain_error(
            BaseChainErrorConstructorParamsOverrides {
                operation: Some(ChainOperation::EvaluateAuthorization),
                ..BaseChainErrorConstructorParamsOverrides::default()
            }
        ))
    );
} // into_chain_error_wraps_pre_effect_dispositions_with_downcastable_source

/// Covers: XA-04, BRANCH-INTO-CHAIN-ERROR-POST-EFFECT
/// Contract: into_chain_error maps SettledPostEffectFailure and AmbiguousInFlightFailure BaseChainError values into PostEffectMember ChainError with zero single-use recovery and downcastable BaseChainError source.
/// Arrange: inner Clock BaseChainErrors with SettledPostEffectFailure and AmbiguousInFlightFailure dispositions.
/// Act: convert both via into_chain_error.
/// Assert: both ChainErrors carry ChainIdentifier::Base, exact post-effect disposition, empty unconsumed_single_use_inputs, and downcastable BaseChainError source.
#[test]
fn into_chain_error_wraps_post_effect_dispositions_without_recovery() {
    // Arrange
    let settled_err = build_base_clock_chain_error(
        ChainOperation::EstimateFeeAndResources,
        ClockOperationKind::RetryBackoffWait,
        ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::SettledPostEffectFailure),
            ..ClockErrorConstructorParamsOverrides::default()
        },
    );
    let ambiguous_err = build_base_clock_chain_error(
        ChainOperation::EstimateFeeAndResources,
        ClockOperationKind::RetryBackoffWait,
        ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
            ..ClockErrorConstructorParamsOverrides::default()
        },
    );

    // Act
    let settled_chain_err = settled_err.into_chain_error(build_base_into_chain_error_params(
        BaseIntoChainErrorParamsOverrides::default(),
    ));
    let ambiguous_chain_err = ambiguous_err.into_chain_error(build_base_into_chain_error_params(
        BaseIntoChainErrorParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(settled_chain_err.member(), Some(ChainIdentifier::Base));
    assert_eq!(
        settled_chain_err.disposition(),
        ChainDisposition::SettledPostEffectFailure
    );
    assert!(settled_chain_err.unconsumed_single_use_inputs().is_empty());
    assert_eq!(
        settled_chain_err
            .downcast_member_source_ref::<BaseChainError>()
            .map(BaseChainError::kind),
        Some(BaseChainErrorKind::InnerClock)
    );

    assert_eq!(ambiguous_chain_err.member(), Some(ChainIdentifier::Base));
    assert_eq!(
        ambiguous_chain_err.disposition(),
        ChainDisposition::AmbiguousInFlightFailure
    );
    assert!(
        ambiguous_chain_err
            .unconsumed_single_use_inputs()
            .is_empty()
    );
    assert_eq!(
        ambiguous_chain_err
            .downcast_member_source_ref::<BaseChainError>()
            .map(BaseChainError::kind),
        Some(BaseChainErrorKind::InnerClock)
    );
} // into_chain_error_wraps_post_effect_dispositions_without_recovery

/// Covers: XA-04, XA-11@v2, BRANCH-INTO-CHAIN-ERROR-WITH-RECOVERY-ADMITTED
/// Contract: into_chain_error_with_recovered_input admits ValueRefusal and PreEffectFailure into PreEffectMember ChainError preserving both downcastable BaseChainError and move-recoverable ChainRecoveredSingleUseInput.
/// Arrange: a PreEffectFailure TlsHandshake BaseChainError and a ValueRefusal ArchiveRecovery BaseChainError, each paired with built BaseIntoChainErrorWithRecoveryParams.
/// Act: invoke into_chain_error_with_recovered_input on both and extract unconsumed single-use inputs by move.
/// Assert: both return Ok(ChainError) with downcastable BaseChainError and one recovered ChainRecoveredSingleUseInput in ResourceEstimationTarget.
#[test]
fn into_chain_error_with_recovered_input_admits_pre_effect_dispositions() {
    // Arrange
    let tls_err = build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
        operation: Some(ChainOperation::EstimateFeeAndResources),
        detail: Some(BaseChainErrorDetail::TlsHandshake {
            endpoint_role: BaseEndpointRole::QuorumRpc,
            reason: BaseTlsRefusalReason::ClassicalOnlyGroupNegotiated,
        }),
    });
    let archive_err = build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
        operation: Some(ChainOperation::RecoverArchiveEnvelope),
        detail: Some(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        }),
    });

    // Act
    let tls_result = tls_err.into_chain_error_with_recovered_input(
        build_base_into_chain_error_with_recovery_params(
            BaseIntoChainErrorWithRecoveryParamsOverrides::default(),
        ),
    );
    let archive_result = archive_err.into_chain_error_with_recovered_input(
        build_base_into_chain_error_with_recovery_params(
            BaseIntoChainErrorWithRecoveryParamsOverrides::default(),
        ),
    );

    // Assert
    let Ok(tls_chain_err) = tls_result else {
        panic!("PreEffectFailure must admit single-use recovery");
    };
    assert_eq!(
        tls_chain_err.disposition(),
        ChainDisposition::PreEffectFailure
    );
    assert_eq!(
        tls_chain_err
            .downcast_member_source_ref::<BaseChainError>()
            .map(BaseChainError::kind),
        Some(BaseChainErrorKind::TlsHandshakeRefused)
    );
    let tls_recovered = tls_chain_err.into_unconsumed_single_use_inputs();
    assert_eq!(tls_recovered.len(), 1);
    assert_eq!(
        tls_recovered[0].input_slot(),
        ChainInputSlot::ResourceEstimationTarget
    );

    let Ok(archive_chain_err) = archive_result else {
        panic!("ValueRefusal must admit single-use recovery");
    };
    assert_eq!(
        archive_chain_err.disposition(),
        ChainDisposition::ValueRefusal
    );
    assert_eq!(
        archive_chain_err
            .downcast_member_source_ref::<BaseChainError>()
            .map(BaseChainError::kind),
        Some(BaseChainErrorKind::ArchiveRecoveryRefused)
    );
    let archive_recovered = archive_chain_err.into_unconsumed_single_use_inputs();
    assert_eq!(archive_recovered.len(), 1);
    assert_eq!(
        archive_recovered[0].input_slot(),
        ChainInputSlot::ResourceEstimationTarget
    );
} // into_chain_error_with_recovered_input_admits_pre_effect_dispositions

/// Covers: XA-04, BRANCH-INTO-CHAIN-ERROR-WITH-RECOVERY-DISALLOWED
/// Contract: into_chain_error_with_recovered_input fails closed on SettledPostEffectFailure and AmbiguousInFlightFailure with BaseSingleUseRecoveryDisallowedError preserving disposition, error, recovered_input, Error::source, and into_parts.
/// Arrange: inner Clock BaseChainErrors with SettledPostEffectFailure and AmbiguousInFlightFailure dispositions and built BaseIntoChainErrorWithRecoveryParams.
/// Act: invoke into_chain_error_with_recovered_input, inspect disposition(), error(), recovered_input(), Error::source(), and consume via into_parts().
/// Assert: both return Err(BaseSingleUseRecoveryDisallowedError) matching the built expected error, Error::source downcasts to &BaseChainError, and into_parts returns both error and recovered_input intact.
#[test]
fn into_chain_error_with_recovered_input_refuses_post_effect_and_preserves_parts() {
    // Arrange
    let settled_err = build_base_clock_chain_error(
        ChainOperation::EstimateFeeAndResources,
        ClockOperationKind::RetryBackoffWait,
        ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::SettledPostEffectFailure),
            ..ClockErrorConstructorParamsOverrides::default()
        },
    );
    let ambiguous_err = build_base_clock_chain_error(
        ChainOperation::EstimateFeeAndResources,
        ClockOperationKind::RetryBackoffWait,
        ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
            ..ClockErrorConstructorParamsOverrides::default()
        },
    );
    let expected_settled_disallowed = build_base_single_use_recovery_disallowed_error(
        BaseSingleUseRecoveryDisallowedPartsOverrides::default(),
    );

    // Act
    let settled_res = settled_err.into_chain_error_with_recovered_input(
        build_base_into_chain_error_with_recovery_params(
            BaseIntoChainErrorWithRecoveryParamsOverrides::default(),
        ),
    );
    let ambiguous_res = ambiguous_err.into_chain_error_with_recovered_input(
        build_base_into_chain_error_with_recovery_params(
            BaseIntoChainErrorWithRecoveryParamsOverrides::default(),
        ),
    );

    // Assert
    let Err(settled_disallowed) = settled_res else {
        panic!("SettledPostEffectFailure must refuse single-use recovery");
    };
    assert_eq!(settled_disallowed, expected_settled_disallowed);
    assert_eq!(
        settled_disallowed.disposition(),
        ChainDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_disallowed.error().kind(),
        BaseChainErrorKind::InnerClock
    );
    assert_eq!(
        settled_disallowed.recovered_input().input_slot(),
        ChainInputSlot::ResourceEstimationTarget
    );
    assert_eq!(
        settled_disallowed
            .source()
            .and_then(|s| s.downcast_ref::<BaseChainError>())
            .map(BaseChainError::kind),
        Some(BaseChainErrorKind::InnerClock)
    );
    let parts = settled_disallowed.into_parts();
    assert_eq!(
        parts.disposition,
        ChainDisposition::SettledPostEffectFailure
    );
    assert_eq!(parts.error.kind(), BaseChainErrorKind::InnerClock);
    assert_eq!(
        parts.recovered_input.input_slot(),
        ChainInputSlot::ResourceEstimationTarget
    );

    let Err(ambiguous_disallowed) = ambiguous_res else {
        panic!("AmbiguousInFlightFailure must refuse single-use recovery");
    };
    assert_eq!(
        ambiguous_disallowed.disposition(),
        ChainDisposition::AmbiguousInFlightFailure
    );
    let expected_parts = build_base_single_use_recovery_disallowed_parts(
        BaseSingleUseRecoveryDisallowedPartsOverrides {
            disposition: Some(ChainDisposition::AmbiguousInFlightFailure),
            error: Some(build_base_clock_chain_error(
                ChainOperation::EstimateFeeAndResources,
                ClockOperationKind::RetryBackoffWait,
                ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                    ..ClockErrorConstructorParamsOverrides::default()
                },
            )),
            ..BaseSingleUseRecoveryDisallowedPartsOverrides::default()
        },
    );
    assert_eq!(ambiguous_disallowed.into_parts(), expected_parts);
} // into_chain_error_with_recovered_input_refuses_post_effect_and_preserves_parts

/// Covers: XA-04, XA-10@v3, XA-11@v2, BRANCH-ERROR-SOURCE-LOCAL-NONE
/// Contract: std::error::Error::source returns None on all six local adapter BaseChainError variants and on BaseErrorDomainAdmissionError.
/// Arrange: six local adapter BaseChainErrors and all three BaseErrorDomainAdmissionError variants.
/// Act: inspect std::error::Error::source() on each error.
/// Assert: every call returns None.
#[test]
fn error_source_returns_none_for_local_adapter_and_admission_errors() {
    // Arrange
    let local_errors = [
        build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
            detail: Some(BaseChainErrorDetail::TlsHandshake {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseTlsRefusalReason::HandshakeProtocolViolation,
            }),
            ..BaseChainErrorConstructorParamsOverrides::default()
        }),
        build_base_chain_error(BaseChainErrorConstructorParamsOverrides::default()),
        build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
            detail: Some(BaseChainErrorDetail::AbiDecode {
                reason: BaseAbiDecodeReason::UnexpectedSelectorOrTuple,
                payload_byte_length: 12,
            }),
            ..BaseChainErrorConstructorParamsOverrides::default()
        }),
        build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
            detail: Some(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::FreezeSnapshotStateInconsistent,
            }),
            ..BaseChainErrorConstructorParamsOverrides::default()
        }),
        build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
            detail: Some(BaseChainErrorDetail::AccessScopeOrReceipt { slot: None }),
            ..BaseChainErrorConstructorParamsOverrides::default()
        }),
        build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
            detail: Some(BaseChainErrorDetail::CapabilityDrift {
                check: BaseCapabilityCheckKind::DeliveryGuard,
            }),
            ..BaseChainErrorConstructorParamsOverrides::default()
        }),
    ];
    let admission_errors = [
        BaseErrorDomainAdmissionError::UnknownName {
            domain: BaseErrorDomain::Domain,
        },
        BaseErrorDomainAdmissionError::UnrecognizedWireCode {
            domain: BaseErrorDomain::FailureKind,
            wire_code: 0_u8,
        },
        BaseErrorDomainAdmissionError::InvalidHttpStatusCode {
            status_code: 99_u16,
        },
    ];

    // Act & Assert
    for err in &local_errors {
        assert!(err.source().is_none());
    }
    for err in &admission_errors {
        assert!(err.source().is_none());
    }
} // error_source_returns_none_for_local_adapter_and_admission_errors

/// Covers: XA-04, BRANCH-ERROR-SOURCE-INNER-PORT-LOSSLESS-CHAIN
/// Contract: std::error::Error::source returns Some(inner) enabling lossless downcast_ref to ClockError, HashingError, SignatureError, EnvelopeError, DeliveryProofError, ChainError, and BaseChainError.
/// Arrange: six inner family-port BaseChainErrors and one BaseSingleUseRecoveryDisallowedError.
/// Act: traverse std::error::Error::source() and downcast_ref to the exact inner error type.
/// Assert: every downcast_ref succeeds and returns Some(&inner_error).
#[test]
fn error_source_chains_losslessly_for_all_six_inner_ports_and_disallowed_error() {
    // Arrange
    let op = ChainOperation::EvaluateAuthorization;
    let clock_err = build_base_clock_chain_error(
        op,
        ClockOperationKind::FreshnessWindowCheck,
        ClockErrorConstructorParamsOverrides::default(),
    );
    let hashing_err =
        build_base_hashing_chain_error(op, HashingErrorConstructorParamsOverrides::default());
    let sig_err =
        build_base_signature_chain_error(op, SignatureErrorConstructorParamsOverrides::default());
    let env_err =
        build_base_envelope_chain_error(op, EnvelopeErrorConstructorParamsOverrides::default());
    let proof_err =
        build_base_delivery_proof_chain_error(op, DeliveryProofErrorOverrides::default());
    let chain_err = build_base_inner_chain_error(op, Default::default());
    let disallowed = build_base_single_use_recovery_disallowed_error(
        BaseSingleUseRecoveryDisallowedPartsOverrides::default(),
    );

    // Act & Assert
    assert!(
        clock_err
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .is_some()
    );
    assert!(
        hashing_err
            .source()
            .and_then(|s| s.downcast_ref::<HashingError>())
            .is_some()
    );
    assert!(
        sig_err
            .source()
            .and_then(|s| s.downcast_ref::<SignatureError>())
            .is_some()
    );
    assert!(
        env_err
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeError>())
            .is_some()
    );
    assert!(
        proof_err
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryProofError>())
            .is_some()
    );
    assert!(
        chain_err
            .source()
            .and_then(|s| s.downcast_ref::<ChainError>())
            .is_some()
    );
    assert!(
        disallowed
            .source()
            .and_then(|s| s.downcast_ref::<BaseChainError>())
            .is_some()
    );
} // error_source_chains_losslessly_for_all_six_inner_ports_and_disallowed_error

/// Covers: XA-04, XA-10@v3, XA-11@v2, BRANCH-ERROR-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS
/// Contract: PartialEq compares (operation, detail) structurally and BaseSingleUseRecoveryDisallowedError compares (disposition, error, recovered_input); Debug and Display render only canonical spellings and numeric metadata with zero raw secret bytes.
/// Arrange: equal and distinct BaseChainErrors, BaseErrorDomainAdmissionErrors, and a BaseSingleUseRecoveryDisallowedError carrying a SingleUseWrapper with marker "RAW_SECRET_MARKER_DO_NOT_LEAK".
/// Act: compare values with PartialEq and format all three error types via Debug and Display.
/// Assert: equal errors compare equal, distinct errors compare unequal, Display/Debug include canonical names and omit "RAW_SECRET_MARKER_DO_NOT_LEAK".
#[test]
fn equality_and_diagnostics_are_structural_and_secret_free() {
    // Arrange
    let first = build_base_chain_error(BaseChainErrorConstructorParamsOverrides::default());
    let second = build_base_chain_error(BaseChainErrorConstructorParamsOverrides::default());
    let different_op = build_base_chain_error(BaseChainErrorConstructorParamsOverrides {
        operation: Some(ChainOperation::CurrentSettlementReference),
        ..BaseChainErrorConstructorParamsOverrides::default()
    });
    let secret_marker = b"RAW_SECRET_MARKER_DO_NOT_LEAK";
    let Ok(wrapper) = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: secret_marker.len(),
        },
        material: SingleUseMaterial::Public(secret_marker.to_vec()),
    }) else {
        panic!("valid PublicUnscoped SingleUseWrapper must construct");
    };
    let recovered = build_chain_recovered_single_use_input(ChainRecoveredSingleUseInputOverrides {
        wrapper: Some(wrapper),
        ..ChainRecoveredSingleUseInputOverrides::default()
    });
    let disallowed = build_base_single_use_recovery_disallowed_error(
        BaseSingleUseRecoveryDisallowedPartsOverrides {
            recovered_input: Some(recovered),
            ..BaseSingleUseRecoveryDisallowedPartsOverrides::default()
        },
    );
    let admission_err = BaseErrorDomainAdmissionError::InvalidHttpStatusCode {
        status_code: 999_u16,
    };

    // Act
    let first_display = format!("{first}");
    let first_debug = format!("{first:?}");
    let disallowed_display = format!("{disallowed}");
    let disallowed_debug = format!("{disallowed:?}");
    let admission_display = format!("{admission_err}");

    // Assert
    assert_eq!(first, second);
    assert_ne!(first, different_op);
    assert!(first_display.contains(ChainOperation::EvaluateAuthorization.name()));
    assert!(first_display.contains(BaseEndpointRole::QuorumRpc.name()));
    assert!(first_display.contains("retry_budget_exhausted"));
    assert!(first_debug.contains("BaseChainError"));
    assert!(disallowed_display.contains(ChainDisposition::SettledPostEffectFailure.name()));
    assert!(disallowed_display.contains(ChainInputSlot::ResourceEstimationTarget.name()));
    assert!(!disallowed_display.contains("RAW_SECRET_MARKER_DO_NOT_LEAK"));
    assert!(!disallowed_debug.contains("RAW_SECRET_MARKER_DO_NOT_LEAK"));
    assert!(admission_display.contains("999"));
} // equality_and_diagnostics_are_structural_and_secret_free
