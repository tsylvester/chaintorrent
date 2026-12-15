//! Unit tests proving [`super::run_entropy_port_contract`] probe-fixture encoding, child-key derivation, active-member probe call/receipt-decode errors, memory-only custody refusal checks, `KMAC256` draw digest and input-fingerprint checks, and consecutive `128+`-bit non-repetition window enforcement.

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyBytesReturn, SecretFormDescriptor, SecretWrapper, SecretWrapperError,
};

use crate::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, EntropyDeclarationConstructorParamsOverrides,
    EntropyDeclarationError, EntropyDrawFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_form_descriptor,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use crate::port::IEntropyPort;

use super::interface::{
    EntropyPortContractErrorReturn, EntropySubstituteFaultKind, EntropySubstituteInitialState,
    EntropySubstituteMemberError, MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
};
use super::interface_contract::PortContractExecutionConfig;
use super::mock::{
    EntropyPortContractDepsOverrides, EntropyPortContractParamsOverrides,
    EntropyPortContractPayloadOverrides, EntropyPortSubstituteConstructorParamsOverrides,
    build_entropy_port_contract_deps, build_entropy_port_contract_params,
    build_entropy_port_contract_payload, build_entropy_port_substitute,
};
use super::port_contract::{
    canonical_port_contract_execution_config, execute_entropy_port_contract,
};
use super::run_entropy_port_contract;
use super::test::poll_future_to_completion;
use super::test_port_contract::{TestDefectiveEntropyPort, TestPortDefect};

fn custody_hook_admit_all(wrapper: &SecretWrapper) -> SecretCustodyBytesReturn<'_> {
    Ok(wrapper.expose_secret_bytes())
}

fn custody_hook_unexpected_error(_wrapper: &SecretWrapper) -> SecretCustodyBytesReturn<'_> {
    Err(SecretWrapperError::EmptyDigestKey)
}

/// Covers: CR-05, BRANCH-PORT-CONTRACT-PROBE-ENCODING-FAILURE, BRANCH-PORT-CONTRACT-CHILD-KEY-DERIVATION-FAILURE, BRANCH-PORT-CONTRACT-ACTIVE-PROBE-CALL-ERROR, BRANCH-PORT-CONTRACT-ACTIVE-PROBE-RECEIPT-DECODE-FAILURE, BRANCH-PORT-CONTRACT-MEMORY-ONLY-CUSTODY-ADMITTED, BRANCH-PORT-CONTRACT-UNEXPECTED-MEMORY-ONLY-CUSTODY-ERROR, BRANCH-PORT-CONTRACT-DRAW-KEYED-DIGEST-FAILURE, BRANCH-PORT-CONTRACT-DRAW-INPUT-FINGERPRINT-FAILURE, BRANCH-PORT-CONTRACT-REPEATED-CONSECUTIVE-WINDOW
/// Contract: port-contract verification surfaces ProbeFixtureEncoding on invalid probe widths, ChildKeyDerivation on invalid child labels, ActiveMemberProbeCall and ActiveMemberReceiptDecode when post-consumer active probes fail invocation or receipt decoding, MemoryOnlyCustodyUnexpectedlyAdmitted and UnexpectedMemoryOnlyCustodyError when memory-only custody persistence gating misbehaves, DrawKeyedDigest and DrawInputFingerprint when digest or fingerprint derivation fails, and RepeatedConsecutiveDrawWindow (across both 16-byte single-draw and 1-byte 16-draw aggregate windows) when consecutive draws repeat.
/// Arrange: healthy and defective [16, 16] and [1, 1] port configurations, execution configs overriding probe width, child label, custody hook, draw digest key, and fingerprint digest key, plus FailAfterHealthyDraws(2) and CorruptDrawReceiptOnCallIndex(13) ports (passing 1 producer + 1 consumer accepted draw and 11 consumer refusal probes on [16, 16] with 0 interior samples before failing on the child-key active probe at call index 13).
/// Act: poll execute_entropy_port_contract and run_entropy_port_contract across all nine failure arrangements.
/// Assert: each arrangement resolves to its exact expected EntropyPortContractErrorReturn variant without leaking raw secret bytes.
#[test]
fn port_contract_detects_probe_encoding_child_key_active_probe_custody_fingerprint_and_repeated_window_violations()
 {
    // Arrange
    let singleton_16 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(16),
        ..Default::default()
    });
    let singleton_1 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(1),
        ..Default::default()
    });
    let params_16 = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(singleton_16),
        interior_sample_count: Some(0),
        ..Default::default()
    });
    let params_1 = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(singleton_1),
        interior_sample_count: Some(0),
        ..Default::default()
    });
    let payload = build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            },
        )),
    });

    let healthy_16: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(singleton_16),
            ..Default::default()
        },
    ));
    let healthy_deps =
        build_entropy_port_contract_deps(healthy_16, EntropyPortContractDepsOverrides::default());

    let fail_on_third_draw: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(singleton_16),
            initial_state: Some(EntropySubstituteInitialState::FailAfterHealthyDraws {
                seed: 0x3333,
                healthy_draw_budget: 2,
                fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
            }),
            ..Default::default()
        },
    ));
    let active_call_err_deps = build_entropy_port_contract_deps(
        fail_on_third_draw,
        EntropyPortContractDepsOverrides::default(),
    );

    // On singleton [16, 16] with 0 interior samples:
    // call 0 = producer accepted (16B)
    // call 1 = consumer accepted (16B)
    // calls 2..3 = consumer boundary refusals (15B, 17B)
    // calls 4..12 = 9 consumer malformed refusals (5 fallback + 4 seeded)
    // call 13 = child-key active probe (16B)!
    let corrupt_child_probe_port: Arc<dyn IEntropyPort> = Arc::new(TestDefectiveEntropyPort::new(
        singleton_16,
        TestPortDefect::CorruptDrawReceiptOnCallIndex(13),
    ));
    let active_decode_err_deps = build_entropy_port_contract_deps(
        corrupt_child_probe_port,
        EntropyPortContractDepsOverrides::default(),
    );

    let constant_16_port: Arc<dyn IEntropyPort> = Arc::new(TestDefectiveEntropyPort::new(
        singleton_16,
        TestPortDefect::ConstantFillByte(0x7E),
    ));
    let constant_16_deps = build_entropy_port_contract_deps(
        constant_16_port,
        EntropyPortContractDepsOverrides::default(),
    );

    let constant_1_port: Arc<dyn IEntropyPort> = Arc::new(TestDefectiveEntropyPort::new(
        singleton_1,
        TestPortDefect::ConstantFillByte(0x4B),
    ));
    let constant_1_deps = build_entropy_port_contract_deps(
        constant_1_port,
        EntropyPortContractDepsOverrides::default(),
    );

    let base_cfg = canonical_port_contract_execution_config();

    // Act
    let probe_encode_err = poll_future_to_completion(execute_entropy_port_contract(
        &healthy_deps,
        params_16,
        payload,
        PortContractExecutionConfig {
            probe_encode_width_override: Some(0),
            ..base_cfg
        },
    ));
    let child_key_err = poll_future_to_completion(execute_entropy_port_contract(
        &healthy_deps,
        params_16,
        payload,
        PortContractExecutionConfig {
            child_identity_label: b"",
            ..base_cfg
        },
    ));
    let active_call_err = poll_future_to_completion(run_entropy_port_contract(
        &active_call_err_deps,
        params_16,
        payload,
    ));
    let active_decode_err = poll_future_to_completion(run_entropy_port_contract(
        &active_decode_err_deps,
        params_16,
        payload,
    ));
    let custody_admitted_err = poll_future_to_completion(execute_entropy_port_contract(
        &healthy_deps,
        params_16,
        payload,
        PortContractExecutionConfig {
            inspect_custody: custody_hook_admit_all,
            ..base_cfg
        },
    ));
    let custody_unexpected_err = poll_future_to_completion(execute_entropy_port_contract(
        &healthy_deps,
        params_16,
        payload,
        PortContractExecutionConfig {
            inspect_custody: custody_hook_unexpected_error,
            ..base_cfg
        },
    ));
    let draw_digest_err = poll_future_to_completion(execute_entropy_port_contract(
        &healthy_deps,
        params_16,
        payload,
        PortContractExecutionConfig {
            draw_digest_key: b"",
            ..base_cfg
        },
    ));
    let fingerprint_err = poll_future_to_completion(execute_entropy_port_contract(
        &healthy_deps,
        params_16,
        payload,
        PortContractExecutionConfig {
            fingerprint_digest_key: b"",
            ..base_cfg
        },
    ));
    let repeated_16_err = poll_future_to_completion(run_entropy_port_contract(
        &constant_16_deps,
        params_16,
        payload,
    ));
    let repeated_1_err = poll_future_to_completion(run_entropy_port_contract(
        &constant_1_deps,
        params_1,
        payload,
    ));

    // Assert
    assert_eq!(
        probe_encode_err,
        Err(EntropyPortContractErrorReturn::ProbeFixtureEncoding(
            EntropyDeclarationError::ZeroDrawByteLength
        ))
    );
    assert_eq!(
        child_key_err,
        Err(EntropyPortContractErrorReturn::ChildKeyDerivation(
            IdempotencyPrimitiveError::EmptyChildIdentityLabel
        ))
    );

    let expected_active_outer =
        EntropyError::from_member_source(build_entropy_member_source_params(
            EntropySubstituteMemberError::StateLockPoisoned,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        ));
    let actual_active_call_err = active_call_err.expect_err("third draw fails on exhausted budget");
    if let EntropyPortContractErrorReturn::ActiveMemberProbeCall { error, .. } =
        &actual_active_call_err
    {
        assert_eq!(
            error.downcast_member_source::<EntropySubstituteMemberError>(),
            Some(&EntropySubstituteMemberError::InjectedFault {
                fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
                call_index: 13,
            })
        );
    }
    assert_eq!(
        actual_active_call_err,
        EntropyPortContractErrorReturn::ActiveMemberProbeCall {
            draw_byte_length: 16,
            error: expected_active_outer,
        }
    );

    let expected_form_16 = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(16),
    });
    assert_eq!(
        active_decode_err,
        Err(EntropyPortContractErrorReturn::ActiveMemberReceiptDecode {
            expected_form: expected_form_16,
            error: EntropyDeclarationError::TruncatedDrawEncodingHeader {
                actual_byte_length: 3,
                header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
            },
        })
    );

    let expected_secret_form_16 = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    assert_eq!(
        custody_admitted_err,
        Err(
            EntropyPortContractErrorReturn::MemoryOnlyCustodyUnexpectedlyAdmitted {
                form_descriptor: expected_secret_form_16,
            }
        )
    );
    assert_eq!(
        custody_unexpected_err,
        Err(
            EntropyPortContractErrorReturn::UnexpectedMemoryOnlyCustodyError {
                form_descriptor: expected_secret_form_16,
                error: SecretWrapperError::EmptyDigestKey,
            }
        )
    );
    assert_eq!(
        draw_digest_err,
        Err(EntropyPortContractErrorReturn::DrawKeyedDigest(
            EntropyDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        fingerprint_err,
        Err(EntropyPortContractErrorReturn::DrawInputFingerprint(
            IdempotencyPrimitiveError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        repeated_16_err,
        Err(
            EntropyPortContractErrorReturn::RepeatedConsecutiveDrawWindow {
                window_byte_length: MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
                draws_per_window: 1,
            }
        )
    );
    assert_eq!(
        repeated_1_err,
        Err(
            EntropyPortContractErrorReturn::RepeatedConsecutiveDrawWindow {
                window_byte_length: MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
                draws_per_window: MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
            }
        )
    );
} // port_contract_detects_probe_encoding_child_key_active_probe_custody_fingerprint_and_repeated_window_violations
