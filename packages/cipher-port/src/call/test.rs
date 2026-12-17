//! Unit tests for `CipherCallDeps::fmt`, `call_cipher` pre-dispatch gates, opaque member error propagation, single-use recovery, and `tracing` span/event instrumentation (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyViewOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{PayloadCipherIvOverrides, build_payload_cipher_iv};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CipherIdentifier, CipherIvCustodyMode, CipherIvViewOverrides, CipherKeyCustodyMode,
    CipherPlanParamsOverrides, SingleUseCipherIvProductConstructorParamsOverrides,
    build_cipher_iv_view, build_cipher_plan_params, build_single_use_cipher_iv_product,
};
use crate::error::{
    CipherError, CipherRecoveredSingleUseInputs, CipherValidErrorParams, CipherValueRefusalCause,
};
use crate::port::{
    CipherInputOverrides, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
    CipherPortParams, CipherPortPayload, CipherPortPayloadOverrides, CipherPortReturn, ICipherPort,
    build_cipher_input, build_cipher_port_payload,
};

use super::test_reference_port::{ReferenceSeekableCtrPort, TracingCaptureSubscriber};
use super::{
    CipherCallDepsOverrides, CipherCallParamsOverrides, CipherConsumerContractDepsOverrides,
    CipherMemberMap, CipherPortHandle, CipherProducerContractDepsOverrides, build_cipher_call_deps,
    build_cipher_call_params, build_cipher_consumer_contract_deps,
    build_cipher_producer_contract_deps, call_cipher,
};

pub(super) struct NeverCalledPort {
    pub(super) calls: Arc<AtomicUsize>,
}

impl ICipherPort for NeverCalledPort {
    fn invoke(&self, _params: CipherPortParams, _payload: CipherPortPayload) -> CipherPortReturn {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(CipherError::from_valid(
            CipherValidErrorParams::ValueRefusal {
                cause: CipherValueRefusalCause::KeyPayloadMismatch,
                unconsumed_inputs: CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            },
        ))
    }
}

/// Covers: CR-01, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS
/// Contract: `CipherCallDeps`, `CipherProducerContractDeps`, and `CipherConsumerContractDeps` format deterministic `CipherIdentifier::name` spellings and static `"Arc<dyn ICipherPort>"` handle markers without requiring `Debug` on `ICipherPort` concretes.
/// Arrange: empty `CipherCallDeps`, populated `CipherCallDeps` registering non-`Debug` `ReferenceSeekableCtrPort` under `CipherIdentifier::Aes256Ctr`, `CipherProducerContractDeps`, and `CipherConsumerContractDeps`.
/// Act: format all four dependency structs via `std::fmt::Debug`.
/// Assert: empty `CipherCallDeps` renders `members: []`, populated `CipherCallDeps` renders `members: ["aes_256_ctr"]`, and both contract-runner `deps` render `member: "Arc<dyn ICipherPort>"`.
#[test]
fn cipher_call_deps_and_contract_deps_format_secret_free_deterministic_identifiers() {
    // Arrange
    let empty_deps = build_cipher_call_deps(CipherCallDepsOverrides::default());
    let handle: CipherPortHandle = Arc::new(ReferenceSeekableCtrPort::new());
    let mut members = CipherMemberMap::new();
    members.insert(CipherIdentifier::Aes256Ctr, handle.clone());
    let populated_deps = build_cipher_call_deps(CipherCallDepsOverrides {
        members: Some(members),
    });
    let producer_deps = build_cipher_producer_contract_deps(
        handle.clone(),
        CipherProducerContractDepsOverrides::default(),
    );
    let consumer_deps =
        build_cipher_consumer_contract_deps(handle, CipherConsumerContractDepsOverrides::default());

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let populated_debug = format!("{populated_deps:?}");
    let producer_debug = format!("{producer_deps:?}");
    let consumer_debug = format!("{consumer_deps:?}");

    // Assert
    assert_eq!(empty_debug, "CipherCallDeps { members: [] }");
    assert_eq!(
        populated_debug,
        "CipherCallDeps { members: [\"aes_256_ctr\"] }"
    );
    assert_eq!(
        producer_debug,
        "CipherProducerContractDeps { member: \"Arc<dyn ICipherPort>\" }"
    );
    assert_eq!(
        consumer_debug,
        "CipherConsumerContractDeps { member: \"Arc<dyn ICipherPort>\" }"
    );
} // cipher_call_deps_and_contract_deps_format_secret_free_deterministic_identifiers

/// Covers: CR-01, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: when `params.identifier` is absent from `deps.members`, `call_cipher` refuses both `Fresh` and `ResumeByKey` envelopes with `CipherError::from_valid` (`ValueRefusal`, `UnselectedIdentifier`), recovers every submitted single-use key and IV wrapper by move, and emits secret-free span and error outcome telemetry.
/// Arrange: empty `CipherCallDeps`, `TracingCaptureSubscriber`, a `Fresh` payload carrying ASCII single-use IV `b"IV_ONCE!"` and single-use key `b"RAW_32B_UNSELECTED_SECRET_BYTES!"`, and a `ResumeByKey` payload.
/// Act: invoke `call_cipher` under `tracing::subscriber::with_default` on both `Fresh` and `ResumeByKey`, and extract unconsumed single-use inputs by move.
/// Assert: both outcomes equal whole outer `CipherError(ValueRefusal, UnselectedIdentifier { Aes256Ctr })`, `Fresh` recovers both single-use wrappers matching expected wrappers under constant-time equality while `ResumeByKey` has empty recovery, and captured trace span/events record canonical identifiers and zero raw secret or IV bytes.
#[test]
fn call_cipher_refuses_unselected_identifier_and_recovers_single_use_inputs_with_telemetry() {
    // Arrange
    let empty_deps = build_cipher_call_deps(CipherCallDepsOverrides::default());
    let plan_params = build_cipher_plan_params(CipherPlanParamsOverrides {
        iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
        key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
        ..CipherPlanParamsOverrides::default()
    });
    let params = build_cipher_call_params(CipherCallParamsOverrides {
        plan_params: Some(plan_params),
        ..CipherCallParamsOverrides::default()
    });
    let fresh_payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
            build_cipher_input(CipherInputOverrides {
                initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                    build_single_use_cipher_iv_product(
                        SingleUseCipherIvProductConstructorParamsOverrides {
                            view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                                initialization_vector: Some(build_payload_cipher_iv(
                                    PayloadCipherIvOverrides {
                                        bytes: Some(b"IV_ONCE!".to_vec()),
                                        ..PayloadCipherIvOverrides::default()
                                    },
                                )),
                                ..CipherIvViewOverrides::default()
                            })),
                            ..SingleUseCipherIvProductConstructorParamsOverrides::default()
                        },
                    ),
                )),
                piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::PieceGroupKey {
                                                declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(
                                            b"RAW_32B_UNSELECTED_SECRET_BYTES!".to_vec(),
                                        ),
                                    },
                                )),
                                ..PieceGroupKeyViewOverrides::default()
                            })),
                            ..SingleUsePieceGroupKeyProductConstructorParamsOverrides::default()
                        },
                    ),
                )),
                ..CipherInputOverrides::default()
            }),
        ))),
        ..CipherPortPayloadOverrides::default()
    });
    let resume_payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        envelope: Some(CipherInvocationEnvelope::ResumeByKey),
        ..CipherPortPayloadOverrides::default()
    });
    let (subscriber, captured) = TracingCaptureSubscriber::new();

    // Act
    let (fresh_err, resume_err) = tracing::subscriber::with_default(subscriber, || {
        let e1 = call_cipher(&empty_deps, params, fresh_payload)
            .expect_err("unselected identifier must refuse Fresh");
        let e2 = call_cipher(&empty_deps, params, resume_payload)
            .expect_err("unselected identifier must refuse ResumeByKey");
        (e1, e2)
    });

    // Assert
    let expected_recovered = CipherRecoveredSingleUseInputs {
        piece_group_key: Some(build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                            }),
                            secret_bytes: Some(b"RAW_32B_UNSELECTED_SECRET_BYTES!".to_vec()),
                        },
                    )),
                    ..PieceGroupKeyViewOverrides::default()
                })),
                ..SingleUsePieceGroupKeyProductConstructorParamsOverrides::default()
            },
        )),
        initialization_vector: Some(build_single_use_cipher_iv_product(
            SingleUseCipherIvProductConstructorParamsOverrides {
                view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                    initialization_vector: Some(build_payload_cipher_iv(
                        PayloadCipherIvOverrides {
                            bytes: Some(b"IV_ONCE!".to_vec()),
                            ..PayloadCipherIvOverrides::default()
                        },
                    )),
                    ..CipherIvViewOverrides::default()
                })),
                ..SingleUseCipherIvProductConstructorParamsOverrides::default()
            },
        )),
    };
    let expected_fresh_err = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::UnselectedIdentifier {
            identifier: CipherIdentifier::Aes256Ctr,
        },
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
            )),
            initialization_vector: Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides::default(),
            )),
        },
    });
    let expected_resume_err = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::UnselectedIdentifier {
            identifier: CipherIdentifier::Aes256Ctr,
        },
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: None,
            initialization_vector: None,
        },
    });
    assert_eq!(fresh_err, expected_fresh_err);
    assert_eq!(resume_err, expected_resume_err);
    let actual_recovered = fresh_err.into_unconsumed_single_use_inputs();
    assert!(bool::from(actual_recovered.ct_eq(&expected_recovered)));
    assert_eq!(actual_recovered, expected_recovered);

    let trace = captured.lock().expect("trace mutex");
    let rendered_trace = format!("{trace:?}");
    assert!(rendered_trace.contains("aes_256_ctr"));
    assert!(rendered_trace.contains("value_refusal"));
    assert!(rendered_trace.contains("unselected_identifier"));
    assert!(!rendered_trace.contains("RAW_32B_UNSELECTED_SECRET_BYTES"));
    assert!(!rendered_trace.contains("IV_ONCE!"));
} // call_cipher_refuses_unselected_identifier_and_recovers_single_use_inputs_with_telemetry

/// Covers: CR-01, BRANCH-CALL-RESUME-BY-KEY-REFUSED
/// Contract: when a registered member has `CipherEffectPosture::PureInProcessTransform`, `call_cipher` refuses `CipherInvocationEnvelope::ResumeByKey` fail-closed ahead of `ICipherPort::invoke` with `ValueRefusal` and `KeyPayloadMismatch`.
/// Arrange: `CipherCallDeps` registering `NeverCalledPort` (`calls == 0`), `CipherCallParams` for `Aes256Ctr`, and `CipherPortPayload` with `CipherInvocationEnvelope::ResumeByKey`.
/// Act: invoke `call_cipher` inside `TracingCaptureSubscriber`.
/// Assert: `NeverCalledPort` records `0` calls, returned error equals whole outer `CipherError(ValueRefusal, KeyPayloadMismatch, empty unconsumed inputs)`, and captured event fields record `key_payload_mismatch`.
#[test]
fn call_cipher_refuses_resume_by_key_for_pure_in_process_member() {
    // Arrange
    let calls = Arc::new(AtomicUsize::new(0));
    let mut members = CipherMemberMap::new();
    members.insert(
        CipherIdentifier::Aes256Ctr,
        Arc::new(NeverCalledPort {
            calls: calls.clone(),
        }),
    );
    let deps = build_cipher_call_deps(CipherCallDepsOverrides {
        members: Some(members),
    });
    let params = build_cipher_call_params(CipherCallParamsOverrides::default());
    let payload = build_cipher_port_payload(CipherPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CipherInvocationEnvelope::ResumeByKey),
    });
    let (subscriber, captured) = TracingCaptureSubscriber::new();

    // Act
    let err = tracing::subscriber::with_default(subscriber, || {
        call_cipher(&deps, params, payload).expect_err("ResumeByKey must be refused pre-dispatch")
    });

    // Assert
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let expected_err = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::KeyPayloadMismatch,
        unconsumed_inputs: CipherRecoveredSingleUseInputs {
            piece_group_key: None,
            initialization_vector: None,
        },
    });
    assert_eq!(err, expected_err);
    assert!(!err.has_unconsumed_single_use_inputs());
    let rendered_trace = format!("{:?}", captured.lock().expect("trace mutex"));
    assert!(rendered_trace.contains("key_payload_mismatch"));
} // call_cipher_refuses_resume_by_key_for_pure_in_process_member
