//! Unit tests for `Seal` inner-port fault preservation, entropy validation, monotonic clock regression, operational deadline expiry, commit refusal, and success paths (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCipherOperation,
    AtRestCustodyPurpose, AtRestPlaintextFormDescriptor, AtRestRecoverableInput, DeviceCustodyRole,
};
use at_rest_cipher_port::error::AtRestPreEffectDisposition;
use at_rest_cipher_port::port::{AtRestCipherOutput, AtRestSealInput, IAtRestCipherPort};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
    SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use clock_port::declaration::{
    ClockOperationKind, ClockTimestampForm, ClockTimestampProduct, ClockTimestampView,
    EncodeClockTimestampParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port::{
    ClockCallFuture, ClockPortParams, ClockPortPayload, ClockPortReturn, IClockPort,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteError, ClockSubstituteFault,
    ClockSubstituteServiceState, build_clock_port_substitute,
};
use entropy_port::declaration::{
    EncodeEntropyDrawParams, EntropyDrawFormDescriptor, EntropyDrawProduct, EntropyDrawView,
    EntropyOutput,
};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorCause, EntropyErrorConstructorParams,
};
use entropy_port::port::{EntropyCallFuture, EntropyPortParams, EntropyPortPayload, IEntropyPort};
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteFaultKind,
    EntropySubstituteInitialState, EntropySubstituteMemberError, build_entropy_port_substitute,
};

use crate::declaration::{
    Aes256GcmAtRestDeclarationOverrides, build_aes_256_gcm_at_rest_declaration,
};
use crate::error::{Aes256GcmAtRestError, Aes256GcmAtRestErrorCause};
use crate::settings::{Aes256GcmAtRestSettingsOverrides, build_aes_256_gcm_at_rest_settings};

use super::operations::commit_sealed_subject_for_test;
use super::test_fixtures::{
    TEST_START_UNIX_MILLIS, assert_stripped_member_error, build_adapter_with_substitutes,
    clock_deps_from_port, default_entropy_declaration, default_monotonic_clock_declaration,
    entropy_deps_from_port, in_flight_seal_params, make_full_scope_declaration,
    make_in_flight_lease_context, make_pairwise_reader_context, make_pairwise_session_key,
    make_seal_payload, make_secret_subject, make_single_use_subject, pairwise_seal_params,
    run_current_thread_async,
};
use super::{
    Aes256GcmAtRestCipherAdapter, Aes256GcmAtRestCipherAdapterConstructorParams,
    Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
    build_aes_256_gcm_at_rest_cipher_adapter,
};

struct AllZeroEntropyPort;

impl IEntropyPort for AllZeroEntropyPort {
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        _payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        let len = params.plan_params.draw_byte_length;
        Box::pin(async move {
            let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: len,
                },
                secret_bytes: vec![0_u8; len],
            })
            .expect("zero secret wrapper builds");
            let product = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
                form_descriptor: EntropyDrawFormDescriptor::SecretRandomBytes {
                    draw_byte_length: len,
                },
                view: EntropyDrawView { random_bytes },
            })
            .expect("draw product encodes");
            Ok(EntropyOutput {
                random_bytes: product,
            })
        })
    }
}

struct MismatchedWidthEntropyPort;

impl IEntropyPort for MismatchedWidthEntropyPort {
    fn invoke<'a>(
        &'a self,
        _params: EntropyPortParams,
        _payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        Box::pin(async move {
            let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 16,
                },
                secret_bytes: vec![0x77_u8; 16],
            })
            .expect("16-byte secret wrapper builds");
            let product = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
                form_descriptor: EntropyDrawFormDescriptor::SecretRandomBytes {
                    draw_byte_length: 16,
                },
                view: EntropyDrawView { random_bytes },
            })
            .expect("draw product encodes");
            Ok(EntropyOutput {
                random_bytes: product,
            })
        })
    }
}

struct RegressingMonotonicClockPort {
    calls: AtomicUsize,
}

impl IClockPort for RegressingMonotonicClockPort {
    fn read(&self, _params: ClockPortParams, _payload: ClockPortPayload) -> ClockPortReturn {
        let call_num = self.calls.fetch_add(1, Ordering::SeqCst);
        let monotonic_millis = if call_num == 0 { 5_000 } else { 4_999 };
        Ok(ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::Monotonic,
            view: ClockTimestampView::Monotonic { monotonic_millis },
        })
        .expect("monotonic timestamp encodes"))
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        let result = self.read(params, payload);
        Box::pin(std::future::ready(result))
    }
}

/// Covers: CR-07@v4, XA-10@v3, BRANCH-INVOKE-SEAL-INNER-PORT-CRYPTO-OR-DEADLINE-FAILURE@v3
/// Contract: Seal preserves inner EntropyError and ClockError chains unchanged, rejects all-zero/mismatched entropy, refuses monotonic clock regression, and enforces call_deadline_millis — all with PreEffectFailure and intact recoverable input.
/// Arrange: six adapters wired with (1) AlwaysUnavailable EntropyPortSubstitute, (2) FaultLatch(SourceUnavailable) ClockPortSubstitute, (3) AllZeroEntropyPort, (4) MismatchedWidthEntropyPort, (5) RegressingMonotonicClockPort, and (6) ClockPortSubstitute auto-stepping 50ms over a 10ms call_deadline_millis.
/// Act: invoke Seal on each adapter with a single-use InFlightLease subject.
/// Assert: each fails with PreEffectFailure, exact expected Aes256GcmAtRestErrorKind / preserved inner EntropyError or ClockError Error::source chain, and intact recoverable single-use subject.
#[test]
fn seal_preserves_inner_faults_and_enforces_entropy_clock_and_deadline_guards() {
    // Arrange
    let base_decl = make_full_scope_declaration(
        4,
        5_000,
        BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
            AtRestCipherOperation::Erase,
        ]),
    );
    let tight_deadline_decl = make_full_scope_declaration(
        4,
        10,
        BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
            AtRestCipherOperation::Erase,
        ]),
    );
    let clock_decl = default_monotonic_clock_declaration();

    let entropy_fault_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(default_entropy_declaration()),
            handle_scope: None,
            initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
        },
    ));
    let healthy_clock =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(clock_decl.clone()),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let adapter_entropy_err =
        build_adapter_with_substitutes(base_decl.clone(), entropy_fault_sub, healthy_clock);

    let healthy_entropy = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(default_entropy_declaration()),
            handle_scope: None,
            initial_state: None,
        },
    ));
    let clock_fault_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(clock_decl.clone()),
            initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::SourceUnavailable,
            )),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let adapter_clock_err = build_adapter_with_substitutes(
        base_decl.clone(),
        Arc::clone(&healthy_entropy),
        clock_fault_sub,
    );

    let adapter_zero_entropy =
        Aes256GcmAtRestCipherAdapter::try_new(Aes256GcmAtRestCipherAdapterConstructorParams {
            declaration: base_decl.clone(),
            entropy_declaration: default_entropy_declaration(),
            entropy_call_deps: entropy_deps_from_port(Arc::new(AllZeroEntropyPort)),
            clock_call_deps: clock_deps_from_port(
                clock_decl.clone(),
                Box::new(build_clock_port_substitute(
                    ClockPortSubstituteConstructorParamsOverrides {
                        declaration: Some(clock_decl.clone()),
                        ..ClockPortSubstituteConstructorParamsOverrides::default()
                    },
                )),
            ),
        })
        .expect("adapter with AllZeroEntropyPort");

    let adapter_bad_len_entropy =
        Aes256GcmAtRestCipherAdapter::try_new(Aes256GcmAtRestCipherAdapterConstructorParams {
            declaration: base_decl.clone(),
            entropy_declaration: default_entropy_declaration(),
            entropy_call_deps: entropy_deps_from_port(Arc::new(MismatchedWidthEntropyPort)),
            clock_call_deps: clock_deps_from_port(
                clock_decl.clone(),
                Box::new(build_clock_port_substitute(
                    ClockPortSubstituteConstructorParamsOverrides {
                        declaration: Some(clock_decl.clone()),
                        ..ClockPortSubstituteConstructorParamsOverrides::default()
                    },
                )),
            ),
        })
        .expect("adapter with MismatchedWidthEntropyPort");

    let healthy_entropy_dyn: Arc<dyn IEntropyPort> =
        Arc::<entropy_port::port_substitute::EntropyPortSubstitute>::clone(&healthy_entropy);
    let adapter_regressing_clock =
        Aes256GcmAtRestCipherAdapter::try_new(Aes256GcmAtRestCipherAdapterConstructorParams {
            declaration: base_decl,
            entropy_declaration: default_entropy_declaration(),
            entropy_call_deps: entropy_deps_from_port(healthy_entropy_dyn),
            clock_call_deps: clock_deps_from_port(
                clock_decl.clone(),
                Box::new(RegressingMonotonicClockPort {
                    calls: AtomicUsize::new(0),
                }),
            ),
        })
        .expect("adapter with RegressingMonotonicClockPort");

    let slow_clock_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(clock_decl),
            auto_step_millis: Some(50),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let adapter_deadline =
        build_adapter_with_substitutes(tight_deadline_decl, healthy_entropy, slow_clock_sub);

    let run_one = |adapter: &Aes256GcmAtRestCipherAdapter| {
        let secret_form = SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        };
        let subject =
            make_single_use_subject(secret_form, vec![0x99_u8; AT_REST_AES_256_KEY_BYTES]);
        let params = in_flight_seal_params(subject.form_descriptor());
        let payload = make_seal_payload(
            TEST_START_UNIX_MILLIS,
            subject,
            make_in_flight_lease_context(0),
            None,
        );
        run_current_thread_async(adapter.invoke(params, payload))
            .expect_err("faulting adapter must fail Seal")
    };
    let expected_recoverable = || {
        Some(AtRestRecoverableInput::CustodySubject(
            make_single_use_subject(
                SecretFormDescriptor::WrappingKey {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
                vec![0x99_u8; AT_REST_AES_256_KEY_BYTES],
            ),
        ))
    };

    // Act
    let err_entropy = run_one(&adapter_entropy_err);
    let err_clock = run_one(&adapter_clock_err);
    let err_zero = run_one(&adapter_zero_entropy);
    let err_len = run_one(&adapter_bad_len_entropy);
    let err_regress = run_one(&adapter_regressing_clock);
    let err_deadline = run_one(&adapter_deadline);

    // Assert
    let expected_entropy_member = EntropySubstituteMemberError::InjectedFault {
        fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        call_index: 0,
    };
    let stripped_entropy = assert_stripped_member_error(
        err_entropy,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::Entropy(EntropyError::new(EntropyErrorConstructorParams {
            disposition: EntropyDisposition::PreEffectFailure,
            cause: EntropyErrorCause::member_source(expected_entropy_member),
        })),
        expected_recoverable(),
    );
    let m_entropy = stripped_entropy
        .downcast_member_source::<Aes256GcmAtRestError>()
        .expect("downcast entropy error");
    let inner_entropy = m_entropy
        .source()
        .and_then(|s| s.downcast_ref::<EntropyError>())
        .expect("Error::source must expose EntropyError");
    assert_eq!(m_entropy.inner_entropy_error(), Some(inner_entropy));
    assert_eq!(
        inner_entropy.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&expected_entropy_member)
    );

    let expected_clock_member = ClockSubstituteError::InjectedFaultTriggered {
        fault: ClockSubstituteFault::SourceUnavailable,
        operation: ClockOperationKind::MonotonicSample,
    };
    let stripped_clock = assert_stripped_member_error(
        err_clock,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::Clock(ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::PreEffectFailure,
            cause: ClockErrorCause::from_member_error(expected_clock_member),
        })),
        expected_recoverable(),
    );
    let m_clock = stripped_clock
        .downcast_member_source::<Aes256GcmAtRestError>()
        .expect("downcast clock error");
    let inner_clock = m_clock
        .source()
        .and_then(|s| s.downcast_ref::<ClockError>())
        .expect("Error::source must expose ClockError");
    assert_eq!(m_clock.inner_clock_error(), Some(inner_clock));
    assert_eq!(
        inner_clock.downcast_member_source::<ClockSubstituteError>(),
        Some(&expected_clock_member)
    );

    let _ = assert_stripped_member_error(
        err_zero,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 12 },
        expected_recoverable(),
    );
    let _ = assert_stripped_member_error(
        err_len,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength {
            expected_bytes: 12,
            actual_bytes: 16,
        },
        expected_recoverable(),
    );
    let _ = assert_stripped_member_error(
        err_regress,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::NonMonotonicClockSample {
            started_monotonic_millis: 5_000,
            observed_monotonic_millis: 4_999,
        },
        expected_recoverable(),
    );
    let _ = assert_stripped_member_error(
        err_deadline,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
            call_deadline_millis: 10,
            elapsed_millis: 50,
        },
        expected_recoverable(),
    );
} // seal_preserves_inner_faults_and_enforces_entropy_clock_and_deadline_guards

/// Covers: CR-07@v4, BRANCH-INVOKE-SEAL-COMMIT-REFUSAL
/// Contract: when commit_after_seal returns Err(commit_error), Seal reassembles AtRestRecoverableInput with any pairwise_session_key, wraps PortDeclaration under ValueRefusal, and leaves zero ledger state mutated.
/// Arrange: an AtRestSealInput holding a MemoryOnly DecryptedCredential subject paired with a pairwise session key.
/// Act: invoke commit_sealed_subject_for_test.
/// Assert: returns Err(AtRestCipherError) with ValueRefusal, downcast Aes256GcmAtRestError carrying PortDeclaration, and split_unconsumed_input returning both subject and pairwise_session_key intact.
#[test]
fn seal_commit_refusal_preserves_recoverable_input_without_mutating_ledger() {
    // Arrange
    let mem_only_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let seal_input = AtRestSealInput {
        subject: make_secret_subject(mem_only_form, vec![0x66_u8; AT_REST_AES_256_KEY_BYTES]),
        context: make_pairwise_reader_context(0x42),
        pairwise_session_key: Some(make_pairwise_session_key(0x55)),
    };

    // Act
    let err = commit_sealed_subject_for_test(seal_input)
        .expect_err("MemoryOnly commit_after_seal must refuse");

    // Assert
    let _ = assert_stripped_member_error(
        err,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::PortDeclaration(AtRestCipherDeclarationError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        )),
        Some(AtRestRecoverableInput::SubjectWithPairwise {
            subject: make_secret_subject(mem_only_form, vec![0x66_u8; AT_REST_AES_256_KEY_BYTES]),
            pairwise_session_key: make_pairwise_session_key(0x55),
        }),
    );
} // seal_commit_refusal_preserves_recoverable_input_without_mutating_ledger

/// Covers: CR-07@v4, IW-05@v3, XA-10@v3, BRANCH-INVOKE-SEAL-SUCCESS@v2
/// Contract: Seal succeeds across HolderManagedSlot (emitting SingleUseCommitReceipt for single-use subjects and None for multi-use subjects) and PairwiseReaderSync-only scopes with max_managed_key_slots == 0 without allocating any managed key slot.
/// Arrange: a full-scope adapter for single-use InFlightLease plus a PairwiseReaderSync-only adapter with max_managed_key_slots == 0 and a clock auto-stepping 3ms per sample.
/// Act: invoke Seal on both adapters and inspect ciphertext receipt, commit receipt, completed_at_unix_millis, and Debug active_managed_key_slots.
/// Assert: single-use Seal emits Some(DurableStoreCustody) commit receipt and completed_at_unix_millis == start + 3; PairwiseReaderSync-only Seal succeeds with active_managed_key_slots == 0 and tracked_custody_records == 1.
#[test]
fn seal_succeeds_for_managed_single_use_and_zero_slot_pairwise_scope() {
    // Arrange
    let clock_decl = default_monotonic_clock_declaration();
    let stepping_clock =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(clock_decl),
            auto_step_millis: Some(3),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let entropy_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(default_entropy_declaration()),
            handle_scope: None,
            initial_state: None,
        },
    ));
    let full_adapter = build_adapter_with_substitutes(
        make_full_scope_declaration(
            4,
            5_000,
            BTreeSet::from([
                AtRestCipherOperation::Seal,
                AtRestCipherOperation::Open,
                AtRestCipherOperation::Erase,
            ]),
        ),
        entropy_sub,
        stepping_clock,
    );

    let pairwise_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
        max_managed_key_slots: Some(0),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let pairwise_decl =
        build_aes_256_gcm_at_rest_declaration(Aes256GcmAtRestDeclarationOverrides {
            settings: Some(pairwise_settings),
            ..Aes256GcmAtRestDeclarationOverrides::default()
        });
    let pairwise_adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(pairwise_decl),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    let su_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let su_subject =
        make_single_use_subject(su_secret_form, vec![0xAB_u8; AT_REST_AES_256_KEY_BYTES]);
    let su_params = in_flight_seal_params(su_subject.form_descriptor());
    let su_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        su_subject,
        make_in_flight_lease_context(0),
        None,
    );

    let env_form = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let pw_params = pairwise_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: env_form,
    });
    let pw_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        make_secret_subject(env_form, vec![0xCD_u8; AT_REST_AES_256_KEY_BYTES]),
        make_pairwise_reader_context(0x74),
        Some(make_pairwise_session_key(0xEF)),
    );

    // Act
    let su_out = run_current_thread_async(full_adapter.invoke(su_params, su_payload))
        .expect("single-use Seal succeeds");
    let pw_out = run_current_thread_async(pairwise_adapter.invoke(pw_params, pw_payload))
        .expect("PairwiseReaderSync-only Seal with 0 managed slots succeeds");
    let pw_debug = format!("{pairwise_adapter:?}");

    // Assert
    let AtRestCipherOutput::SealedCiphertext(su_sealed) = su_out else {
        panic!("expected SealedCiphertext output");
    };
    let commit_receipt = su_sealed
        .single_use_commit_receipt
        .expect("single-use Seal must emit SingleUseCommitReceipt");
    assert_eq!(
        commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        su_sealed.completed_at_unix_millis,
        TEST_START_UNIX_MILLIS + 3
    );

    let AtRestCipherOutput::SealedCiphertext(pw_sealed) = pw_out else {
        panic!("expected SealedCiphertext output");
    };
    assert!(pw_sealed.single_use_commit_receipt.is_none());
    assert!(pw_debug.contains("active_managed_key_slots: 0"));
    assert!(pw_debug.contains("tracked_custody_records: 1"));
} // seal_succeeds_for_managed_single_use_and_zero_slot_pairwise_scope
