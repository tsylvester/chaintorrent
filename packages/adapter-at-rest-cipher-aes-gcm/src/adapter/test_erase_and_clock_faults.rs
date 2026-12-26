//! Unit tests for `Open`/`Erase` clock/deadline failures, `Erase` binding refusals, and idempotent zeroizing `Erase` with sibling isolation (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestCustodySubject, AtRestErasureReason,
    AtRestErasureReceiptReceiptParams, AtRestPlaintextFormDescriptor, AtRestRecoverableInput,
    DeviceCustodyRole, StageCustodyPlaintextParams,
};
use at_rest_cipher_port::error::AtRestPreEffectDisposition;
use at_rest_cipher_port::port::{AtRestCipherOutput, IAtRestCipherPort};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteError, ClockSubstituteFault,
    ClockSubstituteServiceState, SetSubstituteServiceStateParams, build_clock_port_substitute,
};
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};

use crate::error::{Aes256GcmAtRestError, Aes256GcmAtRestErrorCause};

use super::crypto_and_ports::wrap_abort_on_drop_join_handle_for_test;
use super::test_fixtures::{
    TEST_START_UNIX_MILLIS, assert_stripped_member_error, build_adapter_with_substitutes,
    default_entropy_declaration, default_monotonic_clock_declaration, erase_params_for,
    in_flight_seal_params, make_erase_payload, make_full_scope_declaration,
    make_in_flight_lease_context, make_open_payload, make_pairwise_reader_context,
    make_pairwise_session_key, make_root_keyring_context, make_seal_payload, make_secret_subject,
    make_single_use_subject, open_params_for, pairwise_seal_params, root_keyring_seal_params,
    run_current_thread_async,
};
use super::{
    Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
    build_aes_256_gcm_at_rest_cipher_adapter,
};

/// Covers: CR-07@v4, XA-10@v3, BRANCH-INVOKE-OPEN-CLOCK-TASK-OR-DEADLINE-FAILURE@v3, BRANCH-INVOKE-ERASE-CLOCK-OR-DEADLINE-FAILURE@v2
/// Contract: Open and Erase preserve inner ClockError causes under PreEffectFailure without consuming custody state or erasing key slots when the clock faults, and recover pairwise_session_key on Open.
/// Arrange: an adapter wired with a controllable ClockPortSubstitute and a sealed PairwiseReaderSync ciphertext plus a sealed HolderKeyring ciphertext.
/// Act: latch ClockSubstituteFault::SourceUnavailable, invoke Open (pairwise) and Erase (keyring), then restore Operational and verify the keyring ciphertext still Opens cleanly.
/// Assert: faulted Open and Erase return PreEffectFailure with downcast Aes256GcmAtRestError carrying ClockError source, Open recovers pairwise_session_key, and restoring Operational allows keyring Open to succeed.
#[test]
fn open_and_erase_preserve_clock_faults_without_mutating_custody_state() {
    // Arrange
    let clock_decl = default_monotonic_clock_declaration();
    let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let entropy_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(default_entropy_declaration()),
            handle_scope: None,
            initial_state: None,
        },
    ));
    let adapter = build_adapter_with_substitutes(
        make_full_scope_declaration(
            8,
            5_000,
            BTreeSet::from([
                AtRestCipherOperation::Seal,
                AtRestCipherOperation::Open,
                AtRestCipherOperation::Erase,
            ]),
        ),
        entropy_sub,
        clock_sub.clone(),
    );

    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let keyring_ctx = make_root_keyring_context(0x15);
    let sealed_keyring = match run_current_thread_async(adapter.invoke(
        root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: seed_form,
        }),
        make_seal_payload(
            TEST_START_UNIX_MILLIS,
            make_secret_subject(seed_form, vec![0x33_u8; AT_REST_AES_256_KEY_BYTES]),
            keyring_ctx.clone(),
            None,
        ),
    ))
    .expect("seal keyring")
    {
        AtRestCipherOutput::SealedCiphertext(s) => s,
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            panic!("expected SealedCiphertext")
        }
    };

    let env_form = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let pw_ctx = make_pairwise_reader_context(0x74);
    let sealed_pw = match run_current_thread_async(adapter.invoke(
        pairwise_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: env_form,
        }),
        make_seal_payload(
            TEST_START_UNIX_MILLIS,
            make_secret_subject(env_form, vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
            pw_ctx.clone(),
            Some(make_pairwise_session_key(0x55)),
        ),
    ))
    .expect("seal pairwise")
    {
        AtRestCipherOutput::SealedCiphertext(s) => s,
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            panic!("expected SealedCiphertext")
        }
    };

    let _ = clock_sub.set_service_state(SetSubstituteServiceStateParams {
        service_state: ClockSubstituteServiceState::FaultLatch(
            ClockSubstituteFault::SourceUnavailable,
        ),
    });

    // Act
    let open_err = run_current_thread_async(adapter.invoke(
        open_params_for(
            AtRestCustodyPurpose::PairwiseReaderSync,
            Some(DeviceCustodyRole::Reader),
            sealed_pw.ciphertext.form_descriptor(),
        ),
        make_open_payload(
            sealed_pw.ciphertext,
            pw_ctx,
            Some(make_pairwise_session_key(0x55)),
        ),
    ))
    .expect_err("clock fault must fail Open");

    let erase_err = run_current_thread_async(adapter.invoke(
        erase_params_for(
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            sealed_keyring.ciphertext.form_descriptor(),
            AtRestErasureReason::UpgradeRetired,
        ),
        make_erase_payload(
            sealed_keyring.ciphertext.clone(),
            keyring_ctx.clone(),
            AtRestErasureReason::UpgradeRetired,
        ),
    ))
    .expect_err("clock fault must fail Erase");

    let _ = clock_sub.set_service_state(SetSubstituteServiceStateParams {
        service_state: ClockSubstituteServiceState::Operational,
    });
    let after_restore = run_current_thread_async(adapter.invoke(
        open_params_for(
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            sealed_keyring.ciphertext.form_descriptor(),
        ),
        make_open_payload(sealed_keyring.ciphertext, keyring_ctx, None),
    ))
    .expect("key slot remained intact after failed Erase");

    // Assert
    let expected_clock_member = ClockSubstituteError::InjectedFaultTriggered {
        fault: ClockSubstituteFault::SourceUnavailable,
        operation: ClockOperationKind::MonotonicSample,
    };
    let stripped_open = assert_stripped_member_error(
        open_err,
        AtRestCipherOperation::Open,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::Clock(ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::PreEffectFailure,
            cause: ClockErrorCause::from_member_error(expected_clock_member),
        })),
        Some(AtRestRecoverableInput::PairwiseSessionKey(
            make_pairwise_session_key(0x55),
        )),
    );
    let open_member = stripped_open
        .downcast_member_source::<Aes256GcmAtRestError>()
        .expect("downcast Open clock error");
    let open_clock = open_member
        .source()
        .and_then(|s| s.downcast_ref::<ClockError>())
        .expect("Open Error::source must expose ClockError");
    assert_eq!(
        open_clock.downcast_member_source::<ClockSubstituteError>(),
        Some(&expected_clock_member)
    );

    let stripped_erase = assert_stripped_member_error(
        erase_err,
        AtRestCipherOperation::Erase,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::Clock(ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::PreEffectFailure,
            cause: ClockErrorCause::from_member_error(expected_clock_member),
        })),
        None,
    );
    let erase_member = stripped_erase
        .downcast_member_source::<Aes256GcmAtRestError>()
        .expect("downcast Erase clock error");
    let erase_clock = erase_member
        .source()
        .and_then(|s| s.downcast_ref::<ClockError>())
        .expect("Erase Error::source must expose ClockError");
    assert_eq!(
        erase_clock.downcast_member_source::<ClockSubstituteError>(),
        Some(&expected_clock_member)
    );
    assert!(matches!(
        after_restore,
        AtRestCipherOutput::OpenedPlaintext(_)
    ));
} // open_and_erase_preserve_clock_faults_without_mutating_custody_state

/// Covers: CR-07@v4, IW-05@v3, XA-10@v3, BRANCH-INVOKE-ERASE-VALIDATION-OR-BINDING-REFUSAL@v2, BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2
/// Contract: Erase fails closed on binding mismatch or untracked ciphertext without disturbing active slots, and on valid tracked ciphertexts idempotently zeroizes the target key slot while keeping sibling keyring entries openable.
/// Arrange: an adapter holding two sealed HolderKeyringRootEvm ciphertexts (A and B) plus a second untracked adapter.
/// Act: invoke Erase on A with wrong AAD context (binding refusal), Erase on A on the untracked adapter (untracked refusal), then Erase A twice on the owning adapter and invoke Open on A and B.
/// Assert: binding refusal returns KeySlotBindingMismatch, untracked returns ManagedKeySlotUnavailable, both Erases of A succeed with key_material_zeroized == true, subsequent Open of A fails with ManagedKeySlotUnavailable, and Open of sibling B succeeds.
#[test]
fn erase_refuses_invalid_binding_and_idempotently_zeroizes_target_preserving_siblings() {
    // Arrange
    let decl = make_full_scope_declaration(
        8,
        5_000,
        BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
            AtRestCipherOperation::Erase,
        ]),
    );
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(decl.clone()),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let other_adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(decl),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let seal_params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: seed_form,
    });
    let ctx_a = make_root_keyring_context(0x11);
    let ctx_b = make_root_keyring_context(0x22);

    let sealed_a = match run_current_thread_async(adapter.invoke(
        seal_params.clone(),
        make_seal_payload(
            TEST_START_UNIX_MILLIS,
            make_secret_subject(seed_form, vec![0xAA_u8; AT_REST_AES_256_KEY_BYTES]),
            ctx_a.clone(),
            None,
        ),
    ))
    .expect("seal A")
    {
        AtRestCipherOutput::SealedCiphertext(s) => s,
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            panic!("expected SealedCiphertext")
        }
    };
    let sealed_b = match run_current_thread_async(adapter.invoke(
        seal_params,
        make_seal_payload(
            TEST_START_UNIX_MILLIS,
            make_secret_subject(seed_form, vec![0xBB_u8; AT_REST_AES_256_KEY_BYTES]),
            ctx_b.clone(),
            None,
        ),
    ))
    .expect("seal B")
    {
        AtRestCipherOutput::SealedCiphertext(s) => s,
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            panic!("expected SealedCiphertext")
        }
    };

    let reason = AtRestErasureReason::UpgradeRetired;
    let erase_params_a = erase_params_for(
        AtRestCustodyPurpose::HolderKeyring,
        Some(DeviceCustodyRole::Root),
        sealed_a.ciphertext.form_descriptor(),
        reason,
    );

    // Act
    let err_aad = run_current_thread_async(adapter.invoke(
        erase_params_a.clone(),
        make_erase_payload(sealed_a.ciphertext.clone(), ctx_b.clone(), reason),
    ))
    .expect_err("wrong AAD context on Erase must refuse");

    let err_untracked = run_current_thread_async(other_adapter.invoke(
        erase_params_a.clone(),
        make_erase_payload(sealed_a.ciphertext.clone(), ctx_a.clone(), reason),
    ))
    .expect_err("untracked ciphertext on Erase must refuse");

    let first_erase = run_current_thread_async(adapter.invoke(
        erase_params_a.clone(),
        make_erase_payload(sealed_a.ciphertext.clone(), ctx_a.clone(), reason),
    ))
    .expect("first Erase succeeds");

    let second_erase = run_current_thread_async(adapter.invoke(
        erase_params_a,
        make_erase_payload(sealed_a.ciphertext.clone(), ctx_a.clone(), reason),
    ))
    .expect("second idempotent Erase succeeds");

    let open_a_after_erase = run_current_thread_async(adapter.invoke(
        open_params_for(
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            sealed_a.ciphertext.form_descriptor(),
        ),
        make_open_payload(sealed_a.ciphertext, ctx_a, None),
    ))
    .expect_err("Open of erased ciphertext A must refuse");

    let open_b_after_erase = run_current_thread_async(adapter.invoke(
        open_params_for(
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            sealed_b.ciphertext.form_descriptor(),
        ),
        make_open_payload(sealed_b.ciphertext, ctx_b, None),
    ))
    .expect("Open of sibling ciphertext B must still succeed");

    // Assert
    let _ = assert_stripped_member_error(
        err_aad,
        AtRestCipherOperation::Erase,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
            expected_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            actual_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        None,
    );
    let _ = assert_stripped_member_error(
        err_untracked,
        AtRestCipherOperation::Erase,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable {
            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        None,
    );
    for out in [first_erase, second_erase] {
        let AtRestCipherOutput::ErasureConfirmed(erased) = out else {
            panic!("expected ErasureConfirmed");
        };
        let receipt_view = erased
            .erasure_receipt
            .decode_receipt(AtRestErasureReceiptReceiptParams {
                accepted_form: erased.erasure_receipt.form_descriptor(),
            })
            .expect("erasure receipt decodes");
        assert!(receipt_view.key_material_zeroized);
        assert_eq!(receipt_view.erasure_reason, reason);
    }
    let _ = assert_stripped_member_error(
        open_a_after_erase,
        AtRestCipherOperation::Open,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable {
            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        None,
    );
    let AtRestCipherOutput::OpenedPlaintext(opened_b) = open_b_after_erase else {
        panic!("expected OpenedPlaintext for sibling B");
    };
    let AtRestCustodySubject::SecretBuffer(secret_b) = opened_b.subject else {
        panic!("expected SecretBuffer for sibling B");
    };
    assert_eq!(
        secret_b.expose_secret_bytes(),
        vec![0xBB_u8; AT_REST_AES_256_KEY_BYTES].as_slice()
    );
} // erase_refuses_invalid_binding_and_idempotently_zeroizes_target_preserving_siblings

struct SetBoolOnDrop(Arc<AtomicBool>);

impl Drop for SetBoolOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Covers: CR-07@v4, BRANCH-INVOKE-SEAL-INNER-PORT-CRYPTO-OR-DEADLINE-FAILURE@v3, BRANCH-INVOKE-OPEN-CLOCK-TASK-OR-DEADLINE-FAILURE@v3
/// Contract: dropping AbortOnDropJoinHandle aborts its wrapped JoinHandle immediately, and dropping in-flight Seal or single-use Open futures suspended on spawn_blocking aborts their blocking crypto tasks and leaves zero partial custody state without waiting on real time.
/// Arrange: a current-thread Tokio runtime bounded to max_blocking_threads(1), a pending task holding a drop-flag for AbortOnDropJoinHandle, an empty adapter for Seal drop-cancel, and an adapter holding one sealed single-use InFlightLease ciphertext for Open drop-cancel.
/// Act: (1) poll and drop AbortOnDropJoinHandle and yield once; (2) occupy the sole blocking thread via an in-memory channel, poll an in-flight Seal future once (Pending) and drop it; (3) poll an in-flight single-use Open future once (Pending) and drop it; (4) release and await the blocker, then Open the single-use ciphertext cleanly.
/// Assert: the wrapped task's drop-flag flips true on guard drop, both in-flight Seal and Open futures poll Pending before drop, the Seal adapter retains 0 active key slots and 0 tracked custody records, and the subsequent single-use Open succeeds with the exact original plaintext bytes.
#[test]
fn seal_and_open_future_drop_abort_blocking_tasks_without_mutating_custody_state() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .expect("single-blocking-thread current-thread runtime builds");
    let decl = make_full_scope_declaration(
        8,
        5_000,
        BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
            AtRestCipherOperation::Erase,
        ]),
    );
    let seal_adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(decl.clone()),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let open_adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(decl),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let su_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let su_bytes = vec![0x5A_u8; AT_REST_AES_256_KEY_BYTES];
    let su_ctx = make_in_flight_lease_context(0);
    let su_subject = make_single_use_subject(su_secret_form, su_bytes.clone());
    let su_seal_params = in_flight_seal_params(su_subject.form_descriptor());

    let sealed_su = match rt
        .block_on(open_adapter.invoke(
            su_seal_params.clone(),
            make_seal_payload(TEST_START_UNIX_MILLIS, su_subject, su_ctx.clone(), None),
        ))
        .expect("single-use Seal succeeds before Open drop-cancel test")
    {
        AtRestCipherOutput::SealedCiphertext(s) => s,
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            panic!("expected SealedCiphertext")
        }
    };
    let su_ct_form = sealed_su.ciphertext.form_descriptor();
    let su_open_params = open_params_for(AtRestCustodyPurpose::InFlightLease, None, su_ct_form);

    // Act
    let (guard_aborted, seal_pending, open_pending, seal_debug, opened_after_drop) =
        rt.block_on(async {
            let aborted_flag = Arc::new(AtomicBool::new(false));
            let drop_guard = SetBoolOnDrop(Arc::clone(&aborted_flag));
            let pending_handle = tokio::task::spawn(async move {
                let _keep = drop_guard;
                std::future::pending::<()>().await;
            });
            {
                let mut guarded = pin!(wrap_abort_on_drop_join_handle_for_test(pending_handle));
                let first = std::future::poll_fn(|cx| Poll::Ready(guarded.as_mut().poll(cx))).await;
                assert!(first.is_pending());
            }
            tokio::task::yield_now().await;
            let guard_aborted = aborted_flag.load(Ordering::SeqCst);

            let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            });
            started_rx
                .recv()
                .expect("blocker entered the sole blocking thread");

            let seal_pending = {
                let mut seal_fut = seal_adapter.invoke(
                    su_seal_params,
                    make_seal_payload(
                        TEST_START_UNIX_MILLIS,
                        make_single_use_subject(su_secret_form, su_bytes.clone()),
                        su_ctx.clone(),
                        None,
                    ),
                );
                let first =
                    std::future::poll_fn(|cx| Poll::Ready(seal_fut.as_mut().poll(cx))).await;
                let is_pending = first.is_pending();
                drop(seal_fut);
                is_pending
            };

            let open_pending = {
                let mut open_fut = open_adapter.invoke(
                    su_open_params.clone(),
                    make_open_payload(sealed_su.ciphertext.clone(), su_ctx.clone(), None),
                );
                let first =
                    std::future::poll_fn(|cx| Poll::Ready(open_fut.as_mut().poll(cx))).await;
                let is_pending = first.is_pending();
                drop(open_fut);
                is_pending
            };

            drop(release_tx);
            blocker.await.expect("blocking thread released cleanly");

            let seal_debug = format!("{seal_adapter:?}");
            let opened_after_drop = open_adapter
                .invoke(
                    su_open_params,
                    make_open_payload(sealed_su.ciphertext, su_ctx, None),
                )
                .await
                .expect("single-use ciphertext must remain unclaimed after dropped Open");
            (
                guard_aborted,
                seal_pending,
                open_pending,
                seal_debug,
                opened_after_drop,
            )
        });

    // Assert
    assert!(guard_aborted);
    assert!(seal_pending);
    assert!(open_pending);
    assert!(seal_debug.contains("active_managed_key_slots: 0"));
    assert!(seal_debug.contains("tracked_custody_records: 0"));
    let AtRestCipherOutput::OpenedPlaintext(opened) = opened_after_drop else {
        panic!("expected OpenedPlaintext");
    };
    let staged = opened
        .subject
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: su_ct_form.plaintext_form(),
            context_form: su_ct_form.context_form(),
        })
        .expect("opened single-use subject stages cleanly");
    assert_eq!(staged.expose_secret_bytes(), su_bytes.as_slice());
} // seal_and_open_future_drop_abort_blocking_tasks_without_mutating_custody_state
