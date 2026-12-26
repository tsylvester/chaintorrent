//! Unit tests for `Open` single-use claim-once concurrency, cross-device `Root`-to-`Reader` pairwise open (`IW-05`), and AEAD/AAD/nonce tampering and unavailable key-slot refusals (`CR-07`).

use std::collections::BTreeSet;
use std::sync::Arc;

use at_rest_cipher_port::declaration::{
    AES_256_GCM_TAG_BYTES, AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation,
    AtRestCiphertextConstructorParams, AtRestCiphertextProduct, AtRestCiphertextReceiptParams,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestCustodySubject,
    AtRestPlaintextFormDescriptor, AtRestRecoverableInput, DeviceCustodyRole,
    StageCustodyPlaintextParams,
};
use at_rest_cipher_port::error::{AtRestLiveRefusalDetail, AtRestPreEffectDisposition};
use at_rest_cipher_port::port::{AtRestCipherOutput, IAtRestCipherPort};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use crate::declaration::{
    Aes256GcmAtRestDeclarationOverrides, build_aes_256_gcm_at_rest_declaration,
};
use crate::error::Aes256GcmAtRestErrorCause;
use crate::settings::{Aes256GcmAtRestSettingsOverrides, build_aes_256_gcm_at_rest_settings};

use super::test_fixtures::{
    TEST_START_UNIX_MILLIS, assert_stripped_member_error, assert_stripped_refusal_error,
    in_flight_seal_params, make_full_scope_declaration, make_in_flight_lease_context,
    make_open_payload, make_pairwise_reader_context, make_pairwise_session_key,
    make_root_keyring_context, make_seal_payload, make_secret_subject, make_single_use_subject,
    open_params_for, pairwise_seal_params, root_keyring_seal_params, run_current_thread_async,
};
use super::{
    Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
    build_aes_256_gcm_at_rest_cipher_adapter,
};

/// Covers: CR-07@v3, XA-10@v3, BRANCH-INVOKE-OPEN-ALREADY-CLAIMED-SINGLE-USE@v2, BRANCH-INVOKE-OPEN-SUCCESS@v2
/// Contract: concurrent and sequential Open calls against a single-use sealed ciphertext admit exactly one claim reconstructing the original secret bytes and reject every subsequent or racing claim with ValueRefusal and AlreadyClaimedSingleUseOutput.
/// Arrange: an Arc-wrapped adapter with a sealed single-use InFlightLease secret carrying sentinel bytes [0x5C; 32].
/// Act: spawn two concurrent Open tasks on a Tokio runtime, await both, and then invoke a third sequential Open.
/// Assert: among the two concurrent Opens, exactly one returns Ok(OpenedPlaintext) matching [0x5C; 32] and the other returns Err(ValueRefusal, AlreadyClaimedSingleUseOutput); the third sequential Open also returns AlreadyClaimedSingleUseOutput.
#[test]
fn open_enforces_single_use_claim_once_sequentially_and_concurrently() {
    // Arrange
    let adapter = Arc::new(build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(make_full_scope_declaration(
                8,
                5_000,
                BTreeSet::from([
                    AtRestCipherOperation::Seal,
                    AtRestCipherOperation::Open,
                    AtRestCipherOperation::Erase,
                ]),
            )),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    ));
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let expected_bytes = vec![0x5C_u8; AT_REST_AES_256_KEY_BYTES];
    let subject = make_single_use_subject(secret_form, expected_bytes.clone());
    let plaintext_form = subject.form_descriptor();
    let context = make_in_flight_lease_context(0);
    let seal_out = run_current_thread_async(adapter.invoke(
        in_flight_seal_params(plaintext_form),
        make_seal_payload(TEST_START_UNIX_MILLIS, subject, context.clone(), None),
    ))
    .expect("single-use Seal succeeds");
    let AtRestCipherOutput::SealedCiphertext(sealed) = seal_out else {
        panic!("expected SealedCiphertext");
    };
    let sealed_context_form = sealed.ciphertext.form_descriptor().context_form();
    let open_params = open_params_for(
        AtRestCustodyPurpose::InFlightLease,
        None,
        sealed.ciphertext.form_descriptor(),
    );

    // Act
    let (first_res, second_res) =
        run_current_thread_async(async {
            let a1 = Arc::clone(&adapter);
            let a2 = Arc::clone(&adapter);
            let p1 = open_params.clone();
            let p2 = open_params.clone();
            let c1 = sealed.ciphertext.clone();
            let c2 = sealed.ciphertext.clone();
            let ctx1 = context.clone();
            let ctx2 = context.clone();
            let t1 = tokio::task::spawn(async move {
                a1.invoke(p1, make_open_payload(c1, ctx1, None)).await
            });
            let t2 = tokio::task::spawn(async move {
                a2.invoke(p2, make_open_payload(c2, ctx2, None)).await
            });
            (
                t1.await.expect("task 1 joins"),
                t2.await.expect("task 2 joins"),
            )
        });
    let third_err = run_current_thread_async(adapter.invoke(
        open_params,
        make_open_payload(sealed.ciphertext, context, None),
    ))
    .expect_err("third sequential Open must refuse");

    // Assert
    let (ok_out, race_err) = match (first_res, second_res) {
        (Ok(ok), Err(err)) | (Err(err), Ok(ok)) => (ok, err),
        (Ok(_), Ok(_)) => panic!("two concurrent Opens must never both succeed"),
        (Err(e1), Err(e2)) => panic!("one concurrent Open must succeed: {e1}; {e2}"),
    };
    let AtRestCipherOutput::OpenedPlaintext(opened) = ok_out else {
        panic!("expected OpenedPlaintext");
    };
    let staged = opened
        .subject
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: plaintext_form,
            context_form: sealed_context_form,
        })
        .expect("opened subject stages cleanly");
    assert_eq!(staged.expose_secret_bytes(), expected_bytes.as_slice());

    for err in [race_err, third_err] {
        assert_stripped_refusal_error(
            err,
            AtRestCipherOperation::Open,
            AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
            None,
        );
    }
} // open_enforces_single_use_claim_once_sequentially_and_concurrently

/// Covers: CR-07@v3, IW-05@v3, XA-10@v3, BRANCH-INVOKE-OPEN-SUCCESS@v2
/// Contract: Open supports repeated multi-use HolderKeyring decryption and cross-device Root-to-Reader PairwiseReaderSync decryption on an independent Reader adapter instance that never executed Seal.
/// Arrange: a Root/full-scope sealing adapter and an independent Reader-only PairwiseReaderSync adapter with max_managed_key_slots == 0.
/// Act: seal a RecipientEnvelopeSecret on the sealing adapter under a shared pairwise session key, then open the ciphertext twice on the separate Reader adapter instance.
/// Assert: both cross-device Opens succeed and reconstruct the exact original RecipientEnvelopeSecret bytes.
#[test]
fn open_supports_cross_device_root_to_reader_pairwise_decryption() {
    // Arrange
    let root_sealer = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(make_full_scope_declaration(
                4,
                5_000,
                BTreeSet::from([
                    AtRestCipherOperation::Seal,
                    AtRestCipherOperation::Open,
                    AtRestCipherOperation::Erase,
                ]),
            )),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let reader_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
        allowed_operations: Some(BTreeSet::from([AtRestCipherOperation::Open])),
        max_managed_key_slots: Some(0),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let reader_decl = build_aes_256_gcm_at_rest_declaration(Aes256GcmAtRestDeclarationOverrides {
        settings: Some(reader_settings),
        ..Aes256GcmAtRestDeclarationOverrides::default()
    });
    let reader_opener = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(reader_decl),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    let env_form = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let expected_bytes = vec![0xDE_u8; AT_REST_AES_256_KEY_BYTES];
    let context = make_pairwise_reader_context(0x74);
    let sealed = match run_current_thread_async(root_sealer.invoke(
        pairwise_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: env_form,
        }),
        make_seal_payload(
            TEST_START_UNIX_MILLIS,
            make_secret_subject(env_form, expected_bytes.clone()),
            context.clone(),
            Some(make_pairwise_session_key(0xAA)),
        ),
    ))
    .expect("Root seals pairwise ciphertext")
    {
        AtRestCipherOutput::SealedCiphertext(s) => s,
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            panic!("expected SealedCiphertext")
        }
    };
    let open_params = open_params_for(
        AtRestCustodyPurpose::PairwiseReaderSync,
        Some(DeviceCustodyRole::Reader),
        sealed.ciphertext.form_descriptor(),
    );

    // Act
    let first = run_current_thread_async(reader_opener.invoke(
        open_params.clone(),
        make_open_payload(
            sealed.ciphertext.clone(),
            context.clone(),
            Some(make_pairwise_session_key(0xAA)),
        ),
    ))
    .expect("Reader opens Root-sealed pairwise ciphertext (1st)");
    let second = run_current_thread_async(reader_opener.invoke(
        open_params,
        make_open_payload(
            sealed.ciphertext,
            context,
            Some(make_pairwise_session_key(0xAA)),
        ),
    ))
    .expect("Reader opens Root-sealed pairwise ciphertext (2nd)");

    // Assert
    for out in [first, second] {
        let AtRestCipherOutput::OpenedPlaintext(opened) = out else {
            panic!("expected OpenedPlaintext");
        };
        let AtRestCustodySubject::SecretBuffer(secret) = opened.subject else {
            panic!("expected SecretBuffer");
        };
        assert_eq!(secret.expose_secret_bytes(), expected_bytes.as_slice());
    }
} // open_supports_cross_device_root_to_reader_pairwise_decryption

/// Covers: CR-07@v3, IW-05@v3, BRANCH-INVOKE-OPEN-VALIDATION-KEY-SLOT-OR-AUTH-REFUSAL
/// Contract: Open fails closed with ValueRefusal on AAD commitment mismatch (KeySlotBindingMismatch), tampered AEAD tag/ciphertext (AeadAuthenticationFailed), wrong pairwise session key (AeadAuthenticationFailed with pairwise key recovery), and absent/untracked managed key slot (ManagedKeySlotUnavailable).
/// Arrange: two adapters and a sealed HolderKeyringRootEvm ciphertext plus a sealed PairwiseReaderSync ciphertext.
/// Act: invoke Open with (1) different AAD context, (2) flipped AEAD tag byte, (3) flipped nonce byte, (4) wrong pairwise session key, and (5) an independent adapter lacking the managed key slot.
/// Assert: each fails with ValueRefusal and exact Aes256GcmAtRestErrorKind (KeySlotBindingMismatch, AeadAuthenticationFailed, KeySlotBindingMismatch, AeadAuthenticationFailed with key recovery, and ManagedKeySlotUnavailable).
#[test]
fn open_refuses_aad_nonce_tag_key_tampering_and_unavailable_key_slot() {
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
    let keyring_ctx = make_root_keyring_context(0x11);
    let sealed_keyring = match run_current_thread_async(adapter.invoke(
        root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: seed_form,
        }),
        make_seal_payload(
            TEST_START_UNIX_MILLIS,
            make_secret_subject(seed_form, vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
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
    let keyring_form = sealed_keyring.ciphertext.form_descriptor();
    let keyring_open_params = open_params_for(
        AtRestCustodyPurpose::HolderKeyring,
        Some(DeviceCustodyRole::Root),
        keyring_form,
    );

    let mut tampered_tag_view = sealed_keyring
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: keyring_form,
        })
        .expect("decode sealed ciphertext");
    if let Some(last) = tampered_tag_view.ciphertext_and_tag.last_mut() {
        *last ^= 0xFF;
    }
    let tampered_tag_ct = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: keyring_form,
        view: tampered_tag_view,
    })
    .expect("re-encode tampered tag ciphertext");

    let mut tampered_nonce_view = sealed_keyring
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: keyring_form,
        })
        .expect("decode sealed ciphertext");
    tampered_nonce_view.nonce[0] ^= 0x01;
    let tampered_nonce_ct = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: keyring_form,
        view: tampered_nonce_view,
    })
    .expect("re-encode tampered nonce ciphertext");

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
            make_secret_subject(env_form, vec![0x88_u8; AT_REST_AES_256_KEY_BYTES]),
            pw_ctx.clone(),
            Some(make_pairwise_session_key(0x21)),
        ),
    ))
    .expect("seal pairwise")
    {
        AtRestCipherOutput::SealedCiphertext(s) => s,
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            panic!("expected SealedCiphertext")
        }
    };
    let pw_open_params = open_params_for(
        AtRestCustodyPurpose::PairwiseReaderSync,
        Some(DeviceCustodyRole::Reader),
        sealed_pw.ciphertext.form_descriptor(),
    );

    // Act
    let err_aad = run_current_thread_async(adapter.invoke(
        keyring_open_params.clone(),
        make_open_payload(
            sealed_keyring.ciphertext.clone(),
            make_root_keyring_context(0x99),
            None,
        ),
    ))
    .expect_err("wrong AAD context must refuse");

    let err_tag = run_current_thread_async(adapter.invoke(
        keyring_open_params.clone(),
        make_open_payload(tampered_tag_ct, keyring_ctx.clone(), None),
    ))
    .expect_err("tampered AEAD tag must refuse");

    let err_nonce = run_current_thread_async(adapter.invoke(
        keyring_open_params.clone(),
        make_open_payload(tampered_nonce_ct, keyring_ctx.clone(), None),
    ))
    .expect_err("tampered nonce must refuse");

    let err_wrong_pw_key = run_current_thread_async(adapter.invoke(
        pw_open_params,
        make_open_payload(
            sealed_pw.ciphertext,
            pw_ctx,
            Some(make_pairwise_session_key(0x99)),
        ),
    ))
    .expect_err("wrong pairwise key must refuse");

    let err_untracked = run_current_thread_async(other_adapter.invoke(
        keyring_open_params,
        make_open_payload(sealed_keyring.ciphertext, keyring_ctx, None),
    ))
    .expect_err("absent managed key slot must refuse");

    // Assert
    let expected_ct_tag_len = AT_REST_AES_256_KEY_BYTES + AES_256_GCM_TAG_BYTES;
    let _ = assert_stripped_member_error(
        err_aad,
        AtRestCipherOperation::Open,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
            expected_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            actual_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        None,
    );
    let _ = assert_stripped_member_error(
        err_tag,
        AtRestCipherOperation::Open,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::AeadAuthenticationFailed {
            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            ciphertext_and_tag_byte_length: expected_ct_tag_len,
        },
        None,
    );
    let _ = assert_stripped_member_error(
        err_nonce,
        AtRestCipherOperation::Open,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
            expected_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            actual_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        None,
    );
    let _ = assert_stripped_member_error(
        err_wrong_pw_key,
        AtRestCipherOperation::Open,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::AeadAuthenticationFailed {
            context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            ciphertext_and_tag_byte_length: expected_ct_tag_len,
        },
        Some(AtRestRecoverableInput::PairwiseSessionKey(
            make_pairwise_session_key(0x99),
        )),
    );
    let _ = assert_stripped_member_error(
        err_untracked,
        AtRestCipherOperation::Open,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable {
            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        None,
    );
} // open_refuses_aad_nonce_tag_key_tampering_and_unavailable_key_slot
