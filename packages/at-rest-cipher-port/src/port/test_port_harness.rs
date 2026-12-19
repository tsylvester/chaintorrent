//! Shared stateful in-memory [`super::IAtRestCipherPort`] unit-test harness and synchronous ready-future poller for [`super`].

use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::AES_256_GCM_TAG_BYTES;

use crate::declaration::{
    AT_REST_AAD_DOMAIN_TAG, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestCiphertextConstructorParams, AtRestCiphertextFormDescriptor,
    AtRestCiphertextProduct, AtRestCiphertextReceiptParams, AtRestCiphertextViewOverrides,
    AtRestContextFormDescriptor, AtRestCustodySubject,
    AtRestErasureReceiptConstructorParamsOverrides, AtRestErasureReceiptFormDescriptor,
    AtRestErasureReceiptViewOverrides, AtRestInputSlotForms, AtRestPlaintextFormDescriptor,
    AtRestRecoverableInput, MIN_ISSUED_AT_UNIX_MILLIS, ReconstructCustodySubjectParams,
    StageCustodyPlaintextParams, build_at_rest_ciphertext_view,
    build_at_rest_erasure_receipt_product, build_at_rest_erasure_receipt_view,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
    SampleAtRestMemberErrorOverrides, build_sample_at_rest_member_error,
};

use super::{
    AtRestCipherCallFuture, AtRestCipherCallReturn, AtRestCipherInput,
    AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestCipherPortParams, AtRestEraseInput, AtRestEraseOutput, AtRestOpenInput, AtRestOpenOutput,
    AtRestSealInput, AtRestSealOutput, IAtRestCipherPort,
};

pub(super) const HARNESS_COMPLETED_AT_UNIX_MILLIS: u64 = 1_700_000_001_000;

struct StoredEntry {
    aad_transcript: Vec<u8>,
    plaintext_form: AtRestPlaintextFormDescriptor,
    plaintext_bytes: Vec<u8>,
    erased: bool,
}

#[derive(Default)]
pub(super) struct HarnessAtRestPort {
    entries: Mutex<BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], StoredEntry>>,
    pub(super) fail_next_seal_with_member_fault: Mutex<bool>,
}

impl HarnessAtRestPort {
    fn value_refusal(
        operation: AtRestCipherOperation,
        detail: AtRestLiveRefusalDetail,
        recoverable_input: Option<AtRestRecoverableInput>,
    ) -> AtRestCipherError {
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail,
                recoverable_input,
            },
        })
    }

    fn execute(
        &self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallReturn {
        if payload.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(Self::value_refusal(
                params.plan_params.operation,
                AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::ClockTimestamp,
                },
                payload.into_recoverable_input(),
            ));
        }
        match (params.expected_input_slots, payload.envelope) {
            (
                AtRestInputSlotForms::Seal(slots),
                AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(seal)),
            ) => self.handle_seal(params, slots.plaintext_form, slots.context_form, seal),
            (
                AtRestInputSlotForms::Open(slots),
                AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(open)),
            ) => self.handle_open(slots.ciphertext_form, slots.context_form, open),
            (
                AtRestInputSlotForms::Erase(slots),
                AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(erase)),
            ) => self.handle_erase(
                params.plan_params.suite,
                slots.ciphertext_form,
                slots.context_form,
                erase,
            ),
            (
                AtRestInputSlotForms::Seal(_)
                | AtRestInputSlotForms::Open(_)
                | AtRestInputSlotForms::Erase(_),
                AtRestCipherInvocationEnvelope::ResumeByKey,
            ) => Err(Self::value_refusal(
                params.plan_params.operation,
                AtRestLiveRefusalDetail::LiveLeaseConflict,
                None,
            )),
            (
                AtRestInputSlotForms::Seal(_),
                AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Open(_) | AtRestCipherInput::Erase(_),
                ),
            )
            | (
                AtRestInputSlotForms::Open(_),
                AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Seal(_) | AtRestCipherInput::Erase(_),
                ),
            )
            | (
                AtRestInputSlotForms::Erase(_),
                AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Seal(_) | AtRestCipherInput::Open(_),
                ),
            ) => unreachable!("test arranges operation-aligned slot forms"),
        }
    }

    fn handle_open(
        &self,
        expected_ciphertext_form: AtRestCiphertextFormDescriptor,
        expected_context_form: AtRestContextFormDescriptor,
        open: AtRestOpenInput,
    ) -> AtRestCipherCallReturn {
        if open.context.form_descriptor() != expected_context_form {
            return Err(Self::value_refusal(
                AtRestCipherOperation::Open,
                AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::AssociatedDataContext,
                },
                open.into_recoverable_input(),
            ));
        }
        let aad = open
            .context
            .encode_aad_transcript()
            .expect("valid context encodes AAD transcript");
        assert!(aad.starts_with(AT_REST_AAD_DOMAIN_TAG));
        let Ok(ct_view) = open
            .ciphertext
            .decode_receipt(AtRestCiphertextReceiptParams {
                accepted_form: expected_ciphertext_form,
            })
        else {
            return Err(Self::value_refusal(
                AtRestCipherOperation::Open,
                AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::Ciphertext,
                },
                open.into_recoverable_input(),
            ));
        };
        let mut guard = self.entries.lock().expect("harness mutex unpoisoned");
        let Some(entry) = guard.get_mut(&ct_view.ciphertext_custody_id) else {
            return Err(Self::value_refusal(
                AtRestCipherOperation::Open,
                AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::Ciphertext,
                },
                open.into_recoverable_input(),
            ));
        };
        if entry.erased {
            return Err(Self::value_refusal(
                AtRestCipherOperation::Open,
                AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                open.into_recoverable_input(),
            ));
        }
        if entry.aad_transcript != aad {
            return Err(Self::value_refusal(
                AtRestCipherOperation::Open,
                AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::AssociatedDataContext,
                },
                open.into_recoverable_input(),
            ));
        }
        let decrypted = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: entry.plaintext_bytes.len(),
            }),
            secret_bytes: Some(entry.plaintext_bytes.clone()),
        });
        let subject =
            AtRestCustodySubject::reconstruct_from_decrypted(ReconstructCustodySubjectParams {
                plaintext_form: entry.plaintext_form,
                context_form: expected_context_form,
                decrypted_plaintext: decrypted,
            })
            .expect("stored custody plaintext reconstructs valid subject");
        if entry.plaintext_form.is_single_use() {
            entry.plaintext_bytes.fill(0_u8);
            entry.erased = true;
        }
        Ok(AtRestCipherOutput::OpenedPlaintext(AtRestOpenOutput {
            subject,
            completed_at_unix_millis: HARNESS_COMPLETED_AT_UNIX_MILLIS,
        }))
    }

    fn handle_erase(
        &self,
        suite: AtRestCipherSuiteIdentifier,
        expected_ciphertext_form: AtRestCiphertextFormDescriptor,
        expected_context_form: AtRestContextFormDescriptor,
        erase: AtRestEraseInput,
    ) -> AtRestCipherCallReturn {
        let ct_view = erase
            .ciphertext
            .decode_receipt(AtRestCiphertextReceiptParams {
                accepted_form: expected_ciphertext_form,
            })
            .expect("valid ciphertext decodes receipt on Erase");
        let mut guard = self.entries.lock().expect("harness mutex unpoisoned");
        if let Some(entry) = guard.get_mut(&ct_view.ciphertext_custody_id) {
            entry.plaintext_bytes.fill(0_u8);
            entry.erased = true;
        }
        let receipt_form =
            AtRestErasureReceiptFormDescriptor::resolve(suite, expected_context_form);
        let receipt =
            build_at_rest_erasure_receipt_product(AtRestErasureReceiptConstructorParamsOverrides {
                form_descriptor: Some(receipt_form),
                view: Some(build_at_rest_erasure_receipt_view(
                    AtRestErasureReceiptViewOverrides {
                        form_descriptor: Some(receipt_form),
                        erasure_reason: Some(erase.erasure_reason),
                        key_material_zeroized: Some(true),
                        ..Default::default()
                    },
                )),
            });
        Ok(AtRestCipherOutput::ErasureConfirmed(AtRestEraseOutput {
            erasure_receipt: receipt,
            completed_at_unix_millis: HARNESS_COMPLETED_AT_UNIX_MILLIS,
        }))
    }

    fn handle_seal(
        &self,
        params: AtRestCipherPortParams,
        expected_plaintext_form: AtRestPlaintextFormDescriptor,
        expected_context_form: AtRestContextFormDescriptor,
        seal: AtRestSealInput,
    ) -> AtRestCipherCallReturn {
        if *self
            .fail_next_seal_with_member_fault
            .lock()
            .expect("fault flag unpoisoned")
        {
            let fault = build_sample_at_rest_member_error(SampleAtRestMemberErrorOverrides {
                member_identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
                operation: Some(AtRestCipherOperation::Seal),
                offending_slot: Some(AtRestReceiptSlot::PlaintextSubject),
            });
            return Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation: AtRestCipherOperation::Seal,
                failure: AtRestCipherTypedFailure::PreEffectMember {
                    disposition: AtRestPreEffectDisposition::PreEffectFailure,
                    member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                    source: Box::new(fault),
                    recoverable_input: Some(seal.into_recoverable_input()),
                },
            }));
        }

        let staged = match seal
            .subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form,
                context_form: expected_context_form,
            }) {
            Ok(secret) if seal.context.form_descriptor() == expected_context_form => secret,
            Ok(_) | Err(_) => {
                let slot = if seal.context.form_descriptor() == expected_context_form {
                    AtRestReceiptSlot::PlaintextSubject
                } else {
                    AtRestReceiptSlot::AssociatedDataContext
                };
                return Err(Self::value_refusal(
                    AtRestCipherOperation::Seal,
                    AtRestLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: slot,
                    },
                    Some(seal.into_recoverable_input()),
                ));
            }
        };

        let aad = seal
            .context
            .encode_aad_transcript()
            .expect("valid context encodes AAD transcript");
        assert!(aad.starts_with(AT_REST_AAD_DOMAIN_TAG));
        let raw_bytes = staged.expose_secret_bytes().to_vec();
        let ct_form = AtRestCiphertextFormDescriptor::resolve(
            params.plan_params.suite,
            expected_context_form,
            expected_plaintext_form,
        )
        .expect("admitted Seal slots resolve valid ciphertext form");
        let ct_len = raw_bytes.len().saturating_add(AES_256_GCM_TAG_BYTES);
        let custody_id = [0x55_u8; BYTES64_IDENTIFIER_BYTES];
        let ciphertext = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
            form_descriptor: ct_form,
            view: build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
                form_descriptor: Some(ct_form),
                ciphertext_custody_id: Some(custody_id),
                ciphertext_and_tag: Some(vec![0xA5_u8; ct_len]),
                ..Default::default()
            }),
        })
        .expect("ciphertext bounds match staged plaintext");
        let commit_receipt = seal
            .subject
            .commit_after_seal(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .expect("staged custody subject commits cleanly after Seal");
        self.entries
            .lock()
            .expect("harness mutex unpoisoned")
            .insert(
                custody_id,
                StoredEntry {
                    aad_transcript: aad,
                    plaintext_form: expected_plaintext_form,
                    plaintext_bytes: raw_bytes,
                    erased: false,
                },
            );
        Ok(AtRestCipherOutput::SealedCiphertext(AtRestSealOutput {
            ciphertext,
            single_use_commit_receipt: commit_receipt,
            completed_at_unix_millis: HARNESS_COMPLETED_AT_UNIX_MILLIS,
        }))
    }
}

impl IAtRestCipherPort for HarnessAtRestPort {
    fn invoke<'a>(
        &'a self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a> {
        Box::pin(ready(self.execute(params, payload)))
    }
}

pub(super) fn poll_ready<T>(mut fut: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("ready harness future returned Pending"),
    }
}
