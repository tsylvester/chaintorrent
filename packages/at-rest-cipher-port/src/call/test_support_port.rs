//! Local test-only `IAtRestCipherPort` fixtures exercising `call_at_rest_cipher` and contract runners without depending on downstream `port_substitute`.

use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use crate::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    accept_at_rest_cipher_forms,
};
use crate::declaration::{
    AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES, AT_REST_AES_256_KEY_BYTES,
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCiphertextConstructorParams, AtRestCiphertextProduct,
    AtRestCiphertextReceiptParams, AtRestCiphertextView, AtRestComputedOutputForms,
    AtRestContextReceiptParams, AtRestCustodySubject, AtRestErasureReceiptConstructorParams,
    AtRestErasureReceiptProduct, AtRestErasureReceiptView, BYTES64_IDENTIFIER_BYTES,
    MIN_ISSUED_AT_UNIX_MILLIS, ReconstructCustodySubjectParams, StageCustodyPlaintextParams,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
};
use crate::port::{
    AtRestCipherCallFuture, AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayload, AtRestCipherPortParams, AtRestEraseOutput, AtRestOpenOutput,
    AtRestSealOutput, IAtRestCipherPort,
};

use super::interface::{AtRestCipherCallDeps, AtRestCipherPortBindings};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let pinned = pin!(future);
    match pinned.poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
    }
}

pub(super) fn deps_for_port(
    identifier: AtRestCipherIdentifier,
    port: Arc<dyn IAtRestCipherPort>,
) -> AtRestCipherCallDeps {
    let mut members: AtRestCipherPortBindings = BTreeMap::new();
    let _ = members.insert(identifier, port);
    AtRestCipherCallDeps { members }
}

struct StoredRecord {
    aad_transcript: Vec<u8>,
    key_fingerprint: Option<[u8; AT_REST_AES_256_KEY_BYTES]>,
    ciphertext_and_tag: Vec<u8>,
    plaintext_bytes: Vec<u8>,
}

/// Deterministic in-memory test port supporting authentic `Seal`, `Open`, and `Erase` round-trips.
pub(super) struct RoundTripTestPort {
    declaration: AtRestCipherDeclaration,
    state: Mutex<RoundTripState>,
    corrupt_opened_byte: bool,
    wrong_commit_mode: bool,
    admit_corrupted_context: bool,
    admit_tampered_ciphertext: bool,
    drop_recovery_on_refusal: bool,
    wrong_disposition_on_malformed: bool,
}

struct RoundTripState {
    nonce_counter: u64,
    records: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], StoredRecord>,
}

impl RoundTripTestPort {
    pub(super) fn canonical() -> Arc<Self> {
        Self::with_declaration(AtRestCipherDeclaration::canonical_for_member(
            AtRestCanonicalDeclarationParams {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
        ))
    }

    pub(super) fn with_declaration(declaration: AtRestCipherDeclaration) -> Arc<Self> {
        Arc::new(Self {
            declaration,
            state: Mutex::new(RoundTripState {
                nonce_counter: 1,
                records: BTreeMap::new(),
            }),
            corrupt_opened_byte: false,
            wrong_commit_mode: false,
            admit_corrupted_context: false,
            admit_tampered_ciphertext: false,
            drop_recovery_on_refusal: false,
            wrong_disposition_on_malformed: false,
        })
    }

    pub(super) fn with_corrupt_opened_byte() -> Arc<Self> {
        let mut port = Arc::try_unwrap(Self::canonical()).ok().expect("unique arc");
        port.corrupt_opened_byte = true;
        Arc::new(port)
    }

    pub(super) fn with_wrong_commit_mode() -> Arc<Self> {
        let mut port = Arc::try_unwrap(Self::canonical()).ok().expect("unique arc");
        port.wrong_commit_mode = true;
        Arc::new(port)
    }

    pub(super) fn with_admit_corrupted_context() -> Arc<Self> {
        let mut port = Arc::try_unwrap(Self::canonical()).ok().expect("unique arc");
        port.admit_corrupted_context = true;
        Arc::new(port)
    }

    pub(super) fn with_drop_recovery_on_refusal() -> Arc<Self> {
        let mut port = Arc::try_unwrap(Self::canonical()).ok().expect("unique arc");
        port.drop_recovery_on_refusal = true;
        Arc::new(port)
    }

    pub(super) fn with_wrong_disposition_on_malformed() -> Arc<Self> {
        let mut port = Arc::try_unwrap(Self::canonical()).ok().expect("unique arc");
        port.wrong_disposition_on_malformed = true;
        Arc::new(port)
    }

    pub(super) fn with_admit_tampered_ciphertext(
        declaration: AtRestCipherDeclaration,
    ) -> Arc<Self> {
        let mut port = Arc::try_unwrap(Self::with_declaration(declaration))
            .ok()
            .expect("unique arc");
        port.admit_tampered_ciphertext = true;
        Arc::new(port)
    }

    fn value_refusal(
        &self,
        operation: AtRestCipherOperation,
        expected_slot: AtRestReceiptSlot,
        recoverable_input: Option<crate::declaration::AtRestRecoverableInput>,
    ) -> AtRestCipherError {
        let disposition = if self.wrong_disposition_on_malformed {
            AtRestPreEffectDisposition::PreEffectFailure
        } else {
            AtRestPreEffectDisposition::ValueRefusal
        };
        let recoverable_input = if self.drop_recovery_on_refusal {
            None
        } else {
            recoverable_input
        };
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                recoverable_input,
            },
        })
    }
}

fn make_bytes64(tag: u8, counter: u64) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let mut out = [tag.max(1); BYTES64_IDENTIFIER_BYTES];
    out[..8].copy_from_slice(&counter.to_be_bytes());
    out
}

fn make_nonce(counter: u64) -> [u8; AES_256_GCM_NONCE_BYTES] {
    let mut out = [0xA5_u8; AES_256_GCM_NONCE_BYTES];
    out[4..12].copy_from_slice(&counter.to_be_bytes());
    out
}

fn build_ciphertext_and_tag(plaintext: &[u8], counter: u64) -> Vec<u8> {
    let mut ct = Vec::with_capacity(plaintext.len().saturating_add(AES_256_GCM_TAG_BYTES));
    let mask = u8::try_from(counter.rem_euclid(251).saturating_add(1)).unwrap_or(1);
    for (idx, byte) in plaintext.iter().enumerate() {
        let shift = u8::try_from(idx.rem_euclid(251)).unwrap_or(0);
        ct.push(byte ^ mask ^ shift);
    }
    let mut tag = [mask; AES_256_GCM_TAG_BYTES];
    tag[..8].copy_from_slice(&counter.to_be_bytes());
    ct.extend_from_slice(&tag);
    if ct.iter().all(|b| *b == 0)
        && let Some(last) = ct.last_mut()
    {
        *last = 1;
    }
    ct
}

impl IAtRestCipherPort for RoundTripTestPort {
    fn invoke<'a>(
        &'a self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a> {
        let result = self.invoke_sync(params, payload);
        Box::pin(ready(result))
    }
}

impl RoundTripTestPort {
    fn invoke_sync(
        &self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> crate::port::AtRestCipherCallReturn {
        let operation = params.plan_params.operation;
        if payload.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(self.value_refusal(
                operation,
                AtRestReceiptSlot::ClockTimestamp,
                payload.into_recoverable_input(),
            ));
        }

        let computed = match accept_at_rest_cipher_forms(
            &AtRestCipherAcceptanceDeps,
            AtRestCipherAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params,
            },
            AtRestCipherAcceptancePayload {
                input_slot_forms: params.expected_input_slots,
            },
        ) {
            Ok(computed) => computed,
            Err(_) => {
                return Err(self.value_refusal(
                    operation,
                    AtRestReceiptSlot::PlaintextSubject,
                    payload.into_recoverable_input(),
                ));
            }
        };

        let completed_at_unix_millis = payload.call_started_at_unix_millis.saturating_add(5);
        match payload.envelope {
            AtRestCipherInvocationEnvelope::ResumeByKey => {
                Err(self.value_refusal(operation, AtRestReceiptSlot::Ciphertext, None))
            }
            AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(seal)) => {
                let AtRestComputedOutputForms::SealedCiphertext { ciphertext_form } = computed
                else {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::PlaintextSubject,
                        Some(seal.into_recoverable_input()),
                    ));
                };
                let aad_transcript = match seal.context.encode_aad_transcript() {
                    Ok(aad) => aad,
                    Err(_) if self.admit_corrupted_context => {
                        seal.context.raw_encoding_bytes().to_vec()
                    }
                    Err(_) => {
                        return Err(self.value_refusal(
                            operation,
                            AtRestReceiptSlot::AssociatedDataContext,
                            Some(seal.into_recoverable_input()),
                        ));
                    }
                };
                let key_fingerprint = match params
                    .plan_params
                    .key_binding_mode
                    .validate_session_key(seal.pairwise_session_key.as_ref())
                {
                    Ok(opt) => opt.copied(),
                    Err(_) => {
                        return Err(self.value_refusal(
                            operation,
                            AtRestReceiptSlot::PairwiseSessionKey,
                            Some(seal.into_recoverable_input()),
                        ));
                    }
                };
                let plaintext_form = ciphertext_form.plaintext_form();
                let staged =
                    match seal
                        .subject
                        .stage_custody_plaintext(StageCustodyPlaintextParams {
                            expected_plaintext_form: plaintext_form,
                            context_form: seal.context.form_descriptor(),
                        }) {
                        Ok(staged) => staged,
                        Err(_) => {
                            return Err(self.value_refusal(
                                operation,
                                AtRestReceiptSlot::PlaintextSubject,
                                Some(seal.into_recoverable_input()),
                            ));
                        }
                    };
                let plaintext_bytes = staged.expose_secret_bytes().to_vec();
                if plaintext_bytes.len() > self.declaration.max_plaintext_bytes() {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::PlaintextSubject,
                        Some(seal.into_recoverable_input()),
                    ));
                }
                let mut guard = self.state.lock().expect("test lock not poisoned");
                let counter = guard.nonce_counter;
                guard.nonce_counter = counter.saturating_add(1);
                let custody_id = make_bytes64(0x21, counter);
                let key_slot_id = make_bytes64(0x32, counter);
                let aad_digest = make_bytes64(0x43, counter);
                let nonce = make_nonce(counter);
                let ciphertext_and_tag = build_ciphertext_and_tag(&plaintext_bytes, counter);
                let ciphertext =
                    AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
                        form_descriptor: ciphertext_form,
                        view: AtRestCiphertextView {
                            form_descriptor: ciphertext_form,
                            ciphertext_custody_id: custody_id,
                            key_slot_id,
                            aad_commitment_digest: aad_digest,
                            nonce,
                            ciphertext_and_tag: ciphertext_and_tag.clone(),
                        },
                    })
                    .expect("valid ciphertext view");
                guard.records.insert(
                    custody_id,
                    StoredRecord {
                        aad_transcript,
                        key_fingerprint,
                        ciphertext_and_tag,
                        plaintext_bytes,
                    },
                );
                drop(guard);

                let commit_mode = if self.wrong_commit_mode {
                    SingleUseCommitMode::OutputEmission
                } else {
                    SingleUseCommitMode::DurableStoreCustody
                };
                let single_use_commit_receipt = seal
                    .subject
                    .commit_after_seal(SingleUseCommitParams { mode: commit_mode })
                    .expect("commit_after_seal succeeds on valid subject");
                Ok(AtRestCipherOutput::SealedCiphertext(AtRestSealOutput {
                    ciphertext,
                    single_use_commit_receipt,
                    completed_at_unix_millis,
                }))
            }
            AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(open)) => {
                let AtRestComputedOutputForms::OpenedPlaintext { plaintext_form } = computed else {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::Ciphertext,
                        open.into_recoverable_input(),
                    ));
                };
                let Ok(aad_transcript) = open.context.encode_aad_transcript() else {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::AssociatedDataContext,
                        open.into_recoverable_input(),
                    ));
                };
                let key_fingerprint = match params
                    .plan_params
                    .key_binding_mode
                    .validate_session_key(open.pairwise_session_key.as_ref())
                {
                    Ok(opt) => opt.copied(),
                    Err(_) => {
                        return Err(self.value_refusal(
                            operation,
                            AtRestReceiptSlot::PairwiseSessionKey,
                            open.into_recoverable_input(),
                        ));
                    }
                };
                let Ok(ct_view) = open
                    .ciphertext
                    .decode_receipt(AtRestCiphertextReceiptParams {
                        accepted_form: open.ciphertext.form_descriptor(),
                    })
                else {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::Ciphertext,
                        open.into_recoverable_input(),
                    ));
                };
                let guard = self.state.lock().expect("test lock not poisoned");
                let Some(record) = guard.records.get(&ct_view.ciphertext_custody_id) else {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::Ciphertext,
                        open.into_recoverable_input(),
                    ));
                };
                let auth_ok = record.aad_transcript == aad_transcript
                    && record.key_fingerprint == key_fingerprint
                    && record.ciphertext_and_tag == ct_view.ciphertext_and_tag;
                if !auth_ok && !self.admit_tampered_ciphertext {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::Ciphertext,
                        open.into_recoverable_input(),
                    ));
                }
                let mut plaintext = record.plaintext_bytes.clone();
                drop(guard);
                if self.corrupt_opened_byte
                    && let Some(last) = plaintext.last_mut()
                {
                    *last ^= 0x01;
                }
                let secret_form = match plaintext_form {
                    crate::declaration::AtRestPlaintextFormDescriptor::SecretBuffer {
                        secret_form,
                    } => secret_form,
                    crate::declaration::AtRestPlaintextFormDescriptor::SingleUseBuffer {
                        single_use_form,
                    } => {
                        single_use_form
                            .secret_form()
                            .unwrap_or(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: plaintext.len(),
                            })
                    }
                    crate::declaration::AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
                        ..
                    }
                    | crate::declaration::AtRestPlaintextFormDescriptor::IssuanceSecret {
                        ..
                    }
                    | crate::declaration::AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                        ..
                    }
                    | crate::declaration::AtRestPlaintextFormDescriptor::SignedIntent { .. }
                    | crate::declaration::AtRestPlaintextFormDescriptor::ClaimVoucher { .. }
                    | crate::declaration::AtRestPlaintextFormDescriptor::DecryptedCredential {
                        ..
                    }
                    | crate::declaration::AtRestPlaintextFormDescriptor::ReissueWitness {
                        ..
                    }
                    | crate::declaration::AtRestPlaintextFormDescriptor::EncapsulatedKey {
                        ..
                    }
                    | crate::declaration::AtRestPlaintextFormDescriptor::PieceGroupKey { .. }
                    | crate::declaration::AtRestPlaintextFormDescriptor::WrapCoins { .. } => {
                        SecretFormDescriptor::WrappingKey {
                            declared_byte_length: plaintext.len(),
                        }
                    }
                };
                let decrypted = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: secret_form,
                    secret_bytes: plaintext,
                })
                .expect("valid decrypted secret wrapper");
                let subject = AtRestCustodySubject::reconstruct_from_decrypted(
                    ReconstructCustodySubjectParams {
                        plaintext_form,
                        context_form: open.context.form_descriptor(),
                        decrypted_plaintext: decrypted,
                    },
                )
                .expect("valid reconstructed subject");
                Ok(AtRestCipherOutput::OpenedPlaintext(AtRestOpenOutput {
                    subject,
                    completed_at_unix_millis,
                }))
            }
            AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(erase)) => {
                let AtRestComputedOutputForms::ErasureConfirmed {
                    erasure_receipt_form,
                } = computed
                else {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::ErasureReason,
                        None,
                    ));
                };
                let Ok(_) = erase.context.decode_receipt(AtRestContextReceiptParams {
                    accepted_form: erase.context.form_descriptor(),
                }) else {
                    return Err(self.value_refusal(
                        operation,
                        AtRestReceiptSlot::AssociatedDataContext,
                        None,
                    ));
                };
                let Ok(ct_view) = erase
                    .ciphertext
                    .decode_receipt(AtRestCiphertextReceiptParams {
                        accepted_form: erase.ciphertext.form_descriptor(),
                    })
                else {
                    return Err(self.value_refusal(operation, AtRestReceiptSlot::Ciphertext, None));
                };
                let mut guard = self.state.lock().expect("test lock not poisoned");
                let _ = guard.records.remove(&ct_view.ciphertext_custody_id);
                drop(guard);
                let erasure_receipt =
                    AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
                        form_descriptor: erasure_receipt_form,
                        view: AtRestErasureReceiptView {
                            form_descriptor: erasure_receipt_form,
                            erased_ciphertext_custody_id: ct_view.ciphertext_custody_id,
                            erased_key_slot_id: ct_view.key_slot_id,
                            aad_commitment_digest: ct_view.aad_commitment_digest,
                            erasure_reason: erase.erasure_reason,
                            key_material_zeroized: true,
                        },
                    })
                    .expect("valid erasure receipt");
                Ok(AtRestCipherOutput::ErasureConfirmed(AtRestEraseOutput {
                    erasure_receipt,
                    completed_at_unix_millis,
                }))
            }
        }
    }
}

/// Fault-injecting port returning a caller-supplied outcome closure for targeted dispatch tests.
pub(super) struct ScriptedTestPort<F> {
    handler: F,
}

impl<F> ScriptedTestPort<F>
where
    F: Fn(AtRestCipherPortParams, AtRestCipherPayload) -> crate::port::AtRestCipherCallReturn
        + Send
        + Sync
        + 'static,
{
    pub(super) fn shared(handler: F) -> Arc<dyn IAtRestCipherPort> {
        Arc::new(Self { handler })
    }
}

impl<F> IAtRestCipherPort for ScriptedTestPort<F>
where
    F: Fn(AtRestCipherPortParams, AtRestCipherPayload) -> crate::port::AtRestCipherCallReturn
        + Send
        + Sync
        + 'static,
{
    fn invoke<'a>(
        &'a self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a> {
        Box::pin(ready((self.handler)(params, payload)))
    }
}
