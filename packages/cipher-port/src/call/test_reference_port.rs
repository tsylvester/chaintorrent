//! Reference seekable checked-overflow CTR `ICipherPort` concrete and thread-local `tracing` span/event recorder for [`super`] unit tests (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyProductReceiptParams, SingleUsePieceGroupKeyProductReceiptParams,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::acceptance::{
    AcceptCipherFormsDeps, AcceptCipherFormsParams, AcceptCipherFormsPayload, accept_cipher_forms,
};
use crate::declaration::{
    CipherCounterWindow, CipherDeclarationError, CipherIdentifier, CipherInputSlot,
    CipherIvCustodyMode, CipherIvReceiptParams, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherSliceProduct, CipherSliceProductConstructorParams,
    CipherSliceReceiptParams, CipherSliceView, ResolveCipherCounterWindowParams,
};
use crate::error::{
    CipherError, CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs, CipherRefusalDetail,
    CipherValidErrorParams, CipherValueRefusalCause, ClassifyDeclarationErrorParams,
    SampleCipherMemberErrorOverrides, build_sample_cipher_member_error,
};
use crate::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherOutput,
    CipherPortParams, CipherPortPayload, CipherPortReturn, ICipherPort,
};

/// Reference seekable checked-overflow CTR [`ICipherPort`] concrete for `cipher-port/call` unit and contract tests.
///
/// Intentionally omits `#[derive(Debug)]` so tests prove [`super::CipherCallDeps`], [`super::CipherProducerContractDeps`], and [`super::CipherConsumerContractDeps`] format cleanly without requiring `Debug` on `ICipherPort` concretes.
pub(super) struct ReferenceSeekableCtrPort {
    pub(super) use_member_source: bool,
}

impl ReferenceSeekableCtrPort {
    pub(super) const fn new() -> Self {
        Self {
            use_member_source: false,
        }
    }

    pub(super) const fn with_member_source() -> Self {
        Self {
            use_member_source: true,
        }
    }

    fn recover_single_use(
        iv_slot: CipherIvSlotInput,
        key_slot: CipherKeySlotInput,
    ) -> CipherRecoveredSingleUseInputs {
        let initialization_vector = match iv_slot {
            CipherIvSlotInput::MultiUseDeployment(_) => None,
            CipherIvSlotInput::SingleUseAllocation(iv) => Some(iv),
        };
        let piece_group_key = match key_slot {
            CipherKeySlotInput::MultiUseInMemory(_) => None,
            CipherKeySlotInput::SingleUseMoveOnly(key) => Some(key),
        };
        CipherRecoveredSingleUseInputs {
            piece_group_key,
            initialization_vector,
        }
    }

    fn build_value_refusal(
        &self,
        cause: CipherValueRefusalCause,
        unconsumed_inputs: CipherRecoveredSingleUseInputs,
    ) -> CipherError {
        let resolved_cause = if self.use_member_source {
            CipherValueRefusalCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(build_sample_cipher_member_error(
                    SampleCipherMemberErrorOverrides {
                        failure_sequence: Some(77),
                    },
                )),
            }
        } else {
            cause
        };
        CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
            cause: resolved_cause,
            unconsumed_inputs,
        })
    }

    fn classify_decl_cause(
        slot: CipherInputSlot,
        error: CipherDeclarationError,
    ) -> CipherValueRefusalCause {
        match CipherRefusalDetail::from_declaration_error(ClassifyDeclarationErrorParams {
            slot,
            error,
        }) {
            CipherRefusalDetail::ReceiptFormRefusal { slot, reason } => {
                CipherValueRefusalCause::ReceiptFormRefusal { slot, reason }
            }
            CipherRefusalDetail::CounterOverflow { reason } => {
                CipherValueRefusalCause::CounterOverflow { reason }
            }
            CipherRefusalDetail::AlignmentRefusal { reason } => {
                CipherValueRefusalCause::AlignmentRefusal { reason }
            }
            CipherRefusalDetail::UnselectedIdentifier { identifier } => {
                CipherValueRefusalCause::UnselectedIdentifier { identifier }
            }
            CipherRefusalDetail::KeyPayloadMismatch
            | CipherRefusalDetail::ReplayedFailure { .. }
            | CipherRefusalDetail::LiveLeaseConflict
            | CipherRefusalDetail::AlreadyClaimedSingleUseOutput => {
                CipherValueRefusalCause::KeyPayloadMismatch
            }
        }
    }
}

pub(super) fn seekable_keystream_block(key_bytes: &[u8], counter_block: &[u8; 16]) -> [u8; 16] {
    let mut out = [0_u8; 16];
    for idx in 0..16 {
        let k0 = key_bytes[idx];
        let k1 = key_bytes[idx + 16];
        let c0 = counter_block[idx];
        let c1 = counter_block[(idx + 7) % 16];
        let mixed = k0.wrapping_add(c0.rotate_left(3))
            ^ k1.rotate_left(5)
            ^ c1.wrapping_mul(0x9D)
            ^ u8::try_from(idx)
                .expect("0..16 fits in u8")
                .wrapping_mul(0x37);
        out[idx] = mixed;
    }
    out
}

impl ICipherPort for ReferenceSeekableCtrPort {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        let CipherInvocationEnvelope::Fresh(boxed_input) = payload.envelope else {
            return Err(self.build_value_refusal(
                CipherValueRefusalCause::KeyPayloadMismatch,
                CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            ));
        };
        let input: CipherInput = *boxed_input;

        let (iv_slot_form, iv_form, declared_iv_single_use_form) =
            match &input.initialization_vector {
                CipherIvSlotInput::MultiUseDeployment(iv) => (
                    CipherIvSlotFormDescriptor::resolve(
                        CipherIvCustodyMode::MultiUseDeployment,
                        iv.form_descriptor(),
                    ),
                    iv.form_descriptor(),
                    None,
                ),
                CipherIvSlotInput::SingleUseAllocation(iv) => (
                    CipherIvSlotFormDescriptor::resolve(
                        CipherIvCustodyMode::SingleUseAllocation,
                        iv.form_descriptor(),
                    ),
                    iv.form_descriptor(),
                    Some(iv.single_use_form_descriptor()),
                ),
            };
        let (key_slot_form, piece_group_key_form) = match &input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(key) => (
                CipherKeySlotFormDescriptor::resolve(
                    CipherKeyCustodyMode::MultiUseInMemory,
                    key.form_descriptor(),
                ),
                key.form_descriptor(),
            ),
            CipherKeySlotInput::SingleUseMoveOnly(key) => (
                CipherKeySlotFormDescriptor::resolve(
                    CipherKeyCustodyMode::SingleUseMoveOnly,
                    key.form_descriptor(),
                ),
                key.form_descriptor(),
            ),
        };
        let accept_payload = AcceptCipherFormsPayload {
            piece_geometry_form: input.piece_geometry.form(),
            iv_slot_form,
            iv_form,
            declared_iv_single_use_form,
            key_slot_form,
            piece_group_key_form,
            declared_key_secret_form: None,
            declared_key_single_use_form: None,
            input_slice_form: input.input_slice.form_descriptor(),
            dag_provenance: None,
        };
        let accepted = match accept_cipher_forms(
            &AcceptCipherFormsDeps::default(),
            AcceptCipherFormsParams {
                declaration: CipherIdentifier::Aes256Ctr.declaration(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            accept_payload,
        ) {
            Ok(accepted) => accepted,
            Err(_refusal) => {
                let unconsumed =
                    Self::recover_single_use(input.initialization_vector, input.piece_group_key);
                return Err(self.build_value_refusal(
                    CipherValueRefusalCause::ReceiptFormRefusal {
                        slot: CipherInputSlot::PieceGeometry,
                        reason: CipherReceiptRefusalReason::GeometryFormUnaccepted {
                            received_form: accept_payload.piece_geometry_form,
                        },
                    },
                    unconsumed,
                ));
            }
        };

        let geometry_view =
            match input
                .piece_geometry
                .decode_receipt(DecodePieceGeometryReceiptParams {
                    accepted_form: accepted.accepted_piece_geometry_form,
                }) {
                Ok(view) => view,
                Err(err) => {
                    let unconsumed = Self::recover_single_use(
                        input.initialization_vector,
                        input.piece_group_key,
                    );
                    return Err(self.build_value_refusal(
                        CipherValueRefusalCause::ReceiptFormRefusal {
                            slot: CipherInputSlot::PieceGeometry,
                            reason: CipherReceiptRefusalReason::PieceGeometry(err),
                        },
                        unconsumed,
                    ));
                }
            };

        let iv_view = match &input.initialization_vector {
            CipherIvSlotInput::MultiUseDeployment(iv) => iv.decode_receipt(CipherIvReceiptParams {
                accepted_form: accepted.accepted_iv_form,
            }),
            CipherIvSlotInput::SingleUseAllocation(iv) => {
                iv.decode_receipt(CipherIvReceiptParams {
                    accepted_form: accepted.accepted_iv_form,
                })
            }
        };
        let iv_view = match iv_view {
            Ok(view) => view,
            Err(err) => {
                let unconsumed =
                    Self::recover_single_use(input.initialization_vector, input.piece_group_key);
                return Err(self.build_value_refusal(
                    Self::classify_decl_cause(CipherInputSlot::InitializationVector, err),
                    unconsumed,
                ));
            }
        };

        let key_view = match &input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(key) => {
                key.decode_receipt(PieceGroupKeyProductReceiptParams {
                    accepted_form: accepted.accepted_piece_group_key_form,
                })
            }
            CipherKeySlotInput::SingleUseMoveOnly(key) => {
                key.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                    accepted_form: accepted.accepted_piece_group_key_form,
                })
            }
        };
        let key_view = match key_view {
            Ok(view) => view,
            Err(err) => {
                let unconsumed =
                    Self::recover_single_use(input.initialization_vector, input.piece_group_key);
                return Err(self.build_value_refusal(
                    CipherValueRefusalCause::ReceiptFormRefusal {
                        slot: CipherInputSlot::PieceGroupKey,
                        reason: CipherReceiptRefusalReason::CapsuleAndKeyForms(err),
                    },
                    unconsumed,
                ));
            }
        };
        let key_desc = key_view.key_material.form_descriptor();
        if key_desc.material_kind() != SecretMaterialKind::PieceGroupKey
            || key_desc.custody_class() != SecretCustodyClass::MemoryOnly
        {
            let unconsumed =
                Self::recover_single_use(input.initialization_vector, input.piece_group_key);
            return Err(self.build_value_refusal(
                CipherValueRefusalCause::ReceiptFormRefusal {
                    slot: CipherInputSlot::PieceGroupKey,
                    reason: CipherReceiptRefusalReason::PieceGroupKeySecretMetadataMismatch {
                        expected_material_kind: SecretMaterialKind::PieceGroupKey,
                        received_material_kind: key_desc.material_kind(),
                        expected_custody_class: SecretCustodyClass::MemoryOnly,
                        received_custody_class: key_desc.custody_class(),
                    },
                },
                unconsumed,
            ));
        }

        let slice_view = match input.input_slice.decode_receipt(CipherSliceReceiptParams {
            accepted_form: accepted.accepted_input_slice_form,
        }) {
            Ok(view) => view,
            Err(err) => {
                let unconsumed =
                    Self::recover_single_use(input.initialization_vector, input.piece_group_key);
                return Err(self.build_value_refusal(
                    Self::classify_decl_cause(CipherInputSlot::InputSlice, err),
                    unconsumed,
                ));
            }
        };

        if iv_view.deployment_id != key_view.deployment_id {
            let unconsumed =
                Self::recover_single_use(input.initialization_vector, input.piece_group_key);
            return Err(self.build_value_refusal(
                CipherValueRefusalCause::ReceiptFormRefusal {
                    slot: CipherInputSlot::PieceGroupKey,
                    reason: CipherReceiptRefusalReason::CrossSlotDeploymentIdMismatch {
                        reference_slot: CipherInputSlot::InitializationVector,
                        mismatched_slot: CipherInputSlot::PieceGroupKey,
                        expected_deployment_id: iv_view.deployment_id,
                        received_deployment_id: key_view.deployment_id,
                    },
                },
                unconsumed,
            ));
        }
        if iv_view.deployment_id != slice_view.deployment_id {
            let unconsumed =
                Self::recover_single_use(input.initialization_vector, input.piece_group_key);
            return Err(self.build_value_refusal(
                CipherValueRefusalCause::ReceiptFormRefusal {
                    slot: CipherInputSlot::InputSlice,
                    reason: CipherReceiptRefusalReason::CrossSlotDeploymentIdMismatch {
                        reference_slot: CipherInputSlot::InitializationVector,
                        mismatched_slot: CipherInputSlot::InputSlice,
                        expected_deployment_id: iv_view.deployment_id,
                        received_deployment_id: slice_view.deployment_id,
                    },
                },
                unconsumed,
            ));
        }
        if key_view.group_index != slice_view.group_index {
            let unconsumed =
                Self::recover_single_use(input.initialization_vector, input.piece_group_key);
            return Err(self.build_value_refusal(
                CipherValueRefusalCause::ReceiptFormRefusal {
                    slot: CipherInputSlot::InputSlice,
                    reason: CipherReceiptRefusalReason::CrossSlotGroupIndexMismatch {
                        key_group_index: key_view.group_index,
                        slice_group_index: slice_view.group_index,
                    },
                },
                unconsumed,
            ));
        }

        let slice_len_u32 = match u32::try_from(slice_view.slice_bytes.len()) {
            Ok(len) => len,
            Err(_) => {
                let unconsumed =
                    Self::recover_single_use(input.initialization_vector, input.piece_group_key);
                return Err(self.build_value_refusal(
                    Self::classify_decl_cause(
                        CipherInputSlot::InputSlice,
                        CipherDeclarationError::ArithmeticOverflow,
                    ),
                    unconsumed,
                ));
            }
        };
        let window = match CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
            geometry: &geometry_view.geometry,
            initialization_vector: iv_view.initialization_vector,
            group_index: slice_view.group_index,
            group_byte_offset: slice_view.group_byte_offset,
            slice_byte_length: slice_len_u32,
        })
        .and_then(|win| slice_view.validate_against_window(&win))
        {
            Ok(win) => win,
            Err(err) => {
                let unconsumed =
                    Self::recover_single_use(input.initialization_vector, input.piece_group_key);
                return Err(self.build_value_refusal(
                    Self::classify_decl_cause(CipherInputSlot::InputSlice, err),
                    unconsumed,
                ));
            }
        };

        let key_bytes = key_view.key_material.expose_secret_bytes();
        let mut transformed = Vec::with_capacity(slice_view.slice_bytes.len());
        for (chunk_idx, chunk) in slice_view.slice_bytes.chunks(16).enumerate() {
            let offset_u32 = u32::try_from(chunk_idx).expect("chunk index fits in u32");
            let block = match window.counter_block_at(offset_u32) {
                Ok(block) => block,
                Err(err) => {
                    let unconsumed = Self::recover_single_use(
                        input.initialization_vector,
                        input.piece_group_key,
                    );
                    return Err(self.build_value_refusal(
                        Self::classify_decl_cause(CipherInputSlot::InputSlice, err),
                        unconsumed,
                    ));
                }
            };
            let keystream = seekable_keystream_block(key_bytes, block.as_bytes());
            for (byte_offset, &byte) in chunk.iter().enumerate() {
                transformed.push(byte ^ keystream[byte_offset]);
            }
        }

        let out_kind = accepted.emitted_output_slice_form.payload_kind();
        let output_slice = match CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
            form_descriptor: accepted.emitted_output_slice_form,
            view: CipherSliceView {
                payload_kind: out_kind,
                slice_bytes: transformed,
                ..slice_view
            },
        }) {
            Ok(product) => product,
            Err(err) => {
                let unconsumed =
                    Self::recover_single_use(input.initialization_vector, input.piece_group_key);
                return Err(self.build_value_refusal(
                    Self::classify_decl_cause(CipherInputSlot::InputSlice, err),
                    unconsumed,
                ));
            }
        };

        let (committed_cipher_iv, initialization_vector_commit_receipt) =
            match input.initialization_vector {
                CipherIvSlotInput::MultiUseDeployment(_) => (None, None),
                CipherIvSlotInput::SingleUseAllocation(single_use_iv) => {
                    let outcome = single_use_iv
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        })
                        .expect("validated SingleUseCipherIvProduct commits under OutputEmission");
                    (Some(outcome.cipher_iv), Some(outcome.commit_receipt))
                }
            };
        let piece_group_key_commit_receipt = match input.piece_group_key {
            CipherKeySlotInput::MultiUseInMemory(_) => None,
            CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => Some(
                single_use_key
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .expect("validated SingleUsePieceGroupKeyProduct commits under OutputEmission"),
            ),
        };

        Ok(CipherOutput {
            output_slice,
            committed_cipher_iv,
            piece_group_key_commit_receipt,
            initialization_vector_commit_receipt,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTraceRecord {
    pub(super) span_fields: Vec<BTreeMap<String, String>>,
    pub(super) event_fields: Vec<BTreeMap<String, String>>,
}

struct MapFieldVisitor {
    fields: BTreeMap<String, String>,
}

impl MapFieldVisitor {
    fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }
}

impl Visit for MapFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

pub(super) struct TracingCaptureSubscriber {
    next_id: AtomicU64,
    pub(super) captured: std::sync::Arc<Mutex<CapturedTraceRecord>>,
}

impl TracingCaptureSubscriber {
    pub(super) fn new() -> (Self, std::sync::Arc<Mutex<CapturedTraceRecord>>) {
        let captured = std::sync::Arc::new(Mutex::new(CapturedTraceRecord::default()));
        (
            Self {
                next_id: AtomicU64::new(1),
                captured: captured.clone(),
            },
            captured,
        )
    }
}

impl Subscriber for TracingCaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut visitor = MapFieldVisitor::new();
        span.record(&mut visitor);
        self.captured
            .lock()
            .expect("trace capture mutex poisoned")
            .span_fields
            .push(visitor.fields);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(id)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        let mut visitor = MapFieldVisitor::new();
        values.record(&mut visitor);
        self.captured
            .lock()
            .expect("trace capture mutex poisoned")
            .span_fields
            .push(visitor.fields);
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = MapFieldVisitor::new();
        event.record(&mut visitor);
        self.captured
            .lock()
            .expect("trace capture mutex poisoned")
            .event_fields
            .push(visitor.fields);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}
