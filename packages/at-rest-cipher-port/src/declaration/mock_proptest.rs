//! Multi-sample seeded `proptest` valid-form builders for [`super::AtRestAssociatedDataContext`] and [`super::AtRestErasureReceiptProduct`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    InputFingerprintConstructorParamsOverrides, MAX_SETTLED_OUTPUT_SLOTS, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, arb_principal_id_for_form};
use protocol_products::envelope_and_pop_forms::AES_256_GCM_NONCE_BYTES;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
    SignatureSchemeId, arb_handshake_key_commitment_for_form, arb_pq_key_commitment,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use super::interface::{
    AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestContextStrategy,
    AtRestContextView, AtRestCustodyPurpose, AtRestErasureReason,
    AtRestErasureReceiptFormDescriptor, AtRestErasureReceiptStrategy, DeviceCustodyRole,
    HolderKeyringContextView, InFlightLeaseContextView, InternalBytes32Strategy,
    InternalBytes64Strategy, InternalNonceStrategy, InternalReaderHandshakeSample,
    InternalReaderHandshakeStrategy, PairwiseReaderSyncContextView, SettledOutcomeSlotContextView,
};
use super::mock::{AtRestContextConstructorParamsOverrides, build_at_rest_associated_data_context};
use super::mock_products::{
    AtRestErasureReceiptConstructorParamsOverrides, AtRestErasureReceiptViewOverrides,
    build_at_rest_erasure_receipt_product, build_at_rest_erasure_receipt_view,
};

pub(super) fn arb_nonzero_bytes64() -> InternalBytes64Strategy {
    (any::<u8>(), 1_u8..=u8::MAX)
        .prop_map(|(fill, first_nonzero)| {
            let mut arr = [fill; BYTES64_IDENTIFIER_BYTES];
            if arr == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                arr[0] = first_nonzero;
            }
            arr
        })
        .boxed()
}

pub(super) fn arb_nonzero_nonce() -> InternalNonceStrategy {
    (any::<u8>(), 1_u8..=u8::MAX)
        .prop_map(|(fill, first_nonzero)| {
            let mut arr = [fill; AES_256_GCM_NONCE_BYTES];
            if arr == [0_u8; AES_256_GCM_NONCE_BYTES] {
                arr[0] = first_nonzero;
            }
            arr
        })
        .boxed()
}

fn arb_nonzero_bytes32() -> InternalBytes32Strategy {
    (any::<u8>(), 1_u8..=u8::MAX)
        .prop_map(|(fill, first_nonzero)| {
            let mut arr = [fill; CORRELATION_ID_BYTE_LENGTH];
            if arr == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
                arr[0] = first_nonzero;
            }
            arr
        })
        .boxed()
}

fn distinct_reader_commitment_from_pq(
    pq: &protocol_products::key_commitment::PqKeyCommitment,
    mut candidate: [u8; BYTES64_IDENTIFIER_BYTES],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    if candidate == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        candidate[0] = 1_u8;
    }
    if let Ok(decoded) = pq.decode_receipt(PqKeyCommitmentReceiptParams {
        accepted_form: pq.form_descriptor(),
    }) {
        match decoded {
            PqKeyCommitmentView::InitialAnchor(init) => {
                if candidate == init.commitment {
                    candidate[0] = candidate[0].wrapping_add(1).max(1);
                }
            }
            PqKeyCommitmentView::RotationGuarded(rot) => {
                while candidate == rot.new_commitment || candidate == rot.previous_commitment {
                    candidate[0] = candidate[0].wrapping_add(1).max(1);
                }
            }
        }
    }
    candidate
}

fn arb_mldsa87_reader_handshake() -> InternalReaderHandshakeStrategy {
    (
        prop_oneof![
            Just(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
            Just(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            Just(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
        ],
        arb_nonzero_bytes64(),
    )
        .prop_map(|(hs_form, bytes)| InternalReaderHandshakeSample { hs_form, bytes })
        .boxed()
}

/// Emits valid [`super::AtRestAssociatedDataContext`] instances for a single [`AtRestContextFormDescriptor`].
pub fn arb_at_rest_associated_data_context_for_form(
    form_descriptor: AtRestContextFormDescriptor,
) -> AtRestContextStrategy {
    let principal_strategy = arb_principal_id_for_form(form_descriptor.principal_form());
    match form_descriptor.purpose() {
        AtRestCustodyPurpose::HolderKeyring => {
            let role = form_descriptor
                .device_role()
                .unwrap_or(DeviceCustodyRole::Root);
            let signer_strategy = match role {
                DeviceCustodyRole::Root => prop_oneof![
                    arb_handshake_key_commitment_for_form(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ),
                    arb_handshake_key_commitment_for_form(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    arb_handshake_key_commitment_for_form(
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                    ),
                ]
                .boxed(),
                DeviceCustodyRole::Reader => arb_mldsa87_reader_handshake()
                    .prop_map(|sample| {
                        build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides {
                                form_descriptor: Some(sample.hs_form),
                                view: Some(build_handshake_key_commitment_view(
                                    HandshakeKeyCommitmentViewOverrides {
                                        scheme_id: Some(SignatureSchemeId::MlDsa87),
                                        commitment: Some(sample.bytes),
                                    },
                                )),
                            },
                        )
                    })
                    .boxed(),
            };
            (
                principal_strategy,
                arb_pq_key_commitment(),
                signer_strategy,
                arb_nonzero_bytes64(),
                prop_oneof![Just(1_u32), 2_u32..=1_000_u32, Just(u32::MAX)],
            )
                .prop_map(
                    move |(principal, pq_anchor, signer, slot_id, blob_version)| {
                        build_at_rest_associated_data_context(
                            AtRestContextConstructorParamsOverrides {
                                form_descriptor: Some(form_descriptor),
                                view: Some(AtRestContextView::HolderKeyring(
                                    HolderKeyringContextView {
                                        holder_principal: principal,
                                        device_role: role,
                                        pq_anchor_commitment: pq_anchor,
                                        device_signer_commitment: signer,
                                        wrapping_key_slot_id: slot_id,
                                        keyring_blob_version: blob_version,
                                    },
                                )),
                            },
                        )
                    },
                )
                .boxed()
        }
        AtRestCustodyPurpose::InFlightLease => (
            principal_strategy,
            arb_nonzero_bytes32(),
            arb_nonzero_bytes64(),
            1_u64..=2_000_000_000_000_u64,
            1_u64..=10_000_u64,
            arb_nonzero_bytes64(),
            prop_oneof![Just(0_u16), 1_u16..=32_u16, Just(u16::MAX)],
        )
            .prop_map(
                move |(
                    principal,
                    corr_id,
                    stage_digest,
                    issued_at,
                    fence_seq,
                    fp_bytes,
                    slot_idx,
                )| {
                    let idempotency_key = build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::StageExecution),
                            correlation_id: Some(corr_id),
                            stage_identity_digest: Some(stage_digest),
                            issued_at_unix_millis: Some(issued_at),
                        },
                    );
                    let fencing_token =
                        build_fencing_token(FencingTokenConstructorParamsOverrides {
                            sequence: Some(fence_seq),
                        });
                    let input_fingerprint =
                        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                                bytes: Some(fp_bytes),
                            })),
                        });
                    build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        view: Some(AtRestContextView::InFlightLease(InFlightLeaseContextView {
                            holder_principal: principal,
                            idempotency_key,
                            fencing_token,
                            input_fingerprint,
                            custody_slot_index: slot_idx,
                        })),
                    })
                },
            )
            .boxed(),
        AtRestCustodyPurpose::SettledOutcomeSlot => {
            let custody_mode = form_descriptor
                .outcome_custody_mode()
                .unwrap_or(OutputSlotCustodyMode::EncryptedMultiUse);
            let max_slot_u16 =
                u16::try_from(MAX_SETTLED_OUTPUT_SLOTS.saturating_sub(1)).unwrap_or(15);
            (
                principal_strategy,
                arb_nonzero_bytes32(),
                arb_nonzero_bytes64(),
                1_u64..=2_000_000_000_000_u64,
                1_u64..=10_000_u64,
                prop_oneof![Just(0_u16), 1_u16..max_slot_u16, Just(max_slot_u16)],
            )
                .prop_map(
                    move |(principal, corr_id, stage_digest, issued_at, fence_seq, slot_idx)| {
                        let idempotency_key = build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides {
                                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                                correlation_id: Some(corr_id),
                                stage_identity_digest: Some(stage_digest),
                                issued_at_unix_millis: Some(issued_at),
                            },
                        );
                        let fencing_token =
                            build_fencing_token(FencingTokenConstructorParamsOverrides {
                                sequence: Some(fence_seq),
                            });
                        build_at_rest_associated_data_context(
                            AtRestContextConstructorParamsOverrides {
                                form_descriptor: Some(form_descriptor),
                                view: Some(AtRestContextView::SettledOutcomeSlot(
                                    SettledOutcomeSlotContextView {
                                        holder_principal: principal,
                                        idempotency_key,
                                        fencing_token,
                                        record_version: SettlementOutcomeRecordVersion::V1,
                                        custody_mode,
                                        slot_index: slot_idx,
                                    },
                                )),
                            },
                        )
                    },
                )
                .boxed()
        }
        AtRestCustodyPurpose::PairwiseReaderSync => {
            let algebra = form_descriptor.pairwise_algebra().unwrap_or(
                protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            );
            (
                principal_strategy,
                arb_pq_key_commitment(),
                arb_mldsa87_reader_handshake(),
                arb_nonzero_bytes64(),
                arb_nonzero_bytes64(),
            )
                .prop_map(
                    move |(principal, root_pq, sample, transcript_d, admission_d)| {
                        let distinct_bytes =
                            distinct_reader_commitment_from_pq(&root_pq, sample.bytes);
                        let reader_commitment = build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides {
                                form_descriptor: Some(sample.hs_form),
                                view: Some(build_handshake_key_commitment_view(
                                    HandshakeKeyCommitmentViewOverrides {
                                        scheme_id: Some(SignatureSchemeId::MlDsa87),
                                        commitment: Some(distinct_bytes),
                                    },
                                )),
                            },
                        );
                        build_at_rest_associated_data_context(
                            AtRestContextConstructorParamsOverrides {
                                form_descriptor: Some(form_descriptor),
                                view: Some(AtRestContextView::PairwiseReaderSync(
                                    PairwiseReaderSyncContextView {
                                        pairwise_algebra: algebra,
                                        holder_principal: principal,
                                        target_role: DeviceCustodyRole::Reader,
                                        root_pq_commitment: root_pq,
                                        reader_device_commitment: reader_commitment,
                                        pairing_transcript_digest: transcript_d,
                                        admission_transaction_digest: admission_d,
                                    },
                                )),
                            },
                        )
                    },
                )
                .boxed()
        }
    }
}

/// Emits valid [`super::AtRestAssociatedDataContext`] instances across all `14` closed [`AtRestContextFormDescriptor`] variants.
pub fn arb_at_rest_associated_data_context() -> AtRestContextStrategy {
    let strategies: Vec<AtRestContextStrategy> = AtRestContextFormDescriptor::ALL
        .into_iter()
        .map(arb_at_rest_associated_data_context_for_form)
        .collect();
    proptest::strategy::Union::new(strategies).boxed()
}

/// Emits valid [`super::AtRestErasureReceiptProduct`] instances for a single [`AtRestErasureReceiptFormDescriptor`].
pub fn arb_at_rest_erasure_receipt_product_for_form(
    form_descriptor: AtRestErasureReceiptFormDescriptor,
) -> AtRestErasureReceiptStrategy {
    let admitted_reasons: Vec<AtRestErasureReason> = AtRestErasureReason::ALL
        .into_iter()
        .filter(|reason| reason.is_admitted_for_purpose(form_descriptor.purpose()))
        .collect();
    let reason_strategy = proptest::sample::select(admitted_reasons);
    (
        arb_nonzero_bytes64(),
        arb_nonzero_bytes64(),
        arb_nonzero_bytes64(),
        reason_strategy,
    )
        .prop_map(move |(custody_id, key_slot_id, aad_digest, reason)| {
            build_at_rest_erasure_receipt_product(AtRestErasureReceiptConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: Some(build_at_rest_erasure_receipt_view(
                    AtRestErasureReceiptViewOverrides {
                        form_descriptor: Some(form_descriptor),
                        erased_ciphertext_custody_id: Some(custody_id),
                        erased_key_slot_id: Some(key_slot_id),
                        aad_commitment_digest: Some(aad_digest),
                        erasure_reason: Some(reason),
                        key_material_zeroized: Some(true),
                    },
                )),
            })
        })
        .boxed()
}

/// Emits valid [`super::AtRestErasureReceiptProduct`] instances across all `14` context forms and all `4` outer form kinds.
pub fn arb_at_rest_erasure_receipt_product() -> AtRestErasureReceiptStrategy {
    let suite = AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag;
    let strategies: Vec<AtRestErasureReceiptStrategy> = AtRestContextFormDescriptor::ALL
        .into_iter()
        .map(|context_form| {
            arb_at_rest_erasure_receipt_product_for_form(
                AtRestErasureReceiptFormDescriptor::resolve(suite, context_form),
            )
        })
        .collect();
    proptest::strategy::Union::new(strategies).boxed()
}
