//! Unit tests proving `<EntropyPortSubstitute as IEntropyPort>::invoke` across deterministic `KMAC256` draw derivation, holder-scoped receipt refusals, and malformed request refusals.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParamsOverrides, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, build_keyed_digest_params, build_secret_wrapper,
};

use crate::declaration::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_ENCODING_VERSION_V1, EncodeEntropyRequestParamsOverrides,
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError,
    EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptorOverrides,
    EntropyHandleScopeConstructorParamsOverrides, EntropyInputOverrides,
    EntropyPlanParamsOverrides, EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_bounds, build_entropy_draw_form_descriptor, build_entropy_handle_scope,
    build_entropy_input, build_entropy_plan_params, build_entropy_request_form_descriptor,
    build_entropy_request_product, wrap_malformed_entropy_request_product,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, EntropySlot, build_entropy_member_source_params,
    build_entropy_refusal_params,
};
use crate::port::{
    EntropyInvocationEnvelope, EntropyPortParamsOverrides, EntropyPortPayloadOverrides,
    IEntropyPort, build_entropy_port_params, build_entropy_port_payload,
};

use super::interface::{
    ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION, ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX,
    EntropySubstituteActiveMode, EntropySubstituteFaultKind, EntropySubstituteInitialState,
    EntropySubstituteMemberError, EntropySubstituteRecordedOutcome,
};
use super::mock::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteCallRecordOverrides,
    build_entropy_port_substitute, build_entropy_substitute_call_record,
};
use super::test::poll_future_to_completion;

/// Covers: CR-05, BRANCH-SUBSTITUTE-INVOKE-SEEDED-DRAW-SUCCESS
/// Contract: SeededHealthy substitutes derive deterministic 64-byte KMAC256 blocks keyed exclusively by (seed, draw_sequence, block_index, draw_byte_length), matching independent KMAC256 block computation, replaying identically across distinct StageIdempotencyKey timestamps, diverging across distinct seeds, never repeating consecutive draws under identical keys, and normalizing zero-remaining TransientFaultCountdown on draw emission.
/// Arrange: two identically seeded substitutes (seed 0x4242_CAFE), one differently seeded substitute (seed 0x9999_BEEF), one zero-remaining TransientFaultsThenHealthy substitute (seed 0x4242_CAFE), single-block 32-byte and multi-block 100-byte draw requests with distinct StageIdempotencyKey timestamps, and an independent KMAC256 reference computation for sequence 0 (32 bytes) and sequence 1 (100 bytes across blocks 0 and 1).
/// Act: invoke two consecutive 32-byte and 100-byte draws on both identically seeded substitutes under differing timestamps, invoke a third 32-byte draw on the first substitute under the first key, invoke a 32-byte draw on the differently seeded substitute and on the normalized zero-fault substitute.
/// Assert: identically seeded draws match byte-for-byte despite differing idempotency-key timestamps and match the independent KMAC256 block specification, consecutive 32-byte draws under identical keys differ, different seeds produce distinct draws, normalized zero-fault substitute matches sequence 0, and snapshot tallies advance monotonically.
#[test]
fn substitute_invoke_emits_deterministic_kmac256_draws_invariant_to_idempotency_timestamp_and_non_repeating_across_sequences_and_multiblock_widths()
 {
    // Arrange
    let seed: u64 = 0x4242_CAFE;
    let first_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed }),
            ..Default::default()
        });
    let replay_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed }),
            ..Default::default()
        });
    let other_seed_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 0x9999_BEEF }),
            ..Default::default()
        });
    let zero_transient_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::TransientFaultsThenHealthy {
                seed,
                remaining_fault_count: 0,
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            }),
            ..Default::default()
        });

    let mut expected_key = [0_u8; 32];
    expected_key[..24].copy_from_slice(ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX);
    expected_key[24..].copy_from_slice(&seed.to_le_bytes());
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 8,
        }),
        secret_bytes: Some(seed.to_le_bytes().to_vec()),
    });
    let mut seq0_ctx = [0_u8; 20];
    seq0_ctx[..8].copy_from_slice(&0_u64.to_le_bytes());
    seq0_ctx[8..16].copy_from_slice(&0_u64.to_le_bytes());
    seq0_ctx[16..20].copy_from_slice(&32_u32.to_le_bytes());
    let expected_seq0_block = seed_wrapper
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(&expected_key),
            customization: Some(ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION),
            context: Some(&seq0_ctx),
        }))
        .expect("valid KMAC256 params succeed");

    let mut seq1_b0_ctx = [0_u8; 20];
    seq1_b0_ctx[..8].copy_from_slice(&1_u64.to_le_bytes());
    seq1_b0_ctx[8..16].copy_from_slice(&0_u64.to_le_bytes());
    seq1_b0_ctx[16..20].copy_from_slice(&100_u32.to_le_bytes());
    let mut seq1_b1_ctx = [0_u8; 20];
    seq1_b1_ctx[..8].copy_from_slice(&1_u64.to_le_bytes());
    seq1_b1_ctx[8..16].copy_from_slice(&1_u64.to_le_bytes());
    seq1_b1_ctx[16..20].copy_from_slice(&100_u32.to_le_bytes());
    let seq1_b0 = seed_wrapper
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(&expected_key),
            customization: Some(ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION),
            context: Some(&seq1_b0_ctx),
        }))
        .expect("valid block 0 KMAC256");
    let seq1_b1 = seed_wrapper
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            digest_key: Some(&expected_key),
            customization: Some(ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION),
            context: Some(&seq1_b1_ctx),
        }))
        .expect("valid block 1 KMAC256");
    let mut expected_100_bytes = Vec::with_capacity(100);
    expected_100_bytes.extend_from_slice(&seq1_b0.bytes[..KEYED_DIGEST_BYTE_LENGTH]);
    expected_100_bytes.extend_from_slice(&seq1_b1.bytes[..36]);

    let params_32 = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let pay32_t1 = build_entropy_port_payload(EntropyPortPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(1_700_000_001_000),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let pay32_t2 = build_entropy_port_payload(EntropyPortPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(1_900_000_999_000),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params_100 = build_entropy_port_params(EntropyPortParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(100),
        })),
    });
    let request_100 = build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
        form_descriptor: Some(build_entropy_request_form_descriptor(
            EntropyRequestFormDescriptorOverrides {
                draw_byte_length: Some(100),
            },
        )),
        ..Default::default()
    });
    let pay100_t1 = build_entropy_port_payload(EntropyPortPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(1_700_000_002_000),
                ..Default::default()
            },
        )),
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(request_100.clone()),
            },
        ))),
    });
    let pay100_t2 = build_entropy_port_payload(EntropyPortPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(1_950_000_000_000),
                ..Default::default()
            },
        )),
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(request_100),
            },
        ))),
    });

    // Act
    let first_32 = poll_future_to_completion(first_sub.invoke(params_32, pay32_t1.clone()))
        .expect("seq 0 32B draw");
    let replay_32 = poll_future_to_completion(replay_sub.invoke(params_32, pay32_t2))
        .expect("replay seq 0 32B");
    let first_100 = poll_future_to_completion(first_sub.invoke(params_100, pay100_t1))
        .expect("seq 1 100B draw");
    let replay_100 = poll_future_to_completion(replay_sub.invoke(params_100, pay100_t2))
        .expect("replay seq 1 100B");
    let third_32_same_key =
        poll_future_to_completion(first_sub.invoke(params_32, pay32_t1.clone()))
            .expect("seq 2 32B draw under identical key");
    let other_seed_32 =
        poll_future_to_completion(other_seed_sub.invoke(params_32, pay32_t1.clone()))
            .expect("other seed 32B draw");
    let zero_transient_32 =
        poll_future_to_completion(zero_transient_sub.invoke(params_32, pay32_t1))
            .expect("zero-remaining transient draw");

    // Assert
    assert_eq!(first_32, replay_32);
    assert_eq!(first_100, replay_100);
    assert_eq!(first_32, zero_transient_32);
    assert_ne!(first_32, third_32_same_key);
    assert_ne!(first_32, other_seed_32);

    let decoded_32 = first_32
        .random_bytes
        .decode_receipt(build_entropy_draw_form_descriptor(
            EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(32),
            },
        ))
        .expect("valid 32B receipt");
    assert_eq!(
        decoded_32.random_bytes.expose_secret_bytes(),
        &expected_seq0_block.bytes[..32]
    );

    let decoded_100 = first_100
        .random_bytes
        .decode_receipt(build_entropy_draw_form_descriptor(
            EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(100),
            },
        ))
        .expect("valid 100B receipt");
    assert_eq!(
        decoded_100.random_bytes.expose_secret_bytes(),
        expected_100_bytes.as_slice()
    );

    let snap = first_sub.snapshot().expect("snapshot succeeds");
    assert_eq!(snap.total_call_count, 3);
    assert_eq!(snap.emitted_draw_count, 3);
    assert_eq!(snap.next_draw_sequence, 3);
} // substitute_invoke_emits_deterministic_kmac256_draws_invariant_to_idempotency_timestamp_and_non_repeating_across_sequences_and_multiblock_widths

/// Covers: CR-05, BRANCH-SUBSTITUTE-INVOKE-RECEIPT-FORM-REFUSAL, BRANCH-SUBSTITUTE-INVOKE-MALFORMED-REQUEST-REFUSAL
/// Contract: invoke refuses widths outside the holder's narrowed EntropyHandleScope or cross-slot width mismatches with ValueRefusal over ReceiptFormRefusal { expected_slot: Request }, refuses corrupt canonical request frames with ValueRefusal carrying EntropySubstituteMemberError::MalformedRequestReceipt, and records both refusals without advancing next_draw_sequence or mutating active_mode.
/// Arrange: a substitute narrowed to [16, 32] in FailAfterHealthyDraws { healthy_draw_budget: 1 } state, an out-of-scope 64-byte request, a cross-slot 16-vs-32 mismatched request, and a malformed 16-byte request frame carrying ENTROPY_DRAW_ENCODING_TAG (0xE1).
/// Act: invoke the out-of-scope request, cross-slot mismatched request, and malformed request, then inspect snapshot().
/// Assert: out-of-scope and cross-slot calls return Err(ValueRefusal, ReceiptFormRefusal(Request)), malformed call returns Err(ValueRefusal) downcasting to MalformedRequestReceipt(InvalidRequestEncodingTag), total_call_count equals 3 while emitted_draw_count and next_draw_sequence remain 0, active_mode remains HealthyDrawBudgetCountdown { remaining_healthy_draws: 1 }, and recorded_calls matches the 3 built refusal records.
#[test]
fn substitute_invoke_refuses_out_of_scope_receipt_forms_and_malformed_requests_without_advancing_draw_sequence_or_fault_schedule()
 {
    // Arrange
    let declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let holder_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(32),
    });
    let scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(declaration.draw_bounds()),
        holder_draw_bounds: Some(holder_bounds),
    });
    let substitute =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration),
            handle_scope: Some(scope),
            initial_state: Some(EntropySubstituteInitialState::FailAfterHealthyDraws {
                seed: 0xABCD,
                healthy_draw_budget: 1,
                fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
            }),
        });

    let params_64 = build_entropy_port_params(EntropyPortParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(64),
        })),
    });
    let payload_64 = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(build_entropy_request_form_descriptor(
                            EntropyRequestFormDescriptorOverrides {
                                draw_byte_length: Some(64),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        ))),
        ..Default::default()
    });
    let params_16 = build_entropy_port_params(EntropyPortParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(16),
        })),
    });
    let payload_32 = build_entropy_port_payload(EntropyPortPayloadOverrides::default());

    let form_16 = build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
        draw_byte_length: Some(16),
    });
    let [w0, w1, w2, w3] = 16_u32.to_le_bytes();
    let corrupt_product = wrap_malformed_entropy_request_product(
        form_16,
        vec![
            ENTROPY_DRAW_ENCODING_TAG,
            ENTROPY_ENCODING_VERSION_V1,
            w0,
            w1,
            w2,
            w3,
        ],
    );
    let payload_corrupt = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(corrupt_product),
            },
        ))),
        ..Default::default()
    });

    // Act
    let out_of_scope_err =
        poll_future_to_completion(substitute.invoke(params_64, payload_64.clone()))
            .expect_err("out-of-scope 64B must fail acceptance");
    let mismatch_err = poll_future_to_completion(substitute.invoke(params_16, payload_32.clone()))
        .expect_err("16B plan vs 32B request must fail acceptance");
    let malformed_err =
        poll_future_to_completion(substitute.invoke(params_16, payload_corrupt.clone()))
            .expect_err("wrong framing tag must fail receipt decode");
    let snap = substitute.snapshot().expect("snapshot succeeds");

    // Assert
    let expected_slot_refusal = EntropyError::from_refusal_detail(build_entropy_refusal_params(
        EntropyRefusalParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            }),
        },
    ));
    assert_eq!(out_of_scope_err, expected_slot_refusal);
    assert_eq!(mismatch_err, expected_slot_refusal);

    let expected_decode_err = EntropyDeclarationError::InvalidRequestEncodingTag {
        expected_tag: 0xE0,
        actual_tag: ENTROPY_DRAW_ENCODING_TAG,
    };
    let expected_malformed_outer =
        EntropyError::from_member_source(build_entropy_member_source_params(
            EntropySubstituteMemberError::MalformedRequestReceipt(expected_decode_err),
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
            },
        ));
    assert_eq!(malformed_err, expected_malformed_outer);
    assert_eq!(
        malformed_err.downcast_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::MalformedRequestReceipt(
            expected_decode_err
        ))
    );

    assert_eq!(snap.total_call_count, 3);
    assert_eq!(snap.emitted_draw_count, 0);
    assert_eq!(snap.next_draw_sequence, 0);
    assert_eq!(
        snap.active_mode,
        EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
            remaining_healthy_draws: 1,
            fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
        }
    );
    assert_eq!(
        snap.recorded_calls,
        vec![
            build_entropy_substitute_call_record(EntropySubstituteCallRecordOverrides {
                call_index: Some(0),
                idempotency_key: Some(payload_64.idempotency_key),
                plan_params: Some(params_64.plan_params),
                outcome: Some(EntropySubstituteRecordedOutcome::ReceiptFormRejected {
                    expected_slot: EntropySlot::Request,
                }),
                ..Default::default()
            }),
            build_entropy_substitute_call_record(EntropySubstituteCallRecordOverrides {
                call_index: Some(1),
                idempotency_key: Some(payload_32.idempotency_key),
                plan_params: Some(params_16.plan_params),
                request_form: Some(build_entropy_request_form_descriptor(
                    EntropyRequestFormDescriptorOverrides::default(),
                )),
                outcome: Some(EntropySubstituteRecordedOutcome::ReceiptFormRejected {
                    expected_slot: EntropySlot::Request,
                }),
            }),
            build_entropy_substitute_call_record(EntropySubstituteCallRecordOverrides {
                call_index: Some(2),
                idempotency_key: Some(payload_corrupt.idempotency_key),
                plan_params: Some(params_16.plan_params),
                request_form: Some(form_16),
                outcome: Some(EntropySubstituteRecordedOutcome::MalformedRequestRejected {
                    error: expected_decode_err,
                }),
            }),
        ]
    );
} // substitute_invoke_refuses_out_of_scope_receipt_forms_and_malformed_requests_without_advancing_draw_sequence_or_fault_schedule
