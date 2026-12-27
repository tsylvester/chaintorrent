//! Shrinking `proptest` malformed-wire-frame generators and persisted minimal regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use ipc_port::declaration::{
    IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES, IpcCallerAuthorityTier, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcOperationIdentifier, MIN_PRE_PARSE_FRAME_BYTES,
};

use super::interface::{
    EncodeNamedPipeWireFrameDeps, EncodeNamedPipeWireFrameParams,
    NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX, NamedPipeWireFrame, NamedPipeWireFrameConstructorParams,
};
use super::wire::encode_named_pipe_wire_frame;

/// One malformed raw named-pipe wire frame test sample paired with its expected refusal label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedNamedPipeWireFrameCase {
    /// Short human-readable label identifying the malformed wire-frame class.
    pub label: &'static str,
    /// Corrupt raw wire byte slice handed to [`super::decode_untrusted_named_pipe_wire_frame`].
    pub raw_bytes: Vec<u8>,
}

/// Default pre-parse frame bound used when seeding malformed wire-frame corpora.
#[must_use]
pub const fn default_wire_frame_bound() -> IpcFrameBoundFormDescriptor {
    IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 16,
    }
}

fn valid_sample_wire_bytes() -> Vec<u8> {
    let frame = NamedPipeWireFrame::try_new(NamedPipeWireFrameConstructorParams {
        direction: IpcFrameDirection::Inbound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        operation: IpcOperationIdentifier::PackageResolve,
        correlation_id: [0x2A_u8; CORRELATION_ID_BYTE_LENGTH],
        idempotency_key_bytes: None,
        payload_body: b"pkg-resolve".to_vec(),
    })
    .expect("valid sample NamedPipeWireFrame constructs");
    encode_named_pipe_wire_frame(
        &EncodeNamedPipeWireFrameDeps {},
        EncodeNamedPipeWireFrameParams {
            frame_bound: default_wire_frame_bound(),
        },
        &frame,
    )
    .expect("valid sample NamedPipeWireFrame encodes")
}

/// Persisted minimal regression fixtures covering every malformed named-pipe wire-frame class replayed ahead of seeded generation (`XA-01@v2`, `XA-09@v2`).
#[must_use]
pub fn persisted_malformed_wire_frame_fixtures() -> Vec<MalformedNamedPipeWireFrameCase> {
    let valid = valid_sample_wire_bytes();

    let mut wrong_magic = valid.clone();
    wrong_magic[0] = b'X';

    let mut zero_len = Vec::with_capacity(8);
    zero_len.extend_from_slice(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX);
    zero_len.extend_from_slice(&0_u32.to_be_bytes());

    let mut exceeds_bound = Vec::with_capacity(12);
    exceeds_bound.extend_from_slice(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX);
    exceeds_bound.extend_from_slice(&(MIN_PRE_PARSE_FRAME_BYTES + 1).to_be_bytes());
    exceeds_bound.extend_from_slice(&[0xAA_u8; 4]);

    let mut trailing = valid.clone();
    trailing.push(0xFF_u8);

    let mut truncated_body = valid.clone();
    let _ = truncated_body.pop();

    let mut bad_field_frame = Vec::with_capacity(16);
    bad_field_frame.extend_from_slice(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX);
    bad_field_frame.extend_from_slice(&4_u32.to_be_bytes());
    bad_field_frame.extend_from_slice(&[0x00, 0x06, 0xFF, 0x00]);

    let mut wrong_direction_wire = valid.clone();
    // Byte 8..10 = field count (0x00, 0x06), byte 10 = Uint8 tag (0x02), byte 11 = direction wire code (1 -> 2 Outbound).
    if let Some(slot) = wrong_direction_wire.get_mut(11) {
        *slot = IpcFrameDirection::Outbound.wire_code();
    }

    let mut unknown_op_wire = valid.clone();
    // Field 0 (dir): bytes 10..12, Field 1 (tier): bytes 12..14, Field 2 (op): bytes 14..16.
    if let Some(slot) = unknown_op_wire.get_mut(15) {
        *slot = 0xFE_u8;
    }

    let mut zero_corr_wire = valid;
    // Field 3 (correlation_id): tag at byte 16, 32 bytes at 17..49.
    if let Some(slice) = zero_corr_wire.get_mut(17..49) {
        slice.fill(0_u8);
    }

    vec![
        MalformedNamedPipeWireFrameCase {
            label: "empty_bytes",
            raw_bytes: Vec::new(),
        },
        MalformedNamedPipeWireFrameCase {
            label: "truncated_header",
            raw_bytes: b"CTNP\x00\x00".to_vec(),
        },
        MalformedNamedPipeWireFrameCase {
            label: "wrong_magic_prefix",
            raw_bytes: wrong_magic,
        },
        MalformedNamedPipeWireFrameCase {
            label: "zero_declared_length",
            raw_bytes: zero_len,
        },
        MalformedNamedPipeWireFrameCase {
            label: "declared_length_exceeds_bound",
            raw_bytes: exceeds_bound,
        },
        MalformedNamedPipeWireFrameCase {
            label: "trailing_bytes",
            raw_bytes: trailing,
        },
        MalformedNamedPipeWireFrameCase {
            label: "truncated_field_frame_body",
            raw_bytes: truncated_body,
        },
        MalformedNamedPipeWireFrameCase {
            label: "corrupt_field_frame_tag",
            raw_bytes: bad_field_frame,
        },
        MalformedNamedPipeWireFrameCase {
            label: "mismatched_direction",
            raw_bytes: wrong_direction_wire,
        },
        MalformedNamedPipeWireFrameCase {
            label: "unknown_operation_wire_code",
            raw_bytes: unknown_op_wire,
        },
        MalformedNamedPipeWireFrameCase {
            label: "zero_correlation_id",
            raw_bytes: zero_corr_wire,
        },
    ]
}

/// Shrinking `proptest` strategy generating malformed named-pipe wire frames across pre-parse, codec, and semantic failure classes.
pub fn arb_malformed_named_pipe_wire_frame_bytes() -> BoxedStrategy<MalformedNamedPipeWireFrameCase>
{
    let valid_base = valid_sample_wire_bytes();
    let base_for_magic = valid_base.clone();
    let base_for_trailing = valid_base.clone();
    let base_for_trunc = valid_base.clone();
    let base_for_bad_code = valid_base;

    let truncated_header = prop::collection::vec(any::<u8>(), 0..8).prop_map(|raw_bytes| {
        MalformedNamedPipeWireFrameCase {
            label: "short_header",
            raw_bytes,
        }
    });

    let wrong_magic = (any::<[u8; 4]>().prop_filter("non-CTNP magic", |m| {
        m != &NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX
    }))
    .prop_map(move |bad_magic| {
        let mut raw_bytes = base_for_magic.clone();
        raw_bytes[..4].copy_from_slice(&bad_magic);
        MalformedNamedPipeWireFrameCase {
            label: "bad_magic",
            raw_bytes,
        }
    });

    let oversized_declared = ((MIN_PRE_PARSE_FRAME_BYTES + 1)..=(MIN_PRE_PARSE_FRAME_BYTES + 4096))
        .prop_map(|declared_len| {
            let mut raw_bytes = Vec::with_capacity(12);
            raw_bytes.extend_from_slice(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX);
            raw_bytes.extend_from_slice(&declared_len.to_be_bytes());
            raw_bytes.extend_from_slice(&[0x55_u8; 4]);
            MalformedNamedPipeWireFrameCase {
                label: "oversized_declared_length",
                raw_bytes,
            }
        });

    let trailing_bytes = prop::collection::vec(any::<u8>(), 1..=16).prop_map(move |extra| {
        let mut raw_bytes = base_for_trailing.clone();
        raw_bytes.extend_from_slice(&extra);
        MalformedNamedPipeWireFrameCase {
            label: "trailing_bytes",
            raw_bytes,
        }
    });

    let truncated_body = (1_usize..=16_usize).prop_map(move |cut| {
        let mut raw_bytes = base_for_trunc.clone();
        let target_len = raw_bytes.len().saturating_sub(cut).max(8);
        raw_bytes.truncate(target_len);
        MalformedNamedPipeWireFrameCase {
            label: "truncated_body",
            raw_bytes,
        }
    });

    let bad_wire_code = (0_usize..=2_usize, 100_u8..=255_u8).prop_map(move |(slot_idx, bad)| {
        let mut raw_bytes = base_for_bad_code.clone();
        let byte_offset = 11_usize.saturating_add(slot_idx.saturating_mul(2));
        if let Some(slot) = raw_bytes.get_mut(byte_offset) {
            *slot = bad;
        }
        MalformedNamedPipeWireFrameCase {
            label: "invalid_wire_code",
            raw_bytes,
        }
    });

    let corrupt_body = prop::collection::vec(any::<u8>(), 1..=64).prop_map(|body| {
        let len_u32 = u32::try_from(body.len()).unwrap_or(1_u32);
        let mut raw_bytes = Vec::with_capacity(8_usize.saturating_add(body.len()));
        raw_bytes.extend_from_slice(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX);
        raw_bytes.extend_from_slice(&len_u32.to_be_bytes());
        raw_bytes.extend_from_slice(&body);
        MalformedNamedPipeWireFrameCase {
            label: "corrupt_field_frame_body",
            raw_bytes,
        }
    });

    let bad_idempotency_len = (1_usize..=200_usize).prop_filter("not 105 bytes", |len| {
        *len != IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES
    });
    let corrupt_idempotency = bad_idempotency_len.prop_map(|len| {
        let mut raw_bytes = Vec::with_capacity(16);
        raw_bytes.extend_from_slice(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX);
        let payload_len = u32::try_from(len).unwrap_or(1_u32);
        raw_bytes.extend_from_slice(&payload_len.to_be_bytes());
        raw_bytes.resize(8_usize.saturating_add(len), 0x00_u8);
        MalformedNamedPipeWireFrameCase {
            label: "corrupt_idempotency_width",
            raw_bytes,
        }
    });

    prop_oneof![
        truncated_header,
        wrong_magic,
        oversized_declared,
        trailing_bytes,
        truncated_body,
        bad_wire_code,
        corrupt_body,
        corrupt_idempotency,
    ]
    .boxed()
}

/// Materializes `count` deterministic malformed named-pipe wire-frame samples from `seed`.
#[must_use]
pub fn generate_malformed_named_pipe_wire_frame_bytes(
    seed: u64,
    count: usize,
) -> Vec<MalformedNamedPipeWireFrameCase> {
    let mut seed_bytes = [0_u8; 32];
    seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    seed_bytes[8..16].copy_from_slice(&0x4E50_5746_5F46_555A_u64.to_le_bytes());
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let strategy = arb_malformed_named_pipe_wire_frame_bytes();

    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("arb_malformed_named_pipe_wire_frame_bytes produces a sample");
        samples.push(tree.current());
    }
    samples
}
