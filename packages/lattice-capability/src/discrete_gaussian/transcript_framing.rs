//! Injective `SHAKE256` transcript framing and input-bounds validation for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use tiny_keccak::{Hasher, Shake};

use super::interface::{
    DiscreteDistributionKind, DiscreteGaussianError, MAX_DOMAIN_TAG_BYTE_LENGTH,
    MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH,
};

const TRANSCRIPT_DOMAIN_PREFIX: &[u8] = b"CT-DISCRETE-GAUSSIAN-V1";

#[derive(Clone, Copy)]
pub(super) enum VectorFramingSlot {
    Single,
    Vector { count: usize, index: usize },
}

pub(super) struct FramingMetadata<'a> {
    pub(super) kind: DiscreteDistributionKind,
    pub(super) parameter_bytes: &'a [u8],
    pub(super) vector_slot: VectorFramingSlot,
    pub(super) stream_counter: u64,
    pub(super) seed: &'a SecretWrapper,
    pub(super) domain_tag: &'a [u8],
    pub(super) transcript_context: &'a [u8],
}

pub(super) fn validate_framing_inputs(
    seed: &SecretWrapper,
    domain_tag: &[u8],
    transcript_context: &[u8],
) -> Result<(), DiscreteGaussianError> {
    let actual_seed_len = seed.form_descriptor().declared_byte_length();
    if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&actual_seed_len) {
        return Err(DiscreteGaussianError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: actual_seed_len,
        });
    }
    if domain_tag.is_empty() {
        return Err(DiscreteGaussianError::EmptyDomainTag);
    }
    if domain_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH {
        return Err(DiscreteGaussianError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: domain_tag.len(),
        });
    }
    if transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH {
        return Err(DiscreteGaussianError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: transcript_context.len(),
        });
    }
    Ok(())
}

pub(super) fn init_shake256_sampler(meta: &FramingMetadata<'_>) -> Shake {
    let mut shake = Shake::v256();
    shake.update(TRANSCRIPT_DOMAIN_PREFIX);
    shake.update(&[meta.kind.tag()]);
    let param_len = u32::try_from(meta.parameter_bytes.len()).unwrap_or(0);
    shake.update(&param_len.to_le_bytes());
    shake.update(meta.parameter_bytes);

    match meta.vector_slot {
        VectorFramingSlot::Single => {
            shake.update(&[0_u8]);
        }
        VectorFramingSlot::Vector { count, index } => {
            shake.update(&[1_u8]);
            shake.update(&u32::try_from(count).unwrap_or(0).to_le_bytes());
            shake.update(&u32::try_from(index).unwrap_or(0).to_le_bytes());
        }
    }
    shake.update(&meta.stream_counter.to_le_bytes());

    let tag_len = u32::try_from(meta.domain_tag.len()).unwrap_or(0);
    shake.update(&tag_len.to_le_bytes());
    shake.update(meta.domain_tag);

    let ctx_len = u32::try_from(meta.transcript_context.len()).unwrap_or(0);
    shake.update(&ctx_len.to_le_bytes());
    shake.update(meta.transcript_context);

    let descriptor = meta.seed.form_descriptor();
    shake.update(&[
        descriptor.material_kind().tag(),
        descriptor.custody_class().tag(),
    ]);
    let seed_len = u32::try_from(descriptor.declared_byte_length()).unwrap_or(0);
    shake.update(&seed_len.to_le_bytes());
    shake.update(meta.seed.expose_secret_bytes());
    shake
}
