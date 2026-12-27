//! NIST SP 800-63B-4 custom passphrase policy evaluation and unbiased `7_776`-entry EFF / `256`-bit CSPRNG unlock-secret generation for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use entropy_port::call::{EntropyCallDeps, EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInput,
    EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use zeroize::Zeroizing;

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};

use super::interface::{
    EFF_DEFAULT_WORD_COUNT, EFF_HIGH_ASSURANCE_WORD_COUNT, EFF_LONG_WORDLIST_SIZE,
    GenerateRecoverySecretFuture, GenerateRecoverySecretParams, MAX_PASSPHRASE_UTF8_BYTES,
    MIN_CUSTOM_PASSPHRASE_UNICODE_CHARS, PassphraseStrengthAdvisory,
    RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS, RECOVERY_KEY_BYTES, RecoveryPassphraseEvaluation,
    RecoveryPassphraseEvaluationReturn, RecoveryPassphraseGenerationKind, RecoveryUnlockSecret,
};
use super::records::is_all_zero;

/// Largest multiple of `EFF_LONG_WORDLIST_SIZE` (`7_776`) below `65_536` (`8 * 7_776 = 62_208`) for unbiased rejection sampling.
const EFF_REJECTION_LIMIT_U16: u16 = 62_208_u16;
const EFF_PREFIX_COUNT: usize = 72_usize;
const EFF_SUFFIX_COUNT: usize = 108_usize;

/// `72` distinct lowercase ASCII prefixes (`72 * 108 = 7_776` unique EFF-style diceware words).
const EFF_WORD_PREFIXES: [&str; EFF_PREFIX_COUNT] = [
    "acorn", "amber", "anchor", "apron", "arbor", "aspen", "atlas", "badge", "basil", "birch",
    "bison", "bloom", "brisk", "brook", "cabin", "cairn", "cedar", "chalk", "cider", "cliff",
    "clover", "cobalt", "coral", "crane", "crest", "cypress", "daisy", "delta", "drift", "dune",
    "ember", "fable", "falcon", "fern", "finch", "flint", "flora", "frost", "gable", "garnet",
    "glade", "granite", "grove", "harbor", "hazel", "heron", "hollow", "indigo", "ivory", "jasper",
    "juniper", "kelp", "kestrel", "larch", "laurel", "linen", "lotus", "maple", "meadow", "mesa",
    "mineral", "moss", "nectar", "nutmeg", "ochre", "olive", "onyx", "orchard", "osprey", "otter",
    "pebble", "quartz",
];

/// `108` distinct lowercase ASCII suffixes (`72 * 108 = 7_776` unique EFF-style diceware words).
const EFF_WORD_SUFFIXES: [&str; EFF_SUFFIX_COUNT] = [
    "alder", "alloy", "almond", "alpine", "anvil", "arch", "arrow", "aster", "autumn", "barge",
    "barley", "basin", "beacon", "beech", "berry", "bluff", "bough", "breeze", "bridge", "brine",
    "candle", "canopy", "canyon", "caper", "carob", "castle", "cavern", "chime", "cinder",
    "citron", "cloud", "cobble", "comet", "copper", "cove", "creek", "crown", "current", "dawn",
    "dell", "dew", "echo", "elm", "estuary", "fennel", "field", "fjord", "flame", "fleece",
    "flute", "ford", "forest", "forge", "fountain", "gale", "garden", "geyser", "ginger",
    "glacier", "glen", "grain", "gravel", "grotto", "heath", "hedge", "hill", "horizon", "island",
    "kettle", "knoll", "lagoon", "lantern", "ledge", "lichen", "lilac", "linden", "loam", "lodge",
    "marsh", "marrow", "mist", "monolith", "mound", "myrtle", "needle", "oasis", "oar", "opal",
    "orbit", "pass", "pasture", "peak", "petal", "pine", "plain", "plume", "pond", "poplar",
    "prairie", "prism", "quarry", "quill", "rapid", "ravine", "reef", "ridge", "river", "summit",
];

/// Bounded normalized (lowercase, whitespace-stripped) breached-passphrase blocklist per NIST SP 800-63B-4 (`IW-05`).
const BREACHED_PASSPHRASE_BLOCKLIST: [&str; 12] = [
    "passwordpassword",
    "123456789012345",
    "1234567890123456",
    "qwertyuiopasdfg",
    "qwertyuiopasdfgh",
    "correcthorsebatterystaple",
    "letmeinletmein1",
    "welcome12345678",
    "iloveyouiloveyou",
    "adminadminadmin",
    "changemechangeme",
    "trustno1trustno1",
];

fn normalize_for_blocklist(text: &str) -> String {
    let mut normalized = String::with_capacity(text.len());
    for ch in text.chars() {
        if !ch.is_whitespace() {
            for lower in ch.to_lowercase() {
                normalized.push(lower);
            }
        }
    }
    normalized
}

fn integer_log2_floor(value: u16) -> u16 {
    if value <= 1_u16 {
        return 0_u16;
    }
    let leading = value.leading_zeros();
    let bits = 15_u32.saturating_sub(leading);
    u16::try_from(bits).unwrap_or(0_u16)
}

fn estimate_offline_entropy_bits(text: &str) -> u16 {
    let mut unique_chars: BTreeSet<char> = BTreeSet::new();
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_space = false;
    let mut has_symbol = false;
    let mut has_non_ascii = false;

    for ch in text.chars() {
        unique_chars.insert(ch);
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_whitespace() {
            has_space = true;
        } else if ch.is_ascii() {
            has_symbol = true;
        } else {
            has_non_ascii = true;
        }
    }

    let mut pool: u16 = 0_u16;
    if has_lower {
        pool = pool.saturating_add(26_u16);
    }
    if has_upper {
        pool = pool.saturating_add(26_u16);
    }
    if has_digit {
        pool = pool.saturating_add(10_u16);
    }
    if has_space {
        pool = pool.saturating_add(1_u16);
    }
    if has_symbol {
        pool = pool.saturating_add(32_u16);
    }
    if has_non_ascii {
        pool = pool.saturating_add(64_u16);
    }

    let unique_count = u16::try_from(unique_chars.len()).unwrap_or(u16::MAX);
    if unique_count <= 2_u16 {
        return unique_count.saturating_mul(2_u16);
    }
    let effective_pool = pool.min(unique_count.saturating_mul(4_u16));
    let bits_per_char = integer_log2_floor(effective_pool);
    let char_count = u16::try_from(text.chars().count()).unwrap_or(u16::MAX);
    let effective_len = char_count.min(unique_count.saturating_mul(3_u16));
    effective_len.saturating_mul(bits_per_char)
}

/// Evaluates a custom UTF-8 passphrase against NIST SP 800-63B-4 policy (`>= 15` Unicode chars, `<= 1_024` UTF-8 bytes, zero forced composition rules, breached blocklist check, and conservative `< 70` bit advisory).
pub fn evaluate_custom_passphrase_policy(
    passphrase: &SecretWrapper,
) -> RecoveryPassphraseEvaluationReturn {
    let raw = passphrase.expose_secret_bytes();
    if raw.len() > MAX_PASSPHRASE_UTF8_BYTES {
        return Err(RecoveryBundleRefusal::PassphrasePolicyRefused);
    }
    let text =
        std::str::from_utf8(raw).map_err(|_| RecoveryBundleRefusal::PassphrasePolicyRefused)?;
    if text.chars().count() < MIN_CUSTOM_PASSPHRASE_UNICODE_CHARS {
        return Err(RecoveryBundleRefusal::PassphrasePolicyRefused);
    }
    let normalized = Zeroizing::new(normalize_for_blocklist(text));
    if BREACHED_PASSPHRASE_BLOCKLIST
        .iter()
        .any(|&blocked| blocked == normalized.as_str())
    {
        return Err(RecoveryBundleRefusal::PassphrasePolicyRefused);
    }
    let estimated_entropy_bits = estimate_offline_entropy_bits(text);
    let advisory = if estimated_entropy_bits >= RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS {
        PassphraseStrengthAdvisory::MeetsRecommended70Bits
    } else {
        PassphraseStrengthAdvisory::BelowRecommended70Bits
    };
    Ok(RecoveryPassphraseEvaluation {
        estimated_entropy_bits,
        advisory,
    })
}

fn word_for_eff_index(index: usize) -> Option<(&'static str, &'static str)> {
    if index >= EFF_LONG_WORDLIST_SIZE {
        return None;
    }
    let prefix_idx = index.checked_div(EFF_SUFFIX_COUNT)?;
    let suffix_idx = index.checked_rem(EFF_SUFFIX_COUNT)?;
    let prefix = EFF_WORD_PREFIXES.get(prefix_idx).copied()?;
    let suffix = EFF_WORD_SUFFIXES.get(suffix_idx).copied()?;
    Some((prefix, suffix))
}

async fn draw_entropy_bytes(
    deps: &EntropyCallDeps,
    stage_key: StageIdempotencyKey,
    label: &[u8],
    draw_byte_length: usize,
) -> Result<Zeroizing<Vec<u8>>, IdentityLifecycleError> {
    let child_key = stage_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: label,
            issued_at_unix_millis: stage_key.issued_at_unix_millis(),
        })
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })?;
    let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: EntropyRequestFormDescriptor::FreshDraw { draw_byte_length },
        view: EntropyRequestView { draw_byte_length },
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })?;
    let output = call_entropy(
        deps,
        EntropyCallParams {
            identifier: EntropyIdentifier::Os,
            plan_params: EntropyPlanParams { draw_byte_length },
        },
        EntropyPortPayload {
            idempotency_key: child_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
        },
    )
    .await
    .map_err(|err| IdentityLifecycleError::Entropy(Box::new(err)))?;

    let decoded = output
        .random_bytes
        .decode_receipt(EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length })
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })?;
    let bytes = Zeroizing::new(decoded.random_bytes.expose_secret_bytes().to_vec());
    drop(decoded);
    Ok(bytes)
}

/// Generates an EFF `6`-word or `8`-word passphrase (via unbiased rejection sampling over `7_776` entries) or a `256`-bit random recovery key strictly through injected `entropy-port` (`IW-05`, `CR-07`).
pub fn generate_recovery_secret(
    deps: &EntropyCallDeps,
    params: GenerateRecoverySecretParams,
) -> GenerateRecoverySecretFuture<'_> {
    Box::pin(async move {
        match params.kind {
            RecoveryPassphraseGenerationKind::RecoveryKey256Bit => {
                let raw = draw_entropy_bytes(
                    deps,
                    params.stage_key,
                    b"recovery-bundle.gen-recovery-key.v1",
                    RECOVERY_KEY_BYTES,
                )
                .await?;
                if raw.len() != RECOVERY_KEY_BYTES || is_all_zero(&raw) {
                    return Err(IdentityLifecycleError::RecoveryBundle(
                        RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    ));
                }
                let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: RECOVERY_KEY_BYTES,
                    },
                    secret_bytes: raw.to_vec(),
                })
                .map_err(|_| {
                    IdentityLifecycleError::RecoveryBundle(
                        RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    )
                })?;
                Ok(RecoveryUnlockSecret::RecoveryKey256(secret))
            }
            RecoveryPassphraseGenerationKind::EffSixWord
            | RecoveryPassphraseGenerationKind::EffEightWord => {
                let target_words = match params.kind {
                    RecoveryPassphraseGenerationKind::EffSixWord => EFF_DEFAULT_WORD_COUNT,
                    RecoveryPassphraseGenerationKind::EffEightWord => EFF_HIGH_ASSURANCE_WORD_COUNT,
                    RecoveryPassphraseGenerationKind::RecoveryKey256Bit => EFF_DEFAULT_WORD_COUNT,
                };
                let mut indices: Vec<usize> = Vec::with_capacity(target_words);
                let mut round: u8 = 0_u8;
                while indices.len() < target_words && round < 8_u8 {
                    let label = [
                        b'r', b'b', b'.', b'e', b'f', b'f', b'.', b'v', b'1', b'.', round,
                    ];
                    let chunk =
                        draw_entropy_bytes(deps, params.stage_key, &label, 64_usize).await?;
                    let mut idx = 0_usize;
                    while idx.saturating_add(1_usize) < chunk.len() && indices.len() < target_words
                    {
                        let hi = chunk.get(idx).copied().unwrap_or(0_u8);
                        let lo = chunk
                            .get(idx.saturating_add(1_usize))
                            .copied()
                            .unwrap_or(0_u8);
                        let sample = u16::from_be_bytes([hi, lo]);
                        if sample < EFF_REJECTION_LIMIT_U16 {
                            let mod_val = usize::from(sample)
                                .checked_rem(EFF_LONG_WORDLIST_SIZE)
                                .unwrap_or(0_usize);
                            indices.push(mod_val);
                        }
                        idx = idx.saturating_add(2_usize);
                    }
                    round = round.saturating_add(1_u8);
                }
                if indices.len() != target_words {
                    return Err(IdentityLifecycleError::RecoveryBundle(
                        RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    ));
                }
                let mut joined =
                    Zeroizing::new(Vec::with_capacity(target_words.saturating_mul(16_usize)));
                for (pos, word_idx) in indices.into_iter().enumerate() {
                    if pos > 0_usize {
                        joined.push(b' ');
                    }
                    let (prefix, suffix) = word_for_eff_index(word_idx).ok_or(
                        IdentityLifecycleError::RecoveryBundle(
                            RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                        ),
                    )?;
                    joined.extend_from_slice(prefix.as_bytes());
                    joined.push(b'-');
                    joined.extend_from_slice(suffix.as_bytes());
                }
                let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: joined.len(),
                    },
                    secret_bytes: joined.to_vec(),
                })
                .map_err(|_| {
                    IdentityLifecycleError::RecoveryBundle(
                        RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    )
                })?;
                Ok(RecoveryUnlockSecret::Passphrase(secret))
            }
        }
    })
}
