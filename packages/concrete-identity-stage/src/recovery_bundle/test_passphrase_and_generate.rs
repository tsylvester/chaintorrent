//! Unit tests covering custom passphrase policy evaluation and CSPRNG unlock-secret generation in [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
};

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};

use super::{
    EFF_DEFAULT_WORD_COUNT, EFF_HIGH_ASSURANCE_WORD_COUNT, GenerateRecoverySecretParams,
    MAX_PASSPHRASE_UTF8_BYTES, PassphraseStrengthAdvisory, RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS,
    RECOVERY_KEY_BYTES, RecoveryPassphraseGenerationKind, RecoveryUnlockSecret,
    build_recovery_bundle_stage_key, evaluate_custom_passphrase_policy, generate_recovery_secret,
};

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

fn secret_passphrase(bytes: &[u8]) -> boundary_wrappers::secret_wrapper::SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: bytes.len(),
        }),
        secret_bytes: Some(bytes.to_vec()),
    })
}

/// Covers: IW-05, CR-07, BRANCH-PASSPHRASE-EXCEEDS-MAX-UTF8-BYTES, BRANCH-PASSPHRASE-INVALID-UTF8-OR-TOO-SHORT, BRANCH-PASSPHRASE-BREACHED-BLOCKLIST, BRANCH-PASSPHRASE-ADMITTED-WITH-ADVISORY
/// Contract: evaluate_custom_passphrase_policy refuses > 1_024 UTF-8 bytes, invalid UTF-8, < 15 Unicode chars, and breached passphrases; admits >= 15 Unicode chars (including spaces and Unicode) with deterministic entropy estimate and < 70 vs >= 70 bit advisory.
/// Arrange: 1_025-byte passphrase, invalid UTF-8 bytes, 14-char passphrase, breached passphrase, low-entropy 15-char passphrase, and high-entropy Unicode passphrase with spaces.
/// Act: invoke evaluate_custom_passphrase_policy on each SecretWrapper.
/// Assert: first four return PassphrasePolicyRefused, low-entropy returns BelowRecommended70Bits (< 70), and high-entropy returns MeetsRecommended70Bits (>= 70).
#[test]
fn evaluate_custom_passphrase_policy_enforces_nist_800_63b4_and_advisory() {
    // Arrange
    let overlong = secret_passphrase(&vec![b'a'; MAX_PASSPHRASE_UTF8_BYTES.saturating_add(1)]);
    let invalid_utf8 = secret_passphrase(&[0xFF_u8; 20]);
    let too_short = secret_passphrase(b"fourteen_chars");
    let breached = secret_passphrase(b"CorrectHorseBatteryStaple");
    let weak_15 = secret_passphrase(b"aaaaaaaaaaaaaaa");
    let strong_unicode = secret_passphrase("correct horse battery staple ☕ 2026!".as_bytes());

    // Act
    let r_over = evaluate_custom_passphrase_policy(&overlong);
    let r_utf8 = evaluate_custom_passphrase_policy(&invalid_utf8);
    let r_short = evaluate_custom_passphrase_policy(&too_short);
    let r_breached = evaluate_custom_passphrase_policy(&breached);
    let r_weak = evaluate_custom_passphrase_policy(&weak_15);
    let r_strong = evaluate_custom_passphrase_policy(&strong_unicode);

    // Assert
    assert_eq!(r_over, Err(RecoveryBundleRefusal::PassphrasePolicyRefused));
    assert_eq!(r_utf8, Err(RecoveryBundleRefusal::PassphrasePolicyRefused));
    assert_eq!(r_short, Err(RecoveryBundleRefusal::PassphrasePolicyRefused));
    assert_eq!(
        r_breached,
        Err(RecoveryBundleRefusal::PassphrasePolicyRefused)
    );
    assert!(r_weak.is_ok());
    if let Ok(eval) = r_weak {
        assert!(eval.estimated_entropy_bits < RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS);
        assert_eq!(
            eval.advisory,
            PassphraseStrengthAdvisory::BelowRecommended70Bits
        );
    }
    assert!(r_strong.is_ok());
    if let Ok(eval) = r_strong {
        assert!(eval.estimated_entropy_bits >= RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS);
        assert_eq!(
            eval.advisory,
            PassphraseStrengthAdvisory::MeetsRecommended70Bits
        );
    }
} // evaluate_custom_passphrase_policy_enforces_nist_800_63b4_and_advisory

/// Covers: IW-05, CR-07, BRANCH-GENERATE-SECRET-ENTROPY-ERROR, BRANCH-GENERATE-SECRET-EFF-PASSPHRASE, BRANCH-GENERATE-SECRET-RECOVERY-KEY-256
/// Contract: generate_recovery_secret propagates entropy-port errors unchanged in IdentityLifecycleError::Entropy, generates 6-word and 8-word space-separated EFF passphrases passing custom passphrase policy, and generates non-zero 32-byte MemoryOnly RecoveryKey256 secrets.
/// Arrange: failing AlwaysUnavailable EntropyPortSubstitute and healthy SeededHealthy EntropyPortSubstitute wired into EntropyCallDeps.
/// Act: invoke generate_recovery_secret for EffSixWord on failing deps and for EffSixWord, EffEightWord, and RecoveryKey256Bit on healthy deps.
/// Assert: failing deps returns Err(IdentityLifecycleError::Entropy(_)); EffSixWord has 6 words, EffEightWord has 8 words, both pass evaluate_custom_passphrase_policy, and RecoveryKey256Bit produces a 32-byte non-zero MemoryOnly DerivedKeyMaterial SecretWrapper.
#[test]
fn generate_recovery_secret_handles_entropy_errors_eff_words_and_recovery_key() {
    // Arrange
    let stage_key = build_recovery_bundle_stage_key();
    let healthy_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let mut healthy_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    healthy_members.insert(EntropyIdentifier::Os, Arc::new(healthy_sub));
    let healthy_deps = EntropyCallDeps {
        members: healthy_members,
    };

    let failing_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
            ..EntropyPortSubstituteConstructorParamsOverrides::default()
        });
    let mut failing_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    failing_members.insert(EntropyIdentifier::Os, Arc::new(failing_sub));
    let failing_deps = EntropyCallDeps {
        members: failing_members,
    };

    // Act
    let r_err = block_on_ready(generate_recovery_secret(
        &failing_deps,
        GenerateRecoverySecretParams {
            kind: RecoveryPassphraseGenerationKind::EffSixWord,
            stage_key,
        },
    ));
    let r_six = block_on_ready(generate_recovery_secret(
        &healthy_deps,
        GenerateRecoverySecretParams {
            kind: RecoveryPassphraseGenerationKind::EffSixWord,
            stage_key,
        },
    ));
    let r_eight = block_on_ready(generate_recovery_secret(
        &healthy_deps,
        GenerateRecoverySecretParams {
            kind: RecoveryPassphraseGenerationKind::EffEightWord,
            stage_key,
        },
    ));
    let r_key = block_on_ready(generate_recovery_secret(
        &healthy_deps,
        GenerateRecoverySecretParams {
            kind: RecoveryPassphraseGenerationKind::RecoveryKey256Bit,
            stage_key,
        },
    ));

    // Assert
    assert!(matches!(r_err, Err(IdentityLifecycleError::Entropy(_))));
    assert!(r_six.is_ok());
    if let Ok(RecoveryUnlockSecret::Passphrase(secret)) = r_six {
        assert_eq!(
            secret.form_descriptor().material_kind(),
            SecretMaterialKind::DerivedKeyMaterial
        );
        assert_eq!(
            secret.form_descriptor().custody_class(),
            SecretCustodyClass::MemoryOnly
        );
        let text = std::str::from_utf8(secret.expose_secret_bytes());
        assert!(text.is_ok());
        if let Ok(s) = text {
            assert_eq!(s.split(' ').count(), EFF_DEFAULT_WORD_COUNT);
        }
        assert!(evaluate_custom_passphrase_policy(&secret).is_ok());
    }
    assert!(r_eight.is_ok());
    if let Ok(RecoveryUnlockSecret::Passphrase(secret)) = r_eight {
        let text = std::str::from_utf8(secret.expose_secret_bytes());
        assert!(text.is_ok());
        if let Ok(s) = text {
            assert_eq!(s.split(' ').count(), EFF_HIGH_ASSURANCE_WORD_COUNT);
        }
        assert!(evaluate_custom_passphrase_policy(&secret).is_ok());
    }
    assert!(r_key.is_ok());
    if let Ok(RecoveryUnlockSecret::RecoveryKey256(secret)) = r_key {
        assert_eq!(secret.expose_secret_bytes().len(), RECOVERY_KEY_BYTES);
        assert!(secret.expose_secret_bytes().iter().any(|&b| b != 0_u8));
    }
} // generate_recovery_secret_handles_entropy_errors_eff_words_and_recovery_key
