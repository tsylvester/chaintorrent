//! Check spellings, error `Display` and `std::error::Error` implementations, and deterministic per-case `proptest` sampling for the `test-support` contract runners in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface_contract::{
    WalletConsumerContractCheck, WalletConsumerContractError, WalletProducerContractCheck,
    WalletProducerContractError,
};

impl WalletProducerContractCheck {
    /// All closed producer-contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::InspectActiveSessionOutput,
        Self::SignExplicitNonceIntentOutput,
        Self::UnsignedIntentTranscriptInvariance,
        Self::PresenceTicketOutputCommitReceipt,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InspectActiveSessionOutput => "inspect_active_session_output",
            Self::SignExplicitNonceIntentOutput => "sign_explicit_nonce_intent_output",
            Self::UnsignedIntentTranscriptInvariance => "unsigned_intent_transcript_invariance",
            Self::PresenceTicketOutputCommitReceipt => "presence_ticket_output_commit_receipt",
        }
    }
}

impl WalletConsumerContractCheck {
    /// All closed consumer-contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::AcceptedFormsAndBoundsSucceed,
        Self::UnacceptedDescriptorVariantsRefused,
        Self::JustOutsideDeclaredBoundsRefused,
        Self::MalformedEncodingsRefusedWithTicketRecovery,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsAndBoundsSucceed => "accepted_forms_and_bounds_succeed",
            Self::UnacceptedDescriptorVariantsRefused => "unaccepted_descriptor_variants_refused",
            Self::JustOutsideDeclaredBoundsRefused => "just_outside_declared_bounds_refused",
            Self::MalformedEncodingsRefusedWithTicketRecovery => {
                "malformed_encodings_refused_with_ticket_recovery"
            }
        }
    }
}

impl Display for WalletProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProptestCaseCount {
                min_cases,
                max_cases,
                actual_cases,
            } => write!(
                f,
                "invalid proptest_cases {actual_cases}: must fall within {min_cases}..={max_cases}"
            ),
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "target wallet member {} is not registered in call_deps",
                identifier.name()
            ),
            Self::DeclarationKeyMismatch {
                key,
                declared_member,
            } => write!(
                f,
                "call_deps key {} disagrees with registered declaration member {}",
                key.name(),
                declared_member.name()
            ),
            Self::InvalidActiveSession { reason } => {
                write!(f, "invalid active_session for producer contract: {reason}")
            }
            Self::SeedGenerationFailed { check, reason } => write!(
                f,
                "producer contract check {} seed generation failed: {reason}",
                check.name()
            ),
            Self::CaseCounterOverflow => {
                f.write_str("producer contract cases_verified u32 counter overflowed")
            }
            Self::AcceptedCallRefused {
                check,
                disposition,
                failed_capability,
            } => write!(
                f,
                "producer contract check {} accepted call refused: disposition={} capability={}",
                check.name(),
                disposition.name(),
                failed_capability.name()
            ),
            Self::OutputFormMismatch {
                check,
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "producer contract check {} output form mismatch: expected operation={} session={} signed_intent={}, actual operation={} session={} signed_intent={}",
                check.name(),
                expected_forms.operation.name(),
                expected_forms.verified_session_form.name(),
                expected_forms
                    .emitted_signed_intent_form
                    .map_or("none", |form| form.name()),
                actual_forms.operation.name(),
                actual_forms.verified_session_form.name(),
                actual_forms
                    .emitted_signed_intent_form
                    .map_or("none", |form| form.name()),
            ),
            Self::VerifiedSessionConformanceFailed { check, error } => write!(
                f,
                "producer contract check {} verified_session conformance failed: {error}",
                check.name()
            ),
            Self::SignedIntentConformanceFailed { check, error } => write!(
                f,
                "producer contract check {} signed_intent conformance failed: {error}",
                check.name()
            ),
            Self::UnsignedFieldsAltered {
                check,
                expected_nonce,
                actual_nonce,
            } => write!(
                f,
                "producer contract check {} altered unsigned intent fields: expected_nonce={} actual_nonce={}",
                check.name(),
                expected_nonce.counter(),
                actual_nonce.counter()
            ),
            Self::PresenceCommitReceiptMismatch {
                check,
                expected,
                actual,
            } => write!(
                f,
                "producer contract check {} presence_commit_receipt mismatch: expected={} actual={}",
                check.name(),
                match expected {
                    Some(r) => format!("{}:{}", r.commit_mode.name(), r.form_descriptor),
                    None => "none".to_owned(),
                },
                match actual {
                    Some(r) => format!("{}:{}", r.commit_mode.name(), r.form_descriptor),
                    None => "none".to_owned(),
                },
            ),
        }
    }
}

impl Error for WalletProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::VerifiedSessionConformanceFailed { error, .. } => Some(error.as_ref()),
            Self::SignedIntentConformanceFailed { error, .. } => Some(error.as_ref()),
            Self::InvalidProptestCaseCount { .. }
            | Self::UnregisteredTargetMember { .. }
            | Self::DeclarationKeyMismatch { .. }
            | Self::InvalidActiveSession { .. }
            | Self::SeedGenerationFailed { .. }
            | Self::CaseCounterOverflow
            | Self::AcceptedCallRefused { .. }
            | Self::OutputFormMismatch { .. }
            | Self::UnsignedFieldsAltered { .. }
            | Self::PresenceCommitReceiptMismatch { .. } => None,
        }
    }
}

impl Display for WalletConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProptestCaseCount {
                min_cases,
                max_cases,
                actual_cases,
            } => write!(
                f,
                "invalid proptest_cases {actual_cases}: must fall within {min_cases}..={max_cases}"
            ),
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "target wallet member {} is not registered in call_deps",
                identifier.name()
            ),
            Self::DeclarationKeyMismatch {
                key,
                declared_member,
            } => write!(
                f,
                "call_deps key {} disagrees with registered declaration member {}",
                key.name(),
                declared_member.name()
            ),
            Self::InvalidActiveSession { reason } => {
                write!(f, "invalid active_session for consumer contract: {reason}")
            }
            Self::FixtureConstructionFailed { check, reason } => write!(
                f,
                "consumer contract check {} fixture construction failed: {reason}",
                check.name()
            ),
            Self::AcceptedBoundOrFormRefused {
                check,
                disposition,
                failed_capability,
            } => write!(
                f,
                "consumer contract check {} accepted bound/form refused: disposition={} capability={}",
                check.name(),
                disposition.name(),
                failed_capability.name()
            ),
            Self::UnacceptedOrMalformedSucceeded { check, operation } => write!(
                f,
                "consumer contract check {} unexpectedly succeeded on operation {}",
                check.name(),
                operation.name()
            ),
            Self::UnexpectedRefusalDisposition {
                check,
                actual_disposition,
            } => write!(
                f,
                "consumer contract check {} expected value_refusal but received {}",
                check.name(),
                actual_disposition.name()
            ),
            Self::UnconsumedPresenceTicketLostOrAltered {
                check,
                expected_form,
                actual_form,
            } => write!(
                f,
                "consumer contract check {} lost or altered unconsumed presence ticket: expected={} actual={}",
                check.name(),
                expected_form,
                match actual_form {
                    Some(form) => form.to_string(),
                    None => "none".to_owned(),
                },
            ),
            Self::CaseCounterOverflow => {
                f.write_str("consumer contract cases_verified u32 counter overflowed")
            }
        }
    }
}

impl Error for WalletConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidProptestCaseCount { .. }
            | Self::UnregisteredTargetMember { .. }
            | Self::DeclarationKeyMismatch { .. }
            | Self::InvalidActiveSession { .. }
            | Self::FixtureConstructionFailed { .. }
            | Self::AcceptedBoundOrFormRefused { .. }
            | Self::UnacceptedOrMalformedSucceeded { .. }
            | Self::UnexpectedRefusalDisposition { .. }
            | Self::UnconsumedPresenceTicketLostOrAltered { .. }
            | Self::CaseCounterOverflow => None,
        }
    }
}

pub(super) const fn checked_increment_case_count(current: u32) -> Option<u32> {
    current.checked_add(1_u32)
}

pub(super) fn derive_case_seed(base_seed: [u8; 32], domain_tag: u8, index: u32) -> [u8; 32] {
    let mut seed = base_seed;
    let idx_bytes = index.to_be_bytes();
    seed[0] ^= domain_tag;
    seed[1] ^= idx_bytes[0];
    seed[2] ^= idx_bytes[1];
    seed[3] ^= idx_bytes[2];
    seed[4] ^= idx_bytes[3];
    seed
}

pub(super) fn draw_seeded_sample<T: fmt::Debug>(
    seed: [u8; 32],
    strategy: &BoxedStrategy<T>,
) -> Result<T, String> {
    let config = Config {
        cases: 1,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    let tree = strategy
        .new_tree(&mut runner)
        .map_err(|reason| format!("proptest tree generation failed: {reason}"))?;
    Ok(tree.current())
}
