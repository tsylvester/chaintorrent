//! Closed [`PublisherProofContractCheck`] helpers, secret-free [`PublisherProofContractError`] `Display` and `Error`, and shared synchronous `proptest` sampling utilities for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofDeclarationError,
    PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier,
    PublisherProofMemberDeclaration, PublisherProofPlanParams,
    PublisherProofPlanParamsConstructorParams,
};

use super::interface::PublisherProofRegisteredMember;
use super::interface_contract::{
    PublisherProofContractCheck, PublisherProofContractDeps, PublisherProofContractError,
};

impl PublisherProofContractCheck {
    /// Complete ordered array of all seven closed contract checks in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::ProducerAcceptedFormVerdict,
        Self::ProducerVerdictReencodeDeterminism,
        Self::ConsumerAcceptedFormSuccess,
        Self::ConsumerUnacceptedFormRefusal,
        Self::ConsumerDeclaredBoundAdmitted,
        Self::ConsumerOutOfBoundRefused,
        Self::ConsumerMalformedEncodingRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAcceptedFormVerdict => "producer_accepted_form_verdict",
            Self::ProducerVerdictReencodeDeterminism => "producer_verdict_reencode_determinism",
            Self::ConsumerAcceptedFormSuccess => "consumer_accepted_form_success",
            Self::ConsumerUnacceptedFormRefusal => "consumer_unaccepted_form_refusal",
            Self::ConsumerDeclaredBoundAdmitted => "consumer_declared_bound_admitted",
            Self::ConsumerOutOfBoundRefused => "consumer_out_of_bound_refused",
            Self::ConsumerMalformedEncodingRefusal => "consumer_malformed_encoding_refusal",
        }
    }

    /// Distinct nonzero canonical `u8` wire code (`1_u8..=7_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProducerAcceptedFormVerdict => 1_u8,
            Self::ProducerVerdictReencodeDeterminism => 2_u8,
            Self::ConsumerAcceptedFormSuccess => 3_u8,
            Self::ConsumerUnacceptedFormRefusal => 4_u8,
            Self::ConsumerDeclaredBoundAdmitted => 5_u8,
            Self::ConsumerOutOfBoundRefused => 6_u8,
            Self::ConsumerMalformedEncodingRefusal => 7_u8,
        }
    }
}

impl Display for PublisherProofContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSampleCount {
                check,
                requested_samples,
            } => write!(
                f,
                "contract check {} received invalid sample count {requested_samples}",
                check.name()
            ),
            Self::MemberNotRegistered { identifier } => write!(
                f,
                "contract target member {} is not registered or is miskeyed",
                identifier.name()
            ),
            Self::AcceptedFormRejected {
                check,
                evidence_form,
                disposition,
            } => write!(
                f,
                "contract check {} rejected accepted evidence form {} with disposition {}",
                check.name(),
                evidence_form.variant_name(),
                disposition.name()
            ),
            Self::VerdictDecodeFailed {
                check,
                expected_form,
                error,
            } => write!(
                f,
                "contract check {} failed decoding expected verdict form {}: {error}",
                check.name(),
                expected_form.variant_name()
            ),
            Self::VerdictInvariantViolation {
                check,
                expected_form,
            } => write!(
                f,
                "contract check {} detected verdict invariant violation for form {}",
                check.name(),
                expected_form.variant_name()
            ),
            Self::NonDeterministicVerdictReencode {
                check,
                verdict_form,
            } => write!(
                f,
                "contract check {} detected non-deterministic verdict re-encode for form {}",
                check.name(),
                verdict_form.variant_name()
            ),
            Self::UnacceptedFormAdmitted {
                check,
                evidence_form,
            } => write!(
                f,
                "contract check {} unexpectedly admitted unaccepted or out-of-bound form {}",
                check.name(),
                evidence_form.variant_name()
            ),
            Self::UnexpectedRefusalDisposition {
                check,
                evidence_form,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "contract check {} expected disposition {} for form {}, observed {}",
                check.name(),
                expected_disposition.name(),
                evidence_form.variant_name(),
                actual_disposition.name()
            ),
            Self::MalformedEvidenceAdmitted {
                check,
                evidence_form,
            } => write!(
                f,
                "contract check {} unexpectedly admitted malformed evidence under form {}",
                check.name(),
                evidence_form.variant_name()
            ),
        }
    }
}

impl Error for PublisherProofContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::VerdictDecodeFailed { error, .. } => Some(error),
            Self::InvalidSampleCount { .. }
            | Self::MemberNotRegistered { .. }
            | Self::AcceptedFormRejected { .. }
            | Self::VerdictInvariantViolation { .. }
            | Self::NonDeterministicVerdictReencode { .. }
            | Self::UnacceptedFormAdmitted { .. }
            | Self::UnexpectedRefusalDisposition { .. }
            | Self::MalformedEvidenceAdmitted { .. } => None,
        }
    }
}

pub(super) fn lookup_registered_member(
    deps: &PublisherProofContractDeps,
    identifier: PublisherProofIdentifier,
) -> Result<&PublisherProofRegisteredMember, PublisherProofContractError> {
    let Some(registered) = deps.call_deps.members.get(&identifier) else {
        return Err(PublisherProofContractError::MemberNotRegistered { identifier });
    };
    if registered.declaration.identifier() != identifier {
        return Err(PublisherProofContractError::MemberNotRegistered { identifier });
    }
    Ok(registered)
}

pub(super) fn default_provenance_availability_for(
    declaration: &PublisherProofMemberDeclaration,
) -> PackageProvenanceAvailability {
    match declaration.identifier().proof_class() {
        ClaimProofClassIdentifier::Provenance => PackageProvenanceAvailability::Available,
        ClaimProofClassIdentifier::MaintainerOauth => PackageProvenanceAvailability::Absent,
    }
}

pub(super) fn plan_params_for_form(
    declaration: &PublisherProofMemberDeclaration,
    evidence_form: PublisherProofEvidenceFormDescriptor,
    max_proof_validity_window_seconds: u64,
) -> Result<PublisherProofPlanParams, PublisherProofDeclarationError> {
    let purpose = evidence_form.purpose();
    PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
        proof_purpose: purpose,
        authority_posture: purpose.required_authority_posture(),
        principal_form: evidence_form.principal_form(),
        provenance_availability: default_provenance_availability_for(declaration),
        minimum_proof_class: declaration.identifier().proof_class(),
        max_proof_validity_window_seconds,
    })
}

pub(super) fn derived_seed(base_seed: [u8; 32], domain_tag: u8, form_index: usize) -> [u8; 32] {
    let index_byte = u8::try_from(form_index & 0xFF).unwrap_or(0_u8);
    let mut seed = base_seed;
    seed[0] ^= domain_tag;
    seed[1] = seed[1].wrapping_add(index_byte);
    seed[31] = seed[31].wrapping_add(domain_tag).wrapping_add(index_byte);
    seed
}

/// Synchronously materializes `count` deterministic samples from `strategy`, dropping every `!Send` `proptest` handle before returning.
pub(super) fn materialize_proptest_samples<T: Debug>(
    strategy: BoxedStrategy<T>,
    count: u32,
    seed: [u8; 32],
) -> Vec<T> {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: count,
            failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let capacity = usize::try_from(count).unwrap_or(0);
    let mut samples = Vec::with_capacity(capacity);
    for _ in 0..count {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            samples.push(tree.current());
        }
    }
    samples
}
