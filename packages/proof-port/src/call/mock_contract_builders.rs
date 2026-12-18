//! Reusable `test-support` closed-set spellings, contract-error diagnostics, `Overrides` structs, `build_*` builders, and standalone `mock_run_*` function mocks for producer and consumer contract runners in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::DeliveryProofIdentifier;

use super::interface::{
    DeliveryProofCallDeps, DeliveryProofConsumerContractCheck, DeliveryProofConsumerContractDeps,
    DeliveryProofConsumerContractError, DeliveryProofConsumerContractParams,
    DeliveryProofConsumerContractPayload, DeliveryProofConsumerContractReturn,
    DeliveryProofConsumerContractSuccessReturn, DeliveryProofContractRegressionCase,
    DeliveryProofProducerContractCheck, DeliveryProofProducerContractDeps,
    DeliveryProofProducerContractError, DeliveryProofProducerContractParams,
    DeliveryProofProducerContractPayload, DeliveryProofProducerContractReturn,
    DeliveryProofProducerContractSuccessReturn, DeliveryProofReferenceFaultMode,
    DeliveryProofValidSampleSourceBox,
};
use super::mock::{
    DeliveryProofCallDepsOverrides, ProtocolProductsValidSampleSourceOverrides,
    build_delivery_proof_call_deps, build_protocol_products_valid_sample_source,
};

impl DeliveryProofReferenceFaultMode {
    /// Complete ordered array of all five closed [`DeliveryProofReferenceFaultMode`] variants.
    pub const ALL: [Self; 5] = [
        Self::Canonical,
        Self::PreEffectMemberFailure,
        Self::ValueRefusalMemberFailure,
        Self::MismatchedEmittedProofForm,
        Self::MismatchedAuthorSecretUsage,
    ];

    /// Total canonical lowercase snake-case spelling for this fault mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Canonical => "canonical",
            Self::PreEffectMemberFailure => "pre_effect_member_failure",
            Self::ValueRefusalMemberFailure => "value_refusal_member_failure",
            Self::MismatchedEmittedProofForm => "mismatched_emitted_proof_form",
            Self::MismatchedAuthorSecretUsage => "mismatched_author_secret_usage",
        }
    }
}

impl DeliveryProofProducerContractCheck {
    /// Complete ordered array of all four closed [`DeliveryProofProducerContractCheck`] variants.
    pub const ALL: [Self; 4] = [
        Self::PersistedRegressionReplay,
        Self::ProveMintEmittedFormAndReceipt,
        Self::ProveTransferEmittedFormAndReceipt,
        Self::VerifyEmittedBinding,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PersistedRegressionReplay => "persisted_regression_replay",
            Self::ProveMintEmittedFormAndReceipt => "prove_mint_emitted_form_and_receipt",
            Self::ProveTransferEmittedFormAndReceipt => "prove_transfer_emitted_form_and_receipt",
            Self::VerifyEmittedBinding => "verify_emitted_binding",
        }
    }
}

impl DeliveryProofConsumerContractCheck {
    /// Complete ordered array of all five closed [`DeliveryProofConsumerContractCheck`] variants.
    pub const ALL: [Self; 5] = [
        Self::PersistedRegressionReplay,
        Self::AcceptedFormsSucceed,
        Self::UnacceptedDescriptorVariantsRefused,
        Self::WrapperBoundsEnforced,
        Self::MalformedEncodingAndCrossSlotValueRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PersistedRegressionReplay => "persisted_regression_replay",
            Self::AcceptedFormsSucceed => "accepted_forms_succeed",
            Self::UnacceptedDescriptorVariantsRefused => "unaccepted_descriptor_variants_refused",
            Self::WrapperBoundsEnforced => "wrapper_bounds_enforced",
            Self::MalformedEncodingAndCrossSlotValueRefusal => {
                "malformed_encoding_and_cross_slot_value_refusal"
            }
        }
    }
}

fn format_regression(
    f: &mut Formatter<'_>,
    reg: &DeliveryProofContractRegressionCase,
) -> std::fmt::Result {
    let slot_name = match reg.corrupted_slot {
        Some(slot) => slot.name(),
        None => "none",
    };
    write!(
        f,
        "member={}, operation={}, purpose={}, verifier_form={}, credential_form={}, chain_forms={}, seed={}, corrupted_slot={slot_name}",
        reg.identifier.name(),
        reg.plan_params.operation.name(),
        reg.plan_params.purpose.name(),
        reg.plan_params.verifier_form.name(),
        reg.plan_params.credential_form.name(),
        reg.plan_params.chain_forms.name(),
        reg.sample_seed,
    )
}

impl Display for DeliveryProofProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "producer contract target member {} is not registered",
                identifier.name()
            ),
            Self::ZeroCasesPerAdmittedStage => {
                f.write_str("producer contract requires cases_per_admitted_stage >= 1")
            }
            Self::ProducerCallRefused {
                check,
                minimized_regression,
                disposition,
            } => {
                write!(
                    f,
                    "producer contract check {} refused valid sample with disposition {} (",
                    check.name(),
                    disposition.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::EmittedOutputFormViolation {
                check,
                minimized_regression,
            } => {
                write!(
                    f,
                    "producer contract check {} emitted non-conforming output form (",
                    check.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::DeliveryStatements {
                check,
                minimized_regression,
                source,
            } => {
                write!(
                    f,
                    "producer contract check {} failed delivery-statements receipt decode ({source}; ",
                    check.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::VerifiedBindingMismatch {
                check,
                minimized_regression,
            } => {
                write!(
                    f,
                    "producer contract check {} returned mismatched VerifiedDeliveryBinding (",
                    check.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
        }
    }
}

impl Error for DeliveryProofProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeliveryStatements { source, .. } => Some(source),
            Self::UnregisteredTargetMember { .. }
            | Self::ZeroCasesPerAdmittedStage
            | Self::ProducerCallRefused { .. }
            | Self::EmittedOutputFormViolation { .. }
            | Self::VerifiedBindingMismatch { .. } => None,
        }
    }
}

impl Display for DeliveryProofConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "consumer contract target member {} is not registered",
                identifier.name()
            ),
            Self::ZeroCasesPerCheck => {
                f.write_str("consumer contract requires cases_per_check >= 1")
            }
            Self::AcceptedInputRefused {
                check,
                minimized_regression,
                disposition,
            } => {
                write!(
                    f,
                    "consumer contract check {} refused accepted input with disposition {} (",
                    check.name(),
                    disposition.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::UnacceptedDescriptorAccepted {
                check,
                minimized_regression,
                slot,
            } => {
                write!(
                    f,
                    "consumer contract check {} accepted unaccepted descriptor on slot {} (",
                    check.name(),
                    slot.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::OutOfBoundsWrapperAccepted {
                check,
                minimized_regression,
                slot,
            } => {
                write!(
                    f,
                    "consumer contract check {} accepted out-of-bounds wrapper on slot {} (",
                    check.name(),
                    slot.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::MalformedOrMismatchedInputAccepted {
                check,
                minimized_regression,
                slot,
            } => {
                write!(
                    f,
                    "consumer contract check {} accepted malformed or mismatched input on slot {} (",
                    check.name(),
                    slot.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::UnexpectedRefusalDisposition {
                check,
                minimized_regression,
                actual_disposition,
            } => {
                write!(
                    f,
                    "consumer contract check {} failed with disposition {} instead of value_refusal (",
                    check.name(),
                    actual_disposition.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
            Self::MissingSingleUseInputRecovery {
                check,
                minimized_regression,
            } => {
                write!(
                    f,
                    "consumer contract check {} failed to recover unconsumed single-use inputs (",
                    check.name()
                )?;
                format_regression(f, minimized_regression)?;
                f.write_str(")")
            }
        }
    }
}

impl Error for DeliveryProofConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnregisteredTargetMember { .. }
            | Self::ZeroCasesPerCheck
            | Self::AcceptedInputRefused { .. }
            | Self::UnacceptedDescriptorAccepted { .. }
            | Self::OutOfBoundsWrapperAccepted { .. }
            | Self::MalformedOrMismatchedInputAccepted { .. }
            | Self::UnexpectedRefusalDisposition { .. }
            | Self::MissingSingleUseInputRecovery { .. } => None,
        }
    }
}

const DEFAULT_CONTRACT_SEED: u64 = 0x5EED_0001_u64;

/// Optional field overrides for [`build_delivery_proof_producer_contract_deps`].
#[derive(Default)]
pub struct DeliveryProofProducerContractDepsOverrides {
    /// Optional replacement [`DeliveryProofCallDeps`].
    pub call_deps: Option<DeliveryProofCallDeps>,
    /// Optional replacement [`DeliveryProofValidSampleSourceBox`].
    pub sample_source: Option<DeliveryProofValidSampleSourceBox>,
}

/// Builds [`DeliveryProofProducerContractDeps`] wired to canonical [`super::DeliveryProofReferencePort`] members and [`super::ProtocolProductsValidSampleSource`].
#[must_use]
pub fn build_delivery_proof_producer_contract_deps(
    overrides: DeliveryProofProducerContractDepsOverrides,
) -> DeliveryProofProducerContractDeps {
    DeliveryProofProducerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default())
        }),
        sample_source: overrides.sample_source.unwrap_or_else(|| {
            Box::new(build_protocol_products_valid_sample_source(
                ProtocolProductsValidSampleSourceOverrides,
            ))
        }),
    }
}

/// Optional field overrides for [`build_delivery_proof_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofProducerContractParamsOverrides {
    /// Optional replacement target [`DeliveryProofIdentifier`].
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement `cases_per_admitted_stage`.
    pub cases_per_admitted_stage: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
}

/// Builds [`DeliveryProofProducerContractParams`] defaulting to `Lnp22VeCat5` with `2` cases per admitted stage.
#[must_use]
pub fn build_delivery_proof_producer_contract_params(
    overrides: DeliveryProofProducerContractParamsOverrides,
) -> DeliveryProofProducerContractParams {
    DeliveryProofProducerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5),
        cases_per_admitted_stage: overrides.cases_per_admitted_stage.unwrap_or(2_u32),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_delivery_proof_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryProofProducerContractPayloadOverrides {
    /// Optional replacement chronological `persisted_regressions` list.
    pub persisted_regressions: Option<Vec<DeliveryProofContractRegressionCase>>,
}

/// Builds [`DeliveryProofProducerContractPayload`] defaulting to an empty persisted regression sequence.
#[must_use]
pub fn build_delivery_proof_producer_contract_payload(
    overrides: DeliveryProofProducerContractPayloadOverrides,
) -> DeliveryProofProducerContractPayload {
    DeliveryProofProducerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_delivery_proof_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofProducerContractSuccessReturnOverrides {
    /// Optional replacement [`DeliveryProofIdentifier`].
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement `replayed_regressions`.
    pub replayed_regressions: Option<usize>,
    /// Optional replacement `verified_stages`.
    pub verified_stages: Option<usize>,
    /// Optional replacement `verified_outputs`.
    pub verified_outputs: Option<usize>,
}

/// Builds [`DeliveryProofProducerContractSuccessReturn`].
#[must_use]
pub fn build_delivery_proof_producer_contract_success_return(
    overrides: DeliveryProofProducerContractSuccessReturnOverrides,
) -> DeliveryProofProducerContractSuccessReturn {
    DeliveryProofProducerContractSuccessReturn {
        identifier: overrides
            .identifier
            .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5),
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0_usize),
        verified_stages: overrides.verified_stages.unwrap_or(1_usize),
        verified_outputs: overrides.verified_outputs.unwrap_or(1_usize),
    }
}

/// Standalone function mock matching [`super::DeliveryProofProducerContractFn`].
pub fn mock_run_delivery_proof_producer_contract(
    _deps: &DeliveryProofProducerContractDeps,
    _params: DeliveryProofProducerContractParams,
    _payload: DeliveryProofProducerContractPayload,
) -> DeliveryProofProducerContractReturn {
    Ok(build_delivery_proof_producer_contract_success_return(
        DeliveryProofProducerContractSuccessReturnOverrides::default(),
    ))
}

/// Optional field overrides for [`build_delivery_proof_consumer_contract_deps`].
#[derive(Default)]
pub struct DeliveryProofConsumerContractDepsOverrides {
    /// Optional replacement [`DeliveryProofCallDeps`].
    pub call_deps: Option<DeliveryProofCallDeps>,
    /// Optional replacement [`DeliveryProofValidSampleSourceBox`].
    pub sample_source: Option<DeliveryProofValidSampleSourceBox>,
}

/// Builds [`DeliveryProofConsumerContractDeps`] wired to canonical [`super::DeliveryProofReferencePort`] members and [`super::ProtocolProductsValidSampleSource`].
#[must_use]
pub fn build_delivery_proof_consumer_contract_deps(
    overrides: DeliveryProofConsumerContractDepsOverrides,
) -> DeliveryProofConsumerContractDeps {
    DeliveryProofConsumerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default())
        }),
        sample_source: overrides.sample_source.unwrap_or_else(|| {
            Box::new(build_protocol_products_valid_sample_source(
                ProtocolProductsValidSampleSourceOverrides,
            ))
        }),
    }
}

/// Optional field overrides for [`build_delivery_proof_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofConsumerContractParamsOverrides {
    /// Optional replacement target [`DeliveryProofIdentifier`].
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement `cases_per_check`.
    pub cases_per_check: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
}

/// Builds [`DeliveryProofConsumerContractParams`] defaulting to `Lnp22VeCat5` with `2` cases per check.
#[must_use]
pub fn build_delivery_proof_consumer_contract_params(
    overrides: DeliveryProofConsumerContractParamsOverrides,
) -> DeliveryProofConsumerContractParams {
    DeliveryProofConsumerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5),
        cases_per_check: overrides.cases_per_check.unwrap_or(2_u32),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_delivery_proof_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryProofConsumerContractPayloadOverrides {
    /// Optional replacement chronological `persisted_regressions` list.
    pub persisted_regressions: Option<Vec<DeliveryProofContractRegressionCase>>,
}

/// Builds [`DeliveryProofConsumerContractPayload`] defaulting to an empty persisted regression sequence.
#[must_use]
pub fn build_delivery_proof_consumer_contract_payload(
    overrides: DeliveryProofConsumerContractPayloadOverrides,
) -> DeliveryProofConsumerContractPayload {
    DeliveryProofConsumerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_delivery_proof_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`DeliveryProofIdentifier`].
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement `replayed_regressions`.
    pub replayed_regressions: Option<usize>,
    /// Optional replacement `accepted_cases_verified`.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement `unaccepted_variants_refused`.
    pub unaccepted_variants_refused: Option<usize>,
    /// Optional replacement `boundary_cases_verified`.
    pub boundary_cases_verified: Option<usize>,
    /// Optional replacement `malformed_cases_refused`.
    pub malformed_cases_refused: Option<usize>,
}

/// Builds [`DeliveryProofConsumerContractSuccessReturn`].
#[must_use]
pub fn build_delivery_proof_consumer_contract_success_return(
    overrides: DeliveryProofConsumerContractSuccessReturnOverrides,
) -> DeliveryProofConsumerContractSuccessReturn {
    DeliveryProofConsumerContractSuccessReturn {
        identifier: overrides
            .identifier
            .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5),
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0_usize),
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1_usize),
        unaccepted_variants_refused: overrides.unaccepted_variants_refused.unwrap_or(1_usize),
        boundary_cases_verified: overrides.boundary_cases_verified.unwrap_or(1_usize),
        malformed_cases_refused: overrides.malformed_cases_refused.unwrap_or(1_usize),
    }
}

/// Standalone function mock matching [`super::DeliveryProofConsumerContractFn`].
pub fn mock_run_delivery_proof_consumer_contract(
    _deps: &DeliveryProofConsumerContractDeps,
    _params: DeliveryProofConsumerContractParams,
    _payload: DeliveryProofConsumerContractPayload,
) -> DeliveryProofConsumerContractReturn {
    Ok(build_delivery_proof_consumer_contract_success_return(
        DeliveryProofConsumerContractSuccessReturnOverrides::default(),
    ))
}
