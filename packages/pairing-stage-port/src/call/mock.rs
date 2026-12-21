//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed standalone function mocks for [`super`].

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    MIN_PAIRING_SESSION_NONCE, PairingStageDeclaration,
    PairingStageDeclarationConstructorParamsOverrides, PairingStageIdentifier,
    PairingStagePlanParams, PairingStagePlanParamsConstructorParamsOverrides,
    VerifiedAdmissionSettlementTier, build_pairing_stage_declaration,
    build_pairing_stage_plan_params,
};
use crate::port::{
    PairingStageCallFuture, PairingStageOutput, PairingStagePayload,
    build_prepared_reader_bootstrap_output,
};

use super::interface::{
    PairingStageCallDeps, PairingStageCallFn, PairingStageCallParams, PairingStageMemberMap,
};
use super::interface_contract::{
    DEFAULT_PAIRING_CONTRACT_CASES, PAIRING_CONTRACT_SEED_BYTES, PairingConsumerContractCheck,
    PairingConsumerRegressionCase, PairingMalformedProductSlot, PairingProducerContractCheck,
    PairingProducerRegressionCase, PairingStageConsumerContractFn,
    PairingStageConsumerContractFuture, PairingStageConsumerContractParams,
    PairingStageConsumerContractPayload, PairingStageConsumerContractSuccessReturn,
    PairingStageProducerContractFn, PairingStageProducerContractFuture,
    PairingStageProducerContractParams, PairingStageProducerContractPayload,
    PairingStageProducerContractSuccessReturn,
};

const DEFAULT_CONTRACT_SEED_BYTE: u8 = 0x5A_u8;
const DEFAULT_CASE_SEED_BYTE: u8 = 0xA5_u8;

/// Optional field overrides for [`build_pairing_stage_call_deps`].
#[derive(Clone, Default)]
pub struct PairingStageCallDepsOverrides {
    /// Optional replacement collaborator map (defaults to an empty least-authority `BTreeMap::new()` with zero mock member).
    pub members: Option<PairingStageMemberMap>,
}

/// Builds a valid [`PairingStageCallDeps`] defaulting `members` to an empty least-authority `BTreeMap::new()`.
#[must_use]
pub fn build_pairing_stage_call_deps(
    overrides: PairingStageCallDepsOverrides,
) -> PairingStageCallDeps {
    PairingStageCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pairing_stage_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageCallParamsOverrides {
    /// Optional replacement closed [`PairingStageIdentifier`].
    pub identifier: Option<PairingStageIdentifier>,
    /// Optional replacement validated [`PairingStagePlanParams`].
    pub plan_params: Option<PairingStagePlanParams>,
}

/// Builds valid [`PairingStageCallParams`] defaulting to `PairingStageIdentifier::Q17g` and `build_pairing_stage_plan_params`.
#[must_use]
pub fn build_pairing_stage_call_params(
    overrides: PairingStageCallParamsOverrides,
) -> PairingStageCallParams {
    PairingStageCallParams {
        identifier: overrides.identifier.unwrap_or(PairingStageIdentifier::Q17g),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Production-typed standalone function mock implementing [`PairingStageCallFn`] with zero extra parameters and returning `Ok(PairingStageOutput::PreparedBootstrap(...))`.
pub fn mock_invoke_pairing_stage<'a>(
    _deps: &'a PairingStageCallDeps,
    _params: PairingStageCallParams,
    _payload: PairingStagePayload,
) -> PairingStageCallFuture<'a> {
    Box::pin(async {
        Ok(PairingStageOutput::PreparedBootstrap(
            build_prepared_reader_bootstrap_output(Default::default()),
        ))
    })
}

const _: PairingStageCallFn = mock_invoke_pairing_stage;

/// Optional field overrides for [`build_pairing_stage_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageProducerContractParamsOverrides {
    /// Optional replacement [`PairingStageIdentifier`].
    pub identifier: Option<PairingStageIdentifier>,
    /// Optional replacement [`PairingStageDeclaration`].
    pub declaration: Option<PairingStageDeclaration>,
    /// Optional replacement [`ReleaseCompatibilitySetFormDescriptor`].
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement bounded case count per combination (`1..=64`).
    pub cases_per_combination: Option<u32>,
    /// Optional replacement `32`-byte deterministic `ChaCha` seed.
    pub seed_bytes: Option<[u8; PAIRING_CONTRACT_SEED_BYTES]>,
}

/// Builds valid [`PairingStageProducerContractParams`] defaulting to `Q17g`, `DualStage`, `DEFAULT_PAIRING_CONTRACT_CASES`, and a deterministic non-zero seed.
#[must_use]
pub fn build_pairing_stage_producer_contract_params(
    overrides: PairingStageProducerContractParamsOverrides,
) -> PairingStageProducerContractParams {
    PairingStageProducerContractParams {
        identifier: overrides.identifier.unwrap_or(PairingStageIdentifier::Q17g),
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_pairing_stage_declaration(
                PairingStageDeclarationConstructorParamsOverrides::default(),
            )
        }),
        release_compatibility_form: overrides
            .release_compatibility_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        cases_per_combination: overrides
            .cases_per_combination
            .unwrap_or(DEFAULT_PAIRING_CONTRACT_CASES),
        seed_bytes: overrides
            .seed_bytes
            .unwrap_or([DEFAULT_CONTRACT_SEED_BYTE; PAIRING_CONTRACT_SEED_BYTES]),
    }
}

/// Optional field overrides for [`build_pairing_producer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingProducerRegressionCaseOverrides {
    /// Optional replacement [`PairingProducerContractCheck`].
    pub check: Option<PairingProducerContractCheck>,
    /// Optional replacement [`PairingStagePlanParams`].
    pub plan_params: Option<PairingStagePlanParams>,
    /// Optional replacement [`VerifiedAdmissionSettlementTier`].
    pub observed_admission_tier: Option<VerifiedAdmissionSettlementTier>,
    /// Optional replacement explicit nonzero session nonce (`>= MIN_PAIRING_SESSION_NONCE`).
    pub explicit_session_nonce: Option<u64>,
    /// Optional replacement `32`-byte case seed.
    pub case_seed: Option<[u8; PAIRING_CONTRACT_SEED_BYTES]>,
    /// Optional replacement bounded shrink trace (`0..=128`).
    pub shrink_trace: Option<Vec<bool>>,
}

/// Builds a valid [`PairingProducerRegressionCase`].
#[must_use]
pub fn build_pairing_producer_regression_case(
    overrides: PairingProducerRegressionCaseOverrides,
) -> PairingProducerRegressionCase {
    PairingProducerRegressionCase {
        check: overrides
            .check
            .unwrap_or(PairingProducerContractCheck::PreparedBootstrapConformance),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
        observed_admission_tier: overrides
            .observed_admission_tier
            .unwrap_or(VerifiedAdmissionSettlementTier::Hard),
        explicit_session_nonce: overrides
            .explicit_session_nonce
            .unwrap_or(MIN_PAIRING_SESSION_NONCE),
        case_seed: overrides
            .case_seed
            .unwrap_or([DEFAULT_CASE_SEED_BYTE; PAIRING_CONTRACT_SEED_BYTES]),
        shrink_trace: overrides.shrink_trace.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pairing_stage_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingStageProducerContractPayloadOverrides {
    /// Optional replacement persisted regression list.
    pub persisted_regressions: Option<Vec<PairingProducerRegressionCase>>,
}

/// Builds a valid [`PairingStageProducerContractPayload`] defaulting to an empty persisted-regression list.
#[must_use]
pub fn build_pairing_stage_producer_contract_payload(
    overrides: PairingStageProducerContractPayloadOverrides,
) -> PairingStageProducerContractPayload {
    PairingStageProducerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pairing_stage_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageProducerContractSuccessReturnOverrides {
    /// Optional replacement replayed regression tally.
    pub replayed_regressions: Option<u32>,
    /// Optional replacement verified combination tally.
    pub verified_combinations: Option<u32>,
    /// Optional replacement verified output-sample tally.
    pub verified_output_samples: Option<u32>,
}

/// Builds a valid [`PairingStageProducerContractSuccessReturn`].
#[must_use]
pub fn build_pairing_stage_producer_contract_success_return(
    overrides: PairingStageProducerContractSuccessReturnOverrides,
) -> PairingStageProducerContractSuccessReturn {
    PairingStageProducerContractSuccessReturn {
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0_u32),
        verified_combinations: overrides.verified_combinations.unwrap_or(1_u32),
        verified_output_samples: overrides
            .verified_output_samples
            .unwrap_or(DEFAULT_PAIRING_CONTRACT_CASES),
    }
}

/// Production-typed standalone function mock implementing [`PairingStageProducerContractFn`] with zero extra parameters.
pub fn mock_run_pairing_stage_producer_contract<'a>(
    _deps: &'a PairingStageCallDeps,
    _params: PairingStageProducerContractParams,
    _payload: PairingStageProducerContractPayload,
) -> PairingStageProducerContractFuture<'a> {
    Box::pin(async {
        Ok(build_pairing_stage_producer_contract_success_return(
            Default::default(),
        ))
    })
}

const _: PairingStageProducerContractFn = mock_run_pairing_stage_producer_contract;

/// Optional field overrides for [`build_pairing_stage_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageConsumerContractParamsOverrides {
    /// Optional replacement [`PairingStageIdentifier`].
    pub identifier: Option<PairingStageIdentifier>,
    /// Optional replacement [`PairingStageDeclaration`].
    pub declaration: Option<PairingStageDeclaration>,
    /// Optional replacement [`ReleaseCompatibilitySetFormDescriptor`].
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement bounded case count per combination (`1..=64`).
    pub cases_per_combination: Option<u32>,
    /// Optional replacement `32`-byte deterministic `ChaCha` seed.
    pub seed_bytes: Option<[u8; PAIRING_CONTRACT_SEED_BYTES]>,
}

/// Builds valid [`PairingStageConsumerContractParams`] defaulting to `Q17g`, `DualStage`, `DEFAULT_PAIRING_CONTRACT_CASES`, and a deterministic non-zero seed.
#[must_use]
pub fn build_pairing_stage_consumer_contract_params(
    overrides: PairingStageConsumerContractParamsOverrides,
) -> PairingStageConsumerContractParams {
    PairingStageConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(PairingStageIdentifier::Q17g),
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_pairing_stage_declaration(
                PairingStageDeclarationConstructorParamsOverrides::default(),
            )
        }),
        release_compatibility_form: overrides
            .release_compatibility_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        cases_per_combination: overrides
            .cases_per_combination
            .unwrap_or(DEFAULT_PAIRING_CONTRACT_CASES),
        seed_bytes: overrides
            .seed_bytes
            .unwrap_or([DEFAULT_CONTRACT_SEED_BYTE; PAIRING_CONTRACT_SEED_BYTES]),
    }
}

/// Optional field overrides for [`build_pairing_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingConsumerRegressionCaseOverrides {
    /// Optional replacement [`PairingConsumerContractCheck`].
    pub check: Option<PairingConsumerContractCheck>,
    /// Optional replacement [`PairingStagePlanParams`].
    pub plan_params: Option<PairingStagePlanParams>,
    /// Optional replacement [`PairingMalformedProductSlot`] (wrapped as `Option<Option<...>>` so callers may explicitly override to `Some(None)` or `Some(Some(slot))`).
    pub malformed_slot: Option<Option<PairingMalformedProductSlot>>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub observed_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement [`SuiteKdfIdentifier`].
    pub requested_session_kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement explicit session nonce.
    pub explicit_session_nonce: Option<u64>,
    /// Optional replacement minimum unspent session nonce.
    pub minimum_unspent_session_nonce: Option<u64>,
    /// Optional replacement `32`-byte case seed.
    pub case_seed: Option<[u8; PAIRING_CONTRACT_SEED_BYTES]>,
    /// Optional replacement bounded shrink trace (`0..=128`).
    pub shrink_trace: Option<Vec<bool>>,
}

/// Builds a valid [`PairingConsumerRegressionCase`].
#[must_use]
pub fn build_pairing_consumer_regression_case(
    overrides: PairingConsumerRegressionCaseOverrides,
) -> PairingConsumerRegressionCase {
    PairingConsumerRegressionCase {
        check: overrides
            .check
            .unwrap_or(PairingConsumerContractCheck::AcceptedRelatedSessionForms),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
        malformed_slot: overrides.malformed_slot.unwrap_or(None),
        observed_settlement_tier: overrides
            .observed_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        requested_session_kdf: overrides
            .requested_session_kdf
            .unwrap_or(SuiteKdfIdentifier::Kmac256),
        explicit_session_nonce: overrides
            .explicit_session_nonce
            .unwrap_or(MIN_PAIRING_SESSION_NONCE),
        minimum_unspent_session_nonce: overrides
            .minimum_unspent_session_nonce
            .unwrap_or(MIN_PAIRING_SESSION_NONCE),
        case_seed: overrides
            .case_seed
            .unwrap_or([DEFAULT_CASE_SEED_BYTE; PAIRING_CONTRACT_SEED_BYTES]),
        shrink_trace: overrides.shrink_trace.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pairing_stage_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingStageConsumerContractPayloadOverrides {
    /// Optional replacement persisted regression list.
    pub persisted_regressions: Option<Vec<PairingConsumerRegressionCase>>,
}

/// Builds a valid [`PairingStageConsumerContractPayload`] defaulting to an empty persisted-regression list.
#[must_use]
pub fn build_pairing_stage_consumer_contract_payload(
    overrides: PairingStageConsumerContractPayloadOverrides,
) -> PairingStageConsumerContractPayload {
    PairingStageConsumerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pairing_stage_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageConsumerContractSuccessReturnOverrides {
    /// Optional replacement replayed regression tally.
    pub replayed_regressions: Option<u32>,
    /// Optional replacement verified accepted-case tally.
    pub verified_accepted_cases: Option<u32>,
    /// Optional replacement verified unaccepted-descriptor-refusal tally.
    pub verified_unaccepted_descriptor_refusals: Option<u32>,
    /// Optional replacement verified boundary-case tally.
    pub verified_boundary_cases: Option<u32>,
    /// Optional replacement verified malformed-value-refusal tally.
    pub verified_malformed_value_refusals: Option<u32>,
}

/// Builds a valid [`PairingStageConsumerContractSuccessReturn`].
#[must_use]
pub fn build_pairing_stage_consumer_contract_success_return(
    overrides: PairingStageConsumerContractSuccessReturnOverrides,
) -> PairingStageConsumerContractSuccessReturn {
    PairingStageConsumerContractSuccessReturn {
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0_u32),
        verified_accepted_cases: overrides
            .verified_accepted_cases
            .unwrap_or(DEFAULT_PAIRING_CONTRACT_CASES),
        verified_unaccepted_descriptor_refusals: overrides
            .verified_unaccepted_descriptor_refusals
            .unwrap_or(DEFAULT_PAIRING_CONTRACT_CASES),
        verified_boundary_cases: overrides
            .verified_boundary_cases
            .unwrap_or(DEFAULT_PAIRING_CONTRACT_CASES),
        verified_malformed_value_refusals: overrides
            .verified_malformed_value_refusals
            .unwrap_or(DEFAULT_PAIRING_CONTRACT_CASES),
    }
}

/// Production-typed standalone function mock implementing [`PairingStageConsumerContractFn`] with zero extra parameters.
pub fn mock_run_pairing_stage_consumer_contract<'a>(
    _deps: &'a PairingStageCallDeps,
    _params: PairingStageConsumerContractParams,
    _payload: PairingStageConsumerContractPayload,
) -> PairingStageConsumerContractFuture<'a> {
    Box::pin(async {
        Ok(build_pairing_stage_consumer_contract_success_return(
            Default::default(),
        ))
    })
}

const _: PairingStageConsumerContractFn = mock_run_pairing_stage_consumer_contract;
