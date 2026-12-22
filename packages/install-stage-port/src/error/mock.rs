//! Reusable `test-support` secret-free [`TestInstallStageMemberError`] fixture and owned-object `<Type>Overrides` / `build_<type>` builders for [`super`] (zero closed-enum builders, zero `Default` bounds on generics, zero `port_substitute`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageIdentifier, InstallStageInputSlot,
};

use super::interface::{
    InstallStageContextParams, InstallStageDisposition, InstallStageError,
    InstallStageMemberRecoveryErrorParams, InstallStagePostEffectMemberErrorParams,
    InstallStagePreEffectRefusalParams, InstallStageReceiptFormRefusalParams,
    InstallStageRefusalDetail, InstallStageReplayedFailureParams,
    InstallStageUnselectedIdentifierParams, UnconsumedInstallStageInputEntry,
    UnconsumedInstallStageInputs, UnconsumedInstallStageInputsParams,
};

const DEFAULT_TEST_MEMBER_ERROR_CODE: u32 = 1001_u32;
const DEFAULT_TEST_MEMBER_ERROR_DETAIL: &str =
    "simulated coordinator failure prior to durable custody";
const DEFAULT_ONBOARDING_SECRET_BYTE_LENGTH: usize = 64;

fn default_onboarding_single_use_wrapper() -> SingleUseWrapper {
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: DEFAULT_ONBOARDING_SECRET_BYTE_LENGTH,
            },
        }),
        material: None,
    })
}

/// Secret-free test-only concrete member error fixture for opaque-source downcasting tests (never a production error variant or [`InstallStageIdentifier`] member).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestInstallStageMemberError {
    /// Non-secret numeric diagnostic code distinguishing test member errors.
    pub code: u32,
    /// Non-secret human-readable diagnostic summary.
    pub detail: String,
}

impl Display for TestInstallStageMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "test install-stage member error [code={}]: {}",
            self.code, self.detail
        )
    }
}

impl Error for TestInstallStageMemberError {}

/// Optional field overrides for [`build_test_install_stage_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestInstallStageMemberErrorOverrides {
    /// Optional replacement numeric diagnostic code.
    pub code: Option<u32>,
    /// Optional replacement non-secret diagnostic summary.
    pub detail: Option<String>,
}

/// Builds a valid secret-free [`TestInstallStageMemberError`].
#[must_use]
pub fn build_test_install_stage_member_error(
    overrides: TestInstallStageMemberErrorOverrides,
) -> TestInstallStageMemberError {
    TestInstallStageMemberError {
        code: overrides.code.unwrap_or(DEFAULT_TEST_MEMBER_ERROR_CODE),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from(DEFAULT_TEST_MEMBER_ERROR_DETAIL)),
    }
}

/// Optional field overrides for [`build_unconsumed_install_stage_input_entry`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnconsumedInstallStageInputEntryOverrides {
    /// Optional replacement input slot identifier.
    pub slot: Option<InstallStageInputSlot>,
    /// Optional replacement move-only single-use onboarding wrapper.
    pub input: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`UnconsumedInstallStageInputEntry`] (`OnboardingSecret` holding a custody-protected single-use `IdentitySigningKey`).
#[must_use]
pub fn build_unconsumed_install_stage_input_entry(
    overrides: UnconsumedInstallStageInputEntryOverrides,
) -> UnconsumedInstallStageInputEntry {
    UnconsumedInstallStageInputEntry {
        slot: overrides
            .slot
            .unwrap_or(InstallStageInputSlot::OnboardingSecret),
        input: overrides
            .input
            .unwrap_or_else(default_onboarding_single_use_wrapper),
    }
}

/// Optional field overrides for [`build_unconsumed_install_stage_inputs_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnconsumedInstallStageInputsParamsOverrides {
    /// Optional replacement map of unconsumed single-use onboarding inputs.
    pub entries: Option<BTreeMap<InstallStageInputSlot, SingleUseWrapper>>,
}

/// Builds a valid move-only [`UnconsumedInstallStageInputsParams`] carrying one default [`InstallStageInputSlot::OnboardingSecret`] entry.
#[must_use]
pub fn build_unconsumed_install_stage_inputs_params(
    overrides: UnconsumedInstallStageInputsParamsOverrides,
) -> UnconsumedInstallStageInputsParams {
    let entries = overrides.entries.unwrap_or_else(|| {
        let entry = build_unconsumed_install_stage_input_entry(Default::default());
        let mut map = BTreeMap::new();
        map.insert(entry.slot, entry.input);
        map
    });
    UnconsumedInstallStageInputsParams { entries }
}

/// Optional field overrides for [`build_unconsumed_install_stage_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnconsumedInstallStageInputsOverrides {
    /// Optional replacement map of unconsumed single-use onboarding inputs.
    pub entries: Option<BTreeMap<InstallStageInputSlot, SingleUseWrapper>>,
}

/// Builds a valid move-only [`UnconsumedInstallStageInputs`] via [`UnconsumedInstallStageInputs::from_entries`].
#[must_use]
pub fn build_unconsumed_install_stage_inputs(
    overrides: UnconsumedInstallStageInputsOverrides,
) -> UnconsumedInstallStageInputs {
    UnconsumedInstallStageInputs::from_entries(build_unconsumed_install_stage_inputs_params(
        UnconsumedInstallStageInputsParamsOverrides {
            entries: overrides.entries,
        },
    ))
}

/// Optional field overrides for [`build_install_stage_member_recovery_error_params`].
#[derive(Default)]
pub struct InstallStageMemberRecoveryErrorParamsOverrides {
    /// Optional replacement uniquely owned opaque concrete member source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
    /// Optional replacement unconsumed single-use onboarding inputs.
    pub unconsumed_inputs: Option<UnconsumedInstallStageInputs>,
}

/// Builds valid move-only [`InstallStageMemberRecoveryErrorParams`].
#[must_use]
pub fn build_install_stage_member_recovery_error_params(
    overrides: InstallStageMemberRecoveryErrorParamsOverrides,
) -> InstallStageMemberRecoveryErrorParams {
    InstallStageMemberRecoveryErrorParams {
        member_source: overrides
            .member_source
            .unwrap_or_else(|| Box::new(build_test_install_stage_member_error(Default::default()))),
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::CleanInstall)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::IdentityAndCustodyInitialized)),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_unconsumed_install_stage_inputs(Default::default())),
    }
}

/// Optional field overrides for [`build_install_stage_post_effect_member_error_params`].
#[derive(Default)]
pub struct InstallStagePostEffectMemberErrorParamsOverrides {
    /// Optional replacement uniquely owned opaque concrete member source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
}

/// Builds valid move-only [`InstallStagePostEffectMemberErrorParams`].
#[must_use]
pub fn build_install_stage_post_effect_member_error_params(
    overrides: InstallStagePostEffectMemberErrorParamsOverrides,
) -> InstallStagePostEffectMemberErrorParams {
    InstallStagePostEffectMemberErrorParams {
        member_source: overrides
            .member_source
            .unwrap_or_else(|| Box::new(build_test_install_stage_member_error(Default::default()))),
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::SignedAtomicUpdate)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::ServiceRegistered)),
    }
}

/// Optional field overrides for [`build_install_stage_receipt_form_refusal_params`].
#[derive(Default, PartialEq, Eq)]
pub struct InstallStageReceiptFormRefusalParamsOverrides {
    /// Optional replacement refused input slot identifier.
    pub expected_slot: Option<InstallStageInputSlot>,
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
    /// Optional replacement unconsumed single-use onboarding inputs.
    pub unconsumed_inputs: Option<UnconsumedInstallStageInputs>,
}

/// Builds valid move-only [`InstallStageReceiptFormRefusalParams`].
#[must_use]
pub fn build_install_stage_receipt_form_refusal_params(
    overrides: InstallStageReceiptFormRefusalParamsOverrides,
) -> InstallStageReceiptFormRefusalParams {
    InstallStageReceiptFormRefusalParams {
        expected_slot: overrides
            .expected_slot
            .unwrap_or(InstallStageInputSlot::CompositionPlan),
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::CleanInstall)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::CompositionAdmitted)),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_unconsumed_install_stage_inputs(Default::default())),
    }
}

/// Optional field overrides for [`build_install_stage_unselected_identifier_params`].
#[derive(Default, PartialEq, Eq)]
pub struct InstallStageUnselectedIdentifierParamsOverrides {
    /// Optional replacement unselected member identifier.
    pub identifier: Option<InstallStageIdentifier>,
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
    /// Optional replacement unconsumed single-use onboarding inputs.
    pub unconsumed_inputs: Option<UnconsumedInstallStageInputs>,
}

/// Builds valid move-only [`InstallStageUnselectedIdentifierParams`].
#[must_use]
pub fn build_install_stage_unselected_identifier_params(
    overrides: InstallStageUnselectedIdentifierParamsOverrides,
) -> InstallStageUnselectedIdentifierParams {
    InstallStageUnselectedIdentifierParams {
        identifier: overrides
            .identifier
            .unwrap_or(InstallStageIdentifier::Coordinator),
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::CleanInstall)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::PlatformDetected)),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_unconsumed_install_stage_inputs(Default::default())),
    }
}

/// Optional field overrides for [`build_install_stage_pre_effect_refusal_params`].
#[derive(Default, PartialEq, Eq)]
pub struct InstallStagePreEffectRefusalParamsOverrides {
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
    /// Optional replacement unconsumed single-use onboarding inputs.
    pub unconsumed_inputs: Option<UnconsumedInstallStageInputs>,
}

/// Builds valid move-only [`InstallStagePreEffectRefusalParams`].
#[must_use]
pub fn build_install_stage_pre_effect_refusal_params(
    overrides: InstallStagePreEffectRefusalParamsOverrides,
) -> InstallStagePreEffectRefusalParams {
    InstallStagePreEffectRefusalParams {
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::CleanInstall)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::ConfigBackedUp)),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_unconsumed_install_stage_inputs(Default::default())),
    }
}

/// Optional field overrides for [`build_install_stage_context_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageContextParamsOverrides {
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
}

/// Builds valid [`InstallStageContextParams`].
#[must_use]
pub fn build_install_stage_context_params(
    overrides: InstallStageContextParamsOverrides,
) -> InstallStageContextParams {
    InstallStageContextParams {
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::ResumeInterrupted)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::ServiceRegistered)),
    }
}

/// Optional field overrides for [`build_install_stage_replayed_failure_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallStageReplayedFailureParamsOverrides {
    /// Optional replacement data-only settled failure observation.
    pub outcome: Option<ObservedSettlementOutcome>,
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
}

/// Builds valid [`InstallStageReplayedFailureParams`].
#[must_use]
pub fn build_install_stage_replayed_failure_params(
    overrides: InstallStageReplayedFailureParamsOverrides,
) -> InstallStageReplayedFailureParams {
    InstallStageReplayedFailureParams {
        outcome: overrides
            .outcome
            .unwrap_or_else(|| build_observed_settlement_outcome(Default::default())),
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::StatePreservingUninstall)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::RedirectApplied)),
    }
}

/// Optional field overrides for [`build_install_stage_error`].
#[derive(Default)]
pub struct InstallStageErrorOverrides {
    /// Optional replacement failure disposition (defaults to `PreEffectFailure` for member-source errors).
    pub disposition: Option<InstallStageDisposition>,
    /// Optional replacement operation context (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional replacement checkpoint context (`Some(None)` clears, `Some(Some(cp))` sets).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
    /// Optional family-level refusal detail selecting the corresponding refusal constructor when `Some`.
    pub refusal_detail: Option<InstallStageRefusalDetail>,
    /// Optional replacement opaque member source used when `refusal_detail` is `None`.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
    /// Optional replacement unconsumed single-use inputs used on pre-effect / value-refusal errors.
    pub unconsumed_inputs: Option<UnconsumedInstallStageInputs>,
}

/// Builds a valid uniquely owned [`InstallStageError`] defaulting to a `PreEffectFailure` member-source error carrying default unconsumed inputs and dispatching to the matching constructor when `refusal_detail` or `disposition` is overridden.
#[must_use]
pub fn build_install_stage_error(overrides: InstallStageErrorOverrides) -> InstallStageError {
    let operation = overrides
        .operation
        .unwrap_or(Some(InstallOperationKind::CleanInstall));
    let checkpoint = overrides
        .checkpoint
        .unwrap_or(Some(InstallCheckpointKind::IdentityAndCustodyInitialized));
    if let Some(detail) = overrides.refusal_detail {
        return match detail {
            InstallStageRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                InstallStageError::receipt_form_refusal(InstallStageReceiptFormRefusalParams {
                    expected_slot,
                    operation,
                    checkpoint,
                    unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
                        build_unconsumed_install_stage_inputs(Default::default())
                    }),
                })
            }
            InstallStageRefusalDetail::UnselectedIdentifier { identifier } => {
                InstallStageError::unselected_identifier(InstallStageUnselectedIdentifierParams {
                    identifier,
                    operation,
                    checkpoint,
                    unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
                        build_unconsumed_install_stage_inputs(Default::default())
                    }),
                })
            }
            InstallStageRefusalDetail::KeyPayloadMismatch => {
                InstallStageError::key_payload_mismatch(InstallStagePreEffectRefusalParams {
                    operation,
                    checkpoint,
                    unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
                        build_unconsumed_install_stage_inputs(Default::default())
                    }),
                })
            }
            InstallStageRefusalDetail::LiveLeaseConflict => match overrides.disposition {
                Some(InstallStageDisposition::AmbiguousInFlightFailure) => {
                    InstallStageError::live_lease_conflict_in_flight(InstallStageContextParams {
                        operation,
                        checkpoint,
                    })
                }
                Some(
                    InstallStageDisposition::ValueRefusal
                    | InstallStageDisposition::PreEffectFailure
                    | InstallStageDisposition::SettledPostEffectFailure,
                )
                | None => InstallStageError::live_lease_conflict_pre_effect(
                    InstallStagePreEffectRefusalParams {
                        operation,
                        checkpoint,
                        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
                            build_unconsumed_install_stage_inputs(Default::default())
                        }),
                    },
                ),
            },
            InstallStageRefusalDetail::ReplayedFailure { outcome } => {
                InstallStageError::replayed_failure(InstallStageReplayedFailureParams {
                    outcome,
                    operation,
                    checkpoint,
                })
            }
            InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput => {
                InstallStageError::already_claimed_single_use_output(InstallStageContextParams {
                    operation,
                    checkpoint,
                })
            }
        };
    }
    let member_source = overrides
        .member_source
        .unwrap_or_else(|| Box::new(build_test_install_stage_member_error(Default::default())));
    match overrides
        .disposition
        .unwrap_or(InstallStageDisposition::PreEffectFailure)
    {
        InstallStageDisposition::ValueRefusal => {
            InstallStageError::value_refusal_member(InstallStageMemberRecoveryErrorParams {
                member_source,
                operation,
                checkpoint,
                unconsumed_inputs: overrides
                    .unconsumed_inputs
                    .unwrap_or_else(|| build_unconsumed_install_stage_inputs(Default::default())),
            })
        }
        InstallStageDisposition::PreEffectFailure => {
            InstallStageError::pre_effect_member(InstallStageMemberRecoveryErrorParams {
                member_source,
                operation,
                checkpoint,
                unconsumed_inputs: overrides
                    .unconsumed_inputs
                    .unwrap_or_else(|| build_unconsumed_install_stage_inputs(Default::default())),
            })
        }
        InstallStageDisposition::SettledPostEffectFailure => {
            InstallStageError::settled_post_effect_member(InstallStagePostEffectMemberErrorParams {
                member_source,
                operation,
                checkpoint,
            })
        }
        InstallStageDisposition::AmbiguousInFlightFailure => {
            InstallStageError::ambiguous_in_flight_member(InstallStagePostEffectMemberErrorParams {
                member_source,
                operation,
                checkpoint,
            })
        }
    }
}
