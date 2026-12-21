//! Closed-set identifier tables, canonical spellings, boundary admission, port-mapping and consent-trace predicates, lease contexts, and [`FirewallPortParams`] for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPortMappingPolicy, FirewallRuleAppliedStatus, FirewallStageEffectMode,
    FirewallStagePlanParams,
};

use super::interface::{
    FirewallConsentTraceDisposition, FirewallConsentTraceDispositionAdmissionReturn,
    FirewallInvocationEnvelopeKind, FirewallInvocationEnvelopeKindAdmissionReturn,
    FirewallLeaseExecutionMode, FirewallLeaseExecutionModeAdmissionReturn,
    FirewallPortConstructionError, FirewallPortDomain, FirewallPortDomainAdmissionReturn,
    FirewallPortLeaseContext, FirewallPortMappingStatus, FirewallPortMappingStatusAdmissionReturn,
    FirewallPortParams, FirewallPortParamsConstructorParams, FirewallPortParamsReturn,
    FirewallStandardPortParams, InternalPortAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirewallPortDomain,
    candidate: &str,
) -> InternalPortAdmissionReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(FirewallPortConstructionError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl FirewallPortDomain {
    /// Complete ordered array of all [`FirewallPortDomain`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::InvocationEnvelopeKind,
        Self::LeaseExecutionMode,
        Self::PortMappingStatus,
        Self::ConsentTraceDisposition,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::InvocationEnvelopeKind => "invocation_envelope_kind",
            Self::LeaseExecutionMode => "lease_execution_mode",
            Self::PortMappingStatus => "port_mapping_status",
            Self::ConsentTraceDisposition => "consent_trace_disposition",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`FirewallPortDomain`].
    pub fn try_from_name(name: &str) -> FirewallPortDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallPortDomain::Domain, name)
    }
}

impl TryFrom<&str> for FirewallPortDomain {
    type Error = FirewallPortConstructionError;

    fn try_from(name: &str) -> FirewallPortDomainAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallInvocationEnvelopeKind {
    /// Complete ordered array of all [`FirewallInvocationEnvelopeKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ResumeByKey => "resume_by_key",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`FirewallInvocationEnvelopeKind`].
    pub fn try_from_name(name: &str) -> FirewallInvocationEnvelopeKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallPortDomain::InvocationEnvelopeKind,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallInvocationEnvelopeKind {
    type Error = FirewallPortConstructionError;

    fn try_from(name: &str) -> FirewallInvocationEnvelopeKindAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallLeaseExecutionMode {
    /// Complete ordered array of all [`FirewallLeaseExecutionMode`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::StandardExecution, Self::ReclaimedLease];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StandardExecution => "standard_execution",
            Self::ReclaimedLease => "reclaimed_lease",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`FirewallLeaseExecutionMode`].
    pub fn try_from_name(name: &str) -> FirewallLeaseExecutionModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallPortDomain::LeaseExecutionMode,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallLeaseExecutionMode {
    type Error = FirewallPortConstructionError;

    fn try_from(name: &str) -> FirewallLeaseExecutionModeAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPortMappingStatus {
    /// Complete ordered array of all [`FirewallPortMappingStatus`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::NotRequested,
        Self::MappedActive,
        Self::UnavailableFallback,
        Self::Unmapped,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotRequested => "not_requested",
            Self::MappedActive => "mapped_active",
            Self::UnavailableFallback => "unavailable_fallback",
            Self::Unmapped => "unmapped",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`FirewallPortMappingStatus`].
    pub fn try_from_name(name: &str) -> FirewallPortMappingStatusAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallPortDomain::PortMappingStatus,
            name,
        )
    }

    /// Reports whether `self` is consistent with `policy` and `applied_status` (`ST-06`).
    #[must_use]
    pub const fn is_admitted_for(
        self,
        policy: FirewallPortMappingPolicy,
        applied_status: FirewallRuleAppliedStatus,
    ) -> bool {
        match (policy, applied_status, self) {
            (
                FirewallPortMappingPolicy::Off,
                FirewallRuleAppliedStatus::Absent
                | FirewallRuleAppliedStatus::Provisional
                | FirewallRuleAppliedStatus::CommittedActive
                | FirewallRuleAppliedStatus::CompensatedRemoved,
                Self::NotRequested,
            )
            | (
                FirewallPortMappingPolicy::On,
                FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive,
                Self::MappedActive | Self::UnavailableFallback,
            )
            | (
                FirewallPortMappingPolicy::On,
                FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved,
                Self::Unmapped,
            ) => true,
            (
                FirewallPortMappingPolicy::Off,
                FirewallRuleAppliedStatus::Absent
                | FirewallRuleAppliedStatus::Provisional
                | FirewallRuleAppliedStatus::CommittedActive
                | FirewallRuleAppliedStatus::CompensatedRemoved,
                Self::MappedActive | Self::UnavailableFallback | Self::Unmapped,
            )
            | (
                FirewallPortMappingPolicy::On,
                FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive,
                Self::NotRequested | Self::Unmapped,
            )
            | (
                FirewallPortMappingPolicy::On,
                FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved,
                Self::NotRequested | Self::MappedActive | Self::UnavailableFallback,
            ) => false,
        }
    }
}

impl TryFrom<&str> for FirewallPortMappingStatus {
    type Error = FirewallPortConstructionError;

    fn try_from(name: &str) -> FirewallPortMappingStatusAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallConsentTraceDisposition {
    /// Complete ordered array of all [`FirewallConsentTraceDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::PromptShownAndApproved,
        Self::PreConsentedApplied,
        Self::ReadOnlyNoPrompt,
        Self::CompensationNoPrompt,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PromptShownAndApproved => "prompt_shown_and_approved",
            Self::PreConsentedApplied => "pre_consented_applied",
            Self::ReadOnlyNoPrompt => "read_only_no_prompt",
            Self::CompensationNoPrompt => "compensation_no_prompt",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`FirewallConsentTraceDisposition`].
    pub fn try_from_name(name: &str) -> FirewallConsentTraceDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallPortDomain::ConsentTraceDisposition,
            name,
        )
    }

    /// Reports whether `self` satisfies `SI-19` shown-and-acted single-prompt rules for `output_form`.
    #[must_use]
    pub const fn is_admitted_for_output_form(
        self,
        output_form: FirewallOutputFormDescriptor,
    ) -> bool {
        match (output_form, self) {
            (
                FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                    ..
                },
                Self::PromptShownAndApproved,
            )
            | (
                FirewallOutputFormDescriptor::CommittedRuleActive {
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                    ..
                },
                Self::PromptShownAndApproved | Self::PreConsentedApplied,
            )
            | (
                FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                    consent_policy: FirewallActiveConsentPolicy::PreConsented,
                    ..
                }
                | FirewallOutputFormDescriptor::CommittedRuleActive {
                    consent_policy: FirewallActiveConsentPolicy::PreConsented,
                    ..
                },
                Self::PreConsentedApplied,
            )
            | (FirewallOutputFormDescriptor::ObservedRuleStatus { .. }, Self::ReadOnlyNoPrompt)
            | (
                FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
                Self::CompensationNoPrompt,
            ) => true,
            (
                FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                    ..
                },
                Self::PreConsentedApplied | Self::ReadOnlyNoPrompt | Self::CompensationNoPrompt,
            )
            | (
                FirewallOutputFormDescriptor::CommittedRuleActive {
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                    ..
                },
                Self::ReadOnlyNoPrompt | Self::CompensationNoPrompt,
            )
            | (
                FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                    consent_policy: FirewallActiveConsentPolicy::PreConsented,
                    ..
                }
                | FirewallOutputFormDescriptor::CommittedRuleActive {
                    consent_policy: FirewallActiveConsentPolicy::PreConsented,
                    ..
                },
                Self::PromptShownAndApproved | Self::ReadOnlyNoPrompt | Self::CompensationNoPrompt,
            )
            | (
                FirewallOutputFormDescriptor::ObservedRuleStatus { .. },
                Self::PromptShownAndApproved
                | Self::PreConsentedApplied
                | Self::CompensationNoPrompt,
            )
            | (
                FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
                Self::PromptShownAndApproved | Self::PreConsentedApplied | Self::ReadOnlyNoPrompt,
            ) => false,
        }
    }
}

impl TryFrom<&str> for FirewallConsentTraceDisposition {
    type Error = FirewallPortConstructionError;

    fn try_from(name: &str) -> FirewallConsentTraceDispositionAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPortLeaseContext {
    /// Projects the closed [`FirewallLeaseExecutionMode`] carried by `self`.
    #[must_use]
    pub const fn mode(self) -> FirewallLeaseExecutionMode {
        match self {
            Self::StandardExecution => FirewallLeaseExecutionMode::StandardExecution,
            Self::ReclaimedLease { .. } => FirewallLeaseExecutionMode::ReclaimedLease,
        }
    }

    /// Returns the reclaimed [`FencingToken`] when `self` is `ReclaimedLease`, or `None` on standard execution.
    #[must_use]
    pub const fn fencing_token(self) -> Option<FencingToken> {
        match self {
            Self::StandardExecution => None,
            Self::ReclaimedLease { fencing_token } => Some(fencing_token),
        }
    }
}

impl FirewallPortParams {
    /// Infallibly constructs standard-execution [`FirewallPortParams`] around validated `plan_params`.
    #[must_use]
    pub const fn from_standard_execution(params: FirewallStandardPortParams) -> Self {
        Self {
            plan_params: params.plan_params,
            lease_context: FirewallPortLeaseContext::StandardExecution,
        }
    }

    /// Validates lease-context compatibility with `params.plan_params`, refusing `ReclaimedLease` on read-only stages.
    pub const fn try_new(params: FirewallPortParamsConstructorParams) -> FirewallPortParamsReturn {
        match params.lease_context {
            FirewallPortLeaseContext::StandardExecution => Ok(Self {
                plan_params: params.plan_params,
                lease_context: FirewallPortLeaseContext::StandardExecution,
            }),
            FirewallPortLeaseContext::ReclaimedLease { fencing_token } => {
                if params
                    .plan_params
                    .effect_mode()
                    .performs_irreversible_effect()
                {
                    Ok(Self {
                        plan_params: params.plan_params,
                        lease_context: FirewallPortLeaseContext::ReclaimedLease { fencing_token },
                    })
                } else {
                    Err(
                        FirewallPortConstructionError::ReclaimedLeaseRequiresIrreversibleEffect {
                            fencing_token,
                        },
                    )
                }
            }
        }
    }

    /// Returns the validated [`FirewallStagePlanParams`].
    #[must_use]
    pub const fn plan_params(self) -> FirewallStagePlanParams {
        self.plan_params
    }

    /// Returns the [`FirewallPortLeaseContext`].
    #[must_use]
    pub const fn lease_context(self) -> FirewallPortLeaseContext {
        self.lease_context
    }

    /// Projects the planned [`FirewallOperationKind`] from `self.plan_params`.
    #[must_use]
    pub const fn operation_kind(self) -> FirewallOperationKind {
        self.plan_params.operation_kind()
    }

    /// Projects the planned [`FirewallStageEffectMode`] from `self.plan_params`.
    #[must_use]
    pub const fn effect_mode(self) -> FirewallStageEffectMode {
        self.plan_params.effect_mode()
    }
}
