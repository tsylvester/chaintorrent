//! `LifecycleContractCheck` closed-set ordering/spellings and secret-free `Display` / `std::error::Error` implementations for [`super::LifecycleContractError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::LifecycleOutcomeFormDescriptor;
use crate::error::LifecycleDisposition;

use super::interface_contract::{LifecycleContractCheck, LifecycleContractError};

impl LifecycleContractCheck {
    /// All closed contract checks in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 12] = [
        Self::RegisteredMemberLookup,
        Self::CasesPerFormBounds,
        Self::ProducerAcceptedCallSucceeds,
        Self::ProducerOutcomeFormAndInheritance,
        Self::ProducerSettledSlotRoundTrip,
        Self::ConsumerAcceptedFormsAndBoundsSucceed,
        Self::ConsumerUnacceptedDescriptorRefused,
        Self::ConsumerOutOfBoundsPayloadRefused,
        Self::ConsumerMalformedEncodingRefused,
        Self::ConsumerRelationalMismatchRefused,
        Self::ConsumerExecutionScopeOrResumeRefused,
        Self::ConsumerSingleUseRecoveryPreserved,
    ];

    /// Returns the canonical lowercase snake-case spelling for this closed contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegisteredMemberLookup => "registered_member_lookup",
            Self::CasesPerFormBounds => "cases_per_form_bounds",
            Self::ProducerAcceptedCallSucceeds => "producer_accepted_call_succeeds",
            Self::ProducerOutcomeFormAndInheritance => "producer_outcome_form_and_inheritance",
            Self::ProducerSettledSlotRoundTrip => "producer_settled_slot_round_trip",
            Self::ConsumerAcceptedFormsAndBoundsSucceed => {
                "consumer_accepted_forms_and_bounds_succeed"
            }
            Self::ConsumerUnacceptedDescriptorRefused => "consumer_unaccepted_descriptor_refused",
            Self::ConsumerOutOfBoundsPayloadRefused => "consumer_out_of_bounds_payload_refused",
            Self::ConsumerMalformedEncodingRefused => "consumer_malformed_encoding_refused",
            Self::ConsumerRelationalMismatchRefused => "consumer_relational_mismatch_refused",
            Self::ConsumerExecutionScopeOrResumeRefused => {
                "consumer_execution_scope_or_resume_refused"
            }
            Self::ConsumerSingleUseRecoveryPreserved => "consumer_single_use_recovery_preserved",
        }
    }
}

impl Display for LifecycleContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

fn fmt_outcome_form(
    form: LifecycleOutcomeFormDescriptor,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match form {
        LifecycleOutcomeFormDescriptor::LockOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            provisional,
        } => write!(
            f,
            "lock_outcome({},{},{},{},provisional={provisional})",
            host_platform.name(),
            privilege_scope.name(),
            lock_scope.name(),
            principal_id_form.name()
        ),
        LifecycleOutcomeFormDescriptor::ServiceOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form,
            binary_root_codec,
            provisional,
        } => write!(
            f,
            "service_outcome({},{},{},{},{},{},provisional={provisional})",
            host_platform.name(),
            privilege_scope.name(),
            lock_scope.name(),
            principal_id_form.name(),
            suite_id_form.name(),
            binary_root_codec.name()
        ),
    }
}

impl Display for LifecycleContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredContractMember { identifier } => write!(
                f,
                "lifecycle contract check {} failed: unregistered or miskeyed member {}",
                LifecycleContractCheck::RegisteredMemberLookup.name(),
                identifier.name()
            ),
            Self::CasesPerFormOutOfBounds {
                cases_per_form,
                max_cases_per_form,
            } => write!(
                f,
                "lifecycle contract check {} failed: cases_per_form={cases_per_form} outside 1..={max_cases_per_form}",
                LifecycleContractCheck::CasesPerFormBounds.name()
            ),
            Self::InvalidRegressionCase {
                check,
                declaration_error,
            } => match declaration_error {
                Some(err) => write!(
                    f,
                    "lifecycle contract regression case for check {} failed reconstruction: {err}",
                    check.name()
                ),
                None => write!(
                    f,
                    "lifecycle contract regression case for check {} has conflicting authorization fields",
                    check.name()
                ),
            },
            Self::CaseCountOverflow => {
                f.write_str("lifecycle contract verified case counter overflowed usize")
            }
            Self::UnexpectedCallDisposition {
                member,
                check,
                actual_disposition,
                actual_refusal_kind,
                minimal_case: _,
            } => write!(
                f,
                "lifecycle contract violation for member {} on check {}: actual_disposition={} actual_refusal_kind={}",
                member.name(),
                check.name(),
                actual_disposition.map_or("ok", LifecycleDisposition::name),
                actual_refusal_kind.map_or("none", |kind| kind.name())
            ),
            Self::OutcomeConformanceFailure {
                member,
                check,
                expected_outcome_form,
                actual_outcome_form,
                declaration_error,
                minimal_case: _,
            } => {
                write!(
                    f,
                    "lifecycle outcome conformance failure for member {} on check {}: expected=",
                    member.name(),
                    check.name()
                )?;
                fmt_outcome_form(*expected_outcome_form, f)?;
                f.write_str(" actual=")?;
                fmt_outcome_form(*actual_outcome_form, f)?;
                if let Some(err) = declaration_error {
                    write!(f, " error={err}")?;
                }
                Ok(())
            }
            Self::MissingSingleUseAuthorizationRecovery {
                member,
                check,
                disposition,
                minimal_case: _,
            } => write!(
                f,
                "lifecycle single-use authorization recovery missing for member {} on check {} under disposition {}",
                member.name(),
                check.name(),
                disposition.name()
            ),
        }
    }
}

impl Error for LifecycleContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidRegressionCase {
                declaration_error: Some(err),
                ..
            }
            | Self::OutcomeConformanceFailure {
                declaration_error: Some(err),
                ..
            } => Some(err),
            Self::UnregisteredContractMember { .. }
            | Self::CasesPerFormOutOfBounds { .. }
            | Self::InvalidRegressionCase {
                declaration_error: None,
                ..
            }
            | Self::CaseCountOverflow
            | Self::UnexpectedCallDisposition { .. }
            | Self::OutcomeConformanceFailure {
                declaration_error: None,
                ..
            }
            | Self::MissingSingleUseAuthorizationRecovery { .. } => None,
        }
    }
}
