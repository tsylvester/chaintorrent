//! Secret-free `Display` and `std::error::Error` implementations for [`DiscoveryCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::DiscoveryCompositionRefusal;

impl Display for DiscoveryCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnconfiguredMemberDeclaration { member } => write!(
                f,
                "discovery member {} is absent from stage_plan_params.configured_sources()",
                member.name()
            ),
            Self::DeclarationKeyIdentifierMismatch {
                map_key,
                declared_identifier,
            } => write!(
                f,
                "configured stage map key {} does not match declaration identifier {}",
                map_key.name(),
                declared_identifier.name()
            ),
            Self::MissingConfiguredMemberDeclaration { member } => write!(
                f,
                "configured discovery member {} has no declaration in ConfiguredStage",
                member.name()
            ),
            Self::UnexpectedSeederMapChainServiceWithoutSeederMapSource => write!(
                f,
                "SeederMapChainServiceForms supplied when no evaluated declaration carries SeederMapChainLocators"
            ),
            Self::MissingSeederMapChainServiceForms => write!(
                f,
                "SeederMapChainServiceForms is required during PreRunFold when evaluating seeder_map"
            ),
            Self::EmptyChainServiceSettlementTiers => write!(
                f,
                "SeederMapChainServiceForms requires at least one available settlement tier"
            ),
            Self::EmptyChainServiceLocatorForms => write!(
                f,
                "SeederMapChainServiceForms requires at least one emitted Deployment.locators form"
            ),
            Self::RootOnlyLocatorInChainServiceForms { offending_form } => write!(
                f,
                "SeederMapChainServiceForms refuses RootOnly locator form {offending_form:?}"
            ),
            Self::UnacceptedLocatorQueryForm {
                member,
                slot,
                rejected_form,
            } => write!(
                f,
                "discovery member {} rejects locator query form {rejected_form:?} on slot {}",
                member.name(),
                slot.name()
            ),
            Self::UnsupportedMemberOutputCodec {
                member,
                slot,
                requested_codec,
            } => write!(
                f,
                "discovery member {} does not support output codec {} on slot {}",
                member.name(),
                requested_codec.name(),
                slot.name()
            ),
            Self::SeederMapRequiresDeploymentScopedQuery { query_form } => write!(
                f,
                "discovery member seeder_map requires a deployment-scoped query form, got {query_form:?}"
            ),
            Self::SeederMapSettlementTierBelowMemberMinimum {
                stage_minimum_tier,
                member_minimum_tier,
            } => write!(
                f,
                "stage minimum seeder_map settlement tier {} is below member floor {}",
                stage_minimum_tier.name(),
                member_minimum_tier.name()
            ),
            Self::SeederMapExpectationIncompatibleWithQuery { query_form } => write!(
                f,
                "seeder_map inner chain-read expectation holds zero locator forms matching query {query_form:?}"
            ),
            Self::SeederMapSettlementTierUnsupportedByChainService { requested_tier } => write!(
                f,
                "chain service does not support required seeder_map settlement tier {}",
                requested_tier.name()
            ),
            Self::SeederMapChainLocatorFormUnaccepted {
                offending_service_form,
            } => write!(
                f,
                "chain service emits Deployment.locators form {offending_service_form:?} unaccepted by seeder_map"
            ),
            Self::SeederMapChainServiceLacksMatchingQueryLocatorForm { query_form } => write!(
                f,
                "chain service emits zero Deployment.locators forms matching query {query_form:?}"
            ),
            Self::InvalidReceiptIdempotencyScope { actual_scope } => write!(
                f,
                "discovery query receipt refuses idempotency scope {}",
                actual_scope.name()
            ),
            Self::UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture } => write!(
                f,
                "discovery query receipt refuses ResumeByKey on {} family",
                effect_posture.name()
            ),
            Self::ReceiptQueryFormMismatch {
                expected_query_form,
                received_query_form,
            } => write!(
                f,
                "received query envelope form {received_query_form:?} does not match expected query form {expected_query_form:?}"
            ),
            Self::ReceiptLocatorCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "received query locator count {actual_count} lies outside {min_count}..={max_count}"
            ),
            Self::ReceiptPrimaryLocatorFormMismatch {
                expected_locator_form,
                actual_locator_form,
            } => write!(
                f,
                "received primary locator form {actual_locator_form:?} does not match expected form {expected_locator_form:?}"
            ),
            Self::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
                expected_scope,
                expected_scheme_id,
                offending_locator_form,
            } => write!(
                f,
                "secondary locator form {offending_locator_form:?} does not match expected scope {} and scheme {}",
                expected_scope.name(),
                expected_scheme_id.name()
            ),
            Self::UnexpectedBatchSourceMember { received_member } => write!(
                f,
                "received member batch source {} lies outside evaluated declaration scope",
                received_member.name()
            ),
            Self::MemberBatchOutputFormMismatch {
                member,
                expected_output_form,
                received_output_form,
            } => write!(
                f,
                "member {} batch output form {received_output_form:?} does not match expected form {expected_output_form:?}",
                member.name()
            ),
            Self::MemberBatchExceedsEffectiveLimit {
                member,
                actual_count,
                effective_limit,
            } => write!(
                f,
                "member {} batch candidate count {actual_count} exceeds effective limit {effective_limit}",
                member.name()
            ),
            Self::MemberBatchCandidateFormMismatch {
                member,
                expected_candidate_form,
                offending_candidate_form,
            } => write!(
                f,
                "member {} batch candidate form {offending_candidate_form:?} does not match expected form {expected_candidate_form:?}",
                member.name()
            ),
        }
    }
}

impl Error for DiscoveryCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
