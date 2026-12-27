//! Redacted [`std::fmt::Display`] and [`std::error::Error`] implementations for [`CoordinatorDeclarationError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::CoordinatorDeclarationError;

impl Display for CoordinatorDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(error) => {
                write!(f, "coordinator declaration validation failed: {error}")
            }
            Self::ServiceFacilityDisallowedByPolicy { facility, policy } => write!(
                f,
                "service facility '{}' is disallowed by elevation policy '{}'",
                facility.name(),
                policy.name()
            ),
            Self::UserOnlyElevationForbidsServicePrincipalScope { target } => write!(
                f,
                "require_user_service_only policy forbids service_principal_scoped permission on '{target}'"
            ),
            Self::ReleaseCompatibilitySetMismatch {
                expected_release_set,
                actual_release_set,
            } => write!(
                f,
                "composition release compatibility set '{}' does not match configured '{}'",
                actual_release_set.name(),
                expected_release_set.name()
            ),
            Self::OperatingModeConsentMismatch {
                plan_mode,
                consent_mode,
            } => write!(
                f,
                "consent operating mode '{}' does not match plan operating mode '{}'",
                consent_mode.name(),
                plan_mode.name()
            ),
            Self::CacheOnlyForbidsOnboardingSecret => write!(
                f,
                "cache_only operating mode forbids custody-protected onboarding secret input"
            ),
            Self::OperationMissingRequiredForm {
                operation,
                missing_slot,
            } => write!(
                f,
                "operation '{}' is missing required input slot '{}'",
                operation.name(),
                missing_slot.name()
            ),
            Self::OperationForbidsUnrelatedForm {
                operation,
                unexpected_slot,
            } => write!(
                f,
                "operation '{}' forbids unrelated input slot '{}'",
                operation.name(),
                unexpected_slot.name()
            ),
            Self::UpdateArtifactVerifierMismatch {
                platform_verifier,
                update_verifier,
            } => write!(
                f,
                "update artifact verifier '{}' does not match platform verifier '{}'",
                update_verifier.name(),
                platform_verifier.name()
            ),
            Self::RepairControlSurfaceMismatch {
                plan_surface,
                repair_surface,
            } => write!(
                f,
                "repair control surface '{}' does not match plan control surface '{}'",
                repair_surface.name(),
                plan_surface.name()
            ),
            Self::HealthReportControlSurfaceMismatch {
                plan_surface,
                report_surface,
            } => write!(
                f,
                "health report control surface '{}' does not match plan control surface '{}'",
                report_surface.name(),
                plan_surface.name()
            ),
        }
    }
}

impl Error for CoordinatorDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(error) => Some(error),
            Self::ServiceFacilityDisallowedByPolicy { .. }
            | Self::UserOnlyElevationForbidsServicePrincipalScope { .. }
            | Self::ReleaseCompatibilitySetMismatch { .. }
            | Self::OperatingModeConsentMismatch { .. }
            | Self::CacheOnlyForbidsOnboardingSecret
            | Self::OperationMissingRequiredForm { .. }
            | Self::OperationForbidsUnrelatedForm { .. }
            | Self::UpdateArtifactVerifierMismatch { .. }
            | Self::RepairControlSurfaceMismatch { .. }
            | Self::HealthReportControlSurfaceMismatch { .. } => None,
        }
    }
}
