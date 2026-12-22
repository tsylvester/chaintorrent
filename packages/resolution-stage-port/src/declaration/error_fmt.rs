//! Secret-free `Display` and `std::error::Error` implementations for [`ResolutionStageDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_outputs_and_error::ResolutionStageDeclarationError;

impl Display for ResolutionStageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown resolution stage identifier spelling '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown resolution stage wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::CacheOnlyConsentViolation => write!(
                f,
                "cache-only mode forbids enabling automatic grant-request or ciphertext-prefetch consent"
            ),
            Self::FirstRunDoublingDisclosureRequired => write!(
                f,
                "default hedged consent requires first-run disk and bandwidth doubling disclosure"
            ),
            Self::HedgeDelayOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "hedge delay {actual_millis}ms outside admitted bounds {min_millis}..={max_millis}ms"
            ),
            Self::GrantWaitBudgetOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "grant wait budget {actual_millis}ms outside admitted bounds {min_millis}..={max_millis}ms"
            ),
            Self::InvalidResolutionSourceSequence { operating_mode } => write!(
                f,
                "resolution source sequence does not match canonical sequence for operating mode '{}'",
                operating_mode.name()
            ),
            Self::BlockingUpstreamServeForbidden => write!(
                f,
                "blocking upstream serve behind background bootstrap, grant request, prefetch, or pickup is forbidden"
            ),
            Self::GrantRequestBatchSizeOutOfBounds {
                actual_size,
                min_size,
                max_size,
            } => write!(
                f,
                "grant-request batch size {actual_size} outside admitted bounds {min_size}..={max_size}"
            ),
            Self::BaseZeroPriceGuardRequired => write!(
                f,
                "eip155 Base grant-request batch policy requires zero-price guard enabled"
            ),
            Self::MandatoryGrantExclusionPolicyDisabled => write!(
                f,
                "mandatory PR-10 grant-request exclusion, notice-only pricing, or key/PoP registration policy is disabled"
            ),
            Self::PrefetchConcurrencyOutOfBounds {
                actual_concurrency,
                min_concurrency,
                max_concurrency,
            } => write!(
                f,
                "prefetch concurrency {actual_concurrency} outside admitted bounds {min_concurrency}..={max_concurrency}"
            ),
            Self::MandatoryPrefetchSafetyPolicyDisabled => write!(
                f,
                "mandatory PR-11 prefetch bandwidth, quota, pin/seed, or SET_MATCH refetch safety policy is disabled"
            ),
            Self::HealthProbeDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "active health probe deadline {actual_millis}ms outside admitted bounds {min_millis}..={max_millis}ms"
            ),
            Self::EmptyHealthProbeComponents => {
                write!(f, "active health probe requires at least one component")
            }
            Self::CacheOnlyDisallowsRemoteHealthComponent { component } => write!(
                f,
                "cache-only mode disallows remote health probe component '{}'",
                component.name()
            ),
            Self::OperationDisallowedInOperatingMode {
                operating_mode,
                operation_kind,
            } => write!(
                f,
                "resolution stage operation '{}' is disallowed in operating mode '{}'",
                operation_kind.name(),
                operating_mode.name()
            ),
            Self::OperatingModePolicyPresenceMismatch { operating_mode } => write!(
                f,
                "resolution stage plan sub-policy modes or optional presence disagree with operating mode '{}'",
                operating_mode.name()
            ),
            Self::OutagePackumentVersionLimitOutOfBounds {
                actual_limit,
                max_limit,
            } => write!(
                f,
                "outage packument version limit {actual_limit} outside admitted bounds 1..={max_limit}"
            ),
            Self::EmptyMemberDeclarationSet { domain } => write!(
                f,
                "static member declaration set for domain '{}' must be non-empty",
                domain.name()
            ),
            Self::CompensableFinalityRequiredForPostEffectRefusal => write!(
                f,
                "irreversible member capable of post-effect refusal must declare compensable finality"
            ),
            Self::MissingFencingTokenForReconcilableOperation { operation_kind } => write!(
                f,
                "reconcilable resolution stage operation '{}' requires an authoritative fencing token",
                operation_kind.name()
            ),
            Self::OutputFormOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "output form belongs to operation '{}' but expected '{}'",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::CacheOnlyOutputViolation => write!(
                f,
                "cache-only resolved package output cannot use ciphertext/swarm stage, background queueing, or dead-deployment marks"
            ),
            Self::PlaintextCasHitCannotRequireDecryption => write!(
                f,
                "local plaintext CAS hit cannot require decryption authorization"
            ),
            Self::CiphertextServeRequiresDecryptionAuthorization { stage } => write!(
                f,
                "ciphertext source stage '{}' requires authenticated decryption authorization",
                stage.name()
            ),
            Self::DistTagsMustBeBestEffortOnOutage => write!(
                f,
                "outage packument synthesis output must mark mutable dist-tags as best effort"
            ),
            Self::CompetingRootsCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "competing roots count {actual_count} exceeds maximum {max_count}"
            ),
            Self::CompetingRootsEvidenceMismatch { evidence_kind } => write!(
                f,
                "competing roots emptiness disagrees with outage alias evidence kind '{}'",
                evidence_kind.name()
            ),
            Self::SubmittedGrantBatchCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "submitted grant-request batch count {actual_count} exceeds maximum {max_count}"
            ),
            Self::AssetIndependenceStateMismatch { state } => write!(
                f,
                "asset independence state '{}' disagrees with held artifact flags or pending reasons",
                state.name()
            ),
            Self::ProjectAssetCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "project asset report count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ProjectIndependenceFlagMismatch {
                expected_independent,
                actual_independent,
            } => write!(
                f,
                "project_independent flag {actual_independent} disagrees with expected {expected_independent}"
            ),
            Self::ActiveHealthReadinessFlagMismatch {
                expected_ready,
                actual_ready,
            } => write!(
                f,
                "overall_ready flag {actual_ready} disagrees with active probe readiness {expected_ready}"
            ),
        }
    }
}

impl Error for ResolutionStageDeclarationError {}
