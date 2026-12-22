//! Validated `SourceExhaustionReport`, `CompetingRootsReport`, and `SetMatchMismatchReport` constructors/accessors and `ResolutionStageRefusalDetail` classification, disposition admissibility, and `Display` formatting for [`super`].

use std::collections::BTreeSet;
use std::fmt::{self, Display, Formatter};

use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{
    MAX_COMPETING_ROOTS_REPORTED, MAX_GRANT_WAIT_BUDGET_MILLIS, MAX_HEDGE_DELAY_MILLIS,
    MIN_GRANT_WAIT_BUDGET_MILLIS, MIN_HEDGE_DELAY_MILLIS, ResolutionOperatingMode,
    ResolutionSourceStage,
};

use super::interface::{
    CompetingRootsReport, CompetingRootsReportParams, CompetingRootsReportReturn,
    MIN_COMPETING_ROOTS_REPORTED, ResolutionStageDisposition, ResolutionStageErrorValidationError,
    ResolutionStageRefusalDetail, ResolutionStageRefusalDetailKind, SetMatchMismatchReport,
    SetMatchMismatchReportParams, SetMatchMismatchReportReturn, SourceExhaustionReport,
    SourceExhaustionReportParams, SourceExhaustionReportReturn,
};

impl SourceExhaustionReport {
    /// Validates hedge delay, mode-appropriate grant-wait budget, last attempted stage, and pending/acquisition flags against [`crate::declaration`] bounds and `PR-03`/`SI-20` invariants.
    pub fn try_new(params: SourceExhaustionReportParams) -> SourceExhaustionReportReturn {
        if !(MIN_HEDGE_DELAY_MILLIS..=MAX_HEDGE_DELAY_MILLIS).contains(&params.hedge_delay_millis) {
            return Err(ResolutionStageErrorValidationError::HedgeDelayOutOfBounds {
                actual_millis: params.hedge_delay_millis,
                min_millis: MIN_HEDGE_DELAY_MILLIS,
                max_millis: MAX_HEDGE_DELAY_MILLIS,
            });
        }
        match params.operating_mode {
            ResolutionOperatingMode::DefaultHedged => {
                if let Some(wait_millis) = params.bounded_grant_wait_millis
                    && !(MIN_GRANT_WAIT_BUDGET_MILLIS..=MAX_GRANT_WAIT_BUDGET_MILLIS)
                        .contains(&wait_millis)
                {
                    return Err(
                        ResolutionStageErrorValidationError::GrantWaitBudgetOutOfBounds {
                            actual_millis: wait_millis,
                            min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS,
                            max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS,
                        },
                    );
                }
                if params.last_attempted_stage
                    != ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant
                    || params.bounded_grant_wait_millis.is_none()
                    || !params.request_left_pending
                    || !params.acquisition_running
                {
                    return Err(
                        ResolutionStageErrorValidationError::InvalidSourceExhaustionState {
                            operating_mode: params.operating_mode,
                        },
                    );
                }
            }
            ResolutionOperatingMode::CacheOnly => {
                if params.last_attempted_stage != ResolutionSourceStage::IngestSource
                    || params.bounded_grant_wait_millis.is_some()
                    || params.request_left_pending
                    || params.acquisition_running
                {
                    return Err(
                        ResolutionStageErrorValidationError::InvalidSourceExhaustionState {
                            operating_mode: params.operating_mode,
                        },
                    );
                }
            }
        }
        Ok(Self {
            operating_mode: params.operating_mode,
            last_attempted_stage: params.last_attempted_stage,
            hedge_delay_millis: params.hedge_delay_millis,
            bounded_grant_wait_millis: params.bounded_grant_wait_millis,
            request_left_pending: params.request_left_pending,
            acquisition_running: params.acquisition_running,
        })
    }

    /// Returns the operating mode under which sources were exhausted.
    #[must_use]
    pub const fn operating_mode(&self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns the last resolution source stage attempted prior to exhaustion.
    #[must_use]
    pub const fn last_attempted_stage(&self) -> ResolutionSourceStage {
        self.last_attempted_stage
    }

    /// Returns the configured per-source hedge delay in milliseconds.
    #[must_use]
    pub const fn hedge_delay_millis(&self) -> u64 {
        self.hedge_delay_millis
    }

    /// Returns the configured bounded grant-wait budget in milliseconds (`Some` in `DefaultHedged`, `None` in `CacheOnly`).
    #[must_use]
    pub const fn bounded_grant_wait_millis(&self) -> Option<u64> {
        self.bounded_grant_wait_millis
    }

    /// Returns whether the caller request was left pending (`PR-03`).
    #[must_use]
    pub const fn request_left_pending(&self) -> bool {
        self.request_left_pending
    }

    /// Returns whether background acquisition remains running (`PR-03`).
    #[must_use]
    pub const fn acquisition_running(&self) -> bool {
        self.acquisition_running
    }
}

impl CompetingRootsReport {
    /// Validates `2..=MAX_COMPETING_ROOTS_REPORTED` count bounds and pairwise distinctness across competing alias roots (`PR-09`).
    pub fn try_new(params: CompetingRootsReportParams) -> CompetingRootsReportReturn {
        let max_count = usize::from(MAX_COMPETING_ROOTS_REPORTED);
        let actual_count = params.competing_roots.len();
        if actual_count < MIN_COMPETING_ROOTS_REPORTED || actual_count > max_count {
            return Err(
                ResolutionStageErrorValidationError::CompetingRootsCountOutOfBounds {
                    actual_count,
                    min_count: MIN_COMPETING_ROOTS_REPORTED,
                    max_count,
                },
            );
        }
        let mut seen = BTreeSet::new();
        for &root in &params.competing_roots {
            if !seen.insert(root) {
                return Err(ResolutionStageErrorValidationError::DuplicateCompetingRoot);
            }
        }
        Ok(Self {
            competing_roots: params.competing_roots,
        })
    }

    /// Borrows the ordered slice of distinct competing `CtMerkle512Root` values in alias presentation order.
    #[must_use]
    pub fn competing_roots(&self) -> &[CtMerkle512Root] {
        &self.competing_roots
    }

    /// Returns the count of distinct competing alias roots (`2..=32`).
    #[must_use]
    pub const fn count(&self) -> usize {
        self.competing_roots.len()
    }
}

impl SetMatchMismatchReport {
    /// Validates that held and granted parameter set digests differ before constructing a `PR-11` `SET_MATCH` mismatch report.
    pub fn try_new(params: SetMatchMismatchReportParams) -> SetMatchMismatchReportReturn {
        if params.held_parameter_set == params.granted_parameter_set {
            return Err(ResolutionStageErrorValidationError::IdenticalParameterSetsNotAMismatch);
        }
        Ok(Self {
            asset_root: params.asset_root,
            held_deployment_id: params.held_deployment_id,
            held_parameter_set: params.held_parameter_set,
            granted_parameter_set: params.granted_parameter_set,
        })
    }

    /// Returns the universal plaintext `CtMerkle512Root` asset root.
    #[must_use]
    pub const fn asset_root(&self) -> CtMerkle512Root {
        self.asset_root
    }

    /// Borrows the held [`DeploymentId`].
    #[must_use]
    pub const fn held_deployment_id(&self) -> &DeploymentId {
        &self.held_deployment_id
    }

    /// Borrows the held deployment's [`ParameterSetDigest`].
    #[must_use]
    pub const fn held_parameter_set(&self) -> &ParameterSetDigest {
        &self.held_parameter_set
    }

    /// Borrows the granted [`ParameterSetDigest`].
    #[must_use]
    pub const fn granted_parameter_set(&self) -> &ParameterSetDigest {
        &self.granted_parameter_set
    }
}

impl ResolutionStageRefusalDetail {
    /// Projects this refusal detail onto its closed [`ResolutionStageRefusalDetailKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> ResolutionStageRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => {
                ResolutionStageRefusalDetailKind::UnselectedIdentifier
            }
            Self::ReplayedFailure { .. } => ResolutionStageRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict => ResolutionStageRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => ResolutionStageRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                ResolutionStageRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
            Self::CrossSlotRelationViolation { .. } => {
                ResolutionStageRefusalDetailKind::CrossSlotRelationViolation
            }
            Self::AllSourcesExhausted { .. } => {
                ResolutionStageRefusalDetailKind::AllSourcesExhausted
            }
            Self::SourceOrderViolation { .. } => {
                ResolutionStageRefusalDetailKind::SourceOrderViolation
            }
            Self::PlaintextCasIsolationViolation { .. } => {
                ResolutionStageRefusalDetailKind::PlaintextCasIsolationViolation
            }
            Self::PlaintextIntegrityMismatch { .. } => {
                ResolutionStageRefusalDetailKind::PlaintextIntegrityMismatch
            }
            Self::CiphertextAuthorizationRequired { .. } => {
                ResolutionStageRefusalDetailKind::CiphertextAuthorizationRequired
            }
            Self::UpstreamServeBlockedByBackgroundWork { .. } => {
                ResolutionStageRefusalDetailKind::UpstreamServeBlockedByBackgroundWork
            }
            Self::CompetingAliasRootsUnresolved { .. } => {
                ResolutionStageRefusalDetailKind::CompetingAliasRootsUnresolved
            }
            Self::GrantRequestAssetRefused { .. } => {
                ResolutionStageRefusalDetailKind::GrantRequestAssetRefused
            }
            Self::DeadDeploymentRootDetected { .. } => {
                ResolutionStageRefusalDetailKind::DeadDeploymentRootDetected
            }
            Self::PrefetchDeferredByConstraint { .. } => {
                ResolutionStageRefusalDetailKind::PrefetchDeferredByConstraint
            }
            Self::SetMatchDeploymentMismatch { .. } => {
                ResolutionStageRefusalDetailKind::SetMatchDeploymentMismatch
            }
            Self::IndependenceEvaluationIncomplete { .. } => {
                ResolutionStageRefusalDetailKind::IndependenceEvaluationIncomplete
            }
            Self::HealthProbeComponentUnready { .. } => {
                ResolutionStageRefusalDetailKind::HealthProbeComponentUnready
            }
            Self::CacheOnlyModeViolation { .. } => {
                ResolutionStageRefusalDetailKind::CacheOnlyModeViolation
            }
        }
    }

    /// Returns whether `disposition` is structurally compatible with this refusal detail (`PR-03`, `PR-06`..`PR-12`, `SI-20`, `XA-04`).
    #[must_use]
    pub const fn admits_disposition(&self, disposition: ResolutionStageDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch
            | Self::CrossSlotRelationViolation { .. }
            | Self::AllSourcesExhausted { .. }
            | Self::SourceOrderViolation { .. }
            | Self::PlaintextCasIsolationViolation { .. }
            | Self::PlaintextIntegrityMismatch { .. }
            | Self::CiphertextAuthorizationRequired { .. }
            | Self::UpstreamServeBlockedByBackgroundWork { .. }
            | Self::CompetingAliasRootsUnresolved { .. }
            | Self::GrantRequestAssetRefused { .. }
            | Self::DeadDeploymentRootDetected { .. }
            | Self::PrefetchDeferredByConstraint { .. }
            | Self::SetMatchDeploymentMismatch { .. }
            | Self::IndependenceEvaluationIncomplete { .. }
            | Self::HealthProbeComponentUnready { .. }
            | Self::CacheOnlyModeViolation { .. } => disposition.permits_single_use_recovery(),
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => match disposition
            {
                ResolutionStageDisposition::ValueRefusal
                | ResolutionStageDisposition::SettledPostEffectFailure => true,
                ResolutionStageDisposition::PreEffectFailure
                | ResolutionStageDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict => match disposition {
                ResolutionStageDisposition::ValueRefusal
                | ResolutionStageDisposition::PreEffectFailure
                | ResolutionStageDisposition::AmbiguousInFlightFailure => true,
                ResolutionStageDisposition::SettledPostEffectFailure => false,
            },
        }
    }

    pub(super) const fn forbids_single_use_inputs(&self) -> bool {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => true,
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::CrossSlotRelationViolation { .. }
            | Self::AllSourcesExhausted { .. }
            | Self::SourceOrderViolation { .. }
            | Self::PlaintextCasIsolationViolation { .. }
            | Self::PlaintextIntegrityMismatch { .. }
            | Self::CiphertextAuthorizationRequired { .. }
            | Self::UpstreamServeBlockedByBackgroundWork { .. }
            | Self::CompetingAliasRootsUnresolved { .. }
            | Self::GrantRequestAssetRefused { .. }
            | Self::DeadDeploymentRootDetected { .. }
            | Self::PrefetchDeferredByConstraint { .. }
            | Self::SetMatchDeploymentMismatch { .. }
            | Self::IndependenceEvaluationIncomplete { .. }
            | Self::HealthProbeComponentUnready { .. }
            | Self::CacheOnlyModeViolation { .. } => false,
        }
    }
}

impl Display for ResolutionStageRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(f, "receipt form refusal on slot {}", expected_slot.name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "unselected resolution-stage identifier {}",
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => {
                write!(
                    f,
                    "replayed settled-failure observation (record_version={}, settled_at_unix_millis={})",
                    outcome.record_version().name(),
                    outcome.settled_at_unix_millis()
                )
            }
            Self::LiveLeaseConflict => f.write_str("live idempotency lease conflict"),
            Self::KeyPayloadMismatch => f.write_str("idempotency key payload mismatch"),
            Self::AlreadyClaimedSingleUseOutput => {
                f.write_str("single-use output was already claimed")
            }
            Self::CrossSlotRelationViolation { relation } => {
                write!(f, "cross-slot invariant violated: {}", relation.name())
            }
            Self::AllSourcesExhausted { report } => {
                write!(
                    f,
                    "all resolution sources exhausted (operating_mode={}, last_attempted_stage={}, hedge_delay_millis={}, bounded_grant_wait_millis={:?}, request_left_pending={}, acquisition_running={})",
                    report.operating_mode().name(),
                    report.last_attempted_stage().name(),
                    report.hedge_delay_millis(),
                    report.bounded_grant_wait_millis(),
                    report.request_left_pending(),
                    report.acquisition_running()
                )
            }
            Self::SourceOrderViolation {
                operating_mode,
                offending_stage,
            } => {
                write!(
                    f,
                    "source precedence order violated in mode {} at stage {}",
                    operating_mode.name(),
                    offending_stage.name()
                )
            }
            Self::PlaintextCasIsolationViolation { asset_root } => {
                write!(
                    f,
                    "plaintext CAS isolation violated for asset_root scheme {}",
                    asset_root.scheme_id().name()
                )
            }
            Self::PlaintextIntegrityMismatch {
                asset_root,
                source_stage,
            } => {
                write!(
                    f,
                    "plaintext integrity mismatch at stage {} for asset_root scheme {}",
                    source_stage.name(),
                    asset_root.scheme_id().name()
                )
            }
            Self::CiphertextAuthorizationRequired {
                asset_root,
                source_stage,
            } => {
                write!(
                    f,
                    "authenticated ciphertext decryption authorization required at stage {} for asset_root scheme {}",
                    source_stage.name(),
                    asset_root.scheme_id().name()
                )
            }
            Self::UpstreamServeBlockedByBackgroundWork { asset_root } => {
                write!(
                    f,
                    "non-blocking upstream ingest serve blocked by background work for asset_root scheme {}",
                    asset_root.scheme_id().name()
                )
            }
            Self::CompetingAliasRootsUnresolved { report } => {
                write!(
                    f,
                    "competing outage alias roots unresolved without client integrity evidence (competing_roots_count={})",
                    report.count()
                )
            }
            Self::GrantRequestAssetRefused { asset_root, reason } => {
                write!(
                    f,
                    "grant request asset refused ({}) for asset_root scheme {}",
                    reason.name(),
                    asset_root.scheme_id().name()
                )
            }
            Self::DeadDeploymentRootDetected {
                asset_root,
                deployment_id,
            } => {
                write!(
                    f,
                    "dead deployment root detected (asset_root_scheme={}, deployment_form={})",
                    asset_root.scheme_id().name(),
                    deployment_id.form_descriptor().name()
                )
            }
            Self::PrefetchDeferredByConstraint {
                asset_root,
                constraint,
            } => {
                write!(
                    f,
                    "background SET_MATCH prefetch deferred by constraint {} for asset_root scheme {}",
                    constraint.name(),
                    asset_root.scheme_id().name()
                )
            }
            Self::SetMatchDeploymentMismatch { report } => {
                write!(
                    f,
                    "SET_MATCH deployment parameter set mismatch (asset_root_scheme={}, held_deployment_form={}, held_parameter_set_form={}, granted_parameter_set_form={})",
                    report.asset_root().scheme_id().name(),
                    report.held_deployment_id().form_descriptor().name(),
                    report.held_parameter_set().form_descriptor().name(),
                    report.granted_parameter_set().form_descriptor().name()
                )
            }
            Self::IndependenceEvaluationIncomplete {
                asset_root,
                pending_reason,
            } => {
                write!(
                    f,
                    "asset independence evaluation incomplete (pending_reason={}, asset_root_scheme={})",
                    pending_reason.name(),
                    asset_root.scheme_id().name()
                )
            }
            Self::HealthProbeComponentUnready { component, status } => {
                write!(
                    f,
                    "active health probe component {} unready ({})",
                    component.name(),
                    status.name()
                )
            }
            Self::CacheOnlyModeViolation {
                forbidden_operation,
            } => {
                write!(
                    f,
                    "SI-20 cache-only mode violation: operation {} requires default_hedged mode",
                    forbidden_operation.name()
                )
            }
        }
    }
}
