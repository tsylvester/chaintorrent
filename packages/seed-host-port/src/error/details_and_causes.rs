//! Validated [`super::SeedHostCustodyChallengeFailureDetail`], [`super::SeedHostHoldingConflictDetail`], [`super::SeedHostRefusalDetail`], and [`super::SeedHostErrorCause`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCustodyChallengeForm, MerkleRoot,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::declaration::{SeedHostCustodyState, SeedHostHoldingKind, SeedHostObjectRole};

use super::interface::{
    SeedHostBoundaryError, SeedHostCustodyChallengeFailureDetail,
    SeedHostCustodyChallengeFailureDetailConstructorParams,
    SeedHostCustodyChallengeFailureDetailParams, SeedHostCustodyChallengeFailureDetailTryNewReturn,
    SeedHostCustodyChallengeFailureKind, SeedHostDisposition, SeedHostErrorCause,
    SeedHostErrorCauseKind, SeedHostHoldingConflictDetail,
    SeedHostHoldingConflictDetailConstructorParams, SeedHostHoldingConflictDetailParams,
    SeedHostHoldingConflictDetailTryNewReturn, SeedHostHoldingConflictKind,
    SeedHostHoldingRoleMetadata, SeedHostRefusalDetail, SeedHostSlotBoundary,
    SeedHostValidationError,
};

impl SeedHostCustodyChallengeFailureDetail {
    /// Constructs a [`SeedHostCustodyChallengeFailureDetail`] infallibly from typed state (`SW-04`).
    #[must_use]
    pub const fn new(params: SeedHostCustodyChallengeFailureDetailParams) -> Self {
        let scheme_id = params.target_root.scheme_id();
        let challenge_form = match params.challenge_shape {
            Some(shape) => Some(shape.into_challenge_form(scheme_id)),
            None => None,
        };
        Self {
            object_role: params.object_role,
            target_root: params.target_root,
            challenge_form,
            challenged_leaf_index: params.challenged_leaf_index,
            observed_custody_state: params.failure_state.observed_custody_state(),
            failure_kind: params.failure_state.failure_kind(),
        }
    }

    /// Validates `challenge_form` commitment-scheme parity and refuses archive-visible custody states on `UnverifiedCustodyState` (`SW-04`).
    pub fn try_new(
        params: SeedHostCustodyChallengeFailureDetailConstructorParams,
    ) -> SeedHostCustodyChallengeFailureDetailTryNewReturn {
        if let Some(form) = params.challenge_form
            && form.scheme_id() != params.target_root.scheme_id()
        {
            return Err(SeedHostValidationError::ChallengeDetailSchemeMismatch {
                root_scheme_id: params.target_root.scheme_id(),
                challenge_form_scheme_id: form.scheme_id(),
            });
        }
        if params.failure_kind == SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState
            && let Some(custody_state) = params.observed_custody_state
            && custody_state.is_visible_in_archive()
        {
            return Err(
                SeedHostValidationError::UnverifiedChallengeCarriesVerifiedCustodyState {
                    custody_state,
                },
            );
        }
        Ok(Self {
            object_role: params.object_role,
            target_root: params.target_root,
            challenge_form: params.challenge_form,
            challenged_leaf_index: params.challenged_leaf_index,
            observed_custody_state: params.observed_custody_state,
            failure_kind: params.failure_kind,
        })
    }

    /// Returns the challenged object role (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn object_role(&self) -> SeedHostObjectRole {
        self.object_role
    }

    /// Borrows the canonical `64`-byte target Merkle root under challenge.
    #[must_use]
    pub const fn target_root(&self) -> &MerkleRoot {
        &self.target_root
    }

    /// Projects the [`CommitmentSchemeId`] governing `target_root`.
    #[must_use]
    pub const fn scheme_id(&self) -> CommitmentSchemeId {
        self.target_root.scheme_id()
    }

    /// Returns any closed custody-challenge product form descriptor associated with this refusal.
    #[must_use]
    pub const fn challenge_form(&self) -> Option<MerkleCustodyChallengeForm> {
        self.challenge_form
    }

    /// Returns any zero-based challenged leaf index associated with this refusal.
    #[must_use]
    pub const fn challenged_leaf_index(&self) -> Option<u64> {
        self.challenged_leaf_index
    }

    /// Returns any observed custody lifecycle state recorded at challenge refusal.
    #[must_use]
    pub const fn observed_custody_state(&self) -> Option<SeedHostCustodyState> {
        self.observed_custody_state
    }

    /// Returns the closed custody-challenge failure classification (`SW-04`).
    #[must_use]
    pub const fn failure_kind(&self) -> SeedHostCustodyChallengeFailureKind {
        self.failure_kind
    }
}

impl SeedHostHoldingConflictDetail {
    /// Constructs a [`SeedHostHoldingConflictDetail`] infallibly from typed state (`SW-03`).
    #[must_use]
    pub fn new(params: SeedHostHoldingConflictDetailParams) -> Self {
        let scheme_id = params.target_root.scheme_id();
        let (object_role, parameter_set_digest, expected_geometry_form) = match params.role_metadata
        {
            SeedHostHoldingRoleMetadata::Ciphertext {
                expected_geometry_form,
            } => (SeedHostObjectRole::Ciphertext, None, expected_geometry_form),
            SeedHostHoldingRoleMetadata::Sidecar {
                parameter_set_digest,
            } => (SeedHostObjectRole::Sidecar, parameter_set_digest, None),
        };
        let expected_locator_form = params
            .expected_locator_shape
            .map(|shape| shape.into_locator_form(scheme_id));
        Self {
            object_role,
            target_root: params.target_root,
            deployment_id: params.deployment_id,
            parameter_set_digest,
            expected_geometry_form,
            expected_locator_form,
            current_holding_kind: params.conflict_state.current_holding_kind(),
            current_custody_state: params.conflict_state.current_custody_state(),
            conflict_kind: params.conflict_state.conflict_kind(),
        }
    }

    /// Validates absent-holding state emptiness, obligated-retention presence, role-specific metadata exclusivity, and locator scheme parity (`SW-03`).
    pub fn try_new(
        params: SeedHostHoldingConflictDetailConstructorParams,
    ) -> SeedHostHoldingConflictDetailTryNewReturn {
        match params.conflict_kind {
            SeedHostHoldingConflictKind::HoldingNotFound => {
                if params.current_holding_kind.is_some() || params.current_custody_state.is_some() {
                    return Err(SeedHostValidationError::AbsentHoldingCarriesCurrentState);
                }
            }
            SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable
            | SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden => {
                if params.current_holding_kind != Some(SeedHostHoldingKind::Obligated) {
                    return Err(
                        SeedHostValidationError::ObligatedConflictRequiresObligatedHoldingKind {
                            actual_holding_kind: params.current_holding_kind,
                        },
                    );
                }
            }
            SeedHostHoldingConflictKind::InvalidCustodyStateTransition
            | SeedHostHoldingConflictKind::ImmutableMetadataMismatch => {}
        }

        match params.object_role {
            SeedHostObjectRole::Ciphertext => {
                if params.parameter_set_digest.is_some() {
                    return Err(
                        SeedHostValidationError::ConflictMetadataIncompatibleWithObjectRole {
                            object_role: params.object_role,
                        },
                    );
                }
            }
            SeedHostObjectRole::Sidecar => {
                if params.expected_geometry_form.is_some() {
                    return Err(
                        SeedHostValidationError::ConflictMetadataIncompatibleWithObjectRole {
                            object_role: params.object_role,
                        },
                    );
                }
            }
        }

        if let Some(locator_form) = params.expected_locator_form
            && locator_form.scheme_id() != params.target_root.scheme_id()
        {
            return Err(SeedHostValidationError::ConflictLocatorSchemeMismatch {
                root_scheme_id: params.target_root.scheme_id(),
                locator_scheme_id: locator_form.scheme_id(),
            });
        }

        Ok(Self {
            object_role: params.object_role,
            target_root: params.target_root,
            deployment_id: params.deployment_id,
            parameter_set_digest: params.parameter_set_digest,
            expected_geometry_form: params.expected_geometry_form,
            expected_locator_form: params.expected_locator_form,
            current_holding_kind: params.current_holding_kind,
            current_custody_state: params.current_custody_state,
            conflict_kind: params.conflict_kind,
        })
    }

    /// Returns the target object role (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn object_role(&self) -> SeedHostObjectRole {
        self.object_role
    }

    /// Borrows the canonical `64`-byte target Merkle root commitment.
    #[must_use]
    pub const fn target_root(&self) -> &MerkleRoot {
        &self.target_root
    }

    /// Projects the [`CommitmentSchemeId`] governing `target_root`.
    #[must_use]
    pub const fn scheme_id(&self) -> CommitmentSchemeId {
        self.target_root.scheme_id()
    }

    /// Borrows any bound `DeploymentId`.
    #[must_use]
    pub const fn deployment_id(&self) -> Option<&DeploymentId> {
        self.deployment_id.as_ref()
    }

    /// Borrows any bound `ParameterSetDigest` (`Sidecar` holdings only).
    #[must_use]
    pub const fn parameter_set_digest(&self) -> Option<&ParameterSetDigest> {
        self.parameter_set_digest.as_ref()
    }

    /// Returns any expected `PieceGeometryForm` (`Ciphertext` holdings only).
    #[must_use]
    pub const fn expected_geometry_form(&self) -> Option<PieceGeometryForm> {
        self.expected_geometry_form
    }

    /// Returns any expected `SwarmLocatorForm`.
    #[must_use]
    pub const fn expected_locator_form(&self) -> Option<SwarmLocatorForm> {
        self.expected_locator_form
    }

    /// Returns any current holding retention class.
    #[must_use]
    pub const fn current_holding_kind(&self) -> Option<SeedHostHoldingKind> {
        self.current_holding_kind
    }

    /// Returns any current holding custody lifecycle state.
    #[must_use]
    pub const fn current_custody_state(&self) -> Option<SeedHostCustodyState> {
        self.current_custody_state
    }

    /// Returns the closed holding-lifecycle conflict classification (`SW-03`).
    #[must_use]
    pub const fn conflict_kind(&self) -> SeedHostHoldingConflictKind {
        self.conflict_kind
    }
}

impl SeedHostRefusalDetail {
    /// Classifies whether this closed refusal detail admits `disposition`.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: SeedHostDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Input(_),
            }
            | Self::AuthorityScopeDenied { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::AlreadyClaimedSingleUseOutput { .. }
            | Self::CapacityQuotaExceeded { .. } => match disposition {
                SeedHostDisposition::ValueRefusal => true,
                SeedHostDisposition::PreEffectFailure
                | SeedHostDisposition::SettledPostEffectFailure
                | SeedHostDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict { .. } | Self::ResumeCustodyNotFound { .. } => {
                match disposition {
                    SeedHostDisposition::ValueRefusal | SeedHostDisposition::PreEffectFailure => {
                        true
                    }
                    SeedHostDisposition::SettledPostEffectFailure
                    | SeedHostDisposition::AmbiguousInFlightFailure => false,
                }
            }
            Self::ReplayedFailure { .. } => match disposition {
                SeedHostDisposition::ValueRefusal
                | SeedHostDisposition::SettledPostEffectFailure => true,
                SeedHostDisposition::PreEffectFailure
                | SeedHostDisposition::AmbiguousInFlightFailure => false,
            },
            Self::SupersededLeaseToken { .. } => match disposition {
                SeedHostDisposition::ValueRefusal => false,
                SeedHostDisposition::PreEffectFailure
                | SeedHostDisposition::SettledPostEffectFailure
                | SeedHostDisposition::AmbiguousInFlightFailure => true,
            },
            Self::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Output(_),
            }
            | Self::BoundaryValidation { .. }
            | Self::HoldingStateConflict(_)
            | Self::CustodyChallengeFailed(_) => match disposition {
                SeedHostDisposition::ValueRefusal
                | SeedHostDisposition::PreEffectFailure
                | SeedHostDisposition::SettledPostEffectFailure
                | SeedHostDisposition::AmbiguousInFlightFailure => true,
            },
        }
    }

    /// Returns `false` on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` and `true` on all remaining variants.
    #[must_use]
    pub const fn admits_single_use_recovery(&self) -> bool {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput { .. } => false,
            Self::ReceiptFormRefusal { .. }
            | Self::BoundaryValidation { .. }
            | Self::AuthorityScopeDenied { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::SupersededLeaseToken { .. }
            | Self::ResumeCustodyNotFound { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::CapacityQuotaExceeded { .. }
            | Self::HoldingStateConflict(_)
            | Self::CustodyChallengeFailed(_) => true,
        }
    }

    /// Borrows `Some(&SeedHostBoundaryError)` solely on `BoundaryValidation`, returning `None` on all remaining variants.
    #[must_use]
    pub const fn boundary_error(&self) -> Option<&SeedHostBoundaryError> {
        match self {
            Self::BoundaryValidation { source, .. } => Some(source),
            Self::ReceiptFormRefusal { .. }
            | Self::AuthorityScopeDenied { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::SupersededLeaseToken { .. }
            | Self::ResumeCustodyNotFound { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::AlreadyClaimedSingleUseOutput { .. }
            | Self::CapacityQuotaExceeded { .. }
            | Self::HoldingStateConflict(_)
            | Self::CustodyChallengeFailed(_) => None,
        }
    }
}

impl Display for SeedHostRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { slot } => {
                write!(f, "receipt form refused on slot {slot}")
            }
            Self::BoundaryValidation {
                slot: Some(slot),
                source,
            } => write!(f, "boundary validation failed on slot {slot}: {source}"),
            Self::BoundaryValidation { slot: None, source } => {
                write!(f, "boundary validation failed: {source}")
            }
            Self::AuthorityScopeDenied {
                operation,
                object_role,
                holding_kind,
                scheme_id,
            } => write!(
                f,
                "authority scope denied operation={} role={} holding_kind={} scheme={}",
                operation.name(),
                object_role.map_or("any", SeedHostObjectRole::name),
                holding_kind.map_or("none", SeedHostHoldingKind::name),
                scheme_id.name()
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "unselected seed-host member identifier {}",
                    identifier.name()
                )
            }
            Self::ReplayedFailure { stage_key, outcome } => write!(
                f,
                "replayed settled failure under scope={} issued_at={}ms version={} kind={} token={} settled_at={}ms",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis(),
                outcome.record_version().name(),
                outcome.outcome_kind().name(),
                outcome.fencing_token(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict {
                stage_key,
                active_fencing_token,
            } => write!(
                f,
                "live in-flight lease conflict under scope={} issued_at={}ms active_token={active_fencing_token}",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::SupersededLeaseToken {
                stage_key,
                presented_token,
                current_grant,
            } => write!(
                f,
                "superseded lease fencing token under scope={} issued_at={}ms presented={presented_token} current={current_grant}",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::ResumeCustodyNotFound { stage_key } => write!(
                f,
                "resume custody record not found under scope={} issued_at={}ms",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::KeyPayloadMismatch { stage_key, .. } => write!(
                f,
                "idempotency key payload fingerprint mismatch under scope={} issued_at={}ms",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::AlreadyClaimedSingleUseOutput {
                stage_key,
                ticket_form,
            } => write!(
                f,
                "single-use output ({ticket_form}) already claimed under scope={} issued_at={}ms",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::CapacityQuotaExceeded {
                quota,
                obligated_bytes,
                voluntary_bytes,
                requested_additional_bytes,
            } => match quota.max_bytes() {
                Some(max_bytes) => write!(
                    f,
                    "seed-host capacity quota ({}:{max_bytes}B) exceeded: obligated={obligated_bytes}B voluntary={voluntary_bytes}B requested={requested_additional_bytes}B",
                    quota.mode().name()
                ),
                None => write!(
                    f,
                    "seed-host capacity quota ({}) exceeded: obligated={obligated_bytes}B voluntary={voluntary_bytes}B requested={requested_additional_bytes}B",
                    quota.mode().name()
                ),
            },
            Self::HoldingStateConflict(detail) => write!(
                f,
                "holding state conflict ({}) on role={} scheme={}",
                detail.conflict_kind().name(),
                detail.object_role().name(),
                detail.scheme_id().name()
            ),
            Self::CustodyChallengeFailed(detail) => write!(
                f,
                "custody challenge failed ({}) on role={} scheme={}",
                detail.failure_kind().name(),
                detail.object_role().name(),
                detail.scheme_id().name()
            ),
        }
    }
}

impl SeedHostErrorCause {
    /// Boxes a concrete or adapter member error `E` under unique thread-safe ownership without `Arc` or `Rc`.
    #[must_use]
    pub fn from_member_source<E: Error + Send + Sync + 'static>(member_error: E) -> Self {
        Self::MemberSource(Box::new(member_error))
    }

    /// Boxes a [`SeedHostRefusalDetail`] under unique thread-safe ownership without `Arc` or `Rc`.
    #[must_use]
    pub fn from_refusal_detail(detail: SeedHostRefusalDetail) -> Self {
        Self::RefusalDetail(Box::new(detail))
    }

    /// Projects [`SeedHostErrorCauseKind::MemberSource`] or [`SeedHostErrorCauseKind::RefusalDetail`].
    #[must_use]
    pub const fn kind(&self) -> SeedHostErrorCauseKind {
        match self {
            Self::MemberSource(_) => SeedHostErrorCauseKind::MemberSource,
            Self::RefusalDetail(_) => SeedHostErrorCauseKind::RefusalDetail,
        }
    }

    /// Borrows the opaque thread-safe member error when `self` is `MemberSource`, or returns `None` on `RefusalDetail`.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match self {
            Self::MemberSource(source) => Some(&**source),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Downcasts an opaque `MemberSource` by reference to `&E` when `E` matches the stored member error type.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::MemberSource(source) => source.downcast_ref::<E>(),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Borrows `Some(&SeedHostRefusalDetail)` when `self` is `RefusalDetail`, or returns `None` on `MemberSource`.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&SeedHostRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(&**detail),
        }
    }

    /// Returns `true` across all dispositions on `MemberSource`, or delegates to [`SeedHostRefusalDetail::admits_disposition`].
    #[must_use]
    pub fn admits_disposition(&self, disposition: SeedHostDisposition) -> bool {
        match self {
            Self::MemberSource(_) => true,
            Self::RefusalDetail(detail) => detail.admits_disposition(disposition),
        }
    }
}

impl From<SeedHostRefusalDetail> for SeedHostErrorCause {
    fn from(detail: SeedHostRefusalDetail) -> Self {
        Self::from_refusal_detail(detail)
    }
}

impl Display for SeedHostErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => Display::fmt(source, f),
            Self::RefusalDetail(detail) => Display::fmt(&**detail, f),
        }
    }
}
