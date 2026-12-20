//! Closed disposition, narrowed disposition, cause-arm, and single-use descriptor projections, canonical `ALL` slices, `name` spellings, and [`SidecarStageCause`] methods and outer `PartialEq`/`Eq` for [`super`].

use crate::declaration::SidecarUnconsumedSingleUseItem;

use super::interface::{
    NonRecoverableSidecarRefusalKind, PostCustodySidecarDisposition, PreEffectSidecarDisposition,
    SidecarStageCause, SidecarStageCauseKind, SidecarStageDisposition,
    SidecarStageDispositionNarrowing, SidecarStageRefusalDetail, SidecarUnconsumedItemDescriptor,
};

impl SidecarStageDisposition {
    /// All closed [`SidecarStageDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` on pre-effect dispositions (`ValueRefusal`, `PreEffectFailure`) eligible to return unconsumed single-use inputs by move, and `false` on post-custody dispositions.
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes and narrows this disposition into [`SidecarStageDispositionNarrowing`] via one exhaustive `match`.
    #[must_use]
    pub const fn into_narrowing(self) -> SidecarStageDispositionNarrowing {
        match self {
            Self::ValueRefusal => SidecarStageDispositionNarrowing::PreEffect(
                PreEffectSidecarDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => SidecarStageDispositionNarrowing::PreEffect(
                PreEffectSidecarDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => SidecarStageDispositionNarrowing::PostCustody(
                PostCustodySidecarDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => SidecarStageDispositionNarrowing::PostCustody(
                PostCustodySidecarDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl PreEffectSidecarDisposition {
    /// All closed [`PreEffectSidecarDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the total canonical lowercase snake-case spelling for this pre-effect disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Widens this narrowed pre-effect disposition losslessly into [`SidecarStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> SidecarStageDisposition {
        match self {
            Self::ValueRefusal => SidecarStageDisposition::ValueRefusal,
            Self::PreEffectFailure => SidecarStageDisposition::PreEffectFailure,
        }
    }
}

impl PostCustodySidecarDisposition {
    /// All closed [`PostCustodySidecarDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Returns the total canonical lowercase snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect_failure",
            Self::AmbiguousInFlight => "ambiguous_in_flight_failure",
        }
    }

    /// Widens this narrowed post-custody disposition losslessly into [`SidecarStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> SidecarStageDisposition {
        match self {
            Self::SettledPostEffect => SidecarStageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => SidecarStageDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl SidecarStageCauseKind {
    /// All closed [`SidecarStageCauseKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Returns the total canonical lowercase snake-case spelling for this cause discriminator.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }
}

impl NonRecoverableSidecarRefusalKind {
    /// All closed [`NonRecoverableSidecarRefusalKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ReplayedFailure, Self::AlreadyClaimedSingleUseOutput];

    /// Returns the total canonical lowercase snake-case spelling for this non-recoverable refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReplayedFailure => "replayed_failure",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }
}

impl SidecarUnconsumedItemDescriptor {
    /// Projects the secret-free closed form descriptor of a borrowed [`SidecarUnconsumedSingleUseItem`] without reading or comparing secret bytes.
    #[must_use]
    pub const fn from_item(item: &SidecarUnconsumedSingleUseItem) -> Self {
        match item {
            SidecarUnconsumedSingleUseItem::EncapsulatedKey(encap) => {
                Self::EncapsulatedKey(encap.form_descriptor())
            }
            SidecarUnconsumedSingleUseItem::PieceGroupKey(key) => {
                Self::PieceGroupKey(key.form_descriptor())
            }
            SidecarUnconsumedSingleUseItem::DeploymentIdentity(deploy) => {
                Self::DeploymentIdentity(deploy.form_descriptor())
            }
            SidecarUnconsumedSingleUseItem::CapsuleCoins(coins) => {
                Self::CapsuleCoins(coins.form_descriptor())
            }
        }
    }
}

impl SidecarStageCause {
    /// Returns the closed [`SidecarStageCauseKind`] classifying this cause arm.
    #[must_use]
    pub const fn kind(&self) -> SidecarStageCauseKind {
        match self {
            Self::MemberSource(_) => SidecarStageCauseKind::MemberSource,
            Self::RefusalDetail(_) => SidecarStageCauseKind::RefusalDetail,
        }
    }

    /// Borrows `Some(&SidecarStageRefusalDetail)` when this cause is [`Self::RefusalDetail`], or `None` on [`Self::MemberSource`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&SidecarStageRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the opaque thread-safe concrete member error trait object when this cause is [`Self::MemberSource`], or `None` on [`Self::RefusalDetail`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match self {
            Self::MemberSource(source) => Some(&**source),
            Self::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for SidecarStageCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for SidecarStageCause {}
