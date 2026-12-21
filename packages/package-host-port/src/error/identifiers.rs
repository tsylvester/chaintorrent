//! Implementations for [`PackageHostDisposition`], [`PreEffectPackageHostDisposition`], [`PostCustodyPackageHostDisposition`], [`PackageHostSlot`], [`PackageHostAuthorityViolation`], and [`PackumentSynthesisFailureReason`].

use crate::declaration::{PackageHostInputSlot, PackageHostOutputSlot};

use super::interface::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostDispositionNarrowing,
    PackageHostSlot, PackumentSynthesisFailureReason, PostCustodyPackageHostDisposition,
    PreEffectPackageHostDisposition,
};

impl PackageHostDisposition {
    /// Complete ordered array of all four dispositions in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Returns `true` when this disposition admits returning unconsumed `SingleUseWrapper` inputs by move.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes this disposition and partitions it into [`PackageHostDispositionNarrowing`] via one exhaustive `match`.
    #[must_use]
    pub const fn into_narrowing(self) -> PackageHostDispositionNarrowing {
        match self {
            Self::ValueRefusal => PackageHostDispositionNarrowing::PreEffect(
                PreEffectPackageHostDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => PackageHostDispositionNarrowing::PreEffect(
                PreEffectPackageHostDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => PackageHostDispositionNarrowing::PostCustody(
                PostCustodyPackageHostDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => PackageHostDispositionNarrowing::PostCustody(
                PostCustodyPackageHostDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl PreEffectPackageHostDisposition {
    /// Complete ordered array of pre-effect dispositions in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the canonical lowercase snake-case spelling matching widened [`PackageHostDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) matching widened [`PackageHostDisposition::wire_code`].
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
        }
    }

    /// Widens this pre-effect disposition losslessly into [`PackageHostDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> PackageHostDisposition {
        match self {
            Self::ValueRefusal => PackageHostDisposition::ValueRefusal,
            Self::PreEffectFailure => PackageHostDisposition::PreEffectFailure,
        }
    }
}

impl PostCustodyPackageHostDisposition {
    /// Complete ordered array of post-custody dispositions in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Returns the canonical lowercase snake-case spelling matching widened [`PackageHostDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect_failure",
            Self::AmbiguousInFlight => "ambiguous_in_flight_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`3_u8` or `4_u8`) matching widened [`PackageHostDisposition::wire_code`].
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettledPostEffect => 3_u8,
            Self::AmbiguousInFlight => 4_u8,
        }
    }

    /// Widens this post-custody disposition losslessly into [`PackageHostDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> PackageHostDisposition {
        match self {
            Self::SettledPostEffect => PackageHostDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => PackageHostDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl PackageHostSlot {
    /// Complete ordered array of all six boundary slots (`Input` ahead of `Output`) in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::Input(PackageHostInputSlot::LoopbackInboundRequest),
        Self::Input(PackageHostInputSlot::AliasLookupQuery),
        Self::Input(PackageHostInputSlot::PackumentSynthesisInput),
        Self::Output(PackageHostOutputSlot::LoopbackOutboundResponse),
        Self::Output(PackageHostOutputSlot::AliasResolutionRecord),
        Self::Output(PackageHostOutputSlot::AssembledPortablePackument),
    ];

    /// Returns the distinct canonical prefixed snake-case spelling for this boundary slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Input(slot) => match slot {
                PackageHostInputSlot::LoopbackInboundRequest => "input.loopback_inbound_request",
                PackageHostInputSlot::AliasLookupQuery => "input.alias_lookup_query",
                PackageHostInputSlot::PackumentSynthesisInput => "input.packument_synthesis_input",
            },
            Self::Output(slot) => match slot {
                PackageHostOutputSlot::LoopbackOutboundResponse => {
                    "output.loopback_outbound_response"
                }
                PackageHostOutputSlot::AliasResolutionRecord => "output.alias_resolution_record",
                PackageHostOutputSlot::AssembledPortablePackument => {
                    "output.assembled_portable_packument"
                }
            },
        }
    }
}

impl PackageHostAuthorityViolation {
    /// Returns the canonical snake-case kind spelling for this `XA-02` least-authority violation.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::WriteVerbOnReadOnlyEndpoint => "write_verb_on_read_only_endpoint",
            Self::SingleUseInputOnReadOnlySlot { .. } => "single_use_input_on_read_only_slot",
            Self::SecretMaterialExposure { .. } => "secret_material_exposure",
            Self::NonExecutionIdempotencyScope { .. } => "non_execution_idempotency_scope",
        }
    }
}

impl PackumentSynthesisFailureReason {
    /// Returns the canonical snake-case kind spelling for this `PR-09` packument-synthesis refusal reason.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::NoDecryptableVersions => "no_decryptable_versions",
            Self::DanglingDistTag { .. } => "dangling_dist_tag",
            Self::NonCanonicalTarballHost { .. } => "non_canonical_tarball_host",
        }
    }
}
