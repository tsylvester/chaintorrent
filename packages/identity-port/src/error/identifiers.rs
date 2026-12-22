//! Closed disposition, narrowed disposition subset, and safe recovery-action implementations for [`super`].

use super::interface::{
    IdentityDisposition, IdentityDispositionNarrowing, IdentityNonRecoverableDisposition,
    IdentityRecoverableDisposition, IdentityRecoveryAction, IdentityReplayedFailureDisposition,
};

impl IdentityDisposition {
    /// Complete ordered array of all four concrete-independent dispositions in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` for pre-effect and value refusals that admit by-move recovery of unconsumed single-use inputs.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Exhaustively partitions this disposition into recoverable vs settled/ambiguous subsets with zero runtime checks.
    #[must_use]
    pub const fn into_narrowing(self) -> IdentityDispositionNarrowing {
        match self {
            Self::ValueRefusal => IdentityDispositionNarrowing::Recoverable(
                IdentityRecoverableDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => IdentityDispositionNarrowing::Recoverable(
                IdentityRecoverableDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => IdentityDispositionNarrowing::SettledOrAmbiguous(
                IdentityNonRecoverableDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => IdentityDispositionNarrowing::SettledOrAmbiguous(
                IdentityNonRecoverableDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl IdentityRecoverableDisposition {
    /// Complete ordered array of recoverable dispositions in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Widens this recoverable disposition totally onto [`IdentityDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IdentityDisposition {
        match self {
            Self::ValueRefusal => IdentityDisposition::ValueRefusal,
            Self::PreEffectFailure => IdentityDisposition::PreEffectFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling delegating to [`IdentityDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl IdentityNonRecoverableDisposition {
    /// Complete ordered array of non-recoverable dispositions in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Widens this non-recoverable disposition totally onto [`IdentityDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IdentityDisposition {
        match self {
            Self::SettledPostEffect => IdentityDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => IdentityDisposition::AmbiguousInFlightFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling delegating to [`IdentityDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl IdentityReplayedFailureDisposition {
    /// Complete ordered array of settled replayed-failure dispositions in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffectFailure];

    /// Widens this replayed-failure disposition totally onto [`IdentityDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IdentityDisposition {
        match self {
            Self::ValueRefusal => IdentityDisposition::ValueRefusal,
            Self::SettledPostEffectFailure => IdentityDisposition::SettledPostEffectFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling delegating to [`IdentityDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl IdentityRecoveryAction {
    /// Complete ordered array of all eight closed safe recovery actions in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::SelectAdmittedIdentityMember,
        Self::ProvideAcceptedSlotForm,
        Self::SeparateCapabilityLayerKeys,
        Self::SupplyValidDidAnchorCommitments,
        Self::ProveExplicitPublisherAuthority,
        Self::RecordZeroMaintainerEscrow,
        Self::RetryWithFreshIdempotencyKey,
        Self::InspectMemberDiagnostic,
    ];

    /// Total canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SelectAdmittedIdentityMember => "select_admitted_identity_member",
            Self::ProvideAcceptedSlotForm => "provide_accepted_slot_form",
            Self::SeparateCapabilityLayerKeys => "separate_capability_layer_keys",
            Self::SupplyValidDidAnchorCommitments => "supply_valid_did_anchor_commitments",
            Self::ProveExplicitPublisherAuthority => "prove_explicit_publisher_authority",
            Self::RecordZeroMaintainerEscrow => "record_zero_maintainer_escrow",
            Self::RetryWithFreshIdempotencyKey => "retry_with_fresh_idempotency_key",
            Self::InspectMemberDiagnostic => "inspect_member_diagnostic",
        }
    }

    /// Secret-free `XA-04` remediation guidance for the failed capability with zero insecure fallback suggestions.
    #[must_use]
    pub const fn guidance(self) -> &'static str {
        match self {
            Self::SelectAdmittedIdentityMember => {
                "Select an admitted identity-port member identifier configured in the composition plan."
            }
            Self::ProvideAcceptedSlotForm => {
                "Provide boundary product inputs matching the slot form descriptors declared and admitted for this operation."
            }
            Self::SeparateCapabilityLayerKeys => {
                "Provision distinct custody-protected keys across IW-01 capability layers and keep recipient envelope keys separate from signing and anchor keys."
            }
            Self::SupplyValidDidAnchorCommitments => {
                "Supply a conformant W3C CID v1.0 RFC 9964 AKP (priv omitted) or Multikey DID document with ChainTorrentModuleLweEnvelopeKey2026 recipient key and algebra-matching PoP commitment."
            }
            Self::ProveExplicitPublisherAuthority => {
                "Present a verified PC-01 explicit publisher authority binding matching the target chain forms, principal width, and Day-1 ML-DSA-87 anchor."
            }
            Self::RecordZeroMaintainerEscrow => {
                "Record a PC-02 zero-maintainer escrow commitment with valid provenance, or append a distinct dead-root replacement entry under a fresh asset root."
            }
            Self::RetryWithFreshIdempotencyKey => {
                "Inspect the settled observation or active lease state and retry with a fresh stage idempotency key once inputs are corrected."
            }
            Self::InspectMemberDiagnostic => {
                "Recover the concrete identity member error via opaque-source inspection and resolve the reported member precondition."
            }
        }
    }
}
