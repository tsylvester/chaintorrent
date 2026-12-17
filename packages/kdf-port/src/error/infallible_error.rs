//! Narrowed disposition and protocol-refusal subset projections and infallible [`super::KdfError`] constructors.

use super::interface::{
    KdfDisposition, KdfError, KdfErrorCause, KdfPostCustodyDisposition,
    KdfPostCustodyMemberErrorParams, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams,
    KdfReceiptFormRefusalErrorParams, KdfRefusalDetail, KdfRefusalKind,
    KdfReplayedFailureErrorParams, KdfUnconsumedInputs, KdfUnselectedIdentifierErrorParams,
};

impl KdfPreEffectDisposition {
    /// Complete ordered array of both closed [`KdfPreEffectDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for this pre-effect disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Widens this narrowed pre-effect disposition onto [`KdfDisposition`].
    #[must_use]
    pub const fn to_disposition(self) -> KdfDisposition {
        match self {
            Self::ValueRefusal => KdfDisposition::ValueRefusal,
            Self::PreEffectFailure => KdfDisposition::PreEffectFailure,
        }
    }
}

impl KdfPostCustodyDisposition {
    /// Complete ordered array of both closed [`KdfPostCustodyDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Total canonical lowercase snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect_failure",
            Self::AmbiguousInFlight => "ambiguous_in_flight_failure",
        }
    }

    /// Widens this narrowed post-custody disposition onto [`KdfDisposition`].
    #[must_use]
    pub const fn to_disposition(self) -> KdfDisposition {
        match self {
            Self::SettledPostEffect => KdfDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => KdfDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl KdfPreEffectProtocolRefusalKind {
    /// Complete ordered array of all three closed [`KdfPreEffectProtocolRefusalKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case spelling for this pre-effect protocol refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Widens this narrowed protocol refusal kind onto [`KdfRefusalKind`].
    #[must_use]
    pub const fn to_refusal_kind(self) -> KdfRefusalKind {
        match self {
            Self::LiveLeaseConflict => KdfRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => KdfRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => KdfRefusalKind::AlreadyClaimedSingleUseOutput,
        }
    }

    /// Maps this narrowed protocol refusal kind onto its unit [`KdfRefusalDetail`] arm.
    #[must_use]
    pub const fn to_refusal_detail(self) -> KdfRefusalDetail {
        match self {
            Self::LiveLeaseConflict => KdfRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => KdfRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
        }
    }
}

impl KdfError {
    /// Constructs a memberless pre-effect [`KdfRefusalDetail::UnselectedIdentifier`] [`KdfError`] infallibly from typed state (`CR-05@v2`, `CR-07@v2`).
    #[must_use]
    pub fn unselected_identifier(params: KdfUnselectedIdentifierErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            member: None,
            domain_profile: params.domain_profile,
            stage_key: params.stage_key.map(Box::new),
            cause: Box::new(KdfErrorCause::FamilyRefusal(
                KdfRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
            )),
            unconsumed_inputs: Box::new(params.unconsumed_inputs),
        }
    }

    /// Constructs a pre-effect [`KdfRefusalDetail::ReceiptFormRefusal`] [`KdfError`] infallibly from typed state (`CR-05@v2`, `CR-07@v2`).
    #[must_use]
    pub fn receipt_form_refusal(params: KdfReceiptFormRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            member: params.member,
            domain_profile: params.domain_profile,
            stage_key: params.stage_key.map(Box::new),
            cause: Box::new(KdfErrorCause::FamilyRefusal(
                KdfRefusalDetail::ReceiptFormRefusal {
                    expected_slot: params.expected_slot,
                    mismatch: params.mismatch,
                },
            )),
            unconsumed_inputs: Box::new(params.unconsumed_inputs),
        }
    }

    /// Constructs a pre-effect protocol-refusal [`KdfError`] (`LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`) infallibly from typed state (`CR-05@v2`, `CR-07@v2`).
    #[must_use]
    pub fn pre_effect_protocol_refusal(params: KdfPreEffectProtocolRefusalParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            member: params.member,
            domain_profile: params.domain_profile,
            stage_key: params.stage_key.map(Box::new),
            cause: Box::new(KdfErrorCause::FamilyRefusal(
                params.refusal_kind.to_refusal_detail(),
            )),
            unconsumed_inputs: Box::new(params.unconsumed_inputs),
        }
    }

    /// Constructs a [`KdfRefusalDetail::ReplayedFailure`] [`KdfError`] over a narrowed [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`] with empty unconsumed inputs (`CR-05@v2`, `CR-07@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-INFALLIBLE-REPLAYED-FAILURE, BRANCH-KDF-ERROR-INFALLIBLE-MEMBER-SOURCE, BRANCH-REFUSAL-DETAIL-KIND-AND-DISPLAY@v2
    /// // Contract: KdfError::replayed_failure wraps ObservedSettlementOutcome with empty unconsumed inputs and secret-free Display, and KdfError::post_custody_member_source preserves opaque member sources under post-custody dispositions.
    /// // Arrange: an ObservedSettlementOutcome (NoEffectObserved) and a KdfDeclarationError under KdfPostCustodyDisposition::SettledPostEffect.
    /// // Act: construct replayed and post-custody member errors infallibly, format Display, and downcast the opaque member error by reference.
    /// // Assert: replayed error formats NoEffectObserved without raw fact bytes and carries empty unconsumed inputs, and post_custody_member_source downcasts KdfDeclarationError::EmptyCustomDomainLabel.
    /// use boundary_wrappers::idempotency_primitives::{
    ///     FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ///     ObservedSettlementFactKind, ObservedSettlementOutcome,
    ///     ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
    /// };
    /// use kdf_port::declaration::{KdfDeclarationError, KdfIdentifier};
    /// use kdf_port::error::{
    ///     KdfDisposition, KdfError, KdfPostCustodyDisposition, KdfPostCustodyMemberErrorParams,
    ///     KdfRefusalKind, KdfReplayedFailureErrorParams,
    /// };
    ///
    /// // Arrange
    /// let observation = ObservedServiceSettlement::try_new(
    ///     ObservedServiceSettlementConstructorParams {
    ///         fact_kind: ObservedSettlementFactKind::NoEffectObserved,
    ///         observed_at_unix_millis: 1_700_000_001_000,
    ///         observed_fact_bytes: b"FACT_BYTES_OMITTED".to_vec(),
    ///     },
    /// )?;
    /// let outcome = ObservedSettlementOutcome::try_new(
    ///     ObservedSettlementOutcomeConstructorParams {
    ///         record_version: SettlementOutcomeRecordVersion::V1,
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_002_000,
    ///         observation,
    ///     },
    /// )?;
    ///
    /// // Act
    /// let replayed = KdfError::replayed_failure(KdfReplayedFailureErrorParams {
    ///     disposition: KdfDisposition::SettledPostEffectFailure,
    ///     member: Some(KdfIdentifier::Kmac256),
    ///     domain_profile: None,
    ///     stage_key: None,
    ///     outcome,
    /// });
    /// let post_custody = KdfError::post_custody_member_source(KdfPostCustodyMemberErrorParams {
    ///     disposition: KdfPostCustodyDisposition::SettledPostEffect,
    ///     member: KdfIdentifier::Kmac256,
    ///     domain_profile: None,
    ///     stage_key: None,
    ///     source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
    /// });
    /// let rendered = replayed.to_string();
    ///
    /// // Assert
    /// assert_eq!(replayed.refusal_kind(), Some(KdfRefusalKind::ReplayedFailure));
    /// assert!(!replayed.has_unconsumed_inputs());
    /// assert!(rendered.contains("no_effect_observed"));
    /// assert!(!rendered.contains("FACT_BYTES_OMITTED"));
    /// assert_eq!(
    ///     post_custody.disposition(),
    ///     KdfDisposition::SettledPostEffectFailure
    /// );
    /// assert_eq!(
    ///     post_custody.downcast_member_source::<KdfDeclarationError>(),
    ///     Some(&KdfDeclarationError::EmptyCustomDomainLabel)
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn replayed_failure(params: KdfReplayedFailureErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            member: params.member,
            domain_profile: params.domain_profile,
            stage_key: params.stage_key.map(Box::new),
            cause: Box::new(KdfErrorCause::FamilyRefusal(
                KdfRefusalDetail::ReplayedFailure {
                    outcome: params.outcome,
                },
            )),
            unconsumed_inputs: Box::new(KdfUnconsumedInputs::empty()),
        }
    }

    /// Constructs a pre-effect [`KdfErrorCause::OpaqueMemberSource`] [`KdfError`] infallibly with required member attribution and caller-supplied unconsumed inputs (`CR-05@v2`, `CR-07@v2`).
    #[must_use]
    pub fn pre_effect_member_source(params: KdfPreEffectMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            member: Some(params.member),
            domain_profile: params.domain_profile,
            stage_key: params.stage_key.map(Box::new),
            cause: Box::new(KdfErrorCause::OpaqueMemberSource(params.source)),
            unconsumed_inputs: Box::new(params.unconsumed_inputs),
        }
    }

    /// Constructs a post-custody [`KdfErrorCause::OpaqueMemberSource`] [`KdfError`] infallibly with required member attribution and empty unconsumed inputs (`CR-05@v2`, `CR-07@v2`).
    #[must_use]
    pub fn post_custody_member_source(params: KdfPostCustodyMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            member: Some(params.member),
            domain_profile: params.domain_profile,
            stage_key: params.stage_key.map(Box::new),
            cause: Box::new(KdfErrorCause::OpaqueMemberSource(params.source)),
            unconsumed_inputs: Box::new(KdfUnconsumedInputs::empty()),
        }
    }
}
