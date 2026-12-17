//! Implementations for [`EnvelopeErrorCause`], [`EnvelopeUnconsumedSingleUseInputs`], [`EnvelopeErrorParts`], [`EnvelopeError`], [`EnvelopeErrorValidationFailure`], and [`EnvelopeErrorConstructionError`].

use protocol_products::envelope_and_pop_forms::{WrapCoinsFormDescriptor, WrapCoinsProduct};

use super::interface::{
    EnvelopeCauseKind, EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause,
    EnvelopeErrorConstructionError, EnvelopeErrorConstructorParams, EnvelopeErrorParts,
    EnvelopeErrorTryNewReturn, EnvelopeErrorValidationFailure, EnvelopeInfallibleErrorCause,
    EnvelopeInfallibleErrorParams, EnvelopeRefusalDetail, EnvelopeRefusalKind,
    EnvelopeUnconsumedSingleUseInputs,
};

fn into_error_cause(cause: EnvelopeInfallibleErrorCause) -> EnvelopeErrorCause {
    match cause {
        EnvelopeInfallibleErrorCause::MemberSource(source) => {
            EnvelopeErrorCause::MemberSource(source)
        }
        EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason } => {
            EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReceiptFormRefusal { reason })
        }
        EnvelopeInfallibleErrorCause::UnselectedIdentifier { identifier } => {
            EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::UnselectedIdentifier {
                identifier,
            })
        }
        EnvelopeInfallibleErrorCause::LiveLeaseConflict => {
            EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::LiveLeaseConflict)
        }
        EnvelopeInfallibleErrorCause::KeyPayloadMismatch => {
            EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::KeyPayloadMismatch)
        }
        EnvelopeInfallibleErrorCause::AlreadyClaimedSingleUseOutput => {
            EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput)
        }
    }
}

impl EnvelopeErrorCause {
    /// Boxes a concrete's typed member error unchanged with unique thread-safe ownership (`Send + Sync + 'static`).
    #[must_use]
    pub fn from_member_error<E: std::error::Error + Send + Sync + 'static>(
        member_error: E,
    ) -> Self {
        Self::MemberSource(Box::new(member_error))
    }

    /// Classifies this cause arm as a closed [`EnvelopeCauseKind`] without string formatting.
    #[must_use]
    pub const fn cause_kind(&self) -> EnvelopeCauseKind {
        match self {
            Self::MemberSource(_) => EnvelopeCauseKind::MemberSource,
            Self::RefusalDetail(_) => EnvelopeCauseKind::FamilyRefusal,
        }
    }

    /// Borrows the boxed opaque concrete member error on [`Self::MemberSource`], or returns `None` on [`Self::RefusalDetail`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match self {
            Self::MemberSource(source) => Some(source.as_ref()),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Recovers a concrete's typed member error by reference when `self` is [`Self::MemberSource`] holding runtime type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::MemberSource(source) => source.as_ref().downcast_ref::<E>(),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Borrows the closed [`EnvelopeRefusalDetail`] on [`Self::RefusalDetail`], or returns `None` on [`Self::MemberSource`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&EnvelopeRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Projects `Some(detail.kind())` on [`Self::RefusalDetail`], or returns `None` on [`Self::MemberSource`].
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<EnvelopeRefusalKind> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail.kind()),
        }
    }
}

impl PartialEq for EnvelopeErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for EnvelopeErrorCause {}

impl std::fmt::Display for EnvelopeErrorCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => {
                write!(f, "{}: {source}", EnvelopeCauseKind::MemberSource.name())
            }
            Self::RefusalDetail(detail) => std::fmt::Display::fmt(detail, f),
        }
    }
}

impl EnvelopeUnconsumedSingleUseInputs {
    /// Constructs an empty single-use recovery bundle holding `None`.
    #[must_use]
    pub const fn empty() -> Self {
        Self { wrap_coins: None }
    }

    /// Moves an unconsumed [`WrapCoinsProduct`] into a pre-effect single-use recovery bundle (`CR-04`, `IW-05`).
    #[must_use]
    pub const fn from_wrap_coins(wrap_coins: WrapCoinsProduct) -> Self {
        Self {
            wrap_coins: Some(wrap_coins),
        }
    }

    /// Returns `true` when this recovery bundle holds an unconsumed [`WrapCoinsProduct`].
    #[must_use]
    pub const fn has_any(&self) -> bool {
        self.wrap_coins.is_some()
    }

    /// Projects the closed [`WrapCoinsFormDescriptor`] of any unconsumed [`WrapCoinsProduct`] without reading secret bytes.
    #[must_use]
    pub const fn wrap_coins_form(&self) -> Option<WrapCoinsFormDescriptor> {
        match &self.wrap_coins {
            Some(coins) => Some(coins.form_descriptor()),
            None => None,
        }
    }

    /// Consumes this recovery bundle by value and moves out any unconsumed [`WrapCoinsProduct`].
    #[must_use]
    pub fn into_wrap_coins(self) -> Option<WrapCoinsProduct> {
        self.wrap_coins
    }
}

impl std::fmt::Debug for EnvelopeUnconsumedSingleUseInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeUnconsumedSingleUseInputs")
            .field("wrap_coins_form", &self.wrap_coins_form())
            .finish()
    }
}

impl std::fmt::Display for EnvelopeUnconsumedSingleUseInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.wrap_coins_form() {
            Some(form) => write!(f, "unconsumed_wrap_coins={}", form.name()),
            None => f.write_str("unconsumed_wrap_coins=none"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EnvelopeUnconsumedSingleUseInputs {
    fn eq(&self, other: &Self) -> bool {
        self.wrap_coins == other.wrap_coins
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EnvelopeUnconsumedSingleUseInputs {}

impl PartialEq for EnvelopeErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_single_use_inputs.wrap_coins_form()
                == other.unconsumed_single_use_inputs.wrap_coins_form()
    }
}

impl Eq for EnvelopeErrorParts {}

impl EnvelopeError {
    /// Validates single-use recovery disposition and replayed-failure single-use invariants and constructs [`EnvelopeError`].
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeErrorConstructionError`] carrying the secret-free [`EnvelopeErrorValidationFailure`] and preserving any unconsumed [`WrapCoinsProduct`] by move when populated single-use inputs are attached to a post-effect/in-flight disposition or to [`EnvelopeRefusalDetail::ReplayedFailure`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-TRY-NEW-VALID@v2
    /// // Contract: EnvelopeError::try_new admits a narrowed ObservedSettlementOutcome ReplayedFailure with empty single-use inputs and matches EnvelopeError::new over EnvelopeInfallibleErrorParams::ReplayedFailure.
    /// // Arrange: construct an ObservedSettlement SettlementOutcomeEnvelope and narrow it via into_narrowing() into ObservedSettlementOutcome.
    /// // Act: construct ReplayedFailure EnvelopeError values via EnvelopeError::try_new and EnvelopeError::new.
    /// // Assert: EnvelopeError::try_new succeeds and compares outer-equal to EnvelopeError::new.
    /// use boundary_wrappers::idempotency_primitives::{
    ///     FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ///     ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    ///     SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    ///     SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    /// };
    /// use envelope_port::error::{
    ///     EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause,
    ///     EnvelopeErrorConstructorParams, EnvelopeInfallibleErrorParams, EnvelopeRefusalDetail,
    ///     EnvelopeUnconsumedSingleUseInputs,
    /// };
    ///
    /// // Arrange
    /// let observation = ObservedServiceSettlement::try_new(
    ///     ObservedServiceSettlementConstructorParams {
    ///         fact_kind: ObservedSettlementFactKind::NoEffectObserved,
    ///         observed_at_unix_millis: 1_700_000_004_000,
    ///         observed_fact_bytes: b"dedup-absent".to_vec(),
    ///     },
    /// )?;
    /// let envelope = SettlementOutcomeEnvelope::try_new(
    ///     SettlementOutcomeEnvelopeConstructorParams {
    ///         record_version: SettlementOutcomeRecordVersion::V1,
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_005_000,
    ///         payload: SettlementOutcomePayload::ObservedSettlement(observation),
    ///     },
    /// )?;
    /// let SettlementOutcomeNarrowing::ObservedSettlement(outcome) = envelope.into_narrowing()
    /// else {
    ///     return Err("expected ObservedSettlement narrowing".into());
    /// };
    ///
    /// // Act
    /// let from_try_new = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
    ///     disposition: EnvelopeDisposition::SettledPostEffectFailure,
    ///     cause: EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReplayedFailure {
    ///         outcome: outcome.clone(),
    ///     }),
    ///     unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    /// })?;
    /// let from_new = EnvelopeError::new(EnvelopeInfallibleErrorParams::ReplayedFailure {
    ///     disposition: EnvelopeDisposition::SettledPostEffectFailure,
    ///     outcome,
    /// });
    ///
    /// // Assert
    /// assert_eq!(from_try_new, from_new);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn {
        if !params.disposition.admits_unconsumed_single_use_recovery()
            && let Some(wrap_coins_form) = params.unconsumed_single_use_inputs.wrap_coins_form()
        {
            return Err(EnvelopeErrorConstructionError {
                reason:
                    EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedForDisposition {
                        disposition: params.disposition,
                        wrap_coins_form,
                    },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            });
        }

        match &params.cause {
            EnvelopeErrorCause::MemberSource(_) => {}
            EnvelopeErrorCause::RefusalDetail(detail) => match detail {
                EnvelopeRefusalDetail::ReplayedFailure { .. } => {
                    if let Some(wrap_coins_form) =
                        params.unconsumed_single_use_inputs.wrap_coins_form()
                    {
                        return Err(EnvelopeErrorConstructionError {
                            reason: EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedOnReplayedFailure {
                                disposition: params.disposition,
                                wrap_coins_form,
                            },
                            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                        });
                    }
                }
                EnvelopeRefusalDetail::ReceiptFormRefusal { .. }
                | EnvelopeRefusalDetail::UnselectedIdentifier { .. }
                | EnvelopeRefusalDetail::LiveLeaseConflict
                | EnvelopeRefusalDetail::KeyPayloadMismatch
                | EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput => {}
            },
        }

        Ok(Self {
            disposition: params.disposition,
            cause: params.cause,
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }

    /// Constructs [`EnvelopeError`] infallibly from [`EnvelopeInfallibleErrorParams`] whose arms satisfy disposition, replay, and slot-domain invariants by construction (`CR-04@v2`, `IW-05@v2`).
    #[must_use]
    pub fn new(params: EnvelopeInfallibleErrorParams) -> Self {
        match params {
            EnvelopeInfallibleErrorParams::ValueRefusal {
                cause,
                unconsumed_single_use_inputs,
            } => Self {
                disposition: EnvelopeDisposition::ValueRefusal,
                cause: into_error_cause(cause),
                unconsumed_single_use_inputs,
            },
            EnvelopeInfallibleErrorParams::PreEffectFailure {
                cause,
                unconsumed_single_use_inputs,
            } => Self {
                disposition: EnvelopeDisposition::PreEffectFailure,
                cause: into_error_cause(cause),
                unconsumed_single_use_inputs,
            },
            EnvelopeInfallibleErrorParams::SettledPostEffectFailure { cause } => Self {
                disposition: EnvelopeDisposition::SettledPostEffectFailure,
                cause: into_error_cause(cause),
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
            EnvelopeInfallibleErrorParams::AmbiguousInFlightFailure { cause } => Self {
                disposition: EnvelopeDisposition::AmbiguousInFlightFailure,
                cause: into_error_cause(cause),
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
            EnvelopeInfallibleErrorParams::ReplayedFailure {
                disposition,
                outcome,
            } => Self {
                disposition,
                cause: EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReplayedFailure {
                    outcome,
                }),
                unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
            },
        }
    }

    /// Projects this error's concrete-independent [`EnvelopeDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> EnvelopeDisposition {
        self.disposition
    }

    /// Borrows this error's [`EnvelopeErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &EnvelopeErrorCause {
        &self.cause
    }

    /// Projects this error's closed [`EnvelopeCauseKind`].
    #[must_use]
    pub const fn cause_kind(&self) -> EnvelopeCauseKind {
        self.cause.cause_kind()
    }

    /// Borrows the boxed opaque concrete member error when `cause` is [`EnvelopeErrorCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.cause.member_source()
    }

    /// Recovers a concrete's typed member error by reference when `cause` holds runtime type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.cause.downcast_member_source_ref::<E>()
    }

    /// Borrows the closed [`EnvelopeRefusalDetail`] when `cause` is [`EnvelopeErrorCause::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&EnvelopeRefusalDetail> {
        self.cause.refusal_detail()
    }

    /// Projects the closed [`EnvelopeRefusalKind`] when `cause` is [`EnvelopeErrorCause::RefusalDetail`].
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<EnvelopeRefusalKind> {
        self.cause.refusal_kind()
    }

    /// Returns `true` when this pre-effect refusal carries an unconsumed [`WrapCoinsProduct`].
    #[must_use]
    pub const fn has_unconsumed_single_use_inputs(&self) -> bool {
        self.unconsumed_single_use_inputs.has_any()
    }

    /// Projects the [`WrapCoinsFormDescriptor`] of any unconsumed [`WrapCoinsProduct`] without reading private secret bytes.
    #[must_use]
    pub const fn unconsumed_wrap_coins_form(&self) -> Option<WrapCoinsFormDescriptor> {
        self.unconsumed_single_use_inputs.wrap_coins_form()
    }

    /// Consumes this error by value and returns its [`EnvelopeUnconsumedSingleUseInputs`] bundle by move (`CR-04`, `IW-05`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs {
        self.unconsumed_single_use_inputs
    }

    /// Consumes this error by value and moves out any unconsumed [`WrapCoinsProduct`] (`CR-04`, `IW-05`).
    #[must_use]
    pub fn into_unconsumed_wrap_coins(self) -> Option<WrapCoinsProduct> {
        self.unconsumed_single_use_inputs.into_wrap_coins()
    }

    /// Consumes this error by value and decomposes it into [`EnvelopeErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> EnvelopeErrorParts {
        EnvelopeErrorParts {
            disposition: self.disposition,
            cause: self.cause,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs,
        }
    }
}

impl PartialEq for EnvelopeError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_wrap_coins_form() == other.unconsumed_wrap_coins_form()
    }
}

impl Eq for EnvelopeError {}

impl std::fmt::Debug for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeError")
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field(
                "unconsumed_wrap_coins_form",
                &self.unconsumed_wrap_coins_form(),
            )
            .finish()
    }
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.unconsumed_wrap_coins_form() {
            Some(form) => write!(
                f,
                "envelope error ({}): {} [unconsumed_wrap_coins={}]",
                self.disposition.name(),
                self.cause,
                form.name()
            ),
            None => write!(
                f,
                "envelope error ({}): {}",
                self.disposition.name(),
                self.cause
            ),
        }
    }
}

impl std::error::Error for EnvelopeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            EnvelopeErrorCause::MemberSource(source) => Some(source.as_ref()),
            EnvelopeErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl std::fmt::Display for EnvelopeErrorValidationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier `{unrecognized_name}` in envelope error domain `{}`",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code `{wire_code}` in envelope error domain `{}`",
                domain.name()
            ),
            Self::UnconsumedSingleUseDisallowedForDisposition {
                disposition,
                wrap_coins_form,
            } => write!(
                f,
                "disposition `{}` forbids carrying unconsumed single-use wrap coins `{}`",
                disposition.name(),
                wrap_coins_form.name()
            ),
            Self::UnconsumedSingleUseDisallowedOnReplayedFailure {
                disposition,
                wrap_coins_form,
            } => write!(
                f,
                "replayed failure under disposition `{}` forbids carrying unconsumed single-use wrap coins `{}`",
                disposition.name(),
                wrap_coins_form.name()
            ),
        }
    }
}

impl std::error::Error for EnvelopeErrorValidationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnconsumedSingleUseDisallowedForDisposition { .. }
            | Self::UnconsumedSingleUseDisallowedOnReplayedFailure { .. } => None,
        }
    }
}

impl EnvelopeErrorConstructionError {
    /// Borrows the secret-free [`EnvelopeErrorValidationFailure`] explaining why [`EnvelopeError::try_new`] refused construction.
    #[must_use]
    pub const fn reason(&self) -> &EnvelopeErrorValidationFailure {
        &self.reason
    }

    /// Returns `true` when this construction refusal preserves an unconsumed [`WrapCoinsProduct`].
    #[must_use]
    pub const fn has_unconsumed_single_use_inputs(&self) -> bool {
        self.unconsumed_single_use_inputs.has_any()
    }

    /// Projects the [`WrapCoinsFormDescriptor`] of any preserved [`WrapCoinsProduct`] without reading secret bytes.
    #[must_use]
    pub const fn unconsumed_wrap_coins_form(&self) -> Option<WrapCoinsFormDescriptor> {
        self.unconsumed_single_use_inputs.wrap_coins_form()
    }

    /// Consumes this construction refusal by value and recovers its [`EnvelopeUnconsumedSingleUseInputs`] bundle by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs {
        self.unconsumed_single_use_inputs
    }

    /// Consumes this construction refusal by value and moves out any preserved [`WrapCoinsProduct`].
    #[must_use]
    pub fn into_unconsumed_wrap_coins(self) -> Option<WrapCoinsProduct> {
        self.unconsumed_single_use_inputs.into_wrap_coins()
    }
}

impl PartialEq for EnvelopeErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        (self.reason == other.reason)
            && (self.unconsumed_wrap_coins_form() == other.unconsumed_wrap_coins_form())
    }
}

impl Eq for EnvelopeErrorConstructionError {}

impl std::fmt::Debug for EnvelopeErrorConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeErrorConstructionError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_wrap_coins_form",
                &self.unconsumed_wrap_coins_form(),
            )
            .finish()
    }
}

impl std::fmt::Display for EnvelopeErrorConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.unconsumed_wrap_coins_form() {
            Some(form) => write!(
                f,
                "envelope error construction refused: {} [unconsumed_wrap_coins={}]",
                self.reason,
                form.name()
            ),
            None => write!(f, "envelope error construction refused: {}", self.reason),
        }
    }
}

impl std::error::Error for EnvelopeErrorConstructionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}
