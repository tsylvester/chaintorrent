//! Implementations of [`KemErrorCause`], [`KemUnconsumedInput`], [`KemErrorParts`], and [`KemError`] for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use crate::declaration::{KemIdentifier, KemInputSlot, KemOperation};

use super::interface::{
    KemBorrowedMemberSource, KemDisposition, KemError, KemErrorCause, KemErrorCauseKind,
    KemErrorParts, KemExtractIssuanceSecretReturn, KemExtractReissueWitnessReturn,
    KemExtractSingleUseCredentialReturn, KemExtractSingleUseEncapsulatedKeyReturn,
    KemRefusalDetail, KemSingleUseProductKind, KemStdErrorSource, KemUnconsumedInput,
};

impl KemErrorCause {
    /// Boxes a concrete member error of type `E` unchanged into [`KemErrorCause::MemberSource`].
    #[must_use]
    pub fn from_member_error<E>(source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::MemberSource(Box::new(source))
    }

    /// Classifies whether this cause carries an opaque member source or a closed family refusal detail.
    #[must_use]
    pub const fn kind(&self) -> KemErrorCauseKind {
        match self {
            Self::MemberSource(_) => KemErrorCauseKind::MemberSource,
            Self::RefusalDetail(_) => KemErrorCauseKind::RefusalDetail,
        }
    }

    /// Reports whether this cause admits pre-effect single-use input recovery by move.
    #[must_use]
    pub const fn admits_single_use_recovery(&self) -> bool {
        match self {
            Self::MemberSource(_) => true,
            Self::RefusalDetail(detail) => detail.admits_single_use_recovery(),
        }
    }

    /// Borrows the opaque concrete member error trait object when `self` is [`KemErrorCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<KemBorrowedMemberSource<'_>> {
        match self {
            Self::MemberSource(source) => Some(&**source),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque concrete member error source by reference to `&E` when `self` wraps an error of exact type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E>(&self) -> Option<&E>
    where
        E: std::error::Error + 'static,
    {
        match self {
            Self::MemberSource(source) => source.downcast_ref::<E>(),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Borrows the [`KemRefusalDetail`] when `self` is [`KemErrorCause::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&KemRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail),
        }
    }
}

impl PartialEq for KemErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for KemErrorCause {}

impl std::fmt::Display for KemErrorCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => std::fmt::Display::fmt(source, f),
            Self::RefusalDetail(detail) => std::fmt::Display::fmt(detail, f),
        }
    }
}

impl KemUnconsumedInput {
    /// Classifies which move-only single-use product wrapper this payload holds.
    #[must_use]
    pub const fn kind(&self) -> KemSingleUseProductKind {
        match self {
            Self::IssuanceSecret(_) => KemSingleUseProductKind::IssuanceSecret,
            Self::Credential(_) => KemSingleUseProductKind::Credential,
            Self::ReissueWitness(_) => KemSingleUseProductKind::ReissueWitness,
            Self::EncapsulatedKey(_) => KemSingleUseProductKind::EncapsulatedKey,
        }
    }

    /// Projects the [`CredentialForm`] declared on the wrapped single-use product's form descriptor.
    #[must_use]
    pub fn credential_form(&self) -> CredentialForm {
        match self {
            Self::IssuanceSecret(product) => product.form_descriptor().credential_form(),
            Self::Credential(product) => product.form_descriptor().credential_form(),
            Self::ReissueWitness(product) => product.form_descriptor().credential_form(),
            Self::EncapsulatedKey(product) => product.form_descriptor().credential_form(),
        }
    }

    /// Projects the [`IdentityScope`] declared on the wrapped single-use product's form descriptor.
    #[must_use]
    pub fn identity_scope(&self) -> IdentityScope {
        match self {
            Self::IssuanceSecret(product) => product.form_descriptor().identity_scope(),
            Self::Credential(product) => product.form_descriptor().identity_scope(),
            Self::ReissueWitness(product) => product.form_descriptor().identity_scope(),
            Self::EncapsulatedKey(product) => product.form_descriptor().identity_scope(),
        }
    }

    /// Projects the [`SingleUseScope`] governing this unconsumed single-use wrapper.
    #[must_use]
    pub fn single_use_scope(&self) -> SingleUseScope {
        self.identity_scope().to_single_use_scope()
    }

    /// Evaluates whether this unconsumed single-use wrapper admits holder-assisted grant authorship (`CD-08`).
    #[must_use]
    pub fn admits_holder_assisted_grant(&self) -> bool {
        self.single_use_scope().admits_holder_assisted_grant()
    }

    /// Projects the [`SecretMaterialKind`] carried by the wrapped single-use product.
    #[must_use]
    pub const fn secret_material_kind(&self) -> SecretMaterialKind {
        self.kind().secret_material_kind()
    }

    /// Projects the [`SecretCustodyClass`] governing persistence eligibility for the wrapped single-use product.
    #[must_use]
    pub const fn secret_custody_class(&self) -> SecretCustodyClass {
        self.kind().secret_custody_class()
    }

    /// Extracts [`protocol_products::credential_forms::IssuanceSecretProduct`] by move, returning `Err(self)` unconsumed on variant mismatch.
    pub fn try_into_issuance_secret(self) -> KemExtractIssuanceSecretReturn {
        match self {
            Self::IssuanceSecret(product) => Ok(product),
            Self::Credential(_) | Self::ReissueWitness(_) | Self::EncapsulatedKey(_) => Err(self),
        }
    }

    /// Extracts [`protocol_products::credential_forms::SingleUseCredentialProduct`] by move, returning `Err(self)` unconsumed on variant mismatch.
    pub fn try_into_credential(self) -> KemExtractSingleUseCredentialReturn {
        match self {
            Self::Credential(product) => Ok(product),
            Self::IssuanceSecret(_) | Self::ReissueWitness(_) | Self::EncapsulatedKey(_) => {
                Err(self)
            }
        }
    }

    /// Extracts [`protocol_products::credential_forms::ReissueWitnessProduct`] by move, returning `Err(self)` unconsumed on variant mismatch.
    pub fn try_into_reissue_witness(self) -> KemExtractReissueWitnessReturn {
        match self {
            Self::ReissueWitness(product) => Ok(product),
            Self::IssuanceSecret(_) | Self::Credential(_) | Self::EncapsulatedKey(_) => Err(self),
        }
    }

    /// Extracts [`protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyProduct`] by move, returning `Err(self)` unconsumed on variant mismatch.
    pub fn try_into_encapsulated_key(self) -> KemExtractSingleUseEncapsulatedKeyReturn {
        match self {
            Self::EncapsulatedKey(product) => Ok(product),
            Self::IssuanceSecret(_) | Self::Credential(_) | Self::ReissueWitness(_) => Err(self),
        }
    }
}

impl std::fmt::Debug for KemUnconsumedInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IssuanceSecret(product) => {
                f.debug_tuple("IssuanceSecret").field(product).finish()
            }
            Self::Credential(product) => f.debug_tuple("Credential").field(product).finish(),
            Self::ReissueWitness(product) => {
                f.debug_tuple("ReissueWitness").field(product).finish()
            }
            Self::EncapsulatedKey(product) => {
                f.debug_tuple("EncapsulatedKey").field(product).finish()
            }
        }
    }
}

impl std::fmt::Display for KemUnconsumedInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IssuanceSecret(product) => std::fmt::Display::fmt(product, f),
            Self::Credential(product) => std::fmt::Display::fmt(product, f),
            Self::ReissueWitness(product) => std::fmt::Display::fmt(product, f),
            Self::EncapsulatedKey(product) => std::fmt::Display::fmt(product, f),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for KemUnconsumedInput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::IssuanceSecret(left), Self::IssuanceSecret(right)) => left.ct_eq(right),
            (Self::Credential(left), Self::Credential(right)) => left.ct_eq(right),
            (Self::ReissueWitness(left), Self::ReissueWitness(right)) => left.ct_eq(right),
            (Self::EncapsulatedKey(left), Self::EncapsulatedKey(right)) => left.ct_eq(right),
            (
                Self::IssuanceSecret(_),
                Self::Credential(_) | Self::ReissueWitness(_) | Self::EncapsulatedKey(_),
            )
            | (
                Self::Credential(_),
                Self::IssuanceSecret(_) | Self::ReissueWitness(_) | Self::EncapsulatedKey(_),
            )
            | (
                Self::ReissueWitness(_),
                Self::IssuanceSecret(_) | Self::Credential(_) | Self::EncapsulatedKey(_),
            )
            | (
                Self::EncapsulatedKey(_),
                Self::IssuanceSecret(_) | Self::Credential(_) | Self::ReissueWitness(_),
            ) => subtle::Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KemUnconsumedInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KemUnconsumedInput {}

impl std::fmt::Debug for KemErrorParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemErrorParts")
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field("unconsumed_single_use", &self.unconsumed_single_use)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KemErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_single_use == other.unconsumed_single_use
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KemErrorParts {}

impl KemError {
    /// Constructs a [`KemError::ValueRefusal`] boxing an opaque concrete member error and preserving any unconsumed single-use input by move.
    #[must_use]
    pub fn from_value_refusal_member<E>(
        source: E,
        unconsumed_single_use: Option<KemUnconsumedInput>,
    ) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::ValueRefusal {
            cause: KemErrorCause::from_member_error(source),
            unconsumed_single_use,
        }
    }

    /// Constructs a [`KemError::PreEffectFailure`] boxing an opaque concrete member error and preserving any unconsumed single-use input by move.
    #[must_use]
    pub fn from_pre_effect_member<E>(
        source: E,
        unconsumed_single_use: Option<KemUnconsumedInput>,
    ) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::PreEffectFailure {
            cause: KemErrorCause::from_member_error(source),
            unconsumed_single_use,
        }
    }

    /// Constructs a [`KemError::SettledPostEffectFailure`] boxing an opaque concrete member error without pre-effect single-use recovery.
    #[must_use]
    pub fn from_settled_post_effect_member<E>(source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::SettledPostEffectFailure {
            cause: KemErrorCause::from_member_error(source),
        }
    }

    /// Constructs a [`KemError::AmbiguousInFlightFailure`] boxing an opaque concrete member error without pre-effect single-use recovery.
    #[must_use]
    pub fn from_ambiguous_in_flight_member<E>(source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::AmbiguousInFlightFailure {
            cause: KemErrorCause::from_member_error(source),
        }
    }

    /// Constructs a [`KemError::ValueRefusal`] carrying [`KemRefusalDetail::ReceiptFormRefusal`] and any unconsumed single-use input by move (`CD-08`).
    #[must_use]
    pub fn from_receipt_form_refusal(
        operation: KemOperation,
        expected_slot: Option<KemInputSlot>,
        unconsumed_single_use: Option<KemUnconsumedInput>,
    ) -> Self {
        Self::ValueRefusal {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::ReceiptFormRefusal {
                operation,
                expected_slot,
            }),
            unconsumed_single_use,
        }
    }

    /// Constructs a [`KemError::PreEffectFailure`] carrying [`KemRefusalDetail::UnselectedIdentifier`] and any unconsumed single-use input by move.
    #[must_use]
    pub fn from_unselected_identifier(
        identifier: KemIdentifier,
        unconsumed_single_use: Option<KemUnconsumedInput>,
    ) -> Self {
        Self::PreEffectFailure {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::UnselectedIdentifier {
                identifier,
            }),
            unconsumed_single_use,
        }
    }

    /// Constructs a [`KemError::ValueRefusal`] carrying [`KemRefusalDetail::ReplayedFailure`] with `unconsumed_single_use: None`.
    #[must_use]
    pub fn from_replayed_failure(outcome: SettlementOutcomeEnvelope) -> Self {
        Self::ValueRefusal {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::ReplayedFailure { outcome }),
            unconsumed_single_use: None,
        }
    }

    /// Constructs a [`KemError::PreEffectFailure`] carrying [`KemRefusalDetail::LiveLeaseConflict`] and any unconsumed single-use input by move.
    #[must_use]
    pub fn from_live_lease_conflict(unconsumed_single_use: Option<KemUnconsumedInput>) -> Self {
        Self::PreEffectFailure {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::LiveLeaseConflict),
            unconsumed_single_use,
        }
    }

    /// Constructs a [`KemError::ValueRefusal`] carrying [`KemRefusalDetail::KeyPayloadMismatch`] and any unconsumed single-use input by move.
    #[must_use]
    pub fn from_key_payload_mismatch(unconsumed_single_use: Option<KemUnconsumedInput>) -> Self {
        Self::ValueRefusal {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::KeyPayloadMismatch),
            unconsumed_single_use,
        }
    }

    /// Constructs a [`KemError::ValueRefusal`] carrying [`KemRefusalDetail::AlreadyClaimedSingleUseOutput`] with `unconsumed_single_use: None`.
    #[must_use]
    pub fn from_already_claimed_single_use_output() -> Self {
        Self::ValueRefusal {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::AlreadyClaimedSingleUseOutput),
            unconsumed_single_use: None,
        }
    }

    /// Projects this error's concrete-independent [`KemDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> KemDisposition {
        match self {
            Self::ValueRefusal { .. } => KemDisposition::ValueRefusal,
            Self::PreEffectFailure { .. } => KemDisposition::PreEffectFailure,
            Self::SettledPostEffectFailure { .. } => KemDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlightFailure { .. } => KemDisposition::AmbiguousInFlightFailure,
        }
    }

    /// Borrows this error's closed [`KemErrorCause`] in place.
    #[must_use]
    pub const fn cause(&self) -> &KemErrorCause {
        match self {
            Self::ValueRefusal { cause, .. }
            | Self::PreEffectFailure { cause, .. }
            | Self::SettledPostEffectFailure { cause }
            | Self::AmbiguousInFlightFailure { cause } => cause,
        }
    }

    /// Projects this error's [`KemErrorCauseKind`] without text comparison.
    #[must_use]
    pub const fn cause_kind(&self) -> KemErrorCauseKind {
        self.cause().kind()
    }

    /// Borrows the opaque concrete member error source when [`KemError::cause`] is [`KemErrorCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<KemBorrowedMemberSource<'_>> {
        self.cause().member_source()
    }

    /// Downcasts the opaque concrete member error source by reference to `&E` when [`KemError::cause`] wraps an error of exact type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E>(&self) -> Option<&E>
    where
        E: std::error::Error + 'static,
    {
        self.cause().downcast_member_source_ref::<E>()
    }

    /// Borrows the [`KemRefusalDetail`] when [`KemError::cause`] is [`KemErrorCause::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&KemRefusalDetail> {
        self.cause().refusal_detail()
    }

    /// Borrows the unconsumed move-only single-use input wrapper in place, if present.
    #[must_use]
    pub const fn unconsumed_single_use(&self) -> Option<&KemUnconsumedInput> {
        match self {
            Self::ValueRefusal {
                unconsumed_single_use,
                ..
            }
            | Self::PreEffectFailure {
                unconsumed_single_use,
                ..
            } => unconsumed_single_use.as_ref(),
            Self::SettledPostEffectFailure { .. } | Self::AmbiguousInFlightFailure { .. } => None,
        }
    }

    /// Reports whether this error currently carries an unconsumed single-use input wrapper.
    #[must_use]
    pub const fn has_unconsumed_single_use(&self) -> bool {
        self.unconsumed_single_use().is_some()
    }

    /// Verifies that any attached unconsumed single-use input wrapper aligns with both [`KemDisposition::admits_single_use_recovery`] and [`KemErrorCause::admits_single_use_recovery`].
    #[must_use]
    pub const fn is_recovery_consistent(&self) -> bool {
        !self.has_unconsumed_single_use()
            || (self.disposition().admits_single_use_recovery()
                && self.cause().admits_single_use_recovery())
    }

    /// Consumes this error by value and extracts any unconsumed move-only single-use input wrapper.
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<KemUnconsumedInput> {
        match self {
            Self::ValueRefusal {
                unconsumed_single_use,
                ..
            }
            | Self::PreEffectFailure {
                unconsumed_single_use,
                ..
            } => unconsumed_single_use,
            Self::SettledPostEffectFailure { .. } | Self::AmbiguousInFlightFailure { .. } => None,
        }
    }

    /// Consumes this error by value into [`KemErrorParts`] preserving disposition, cause, and any unconsumed single-use input wrapper by move.
    #[must_use]
    pub fn into_parts(self) -> KemErrorParts {
        match self {
            Self::ValueRefusal {
                cause,
                unconsumed_single_use,
            } => KemErrorParts {
                disposition: KemDisposition::ValueRefusal,
                cause,
                unconsumed_single_use,
            },
            Self::PreEffectFailure {
                cause,
                unconsumed_single_use,
            } => KemErrorParts {
                disposition: KemDisposition::PreEffectFailure,
                cause,
                unconsumed_single_use,
            },
            Self::SettledPostEffectFailure { cause } => KemErrorParts {
                disposition: KemDisposition::SettledPostEffectFailure,
                cause,
                unconsumed_single_use: None,
            },
            Self::AmbiguousInFlightFailure { cause } => KemErrorParts {
                disposition: KemDisposition::AmbiguousInFlightFailure,
                cause,
                unconsumed_single_use: None,
            },
        }
    }
}

impl std::fmt::Debug for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemError")
            .field("disposition", &self.disposition().name())
            .field("cause", self.cause())
            .field("unconsumed_single_use", &self.unconsumed_single_use())
            .finish()
    }
}

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.unconsumed_single_use() {
            Some(unconsumed) => write!(
                f,
                "kem-port {}: {} (unconsumed_single_use={unconsumed})",
                self.disposition().name(),
                self.cause()
            ),
            None => write!(
                f,
                "kem-port {}: {}",
                self.disposition().name(),
                self.cause()
            ),
        }
    }
}

impl std::error::Error for KemError {
    fn source(&self) -> Option<KemStdErrorSource<'_>> {
        match self.cause() {
            KemErrorCause::MemberSource(source) => Some(&**source),
            KemErrorCause::RefusalDetail(_) => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KemError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition() == other.disposition()
            && self.cause() == other.cause()
            && self.unconsumed_single_use() == other.unconsumed_single_use()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KemError {}
