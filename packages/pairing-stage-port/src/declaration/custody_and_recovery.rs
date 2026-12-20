//! Move-only [`SingleUsePairingDecapsulationKey`], [`SingleUsePairingDecapsulationKeyCommitError`], [`PairingRecoverableSingleUseInputs`], secret-free `Debug`/`Display`, and `test-support` `ConstantTimeEq` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitParams, SingleUseFormDescriptor};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use super::interface::{
    CommitRevealRootWrapRecovery, ConsumedPairingDecapsulationKey, HedgedCoinsRecovery,
    PAIRING_RANDOMNESS_TOKEN_BYTES, PairingKemSuite, PairingRecoverableSingleUseInputs,
    PairingStageDeclarationError, QrRootWrapRecovery, ReaderUnwrapRecovery,
    SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyCommitError,
    SingleUsePairingDecapsulationKeyConstructorParams,
    SingleUsePairingDecapsulationKeyConsumeReturn, SingleUsePairingDecapsulationKeyReturn,
};

const EXPECTED_DECAPSULATION_SESSION_GUARD_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

impl SingleUsePairingDecapsulationKey {
    /// Validates alignment of `secret_key` with `kem_suite` and `32`-byte `Unscoped` `EphemeralPairingSecret` `session_guard`, wrapping both in move-only custody.
    pub fn try_new(
        params: SingleUsePairingDecapsulationKeyConstructorParams,
    ) -> SingleUsePairingDecapsulationKeyReturn {
        let expected_form = params.kem_suite.ephemeral_secret_key_form();
        let actual_form = params.secret_key.form_descriptor();
        if actual_form != expected_form {
            return Err(
                PairingStageDeclarationError::EphemeralDecapsulationKeyFormMismatch {
                    expected_form,
                    actual_form,
                },
            );
        }
        let actual_guard_form = params.session_guard.form_descriptor();
        if actual_guard_form != EXPECTED_DECAPSULATION_SESSION_GUARD_FORM {
            return Err(
                PairingStageDeclarationError::DecapsulationSessionGuardFormMismatch {
                    expected_form: EXPECTED_DECAPSULATION_SESSION_GUARD_FORM,
                    actual_form: actual_guard_form,
                },
            );
        }
        Ok(Self {
            kem_suite: params.kem_suite,
            secret_key: params.secret_key,
            session_guard: params.session_guard,
        })
    }

    /// Returns the bound [`PairingKemSuite`] without consuming `self`.
    #[must_use]
    pub const fn kem_suite(&self) -> PairingKemSuite {
        self.kem_suite
    }

    /// Returns the wrapped `dk_pair` [`EnvelopeSecretKeyFormDescriptor`] without consuming `self`.
    #[must_use]
    pub fn secret_key_form_descriptor(&self) -> EnvelopeSecretKeyFormDescriptor {
        self.secret_key.form_descriptor()
    }

    /// Returns the wrapped `session_guard` [`SingleUseFormDescriptor`] without consuming `self`.
    #[must_use]
    pub const fn session_guard_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.session_guard.form_descriptor()
    }

    /// Consumes `self` once under `params.mode`, releasing `dk_pair` on `OutputEmission` or recovering `self` intact on pre-effect refusal.
    pub fn consume_for_unwrap(
        self,
        params: SingleUseCommitParams,
    ) -> SingleUsePairingDecapsulationKeyConsumeReturn {
        let Self {
            kem_suite,
            secret_key,
            session_guard,
        } = self;
        match session_guard.commit(params) {
            Ok(commit_receipt) => Ok(ConsumedPairingDecapsulationKey {
                kem_suite,
                secret_key,
                commit_receipt,
            }),
            Err(commit_error) => {
                let reason = PairingStageDeclarationError::SingleUseWrapper(commit_error.reason);
                let unconsumed = Self {
                    kem_suite,
                    secret_key,
                    session_guard: commit_error.into_unconsumed(),
                };
                Err(SingleUsePairingDecapsulationKeyCommitError {
                    reason: Box::new(reason),
                    unconsumed: Box::new(unconsumed),
                })
            }
        }
    }
}

impl Debug for SingleUsePairingDecapsulationKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUsePairingDecapsulationKey")
            .field("kem_suite", &self.kem_suite.name())
            .field("secret_key", &self.secret_key)
            .field("session_guard", &self.session_guard)
            .finish()
    }
}

impl Display for SingleUsePairingDecapsulationKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUsePairingDecapsulationKey(suite={}, key={}, guard={})",
            self.kem_suite.name(),
            self.secret_key,
            self.session_guard
        )
    }
}

impl SingleUsePairingDecapsulationKeyCommitError {
    /// Borrows the secret-free [`PairingStageDeclarationError`] explaining why consumption was refused.
    #[must_use]
    pub fn reason(&self) -> &PairingStageDeclarationError {
        &self.reason
    }

    /// Consumes this error and returns the intact unconsumed [`SingleUsePairingDecapsulationKey`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUsePairingDecapsulationKey {
        *self.unconsumed
    }
}

impl Debug for SingleUsePairingDecapsulationKeyCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUsePairingDecapsulationKeyCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SingleUsePairingDecapsulationKeyCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use pairing decapsulation key commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for SingleUsePairingDecapsulationKeyCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.reason)
    }
}

impl Debug for HedgedCoinsRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HedgedCoinsRecovery")
            .field("hedged_wrap_coins", &self.hedged_wrap_coins)
            .finish()
    }
}

impl Display for HedgedCoinsRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "HedgedCoinsRecovery(coins={})", self.hedged_wrap_coins)
    }
}

impl Debug for QrRootWrapRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrRootWrapRecovery")
            .field("hedged_wrap_coins", &self.hedged_wrap_coins)
            .field("local_presence_nonce", &self.local_presence_nonce)
            .finish()
    }
}

impl Display for QrRootWrapRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "QrRootWrapRecovery(coins={}, presence={})",
            self.hedged_wrap_coins, self.local_presence_nonce
        )
    }
}

impl Debug for CommitRevealRootWrapRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitRevealRootWrapRecovery")
            .field(
                "pre_established_session_key",
                &self.pre_established_session_key,
            )
            .field("commit_reveal_token", &self.commit_reveal_token)
            .field("local_presence_nonce", &self.local_presence_nonce)
            .finish()
    }
}

impl Display for CommitRevealRootWrapRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CommitRevealRootWrapRecovery(session_key={}, reveal_token={}, presence={})",
            self.pre_established_session_key, self.commit_reveal_token, self.local_presence_nonce
        )
    }
}

impl Debug for ReaderUnwrapRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReaderUnwrapRecovery")
            .field(
                "ephemeral_decapsulation_key",
                &self.ephemeral_decapsulation_key,
            )
            .field("local_presence_nonce", &self.local_presence_nonce)
            .finish()
    }
}

impl Display for ReaderUnwrapRecovery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReaderUnwrapRecovery(dk={}, presence={})",
            self.ephemeral_decapsulation_key, self.local_presence_nonce
        )
    }
}

impl Debug for PairingRecoverableSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoneSupplied => f.write_str("PairingRecoverableSingleUseInputs::NoneSupplied"),
            Self::HedgedCoins(payload) => f
                .debug_tuple("PairingRecoverableSingleUseInputs::HedgedCoins")
                .field(payload)
                .finish(),
            Self::QrRootWrap(payload) => f
                .debug_tuple("PairingRecoverableSingleUseInputs::QrRootWrap")
                .field(payload)
                .finish(),
            Self::CommitRevealRootWrap(payload) => f
                .debug_tuple("PairingRecoverableSingleUseInputs::CommitRevealRootWrap")
                .field(payload)
                .finish(),
            Self::ReaderUnwrap(payload) => f
                .debug_tuple("PairingRecoverableSingleUseInputs::ReaderUnwrap")
                .field(payload)
                .finish(),
        }
    }
}

impl Display for PairingRecoverableSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoneSupplied => f.write_str("PairingRecoverableSingleUseInputs(none_supplied)"),
            Self::HedgedCoins(payload) => write!(f, "PairingRecoverableSingleUseInputs({payload})"),
            Self::QrRootWrap(payload) => write!(f, "PairingRecoverableSingleUseInputs({payload})"),
            Self::CommitRevealRootWrap(payload) => {
                write!(f, "PairingRecoverableSingleUseInputs({payload})")
            }
            Self::ReaderUnwrap(payload) => {
                write!(f, "PairingRecoverableSingleUseInputs({payload})")
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
const fn kem_suite_tag(suite: PairingKemSuite) -> u8 {
    match suite {
        PairingKemSuite::PureMlKem1024 => 1_u8,
        PairingKemSuite::HybridMlKem1024P384 => 2_u8,
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUsePairingDecapsulationKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        kem_suite_tag(self.kem_suite).ct_eq(&kem_suite_tag(other.kem_suite))
            & self.secret_key.ct_eq(&other.secret_key)
            & self.session_guard.ct_eq(&other.session_guard)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUsePairingDecapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUsePairingDecapsulationKey {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for ConsumedPairingDecapsulationKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        kem_suite_tag(self.kem_suite).ct_eq(&kem_suite_tag(other.kem_suite))
            & self.secret_key.ct_eq(&other.secret_key)
            & subtle::Choice::from(u8::from(self.commit_receipt == other.commit_receipt))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ConsumedPairingDecapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ConsumedPairingDecapsulationKey {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUsePairingDecapsulationKeyCommitError {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        subtle::Choice::from(u8::from(*self.reason == *other.reason))
            & self.unconsumed.ct_eq(&other.unconsumed)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUsePairingDecapsulationKeyCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUsePairingDecapsulationKeyCommitError {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for HedgedCoinsRecovery {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.hedged_wrap_coins.ct_eq(&other.hedged_wrap_coins)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HedgedCoinsRecovery {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HedgedCoinsRecovery {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for QrRootWrapRecovery {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.hedged_wrap_coins.ct_eq(&other.hedged_wrap_coins)
            & self.local_presence_nonce.ct_eq(&other.local_presence_nonce)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for QrRootWrapRecovery {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for QrRootWrapRecovery {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for CommitRevealRootWrapRecovery {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.pre_established_session_key
            .ct_eq(&other.pre_established_session_key)
            & self.commit_reveal_token.ct_eq(&other.commit_reveal_token)
            & self.local_presence_nonce.ct_eq(&other.local_presence_nonce)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CommitRevealRootWrapRecovery {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CommitRevealRootWrapRecovery {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for ReaderUnwrapRecovery {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.ephemeral_decapsulation_key
            .ct_eq(&other.ephemeral_decapsulation_key)
            & self.local_presence_nonce.ct_eq(&other.local_presence_nonce)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ReaderUnwrapRecovery {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ReaderUnwrapRecovery {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for PairingRecoverableSingleUseInputs {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::NoneSupplied, Self::NoneSupplied) => subtle::Choice::from(1_u8),
            (Self::HedgedCoins(left), Self::HedgedCoins(right)) => left.ct_eq(right),
            (Self::QrRootWrap(left), Self::QrRootWrap(right)) => left.ct_eq(right),
            (Self::CommitRevealRootWrap(left), Self::CommitRevealRootWrap(right)) => {
                left.ct_eq(right)
            }
            (Self::ReaderUnwrap(left), Self::ReaderUnwrap(right)) => left.ct_eq(right),
            (
                Self::NoneSupplied,
                Self::HedgedCoins(_)
                | Self::QrRootWrap(_)
                | Self::CommitRevealRootWrap(_)
                | Self::ReaderUnwrap(_),
            )
            | (
                Self::HedgedCoins(_),
                Self::NoneSupplied
                | Self::QrRootWrap(_)
                | Self::CommitRevealRootWrap(_)
                | Self::ReaderUnwrap(_),
            )
            | (
                Self::QrRootWrap(_),
                Self::NoneSupplied
                | Self::HedgedCoins(_)
                | Self::CommitRevealRootWrap(_)
                | Self::ReaderUnwrap(_),
            )
            | (
                Self::CommitRevealRootWrap(_),
                Self::NoneSupplied
                | Self::HedgedCoins(_)
                | Self::QrRootWrap(_)
                | Self::ReaderUnwrap(_),
            )
            | (
                Self::ReaderUnwrap(_),
                Self::NoneSupplied
                | Self::HedgedCoins(_)
                | Self::QrRootWrap(_)
                | Self::CommitRevealRootWrap(_),
            ) => subtle::Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PairingRecoverableSingleUseInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PairingRecoverableSingleUseInputs {}
