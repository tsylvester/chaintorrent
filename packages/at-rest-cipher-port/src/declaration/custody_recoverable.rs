//! Move-only [`super::AtRestRecoverableInput`] and [`super::AtRestRecoverableInputParts`] projections, destructuring, secret-free formatting, and `test-support` constant-time equality across custody and recovery wrappers.

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};

#[cfg(any(test, feature = "test-support"))]
use super::interface::AtRestCustodySubjectCommitError;
use super::interface::{
    AtRestCustodySubject, AtRestPlaintextFormDescriptor, AtRestRecoverableInput,
    AtRestRecoverableInputParts,
};

impl AtRestRecoverableInput {
    /// Borrows `Some(&AtRestCustodySubject)` on `CustodySubject` and `SubjectWithPairwise`, or `None` on `PairwiseSessionKey`.
    #[must_use]
    pub const fn subject(&self) -> Option<&AtRestCustodySubject> {
        match self {
            Self::CustodySubject(subject) | Self::SubjectWithPairwise { subject, .. } => {
                Some(subject)
            }
            Self::PairwiseSessionKey(_) => None,
        }
    }

    /// Borrows `Some(&SecretWrapper)` on `PairwiseSessionKey` and `SubjectWithPairwise`, or `None` on `CustodySubject`.
    #[must_use]
    pub const fn pairwise_session_key(&self) -> Option<&SecretWrapper> {
        match self {
            Self::PairwiseSessionKey(pairwise_session_key)
            | Self::SubjectWithPairwise {
                pairwise_session_key,
                ..
            } => Some(pairwise_session_key),
            Self::CustodySubject(_) => None,
        }
    }

    /// Projects the closed [`AtRestPlaintextFormDescriptor`] of any carried custody subject without reading secret bytes (`CR-07@v3`).
    #[must_use]
    pub fn subject_form(&self) -> Option<AtRestPlaintextFormDescriptor> {
        match self {
            Self::CustodySubject(subject) | Self::SubjectWithPairwise { subject, .. } => {
                Some(subject.form_descriptor())
            }
            Self::PairwiseSessionKey(_) => None,
        }
    }

    /// Projects the closed [`SecretFormDescriptor`] of any carried pairwise session key without reading secret bytes (`CR-07@v3`, `IW-05@v3`).
    #[must_use]
    pub fn pairwise_session_key_form(&self) -> Option<SecretFormDescriptor> {
        match self {
            Self::PairwiseSessionKey(pairwise_session_key)
            | Self::SubjectWithPairwise {
                pairwise_session_key,
                ..
            } => Some(pairwise_session_key.form_descriptor()),
            Self::CustodySubject(_) => None,
        }
    }

    /// Reports whether this recoverable input carries an unconsumed move-only single-use [`AtRestCustodySubject`].
    #[must_use]
    pub fn has_single_use_subject(&self) -> bool {
        match self {
            Self::CustodySubject(subject) | Self::SubjectWithPairwise { subject, .. } => {
                subject.form_descriptor().is_single_use()
            }
            Self::PairwiseSessionKey(_) => false,
        }
    }

    /// Consumes this non-empty sum by value into [`AtRestRecoverableInputParts`] with at least one `Some` field.
    #[must_use]
    pub fn into_parts(self) -> AtRestRecoverableInputParts {
        match self {
            Self::CustodySubject(subject) => AtRestRecoverableInputParts {
                subject: Some(subject),
                pairwise_session_key: None,
            },
            Self::PairwiseSessionKey(pairwise_session_key) => AtRestRecoverableInputParts {
                subject: None,
                pairwise_session_key: Some(pairwise_session_key),
            },
            Self::SubjectWithPairwise {
                subject,
                pairwise_session_key,
            } => AtRestRecoverableInputParts {
                subject: Some(subject),
                pairwise_session_key: Some(pairwise_session_key),
            },
        }
    }
}

impl Debug for AtRestRecoverableInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CustodySubject(subject) => f
                .debug_tuple("CustodySubject")
                .field(&subject.form_descriptor())
                .finish(),
            Self::PairwiseSessionKey(pairwise_session_key) => f
                .debug_tuple("PairwiseSessionKey")
                .field(&pairwise_session_key.form_descriptor())
                .finish(),
            Self::SubjectWithPairwise {
                subject,
                pairwise_session_key,
            } => f
                .debug_struct("SubjectWithPairwise")
                .field("subject_form", &subject.form_descriptor())
                .field(
                    "pairwise_session_key_form",
                    &pairwise_session_key.form_descriptor(),
                )
                .finish(),
        }
    }
}

impl Display for AtRestRecoverableInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let subject_label = match self.subject_form() {
            Some(form) => form.target_kind().name(),
            None => "none",
        };
        let has_key = self.pairwise_session_key().is_some();
        write!(
            f,
            "AtRestRecoverableInput(subject={subject_label}, pairwise_session_key={has_key})"
        )
    }
}

impl Debug for AtRestRecoverableInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let subject_form = self
            .subject
            .as_ref()
            .map(AtRestCustodySubject::form_descriptor);
        let key_form = self
            .pairwise_session_key
            .as_ref()
            .map(SecretWrapper::form_descriptor);
        f.debug_struct("AtRestRecoverableInputParts")
            .field("subject_form", &subject_form)
            .field("pairwise_session_key_form", &key_form)
            .finish()
    }
}

impl Display for AtRestRecoverableInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let subject_label = self
            .subject
            .as_ref()
            .map_or("none", |s| s.form_descriptor().target_kind().name());
        let has_key = self.pairwise_session_key.is_some();
        write!(
            f,
            "AtRestRecoverableInputParts(subject={subject_label}, pairwise_session_key={has_key})"
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
fn subject_variant_tag(subject: &AtRestCustodySubject) -> u8 {
    match subject {
        AtRestCustodySubject::SecretBuffer(_) => 1_u8,
        AtRestCustodySubject::SingleUseBuffer(_) => 2_u8,
        AtRestCustodySubject::EnvelopeSecretKey(_) => 3_u8,
        AtRestCustodySubject::IssuanceSecret(_) => 4_u8,
        AtRestCustodySubject::AllocatedDeploymentId(_) => 5_u8,
        AtRestCustodySubject::SignedIntent(_) => 6_u8,
        AtRestCustodySubject::ClaimVoucher(_) => 7_u8,
        AtRestCustodySubject::DecryptedCredential(_) => 8_u8,
        AtRestCustodySubject::SingleUseDecryptedCredential(_) => 9_u8,
        AtRestCustodySubject::ReissueWitness(_) => 10_u8,
        AtRestCustodySubject::EncapsulatedKey(_) => 11_u8,
        AtRestCustodySubject::SingleUseEncapsulatedKey(_) => 12_u8,
        AtRestCustodySubject::PieceGroupKey(_) => 13_u8,
        AtRestCustodySubject::SingleUsePieceGroupKey(_) => 14_u8,
        AtRestCustodySubject::WrapCoins(_) => 15_u8,
    }
}

#[cfg(any(test, feature = "test-support"))]
macro_rules! impl_subject_ct_eq {
    ($( $variant:ident ),+ $(,)?) => {
        impl subtle::ConstantTimeEq for AtRestCustodySubject {
            fn ct_eq(&self, other: &Self) -> subtle::Choice {
                let tag_eq = subject_variant_tag(self).ct_eq(&subject_variant_tag(other));
                let inner_eq = match self {
                    $(
                        Self::$variant(a) => {
                            if let Self::$variant(b) = other {
                                a.ct_eq(b)
                            } else {
                                subtle::Choice::from(0_u8)
                            }
                        }
                    )+
                };
                tag_eq & inner_eq
            }
        }
    };
}

#[cfg(any(test, feature = "test-support"))]
impl_subject_ct_eq!(
    SecretBuffer,
    SingleUseBuffer,
    EnvelopeSecretKey,
    IssuanceSecret,
    AllocatedDeploymentId,
    SignedIntent,
    ClaimVoucher,
    DecryptedCredential,
    SingleUseDecryptedCredential,
    ReissueWitness,
    EncapsulatedKey,
    SingleUseEncapsulatedKey,
    PieceGroupKey,
    SingleUsePieceGroupKey,
    WrapCoins,
);

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestCustodySubject {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestCustodySubject {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for AtRestCustodySubjectCommitError {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let reason_eq = subtle::Choice::from(u8::from(self.reason == other.reason));
        let subject_eq = self.unconsumed.as_ref().ct_eq(other.unconsumed.as_ref());
        reason_eq & subject_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestCustodySubjectCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestCustodySubjectCommitError {}

#[cfg(any(test, feature = "test-support"))]
fn opt_ct_eq<T: subtle::ConstantTimeEq>(left: Option<&T>, right: Option<&T>) -> subtle::Choice {
    match (left, right) {
        (None, None) => subtle::Choice::from(1_u8),
        (Some(a), Some(b)) => a.ct_eq(b),
        (Some(_), None) | (None, Some(_)) => subtle::Choice::from(0_u8),
    }
}

#[cfg(any(test, feature = "test-support"))]
const fn recoverable_variant_tag(input: &AtRestRecoverableInput) -> u8 {
    match input {
        AtRestRecoverableInput::CustodySubject(_) => 1_u8,
        AtRestRecoverableInput::PairwiseSessionKey(_) => 2_u8,
        AtRestRecoverableInput::SubjectWithPairwise { .. } => 3_u8,
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for AtRestRecoverableInput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let tag_eq = recoverable_variant_tag(self).ct_eq(&recoverable_variant_tag(other));
        let subj_eq = opt_ct_eq(self.subject(), other.subject());
        let key_eq = opt_ct_eq(self.pairwise_session_key(), other.pairwise_session_key());
        tag_eq & subj_eq & key_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestRecoverableInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestRecoverableInput {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for AtRestRecoverableInputParts {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let subj_eq = opt_ct_eq(self.subject.as_ref(), other.subject.as_ref());
        let key_eq = opt_ct_eq(
            self.pairwise_session_key.as_ref(),
            other.pairwise_session_key.as_ref(),
        );
        subj_eq & key_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestRecoverableInputParts {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestRecoverableInputParts {}
