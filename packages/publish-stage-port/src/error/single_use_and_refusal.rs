//! Single-use input form/carrier projections, test-only constant-time equality, refusal detail classification, disposition admissibility, narrowed refusal detail widenings, and refusal detail `Display` formatting for [`super`].

use std::fmt::{self, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use crate::declaration::PublishStageInputSlotRole;

use super::interface::{
    PublishStageDisposition, PublishStagePreEffectRefusalDetail, PublishStageRefusalDetail,
    PublishStageRefusalDetailKind, PublishStageSettledRefusalDetail, PublishStageSingleUseInput,
    PublishStageSingleUseInputForm, PublishStageSingleUseInputKind,
};

impl PublishStageSingleUseInputForm {
    /// Projects this form descriptor onto its closed [`PublishStageSingleUseInputKind`].
    #[must_use]
    pub const fn kind(self) -> PublishStageSingleUseInputKind {
        match self {
            Self::DeploymentAllocation(_) => PublishStageSingleUseInputKind::DeploymentAllocation,
            Self::IssuanceSecret(_) => PublishStageSingleUseInputKind::IssuanceSecret,
            Self::EncapsulatedKey(_) => PublishStageSingleUseInputKind::EncapsulatedKey,
            Self::PieceGroupKey(_) => PublishStageSingleUseInputKind::PieceGroupKey,
            Self::WrapCoins(_) => PublishStageSingleUseInputKind::WrapCoins,
            Self::SignedIntent(_) => PublishStageSingleUseInputKind::SignedIntent,
            Self::ClaimVoucher(_) => PublishStageSingleUseInputKind::ClaimVoucher,
            Self::RawSingleUse(_) => PublishStageSingleUseInputKind::RawSingleUse,
        }
    }

    /// Projects this form descriptor onto its owning [`PublishStageInputSlotRole`].
    #[must_use]
    pub const fn slot_role(self) -> PublishStageInputSlotRole {
        self.kind().slot_role()
    }
}

impl Display for PublishStageSingleUseInputForm {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeploymentAllocation(desc) => {
                write!(f, "{}({})", self.kind().name(), desc.name())
            }
            Self::IssuanceSecret(desc) => write!(f, "{}({})", self.kind().name(), desc.name()),
            Self::EncapsulatedKey(desc) => write!(f, "{}({})", self.kind().name(), desc.name()),
            Self::PieceGroupKey(desc) => write!(f, "{}({})", self.kind().name(), desc.name()),
            Self::WrapCoins(desc) => write!(f, "{}({})", self.kind().name(), desc.name()),
            Self::SignedIntent(desc) => write!(f, "{}({})", self.kind().name(), desc.name()),
            Self::ClaimVoucher(desc) => write!(f, "{}({})", self.kind().name(), desc.name()),
            Self::RawSingleUse(desc) => write!(f, "{}({desc})", self.kind().name()),
        }
    }
}

impl PublishStageSingleUseInput {
    /// Borrows the carried wrapper's non-secret [`PublishStageSingleUseInputForm`] without consuming or copying payload bytes (`CR-05`, `PC-01`..`PC-03`).
    #[must_use]
    pub const fn input_form(&self) -> PublishStageSingleUseInputForm {
        match self {
            Self::DeploymentAllocation(item) => {
                PublishStageSingleUseInputForm::DeploymentAllocation(item.form_descriptor())
            }
            Self::IssuanceSecret(item) => {
                PublishStageSingleUseInputForm::IssuanceSecret(item.form_descriptor())
            }
            Self::EncapsulatedKey(item) => {
                PublishStageSingleUseInputForm::EncapsulatedKey(item.form_descriptor())
            }
            Self::PieceGroupKey(item) => {
                PublishStageSingleUseInputForm::PieceGroupKey(item.form_descriptor())
            }
            Self::WrapCoins(item) => {
                PublishStageSingleUseInputForm::WrapCoins(item.form_descriptor())
            }
            Self::SignedIntent(item) => {
                PublishStageSingleUseInputForm::SignedIntent(item.form_descriptor())
            }
            Self::ClaimVoucher(item) => {
                PublishStageSingleUseInputForm::ClaimVoucher(item.form_descriptor())
            }
            Self::RawSingleUse(item) => {
                PublishStageSingleUseInputForm::RawSingleUse(item.form_descriptor())
            }
        }
    }

    /// Projects this carrier onto its closed [`PublishStageSingleUseInputKind`].
    #[must_use]
    pub const fn kind(&self) -> PublishStageSingleUseInputKind {
        self.input_form().kind()
    }

    /// Projects this carrier onto its owning [`PublishStageInputSlotRole`].
    #[must_use]
    pub const fn slot_role(&self) -> PublishStageInputSlotRole {
        self.input_form().slot_role()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for PublishStageSingleUseInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match self {
            Self::DeploymentAllocation(lhs) => match other {
                Self::DeploymentAllocation(rhs) => lhs.ct_eq(rhs),
                Self::IssuanceSecret(_)
                | Self::EncapsulatedKey(_)
                | Self::PieceGroupKey(_)
                | Self::WrapCoins(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_)
                | Self::RawSingleUse(_) => Choice::from(0_u8),
            },
            Self::IssuanceSecret(lhs) => match other {
                Self::IssuanceSecret(rhs) => lhs.ct_eq(rhs),
                Self::DeploymentAllocation(_)
                | Self::EncapsulatedKey(_)
                | Self::PieceGroupKey(_)
                | Self::WrapCoins(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_)
                | Self::RawSingleUse(_) => Choice::from(0_u8),
            },
            Self::EncapsulatedKey(lhs) => match other {
                Self::EncapsulatedKey(rhs) => lhs.ct_eq(rhs),
                Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::PieceGroupKey(_)
                | Self::WrapCoins(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_)
                | Self::RawSingleUse(_) => Choice::from(0_u8),
            },
            Self::PieceGroupKey(lhs) => match other {
                Self::PieceGroupKey(rhs) => lhs.ct_eq(rhs),
                Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::EncapsulatedKey(_)
                | Self::WrapCoins(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_)
                | Self::RawSingleUse(_) => Choice::from(0_u8),
            },
            Self::WrapCoins(lhs) => match other {
                Self::WrapCoins(rhs) => lhs.ct_eq(rhs),
                Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::EncapsulatedKey(_)
                | Self::PieceGroupKey(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_)
                | Self::RawSingleUse(_) => Choice::from(0_u8),
            },
            Self::SignedIntent(lhs) => match other {
                Self::SignedIntent(rhs) => lhs.ct_eq(rhs),
                Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::EncapsulatedKey(_)
                | Self::PieceGroupKey(_)
                | Self::WrapCoins(_)
                | Self::ClaimVoucher(_)
                | Self::RawSingleUse(_) => Choice::from(0_u8),
            },
            Self::ClaimVoucher(lhs) => match other {
                Self::ClaimVoucher(rhs) => lhs.ct_eq(rhs),
                Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::EncapsulatedKey(_)
                | Self::PieceGroupKey(_)
                | Self::WrapCoins(_)
                | Self::SignedIntent(_)
                | Self::RawSingleUse(_) => Choice::from(0_u8),
            },
            Self::RawSingleUse(lhs) => match other {
                Self::RawSingleUse(rhs) => lhs.ct_eq(rhs),
                Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::EncapsulatedKey(_)
                | Self::PieceGroupKey(_)
                | Self::WrapCoins(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_) => Choice::from(0_u8),
            },
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PublishStageSingleUseInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PublishStageSingleUseInput {}

impl PublishStageRefusalDetail {
    /// Projects this refusal detail onto its closed [`PublishStageRefusalDetailKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> PublishStageRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => PublishStageRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => {
                PublishStageRefusalDetailKind::UnselectedIdentifier
            }
            Self::ReplayedFailure { .. } => PublishStageRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict => PublishStageRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => PublishStageRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                PublishStageRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
            Self::PublisherAuthorityRejected { .. } => {
                PublishStageRefusalDetailKind::PublisherAuthorityRejected
            }
            Self::MissingDayOnePqKeyCommitment { .. } => {
                PublishStageRefusalDetailKind::MissingDayOnePqKeyCommitment
            }
            Self::DeploymentMetadataRegistrationRefused { .. } => {
                PublishStageRefusalDetailKind::DeploymentMetadataRegistrationRefused
            }
            Self::EscrowPublisherRightsForbidden { .. } => {
                PublishStageRefusalDetailKind::EscrowPublisherRightsForbidden
            }
            Self::EscrowMaintainerCommitmentForbidden => {
                PublishStageRefusalDetailKind::EscrowMaintainerCommitmentForbidden
            }
            Self::UpstreamAttestationRefused { .. } => {
                PublishStageRefusalDetailKind::UpstreamAttestationRefused
            }
            Self::ClaimVoucherRejected { .. } => {
                PublishStageRefusalDetailKind::ClaimVoucherRejected
            }
            Self::KeyDerivationPolicyRefused { .. } => {
                PublishStageRefusalDetailKind::KeyDerivationPolicyRefused
            }
            Self::CatalogPolicyRefused { .. } => {
                PublishStageRefusalDetailKind::CatalogPolicyRefused
            }
            Self::ContentTermsRejected { .. } => {
                PublishStageRefusalDetailKind::ContentTermsRejected
            }
        }
    }

    /// Returns whether `disposition` is structurally compatible with this refusal detail (`PC-01`..`PC-03`, `CR-05`, `LC-03`, `LI-01`).
    #[must_use]
    pub const fn admits_disposition(&self, disposition: PublishStageDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch
            | Self::PublisherAuthorityRejected { .. }
            | Self::MissingDayOnePqKeyCommitment { .. }
            | Self::DeploymentMetadataRegistrationRefused { .. }
            | Self::EscrowPublisherRightsForbidden { .. }
            | Self::EscrowMaintainerCommitmentForbidden
            | Self::UpstreamAttestationRefused { .. }
            | Self::ClaimVoucherRejected { .. }
            | Self::KeyDerivationPolicyRefused { .. }
            | Self::CatalogPolicyRefused { .. }
            | Self::ContentTermsRejected { .. } => disposition.permits_single_use_recovery(),
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => match disposition
            {
                PublishStageDisposition::ValueRefusal
                | PublishStageDisposition::SettledPostEffectFailure => true,
                PublishStageDisposition::PreEffectFailure
                | PublishStageDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict => match disposition {
                PublishStageDisposition::ValueRefusal
                | PublishStageDisposition::PreEffectFailure
                | PublishStageDisposition::AmbiguousInFlightFailure => true,
                PublishStageDisposition::SettledPostEffectFailure => false,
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
            | Self::PublisherAuthorityRejected { .. }
            | Self::MissingDayOnePqKeyCommitment { .. }
            | Self::DeploymentMetadataRegistrationRefused { .. }
            | Self::EscrowPublisherRightsForbidden { .. }
            | Self::EscrowMaintainerCommitmentForbidden
            | Self::UpstreamAttestationRefused { .. }
            | Self::ClaimVoucherRejected { .. }
            | Self::KeyDerivationPolicyRefused { .. }
            | Self::CatalogPolicyRefused { .. }
            | Self::ContentTermsRejected { .. } => false,
        }
    }
}

impl Display for PublishStageRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(f, "receipt form refusal on slot {}", expected_slot.name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "unselected publish-stage identifier {}",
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
            Self::PublisherAuthorityRejected { proof_class } => match proof_class {
                Some(class) => write!(
                    f,
                    "explicit publisher authority proof rejected (proof_class={})",
                    class.name()
                ),
                None => f.write_str("explicit publisher authority proof absent or rejected"),
            },
            Self::MissingDayOnePqKeyCommitment { chain_namespace } => write!(
                f,
                "missing mandatory Day-1 pq_key_commitment on chain namespace {}",
                chain_namespace.name()
            ),
            Self::DeploymentMetadataRegistrationRefused { slot } => write!(
                f,
                "deployment metadata registration refused on slot {}",
                slot.name()
            ),
            Self::EscrowPublisherRightsForbidden {
                operation,
                pricing_tier,
            } => write!(
                f,
                "escrow publisher rights forbidden for operation {} and pricing tier {}",
                operation.name(),
                pricing_tier.name()
            ),
            Self::EscrowMaintainerCommitmentForbidden => {
                f.write_str("maintainer key commitment is forbidden on First Finder escrow")
            }
            Self::UpstreamAttestationRefused { presence } => write!(
                f,
                "upstream source attestation refused (presence={})",
                presence.name()
            ),
            Self::ClaimVoucherRejected {
                voucher_form,
                proof_class,
                reason,
            } => write!(
                f,
                "claim voucher rejected (voucher_form={}, proof_class={}, reason={})",
                voucher_form.name(),
                proof_class.name(),
                reason.name()
            ),
            Self::KeyDerivationPolicyRefused {
                lineage,
                kdf_suite,
                reason,
            } => write!(
                f,
                "key derivation policy refused (lineage={}, kdf_suite={}, reason={})",
                lineage.name(),
                kdf_suite.name(),
                reason.name()
            ),
            Self::CatalogPolicyRefused {
                chain_namespace,
                pricing_tier,
                disclosure_mode,
                statement_form,
            } => write!(
                f,
                "catalog policy refused (chain_namespace={}, pricing_tier={}, disclosure_mode={}, statement_form={})",
                chain_namespace.name(),
                pricing_tier.name(),
                disclosure_mode.name(),
                statement_form.name()
            ),
            Self::ContentTermsRejected {
                pricing_tier,
                content_terms_form,
                reason,
            } => match content_terms_form {
                Some(form) => write!(
                    f,
                    "content terms rejected (pricing_tier={}, content_terms_form={}, reason={})",
                    pricing_tier.name(),
                    form.name(),
                    reason.name()
                ),
                None => write!(
                    f,
                    "content terms rejected (pricing_tier={}, content_terms_form=none, reason={})",
                    pricing_tier.name(),
                    reason.name()
                ),
            },
        }
    }
}

impl PublishStagePreEffectRefusalDetail {
    /// Projects this narrowed pre-effect refusal detail onto its closed [`PublishStageRefusalDetailKind`].
    #[must_use]
    pub const fn kind(&self) -> PublishStageRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => PublishStageRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => {
                PublishStageRefusalDetailKind::UnselectedIdentifier
            }
            Self::LiveLeaseConflict => PublishStageRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => PublishStageRefusalDetailKind::KeyPayloadMismatch,
            Self::PublisherAuthorityRejected { .. } => {
                PublishStageRefusalDetailKind::PublisherAuthorityRejected
            }
            Self::MissingDayOnePqKeyCommitment { .. } => {
                PublishStageRefusalDetailKind::MissingDayOnePqKeyCommitment
            }
            Self::DeploymentMetadataRegistrationRefused { .. } => {
                PublishStageRefusalDetailKind::DeploymentMetadataRegistrationRefused
            }
            Self::EscrowPublisherRightsForbidden { .. } => {
                PublishStageRefusalDetailKind::EscrowPublisherRightsForbidden
            }
            Self::EscrowMaintainerCommitmentForbidden => {
                PublishStageRefusalDetailKind::EscrowMaintainerCommitmentForbidden
            }
            Self::UpstreamAttestationRefused { .. } => {
                PublishStageRefusalDetailKind::UpstreamAttestationRefused
            }
            Self::ClaimVoucherRejected { .. } => {
                PublishStageRefusalDetailKind::ClaimVoucherRejected
            }
            Self::KeyDerivationPolicyRefused { .. } => {
                PublishStageRefusalDetailKind::KeyDerivationPolicyRefused
            }
            Self::CatalogPolicyRefused { .. } => {
                PublishStageRefusalDetailKind::CatalogPolicyRefused
            }
            Self::ContentTermsRejected { .. } => {
                PublishStageRefusalDetailKind::ContentTermsRejected
            }
        }
    }

    /// Widens this narrowed pre-effect refusal detail verbatim into [`PublishStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> PublishStageRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                PublishStageRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                PublishStageRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => PublishStageRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => PublishStageRefusalDetail::KeyPayloadMismatch,
            Self::PublisherAuthorityRejected { proof_class } => {
                PublishStageRefusalDetail::PublisherAuthorityRejected { proof_class }
            }
            Self::MissingDayOnePqKeyCommitment { chain_namespace } => {
                PublishStageRefusalDetail::MissingDayOnePqKeyCommitment { chain_namespace }
            }
            Self::DeploymentMetadataRegistrationRefused { slot } => {
                PublishStageRefusalDetail::DeploymentMetadataRegistrationRefused { slot }
            }
            Self::EscrowPublisherRightsForbidden {
                operation,
                pricing_tier,
            } => PublishStageRefusalDetail::EscrowPublisherRightsForbidden {
                operation,
                pricing_tier,
            },
            Self::EscrowMaintainerCommitmentForbidden => {
                PublishStageRefusalDetail::EscrowMaintainerCommitmentForbidden
            }
            Self::UpstreamAttestationRefused { presence } => {
                PublishStageRefusalDetail::UpstreamAttestationRefused { presence }
            }
            Self::ClaimVoucherRejected {
                voucher_form,
                proof_class,
                reason,
            } => PublishStageRefusalDetail::ClaimVoucherRejected {
                voucher_form,
                proof_class,
                reason,
            },
            Self::KeyDerivationPolicyRefused {
                lineage,
                kdf_suite,
                reason,
            } => PublishStageRefusalDetail::KeyDerivationPolicyRefused {
                lineage,
                kdf_suite,
                reason,
            },
            Self::CatalogPolicyRefused {
                chain_namespace,
                pricing_tier,
                disclosure_mode,
                statement_form,
            } => PublishStageRefusalDetail::CatalogPolicyRefused {
                chain_namespace,
                pricing_tier,
                disclosure_mode,
                statement_form,
            },
            Self::ContentTermsRejected {
                pricing_tier,
                content_terms_form,
                reason,
            } => PublishStageRefusalDetail::ContentTermsRejected {
                pricing_tier,
                content_terms_form,
                reason,
            },
        }
    }
}

impl Display for PublishStagePreEffectRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.clone().into_refusal_detail(), f)
    }
}

impl PublishStageSettledRefusalDetail {
    /// Projects this narrowed settled refusal detail onto its closed [`PublishStageRefusalDetailKind`].
    #[must_use]
    pub const fn kind(&self) -> PublishStageRefusalDetailKind {
        match self {
            Self::ReplayedFailure { .. } => PublishStageRefusalDetailKind::ReplayedFailure,
            Self::AlreadyClaimedSingleUseOutput => {
                PublishStageRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Widens this narrowed settled refusal detail verbatim into [`PublishStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> PublishStageRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => {
                PublishStageRefusalDetail::ReplayedFailure { outcome }
            }
            Self::AlreadyClaimedSingleUseOutput => {
                PublishStageRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl Display for PublishStageSettledRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed settled-failure observation (record_version={}, settled_at_unix_millis={})",
                outcome.record_version().name(),
                outcome.settled_at_unix_millis()
            ),
            Self::AlreadyClaimedSingleUseOutput => {
                f.write_str("single-use output was already claimed")
            }
        }
    }
}
