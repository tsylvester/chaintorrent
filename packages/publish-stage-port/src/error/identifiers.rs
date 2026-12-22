//! `ALL` arrays, canonical lowercase snake-case spellings, boundary text admissions, disposition recovery gating, safe recovery guidance, single-use input slot projections, and narrowed disposition widenings for [`super`].

use crate::declaration::PublishStageInputSlotRole;

use super::interface::{
    ClaimVoucherRejectionReason, ClaimVoucherRejectionReasonAdmissionReturn,
    ContentTermsRejectionReason, ContentTermsRejectionReasonAdmissionReturn,
    KeyHierarchyRejectionReason, KeyHierarchyRejectionReasonAdmissionReturn,
    PublishStageDisposition, PublishStageDispositionAdmissionReturn, PublishStageErrorDomain,
    PublishStageErrorDomainAdmissionReturn, PublishStageErrorValidationError,
    PublishStageFailedCapability, PublishStageFailedCapabilityAdmissionReturn,
    PublishStagePostEffectDisposition, PublishStagePreEffectDisposition,
    PublishStageRecoveryAction, PublishStageRecoveryActionAdmissionReturn,
    PublishStageRefusalDetailKind, PublishStageRefusalDetailKindAdmissionReturn,
    PublishStageSettledOrValueDisposition, PublishStageSingleUseInputKind,
    PublishStageSingleUseInputKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PublishStageErrorDomain,
    name: &str,
) -> Result<T, PublishStageErrorValidationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(PublishStageErrorValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

macro_rules! impl_try_from_str {
    ($ty:ty, $ret:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = PublishStageErrorValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }
    };
}

impl PublishStageErrorDomain {
    /// Complete ordered array of all `9` closed [`PublishStageErrorDomain`] variants.
    pub const ALL: [Self; 9] = [
        Self::Domain,
        Self::Disposition,
        Self::FailedCapability,
        Self::RecoveryAction,
        Self::RefusalDetailKind,
        Self::ClaimVoucherRejectionReason,
        Self::KeyHierarchyRejectionReason,
        Self::ContentTermsRejectionReason,
        Self::SingleUseInputKind,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
            Self::RefusalDetailKind => "refusal_detail_kind",
            Self::ClaimVoucherRejectionReason => "claim_voucher_rejection_reason",
            Self::KeyHierarchyRejectionReason => "key_hierarchy_rejection_reason",
            Self::ContentTermsRejectionReason => "content_terms_rejection_reason",
            Self::SingleUseInputKind => "single_use_input_kind",
        }
    }

    /// Admits boundary text into [`PublishStageErrorDomain`].
    pub fn try_from_name(name: &str) -> PublishStageErrorDomainAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::Domain,
            name,
        )
    }
}

impl_try_from_str!(
    PublishStageErrorDomain,
    PublishStageErrorDomainAdmissionReturn
);

impl PublishStageDisposition {
    /// Complete ordered array of all `4` closed [`PublishStageDisposition`] variants.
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

    /// Admits boundary text into [`PublishStageDisposition`].
    pub fn try_from_name(name: &str) -> PublishStageDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::Disposition,
            name,
        )
    }

    /// Returns `true` solely on `ValueRefusal` and `PreEffectFailure` where unconsumed single-use publisher inputs may return by move (`PC-01`..`PC-03`, `CR-05`).
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl_try_from_str!(
    PublishStageDisposition,
    PublishStageDispositionAdmissionReturn
);

impl PublishStageFailedCapability {
    /// Complete ordered array of all `10` closed [`PublishStageFailedCapability`] variants.
    pub const ALL: [Self; 10] = [
        Self::FamilyDispatch,
        Self::ReceiptValidation,
        Self::PublisherAuthorityVerification,
        Self::PublisherKeyDerivation,
        Self::CatalogPolicyAdmission,
        Self::ContentTermsBinding,
        Self::EscrowClosureBootstrap,
        Self::MetadataAndSidecarRegistration,
        Self::DynamicPricingAndMinting,
        Self::IdempotencyCustody,
    ];

    /// Total canonical lowercase snake-case spelling for this failed capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FamilyDispatch => "family_dispatch",
            Self::ReceiptValidation => "receipt_validation",
            Self::PublisherAuthorityVerification => "publisher_authority_verification",
            Self::PublisherKeyDerivation => "publisher_key_derivation",
            Self::CatalogPolicyAdmission => "catalog_policy_admission",
            Self::ContentTermsBinding => "content_terms_binding",
            Self::EscrowClosureBootstrap => "escrow_closure_bootstrap",
            Self::MetadataAndSidecarRegistration => "metadata_and_sidecar_registration",
            Self::DynamicPricingAndMinting => "dynamic_pricing_and_minting",
            Self::IdempotencyCustody => "idempotency_custody",
        }
    }

    /// Admits boundary text into [`PublishStageFailedCapability`].
    pub fn try_from_name(name: &str) -> PublishStageFailedCapabilityAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::FailedCapability,
            name,
        )
    }
}

impl_try_from_str!(
    PublishStageFailedCapability,
    PublishStageFailedCapabilityAdmissionReturn
);

impl PublishStageRecoveryAction {
    /// Complete ordered array of all `10` closed [`PublishStageRecoveryAction`] variants.
    pub const ALL: [Self; 10] = [
        Self::AlignPlanDeclarationAndRetry,
        Self::ObtainValidPublisherAuthorityProof,
        Self::VerifyPublisherDerivationSeedAndSuite,
        Self::SelectAdmittedCatalogPolicyOrChainPq,
        Self::AttachCompliantContentTermsAndRetry,
        Self::SubmitEscrowDeploymentWithoutPublisherRights,
        Self::ProvideFreshClaimVoucherAndNonce,
        Self::RegisterDayOnePqKeyCommitmentAndRetry,
        Self::ReconcileInFlightPublicationLease,
        Self::InspectMemberDiagnosticsAndEscalate,
    ];

    /// Total canonical lowercase snake-case spelling for this safe recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlignPlanDeclarationAndRetry => "align_plan_declaration_and_retry",
            Self::ObtainValidPublisherAuthorityProof => "obtain_valid_publisher_authority_proof",
            Self::VerifyPublisherDerivationSeedAndSuite => {
                "verify_publisher_derivation_seed_and_suite"
            }
            Self::SelectAdmittedCatalogPolicyOrChainPq => {
                "select_admitted_catalog_policy_or_chain_pq"
            }
            Self::AttachCompliantContentTermsAndRetry => "attach_compliant_content_terms_and_retry",
            Self::SubmitEscrowDeploymentWithoutPublisherRights => {
                "submit_escrow_deployment_without_publisher_rights"
            }
            Self::ProvideFreshClaimVoucherAndNonce => "provide_fresh_claim_voucher_and_nonce",
            Self::RegisterDayOnePqKeyCommitmentAndRetry => {
                "register_day_one_pq_key_commitment_and_retry"
            }
            Self::ReconcileInFlightPublicationLease => "reconcile_in_flight_publication_lease",
            Self::InspectMemberDiagnosticsAndEscalate => "inspect_member_diagnostics_and_escalate",
        }
    }

    /// Admits boundary text into [`PublishStageRecoveryAction`].
    pub fn try_from_name(name: &str) -> PublishStageRecoveryActionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::RecoveryAction,
            name,
        )
    }

    /// Emits a concrete-independent, secret-free, actionable safe recovery instruction (`XA-04`).
    #[must_use]
    pub const fn guidance_message(self) -> &'static str {
        match self {
            Self::AlignPlanDeclarationAndRetry => {
                "Align plan parameters, receipts, and member declarations with admitted compatibility forms, then retry."
            }
            Self::ObtainValidPublisherAuthorityProof => {
                "Obtain and present a verified explicit publisher authority proof for the target asset, then retry."
            }
            Self::VerifyPublisherDerivationSeedAndSuite => {
                "Verify the publisher derivation seed bounds, key-derivation lineage posture, and suite-admitted KDF alignment, then retry."
            }
            Self::SelectAdmittedCatalogPolicyOrChainPq => {
                "Select an admitted launch-stage Base public or project-dogfood catalog tier, or target Chain_PQ for general or confidential catalogs."
            }
            Self::AttachCompliantContentTermsAndRetry => {
                "Attach a valid LI-01 ContentTermsProduct satisfying the selected catalog tier and package obligations, then retry."
            }
            Self::SubmitEscrowDeploymentWithoutPublisherRights => {
                "Submit the First Finder escrow deployment at $0.00 public without explicit publisher rights or maintainer key commitments."
            }
            Self::ProvideFreshClaimVoucherAndNonce => {
                "Provide a valid, unexpired CT-CLAIM-VOUCHER-V1 claim voucher bound to the target registry and claimant with an unspent voucher_nonce."
            }
            Self::RegisterDayOnePqKeyCommitmentAndRetry => {
                "Register the mandatory Day-1 bytes64 pq_key_commitment for explicit publishing on Base, then retry."
            }
            Self::ReconcileInFlightPublicationLease => {
                "Reconcile the in-flight or lapsed publication lease via publish-stage-port::reconcile before initiating another attempt."
            }
            Self::InspectMemberDiagnosticsAndEscalate => {
                "Inspect structured concrete member diagnostics and escalate to operations without weakening publication checks."
            }
        }
    }
}

impl_try_from_str!(
    PublishStageRecoveryAction,
    PublishStageRecoveryActionAdmissionReturn
);

impl PublishStageRefusalDetailKind {
    /// Complete ordered array of all `16` closed [`PublishStageRefusalDetailKind`] variants.
    pub const ALL: [Self; 16] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
        Self::PublisherAuthorityRejected,
        Self::MissingDayOnePqKeyCommitment,
        Self::DeploymentMetadataRegistrationRefused,
        Self::EscrowPublisherRightsForbidden,
        Self::EscrowMaintainerCommitmentForbidden,
        Self::UpstreamAttestationRefused,
        Self::ClaimVoucherRejected,
        Self::KeyDerivationPolicyRefused,
        Self::CatalogPolicyRefused,
        Self::ContentTermsRejected,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal detail discriminant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::PublisherAuthorityRejected => "publisher_authority_rejected",
            Self::MissingDayOnePqKeyCommitment => "missing_day_one_pq_key_commitment",
            Self::DeploymentMetadataRegistrationRefused => {
                "deployment_metadata_registration_refused"
            }
            Self::EscrowPublisherRightsForbidden => "escrow_publisher_rights_forbidden",
            Self::EscrowMaintainerCommitmentForbidden => "escrow_maintainer_commitment_forbidden",
            Self::UpstreamAttestationRefused => "upstream_attestation_refused",
            Self::ClaimVoucherRejected => "claim_voucher_rejected",
            Self::KeyDerivationPolicyRefused => "key_derivation_policy_refused",
            Self::CatalogPolicyRefused => "catalog_policy_refused",
            Self::ContentTermsRejected => "content_terms_rejected",
        }
    }

    /// Admits boundary text into [`PublishStageRefusalDetailKind`].
    pub fn try_from_name(name: &str) -> PublishStageRefusalDetailKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::RefusalDetailKind,
            name,
        )
    }
}

impl_try_from_str!(
    PublishStageRefusalDetailKind,
    PublishStageRefusalDetailKindAdmissionReturn
);

impl ClaimVoucherRejectionReason {
    /// Complete ordered array of all `5` closed [`ClaimVoucherRejectionReason`] variants.
    pub const ALL: [Self; 5] = [
        Self::InvalidSignature,
        Self::NonceAlreadySpent,
        Self::ExpiredOrNotYetValid,
        Self::BindingTargetMismatch,
        Self::InsufficientProofStrength,
    ];

    /// Total canonical lowercase snake-case spelling for this voucher rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidSignature => "invalid_signature",
            Self::NonceAlreadySpent => "nonce_already_spent",
            Self::ExpiredOrNotYetValid => "expired_or_not_yet_valid",
            Self::BindingTargetMismatch => "binding_target_mismatch",
            Self::InsufficientProofStrength => "insufficient_proof_strength",
        }
    }

    /// Admits boundary text into [`ClaimVoucherRejectionReason`].
    pub fn try_from_name(name: &str) -> ClaimVoucherRejectionReasonAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::ClaimVoucherRejectionReason,
            name,
        )
    }
}

impl_try_from_str!(
    ClaimVoucherRejectionReason,
    ClaimVoucherRejectionReasonAdmissionReturn
);

impl KeyHierarchyRejectionReason {
    /// Complete ordered array of all `5` closed [`KeyHierarchyRejectionReason`] variants.
    pub const ALL: [Self; 5] = [
        Self::LineagePostureConflict,
        Self::MissingDerivationSeed,
        Self::UnexpectedDerivationSeed,
        Self::DisallowedKdfForSuite,
        Self::NonUniqueDeploymentAllocation,
    ];

    /// Total canonical lowercase snake-case spelling for this key-hierarchy rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LineagePostureConflict => "lineage_posture_conflict",
            Self::MissingDerivationSeed => "missing_derivation_seed",
            Self::UnexpectedDerivationSeed => "unexpected_derivation_seed",
            Self::DisallowedKdfForSuite => "disallowed_kdf_for_suite",
            Self::NonUniqueDeploymentAllocation => "non_unique_deployment_allocation",
        }
    }

    /// Admits boundary text into [`KeyHierarchyRejectionReason`].
    pub fn try_from_name(name: &str) -> KeyHierarchyRejectionReasonAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::KeyHierarchyRejectionReason,
            name,
        )
    }
}

impl_try_from_str!(
    KeyHierarchyRejectionReason,
    KeyHierarchyRejectionReasonAdmissionReturn
);

impl ContentTermsRejectionReason {
    /// Complete ordered array of all `4` closed [`ContentTermsRejectionReason`] variants.
    pub const ALL: [Self; 4] = [
        Self::AbsentTermsRecord,
        Self::PolicyIncompatibleWithTier,
        Self::MissingProjectEntitlementObligation,
        Self::MissingProjectDistributionLicenseObligation,
    ];

    /// Total canonical lowercase snake-case spelling for this content-terms rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AbsentTermsRecord => "absent_terms_record",
            Self::PolicyIncompatibleWithTier => "policy_incompatible_with_tier",
            Self::MissingProjectEntitlementObligation => "missing_project_entitlement_obligation",
            Self::MissingProjectDistributionLicenseObligation => {
                "missing_project_distribution_license_obligation"
            }
        }
    }

    /// Admits boundary text into [`ContentTermsRejectionReason`].
    pub fn try_from_name(name: &str) -> ContentTermsRejectionReasonAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::ContentTermsRejectionReason,
            name,
        )
    }
}

impl_try_from_str!(
    ContentTermsRejectionReason,
    ContentTermsRejectionReasonAdmissionReturn
);

impl PublishStageSingleUseInputKind {
    /// Complete ordered array of all `8` closed [`PublishStageSingleUseInputKind`] variants.
    pub const ALL: [Self; 8] = [
        Self::DeploymentAllocation,
        Self::IssuanceSecret,
        Self::EncapsulatedKey,
        Self::PieceGroupKey,
        Self::WrapCoins,
        Self::SignedIntent,
        Self::ClaimVoucher,
        Self::RawSingleUse,
    ];

    /// Total canonical lowercase snake-case spelling for this single-use input kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentAllocation => "deployment_allocation",
            Self::IssuanceSecret => "issuance_secret",
            Self::EncapsulatedKey => "encapsulated_key",
            Self::PieceGroupKey => "piece_group_key",
            Self::WrapCoins => "wrap_coins",
            Self::SignedIntent => "signed_intent",
            Self::ClaimVoucher => "claim_voucher",
            Self::RawSingleUse => "raw_single_use",
        }
    }

    /// Admits boundary text into [`PublishStageSingleUseInputKind`].
    pub fn try_from_name(name: &str) -> PublishStageSingleUseInputKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageErrorDomain::SingleUseInputKind,
            name,
        )
    }

    /// Maps each single-use input kind onto its owning [`PublishStageInputSlotRole`] from [`crate::declaration`].
    #[must_use]
    pub const fn slot_role(self) -> PublishStageInputSlotRole {
        match self {
            Self::DeploymentAllocation => PublishStageInputSlotRole::DeploymentAllocation,
            Self::IssuanceSecret | Self::EncapsulatedKey | Self::PieceGroupKey => {
                PublishStageInputSlotRole::CredentialAndSidecar
            }
            Self::WrapCoins => PublishStageInputSlotRole::EnvelopeAndDelivery,
            Self::SignedIntent => PublishStageInputSlotRole::SignedIntentAndLocators,
            Self::ClaimVoucher => PublishStageInputSlotRole::PublisherAuthorityProof,
            Self::RawSingleUse => PublishStageInputSlotRole::PublisherDerivationSecret,
        }
    }
}

impl_try_from_str!(
    PublishStageSingleUseInputKind,
    PublishStageSingleUseInputKindAdmissionReturn
);

impl PublishStagePreEffectDisposition {
    /// Complete ordered array of both closed [`PublishStagePreEffectDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Widens this pre-effect disposition onto [`PublishStageDisposition`].
    #[must_use]
    pub const fn to_disposition(self) -> PublishStageDisposition {
        match self {
            Self::ValueRefusal => PublishStageDisposition::ValueRefusal,
            Self::PreEffectFailure => PublishStageDisposition::PreEffectFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling matching [`Self::to_disposition`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.to_disposition().name()
    }
}

impl PublishStagePostEffectDisposition {
    /// Complete ordered array of both closed [`PublishStagePostEffectDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Widens this post-effect disposition onto [`PublishStageDisposition`].
    #[must_use]
    pub const fn to_disposition(self) -> PublishStageDisposition {
        match self {
            Self::SettledPostEffect => PublishStageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => PublishStageDisposition::AmbiguousInFlightFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling matching [`Self::to_disposition`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.to_disposition().name()
    }
}

impl PublishStageSettledOrValueDisposition {
    /// Complete ordered array of both closed [`PublishStageSettledOrValueDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffect];

    /// Widens this settled-or-value disposition onto [`PublishStageDisposition`].
    #[must_use]
    pub const fn to_disposition(self) -> PublishStageDisposition {
        match self {
            Self::ValueRefusal => PublishStageDisposition::ValueRefusal,
            Self::SettledPostEffect => PublishStageDisposition::SettledPostEffectFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling matching [`Self::to_disposition`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.to_disposition().name()
    }
}
