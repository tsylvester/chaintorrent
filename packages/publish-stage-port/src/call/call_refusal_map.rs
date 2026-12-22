//! Exhaustive translation from [`PublishStageCompositionRefusal`] into concrete-independent pre-effect refusal details, capabilities, and safe recovery actions for [`super`].

use crate::acceptance::PublishStageCompositionRefusal;
use crate::declaration::{PublishStageInputSlotRole, PublishStagePlanParams};
use crate::error::{
    ContentTermsRejectionReason, KeyHierarchyRejectionReason, PublishStageFailedCapability,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
};

pub(super) struct MappedPreEffectRefusal {
    pub(super) failed_capability: PublishStageFailedCapability,
    pub(super) recovery_action: PublishStageRecoveryAction,
    pub(super) detail: PublishStagePreEffectRefusalDetail,
}

pub(super) fn map_composition_refusal(
    plan_params: &PublishStagePlanParams,
    refusal: PublishStageCompositionRefusal,
) -> MappedPreEffectRefusal {
    match refusal {
        PublishStageCompositionRefusal::ChainNamespaceNotAccepted { chain_namespace } => {
            MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::CatalogPolicyAdmission,
                recovery_action: PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
                detail: PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                    chain_namespace,
                    pricing_tier: plan_params.catalog_pricing_tier(),
                    disclosure_mode: plan_params.plaintext_disclosure_mode(),
                    statement_form: plan_params.compatibility_statement_form(),
                },
            }
        }
        PublishStageCompositionRefusal::PricingTierNotAccepted { pricing_tier }
        | PublishStageCompositionRefusal::UnexpectedPaymentAssetForZeroPriceTier {
            pricing_tier,
            actual_form: _,
        }
        | PublishStageCompositionRefusal::MissingPaymentAssetForPricedTier { pricing_tier }
        | PublishStageCompositionRefusal::NonCaip19PaymentAssetRefused {
            pricing_tier,
            actual_form: _,
        } => MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::CatalogPolicyAdmission,
            recovery_action: PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            detail: PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: plan_params.chain_namespace(),
                pricing_tier,
                disclosure_mode: plan_params.plaintext_disclosure_mode(),
                statement_form: plan_params.compatibility_statement_form(),
            },
        },
        PublishStageCompositionRefusal::DisclosureModeNotAccepted { disclosure_mode }
        | PublishStageCompositionRefusal::PlaintextDisclosureModeMismatch {
            expected_mode: _,
            actual_mode: disclosure_mode,
        } => MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::CatalogPolicyAdmission,
            recovery_action: PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            detail: PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: plan_params.chain_namespace(),
                pricing_tier: plan_params.catalog_pricing_tier(),
                disclosure_mode,
                statement_form: plan_params.compatibility_statement_form(),
            },
        },
        PublishStageCompositionRefusal::StatementFormNotAccepted { statement_form }
        | PublishStageCompositionRefusal::CompatibilityStatementFormMismatch {
            expected_form: _,
            actual_form: statement_form,
        }
        | PublishStageCompositionRefusal::ReleaseSetDisallowsStatementForm {
            release_set_form: _,
            statement_form,
        } => MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::CatalogPolicyAdmission,
            recovery_action: PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            detail: PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: plan_params.chain_namespace(),
                pricing_tier: plan_params.catalog_pricing_tier(),
                disclosure_mode: plan_params.plaintext_disclosure_mode(),
                statement_form,
            },
        },
        PublishStageCompositionRefusal::ContentTermsFormNotAccepted { content_terms_form }
        | PublishStageCompositionRefusal::ContentTermsFormMismatch {
            expected_form: _,
            actual_form: content_terms_form,
        } => MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::ContentTermsBinding,
            recovery_action: PublishStageRecoveryAction::AttachCompliantContentTermsAndRetry,
            detail: PublishStagePreEffectRefusalDetail::ContentTermsRejected {
                pricing_tier: plan_params.catalog_pricing_tier(),
                content_terms_form: Some(content_terms_form),
                reason: ContentTermsRejectionReason::PolicyIncompatibleWithTier,
            },
        },
        PublishStageCompositionRefusal::KeyLineageNotAccepted { lineage } => {
            MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::PublisherKeyDerivation,
                recovery_action: PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
                detail: PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                    lineage,
                    kdf_suite: plan_params.key_hierarchy_form().kdf_suite(),
                    reason: KeyHierarchyRejectionReason::LineagePostureConflict,
                },
            }
        }
        PublishStageCompositionRefusal::KdfSuiteNotAccepted { kdf_suite } => {
            MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::PublisherKeyDerivation,
                recovery_action: PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
                detail: PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                    lineage: plan_params.key_hierarchy_form().lineage(),
                    kdf_suite,
                    reason: KeyHierarchyRejectionReason::DisallowedKdfForSuite,
                },
            }
        }
        PublishStageCompositionRefusal::PublisherSeedFormMismatch {
            expected_form,
            actual_form,
        } => match (expected_form, actual_form) {
            (Some(_), None) => MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::PublisherKeyDerivation,
                recovery_action: PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
                detail: PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                    lineage: plan_params.key_hierarchy_form().lineage(),
                    kdf_suite: plan_params.key_hierarchy_form().kdf_suite(),
                    reason: KeyHierarchyRejectionReason::MissingDerivationSeed,
                },
            },
            (None, Some(_)) => MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::PublisherKeyDerivation,
                recovery_action: PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
                detail: PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                    lineage: plan_params.key_hierarchy_form().lineage(),
                    kdf_suite: plan_params.key_hierarchy_form().kdf_suite(),
                    reason: KeyHierarchyRejectionReason::UnexpectedDerivationSeed,
                },
            },
            (Some(_), Some(_)) | (None, None) => MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::ReceiptValidation,
                recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PublishStageInputSlotRole::PublisherDerivationSecret,
                },
            },
        },
        PublishStageCompositionRefusal::MissingPublisherAuthorityProofClass { operation: _ } => {
            MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::PublisherAuthorityVerification,
                recovery_action: PublishStageRecoveryAction::ObtainValidPublisherAuthorityProof,
                detail: PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected {
                    proof_class: None,
                },
            }
        }
        PublishStageCompositionRefusal::AuthorityProofClassNotAccepted { proof_class } => {
            MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::PublisherAuthorityVerification,
                recovery_action: PublishStageRecoveryAction::ObtainValidPublisherAuthorityProof,
                detail: PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected {
                    proof_class: Some(proof_class),
                },
            }
        }
        PublishStageCompositionRefusal::NonInitialPqKeyCommitmentForm { actual_form: _ } => {
            MappedPreEffectRefusal {
                failed_capability: PublishStageFailedCapability::MetadataAndSidecarRegistration,
                recovery_action: PublishStageRecoveryAction::RegisterDayOnePqKeyCommitmentAndRetry,
                detail: PublishStagePreEffectRefusalDetail::MissingDayOnePqKeyCommitment {
                    chain_namespace: plan_params.chain_namespace(),
                },
            }
        }
        PublishStageCompositionRefusal::UnexpectedPublisherAuthorityProofForEscrow {
            operation,
            proof_class: _,
        }
        | PublishStageCompositionRefusal::UnexpectedClaimVoucherForEscrow {
            operation,
            voucher_form: _,
        } => MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::EscrowClosureBootstrap,
            recovery_action:
                PublishStageRecoveryAction::SubmitEscrowDeploymentWithoutPublisherRights,
            detail: PublishStagePreEffectRefusalDetail::EscrowPublisherRightsForbidden {
                operation,
                pricing_tier: plan_params.catalog_pricing_tier(),
            },
        },
        PublishStageCompositionRefusal::OperationNotAccepted { .. }
        | PublishStageCompositionRefusal::FinalityModeNotDeclared { .. }
        | PublishStageCompositionRefusal::CrashRepetitionNotAdmitted { .. }
        | PublishStageCompositionRefusal::InvalidForwardExecutionScope { .. }
        | PublishStageCompositionRefusal::RequiredInnerFamilyMissing { .. }
        | PublishStageCompositionRefusal::Declaration(_) => {
            receipt_refusal(PublishStageInputSlotRole::DeploymentAllocation)
        }
        PublishStageCompositionRefusal::CredentialFormNotAccepted { .. }
        | PublishStageCompositionRefusal::CredentialFormMismatch { .. }
        | PublishStageCompositionRefusal::SidecarWrapSuiteMismatch { .. } => {
            receipt_refusal(PublishStageInputSlotRole::CredentialAndSidecar)
        }
        PublishStageCompositionRefusal::ClosureModeNotAccepted { .. }
        | PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity {
            ..
        } => receipt_refusal(PublishStageInputSlotRole::DependencyClosurePlan),
        PublishStageCompositionRefusal::CounterLayoutMismatch { .. }
        | PublishStageCompositionRefusal::GroupIndexFormMismatch { .. } => {
            receipt_refusal(PublishStageInputSlotRole::PieceGeometry)
        }
        PublishStageCompositionRefusal::DisallowedCommitmentSchemeForCapability { .. } => {
            receipt_refusal(PublishStageInputSlotRole::MerkleCommitments)
        }
        PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch { slot, .. }
        | PublishStageCompositionRefusal::SwarmLocatorFormNotAccepted { slot, .. } => {
            receipt_refusal(slot)
        }
        PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted { .. }
        | PublishStageCompositionRefusal::SignedIntentFormMismatch { .. }
        | PublishStageCompositionRefusal::SignedIntentFormNotAccepted { .. }
        | PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain { .. } => {
            receipt_refusal(PublishStageInputSlotRole::SignedIntentAndLocators)
        }
        PublishStageCompositionRefusal::DeliveryStatementDisallowsMintIssuance { .. } => {
            receipt_refusal(PublishStageInputSlotRole::EnvelopeAndDelivery)
        }
        PublishStageCompositionRefusal::ClaimVoucherFormMismatch { .. }
        | PublishStageCompositionRefusal::ClaimVoucherFormNotAccepted { .. } => {
            receipt_refusal(PublishStageInputSlotRole::PublisherAuthorityProof)
        }
    }
}

pub(super) const fn receipt_refusal(
    expected_slot: PublishStageInputSlotRole,
) -> MappedPreEffectRefusal {
    MappedPreEffectRefusal {
        failed_capability: PublishStageFailedCapability::ReceiptValidation,
        recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        detail: PublishStagePreEffectRefusalDetail::ReceiptFormRefusal { expected_slot },
    }
}
