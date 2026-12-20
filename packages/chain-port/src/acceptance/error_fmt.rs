//! Secret-free `std::fmt::Display` and `std::error::Error::source` implementations for [`ChainCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::MerkleRootForm;
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface::ChainCompositionRefusal;

fn format_merkle_root_form(form: MerkleRootForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    match form {
        MerkleRootForm::PlaintextPublic { codec_kind } => {
            write!(f, "{}:public:{}", form.role().name(), codec_kind.name())
        }
        MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => write!(
            f,
            "{}:keyed:{}:{}",
            form.role().name(),
            scheme_id.name(),
            codec_kind.name()
        ),
        MerkleRootForm::PlaintextAbsent { codec_kind } => {
            write!(f, "{}:absent:{}", form.role().name(), codec_kind.name())
        }
        MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        }
        | MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        } => write!(
            f,
            "{}:{}:{}",
            form.role().name(),
            scheme_id.name(),
            codec_kind.name()
        ),
        MerkleRootForm::ClaimSet { codec_kind } => {
            write!(f, "{}:{}", form.role().name(), codec_kind.name())
        }
    }
}

fn format_swarm_locator_form(form: SwarmLocatorForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(
        f,
        "{}:{}:{}:{}",
        form.locator_kind().name(),
        form.scope().name(),
        form.scheme_id().name(),
        form.codec_kind().name()
    )
}

impl Display for ChainCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} u8 wire code: {wire_code}",
                domain.name()
            ),
            Self::SelectedChainDisagreement {
                declared_chain,
                expected_chain,
            } => write!(
                f,
                "selected chain member disagreement: declared {}, expected {}",
                declared_chain.name(),
                expected_chain.name()
            ),
            Self::InputChainDisagreement {
                declared_chain,
                input_chain,
            } => write!(
                f,
                "input chain member disagreement: declared {}, input {}",
                declared_chain.name(),
                input_chain.name()
            ),
            Self::ChainFormsMemberDisagreement {
                slot,
                expected_chain_forms,
                actual_chain_forms,
            } => write!(
                f,
                "chain-forms member disagreement on slot {}: expected {}, actual {}",
                slot.name(),
                expected_chain_forms.name(),
                actual_chain_forms.name()
            ),
            Self::OperationSlotDisagreement {
                plan_operation,
                input_operation,
            } => write!(
                f,
                "operation slot disagreement: plan {}, input {}",
                plan_operation.name(),
                input_operation.name()
            ),
            Self::DisallowedSagaRunExecutionScope { scope_kind } => write!(
                f,
                "disallowed execution scope {} for chain-port invocation",
                scope_kind.name()
            ),
            Self::InadmissibleReadOnlyOutputCustody { actual_mode } => write!(
                f,
                "inadmissible read-only output custody mode {}",
                actual_mode.name()
            ),
            Self::HolderScopeWideningRefused { slot, operation } => write!(
                f,
                "holder access-scope widening refused on slot {} for operation {}",
                slot.name(),
                operation.name()
            ),
            Self::ArchiveReadPermissionDenied { chain } => {
                write!(
                    f,
                    "archive history read permission denied on {}",
                    chain.name()
                )
            }
            Self::AliasNamespaceScopeDenied { chain } => {
                write!(f, "alias namespace read scope denied on {}", chain.name())
            }
            Self::TlsTransportProfileDisagreement {
                expected_profile,
                actual_profile,
            } => write!(
                f,
                "TLS transport profile disagreement: expected {}, actual {}",
                expected_profile.name(),
                actual_profile.name()
            ),
            Self::ChainFormsDeclaration { slot, source } => write!(
                f,
                "chain-forms declaration resolution failed on slot {}: {source}",
                slot.name()
            ),
            Self::ChainFormsAlignmentRefused { slot, source } => write!(
                f,
                "chain-forms alignment refused on slot {}: {source}",
                slot.name()
            ),
            Self::WordLayoutConflict {
                slot,
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "word-layout conflict on slot {}: expected {}, actual {}",
                slot.name(),
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::PrincipalWidthConflict {
                slot,
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "principal-width conflict on slot {}: expected {}, actual {}",
                slot.name(),
                expected_principal_form.name(),
                actual_principal_form.name()
            ),
            Self::EntitlementWidthConflict {
                slot,
                expected_entitlement_form,
                actual_entitlement_form,
            } => write!(
                f,
                "entitlement-width conflict on slot {}: expected {}, actual {}",
                slot.name(),
                expected_entitlement_form.name(),
                actual_entitlement_form.name()
            ),
            Self::PricedDeploymentRequiresSoftOrHigherTier {
                slot,
                attempted_tier,
            } => write!(
                f,
                "priced deployment requires Soft or higher settlement tier on slot {} (attempted {})",
                slot.name(),
                attempted_tier.name()
            ),
            Self::InsufficientSettlementTier {
                slot,
                attempted_tier,
                required_floor,
            } => write!(
                f,
                "insufficient settlement tier {} below floor {} on slot {}",
                attempted_tier.name(),
                required_floor.name(),
                slot.name()
            ),
            Self::InadmissibleHashCardPolicy {
                chain,
                hash_card_form,
                is_priced,
            } => write!(
                f,
                "inadmissible hash-card policy {} on {} (priced={is_priced})",
                hash_card_form.name(),
                chain.name()
            ),
            Self::UnsupportedServiceContentTermsForm {
                chain,
                content_terms_form,
            } => write!(
                f,
                "unsupported service content-terms form {} on {}",
                content_terms_form.name(),
                chain.name()
            ),
            Self::UnsupportedServicePaymentAssetForm {
                chain,
                payment_asset_form,
            } => write!(
                f,
                "unsupported service payment-asset form {} on {}",
                payment_asset_form.name(),
                chain.name()
            ),
            Self::UnsupportedServiceVerifierForm {
                chain,
                verifier_form,
            } => write!(
                f,
                "unsupported service verifier form {} on {}",
                verifier_form.name(),
                chain.name()
            ),
            Self::UnsupportedDeliveryStatementVersion {
                chain,
                statement_version,
            } => write!(
                f,
                "unsupported delivery statement version {} on {}",
                statement_version.name(),
                chain.name()
            ),
            Self::IncompatibleSuiteOrReleaseCapability {
                slot,
                chain,
                release_form,
                statement_form,
            } => write!(
                f,
                "incompatible suite capability {} on {} under {} on slot {}",
                statement_form.name(),
                chain.name(),
                release_form.name(),
                slot.name()
            ),
            Self::InadmissibleCommitmentScheme {
                slot,
                chain,
                scheme_id,
            } => write!(
                f,
                "inadmissible commitment scheme {} on {} on slot {}",
                scheme_id.name(),
                chain.name(),
                slot.name()
            ),
            Self::InadmissibleMerkleCommitmentForm {
                slot,
                chain,
                root_form,
            } => {
                write!(
                    f,
                    "inadmissible Merkle commitment form on {} on slot {}: ",
                    chain.name(),
                    slot.name()
                )?;
                format_merkle_root_form(*root_form, f)
            }
            Self::InadmissibleSwarmLocatorForm {
                slot,
                expected_scope,
                actual_form,
            } => {
                write!(
                    f,
                    "inadmissible swarm-locator form on slot {} (expected scope {}): ",
                    slot.name(),
                    expected_scope.name()
                )?;
                format_swarm_locator_form(*actual_form, f)
            }
            Self::InadmissibleKeyOrAnchorCommitmentForm { slot } => write!(
                f,
                "inadmissible key or anchor commitment form on slot {}",
                slot.name()
            ),
            Self::InadmissibleEnvelopeOrPopForm { slot, chain } => write!(
                f,
                "inadmissible envelope or PoP form on {} on slot {}",
                chain.name(),
                slot.name()
            ),
            Self::IncompatibleDeliveryStatementCollaborators {
                statement_form,
                verifier_form,
                envelope_public_key_form,
            } => write!(
                f,
                "incompatible delivery statement collaborators ({}, {}) for {}",
                verifier_form.name(),
                envelope_public_key_form.name(),
                statement_form.name()
            ),
            Self::InadmissibleProofTransportOperation { chain, slot } => write!(
                f,
                "inadmissible proof-transport operation on {} on slot {}",
                chain.name(),
                slot.name()
            ),
            Self::InadmissibleArchiveEnvelopeSourceOrForm {
                chain,
                source_kind,
                envelope_form,
            } => write!(
                f,
                "inadmissible archive envelope source {} or form {} on {}",
                source_kind.name(),
                envelope_form.name(),
                chain.name()
            ),
            Self::PlanExpectationViolated { slot } => {
                write!(f, "stage plan expectation violated on slot {}", slot.name())
            }
            Self::UnexpectedSingleUseWrapper { operation, slot } => write!(
                f,
                "unexpected single-use wrapper on slot {} for operation {}",
                slot.name(),
                operation.name()
            ),
            Self::SecretMaterialOnPublicChainSlot {
                slot,
                material_kind,
                custody_class,
            } => write!(
                f,
                "secret material ({}:{}) refused on public chain slot {}",
                material_kind.name(),
                custody_class.name(),
                slot.name()
            ),
            Self::InadmissibleSingleUsePublicForm {
                slot,
                expected_material,
                actual_form,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "inadmissible public single-use form {actual_form} on slot {} (expected {} within {min_bytes}..={max_bytes}B)",
                slot.name(),
                expected_material.name()
            ),
        }
    }
}

impl Error for ChainCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ChainFormsDeclaration { source, .. } => Some(source),
            Self::ChainFormsAlignmentRefused { source, .. } => Some(source),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::SelectedChainDisagreement { .. }
            | Self::InputChainDisagreement { .. }
            | Self::ChainFormsMemberDisagreement { .. }
            | Self::OperationSlotDisagreement { .. }
            | Self::DisallowedSagaRunExecutionScope { .. }
            | Self::InadmissibleReadOnlyOutputCustody { .. }
            | Self::HolderScopeWideningRefused { .. }
            | Self::ArchiveReadPermissionDenied { .. }
            | Self::AliasNamespaceScopeDenied { .. }
            | Self::TlsTransportProfileDisagreement { .. }
            | Self::WordLayoutConflict { .. }
            | Self::PrincipalWidthConflict { .. }
            | Self::EntitlementWidthConflict { .. }
            | Self::PricedDeploymentRequiresSoftOrHigherTier { .. }
            | Self::InsufficientSettlementTier { .. }
            | Self::InadmissibleHashCardPolicy { .. }
            | Self::UnsupportedServiceContentTermsForm { .. }
            | Self::UnsupportedServicePaymentAssetForm { .. }
            | Self::UnsupportedServiceVerifierForm { .. }
            | Self::UnsupportedDeliveryStatementVersion { .. }
            | Self::IncompatibleSuiteOrReleaseCapability { .. }
            | Self::InadmissibleCommitmentScheme { .. }
            | Self::InadmissibleMerkleCommitmentForm { .. }
            | Self::InadmissibleSwarmLocatorForm { .. }
            | Self::InadmissibleKeyOrAnchorCommitmentForm { .. }
            | Self::InadmissibleEnvelopeOrPopForm { .. }
            | Self::IncompatibleDeliveryStatementCollaborators { .. }
            | Self::InadmissibleProofTransportOperation { .. }
            | Self::InadmissibleArchiveEnvelopeSourceOrForm { .. }
            | Self::PlanExpectationViolated { .. }
            | Self::UnexpectedSingleUseWrapper { .. }
            | Self::SecretMaterialOnPublicChainSlot { .. }
            | Self::InadmissibleSingleUsePublicForm { .. } => None,
        }
    }
}
