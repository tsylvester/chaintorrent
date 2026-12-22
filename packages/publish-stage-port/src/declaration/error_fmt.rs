//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`PublishStageDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::PublishStageDeclarationError;

impl Display for PublishStageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::KdfWrapSuiteMismatch {
                kdf_suite,
                sidecar_wrap_suite,
            } => write!(
                f,
                "derivation KDF suite '{}' disagrees with sidecar wrapping suite '{}'",
                kdf_suite.name(),
                sidecar_wrap_suite.name()
            ),
            Self::MissingPublisherDerivationSeedForm => write!(
                f,
                "explicit-publisher key hierarchy requires a PublisherDerivationSeed form descriptor"
            ),
            Self::UnexpectedPublisherDerivationSeedForm => write!(
                f,
                "first-finder random escrow lineage must not carry a publisher derivation seed"
            ),
            Self::InvalidPublisherSeedMaterialKind { actual_kind } => write!(
                f,
                "publisher derivation seed slot requires PublisherDerivationSeed, got '{}'",
                actual_kind.name()
            ),
            Self::PublisherSeedByteLengthOutOfBounds {
                declared_byte_length,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "publisher derivation seed byte length {declared_byte_length} outside bounds {min_bytes}..={max_bytes}"
            ),
            Self::PricingTierRefusedOnChainNamespace {
                pricing_tier,
                chain_namespace,
            } => write!(
                f,
                "catalog pricing tier '{}' is refused on CAIP-2 chain namespace '{}'",
                pricing_tier.name(),
                chain_namespace.name()
            ),
            Self::DisclosureModeRefusedForPricingTier {
                pricing_tier,
                disclosure_mode,
            } => write!(
                f,
                "plaintext-root disclosure mode '{}' is refused for catalog pricing tier '{}'",
                disclosure_mode.name(),
                pricing_tier.name()
            ),
            Self::ContentTermsRefusedForPricingTier {
                pricing_tier,
                content_terms_form,
            } => write!(
                f,
                "content-terms form '{}' is refused for catalog pricing tier '{}'",
                content_terms_form.name(),
                pricing_tier.name()
            ),
            Self::StatementFormRefusedForCatalogPolicy {
                chain_namespace,
                pricing_tier,
                statement_form,
            } => write!(
                f,
                "compatibility-statement form '{}' is refused for catalog tier '{}' on namespace '{}'",
                statement_form.name(),
                pricing_tier.name(),
                chain_namespace.name()
            ),
            Self::MissingDayOnePqKeyCommitmentOnBase => write!(
                f,
                "explicit publishing on Base (eip155) requires Day-1 bytes64 pq_key_commitment registration"
            ),
            Self::LineagePostureMismatch {
                lineage,
                pricing_tier,
            } => write!(
                f,
                "key-derivation lineage '{}' posture disagrees with catalog pricing tier '{}'",
                lineage.name(),
                pricing_tier.name()
            ),
            Self::FirstFinderEscrowRequiresAssetScope { credential_form } => write!(
                f,
                "first-finder escrow requires asset-scoped credential suite, got '{}'",
                credential_form.name()
            ),
            Self::KdfRefusedForCapabilityChoice {
                kdf_suite,
                capability_choice,
            } => write!(
                f,
                "KDF suite '{}' is refused for algebraic capability choice '{}'",
                kdf_suite.name(),
                capability_choice.name()
            ),
            Self::StatementFormCredentialCapabilityMismatch {
                statement_form,
                credential_form,
            } => write!(
                f,
                "compatibility-statement form '{}' disagrees with credential form '{}'",
                statement_form.name(),
                credential_form.name()
            ),
            Self::OperationAuthorityPostureMismatch { operation, posture } => write!(
                f,
                "publish-stage operation '{}' disagrees with required authority posture '{}'",
                operation.name(),
                posture.name()
            ),
            Self::ClosureDependencyCountMismatch {
                closure_mode,
                declared_count,
                max_count,
            } => write!(
                f,
                "declared dependency-closure count {declared_count} (max {max_count}) is incompatible with mode '{}'",
                closure_mode.name()
            ),
            Self::InvalidMerkleRootSlotRole { slot, form } => write!(
                f,
                "merkle root form with role '{}' is invalid for input slot '{}'",
                form.role().name(),
                slot.name()
            ),
            Self::CredentialFormSlotMismatch { expected, actual } => write!(
                f,
                "credential form slot mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::CounterLayoutSlotMismatch { expected, actual } => write!(
                f,
                "AES-CTR counter layout slot mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::WrapSuiteSlotMismatch { expected, actual } => write!(
                f,
                "sidecar wrap-suite slot mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::DeliveryProofFormSlotMismatch { expected, actual } => write!(
                f,
                "delivery-proof form slot mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::EnvelopeFormSlotMismatch { expected, actual } => write!(
                f,
                "envelope form slot mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::EnvelopePublicKeySlotMismatch { expected, actual } => write!(
                f,
                "envelope public-key form slot mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::PopAlgebraSlotMismatch { expected, actual } => write!(
                f,
                "proof-of-possession algebra mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::LocatorScopeMismatch {
                slot,
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "output slot '{}' requires swarm-locator scope '{}', got '{}'",
                slot.name(),
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::RefusalProfileIncompatibleWithFinality {
                refusal_profile,
                finality_mode,
            } => write!(
                f,
                "post-admission refusal profile '{}' is incompatible with finality mode '{}'",
                refusal_profile.name(),
                finality_mode.name()
            ),
            Self::NonIrreversibleFinalityDeclarationRefused => write!(
                f,
                "publish-stage-port finality declarations must declare performs_irreversible_side_effect = true"
            ),
            Self::EmptyAcceptedFormSet { set_kind } => write!(
                f,
                "publish-stage member declaration collection '{}' must not be empty",
                set_kind.name()
            ),
            Self::MissingIdempotencyStoreInnerFamily => write!(
                f,
                "irreversible publish-stage member declaration must include inner family 'idempotency_store'"
            ),
            Self::FinalityMapKeyMismatch {
                map_key,
                declaration_mode,
            } => write!(
                f,
                "finality declaration map key '{}' disagrees with declaration finality mode '{}'",
                map_key.name(),
                declaration_mode.name()
            ),
            Self::ChainPqRequiredForGeneralOrConfidentialCatalog => write!(
                f,
                "general paid or confidential catalog tiers require Caip2ChainNamespace::ChainPq acceptance"
            ),
            Self::ClosureCapacityRequiredForBootstrapMode {
                max_closure_dependencies,
            } => write!(
                f,
                "bootstrap dependency-closure mode requires max_closure_dependencies >= 1, got {max_closure_dependencies}"
            ),
            Self::ClosureCapacityExceedsMaximum {
                max_closure_dependencies,
                ceiling,
            } => write!(
                f,
                "max_closure_dependencies {max_closure_dependencies} exceeds ceiling {ceiling}"
            ),
            Self::CompatibilitySuite(error) => {
                write!(
                    f,
                    "compatibility-suite hash-card resolution failed: {error}"
                )
            }
        }
    }
}

impl Error for PublishStageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CompatibilitySuite(error) => Some(error),
            Self::UnknownIdentifierName { .. }
            | Self::KdfWrapSuiteMismatch { .. }
            | Self::MissingPublisherDerivationSeedForm
            | Self::UnexpectedPublisherDerivationSeedForm
            | Self::InvalidPublisherSeedMaterialKind { .. }
            | Self::PublisherSeedByteLengthOutOfBounds { .. }
            | Self::PricingTierRefusedOnChainNamespace { .. }
            | Self::DisclosureModeRefusedForPricingTier { .. }
            | Self::ContentTermsRefusedForPricingTier { .. }
            | Self::StatementFormRefusedForCatalogPolicy { .. }
            | Self::MissingDayOnePqKeyCommitmentOnBase
            | Self::LineagePostureMismatch { .. }
            | Self::FirstFinderEscrowRequiresAssetScope { .. }
            | Self::KdfRefusedForCapabilityChoice { .. }
            | Self::StatementFormCredentialCapabilityMismatch { .. }
            | Self::OperationAuthorityPostureMismatch { .. }
            | Self::ClosureDependencyCountMismatch { .. }
            | Self::InvalidMerkleRootSlotRole { .. }
            | Self::CredentialFormSlotMismatch { .. }
            | Self::CounterLayoutSlotMismatch { .. }
            | Self::WrapSuiteSlotMismatch { .. }
            | Self::DeliveryProofFormSlotMismatch { .. }
            | Self::EnvelopeFormSlotMismatch { .. }
            | Self::EnvelopePublicKeySlotMismatch { .. }
            | Self::PopAlgebraSlotMismatch { .. }
            | Self::LocatorScopeMismatch { .. }
            | Self::RefusalProfileIncompatibleWithFinality { .. }
            | Self::NonIrreversibleFinalityDeclarationRefused
            | Self::EmptyAcceptedFormSet { .. }
            | Self::MissingIdempotencyStoreInnerFamily
            | Self::FinalityMapKeyMismatch { .. }
            | Self::ChainPqRequiredForGeneralOrConfidentialCatalog
            | Self::ClosureCapacityRequiredForBootstrapMode { .. }
            | Self::ClosureCapacityExceedsMaximum { .. } => None,
        }
    }
}
