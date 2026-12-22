//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`PublishStageCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface::PublishStageCompositionRefusal;

fn write_swarm_locator_form(f: &mut Formatter<'_>, form: SwarmLocatorForm) -> FmtResult {
    write!(
        f,
        "{}:{}:{}:{}",
        form.locator_kind().name(),
        form.scope().name(),
        form.scheme_id().name(),
        form.codec_kind().name()
    )
}

fn write_optional_secret_form(
    f: &mut Formatter<'_>,
    form: Option<SecretFormDescriptor>,
) -> FmtResult {
    match form {
        Some(descriptor) => write!(f, "{descriptor}"),
        None => write!(f, "none"),
    }
}

impl Display for PublishStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::OperationNotAccepted { operation } => write!(
                f,
                "publish-stage member declaration does not accept operation '{}'",
                operation.name()
            ),
            Self::ChainNamespaceNotAccepted { chain_namespace } => write!(
                f,
                "publish-stage member declaration does not accept chain namespace '{}'",
                chain_namespace.name()
            ),
            Self::PricingTierNotAccepted { pricing_tier } => write!(
                f,
                "publish-stage member declaration does not accept catalog pricing tier '{}'",
                pricing_tier.name()
            ),
            Self::KeyLineageNotAccepted { lineage } => write!(
                f,
                "publish-stage member declaration does not accept key-derivation lineage '{}'",
                lineage.name()
            ),
            Self::KdfSuiteNotAccepted { kdf_suite } => write!(
                f,
                "publish-stage member declaration does not accept KDF suite '{}'",
                kdf_suite.name()
            ),
            Self::ContentTermsFormNotAccepted { content_terms_form } => write!(
                f,
                "publish-stage member declaration does not accept content-terms form '{}'",
                content_terms_form.name()
            ),
            Self::DisclosureModeNotAccepted { disclosure_mode } => write!(
                f,
                "publish-stage member declaration does not accept plaintext disclosure mode '{}'",
                disclosure_mode.name()
            ),
            Self::StatementFormNotAccepted { statement_form } => write!(
                f,
                "publish-stage member declaration does not accept compatibility-statement form '{}'",
                statement_form.name()
            ),
            Self::CredentialFormNotAccepted { credential_form } => write!(
                f,
                "publish-stage member declaration does not accept credential form '{}'",
                credential_form.name()
            ),
            Self::ClosureModeNotAccepted { closure_mode } => write!(
                f,
                "publish-stage member declaration does not accept dependency-closure mode '{}'",
                closure_mode.name()
            ),
            Self::ClosureDependencyCountExceedsDeclarationCapacity {
                declared_count,
                declaration_max_count,
            } => write!(
                f,
                "declared dependency-closure count {declared_count} exceeds declaration capacity {declaration_max_count}"
            ),
            Self::FinalityModeNotDeclared { finality_mode } => write!(
                f,
                "publish-stage member declaration omits finality mode '{}'",
                finality_mode.name()
            ),
            Self::CrashRepetitionNotAdmitted {
                operation,
                finality_mode,
            } => write!(
                f,
                "operation '{}' under finality mode '{}' requires explicit plan admission for crash repetition",
                operation.name(),
                finality_mode.name()
            ),
            Self::InvalidForwardExecutionScope {
                finality_mode,
                actual_scope,
            } => write!(
                f,
                "forward publish-stage finality mode '{}' rejects execution scope '{}'",
                finality_mode.name(),
                actual_scope.name()
            ),
            Self::RequiredInnerFamilyMissing {
                operation,
                inner_family,
            } => write!(
                f,
                "operation '{}' requires missing inner family '{}'",
                operation.name(),
                inner_family.name()
            ),
            Self::CompatibilityStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "input compatibility-statement form '{}' disagrees with planned form '{}'",
                actual_form.name(),
                expected_form.name()
            ),
            Self::ReleaseSetDisallowsStatementForm {
                release_set_form,
                statement_form,
            } => write!(
                f,
                "release compatibility-set form '{}' disallows statement form '{}'",
                release_set_form.name(),
                statement_form.name()
            ),
            Self::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "input AES-CTR counter layout '{}' disagrees with planned key-hierarchy layout '{}'",
                actual_layout.name(),
                expected_layout.name()
            ),
            Self::GroupIndexFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "input group-index form '{}' disagrees with planned key-hierarchy form '{}'",
                actual_form.name(),
                expected_form.name()
            ),
            Self::PlaintextDisclosureModeMismatch {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "input plaintext-root disclosure mode '{}' disagrees with planned mode '{}'",
                actual_mode.name(),
                expected_mode.name()
            ),
            Self::DisallowedCommitmentSchemeForCapability {
                capability_choice,
                actual_scheme,
            } => write!(
                f,
                "commitment scheme '{}' is disallowed for lattice algebraic capability '{}'",
                actual_scheme.name(),
                capability_choice.name()
            ),
            Self::CommitmentSchemeSlotMismatch {
                slot,
                expected_scheme,
                actual_scheme,
            } => write!(
                f,
                "input slot '{}' commitment scheme '{}' disagrees with deployment ciphertext scheme '{}'",
                slot.name(),
                actual_scheme.name(),
                expected_scheme.name()
            ),
            Self::ContentTermsFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "input content-terms form '{}' disagrees with planned form '{}'",
                actual_form.name(),
                expected_form.name()
            ),
            Self::SwarmLocatorFormNotAccepted { slot, form } => {
                write!(
                    f,
                    "publish-stage member declaration does not accept input slot '{}' swarm locator '",
                    slot.name()
                )?;
                write_swarm_locator_form(f, *form)?;
                write!(f, "'")
            }
            Self::EmittedSwarmLocatorFormNotAccepted { slot, form } => {
                write!(
                    f,
                    "publish-stage member declaration does not accept emitted output slot '{}' swarm locator '",
                    slot.name()
                )?;
                write_swarm_locator_form(f, *form)?;
                write!(f, "'")
            }
            Self::UnexpectedPaymentAssetForZeroPriceTier {
                pricing_tier,
                actual_form,
            } => write!(
                f,
                "zero-price catalog tier '{}' rejects payment-asset form '{}'",
                pricing_tier.name(),
                actual_form.name()
            ),
            Self::MissingPaymentAssetForPricedTier { pricing_tier } => write!(
                f,
                "priced catalog tier '{}' requires a CAIP-19 payment-asset form",
                pricing_tier.name()
            ),
            Self::NonCaip19PaymentAssetRefused {
                pricing_tier,
                actual_form,
            } => write!(
                f,
                "priced catalog tier '{}' refuses non-CAIP-19 payment-asset form '{}'",
                pricing_tier.name(),
                actual_form.name()
            ),
            Self::PublisherSeedFormMismatch {
                expected_form,
                actual_form,
            } => {
                write!(f, "input publisher derivation-seed form '")?;
                write_optional_secret_form(f, *actual_form)?;
                write!(f, "' disagrees with planned form '")?;
                write_optional_secret_form(f, *expected_form)?;
                write!(f, "'")
            }
            Self::CredentialFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "input credential form '{}' disagrees with planned form '{}'",
                actual_form.name(),
                expected_form.name()
            ),
            Self::SidecarWrapSuiteMismatch {
                expected_suite,
                actual_suite,
            } => write!(
                f,
                "input sidecar wrap suite '{}' disagrees with planned suite '{}'",
                actual_suite.name(),
                expected_suite.name()
            ),
            Self::DeliveryStatementDisallowsMintIssuance {
                delivery_statement_form,
            } => write!(
                f,
                "delivery-statement form '{}' disallows mint issuance",
                delivery_statement_form.name()
            ),
            Self::SignedIntentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "input signed-intent form '{}' disagrees with expected chain form '{}'",
                actual_form.name(),
                expected_form.name()
            ),
            Self::SignedIntentFormNotAccepted { form } => write!(
                f,
                "publish-stage member declaration does not accept signed-intent form '{}'",
                form.name()
            ),
            Self::MissingPublisherAuthorityProofClass { operation } => write!(
                f,
                "explicit-publisher operation '{}' requires a publisher authority proof class",
                operation.name()
            ),
            Self::AuthorityProofClassNotAccepted { proof_class } => write!(
                f,
                "publish-stage member declaration does not accept authority proof class '{}'",
                proof_class.name()
            ),
            Self::UnexpectedPublisherAuthorityProofForEscrow {
                operation,
                proof_class,
            } => write!(
                f,
                "first-finder escrow operation '{}' rejects publisher authority proof class '{}'",
                operation.name(),
                proof_class.name()
            ),
            Self::UnexpectedClaimVoucherForEscrow {
                operation,
                voucher_form,
            } => write!(
                f,
                "first-finder escrow operation '{}' rejects claim-voucher form '{}'",
                operation.name(),
                voucher_form.name()
            ),
            Self::ClaimVoucherFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "input claim-voucher form '{}' disagrees with expected chain form '{}'",
                actual_form.name(),
                expected_form.name()
            ),
            Self::ClaimVoucherFormNotAccepted { form } => write!(
                f,
                "publish-stage member declaration does not accept claim-voucher form '{}'",
                form.name()
            ),
            Self::NonInitialPqKeyCommitmentForm { actual_form } => write!(
                f,
                "publish stage mandates InitialMlDsa87Anchor PQ key commitment, got '{}'",
                actual_form.name()
            ),
            Self::HandshakeKeyCommitmentDisallowedForChain {
                chain_namespace,
                actual_form,
            } => write!(
                f,
                "handshake key-commitment form '{}' is disallowed on chain namespace '{}'",
                actual_form.name(),
                chain_namespace.name()
            ),
            Self::Declaration(err) => write!(f, "publish-stage declaration refusal: {err}"),
        }
    }
}

impl Error for PublishStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::OperationNotAccepted { .. }
            | Self::ChainNamespaceNotAccepted { .. }
            | Self::PricingTierNotAccepted { .. }
            | Self::KeyLineageNotAccepted { .. }
            | Self::KdfSuiteNotAccepted { .. }
            | Self::ContentTermsFormNotAccepted { .. }
            | Self::DisclosureModeNotAccepted { .. }
            | Self::StatementFormNotAccepted { .. }
            | Self::CredentialFormNotAccepted { .. }
            | Self::ClosureModeNotAccepted { .. }
            | Self::ClosureDependencyCountExceedsDeclarationCapacity { .. }
            | Self::FinalityModeNotDeclared { .. }
            | Self::CrashRepetitionNotAdmitted { .. }
            | Self::InvalidForwardExecutionScope { .. }
            | Self::RequiredInnerFamilyMissing { .. }
            | Self::CompatibilityStatementFormMismatch { .. }
            | Self::ReleaseSetDisallowsStatementForm { .. }
            | Self::CounterLayoutMismatch { .. }
            | Self::GroupIndexFormMismatch { .. }
            | Self::PlaintextDisclosureModeMismatch { .. }
            | Self::DisallowedCommitmentSchemeForCapability { .. }
            | Self::CommitmentSchemeSlotMismatch { .. }
            | Self::ContentTermsFormMismatch { .. }
            | Self::SwarmLocatorFormNotAccepted { .. }
            | Self::EmittedSwarmLocatorFormNotAccepted { .. }
            | Self::UnexpectedPaymentAssetForZeroPriceTier { .. }
            | Self::MissingPaymentAssetForPricedTier { .. }
            | Self::NonCaip19PaymentAssetRefused { .. }
            | Self::PublisherSeedFormMismatch { .. }
            | Self::CredentialFormMismatch { .. }
            | Self::SidecarWrapSuiteMismatch { .. }
            | Self::DeliveryStatementDisallowsMintIssuance { .. }
            | Self::SignedIntentFormMismatch { .. }
            | Self::SignedIntentFormNotAccepted { .. }
            | Self::MissingPublisherAuthorityProofClass { .. }
            | Self::AuthorityProofClassNotAccepted { .. }
            | Self::UnexpectedPublisherAuthorityProofForEscrow { .. }
            | Self::UnexpectedClaimVoucherForEscrow { .. }
            | Self::ClaimVoucherFormMismatch { .. }
            | Self::ClaimVoucherFormNotAccepted { .. }
            | Self::NonInitialPqKeyCommitmentForm { .. }
            | Self::HandshakeKeyCommitmentDisallowedForChain { .. } => None,
        }
    }
}
