//! Secret-free `Display` and `std::error::Error` implementations for [`SchnorrProverError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::SchnorrProverError;

impl Display for SchnorrProverError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper error: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment error: {inner}"),
            Self::CredentialForms(inner) => write!(f, "credential forms error: {inner}"),
            Self::EnvelopeForms(inner) => write!(f, "envelope forms error: {inner}"),
            Self::DeliveryStatements(inner) => write!(f, "delivery statements error: {inner}"),
            Self::PairingCapability(inner) => write!(f, "pairing capability error: {inner}"),
            Self::ScalarHash(inner) => write!(f, "scalar hash error: {inner}"),
            Self::ElGamalEnvelope(inner) => write!(f, "ElGamal envelope error: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier '{unrecognized_name}' in schnorr_prover domain {}",
                domain.name()
            ),
            Self::NonPairingVerifierForm { verifier_form } => write!(
                f,
                "verifier form {} does not use a pairing Schnorr verifier",
                verifier_form.name()
            ),
            Self::VerifierFormIncompatibleWithCurve {
                curve,
                verifier_form,
            } => write!(
                f,
                "verifier form {} is incompatible with pairing curve {}",
                verifier_form.name(),
                curve.name()
            ),
            Self::AlternativeDRequiresEntitlementScope {
                verifier_form,
                identity_scope,
            } => write!(
                f,
                "conjunctive verifier form {} requires entitlement scope, received {}",
                verifier_form.name(),
                identity_scope.name()
            ),
            Self::NonMlDsa87PqAnchorScheme {
                actual_scheme_wire_code,
            } => write!(
                f,
                "post-quantum anchor scheme wire code {actual_scheme_wire_code:#06x} is not ml_dsa_87"
            ),
            Self::ClassicalProofOperationRejectsConjunctiveForm { verifier_form } => write!(
                f,
                "standalone classical proof operation rejects conjunctive verifier form {}",
                verifier_form.name()
            ),
            Self::HolderAssistedGrantRefusedForScope { identity_scope } => write!(
                f,
                "holder-assisted grant authorship is refused for identity scope {}",
                identity_scope.name()
            ),
            Self::RelationModeDisagreesWithPurpose {
                expected_chained_transfer,
                purpose,
            } => write!(
                f,
                "Schnorr relation mode (expected_chained_transfer={expected_chained_transfer}) disagrees with purpose {}",
                purpose.name()
            ),
            Self::ZeroChainId => f.write_str("statement context chain_id must be non-zero"),
            Self::ZeroSettlementExpiry => {
                f.write_str("statement context expiry_unix_seconds must be non-zero")
            }
            Self::ZeroContextComponent { field } => write!(
                f,
                "statement context or verification anchor field {} must not be all-zero",
                field.name()
            ),
            Self::PrincipalWidthDisagreement => {
                f.write_str("principal frame widths disagreed across statement context principals")
            }
            Self::EntitlementWidthDisagreement => {
                f.write_str("source_entitlement and target_entitlement frame widths disagreed")
            }
            Self::IncompatiblePrincipalAndEntitlementWidths => {
                f.write_str("principal addressing width is incompatible with entitlement width")
            }
            Self::EntitlementTransitionViolation { purpose } => write!(
                f,
                "source/target entitlement transition violated purpose {}",
                purpose.name()
            ),
            Self::IntervalTransitionViolation {
                purpose,
                old_interval,
                new_interval,
            } => write!(
                f,
                "interval transition ({old_interval} -> {new_interval}) violated purpose {}",
                purpose.name()
            ),
            Self::SelfTransferPrincipalDisallowed { purpose } => write!(
                f,
                "author_principal and recipient_principal must be distinct for purpose {}",
                purpose.name()
            ),
            Self::SharedT3ContextDigestPresenceMismatch { verifier_form } => write!(
                f,
                "shared_t3_context_digest presence disagreed with verifier form {}",
                verifier_form.name()
            ),
            Self::PreviousEnvelopeDigestPresenceMismatch { purpose } => write!(
                f,
                "previous_envelope_digest presence disagreed with purpose {}",
                purpose.name()
            ),
            Self::CurveDisagreement {
                expected_curve,
                actual_curve,
            } => write!(
                f,
                "material curve {} disagreed with suite curve {}",
                actual_curve.name(),
                expected_curve.name()
            ),
            Self::VerifierFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "verifier form {} disagreed with expected {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::IdentityScopeDisagreement {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "identity scope {} disagreed with expected {}",
                actual_scope.name(),
                expected_scope.name()
            ),
            Self::CredentialFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "credential form {} disagreed with expected {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::StatementContextDisagreesWithProduct => f.write_str(
                "reconstructed statement context disagreed with product or expected_context",
            ),
            Self::ParameterSetDigestDisagreement => {
                f.write_str("parameter_set_digest disagreed across slots")
            }
            Self::SuiteIdDisagreement => f.write_str(
                "embedded public-key suite_id disagreed with delivery statement suite_id",
            ),
            Self::UnchangedChainedEnvelope => {
                f.write_str("chained transfer previous_envelope and new_envelope must be distinct")
            }
            Self::ParameterSetGeneratorMismatch { group } => write!(
                f,
                "parameter-set or anchor generator in {} differed from canonical generator",
                group.name()
            ),
            Self::IdentityAnchorElement { group } => write!(
                f,
                "verification-anchor element in {} must not be identity",
                group.name()
            ),
            Self::IdentityTargetPointIsIdentity => {
                f.write_str("Boneh-Boyen identity target point F_I collapsed to G1 identity")
            }
            Self::IdentityPublicKeyElement { group } => write!(
                f,
                "public-key element in {} must not be identity",
                group.name()
            ),
            Self::IdentityEnvelopeElement { group } => write!(
                f,
                "envelope ciphertext element in {} must not be identity",
                group.name()
            ),
            Self::IdentityComponentLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "identity component length {actual_bytes} B is outside {min_bytes}..={max_bytes} B"
            ),
            Self::InconsistentMaterialEncoding => f.write_str(
                "cached wire or SecretWrapper encoding disagreed with algebraic material",
            ),
            Self::PublicSingleUseSeedRejected { slot, actual_form } => write!(
                f,
                "secret slot {} refuses non-secret public single-use seed form {actual_form}",
                slot.name()
            ),
            Self::SecretSeedFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "secret slot {} expected seed form {expected_form}, received {actual_form}",
                slot.name()
            ),
            Self::ZeroWitnessScalar { slot } => {
                write!(f, "witness scalar in slot {} must be non-zero", slot.name())
            }
            Self::DuplicateAuthorSecretScalars => {
                f.write_str("author ElGamal G1 and G2 secret scalars must be distinct")
            }
            Self::DuplicateWrapCoinScalars => {
                f.write_str("ElGamal wrap coins rho and sigma must be distinct")
            }
            Self::DuplicateBlindingNonceScalars {
                first_slot,
                second_slot,
            } => write!(
                f,
                "blinding nonce scalars in slots {} and {} must be distinct",
                first_slot.name(),
                second_slot.name()
            ),
            Self::DegenerateCredentialPoint { group } => write!(
                f,
                "credential point in {} collapsed to group identity",
                group.name()
            ),
            Self::InvalidCredentialPairingEquation => {
                f.write_str("reissued credential failed Boneh-Boyen pairing equation")
            }
            Self::MintWitnessEquationViolation { equation } => {
                write!(f, "mint witness failed R_M equation {}", equation.name())
            }
            Self::TransferWitnessEquationViolation { equation } => write!(
                f,
                "chained transfer witness failed R_T equation {}",
                equation.name()
            ),
            Self::IdentityFirstMessageCommitment { group } => write!(
                f,
                "Schnorr first-message commitment in {} collapsed to group identity",
                group.name()
            ),
            Self::TranscriptLengthOverflow {
                component_byte_length,
            } => write!(
                f,
                "transcript framing overflowed on {component_byte_length}-byte component"
            ),
            Self::ZeroSchnorrResponseScalar { slot } => write!(
                f,
                "Schnorr response scalar for slot {} equaled zero",
                slot.name()
            ),
        }
    }
}

impl Error for SchnorrProverError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::DeliveryStatements(inner) => Some(inner),
            Self::PairingCapability(inner) => Some(inner),
            Self::ScalarHash(inner) => Some(inner),
            Self::ElGamalEnvelope(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::NonPairingVerifierForm { .. }
            | Self::VerifierFormIncompatibleWithCurve { .. }
            | Self::AlternativeDRequiresEntitlementScope { .. }
            | Self::NonMlDsa87PqAnchorScheme { .. }
            | Self::ClassicalProofOperationRejectsConjunctiveForm { .. }
            | Self::HolderAssistedGrantRefusedForScope { .. }
            | Self::RelationModeDisagreesWithPurpose { .. }
            | Self::ZeroChainId
            | Self::ZeroSettlementExpiry
            | Self::ZeroContextComponent { .. }
            | Self::PrincipalWidthDisagreement
            | Self::EntitlementWidthDisagreement
            | Self::IncompatiblePrincipalAndEntitlementWidths
            | Self::EntitlementTransitionViolation { .. }
            | Self::IntervalTransitionViolation { .. }
            | Self::SelfTransferPrincipalDisallowed { .. }
            | Self::SharedT3ContextDigestPresenceMismatch { .. }
            | Self::PreviousEnvelopeDigestPresenceMismatch { .. }
            | Self::CurveDisagreement { .. }
            | Self::VerifierFormDisagreement { .. }
            | Self::IdentityScopeDisagreement { .. }
            | Self::CredentialFormDisagreement { .. }
            | Self::StatementContextDisagreesWithProduct
            | Self::ParameterSetDigestDisagreement
            | Self::SuiteIdDisagreement
            | Self::UnchangedChainedEnvelope
            | Self::ParameterSetGeneratorMismatch { .. }
            | Self::IdentityAnchorElement { .. }
            | Self::IdentityTargetPointIsIdentity
            | Self::IdentityPublicKeyElement { .. }
            | Self::IdentityEnvelopeElement { .. }
            | Self::IdentityComponentLengthOutOfBounds { .. }
            | Self::InconsistentMaterialEncoding
            | Self::PublicSingleUseSeedRejected { .. }
            | Self::SecretSeedFormMismatch { .. }
            | Self::ZeroWitnessScalar { .. }
            | Self::DuplicateAuthorSecretScalars
            | Self::DuplicateWrapCoinScalars
            | Self::DuplicateBlindingNonceScalars { .. }
            | Self::DegenerateCredentialPoint { .. }
            | Self::InvalidCredentialPairingEquation
            | Self::MintWitnessEquationViolation { .. }
            | Self::TransferWitnessEquationViolation { .. }
            | Self::IdentityFirstMessageCommitment { .. }
            | Self::TranscriptLengthOverflow { .. }
            | Self::ZeroSchnorrResponseScalar { .. } => None,
        }
    }
}
