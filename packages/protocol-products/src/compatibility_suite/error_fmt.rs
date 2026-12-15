//! Secret-free and raw-payload-free [`std::fmt::Display`] and [`std::error::Error`] (`source`) implementations for [`CompatibilitySuiteError`].

use std::error::Error;
use std::fmt::{Display, Formatter, Write};

use crate::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    ParameterSetDigest, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};

use super::interface_error::CompatibilitySuiteError;

fn format_hex_summary(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(18);
    out.push_str("0x");
    for &byte in bytes.iter().take(8) {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn summarize_suite_id(suite_id: &CompatibilitySuiteId) -> String {
    match suite_id.decode_receipt(CompatibilitySuiteIdReceiptParams {
        accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
    }) {
        Ok(view) => format_hex_summary(&view.bytes),
        Err(_) => "<invalid compatibility_suite_id>".to_owned(),
    }
}

fn summarize_param_digest(digest: &ParameterSetDigest) -> String {
    match digest.decode_receipt(ParameterSetDigestReceiptParams {
        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    }) {
        Ok(view) => format_hex_summary(&view.bytes),
        Err(_) => "<invalid parameter_set_digest>".to_owned(),
    }
}

impl Display for CompatibilitySuiteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(inner) => write!(f, "canonical codec refusal: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity refusal: {inner}"),
            Self::PieceGeometry(inner) => write!(f, "piece geometry refusal: {inner}"),
            Self::MerkleCommitment(inner) => write!(f, "merkle commitment refusal: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment refusal: {inner}"),
            Self::SwarmLocators(inner) => write!(f, "swarm locators refusal: {inner}"),
            Self::CredentialForms(inner) => write!(f, "credential forms refusal: {inner}"),
            Self::EnvelopeForms(inner) => write!(f, "envelope forms refusal: {inner}"),
            Self::DeliveryStatements(inner) => write!(f, "delivery statements refusal: {inner}"),
            Self::EmptyProductEncoding => {
                write!(f, "empty compatibility-suite product encoding refused")
            }
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported compatibility-suite encoding version wire code {wire_code}"
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownU8WireCode { domain, wire_code } => {
                write!(f, "unrecognized {} u8 wire code {wire_code}", domain.name())
            }
            Self::CompatibilityStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "compatibility statement form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleKemForStatementForm {
                statement_form,
                kem_construction,
                credential_form,
            } => write!(
                f,
                "incompatible kem {} and credential form {} for statement form {}",
                kem_construction.name(),
                credential_form.name(),
                statement_form.name()
            ),
            Self::IdentityScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "identity scope mismatch (expected {}, actual {})",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::CapabilityChoiceMismatch {
                expected_choice,
                actual_choice,
            } => write!(
                f,
                "algebraic capability choice mismatch (expected {}, actual {})",
                expected_choice.name(),
                actual_choice.name()
            ),
            Self::IncompatibleEnvelopeForCredentialForm {
                envelope_construction,
                envelope_algebra,
                credential_form,
            } => write!(
                f,
                "incompatible envelope {} / {} for credential form {}",
                envelope_construction.name(),
                envelope_algebra.name(),
                credential_form.name()
            ),
            Self::IncompatibleProofForCredentialForm {
                proof_construction,
                verifier_form,
                statement_version,
                credential_form,
            } => write!(
                f,
                "incompatible proof {} / {} / {} for credential form {}",
                proof_construction.name(),
                verifier_form.name(),
                statement_version.name(),
                credential_form.name()
            ),
            Self::DisallowedKdfForCapabilityChoice {
                kdf,
                capability_choice,
            } => write!(
                f,
                "kdf {} disallowed for capability choice {}",
                kdf.name(),
                capability_choice.name()
            ),
            Self::DisallowedCommitmentSchemeForCapabilityChoice {
                commitment_scheme,
                capability_choice,
            } => write!(
                f,
                "commitment scheme {} disallowed for capability choice {}",
                commitment_scheme.name(),
                capability_choice.name()
            ),
            Self::DisallowedChainFormsForCapabilityChoice {
                chain_forms,
                capability_choice,
            } => write!(
                f,
                "chain forms {} disallowed for capability choice {}",
                chain_forms.name(),
                capability_choice.name()
            ),
            Self::DisallowedHashToScalarForCapabilityChoice {
                hash_to_scalar,
                capability_choice,
            } => write!(
                f,
                "hash-to-scalar {} disallowed for capability choice {}",
                hash_to_scalar.name(),
                capability_choice.name()
            ),
            Self::IncompatibleTargetGroupEncoding {
                target_group_encoding,
                capability_choice,
            } => write!(
                f,
                "target-group encoding {} incompatible with capability choice {}",
                target_group_encoding.name(),
                capability_choice.name()
            ),
            Self::ReleaseCompatibilitySetFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "release compatibility-set form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroReleaseSetDigest => {
                write!(
                    f,
                    "all-zero bytes64 release compatibility-set digest refused"
                )
            }
            Self::ReleaseSuiteCountOutOfBounds {
                min_suites,
                max_suites,
                actual_suites,
            } => write!(
                f,
                "release compatibility-set suite count {actual_suites} out of bounds {min_suites}..={max_suites}"
            ),
            Self::DuplicateSuiteIdInReleaseSet { suite_id } => write!(
                f,
                "duplicate suite_id {} in release compatibility set",
                summarize_suite_id(suite_id)
            ),
            Self::UnsortedReleaseCompatibilitySet => {
                write!(
                    f,
                    "release compatibility set is not ordered strictly ascending by suite_id"
                )
            }
            Self::ReleaseSetMissingRequiredStageCoverage { release_form } => write!(
                f,
                "release compatibility set {} lacks required classical Evm and post-quantum ChainPq stage coverage",
                release_form.name()
            ),
            Self::ClassicalSuiteDisallowedInPostQuantumRelease { suite_id } => write!(
                f,
                "classical suite {} disallowed in post-quantum-only release set",
                summarize_suite_id(suite_id)
            ),
            Self::StatementNotAdmittedByRelease {
                rejected_suite_id,
                statement_form,
            } => write!(
                f,
                "compatibility statement {} ({}) not admitted by release compatibility set",
                summarize_suite_id(rejected_suite_id),
                statement_form.name()
            ),
            Self::ReleaseSetSuiteIdCollision {
                rejected_suite_id,
                statement_form,
            } => write!(
                f,
                "compatibility statement {} ({}) collides with differing release compatibility-set entry",
                summarize_suite_id(rejected_suite_id),
                statement_form.name()
            ),
            Self::DeploymentHashCardFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "deployment hash-card form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AuthorityPostureMismatch {
                expected_posture,
                actual_posture,
            } => write!(
                f,
                "deployment authority posture mismatch (expected {}, actual {})",
                expected_posture.name(),
                actual_posture.name()
            ),
            Self::FirstFinderEscrowRequiresAssetScope { actual_scope } => write!(
                f,
                "first-finder escrow requires asset_scope (actual {})",
                actual_scope.name()
            ),
            Self::FirstFinderEscrowMustBeZeroPrice => {
                write!(
                    f,
                    "first-finder escrow deployment must be zero-price ($0.00)"
                )
            }
            Self::DisclosureModeDisallowedForHashCardForm {
                form_descriptor,
                actual_mode,
            } => write!(
                f,
                "plaintext disclosure mode {} disallowed under {}",
                actual_mode.name(),
                form_descriptor.name()
            ),
            Self::ConfidentialDisclosureRequiresPostQuantumChainAndLattice {
                actual_mode,
                chain_forms,
                capability_choice,
            } => write!(
                f,
                "confidential disclosure {} requires pq chain forms and lattice capability (got {} / {})",
                actual_mode.name(),
                chain_forms.name(),
                capability_choice.name()
            ),
            Self::ClassicalBasePricedDeploymentRequiresProjectTerms { content_terms_form } => {
                write!(
                    f,
                    "priced classical Base deployment requires project_package terms (got {})",
                    content_terms_form.name()
                )
            }
            Self::ContentTermsFormDisallowedForHashCardForm {
                hash_card_form,
                content_terms_form,
            } => write!(
                f,
                "content-terms form {} disallowed under {}",
                content_terms_form.name(),
                hash_card_form.name()
            ),
            Self::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "counter layout mismatch (expected {}, actual {})",
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::InvalidInitializationVectorLength {
                counter_layout,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid IV length {actual_bytes} for {} (expected {expected_bytes})",
                counter_layout.name()
            ),
            Self::ZeroInitializationVector => {
                write!(f, "all-zero deployment initialization vector refused")
            }
            Self::CommitmentSchemeMismatch {
                statement_scheme,
                actual_scheme,
            } => write!(
                f,
                "commitment scheme mismatch (statement {}, actual {})",
                statement_scheme.name(),
                actual_scheme.name()
            ),
            Self::AttemptFreshnessWindowOutOfBounds {
                window_seconds,
                max_seconds,
            } => write!(
                f,
                "attempt freshness window {window_seconds}s out of bounds 1..={max_seconds}s"
            ),
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::InvalidPrincipalByteWidth {
                form_descriptor,
                actual_bytes,
            } => write!(
                f,
                "invalid principal byte width {actual_bytes} for {}",
                form_descriptor.name()
            ),
            Self::NonInitialPqAnchorForm { actual_form } => write!(
                f,
                "deployment authority pq_key_commitment requires initial ml_dsa_87 anchor (actual {})",
                actual_form.name()
            ),
            Self::SwarmLocatorCountOutOfBounds {
                min_locators,
                max_locators,
                actual_locators,
            } => write!(
                f,
                "swarm locator count {actual_locators} out of bounds {min_locators}..={max_locators}"
            ),
            Self::DuplicateSwarmLocator => write!(f, "duplicate swarm locator refused"),
            Self::CiphertextLocatorTargetMismatch => {
                write!(
                    f,
                    "ciphertext swarm locator target does not match deployment ciphertext root"
                )
            }
            Self::LiveSidecarCountOutOfBounds {
                min_sidecars,
                max_sidecars,
                actual_sidecars,
            } => write!(
                f,
                "live parameter-set sidecar count {actual_sidecars} out of bounds {min_sidecars}..={max_sidecars}"
            ),
            Self::DuplicateLiveParameterSetSidecar {
                parameter_set_digest,
            } => write!(
                f,
                "duplicate live parameter-set sidecar {}",
                summarize_param_digest(parameter_set_digest)
            ),
            Self::SidecarLocatorTargetMismatch {
                parameter_set_digest,
            } => write!(
                f,
                "sidecar swarm locator target mismatch for parameter set {}",
                summarize_param_digest(parameter_set_digest)
            ),
            Self::ZeroUpstreamSourceKeyId => {
                write!(f, "all-zero upstream attestation source_key_id refused")
            }
            Self::InvalidUpstreamAttestationPayload { byte_length } => write!(
                f,
                "invalid upstream attestation statement payload ({byte_length} bytes)"
            ),
            Self::InvalidUpstreamSignatureLength {
                scheme_id,
                actual_bytes,
            } => write!(
                f,
                "invalid upstream signature length {actual_bytes} for {}",
                scheme_id.name()
            ),
            Self::ZeroUpstreamAttestationSignature => {
                write!(f, "all-zero upstream attestation signature refused")
            }
            Self::ZeroAnchoredAdvisoryRoot => {
                write!(f, "all-zero anchored advisory backlink root refused")
            }
            Self::NonZeroUnanchoredAdvisoryRoot => {
                write!(f, "non-zero unanchored advisory backlink wire root refused")
            }
            Self::NonCanonicalEmbeddedSubframe => {
                write!(
                    f,
                    "embedded sub-frame failed canonical EvmAbiCodec decoding or re-encoding equality"
                )
            }
        }
    }
}

impl Error for CompatibilitySuiteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::PieceGeometry(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::SwarmLocators(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::DeliveryStatements(inner) => Some(inner),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownU8WireCode { .. }
            | Self::CompatibilityStatementFormMismatch { .. }
            | Self::IncompatibleKemForStatementForm { .. }
            | Self::IdentityScopeMismatch { .. }
            | Self::CapabilityChoiceMismatch { .. }
            | Self::IncompatibleEnvelopeForCredentialForm { .. }
            | Self::IncompatibleProofForCredentialForm { .. }
            | Self::DisallowedKdfForCapabilityChoice { .. }
            | Self::DisallowedCommitmentSchemeForCapabilityChoice { .. }
            | Self::DisallowedChainFormsForCapabilityChoice { .. }
            | Self::DisallowedHashToScalarForCapabilityChoice { .. }
            | Self::IncompatibleTargetGroupEncoding { .. }
            | Self::ReleaseCompatibilitySetFormMismatch { .. }
            | Self::ZeroReleaseSetDigest
            | Self::ReleaseSuiteCountOutOfBounds { .. }
            | Self::DuplicateSuiteIdInReleaseSet { .. }
            | Self::UnsortedReleaseCompatibilitySet
            | Self::ReleaseSetMissingRequiredStageCoverage { .. }
            | Self::ClassicalSuiteDisallowedInPostQuantumRelease { .. }
            | Self::StatementNotAdmittedByRelease { .. }
            | Self::ReleaseSetSuiteIdCollision { .. }
            | Self::DeploymentHashCardFormMismatch { .. }
            | Self::AuthorityPostureMismatch { .. }
            | Self::FirstFinderEscrowRequiresAssetScope { .. }
            | Self::FirstFinderEscrowMustBeZeroPrice
            | Self::DisclosureModeDisallowedForHashCardForm { .. }
            | Self::ConfidentialDisclosureRequiresPostQuantumChainAndLattice { .. }
            | Self::ClassicalBasePricedDeploymentRequiresProjectTerms { .. }
            | Self::ContentTermsFormDisallowedForHashCardForm { .. }
            | Self::CounterLayoutMismatch { .. }
            | Self::InvalidInitializationVectorLength { .. }
            | Self::ZeroInitializationVector
            | Self::CommitmentSchemeMismatch { .. }
            | Self::AttemptFreshnessWindowOutOfBounds { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::InvalidPrincipalByteWidth { .. }
            | Self::NonInitialPqAnchorForm { .. }
            | Self::SwarmLocatorCountOutOfBounds { .. }
            | Self::DuplicateSwarmLocator
            | Self::CiphertextLocatorTargetMismatch
            | Self::LiveSidecarCountOutOfBounds { .. }
            | Self::DuplicateLiveParameterSetSidecar { .. }
            | Self::SidecarLocatorTargetMismatch { .. }
            | Self::ZeroUpstreamSourceKeyId
            | Self::InvalidUpstreamAttestationPayload { .. }
            | Self::InvalidUpstreamSignatureLength { .. }
            | Self::ZeroUpstreamAttestationSignature
            | Self::ZeroAnchoredAdvisoryRoot
            | Self::NonZeroUnanchoredAdvisoryRoot
            | Self::NonCanonicalEmbeddedSubframe => None,
        }
    }
}
