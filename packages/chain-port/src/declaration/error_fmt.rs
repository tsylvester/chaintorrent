//! Secret-free `std::fmt::Display`, `std::error::Error`, and `From<ChainLedgerViewError>` implementations for [`ChainDeclarationError`].

use crate::ledger_views::ChainLedgerViewError;

use super::interface_error::ChainDeclarationError;

impl From<ChainLedgerViewError> for ChainDeclarationError {
    fn from(error: ChainLedgerViewError) -> Self {
        Self::LedgerViews(error)
    }
}

impl std::fmt::Display for ChainDeclarationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LedgerViews(err) => write!(f, "chain ledger-view error: {err}"),
            Self::IdempotencyPrimitives(err) => write!(f, "idempotency primitive error: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling '{}'",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {}", domain.name(), wire_code)
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "declaration digest context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DigestTranscriptLengthOverflow => {
                write!(f, "declaration digest transcript length overflow")
            }
            Self::ScopeCaip2NamespaceMismatch {
                chain,
                actual_namespace,
            } => write!(
                f,
                "access scope CAIP-2 namespace '{}' mismatches chain '{}'",
                actual_namespace.name(),
                chain.name()
            ),
            Self::EmptyAllowedOperations => {
                write!(f, "access scope allowed_operations set must be non-empty")
            }
            Self::ArchiveRecoveryDisallowedByScope => write!(
                f,
                "operation 'recover_archive_envelope' requires permits_archive_history_reads == true"
            ),
            Self::ContractAllowlistCountOutOfBounds {
                actual_count,
                max_count,
            } => write!(
                f,
                "contract allowlist count {actual_count} lies outside 1..={max_count}"
            ),
            Self::NamespaceAllowlistRequiresAssetReadOperation => write!(
                f,
                "allowlisted alias namespaces require 'read_asset_supply_and_parameter_sets' in allowed_operations"
            ),
            Self::NamespaceAllowlistCountOutOfBounds {
                actual_count,
                max_count,
            } => write!(
                f,
                "alias-namespace allowlist count {actual_count} lies outside 1..={max_count}"
            ),
            Self::InvalidAliasNamespaceSpelling { byte_length } => write!(
                f,
                "invalid alias-namespace spelling of byte length {byte_length}"
            ),
            Self::ServiceCaip2NamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "service CAIP-2 namespace '{}' mismatches expected '{}'",
                actual_namespace.name(),
                expected_namespace.name()
            ),
            Self::DuplicateRegistryAndAdapterContracts => write!(
                f,
                "registry_contract and adapter_registry_contract must be distinct principals"
            ),
            Self::BaseConfidentialOrUnrestrictedPricingDisallowed => write!(
                f,
                "Base capabilities must disable paid confidential catalogs and include 'public_plaintext_zero_price'"
            ),
            Self::EmptyAdmittedFormSet => {
                write!(f, "admitted service/declaration form set must be non-empty")
            }
            Self::MandatoryProtocolGuardDisabled => {
                write!(
                    f,
                    "mandatory protocol security or precompile guard was disabled"
                )
            }
            Self::QuorumEndpointCountBelowMinimum {
                actual_count,
                min_count,
            } => write!(
                f,
                "quorum endpoint count {actual_count} lies below minimum {min_count}"
            ),
            Self::StandaloneClassicalVerifierOnChainPq { verifier_form } => write!(
                f,
                "standalone classical verifier '{}' is disallowed on chain_pq",
                verifier_form.name()
            ),
            Self::ConjunctivePairingVerifierDisallowedByMode {
                verifier_form,
                pairing_mode,
            } => write!(
                f,
                "conjunctive verifier '{}' disallowed under pairing mode '{}'",
                verifier_form.name(),
                pairing_mode.name()
            ),
            Self::ProofCeilingOutOfBounds {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "CT-JMT-512 proof ceiling {actual_bytes} lies outside 1..={max_bytes}"
            ),
            Self::ChainPqRuntimeLimitBelowFloor {
                actual_bytes,
                min_bytes,
            } => write!(
                f,
                "chain_pq runtime limit {actual_bytes} lies below floor {min_bytes}"
            ),
            Self::ValidatorSetBelowBftFloor {
                operator_count,
                min_operator_count,
                single_operator_power_below_one_third,
            } => write!(
                f,
                "PoA validator count {operator_count} (min {min_operator_count}, <1/3 power={single_operator_power_below_one_third}) violates BFT floor"
            ),
            Self::InvalidBFreezeContinuitySnapshot => {
                write!(f, "invalid Hard-finalized B_freeze continuity snapshot")
            }
            Self::MemberChainMismatch {
                declared_chain,
                actual_chain,
            } => write!(
                f,
                "declared chain '{}' mismatches actual chain '{}'",
                declared_chain.name(),
                actual_chain.name()
            ),
            Self::MemberCaip2ChainIdMismatch => write!(
                f,
                "access scope and service capabilities disagree on CAIP-2 chain identifier"
            ),
            Self::ChainFormsMismatch {
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "expected chain_forms '{}' but received '{}'",
                expected_forms.name(),
                actual_forms.name()
            ),
            Self::DisallowedArchiveEnvelopeForm { envelope_form } => write!(
                f,
                "archive envelope form '{}' is disallowed for on-chain recipient recovery",
                envelope_form.name()
            ),
            Self::InvalidOperationDeclarationTable => write!(
                f,
                "operation_declarations does not match canonical thirteen-operation read-only table"
            ),
            Self::NonReadOnlyChainEffectDeclared {
                effect_posture,
                crash_repetition,
                can_raise_post_admission_refusal,
            } => write!(
                f,
                "non-read-only chain effect declared: posture='{}', crash_repetition='{}', post_admission_refusal={can_raise_post_admission_refusal}",
                effect_posture.name(),
                crash_repetition.name()
            ),
            Self::StageOperationOutsideAccessScope { operation } => write!(
                f,
                "stage operation '{}' lies outside required access scope",
                operation.name()
            ),
            Self::PostQuantumOnlyReleaseSetOnBase => {
                write!(f, "post-quantum-only release set is disallowed on 'base'")
            }
            Self::DisallowedStageHashCardPolicy {
                chain,
                hash_card_form,
                is_priced,
            } => write!(
                f,
                "disallowed stage hash-card form '{}' on '{}' (priced={is_priced})",
                hash_card_form.name(),
                chain.name()
            ),
            Self::DisallowedStageVerifierForm {
                chain,
                verifier_form,
            } => write!(
                f,
                "disallowed stage verifier form '{}' on '{}'",
                verifier_form.name(),
                chain.name()
            ),
        }
    }
}

impl std::error::Error for ChainDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LedgerViews(err) => Some(err),
            Self::IdempotencyPrimitives(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow
            | Self::ScopeCaip2NamespaceMismatch { .. }
            | Self::EmptyAllowedOperations
            | Self::ArchiveRecoveryDisallowedByScope
            | Self::ContractAllowlistCountOutOfBounds { .. }
            | Self::NamespaceAllowlistRequiresAssetReadOperation
            | Self::NamespaceAllowlistCountOutOfBounds { .. }
            | Self::InvalidAliasNamespaceSpelling { .. }
            | Self::ServiceCaip2NamespaceMismatch { .. }
            | Self::DuplicateRegistryAndAdapterContracts
            | Self::BaseConfidentialOrUnrestrictedPricingDisallowed
            | Self::EmptyAdmittedFormSet
            | Self::MandatoryProtocolGuardDisabled
            | Self::QuorumEndpointCountBelowMinimum { .. }
            | Self::StandaloneClassicalVerifierOnChainPq { .. }
            | Self::ConjunctivePairingVerifierDisallowedByMode { .. }
            | Self::ProofCeilingOutOfBounds { .. }
            | Self::ChainPqRuntimeLimitBelowFloor { .. }
            | Self::ValidatorSetBelowBftFloor { .. }
            | Self::InvalidBFreezeContinuitySnapshot
            | Self::MemberChainMismatch { .. }
            | Self::MemberCaip2ChainIdMismatch
            | Self::ChainFormsMismatch { .. }
            | Self::DisallowedArchiveEnvelopeForm { .. }
            | Self::InvalidOperationDeclarationTable
            | Self::NonReadOnlyChainEffectDeclared { .. }
            | Self::StageOperationOutsideAccessScope { .. }
            | Self::PostQuantumOnlyReleaseSetOnBase
            | Self::DisallowedStageHashCardPolicy { .. }
            | Self::DisallowedStageVerifierForm { .. } => None,
        }
    }
}
