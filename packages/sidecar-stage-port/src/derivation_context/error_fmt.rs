//! Secret-free `Display` and `std::error::Error` implementations for [`DerivationContextError`] and [`DeriveContextMaterialFailureReason`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{DerivationContextError, DeriveContextMaterialFailureReason};

impl Display for DerivationContextError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper failure: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper failure: {err}"),
            Self::IdempotencyPrimitives(err) => {
                write!(f, "idempotency primitive failure: {err}")
            }
            Self::DeploymentIdentity(err) => write!(f, "deployment identity failure: {err}"),
            Self::PieceGeometry(err) => write!(f, "piece geometry failure: {err}"),
            Self::MerkleCommitment(err) => write!(f, "merkle commitment failure: {err}"),
            Self::CredentialForms(err) => write!(f, "credential forms failure: {err}"),
            Self::CapsuleAndKeyForms(err) => write!(f, "capsule and key forms failure: {err}"),
            Self::CompatibilitySuite(err) => write!(f, "compatibility suite failure: {err}"),
            Self::FormScopeMismatch {
                expected_tier,
                actual_tier,
            } => write!(
                f,
                "derivation context form tier {} disagreed with scope tier {}",
                expected_tier.name(),
                actual_tier.name()
            ),
            Self::InvalidRoleForScopeTier { role, tier } => write!(
                f,
                "derivation role {} does not belong to scope tier {}",
                role.name(),
                tier.name()
            ),
            Self::PublisherLineageForbiddenUnderEscrow { role, posture } => write!(
                f,
                "deterministic publisher role {} is forbidden under authority posture {}",
                role.name(),
                posture.name()
            ),
            Self::FirstFinderEscrowRequiresAssetScope { actual_scope } => write!(
                f,
                "first_finder_escrow requires asset_scope credential form, received {}",
                actual_scope.name()
            ),
            Self::FirstFinderEscrowRequiresPublicDisclosure { actual_mode } => write!(
                f,
                "first_finder_escrow requires public plaintext disclosure, received {}",
                actual_mode.name()
            ),
            Self::ConfidentialDisclosureRequiresLatticeCapability {
                disclosure_mode,
                capability_choice,
            } => write!(
                f,
                "confidential plaintext disclosure {} requires lattice capability, received {}",
                disclosure_mode.name(),
                capability_choice.name()
            ),
            Self::DisallowedSuiteKdfForCapability {
                suite_kdf,
                capability_choice,
            } => write!(
                f,
                "suite KDF {} is disallowed for algebraic capability {}",
                suite_kdf.name(),
                capability_choice.name()
            ),
            Self::DisallowedWrapSuiteForCredentialForm {
                wrap_suite,
                credential_form,
            } => write!(
                f,
                "sidecar wrap suite {} is disallowed for credential form {}",
                wrap_suite.name(),
                credential_form.name()
            ),
            Self::DisallowedCommitmentSchemeForCapability {
                scheme_id,
                capability_choice,
            } => write!(
                f,
                "commitment scheme {} is disallowed for algebraic capability {}",
                scheme_id.name(),
                capability_choice.name()
            ),
            Self::DualKemRoleRequiresAlternativeDForm { actual_form } => write!(
                f,
                "dual_kem_combine requires alternative_d_dual_entitlement, received {}",
                actual_form.name()
            ),
            Self::PublisherAssetRootRequiresCtMerkle512 { actual_scheme_id } => write!(
                f,
                "universal publisher asset_root requires ct_merkle_512_4k_v1, received {}",
                actual_scheme_id.name()
            ),
            Self::MissingPublisherAssetRootForCapsuleCoins => {
                f.write_str("publisher_capsule_coins requires publisher_asset_root")
            }
            Self::UnexpectedPublisherAssetRoot { role } => write!(
                f,
                "parameter_set_group role {} forbids publisher_asset_root",
                role.name()
            ),
            Self::CiphertextRootSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id,
            } => write!(
                f,
                "ciphertext_root scheme {} disagreed with deployment commitment scheme {}",
                actual_scheme_id.name(),
                expected_scheme_id.name()
            ),
            Self::AssetRootDisagreesWithPublicPlaintextCommitment => {
                f.write_str("asset_root disagreed with public plaintext_commitment root")
            }
            Self::CounterLayoutMismatch {
                expected_layout,
                iv_layout,
                geometry_layout,
            } => write!(
                f,
                "counter layout mismatch (expected {}, iv {}, geometry {})",
                expected_layout.name(),
                iv_layout.name(),
                geometry_layout.name()
            ),
            Self::CounterBlockExceedsThirtyTwoBitLayout { block_index } => write!(
                f,
                "block counter index {block_index} exceeds 32-bit 96/32 counter ceiling"
            ),
            Self::CallerContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "caller_context length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::TranscriptLengthOverflow => {
                f.write_str("derivation transcript framing length overflowed")
            }
            Self::NonDeploymentScopedContext { tier } => write!(
                f,
                "deployment-scoped verification refused non-deployment scope tier {}",
                tier.name()
            ),
            Self::DeploymentNonceInvariantConflict { conflict_field } => write!(
                f,
                "shared deployment_id violated nonce invariant on field {}",
                conflict_field.name()
            ),
            Self::OverlappingGroupCounterSpans {
                left_group,
                right_group,
            } => write!(
                f,
                "piece groups {} and {} have overlapping AES-CTR block counter windows",
                left_group.index(),
                right_group.index()
            ),
            Self::DuplicateDerivationSlot { role, group_index } => match group_index {
                Some(idx) => write!(
                    f,
                    "duplicate derivation slot for role {} on group {}",
                    role.name(),
                    idx.index()
                ),
                None => write!(f, "duplicate derivation slot for role {}", role.name()),
            },
            Self::HashCardDeploymentIdMismatch => {
                f.write_str("deployment hash card deployment_id disagreed with context")
            }
            Self::HashCardBindingMismatch { mismatch_field } => write!(
                f,
                "deployment hash card binding disagreed on field {}",
                mismatch_field.name()
            ),
            Self::HashCardMissingParameterSetSidecar {
                parameter_set_digest,
            } => write!(
                f,
                "deployment hash card omitted live sidecar for parameter_set_digest ({})",
                parameter_set_digest.form_descriptor().name()
            ),
            Self::SingleUseDeploymentIdMismatch => {
                f.write_str("single-use deployment_id disagreed with derivation context")
            }
            Self::SingleUseIvMaterialKindMismatch { actual_kind } => match actual_kind {
                Some(kind) => write!(
                    f,
                    "single-use initialization vector required payload_cipher_iv, received {}",
                    kind.name()
                ),
                None => f.write_str(
                    "single-use initialization vector required public payload_cipher_iv, received secret material",
                ),
            },
            Self::SingleUseInitializationVectorMismatch => f.write_str(
                "single-use initialization vector bytes disagreed with derivation context",
            ),
        }
    }
}

impl Error for DerivationContextError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::IdempotencyPrimitives(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::CapsuleAndKeyForms(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
            Self::FormScopeMismatch { .. }
            | Self::InvalidRoleForScopeTier { .. }
            | Self::PublisherLineageForbiddenUnderEscrow { .. }
            | Self::FirstFinderEscrowRequiresAssetScope { .. }
            | Self::FirstFinderEscrowRequiresPublicDisclosure { .. }
            | Self::ConfidentialDisclosureRequiresLatticeCapability { .. }
            | Self::DisallowedSuiteKdfForCapability { .. }
            | Self::DisallowedWrapSuiteForCredentialForm { .. }
            | Self::DisallowedCommitmentSchemeForCapability { .. }
            | Self::DualKemRoleRequiresAlternativeDForm { .. }
            | Self::PublisherAssetRootRequiresCtMerkle512 { .. }
            | Self::MissingPublisherAssetRootForCapsuleCoins
            | Self::UnexpectedPublisherAssetRoot { .. }
            | Self::CiphertextRootSchemeMismatch { .. }
            | Self::AssetRootDisagreesWithPublicPlaintextCommitment
            | Self::CounterLayoutMismatch { .. }
            | Self::CounterBlockExceedsThirtyTwoBitLayout { .. }
            | Self::CallerContextExceedsMaximum { .. }
            | Self::TranscriptLengthOverflow
            | Self::NonDeploymentScopedContext { .. }
            | Self::DeploymentNonceInvariantConflict { .. }
            | Self::OverlappingGroupCounterSpans { .. }
            | Self::DuplicateDerivationSlot { .. }
            | Self::HashCardDeploymentIdMismatch
            | Self::HashCardBindingMismatch { .. }
            | Self::HashCardMissingParameterSetSidecar { .. }
            | Self::SingleUseDeploymentIdMismatch
            | Self::SingleUseIvMaterialKindMismatch { .. }
            | Self::SingleUseInitializationVectorMismatch => None,
        }
    }
}

impl Display for DeriveContextMaterialFailureReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ContextValidation(err) => write!(f, "context validation failed: {err}"),
            Self::ContextFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "context form mismatch (expected role {}, actual role {})",
                expected_form.role().name(),
                actual_form.role().name()
            ),
            Self::PublicTranscriptCannotDeriveSecret => {
                f.write_str("public transcript-only source cannot derive secret material")
            }
            Self::ConfidentialSourceRequiresSecretRequest => {
                f.write_str("confidential source requires a secret digest or XOF request")
            }
            Self::CustodyProtectedSecretOutputForbidden { material_kind } => write!(
                f,
                "derived output forbids custody_protected secret material kind {}",
                material_kind.name()
            ),
            Self::SecretDigestWidthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "secret 64-byte digest requires {expected_bytes}B form, received {actual_bytes}B"
            ),
            Self::XofOutputLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "requested XOF length {actual_bytes}B lies outside [{min_bytes}B, {max_bytes}B]"
            ),
            Self::UnselectedHashingMember { identifier } => write!(
                f,
                "hashing-port member {} is not registered in DeriveContextMaterialDeps",
                identifier.name()
            ),
            Self::SecurityTierBelowContextRequirement {
                required_tier,
                member_tier,
            } => write!(
                f,
                "hashing member security tier {} is below required floor {}",
                member_tier.name(),
                required_tier.name()
            ),
            Self::HashingAcceptance(err) => write!(f, "hashing form acceptance refused: {err}"),
            Self::HashingDeclaration(err) => write!(f, "hashing product failure: {err}"),
            Self::HashingCall(err) => write!(f, "hashing port call failed: {err}"),
        }
    }
}
