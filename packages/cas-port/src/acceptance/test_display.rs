//! Exhaustive unit tests for secret-free `Display`, `std::error::Error::source`, and `Send + Sync + 'static` proofs across all [`CasCompositionRefusal`] variants in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};

use crate::declaration::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceKind,
    CasEvictionFormDescriptor, CasFinalityMode, CasHitAccessBoundaryForm, CasInputSlotName,
    CasOperationKind, CasPinFormDescriptor, CasQuotaBytesConstructorParamsOverrides, CasQuotaMode,
    CasRootFormDescriptor, CasSymlinkPolicyForm, CasTarballByteLimitConstructorParamsOverrides,
    MAX_CAS_TARBALL_BYTE_LENGTH, build_cas_quota_bytes, build_cas_tarball_byte_limit,
};

use super::interface::CasCompositionRefusal;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, PR-04, PR-05, PR-06, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every CasCompositionRefusal variant implements Send + Sync + 'static, formats non-empty secret-free canonical Display text containing its typed domain spellings/bounds, and returns None from Error::source().
/// Arrange: all 31 closed CasCompositionRefusal variants paired with an expected canonical token substring.
/// Act: check Send + Sync + 'static, format each variant via Display, and call std::error::Error::source().
/// Assert: every formatted message contains its expected canonical token, is non-empty, and Error::source() is None.
#[test]
fn refusal_display_formats_all_variants_with_canonical_spellings_and_none_source() {
    // Arrange
    assert_send_sync_static::<CasCompositionRefusal>();
    let limit_small = build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
        max_tarball_bytes: Some(4_096_u64),
    });
    let limit_large = build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
        max_tarball_bytes: Some(8_192_u64),
    });
    let quota_small = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(2_048_u64),
    });
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let secret_single_use = SingleUseFormDescriptor::AssetScoped { secret_form };
    let public_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };
    let root_form = CasRootFormDescriptor::CtMerkle512PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

    let variants = [
        (
            CasCompositionRefusal::SymlinkPolicyViolation {
                requested_policy: CasSymlinkPolicyForm::SymlinksPermitted,
            },
            "symlinks_permitted",
        ),
        (
            CasCompositionRefusal::CiphertextStoreCoupling {
                requested_isolation: CasCiphertextIsolationForm::SharedWithCiphertextStore,
            },
            "shared_with_ciphertext_store",
        ),
        (
            CasCompositionRefusal::HitRequiresRemoteOrAuthorization {
                requested_boundary: CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
            },
            "requires_remote_or_authorization",
        ),
        (
            CasCompositionRefusal::UnacceptedQuotaMode {
                requested_mode: CasQuotaMode::BoundedBytes,
            },
            "bounded_bytes",
        ),
        (
            CasCompositionRefusal::UnacceptedEvictionForm {
                requested_form: CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
            },
            "refuse_on_quota_exceeded",
        ),
        (
            CasCompositionRefusal::ZeroDeclaredTarballByteCeiling,
            "tarball",
        ),
        (
            CasCompositionRefusal::DeclaredTarballCeilingExceedsProtocolMaximum {
                declared_bytes: 2_000_000_000_u64,
                protocol_max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
            },
            "2000000000",
        ),
        (
            CasCompositionRefusal::DeclaredTarballCeilingExceedsMemberLimit {
                declared_limit: limit_large,
                member_limit: limit_small,
            },
            "8192",
        ),
        (
            CasCompositionRefusal::BoundedQuotaBelowTarballCeiling {
                quota_bytes: quota_small,
                tarball_ceiling: limit_small,
            },
            "2048",
        ),
        (
            CasCompositionRefusal::ReadOnlyOperationRequestsFinality {
                operation: CasOperationKind::ServeHit,
                requested_finality: CasFinalityMode::Compensable,
            },
            "serve_hit",
        ),
        (
            CasCompositionRefusal::ReadOnlyOperationWiresSagaHandlers {
                operation: CasOperationKind::InspectCachePolicy,
                finalizer_wired: true,
                compensation_wired: false,
            },
            "inspect_cache_policy",
        ),
        (
            CasCompositionRefusal::MissingIrreversibleFinalityMode {
                operation: CasOperationKind::CommitArtifact,
            },
            "commit_artifact",
        ),
        (
            CasCompositionRefusal::TerminalFinalityForbidden {
                operation: CasOperationKind::CommitArtifact,
                requested_finality: CasFinalityMode::Terminal,
            },
            "terminal",
        ),
        (
            CasCompositionRefusal::UnacceptedOperationFinalityMode {
                operation: CasOperationKind::FinalizeCommit,
                requested_finality: CasAdmittedFinalityMode::Compensable,
            },
            "finalize_commit",
        ),
        (
            CasCompositionRefusal::PostEffectRefusalRequiresCompensableStage {
                operation: CasOperationKind::CommitArtifact,
            },
            "commit_artifact",
        ),
        (
            CasCompositionRefusal::CompensableStageMissingSagaWiring {
                operation: CasOperationKind::PinProject,
                finalizer_wired: true,
                compensation_wired: false,
            },
            "pin_project",
        ),
        (
            CasCompositionRefusal::ResumableStageWiresCompensableHandlers {
                operation: CasOperationKind::UnpinProject,
                finalizer_wired: false,
                compensation_wired: true,
            },
            "unpin_project",
        ),
        (
            CasCompositionRefusal::UnadmittedCrashRepetition {
                operation: CasOperationKind::CommitArtifact,
            },
            "commit_artifact",
        ),
        (
            CasCompositionRefusal::UnacceptedExecutionScope {
                operation: CasOperationKind::ServeHit,
                requested_scope: IdempotencyScopeKind::SagaRun,
            },
            "saga_run",
        ),
        (
            CasCompositionRefusal::SecretSingleUseTicketForbidden {
                single_use_form: secret_single_use,
                secret_form,
            },
            "piece_group_key:memory_only:32B",
        ),
        (
            CasCompositionRefusal::SingleUseTicketByteLengthOutOfBounds {
                declared_byte_length: 0,
                min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
            },
            "8388608",
        ),
        (
            CasCompositionRefusal::UnexpectedInputSlot {
                operation: CasOperationKind::ServeHit,
                slot: CasInputSlotName::SingleUseTicket,
            },
            "single_use_ticket",
        ),
        (
            CasCompositionRefusal::PublicSingleUseTicketNotAdmittedByMember {
                single_use_form: public_single_use,
            },
            "unscoped:public:signed_intent:32B",
        ),
        (
            CasCompositionRefusal::MissingRequiredInputSlot {
                operation: CasOperationKind::PinProject,
                slot: CasInputSlotName::ProjectPin,
            },
            "project_pin",
        ),
        (
            CasCompositionRefusal::NonPlaintextPublicCtMerkle512RootForm {
                operation: CasOperationKind::ServeHit,
                actual_form: MerkleRootForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            "blake3_bao_1k",
        ),
        (
            CasCompositionRefusal::UnacceptedRootForm {
                operation: CasOperationKind::CommitArtifact,
                root_form,
            },
            "field_frame",
        ),
        (
            CasCompositionRefusal::CommitArtifactSlotCodecOrRoleMismatch {
                root_form,
                outboard_form: MerkleOutboardForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                verified_slice_form: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            "ciphertext",
        ),
        (
            CasCompositionRefusal::UnacceptedCommitProvenanceKind {
                provenance_kind: CasCommitProvenanceKind::AuthorizedCiphertextDecryption,
            },
            "authorized_ciphertext_decryption",
        ),
        (
            CasCompositionRefusal::UnacceptedAuthorizedDeploymentIdForm {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            "deployment_id_bytes64",
        ),
        (
            CasCompositionRefusal::InvalidOperationPinForm {
                operation: CasOperationKind::PinProject,
                pin_form: CasPinFormDescriptor::LiveProjectUnpin,
            },
            "live_project_unpin",
        ),
        (
            CasCompositionRefusal::UnacceptedPinForm {
                operation: CasOperationKind::UnpinProject,
                pin_form: CasPinFormDescriptor::LiveProjectUnpin,
            },
            "unpin_project",
        ),
    ];

    // Act & Assert
    for (refusal, expected_token) in variants {
        // Act
        let rendered = refusal.to_string();
        let source = refusal.source();

        // Assert
        assert!(
            !rendered.is_empty(),
            "Display output must be non-empty for {refusal:?}"
        );
        assert!(
            rendered.contains(expected_token),
            "Display output {rendered:?} must contain {expected_token:?}"
        );
        assert!(source.is_none());
    }
} // refusal_display_formats_all_variants_with_canonical_spellings_and_none_source
