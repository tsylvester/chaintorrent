//! Unit tests for secret-free `Display`, `std::error::Error::source`, and `Send + Sync + 'static` bounds across all 37 variants of [`ConsumptionStageCompositionRefusal`] in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    PIECE_GROUP_KEY_ENCODED_BYTES, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ConsumptionCrossSlotRelation, ConsumptionInnerFamilyKind, ConsumptionInputSlot,
    ConsumptionOperationKind,
};

use super::{ConsumptionFreshnessWindowKind, ConsumptionStageCompositionRefusal};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-NONE
/// Contract: every ConsumptionStageCompositionRefusal variant is Send + Sync + 'static, formats a secret-free diagnostic via Display naming its closed identifiers/bounds, and returns None from Error::source().
/// Arrange: table covering all 37 closed variants of ConsumptionStageCompositionRefusal alongside expected diagnostic substrings.
/// Act: assert Send + Sync + 'static, format each variant via Display, and call Error::source().
/// Assert: every formatted message is non-empty, contains its expected identifier or bound text, and Error::source() returns None on every variant.
#[test]
fn composition_refusal_display_is_secret_free_and_source_is_none_across_all_variants() {
    // Arrange
    assert_send_sync_static::<ConsumptionStageCompositionRefusal>();
    let piece_group_su = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
        },
    };
    let public_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    };
    let cases: [(&str, ConsumptionStageCompositionRefusal, &str); 37] = [
        (
            "OperationNotAccepted",
            ConsumptionStageCompositionRefusal::OperationNotAccepted {
                operation: ConsumptionOperationKind::AuthorizeAttempt,
            },
            "authorize_attempt",
        ),
        (
            "OperationInputFormMismatch",
            ConsumptionStageCompositionRefusal::OperationInputFormMismatch {
                expected_operation: ConsumptionOperationKind::AuthorizeAttempt,
                actual_operation: ConsumptionOperationKind::EvaluateIntervalZeroization,
            },
            "evaluate_interval_zeroization",
        ),
        (
            "RequiredInnerFamilyMissing",
            ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
                inner_family: ConsumptionInnerFamilyKind::PlaintextCasCommit,
            },
            "plaintext_cas_commit",
        ),
        (
            "RequiredCrossSlotRelationMissing",
            ConsumptionStageCompositionRefusal::RequiredCrossSlotRelationMissing {
                operation: ConsumptionOperationKind::AuthorizeAttempt,
                relation: ConsumptionCrossSlotRelation::QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet,
            },
            "quorum_view_fresh_within_tau_soft_and_device_within_tau_wallet",
        ),
        (
            "QuorumConfiguredNodesBelowDeclarationMinimum",
            ConsumptionStageCompositionRefusal::QuorumConfiguredNodesBelowDeclarationMinimum {
                configured_nodes: 3,
                declaration_min_nodes: 5,
            },
            "5",
        ),
        (
            "QuorumRequiredAgreementsBelowDeclarationMinimum",
            ConsumptionStageCompositionRefusal::QuorumRequiredAgreementsBelowDeclarationMinimum {
                required_agreements: 2,
                declaration_min_agreements: 3,
            },
            "3",
        ),
        (
            "FreshnessWindowExceedsDeclarationMaximum",
            ConsumptionStageCompositionRefusal::FreshnessWindowExceedsDeclarationMaximum {
                window_kind: ConsumptionFreshnessWindowKind::StateViewTauSoft,
                actual_seconds: 120,
                declaration_max_seconds: 60,
            },
            "state_view_tau_soft",
        ),
        (
            "PendingSettlementAttemptsExceedDeclarationMaximum",
            ConsumptionStageCompositionRefusal::PendingSettlementAttemptsExceedDeclarationMaximum {
                actual_attempts: 8,
                declaration_max_attempts: 4,
            },
            "8",
        ),
        (
            "BatchSizeExceedsDeclarationMaximum",
            ConsumptionStageCompositionRefusal::BatchSizeExceedsDeclarationMaximum {
                actual_batch_size: 32,
                declaration_max_batch_size: 16,
            },
            "32",
        ),
        (
            "HashCardFormNotAccepted",
            ConsumptionStageCompositionRefusal::HashCardFormNotAccepted {
                form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            },
            "hash_card",
        ),
        (
            "CompatibilityStatementFormNotAccepted",
            ConsumptionStageCompositionRefusal::CompatibilityStatementFormNotAccepted {
                form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
            "compatibility_statement",
        ),
        (
            "ReleaseSetFormNotAccepted",
            ConsumptionStageCompositionRefusal::ReleaseSetFormNotAccepted {
                form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            },
            "release_set",
        ),
        (
            "PieceGeometryFormNotAccepted",
            ConsumptionStageCompositionRefusal::PieceGeometryFormNotAccepted {
                form: PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                },
            },
            "piece_geometry",
        ),
        (
            "GroupIndexFormNotAccepted",
            ConsumptionStageCompositionRefusal::GroupIndexFormNotAccepted {
                form: GroupIndexForm::EvmAbi,
            },
            "group_index",
        ),
        (
            "CommitmentSchemeNotAccepted",
            ConsumptionStageCompositionRefusal::CommitmentSchemeNotAccepted {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            "commitment_scheme",
        ),
        (
            "DisclosureModeNotAccepted",
            ConsumptionStageCompositionRefusal::DisclosureModeNotAccepted {
                disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            "disclosure_mode",
        ),
        (
            "PlaintextOutboardFormNotAccepted",
            ConsumptionStageCompositionRefusal::PlaintextOutboardFormNotAccepted {
                form: MerkleOutboardForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            "plaintext_outboard",
        ),
        (
            "SwarmLocatorFormNotAccepted",
            ConsumptionStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: ConsumptionInputSlot::SwarmLocator,
                form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
            "swarm_locator",
        ),
        (
            "CredentialFormNotAccepted",
            ConsumptionStageCompositionRefusal::CredentialFormNotAccepted {
                credential_form: CredentialForm::C12MpCat5Asset,
            },
            "credential_form",
        ),
        (
            "EnvelopeAlgebraNotAccepted",
            ConsumptionStageCompositionRefusal::EnvelopeAlgebraNotAccepted {
                algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            },
            "envelope_algebra",
        ),
        (
            "WrapSuiteNotAccepted",
            ConsumptionStageCompositionRefusal::WrapSuiteNotAccepted {
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            },
            "wrap_suite",
        ),
        (
            "ChainFormsNotAccepted",
            ConsumptionStageCompositionRefusal::ChainFormsNotAccepted {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            "chain_forms",
        ),
        (
            "HandshakeKeyFormNotAccepted",
            ConsumptionStageCompositionRefusal::HandshakeKeyFormNotAccepted {
                form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            "handshake_key",
        ),
        (
            "SingleUseDecryptFormNotAccepted",
            ConsumptionStageCompositionRefusal::SingleUseDecryptFormNotAccepted {
                actual_form: piece_group_su,
            },
            "single_use",
        ),
        (
            "EmptyAttemptContextFormSet",
            ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet,
            "attempt_context",
        ),
        (
            "AttemptContextAssetRootSchemeMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextAssetRootSchemeMismatch {
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            "asset_root",
        ),
        (
            "AttemptContextDeploymentIdFormMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextDeploymentIdFormMismatch {
                expected_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                actual_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            "deployment_id",
        ),
        (
            "AttemptContextParameterSetDigestFormMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextParameterSetDigestFormMismatch {
                expected_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                actual_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
            "parameter_set_digest",
        ),
        (
            "AttemptContextPrincipalFormMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            "principal",
        ),
        (
            "AttemptContextEntitlementFormMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextEntitlementFormMismatch {
                expected_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_form: EntitlementIdFormDescriptor::EvmUint256,
            },
            "entitlement",
        ),
        (
            "AttemptContextHandshakeKeyFormMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextHandshakeKeyFormMismatch {
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            "handshake_key",
        ),
        (
            "AttemptContextDeviceKeyFormMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextDeviceKeyFormMismatch {
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            "device_key",
        ),
        (
            "AttemptContextIntervalFormMismatch",
            ConsumptionStageCompositionRefusal::AttemptContextIntervalFormMismatch {
                expected_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                actual_form: IntervalIndexFormDescriptor::GenesisZero,
            },
            "interval",
        ),
        (
            "AttemptContextTierBelowMinimum",
            ConsumptionStageCompositionRefusal::AttemptContextTierBelowMinimum {
                declared_tier: SettlementTierIdentifier::Included,
                min_tier: SettlementTierIdentifier::Soft,
            },
            "tier",
        ),
        (
            "PairwiseEnvelopeAlgebraRefused",
            ConsumptionStageCompositionRefusal::PairwiseEnvelopeAlgebraRefused {
                slot: ConsumptionInputSlot::Envelope,
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
            "envelope",
        ),
        (
            "NonMemoryOnlySingleUseDecryptFormRefused",
            ConsumptionStageCompositionRefusal::NonMemoryOnlySingleUseDecryptFormRefused {
                actual_form: public_su,
            },
            "memory_only",
        ),
        (
            "InputSlotFormMismatch",
            ConsumptionStageCompositionRefusal::InputSlotFormMismatch {
                slot: ConsumptionInputSlot::SingleUseDecryptInput,
            },
            "single_use_decrypt_input",
        ),
    ];

    // Act & Assert
    for (label, refusal, expected_substr) in cases {
        let rendered = refusal.to_string();
        assert!(
            rendered.contains(expected_substr),
            "case {label} rendered {rendered:?}, expected substring {expected_substr:?}"
        );
        assert!(
            refusal.source().is_none(),
            "case {label} unexpectedly returned Some from Error::source()"
        );
    }
} // composition_refusal_display_is_secret_free_and_source_is_none_across_all_variants
