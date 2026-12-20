//! Unit tests proving [`super::SidecarStageRefusalDetail`] and [`super::PreEffectSidecarRefusalDetail`] pre-decapsulation validation-phase classification.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{CompatibilitySuiteError, DeploymentAuthorityPosture};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, build_compatibility_suite_id, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, MerkleRootConstructorParamsOverrides,
    PlaintextRootDisclosureMode, build_merkle_root,
};
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryError, build_group_index};
use protocol_products::swarm_locators::{SwarmLocatorKind, SwarmLocatorScope, SwarmLocatorsError};

use crate::declaration::{
    SidecarInputSlot, SidecarStageDeclarationError, SidecarStageIdentifier, SidecarValidationPhase,
};

use super::{PreEffectSidecarRefusalDetail, SidecarStageRefusalDetail};

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-PHASE-RELEASE-AND-HASH-CARD
/// Contract: validation_phase maps PreDecapsulationHashCardRefusal, CompatibilitySuite, and Declaration(ValidationPhaseInvariantFailed { phase: ReleaseAndHashCardAdmission }) to Some(ReleaseAndHashCardAdmission) on both SidecarStageRefusalDetail and PreEffectSidecarRefusalDetail.
/// Arrange: all three ReleaseAndHashCardAdmission refusal variants on PreEffectSidecarRefusalDetail and widened SidecarStageRefusalDetail.
/// Act: evaluate validation_phase() on each pre-effect and widened refusal detail.
/// Assert: every call returns Some(SidecarValidationPhase::ReleaseAndHashCardAdmission).
#[test]
fn validation_phase_maps_release_and_hash_card_variants() {
    // Arrange
    let pre_cases = [
        PreEffectSidecarRefusalDetail::PreDecapsulationHashCardRefusal {
            deployment_id: build_deployment_id(Default::default()),
            suite_id: build_compatibility_suite_id(Default::default()),
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            disclosure_mode: PlaintextRootDisclosureMode::Public,
        },
        PreEffectSidecarRefusalDetail::CompatibilitySuite(
            CompatibilitySuiteError::DeploymentIdentity(
                DeploymentIdentityError::EmptyProductEncoding,
            ),
        ),
        PreEffectSidecarRefusalDetail::Declaration(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::ReleaseAndHashCardAdmission,
            },
        ),
    ];

    // Act
    let pre_phases: Vec<_> = pre_cases.iter().map(|d| d.validation_phase()).collect();
    let wide_phases: Vec<_> = pre_cases
        .into_iter()
        .map(|d| d.into_refusal_detail().validation_phase())
        .collect();

    // Assert
    assert_eq!(
        pre_phases,
        vec![Some(SidecarValidationPhase::ReleaseAndHashCardAdmission); 3]
    );
    assert_eq!(
        wide_phases,
        vec![Some(SidecarValidationPhase::ReleaseAndHashCardAdmission); 3]
    );
} // validation_phase_maps_release_and_hash_card_variants

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-PHASE-MANIFEST-GEOMETRY-AND-BOUNDS
/// Contract: validation_phase maps ManifestBoundsRefusal, PieceGeometry, and Declaration(ValidationPhaseInvariantFailed { phase: ManifestGeometryAndExtentBounds }) to Some(ManifestGeometryAndExtentBounds) on both SidecarStageRefusalDetail and PreEffectSidecarRefusalDetail.
/// Arrange: all four ManifestGeometryAndExtentBounds refusal cases (ManifestBoundsRefusal with None and Some offending_group_index, PieceGeometry, and Declaration phase failure).
/// Act: evaluate validation_phase() on each pre-effect and widened refusal detail.
/// Assert: every call returns Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds).
#[test]
fn validation_phase_maps_manifest_geometry_and_bounds_variants() {
    // Arrange
    let pre_cases = [
        PreEffectSidecarRefusalDetail::ManifestBoundsRefusal {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            group_count: 8,
            max_admitted_groups: 4,
            offending_group_index: None,
        },
        PreEffectSidecarRefusalDetail::ManifestBoundsRefusal {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            group_count: 8,
            max_admitted_groups: 4,
            offending_group_index: Some(build_group_index(Default::default())),
        },
        PreEffectSidecarRefusalDetail::PieceGeometry(
            PieceGeometryError::UnknownEncodingVersionName {
                unrecognized_name: "v2".to_owned(),
            },
        ),
        PreEffectSidecarRefusalDetail::Declaration(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
            },
        ),
    ];

    // Act
    let pre_phases: Vec<_> = pre_cases.iter().map(|d| d.validation_phase()).collect();
    let wide_phases: Vec<_> = pre_cases
        .into_iter()
        .map(|d| d.into_refusal_detail().validation_phase())
        .collect();

    // Assert
    assert_eq!(
        pre_phases,
        vec![Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds); 4]
    );
    assert_eq!(
        wide_phases,
        vec![Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds); 4]
    );
} // validation_phase_maps_manifest_geometry_and_bounds_variants

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-PHASE-LIVE-SET-AND-SIDECAR-ROOT
/// Contract: validation_phase maps ParameterSetNotLive, SidecarRootMismatch, SidecarLocatorBindingMismatch, DeploymentIdentity, MerkleCommitment, SwarmLocators, CredentialForms, and Declaration(ValidationPhaseInvariantFailed { phase: LiveParameterSetAndSidecarRoot }) to Some(LiveParameterSetAndSidecarRoot).
/// Arrange: all eight LiveParameterSetAndSidecarRoot variants on PreEffectSidecarRefusalDetail and widened SidecarStageRefusalDetail.
/// Act: evaluate validation_phase() across all eight variants.
/// Assert: every pre-effect and widened call returns Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot).
#[test]
fn validation_phase_maps_live_parameter_set_and_sidecar_root_variants() {
    // Arrange
    let pre_cases = [
        PreEffectSidecarRefusalDetail::ParameterSetNotLive {
            deployment_id: build_deployment_id(Default::default()),
            parameter_set_digest: build_parameter_set_digest(Default::default()),
            credential_form: CredentialForm::C12MpCat5Asset,
            identity_scope: IdentityScope::Asset,
        },
        PreEffectSidecarRefusalDetail::SidecarRootMismatch {
            deployment_id: build_deployment_id(Default::default()),
            parameter_set_digest: build_parameter_set_digest(Default::default()),
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            expected_sidecar_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                bytes: Some([0x33_u8; 64]),
                ..Default::default()
            }),
            actual_sidecar_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                bytes: Some([0x44_u8; 64]),
                ..Default::default()
            }),
        },
        PreEffectSidecarRefusalDetail::SidecarLocatorBindingMismatch {
            deployment_id: build_deployment_id(Default::default()),
            parameter_set_digest: build_parameter_set_digest(Default::default()),
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            locator_scope: SwarmLocatorScope::DeploymentSidecar,
        },
        PreEffectSidecarRefusalDetail::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding,
        ),
        PreEffectSidecarRefusalDetail::MerkleCommitment(MerkleCommitmentError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength,
        )),
        PreEffectSidecarRefusalDetail::SwarmLocators(SwarmLocatorsError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding,
        )),
        PreEffectSidecarRefusalDetail::CredentialForms(CredentialFormsError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength,
        )),
        PreEffectSidecarRefusalDetail::Declaration(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            },
        ),
    ];

    // Act
    let pre_phases: Vec<_> = pre_cases.iter().map(|d| d.validation_phase()).collect();
    let wide_phases: Vec<_> = pre_cases
        .into_iter()
        .map(|d| d.into_refusal_detail().validation_phase())
        .collect();

    // Assert
    assert_eq!(
        pre_phases,
        vec![Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot); 8]
    );
    assert_eq!(
        wide_phases,
        vec![Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot); 8]
    );
} // validation_phase_maps_live_parameter_set_and_sidecar_root_variants

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-PHASE-ENTRY-AND-CAPSULE-WELL-FORMEDNESS
/// Contract: validation_phase maps PreDecapsulationEntryOrCapsuleRefusal, CapsuleAndKeyForms, SecretWrapper, SingleUseWrapper, and Declaration(ValidationPhaseInvariantFailed { phase: EntryAndCapsuleWellFormedness }) to Some(EntryAndCapsuleWellFormedness).
/// Arrange: all five EntryAndCapsuleWellFormedness variants on PreEffectSidecarRefusalDetail and widened SidecarStageRefusalDetail.
/// Act: evaluate validation_phase() across all five variants.
/// Assert: every pre-effect and widened call returns Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness).
#[test]
fn validation_phase_maps_entry_and_capsule_well_formedness_variants() {
    // Arrange
    let pre_cases = [
        PreEffectSidecarRefusalDetail::PreDecapsulationEntryOrCapsuleRefusal {
            deployment_id: build_deployment_id(Default::default()),
            parameter_set_digest: build_parameter_set_digest(Default::default()),
            group_index: build_group_index(Default::default()),
            entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
        },
        PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength,
        )),
        PreEffectSidecarRefusalDetail::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
        PreEffectSidecarRefusalDetail::SingleUseWrapper(
            SingleUseWrapperError::ZeroDeclaredByteLength,
        ),
        PreEffectSidecarRefusalDetail::Declaration(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness,
            },
        ),
    ];

    // Act
    let pre_phases: Vec<_> = pre_cases.iter().map(|d| d.validation_phase()).collect();
    let wide_phases: Vec<_> = pre_cases
        .into_iter()
        .map(|d| d.into_refusal_detail().validation_phase())
        .collect();

    // Assert
    assert_eq!(
        pre_phases,
        vec![Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness); 5]
    );
    assert_eq!(
        wide_phases,
        vec![Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness); 5]
    );
} // validation_phase_maps_entry_and_capsule_well_formedness_variants

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-PHASE-NONE-DISPATCH-OR-IDEMPOTENCY
/// Contract: validation_phase returns None for ReceiptFormRefusal, UnselectedIdentifier, ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, and non-phase Declaration variants.
/// Arrange: all seven dispatch, idempotency, and non-phase declaration refusal variants.
/// Act: evaluate validation_phase() on each SidecarStageRefusalDetail and on the five PreEffectSidecarRefusalDetail counterparts.
/// Assert: every call returns None.
#[test]
fn validation_phase_returns_none_for_dispatch_idempotency_and_non_phase_declaration() {
    // Arrange
    let wide_cases = [
        SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::PieceGeometry,
        },
        SidecarStageRefusalDetail::UnselectedIdentifier {
            identifier: SidecarStageIdentifier::SidecarStage,
        },
        SidecarStageRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        SidecarStageRefusalDetail::LiveLeaseConflict,
        SidecarStageRefusalDetail::KeyPayloadMismatch,
        SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput,
        SidecarStageRefusalDetail::Declaration(
            SidecarStageDeclarationError::EmptyCanonicalEncoding,
        ),
    ];
    let pre_cases = [
        PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::PieceGeometry,
        },
        PreEffectSidecarRefusalDetail::UnselectedIdentifier {
            identifier: SidecarStageIdentifier::SidecarStage,
        },
        PreEffectSidecarRefusalDetail::LiveLeaseConflict,
        PreEffectSidecarRefusalDetail::KeyPayloadMismatch,
        PreEffectSidecarRefusalDetail::Declaration(
            SidecarStageDeclarationError::EmptyCanonicalEncoding,
        ),
    ];

    // Act
    let wide_phases: Vec<_> = wide_cases.iter().map(|d| d.validation_phase()).collect();
    let pre_phases: Vec<_> = pre_cases.iter().map(|d| d.validation_phase()).collect();

    // Assert
    assert_eq!(wide_phases, vec![None; 7]);
    assert_eq!(pre_phases, vec![None; 5]);
} // validation_phase_returns_none_for_dispatch_idempotency_and_non_phase_declaration
