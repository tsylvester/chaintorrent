//! Unit tests proving [`super::SidecarStageRefusalDetail`], [`super::PreEffectSidecarRefusalDetail`], and [`super::NonRecoverableSidecarRefusalDetail`] callee-source projection, narrowing/widening round-trips, and secret-free `Display`.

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

use crate::declaration::{SidecarInputSlot, SidecarStageDeclarationError, SidecarStageIdentifier};

use super::{
    NonRecoverableSidecarRefusalDetail, NonRecoverableSidecarRefusalKind,
    PreEffectSidecarRefusalDetail, SidecarStageRefusalDetail, SidecarStageRefusalDetailNarrowing,
};

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-CALLEE-SOURCE-PROJECTION
/// Contract: callee_source borrows Some(&(dyn Error + 'static)) intact on all ten upstream callee-error variants and returns None on all twelve family-originated refusal variants across both SidecarStageRefusalDetail and PreEffectSidecarRefusalDetail.
/// Arrange: all twenty PreEffectSidecarRefusalDetail variants built directly from owning builders plus ReplayedFailure and AlreadyClaimedSingleUseOutput on SidecarStageRefusalDetail.
/// Act: inspect callee_source() on every pre-effect and widened variant and downcast each callee source to its exact upstream error type.
/// Assert: the ten pre-effect family-originated variants plus ReplayedFailure and AlreadyClaimedSingleUseOutput return None, and all ten callee variants downcast to the exact expected upstream error value across both PreEffectSidecarRefusalDetail and SidecarStageRefusalDetail.
#[test]
fn callee_source_borrows_intact_upstream_errors_and_none_on_family_variants() {
    // Arrange
    let pre_all = vec![
        PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::HashCard,
        },
        PreEffectSidecarRefusalDetail::UnselectedIdentifier {
            identifier: SidecarStageIdentifier::SidecarStage,
        },
        PreEffectSidecarRefusalDetail::LiveLeaseConflict,
        PreEffectSidecarRefusalDetail::KeyPayloadMismatch,
        PreEffectSidecarRefusalDetail::PreDecapsulationHashCardRefusal {
            deployment_id: build_deployment_id(Default::default()),
            suite_id: build_compatibility_suite_id(Default::default()),
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            disclosure_mode: PlaintextRootDisclosureMode::Public,
        },
        PreEffectSidecarRefusalDetail::ManifestBoundsRefusal {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            group_count: 16,
            max_admitted_groups: 8,
            offending_group_index: Some(build_group_index(Default::default())),
        },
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
                bytes: Some([0x11_u8; 64]),
                ..Default::default()
            }),
            actual_sidecar_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                bytes: Some([0x22_u8; 64]),
                ..Default::default()
            }),
        },
        PreEffectSidecarRefusalDetail::SidecarLocatorBindingMismatch {
            deployment_id: build_deployment_id(Default::default()),
            parameter_set_digest: build_parameter_set_digest(Default::default()),
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            locator_scope: SwarmLocatorScope::DeploymentSidecar,
        },
        PreEffectSidecarRefusalDetail::PreDecapsulationEntryOrCapsuleRefusal {
            deployment_id: build_deployment_id(Default::default()),
            parameter_set_digest: build_parameter_set_digest(Default::default()),
            group_index: build_group_index(Default::default()),
            entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
        },
        PreEffectSidecarRefusalDetail::Declaration(
            SidecarStageDeclarationError::EmptyCanonicalEncoding,
        ),
        PreEffectSidecarRefusalDetail::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
        PreEffectSidecarRefusalDetail::SingleUseWrapper(
            SingleUseWrapperError::ZeroDeclaredByteLength,
        ),
        PreEffectSidecarRefusalDetail::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding,
        ),
        PreEffectSidecarRefusalDetail::PieceGeometry(
            PieceGeometryError::UnknownEncodingVersionName {
                unrecognized_name: "v99".to_owned(),
            },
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
        PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength,
        )),
        PreEffectSidecarRefusalDetail::CompatibilitySuite(
            CompatibilitySuiteError::DeploymentIdentity(
                DeploymentIdentityError::EmptyProductEncoding,
            ),
        ),
    ];
    let non_rec_all = [
        SidecarStageRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    let pre_presence: Vec<bool> = pre_all
        .iter()
        .map(|d| d.callee_source().is_some())
        .collect();
    let wide_all: Vec<SidecarStageRefusalDetail> = pre_all
        .iter()
        .cloned()
        .map(PreEffectSidecarRefusalDetail::into_refusal_detail)
        .collect();
    let wide_presence: Vec<bool> = wide_all
        .iter()
        .map(|d| d.callee_source().is_some())
        .collect();
    let non_rec_presence: Vec<bool> = non_rec_all
        .iter()
        .map(|d| d.callee_source().is_some())
        .collect();

    // Assert
    let mut expected_twenty = vec![false; 10];
    expected_twenty.extend(vec![true; 10]);
    assert_eq!(pre_presence, expected_twenty);
    assert_eq!(wide_presence, expected_twenty);
    assert_eq!(non_rec_presence, vec![false, false]);
    assert_eq!(
        pre_all[10]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SidecarStageDeclarationError>()),
        Some(&SidecarStageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        wide_all[10]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SidecarStageDeclarationError>()),
        Some(&SidecarStageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        pre_all[11]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        wide_all[11]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        pre_all[12]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        wide_all[12]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        pre_all[13]
            .callee_source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        wide_all[13]
            .callee_source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        pre_all[14]
            .callee_source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&PieceGeometryError::UnknownEncodingVersionName {
            unrecognized_name: "v99".to_owned(),
        })
    );
    assert_eq!(
        wide_all[14]
            .callee_source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&PieceGeometryError::UnknownEncodingVersionName {
            unrecognized_name: "v99".to_owned(),
        })
    );
    assert_eq!(
        pre_all[15]
            .callee_source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&MerkleCommitmentError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        wide_all[15]
            .callee_source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&MerkleCommitmentError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        pre_all[16]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&SwarmLocatorsError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding
        ))
    );
    assert_eq!(
        wide_all[16]
            .callee_source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&SwarmLocatorsError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding
        ))
    );
    assert_eq!(
        pre_all[17]
            .callee_source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&CredentialFormsError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        wide_all[17]
            .callee_source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&CredentialFormsError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        pre_all[18]
            .callee_source()
            .and_then(|s| s.downcast_ref::<CapsuleAndKeyFormsError>()),
        Some(&CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        wide_all[18]
            .callee_source()
            .and_then(|s| s.downcast_ref::<CapsuleAndKeyFormsError>()),
        Some(&CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        pre_all[19]
            .callee_source()
            .and_then(|s| s.downcast_ref::<CompatibilitySuiteError>()),
        Some(&CompatibilitySuiteError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding
        ))
    );
    assert_eq!(
        wide_all[19]
            .callee_source()
            .and_then(|s| s.downcast_ref::<CompatibilitySuiteError>()),
        Some(&CompatibilitySuiteError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding
        ))
    );
} // callee_source_borrows_intact_upstream_errors_and_none_on_family_variants

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-NARROWING-RECOVERABLE-PRE-EFFECT, BRANCH-ERROR-OUTER-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS
/// Contract: Every one of the twenty pre-effect-recoverable refusal details returns false from forbids_unconsumed_single_use_recovery, narrows losslessly to SidecarStageRefusalDetailNarrowing::PreEffect, widens back identically, and renders its distinct secret-free Display text identically before and after widening.
/// Arrange: all twenty PreEffectSidecarRefusalDetail variants (covering both Some and None offending_group_index on ManifestBoundsRefusal) paired with their expected canonical Display prefixes.
/// Act: widen each to SidecarStageRefusalDetail, inspect forbids_unconsumed_single_use_recovery(), narrow via into_narrowing(), and format Display before and after widening.
/// Assert: every variant returns false for forbids_unconsumed_single_use_recovery, round-trips losslessly through into_narrowing, starts with its distinct canonical Display prefix, and formats identical Display text before and after widening.
#[test]
fn all_twenty_pre_effect_refusal_details_round_trip_narrowing_and_display() {
    // Arrange
    let cases = vec![
        (
            PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
                expected_slot: SidecarInputSlot::HashCard,
            },
            "receipt_form_refusal(expected_slot=hash_card)",
        ),
        (
            PreEffectSidecarRefusalDetail::UnselectedIdentifier {
                identifier: SidecarStageIdentifier::SidecarStage,
            },
            "unselected_identifier(identifier=sidecar_stage)",
        ),
        (
            PreEffectSidecarRefusalDetail::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            PreEffectSidecarRefusalDetail::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            PreEffectSidecarRefusalDetail::PreDecapsulationHashCardRefusal {
                deployment_id: build_deployment_id(Default::default()),
                suite_id: build_compatibility_suite_id(Default::default()),
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            "pre_decapsulation_hash_card_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::ManifestBoundsRefusal {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                group_count: 16,
                max_admitted_groups: 8,
                offending_group_index: Some(build_group_index(Default::default())),
            },
            "manifest_bounds_refusal(counter_layout=aes_ctr_64_iv_64_block, group_count=16, max_admitted_groups=8, offending_group_index=0)",
        ),
        (
            PreEffectSidecarRefusalDetail::ManifestBoundsRefusal {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                group_count: 16,
                max_admitted_groups: 8,
                offending_group_index: None,
            },
            "manifest_bounds_refusal(counter_layout=aes_ctr_96_iv_32_block, group_count=16, max_admitted_groups=8, offending_group_index=none)",
        ),
        (
            PreEffectSidecarRefusalDetail::ParameterSetNotLive {
                deployment_id: build_deployment_id(Default::default()),
                parameter_set_digest: build_parameter_set_digest(Default::default()),
                credential_form: CredentialForm::C12MpCat5Asset,
                identity_scope: IdentityScope::Asset,
            },
            "parameter_set_not_live(",
        ),
        (
            PreEffectSidecarRefusalDetail::SidecarRootMismatch {
                deployment_id: build_deployment_id(Default::default()),
                parameter_set_digest: build_parameter_set_digest(Default::default()),
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                expected_sidecar_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    bytes: Some([0x11_u8; 64]),
                    ..Default::default()
                }),
                actual_sidecar_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    bytes: Some([0x22_u8; 64]),
                    ..Default::default()
                }),
            },
            "sidecar_root_mismatch(",
        ),
        (
            PreEffectSidecarRefusalDetail::SidecarLocatorBindingMismatch {
                deployment_id: build_deployment_id(Default::default()),
                parameter_set_digest: build_parameter_set_digest(Default::default()),
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                locator_scope: SwarmLocatorScope::DeploymentSidecar,
            },
            "sidecar_locator_binding_mismatch(",
        ),
        (
            PreEffectSidecarRefusalDetail::PreDecapsulationEntryOrCapsuleRefusal {
                deployment_id: build_deployment_id(Default::default()),
                parameter_set_digest: build_parameter_set_digest(Default::default()),
                group_index: build_group_index(Default::default()),
                entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
            "pre_decapsulation_entry_or_capsule_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::Declaration(
                SidecarStageDeclarationError::EmptyCanonicalEncoding,
            ),
            "declaration_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::SecretWrapper(
                SecretWrapperError::ZeroDeclaredByteLength,
            ),
            "secret_wrapper_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::SingleUseWrapper(
                SingleUseWrapperError::ZeroDeclaredByteLength,
            ),
            "single_use_wrapper_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::DeploymentIdentity(
                DeploymentIdentityError::EmptyProductEncoding,
            ),
            "deployment_identity_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::PieceGeometry(
                PieceGeometryError::UnknownEncodingVersionName {
                    unrecognized_name: "v99".to_owned(),
                },
            ),
            "piece_geometry_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::MerkleCommitment(MerkleCommitmentError::SecretWrapper(
                SecretWrapperError::ZeroDeclaredByteLength,
            )),
            "merkle_commitment_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::SwarmLocators(SwarmLocatorsError::DeploymentIdentity(
                DeploymentIdentityError::EmptyProductEncoding,
            )),
            "swarm_locators_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::CredentialForms(CredentialFormsError::SecretWrapper(
                SecretWrapperError::ZeroDeclaredByteLength,
            )),
            "credential_forms_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(
                CapsuleAndKeyFormsError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
            ),
            "capsule_and_key_forms_refusal(",
        ),
        (
            PreEffectSidecarRefusalDetail::CompatibilitySuite(
                CompatibilitySuiteError::DeploymentIdentity(
                    DeploymentIdentityError::EmptyProductEncoding,
                ),
            ),
            "compatibility_suite_refusal(",
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(pre, expected_prefix)| {
            let pre_display = format!("{pre}");
            let wide = pre.clone().into_refusal_detail();
            let wide_display = format!("{wide}");
            let forbids = wide.forbids_unconsumed_single_use_recovery();
            let narrowed = wide.into_narrowing();
            (
                pre,
                expected_prefix,
                pre_display,
                wide_display,
                forbids,
                narrowed,
            )
        })
        .collect();

    // Assert
    for (pre, expected_prefix, pre_display, wide_display, forbids, narrowed) in results {
        assert!(!forbids);
        assert!(
            pre_display.starts_with(expected_prefix),
            "expected {pre_display:?} to start with {expected_prefix:?}"
        );
        assert_eq!(pre_display, wide_display);
        assert_eq!(narrowed, SidecarStageRefusalDetailNarrowing::PreEffect(pre));
    }
} // all_twenty_pre_effect_refusal_details_round_trip_narrowing_and_display

/// Covers: CR-06, EC-01, BRANCH-REFUSAL-NARROWING-NON-RECOVERABLE-REPLAY-OR-CLAIM, BRANCH-ERROR-OUTER-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS
/// Contract: ReplayedFailure and AlreadyClaimedSingleUseOutput return true from forbids_unconsumed_single_use_recovery, narrow to NonRecoverableSidecarRefusalDetail with matching NonRecoverableSidecarRefusalKind, widen back identically, and render matching canonical secret-free Display output.
/// Arrange: ReplayedFailure carrying a built ObservedSettlementOutcome and AlreadyClaimedSingleUseOutput paired with their expected canonical Display prefixes.
/// Act: check forbids_unconsumed_single_use_recovery(), into_narrowing(), NonRecoverableSidecarRefusalDetail::kind(), into_refusal_detail(), and Display formatting.
/// Assert: both forbid recovery, map to ReplayedFailure and AlreadyClaimedSingleUseOutput kinds, round-trip losslessly, start with their canonical Display prefixes, and format matching secret-free Display text.
#[test]
fn non_recoverable_refusal_details_forbid_recovery_and_round_trip() {
    // Arrange
    let pairs = [
        (
            SidecarStageRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
            NonRecoverableSidecarRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
            NonRecoverableSidecarRefusalKind::ReplayedFailure,
            "replayed_failure(record_version=v1,",
        ),
        (
            SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            NonRecoverableSidecarRefusalDetail::AlreadyClaimedSingleUseOutput,
            NonRecoverableSidecarRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];

    // Act
    let results: Vec<_> = pairs
        .into_iter()
        .map(|(wide, expected_non_rec, expected_kind, expected_prefix)| {
            let forbids = wide.forbids_unconsumed_single_use_recovery();
            let wide_display = format!("{wide}");
            let narrowed = wide.clone().into_narrowing();
            let actual_kind = expected_non_rec.kind();
            let non_rec_display = format!("{expected_non_rec}");
            let widened = expected_non_rec.clone().into_refusal_detail();
            (
                wide,
                expected_non_rec,
                expected_kind,
                expected_prefix,
                forbids,
                wide_display,
                narrowed,
                actual_kind,
                non_rec_display,
                widened,
            )
        })
        .collect();

    // Assert
    for (
        wide,
        expected_non_rec,
        expected_kind,
        expected_prefix,
        forbids,
        wide_display,
        narrowed,
        actual_kind,
        non_rec_display,
        widened,
    ) in results
    {
        assert!(forbids);
        assert!(
            wide_display.starts_with(expected_prefix),
            "expected {wide_display:?} to start with {expected_prefix:?}"
        );
        assert_eq!(
            narrowed,
            SidecarStageRefusalDetailNarrowing::NonRecoverable(expected_non_rec)
        );
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(non_rec_display, wide_display);
        assert_eq!(widened, wide);
    }
} // non_recoverable_refusal_details_forbid_recovery_and_round_trip
