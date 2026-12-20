//! Unit tests proving closed-set `Ord`/`ALL` ordering, canonical `name` spellings, disposition recovery/narrowing/widening, [`super::SidecarUnconsumedItemDescriptor::from_item`], [`super::SidecarStageCause`] projections and outer equality, and thread-safety bounds.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SingleUseDeploymentIdConstructorParamsOverrides,
    build_single_use_deployment_id,
};

use crate::declaration::{
    SidecarInputSlot, SidecarStageOperationKind, SidecarUnconsumedSingleUseItem,
};

use super::{
    NonRecoverableSidecarRefusalKind, PostCustodyMemberSourceErrorParams,
    PostCustodySidecarDisposition, PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams,
    PreEffectSidecarDisposition, RefusalWithoutRecoveryErrorParams,
    SidecarRecoveredSingleUseInputs, SidecarStageCause, SidecarStageCauseKind,
    SidecarStageDisposition, SidecarStageDispositionNarrowing, SidecarStageError,
    SidecarStageErrorConstructorParams, SidecarStageErrorParts, SidecarStageErrorTryNewError,
    SidecarStageRefusalDetail, SidecarUnconsumedItemDescriptor,
    SyntheticSidecarMemberErrorOverrides, build_synthetic_sidecar_member_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-06, EC-01, BRANCH-CLOSED-SET-ORDER
/// Contract: Every closed parameterless enum's ALL slice is strictly ascending under Ord, matches BTreeSet iteration order, preserves widened SidecarStageDisposition order on PreEffectSidecarDisposition and PostCustodySidecarDisposition, and parameterized closed sums order deterministically.
/// Arrange: ALL slices for all five parameterless closed enums plus distinct values of SidecarStageDispositionNarrowing and SidecarUnconsumedItemDescriptor.
/// Act: inspect adjacent Ord comparisons, collect each ALL slice into a BTreeSet, compare widened dispositions, and compare parameterized sum values.
/// Assert: every ALL slice is strictly ascending, BTreeSet iteration equals ALL, narrowed-to-widened order agrees with SidecarStageDisposition, and parameterized sums order strictly by variant then payload descriptor.
#[test]
fn closed_set_enums_and_parameterized_descriptor_sums_preserve_canonical_ord() {
    // Arrange
    let dispositions = SidecarStageDisposition::ALL;
    let pre_effect = PreEffectSidecarDisposition::ALL;
    let post_custody = PostCustodySidecarDisposition::ALL;
    let cause_kinds = SidecarStageCauseKind::ALL;
    let non_recoverable_kinds = NonRecoverableSidecarRefusalKind::ALL;
    let narrowing_values = [
        SidecarStageDispositionNarrowing::PreEffect(PreEffectSidecarDisposition::ValueRefusal),
        SidecarStageDispositionNarrowing::PreEffect(PreEffectSidecarDisposition::PreEffectFailure),
        SidecarStageDispositionNarrowing::PostCustody(
            PostCustodySidecarDisposition::SettledPostEffect,
        ),
        SidecarStageDispositionNarrowing::PostCustody(
            PostCustodySidecarDisposition::AmbiguousInFlight,
        ),
    ];
    let coin_form_small = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        },
    };
    let coin_form_large = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        },
    };
    let item_descriptors = [
        SidecarUnconsumedItemDescriptor::EncapsulatedKey(
            EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        ),
        SidecarUnconsumedItemDescriptor::PieceGroupKey(
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        ),
        SidecarUnconsumedItemDescriptor::DeploymentIdentity(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        SidecarUnconsumedItemDescriptor::CapsuleCoins(coin_form_small),
        SidecarUnconsumedItemDescriptor::CapsuleCoins(coin_form_large),
    ];

    // Act
    let disposition_set: Vec<_> = dispositions
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let pre_set: Vec<_> = pre_effect
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let post_set: Vec<_> = post_custody
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cause_set: Vec<_> = cause_kinds
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let non_rec_set: Vec<_> = non_recoverable_kinds
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let widened_pre: Vec<_> = pre_effect.iter().map(|d| d.into_disposition()).collect();
    let widened_post: Vec<_> = post_custody.iter().map(|d| d.into_disposition()).collect();

    // Assert
    assert!(dispositions.windows(2).all(|w| w[0] < w[1]));
    assert!(pre_effect.windows(2).all(|w| w[0] < w[1]));
    assert!(post_custody.windows(2).all(|w| w[0] < w[1]));
    assert!(cause_kinds.windows(2).all(|w| w[0] < w[1]));
    assert!(non_recoverable_kinds.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(disposition_set, dispositions);
    assert_eq!(pre_set, pre_effect);
    assert_eq!(post_set, post_custody);
    assert_eq!(cause_set, cause_kinds);
    assert_eq!(non_rec_set, non_recoverable_kinds);
    assert!(widened_pre.windows(2).all(|w| w[0] < w[1]));
    assert!(widened_post.windows(2).all(|w| w[0] < w[1]));
    assert!(narrowing_values.windows(2).all(|w| w[0] < w[1]));
    assert!(item_descriptors.windows(2).all(|w| w[0] < w[1]));
} // closed_set_enums_and_parameterized_descriptor_sums_preserve_canonical_ord

/// Covers: CR-06, EC-01, BRANCH-IDENTIFIER-SPELLING
/// Contract: Every parameterless closed enum maps each variant to its distinct canonical lowercase snake-case &'static str spelling via name(self).
/// Arrange: ALL slices of SidecarStageDisposition, PreEffectSidecarDisposition, PostCustodySidecarDisposition, SidecarStageCauseKind, and NonRecoverableSidecarRefusalKind.
/// Act: collect name(self) across every variant in each ALL slice.
/// Assert: every slice matches its exact documented snake-case spelling array with zero duplicates.
#[test]
fn closed_identifier_enums_return_canonical_snake_case_names() {
    // Arrange
    let dispositions = SidecarStageDisposition::ALL;
    let pre_effect = PreEffectSidecarDisposition::ALL;
    let post_custody = PostCustodySidecarDisposition::ALL;
    let cause_kinds = SidecarStageCauseKind::ALL;
    let non_recoverable = NonRecoverableSidecarRefusalKind::ALL;

    // Act
    let disp_names = dispositions.map(SidecarStageDisposition::name);
    let pre_names = pre_effect.map(PreEffectSidecarDisposition::name);
    let post_names = post_custody.map(PostCustodySidecarDisposition::name);
    let cause_names = cause_kinds.map(SidecarStageCauseKind::name);
    let non_rec_names = non_recoverable.map(NonRecoverableSidecarRefusalKind::name);

    // Assert
    assert_eq!(
        disp_names,
        [
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ]
    );
    assert_eq!(pre_names, ["value_refusal", "pre_effect_failure"]);
    assert_eq!(
        post_names,
        ["settled_post_effect_failure", "ambiguous_in_flight_failure"]
    );
    assert_eq!(cause_names, ["member_source", "refusal_detail"]);
    assert_eq!(
        non_rec_names,
        ["replayed_failure", "already_claimed_single_use_output"]
    );
    assert_eq!(BTreeSet::from(disp_names).len(), dispositions.len());
    assert_eq!(BTreeSet::from(pre_names).len(), pre_effect.len());
    assert_eq!(BTreeSet::from(post_names).len(), post_custody.len());
    assert_eq!(BTreeSet::from(cause_names).len(), cause_kinds.len());
    assert_eq!(BTreeSet::from(non_rec_names).len(), non_recoverable.len());
} // closed_identifier_enums_return_canonical_snake_case_names

/// Covers: CR-06, EC-01, BRANCH-DISPOSITION-PERMITS-RECOVERY-PRE-EFFECT
/// Contract: ValueRefusal and PreEffectFailure permit single-use recovery, narrow to SidecarStageDispositionNarrowing::PreEffect, and widen back identically via PreEffectSidecarDisposition::into_disposition.
/// Arrange: ValueRefusal and PreEffectFailure on SidecarStageDisposition and PreEffectSidecarDisposition.
/// Act: evaluate permits_single_use_recovery, into_narrowing, and into_disposition.
/// Assert: permits_single_use_recovery is true, into_narrowing produces matching PreEffect variants, and into_disposition widens back identically.
#[test]
fn pre_effect_dispositions_permit_recovery_and_round_trip_narrowing() {
    // Arrange
    let pairs = [
        (
            SidecarStageDisposition::ValueRefusal,
            PreEffectSidecarDisposition::ValueRefusal,
        ),
        (
            SidecarStageDisposition::PreEffectFailure,
            PreEffectSidecarDisposition::PreEffectFailure,
        ),
    ];

    // Act
    let results: Vec<_> = pairs
        .iter()
        .map(|(wide, narrow)| {
            (
                wide.permits_single_use_recovery(),
                wide.into_narrowing(),
                narrow.into_disposition(),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        results,
        vec![
            (
                true,
                SidecarStageDispositionNarrowing::PreEffect(
                    PreEffectSidecarDisposition::ValueRefusal
                ),
                SidecarStageDisposition::ValueRefusal,
            ),
            (
                true,
                SidecarStageDispositionNarrowing::PreEffect(
                    PreEffectSidecarDisposition::PreEffectFailure
                ),
                SidecarStageDisposition::PreEffectFailure,
            ),
        ]
    );
} // pre_effect_dispositions_permit_recovery_and_round_trip_narrowing

/// Covers: CR-06, EC-01, BRANCH-DISPOSITION-FORBIDS-RECOVERY-POST-CUSTODY
/// Contract: SettledPostEffectFailure and AmbiguousInFlightFailure forbid single-use recovery, narrow to SidecarStageDispositionNarrowing::PostCustody, and widen back identically via PostCustodySidecarDisposition::into_disposition.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure on SidecarStageDisposition and PostCustodySidecarDisposition.
/// Act: evaluate permits_single_use_recovery, into_narrowing, and into_disposition.
/// Assert: permits_single_use_recovery is false, into_narrowing produces matching PostCustody variants, and into_disposition widens back identically.
#[test]
fn post_custody_dispositions_forbid_recovery_and_round_trip_narrowing() {
    // Arrange
    let pairs = [
        (
            SidecarStageDisposition::SettledPostEffectFailure,
            PostCustodySidecarDisposition::SettledPostEffect,
        ),
        (
            SidecarStageDisposition::AmbiguousInFlightFailure,
            PostCustodySidecarDisposition::AmbiguousInFlight,
        ),
    ];

    // Act
    let results: Vec<_> = pairs
        .iter()
        .map(|(wide, narrow)| {
            (
                wide.permits_single_use_recovery(),
                wide.into_narrowing(),
                narrow.into_disposition(),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        results,
        vec![
            (
                false,
                SidecarStageDispositionNarrowing::PostCustody(
                    PostCustodySidecarDisposition::SettledPostEffect
                ),
                SidecarStageDisposition::SettledPostEffectFailure,
            ),
            (
                false,
                SidecarStageDispositionNarrowing::PostCustody(
                    PostCustodySidecarDisposition::AmbiguousInFlight
                ),
                SidecarStageDisposition::AmbiguousInFlightFailure,
            ),
        ]
    );
} // post_custody_dispositions_forbid_recovery_and_round_trip_narrowing

/// Covers: CR-06, EC-01, BRANCH-UNCONSUMED-ITEM-DESCRIPTOR-PROJECTION
/// Contract: SidecarUnconsumedItemDescriptor::from_item projects the exact closed form descriptor of all four SidecarUnconsumedSingleUseItem variants without exposing or moving wrapper contents.
/// Arrange: one built SingleUseEncapsulatedKeyProduct (C12MpCat3Asset), one SingleUsePieceGroupKeyProduct (NinetySixIvThirtyTwo), one SingleUseDeploymentId (CanonicalBytes64), and one SingleUseWrapper (Unscoped EntropyDraw 32 B) wrapped in SidecarUnconsumedSingleUseItem.
/// Act: call SidecarUnconsumedItemDescriptor::from_item on each borrowed item.
/// Assert: each projected descriptor equals the independent expected variant and closed form descriptor literal.
#[test]
fn unconsumed_item_descriptor_from_item_projects_all_four_variants() {
    // Arrange
    let encap = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
            ..Default::default()
        },
    );
    let group_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            ..Default::default()
        },
    );
    let deploy = build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
        form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        ..Default::default()
    });
    let coin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
        }),
        material: None,
    });
    let items = [
        SidecarUnconsumedSingleUseItem::EncapsulatedKey(encap),
        SidecarUnconsumedSingleUseItem::PieceGroupKey(group_key),
        SidecarUnconsumedSingleUseItem::DeploymentIdentity(deploy),
        SidecarUnconsumedSingleUseItem::CapsuleCoins(coin),
    ];

    // Act
    let projected: Vec<_> = items
        .iter()
        .map(SidecarUnconsumedItemDescriptor::from_item)
        .collect();

    // Assert
    assert_eq!(
        projected,
        vec![
            SidecarUnconsumedItemDescriptor::EncapsulatedKey(
                EncapsulatedKeyFormDescriptor::C12MpCat3Asset
            ),
            SidecarUnconsumedItemDescriptor::PieceGroupKey(
                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
            ),
            SidecarUnconsumedItemDescriptor::DeploymentIdentity(
                DeploymentIdFormDescriptor::CanonicalBytes64
            ),
            SidecarUnconsumedItemDescriptor::CapsuleCoins(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 32,
                },
            }),
        ]
    );
} // unconsumed_item_descriptor_from_item_projects_all_four_variants

/// Covers: CR-06, EC-01, BRANCH-CAUSE-PROJECTIONS-AND-OUTER-EQUALITY
/// Contract: SidecarStageCause projects kind, refusal_detail, and member_source accurately, ignores opaque member-source payloads on PartialEq::eq, compares RefusalDetail structurally, rejects mixed arms, and all owned error types satisfy Send + Sync + 'static.
/// Arrange: two MemberSource causes wrapping distinct SyntheticSidecarMemberError values, two matching RefusalDetail causes, and one distinct RefusalDetail cause.
/// Act: query kind, refusal_detail, member_source (downcasting to SyntheticSidecarMemberError), evaluate == and != across all arm combinations, and check static Send + Sync + 'static bounds.
/// Assert: projections and downcast member error match each arm, both MemberSource values compare equal despite distinct payloads, matching RefusalDetails compare equal, differing RefusalDetails and mixed arms compare unequal, and all owned error types are Send + Sync + 'static.
#[test]
fn cause_projections_outer_equality_and_thread_safety_bounds_hold() {
    // Arrange
    let member_left = SidecarStageCause::MemberSource(Box::new(
        build_synthetic_sidecar_member_error(SyntheticSidecarMemberErrorOverrides {
            operation: Some(SidecarStageOperationKind::WrapPieceGroupKey),
            ..Default::default()
        }),
    ));
    let member_right = SidecarStageCause::MemberSource(Box::new(
        build_synthetic_sidecar_member_error(SyntheticSidecarMemberErrorOverrides {
            operation: Some(SidecarStageOperationKind::BuildHeaderSidecar),
            ..Default::default()
        }),
    ));
    let refusal_left =
        SidecarStageCause::RefusalDetail(SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::HashCard,
        });
    let refusal_right =
        SidecarStageCause::RefusalDetail(SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::HashCard,
        });
    let refusal_other =
        SidecarStageCause::RefusalDetail(SidecarStageRefusalDetail::LiveLeaseConflict);

    // Act
    let member_kind = member_left.kind();
    let member_detail = member_left.refusal_detail();
    let recovered_member_src = member_left
        .member_source()
        .and_then(|src| src.downcast_ref::<super::SyntheticSidecarMemberError>())
        .cloned();
    let refusal_kind = refusal_left.kind();
    let refusal_detail = refusal_left.refusal_detail();
    let refusal_src_present = refusal_left.member_source().is_some();
    let member_eq = member_left == member_right;
    let refusal_eq = refusal_left == refusal_right;
    let refusal_ne = refusal_left != refusal_other;
    let mixed_left_ne = member_left != refusal_left;
    let mixed_right_ne = refusal_left != member_left;
    assert_send_sync_static::<SidecarStageCause>();
    assert_send_sync_static::<SidecarStageError>();
    assert_send_sync_static::<SidecarStageErrorParts>();
    assert_send_sync_static::<SidecarStageErrorTryNewError>();
    assert_send_sync_static::<SidecarStageErrorConstructorParams>();
    assert_send_sync_static::<PreEffectMemberSourceErrorParams>();
    assert_send_sync_static::<PostCustodyMemberSourceErrorParams>();
    assert_send_sync_static::<PreEffectRefusalErrorParams>();
    assert_send_sync_static::<RefusalWithoutRecoveryErrorParams>();
    assert_send_sync_static::<SidecarRecoveredSingleUseInputs>();

    // Assert
    assert_eq!(member_kind, SidecarStageCauseKind::MemberSource);
    assert_eq!(member_detail, None);
    assert_eq!(
        recovered_member_src,
        Some(build_synthetic_sidecar_member_error(
            SyntheticSidecarMemberErrorOverrides {
                operation: Some(SidecarStageOperationKind::WrapPieceGroupKey),
                ..Default::default()
            }
        ))
    );
    assert_eq!(refusal_kind, SidecarStageCauseKind::RefusalDetail);
    assert_eq!(
        refusal_detail,
        Some(&SidecarStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: SidecarInputSlot::HashCard,
        })
    );
    assert!(!refusal_src_present);
    assert!(member_eq);
    assert!(refusal_eq);
    assert!(refusal_ne);
    assert!(mixed_left_ne);
    assert!(mixed_right_ne);
} // cause_projections_outer_equality_and_thread_safety_bounds_hold
