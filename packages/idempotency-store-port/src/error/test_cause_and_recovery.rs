//! Unit tests proving `IdempotencyStoreCause` opaque member-source downcasting and equality, `RecoveredSingleUseSlotSummary`, and `RecoveredSingleUseInputs` partitioning in [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, SingleUseCustodyValue,
    build_single_use_custody_slot,
};

use super::interface::{
    IdempotencyStoreCause, IdempotencyStoreCauseKind, IdempotencyStoreRefusalDetail,
    IdempotencyStoreRefusalKind, RecoveredSingleUseInputs, RecoveredSingleUseSlotSummary,
};
use super::mock::{
    SampleIdempotencyMemberError, SampleIdempotencyMemberErrorOverrides,
    build_idempotency_store_refusal_detail, build_lease_lapsed_context,
    build_live_lease_conflict_context, build_sample_idempotency_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct AlternateMemberError(&'static str);

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate member error: {}", self.0)
    }
}

impl std::error::Error for AlternateMemberError {}

/// Covers: XA-03, BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-HIT, BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-MISS-OR-REFUSAL, BRANCH-CAUSE-OUTER-EQUALITY
/// Contract: IdempotencyStoreCause::from_member_error boxes concrete member errors without cloning, recovers matching E by reference via downcast_member_ref, returns None on wrong concrete types or RefusalDetail arms, and compares MemberSource(_) == MemberSource(_) as true regardless of inner error type.
/// Arrange: two distinct MemberSource causes (SampleIdempotencyMemberError and AlternateMemberError) and two distinct RefusalDetail causes.
/// Act: inspect cause_kind, refusal_detail, refusal_kind, member_source, downcast_member_ref, and PartialEq::eq across same-arm and cross-arm pairs.
/// Assert: downcast_member_ref hits on exact type and misses on wrong type or RefusalDetail, MemberSource == MemberSource is true across distinct inner errors, RefusalDetail compares inner detail equality, and cross-arm equality is false.
#[test]
fn cause_downcasts_opaque_member_sources_by_reference_and_compares_outer_arms() {
    // Arrange
    let sample_err = build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
        code: Some(409),
        detail: Some("redb write transaction conflict".to_owned()),
    });
    let detail_live = IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(
        build_live_lease_conflict_context(Default::default()),
    ));
    let detail_lapsed = IdempotencyStoreRefusalDetail::LeaseLapsed(Box::new(
        build_lease_lapsed_context(Default::default()),
    ));

    // Act
    let member_cause_a = IdempotencyStoreCause::from_member_error(sample_err.clone());
    let member_cause_b = IdempotencyStoreCause::from_member_error(AlternateMemberError("disk-io"));
    let refusal_cause_live = IdempotencyStoreCause::RefusalDetail(detail_live.clone());
    let refusal_cause_live_dup = IdempotencyStoreCause::RefusalDetail(detail_live.clone());
    let refusal_cause_lapsed = IdempotencyStoreCause::RefusalDetail(detail_lapsed);
    let default_refusal = build_idempotency_store_refusal_detail(Default::default());

    // Assert
    assert_eq!(
        member_cause_a.cause_kind(),
        IdempotencyStoreCauseKind::MemberSource
    );
    assert_eq!(member_cause_a.refusal_detail(), None);
    assert_eq!(member_cause_a.refusal_kind(), None);
    assert!(member_cause_a.member_source().is_some());
    assert_eq!(
        member_cause_a.downcast_member_ref::<SampleIdempotencyMemberError>(),
        Some(&sample_err),
        "BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-HIT: exact concrete type recovered by reference"
    );
    assert_eq!(
        member_cause_a.downcast_member_ref::<AlternateMemberError>(),
        None,
        "BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-MISS-OR-REFUSAL: distinct concrete type returns None"
    );
    assert_eq!(
        refusal_cause_live.cause_kind(),
        IdempotencyStoreCauseKind::RefusalDetail
    );
    assert_eq!(refusal_cause_live.refusal_detail(), Some(&detail_live));
    assert_eq!(
        refusal_cause_live.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
    );
    assert!(refusal_cause_live.member_source().is_none());
    assert_eq!(
        refusal_cause_live.downcast_member_ref::<SampleIdempotencyMemberError>(),
        None,
        "BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-MISS-OR-REFUSAL: RefusalDetail returns None"
    );
    assert_eq!(
        member_cause_a, member_cause_b,
        "BRANCH-CAUSE-OUTER-EQUALITY: MemberSource ignores opaque source differences"
    );
    assert_eq!(
        refusal_cause_live, refusal_cause_live_dup,
        "BRANCH-CAUSE-OUTER-EQUALITY: matching RefusalDetail compares equal"
    );
    assert_ne!(
        refusal_cause_live, refusal_cause_lapsed,
        "BRANCH-CAUSE-OUTER-EQUALITY: distinct RefusalDetail compares unequal"
    );
    assert_ne!(
        member_cause_a, refusal_cause_live,
        "BRANCH-CAUSE-OUTER-EQUALITY: cross-variant arms compare unequal"
    );
    assert_eq!(
        default_refusal.refusal_kind(),
        IdempotencyStoreRefusalKind::LiveLeaseConflict
    );
} // cause_downcasts_opaque_member_sources_by_reference_and_compares_outer_arms

struct SlotSummaryRow {
    case_name: &'static str,
    slot_index: u16,
    slot_form: SingleUseCustodySlotForm,
    expected: RecoveredSingleUseSlotSummary,
}

/// Covers: XA-03, BRANCH-RECOVERED-SLOT-SUMMARY-AND-PARTITION
/// Contract: RecoveredSingleUseSlotSummary::from_slot_form projects scope, secret material kind, custody class, raw_secret_form, and at-rest encryption metadata without reading payload bytes, and RecoveredSingleUseInputs::from_custody_slots partitions slots in encounter order per partition with secret-free Debug and Display.
/// Arrange: table of secret-backed and public SingleUseCustodySlotForm variants plus an out-of-order multi-partition SingleUseCustodySlot batch carrying a sentinel secret payload.
/// Act: evaluate RecoveredSingleUseSlotSummary::from_slot_form across all rows and partition the slot batch via RecoveredSingleUseInputs::from_custody_slots.
/// Assert: each summary matches its whole expected descriptor projection, partitioned vectors preserve encounter order per partition, is_empty and total_slot_count hold, and Debug/Display omit sentinel secret bytes.
#[test]
fn recovered_slot_summaries_and_partitioned_single_use_inputs_preserve_order_and_hide_secrets() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 16,
    };
    let raw_secret_su = SingleUseFormDescriptor::AssetScoped { secret_form };
    let raw_public_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: 12,
    };
    let issuance_form = IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement;
    let deployment_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    let intent_form = SignedIntentFormDescriptor::EvmEip712;
    let voucher_form = ClaimVoucherFormDescriptor::BaseDualSigned;

    let summary_rows = [
        SlotSummaryRow {
            case_name: "BRANCH-RECOVERED-SLOT-SUMMARY-AND-PARTITION: secret RawWrapper projects raw_secret_form and encryption=true",
            slot_index: 9,
            slot_form: SingleUseCustodySlotForm::RawWrapper(raw_secret_su),
            expected: RecoveredSingleUseSlotSummary {
                slot_index: 9,
                slot_form: SingleUseCustodySlotForm::RawWrapper(raw_secret_su),
                single_use_scope: SingleUseScope::AssetScope,
                secret_material_kind: Some(SecretMaterialKind::IdentitySigningKey),
                secret_custody_class: Some(SecretCustodyClass::CustodyProtected),
                raw_secret_form: Some(secret_form),
                requires_at_rest_encryption: true,
            },
        },
        SlotSummaryRow {
            case_name: "BRANCH-RECOVERED-SLOT-SUMMARY-AND-PARTITION: public RawWrapper projects None secret fields and encryption=false",
            slot_index: 2,
            slot_form: SingleUseCustodySlotForm::RawWrapper(raw_public_su),
            expected: RecoveredSingleUseSlotSummary {
                slot_index: 2,
                slot_form: SingleUseCustodySlotForm::RawWrapper(raw_public_su),
                single_use_scope: SingleUseScope::Unscoped,
                secret_material_kind: None,
                secret_custody_class: None,
                raw_secret_form: None,
                requires_at_rest_encryption: false,
            },
        },
        SlotSummaryRow {
            case_name: "BRANCH-RECOVERED-SLOT-SUMMARY-AND-PARTITION: IssuanceSecret projects EntitlementScope, CustodyProtected, raw_secret_form=None, encryption=true",
            slot_index: 4,
            slot_form: SingleUseCustodySlotForm::IssuanceSecret(issuance_form),
            expected: RecoveredSingleUseSlotSummary {
                slot_index: 4,
                slot_form: SingleUseCustodySlotForm::IssuanceSecret(issuance_form),
                single_use_scope: SingleUseScope::EntitlementScope,
                secret_material_kind: Some(SecretMaterialKind::IssuanceSecret),
                secret_custody_class: Some(SecretCustodyClass::CustodyProtected),
                raw_secret_form: None,
                requires_at_rest_encryption: true,
            },
        },
        SlotSummaryRow {
            case_name: "BRANCH-RECOVERED-SLOT-SUMMARY-AND-PARTITION: DeploymentAllocation projects public Unscoped",
            slot_index: 1,
            slot_form: SingleUseCustodySlotForm::DeploymentAllocation(deployment_form),
            expected: RecoveredSingleUseSlotSummary {
                slot_index: 1,
                slot_form: SingleUseCustodySlotForm::DeploymentAllocation(deployment_form),
                single_use_scope: SingleUseScope::Unscoped,
                secret_material_kind: None,
                secret_custody_class: None,
                raw_secret_form: None,
                requires_at_rest_encryption: false,
            },
        },
    ];

    let sentinel_bytes = b"SECRET_SENTINEL!";
    let sentinel_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(raw_secret_su),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_bytes.to_vec()),
            },
        ))),
    });

    let batch = vec![
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(10),
            slot_form: Some(SingleUseCustodySlotForm::SignedIntent(intent_form)),
            value: None,
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(7),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(raw_secret_su)),
            value: Some(SingleUseCustodyValue::RawWrapper(sentinel_wrapper)),
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(3),
            slot_form: Some(SingleUseCustodySlotForm::SignedIntent(intent_form)),
            value: None,
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(5),
            slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
                deployment_form,
            )),
            value: None,
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(1),
            slot_form: Some(SingleUseCustodySlotForm::IssuanceSecret(issuance_form)),
            value: None,
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(8),
            slot_form: Some(SingleUseCustodySlotForm::ClaimVoucher(voucher_form)),
            value: None,
        }),
    ];

    // Act
    let actual_summaries: Vec<RecoveredSingleUseSlotSummary> = summary_rows
        .iter()
        .map(|row| RecoveredSingleUseSlotSummary::from_slot_form(row.slot_index, row.slot_form))
        .collect();
    let empty_partition = RecoveredSingleUseInputs::from_custody_slots(Vec::new());
    let partitioned = RecoveredSingleUseInputs::from_custody_slots(batch);
    let debug_str = format!("{partitioned:?}");
    let display_str = format!("{partitioned}");

    // Assert
    for (actual, row) in actual_summaries.iter().zip(summary_rows.iter()) {
        assert_eq!(*actual, row.expected, "{}", row.case_name);
    }
    assert!(empty_partition.is_empty());
    assert_eq!(empty_partition.total_slot_count(), 0);
    assert!(!partitioned.is_empty());
    assert_eq!(partitioned.total_slot_count(), 6);
    assert_eq!(partitioned.raw_wrappers.len(), 1);
    assert_eq!(partitioned.raw_wrappers[0].slot_index, 7);
    assert_eq!(
        partitioned.raw_wrappers[0].wrapper.expose_secret_bytes(),
        sentinel_bytes
    );
    assert_eq!(partitioned.deployment_allocations.len(), 1);
    assert_eq!(partitioned.deployment_allocations[0].slot_index, 5);
    assert_eq!(partitioned.issuance_secrets.len(), 1);
    assert_eq!(partitioned.issuance_secrets[0].slot_index, 1);
    assert_eq!(partitioned.signed_intents.len(), 2);
    assert_eq!(partitioned.signed_intents[0].slot_index, 10);
    assert_eq!(partitioned.signed_intents[1].slot_index, 3);
    assert_eq!(partitioned.claim_vouchers.len(), 1);
    assert_eq!(partitioned.claim_vouchers[0].slot_index, 8);
    assert!(!debug_str.contains("SECRET_SENTINEL"));
    assert!(!display_str.contains("SECRET_SENTINEL"));
} // recovered_slot_summaries_and_partitioned_single_use_inputs_preserve_order_and_hide_secrets
