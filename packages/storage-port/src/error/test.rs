//! Unit tests for closed diagnostic identifiers and canonical `Ord` ordering.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, StorageCheckpointForm, StorageIdentifier,
    StorageInputSlot, StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
    StorageTransactionForm,
};

use super::interface::{
    StorageCustodyDisposition, StorageDisposition, StorageFailedOperationForm, StorageFailureScope,
    StoragePostCustodyDisposition, StoragePreCustodyDisposition, StorageRecoverableRefusalDetail,
    StorageRefusalKind, StorageSingleUseInputDescriptor, StorageSingleUseInputKind,
    StorageTransactionScopeKind,
};

/// Covers: XA-03, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY, BRANCH-DISPOSITION-IN-FLIGHT-OR-SETTLED-CUSTODY, BRANCH-REFUSAL-KIND-FORBIDS-RECOVERY, BRANCH-REFUSAL-KIND-PERMITS-PRE-EFFECT-RECOVERY
/// Contract: closed diagnostic and narrowed identifiers expose distinct snake-case spellings matching Display, classify pre-custody vs post-custody dispositions via classify_custody and into_disposition, and classify recovery-permitting vs recovery-forbidding refusal kinds.
/// Arrange: ALL arrays of StorageDisposition (4), StoragePreCustodyDisposition (2), StoragePostCustodyDisposition (2), StorageRefusalKind (6), StorageSingleUseInputKind (3), and StorageTransactionScopeKind (3).
/// Act: evaluate name(), Display::to_string(), admits_unconsumed_single_use_recovery(), effect_may_have_occurred(), classify_custody(), into_disposition(), and forbids_unconsumed_single_use_recovery() across every variant.
/// Assert: every enum's spellings are distinct and match Display verbatim, pre-custody dispositions classify to PreCustody with (true, false) and round-trip into_disposition, post-custody dispositions classify to PostCustody with (false, true) and round-trip into_disposition, and only ReplayedFailure and AlreadyClaimedSingleUseOutput return forbids_unconsumed_single_use_recovery() == true.
#[test]
fn closed_error_identifiers_expose_distinct_spellings_display_and_recovery_predicates() {
    // Arrange
    let expected_dispositions = [
        (
            StorageDisposition::ValueRefusal,
            "value_refusal",
            true,
            false,
            StorageCustodyDisposition::PreCustody(StoragePreCustodyDisposition::ValueRefusal),
        ),
        (
            StorageDisposition::PreEffectFailure,
            "pre_effect_failure",
            true,
            false,
            StorageCustodyDisposition::PreCustody(StoragePreCustodyDisposition::PreEffectFailure),
        ),
        (
            StorageDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            false,
            true,
            StorageCustodyDisposition::PostCustody(
                StoragePostCustodyDisposition::SettledPostEffectFailure,
            ),
        ),
        (
            StorageDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            false,
            true,
            StorageCustodyDisposition::PostCustody(
                StoragePostCustodyDisposition::AmbiguousInFlightFailure,
            ),
        ),
    ];
    let expected_pre_dispositions = [
        (
            StoragePreCustodyDisposition::ValueRefusal,
            "value_refusal",
            StorageDisposition::ValueRefusal,
        ),
        (
            StoragePreCustodyDisposition::PreEffectFailure,
            "pre_effect_failure",
            StorageDisposition::PreEffectFailure,
        ),
    ];
    let expected_post_dispositions = [
        (
            StoragePostCustodyDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            StorageDisposition::SettledPostEffectFailure,
        ),
        (
            StoragePostCustodyDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            StorageDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let expected_refusal_kinds = [
        (
            StorageRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal",
            false,
        ),
        (
            StorageRefusalKind::UnselectedIdentifier,
            "unselected_identifier",
            false,
        ),
        (
            StorageRefusalKind::ReplayedFailure,
            "replayed_failure",
            true,
        ),
        (
            StorageRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
            false,
        ),
        (
            StorageRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
            false,
        ),
        (
            StorageRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
            true,
        ),
    ];
    let expected_input_kinds = [
        (
            StorageSingleUseInputKind::CheckpointTicket,
            "checkpoint_ticket",
        ),
        (StorageSingleUseInputKind::DeploymentId, "deployment_id"),
        (
            StorageSingleUseInputKind::BoundaryWrapper,
            "boundary_wrapper",
        ),
    ];
    let expected_tx_scope_kinds = [
        (StorageTransactionScopeKind::ReadSnapshot, "read_snapshot"),
        (StorageTransactionScopeKind::AtomicWrite, "atomic_write"),
        (
            StorageTransactionScopeKind::LeaseFencedAtomicWrite,
            "lease_fenced_atomic_write",
        ),
    ];

    // Act
    let actual_dispositions = StorageDisposition::ALL.map(|d| {
        (
            d,
            d.name(),
            d.to_string(),
            d.admits_unconsumed_single_use_recovery(),
            d.effect_may_have_occurred(),
            d.classify_custody(),
        )
    });
    let actual_pre_dispositions = StoragePreCustodyDisposition::ALL
        .map(|d| (d, d.name(), d.to_string(), d.into_disposition()));
    let actual_post_dispositions = StoragePostCustodyDisposition::ALL
        .map(|d| (d, d.name(), d.to_string(), d.into_disposition()));
    let actual_refusal_kinds = StorageRefusalKind::ALL.map(|k| {
        (
            k,
            k.name(),
            k.to_string(),
            k.forbids_unconsumed_single_use_recovery(),
        )
    });
    let actual_input_kinds = StorageSingleUseInputKind::ALL.map(|k| (k, k.name(), k.to_string()));
    let actual_tx_scope_kinds =
        StorageTransactionScopeKind::ALL.map(|k| (k, k.name(), k.to_string()));

    // Assert
    let mut disp_names = BTreeSet::new();
    for (idx, (variant, name, display, admits_recovery, effect_may_occur, custody)) in
        actual_dispositions.into_iter().enumerate()
    {
        let (exp_var, exp_name, exp_admits, exp_effect, exp_custody) = expected_dispositions[idx];
        assert_eq!(variant, exp_var);
        assert_eq!(name, exp_name);
        assert_eq!(display, exp_name);
        assert!(disp_names.insert(name));
        assert_eq!(admits_recovery, exp_admits);
        assert_eq!(effect_may_occur, exp_effect);
        assert_eq!(custody, exp_custody);
    }

    let mut pre_names = BTreeSet::new();
    for (idx, (variant, name, display, widened)) in actual_pre_dispositions.into_iter().enumerate()
    {
        let (exp_var, exp_name, exp_widened) = expected_pre_dispositions[idx];
        assert_eq!(variant, exp_var);
        assert_eq!(name, exp_name);
        assert_eq!(display, exp_name);
        assert!(pre_names.insert(name));
        assert_eq!(widened, exp_widened);
    }

    let mut post_names = BTreeSet::new();
    for (idx, (variant, name, display, widened)) in actual_post_dispositions.into_iter().enumerate()
    {
        let (exp_var, exp_name, exp_widened) = expected_post_dispositions[idx];
        assert_eq!(variant, exp_var);
        assert_eq!(name, exp_name);
        assert_eq!(display, exp_name);
        assert!(post_names.insert(name));
        assert_eq!(widened, exp_widened);
    }

    let mut refusal_names = BTreeSet::new();
    for (idx, (variant, name, display, forbids_recovery)) in
        actual_refusal_kinds.into_iter().enumerate()
    {
        let (exp_var, exp_name, exp_forbids) = expected_refusal_kinds[idx];
        assert_eq!(variant, exp_var);
        assert_eq!(name, exp_name);
        assert_eq!(display, exp_name);
        assert!(refusal_names.insert(name));
        assert_eq!(forbids_recovery, exp_forbids);
    }

    let mut input_names = BTreeSet::new();
    for (idx, (variant, name, display)) in actual_input_kinds.into_iter().enumerate() {
        let (exp_var, exp_name) = expected_input_kinds[idx];
        assert_eq!(variant, exp_var);
        assert_eq!(name, exp_name);
        assert_eq!(display, exp_name);
        assert!(input_names.insert(name));
    }

    let mut tx_scope_names = BTreeSet::new();
    for (idx, (variant, name, display)) in actual_tx_scope_kinds.into_iter().enumerate() {
        let (exp_var, exp_name) = expected_tx_scope_kinds[idx];
        assert_eq!(variant, exp_var);
        assert_eq!(name, exp_name);
        assert_eq!(display, exp_name);
        assert!(tx_scope_names.insert(name));
    }
} // closed_error_identifiers_expose_distinct_spellings_display_and_recovery_predicates

/// Covers: XA-03, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord across all eleven closed-set types in error orders strictly by declaration order matching ALL slices (for unit-variant closed sets) and by variant then declared fields (for parameterized closed sets).
/// Arrange: ALL arrays of StorageDisposition, StoragePreCustodyDisposition, StoragePostCustodyDisposition, StorageRefusalKind, StorageSingleUseInputKind, and StorageTransactionScopeKind, plus variant-ordered and single-field-differing sequences of StorageCustodyDisposition, StorageRecoverableRefusalDetail, StorageFailedOperationForm, StorageFailureScope, and StorageSingleUseInputDescriptor.
/// Act: compare adjacent pairs under Ord and collect each sequence into a BTreeSet.
/// Assert: every ALL slice and parameterized sequence is strictly ascending and BTreeSet iteration reproduces declaration and field order verbatim.
#[test]
fn closed_error_sets_and_descriptors_order_strictly_by_declaration_and_carried_fields() {
    // Arrange
    let custody_expected = vec![
        StorageCustodyDisposition::PreCustody(StoragePreCustodyDisposition::ValueRefusal),
        StorageCustodyDisposition::PreCustody(StoragePreCustodyDisposition::PreEffectFailure),
        StorageCustodyDisposition::PostCustody(
            StoragePostCustodyDisposition::SettledPostEffectFailure,
        ),
        StorageCustodyDisposition::PostCustody(
            StoragePostCustodyDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let recoverable_expected = vec![
        StorageRecoverableRefusalDetail::ReceiptFormRefusal {
            expected_slot: StorageInputSlot::TableSchemaSlot,
        },
        StorageRecoverableRefusalDetail::ReceiptFormRefusal {
            expected_slot: StorageInputSlot::TransactionRequestSlot,
        },
        StorageRecoverableRefusalDetail::UnselectedIdentifier {
            identifier: StorageIdentifier::Redb,
        },
        StorageRecoverableRefusalDetail::LiveLeaseConflict,
        StorageRecoverableRefusalDetail::KeyPayloadMismatch,
    ];

    let tx_low = StorageFailedOperationForm::Transaction(StorageTransactionForm::ALL[0]);
    let tx_high = StorageFailedOperationForm::Transaction(StorageTransactionForm::ALL[1]);
    let cp_low = StorageFailedOperationForm::Checkpoint(StorageCheckpointForm::ALL[0]);
    let cp_high = StorageFailedOperationForm::Checkpoint(StorageCheckpointForm::ALL[1]);

    let root_ct512 = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x11_u8; 64]),
    });
    let root_bao = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let scope_expected = vec![
        StorageFailureScope::Unscoped,
        StorageFailureScope::StoreRoot(StorageRootIdentifier::Configuration),
        StorageFailureScope::StoreRoot(StorageRootIdentifier::PlaintextCas),
        StorageFailureScope::TableSchema(StorageTableSchemaForm::CasIndex {
            schema_version: StorageSchemaVersion::V1,
        }),
        StorageFailureScope::Transaction(StorageTransactionForm::ALL[0]),
        StorageFailureScope::Checkpoint(StorageCheckpointForm::ALL[0]),
        StorageFailureScope::ObjectRoot {
            store_root: None,
            target_object_root: root_ct512,
            locator_kind: None,
        },
        StorageFailureScope::CheckpointObjectRoot {
            checkpoint_form: StorageCheckpointForm::ALL[0],
            target_object_root: root_ct512,
            locator_kind: None,
        },
        StorageFailureScope::CiphertextTableObject {
            schema_version: StorageSchemaVersion::V1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            target_object_root: root_bao,
        },
        StorageFailureScope::CiphertextTransactionObject {
            schema_version: StorageSchemaVersion::V1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            transaction_kind: StorageTransactionScopeKind::ReadSnapshot,
            target_object_root: root_bao,
        },
        StorageFailureScope::CiphertextTransactionObject {
            schema_version: StorageSchemaVersion::V1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            transaction_kind: StorageTransactionScopeKind::AtomicWrite,
            target_object_root: root_bao,
        },
    ];

    let su_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
    let su_deploy_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let su_secret_low = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 16,
        },
    };
    let su_secret_high = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let desc_ticket_low = StorageSingleUseInputDescriptor::CheckpointTicket {
        checkpoint_form: StorageCheckpointForm::ALL[12],
        single_use_form: su_ticket_form,
    };
    let desc_ticket_high = StorageSingleUseInputDescriptor::CheckpointTicket {
        checkpoint_form: StorageCheckpointForm::ALL[13],
        single_use_form: su_ticket_form,
    };
    let desc_deploy = StorageSingleUseInputDescriptor::DeploymentId {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        single_use_form: su_deploy_form,
    };
    let desc_wrapper_low = StorageSingleUseInputDescriptor::BoundaryWrapper {
        single_use_form: su_secret_low,
    };
    let desc_wrapper_high = StorageSingleUseInputDescriptor::BoundaryWrapper {
        single_use_form: su_secret_high,
    };

    // Act
    let disp_set: BTreeSet<StorageDisposition> = StorageDisposition::ALL.into_iter().collect();
    let pre_disp_set: BTreeSet<StoragePreCustodyDisposition> =
        StoragePreCustodyDisposition::ALL.into_iter().collect();
    let post_disp_set: BTreeSet<StoragePostCustodyDisposition> =
        StoragePostCustodyDisposition::ALL.into_iter().collect();
    let refusal_set: BTreeSet<StorageRefusalKind> = StorageRefusalKind::ALL.into_iter().collect();
    let input_set: BTreeSet<StorageSingleUseInputKind> =
        StorageSingleUseInputKind::ALL.into_iter().collect();
    let tx_scope_set: BTreeSet<StorageTransactionScopeKind> =
        StorageTransactionScopeKind::ALL.into_iter().collect();
    let custody_set: BTreeSet<StorageCustodyDisposition> =
        custody_expected.iter().rev().copied().collect();
    let recoverable_set: BTreeSet<StorageRecoverableRefusalDetail> =
        recoverable_expected.iter().rev().copied().collect();
    let op_set = BTreeSet::from([cp_high, tx_high, cp_low, tx_low]);
    let scope_set: BTreeSet<StorageFailureScope> = scope_expected.iter().rev().copied().collect();
    let desc_set = BTreeSet::from([
        desc_wrapper_high,
        desc_deploy,
        desc_ticket_high,
        desc_wrapper_low,
        desc_ticket_low,
    ]);

    // Assert
    assert!(StorageDisposition::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        StoragePreCustodyDisposition::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        StoragePostCustodyDisposition::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(StorageRefusalKind::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        StorageSingleUseInputKind::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        StorageTransactionScopeKind::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(
        disp_set.into_iter().collect::<Vec<_>>(),
        StorageDisposition::ALL.to_vec()
    );
    assert_eq!(
        pre_disp_set.into_iter().collect::<Vec<_>>(),
        StoragePreCustodyDisposition::ALL.to_vec()
    );
    assert_eq!(
        post_disp_set.into_iter().collect::<Vec<_>>(),
        StoragePostCustodyDisposition::ALL.to_vec()
    );
    assert_eq!(
        refusal_set.into_iter().collect::<Vec<_>>(),
        StorageRefusalKind::ALL.to_vec()
    );
    assert_eq!(
        input_set.into_iter().collect::<Vec<_>>(),
        StorageSingleUseInputKind::ALL.to_vec()
    );
    assert_eq!(
        tx_scope_set.into_iter().collect::<Vec<_>>(),
        StorageTransactionScopeKind::ALL.to_vec()
    );
    assert!(custody_expected.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        custody_set.into_iter().collect::<Vec<_>>(),
        custody_expected
    );
    assert!(recoverable_expected.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        recoverable_set.into_iter().collect::<Vec<_>>(),
        recoverable_expected
    );
    assert_eq!(
        op_set.into_iter().collect::<Vec<_>>(),
        vec![tx_low, tx_high, cp_low, cp_high]
    );
    assert!(scope_expected.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(scope_set.into_iter().collect::<Vec<_>>(), scope_expected);
    assert_eq!(
        desc_set.into_iter().collect::<Vec<_>>(),
        vec![
            desc_ticket_low,
            desc_ticket_high,
            desc_deploy,
            desc_wrapper_low,
            desc_wrapper_high,
        ]
    );
} // closed_error_sets_and_descriptors_order_strictly_by_declaration_and_carried_fields
