//! Unit tests for `admit_aes_256_gcm_at_rest_settings` holder-scope coherence (`IW-05`), operational bounds (`CR-07`), explicit vs default admission, and seeded `proptest` valid/malformed invariants.

use std::collections::BTreeSet;
use std::time::Duration;

use at_rest_cipher_port::declaration::{
    AtRestCipherOperation, AtRestCustodyPurpose, DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES,
    MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES,
};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    AES_256_GCM_SETTINGS_REGRESSION_CASES, AdmitAes256GcmAtRestSettingsDepsOverrides,
    AdmitAes256GcmAtRestSettingsParamsOverrides, AdmitAes256GcmAtRestSettingsPayloadCorruptions,
    AdmitAes256GcmAtRestSettingsPayloadOverrides, Aes256GcmAtRestSettingsError,
    Aes256GcmAtRestSettingsSchemaVersion, DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS,
    DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS, DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES,
    MAX_AES_256_GCM_CALL_DEADLINE_MILLIS, MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
    MIN_AES_256_GCM_CALL_DEADLINE_MILLIS, MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
    admit_aes_256_gcm_at_rest_settings, arb_malformed_aes_256_gcm_settings_document,
    arb_valid_aes_256_gcm_settings_document, build_admit_aes_256_gcm_at_rest_settings_deps,
    build_admit_aes_256_gcm_at_rest_settings_params, build_valid_aes_256_gcm_settings_json,
    invalidate_admit_aes_256_gcm_at_rest_settings_payload,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-REFUSE-EMPTY-OR-INCOHERENT-HOLDER-SCOPE
/// Contract: admit_aes_256_gcm_at_rest_settings refuses empty purposes, empty explicit operations, missing required roles for HolderKeyring or PairwiseReaderSync, and unused ambient Root or Reader roles.
/// Arrange: nine incoherent holder-scope JSON documents constructed via builders and invalidators covering every scope-refusal arm.
/// Act: call admit_aes_256_gcm_at_rest_settings on each document.
/// Assert: each document returns its exact EmptyAllowedPurposes, EmptyAllowedOperations, MissingDeviceRoleForPurpose, or UnusedDeviceRoleForPurposes refusal.
#[test]
fn admit_refuses_empty_and_incoherent_holder_scopes() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );

    let empty_purposes = invalidate_admit_aes_256_gcm_at_rest_settings_payload(
        AdmitAes256GcmAtRestSettingsPayloadCorruptions {
            allowed_purposes: Some(serde_json::json!([])),
            ..Default::default()
        },
    );
    let empty_ops = invalidate_admit_aes_256_gcm_at_rest_settings_payload(
        AdmitAes256GcmAtRestSettingsPayloadCorruptions {
            allowed_operations: Some(serde_json::json!([])),
            ..Default::default()
        },
    );
    let keyring_omitted_roles =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
            allowed_device_roles: Some(None),
            ..Default::default()
        });
    let keyring_empty_roles =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
            allowed_device_roles: Some(Some(BTreeSet::new())),
            ..Default::default()
        });
    let pairwise_missing_reader =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
            allowed_device_roles: Some(Some(BTreeSet::from([DeviceCustodyRole::Root]))),
            ..Default::default()
        });
    let pairwise_omitted_roles =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
            allowed_device_roles: Some(None),
            ..Default::default()
        });
    let unused_root_for_pairwise =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
            allowed_device_roles: Some(Some(BTreeSet::from(DeviceCustodyRole::ALL))),
            ..Default::default()
        });
    let unused_reader_for_lease =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            allowed_device_roles: Some(Some(BTreeSet::from([DeviceCustodyRole::Reader]))),
            ..Default::default()
        });
    let unused_root_for_settled =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::SettledOutcomeSlot])),
            allowed_device_roles: Some(Some(BTreeSet::from([DeviceCustodyRole::Root]))),
            ..Default::default()
        });

    // Act
    let res_empty_purposes = admit_aes_256_gcm_at_rest_settings(&deps, params, empty_purposes);
    let res_empty_ops = admit_aes_256_gcm_at_rest_settings(&deps, params, empty_ops);
    let res_keyring_omitted =
        admit_aes_256_gcm_at_rest_settings(&deps, params, keyring_omitted_roles);
    let res_keyring_empty = admit_aes_256_gcm_at_rest_settings(&deps, params, keyring_empty_roles);
    let res_pairwise_missing =
        admit_aes_256_gcm_at_rest_settings(&deps, params, pairwise_missing_reader);
    let res_pairwise_omitted =
        admit_aes_256_gcm_at_rest_settings(&deps, params, pairwise_omitted_roles);
    let res_unused_root_pairwise =
        admit_aes_256_gcm_at_rest_settings(&deps, params, unused_root_for_pairwise);
    let res_unused_reader_lease =
        admit_aes_256_gcm_at_rest_settings(&deps, params, unused_reader_for_lease);
    let res_unused_root_settled =
        admit_aes_256_gcm_at_rest_settings(&deps, params, unused_root_for_settled);

    // Assert
    assert_eq!(
        res_empty_purposes,
        Err(Aes256GcmAtRestSettingsError::EmptyAllowedPurposes)
    );
    assert_eq!(
        res_empty_ops,
        Err(Aes256GcmAtRestSettingsError::EmptyAllowedOperations)
    );
    assert_eq!(
        res_keyring_omitted,
        Err(Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
            purpose: AtRestCustodyPurpose::HolderKeyring,
        })
    );
    assert_eq!(
        res_keyring_empty,
        Err(Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
            purpose: AtRestCustodyPurpose::HolderKeyring,
        })
    );
    assert_eq!(
        res_pairwise_missing,
        Err(Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
            purpose: AtRestCustodyPurpose::PairwiseReaderSync,
        })
    );
    assert_eq!(
        res_pairwise_omitted,
        Err(Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
            purpose: AtRestCustodyPurpose::PairwiseReaderSync,
        })
    );
    assert_eq!(
        res_unused_root_pairwise,
        Err(Aes256GcmAtRestSettingsError::UnusedDeviceRoleForPurposes {
            role: DeviceCustodyRole::Root,
        })
    );
    assert_eq!(
        res_unused_reader_lease,
        Err(Aes256GcmAtRestSettingsError::UnusedDeviceRoleForPurposes {
            role: DeviceCustodyRole::Reader,
        })
    );
    assert_eq!(
        res_unused_root_settled,
        Err(Aes256GcmAtRestSettingsError::UnusedDeviceRoleForPurposes {
            role: DeviceCustodyRole::Root,
        })
    );
} // admit_refuses_empty_and_incoherent_holder_scopes

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-REFUSE-OUT-OF-BOUNDS-OPERATIONAL-SETTING@v2
/// Contract: admit_aes_256_gcm_at_rest_settings enforces u64 operational bounds ahead of usize::try_from for call_deadline_millis, purpose-scoped max_plaintext_bytes, and max_managed_key_slots (including forbidding >0 slots on PairwiseReaderSync-only scopes).
/// Arrange: below-min and above-max documents (including u64::MAX) across call_deadline_millis, max_plaintext_bytes (with and without PairwiseReaderSync), and max_managed_key_slots (holder-managed vs pairwise-only).
/// Act: invoke admit_aes_256_gcm_at_rest_settings across every out-of-bounds fixture.
/// Assert: each fixture returns its exact CallDeadlineOutOfBounds, MaxPlaintextBytesOutOfBounds, ManagedKeySlotsOutOfBounds, or ManagedKeySlotsForbiddenForPairwiseOnlyScope error.
#[test]
fn admit_refuses_out_of_bounds_deadlines_plaintext_ceilings_and_managed_key_slots() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let deadline_low = MIN_AES_256_GCM_CALL_DEADLINE_MILLIS.saturating_sub(1);
    let deadline_high = MAX_AES_256_GCM_CALL_DEADLINE_MILLIS.saturating_add(1);
    let pairwise_pt_low = u64::try_from(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES)
        .expect("pairwise min fits in u64")
        .saturating_sub(1);
    let pt_high = u64::try_from(MAX_AT_REST_PLAINTEXT_BYTES)
        .expect("max plaintext fits in u64")
        .saturating_add(1);
    let slots_high = u64::try_from(MAX_AES_256_GCM_MANAGED_KEY_SLOTS)
        .expect("max slots fits in u64")
        .saturating_add(1);

    // Act
    let err_deadline_low = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            call_deadline_millis: Some(Some(deadline_low)),
            ..Default::default()
        }),
    );
    let err_deadline_high = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            call_deadline_millis: Some(Some(deadline_high)),
            ..Default::default()
        }),
    );
    let err_pt_zero_non_pairwise = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            max_plaintext_bytes: Some(Some(0_u64)),
            ..Default::default()
        }),
    );
    let err_pt_low_pairwise = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
            max_plaintext_bytes: Some(Some(pairwise_pt_low)),
            ..Default::default()
        }),
    );
    let err_pt_high = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            max_plaintext_bytes: Some(Some(pt_high)),
            ..Default::default()
        }),
    );
    let err_pt_u64_max = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            max_plaintext_bytes: Some(Some(u64::MAX)),
            ..Default::default()
        }),
    );
    let err_slots_zero = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            max_managed_key_slots: Some(Some(0_u64)),
            ..Default::default()
        }),
    );
    let err_slots_high = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            max_managed_key_slots: Some(Some(slots_high)),
            ..Default::default()
        }),
    );
    let err_slots_u64_max = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            max_managed_key_slots: Some(Some(u64::MAX)),
            ..Default::default()
        }),
    );
    let err_slots_pairwise_only = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
            max_managed_key_slots: Some(Some(1_u64)),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        err_deadline_low,
        Err(Aes256GcmAtRestSettingsError::CallDeadlineOutOfBounds {
            actual_millis: deadline_low,
            min_millis: MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
            max_millis: MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        err_deadline_high,
        Err(Aes256GcmAtRestSettingsError::CallDeadlineOutOfBounds {
            actual_millis: deadline_high,
            min_millis: MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
            max_millis: MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        err_pt_zero_non_pairwise,
        Err(Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
            actual_bytes: 0_u64,
            min_bytes: MIN_AT_REST_PLAINTEXT_BYTES,
            max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
        })
    );
    assert_eq!(
        err_pt_low_pairwise,
        Err(Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
            actual_bytes: pairwise_pt_low,
            min_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
            max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
        })
    );
    assert_eq!(
        err_pt_high,
        Err(Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
            actual_bytes: pt_high,
            min_bytes: MIN_AT_REST_PLAINTEXT_BYTES,
            max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
        })
    );
    assert_eq!(
        err_pt_u64_max,
        Err(Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
            actual_bytes: u64::MAX,
            min_bytes: MIN_AT_REST_PLAINTEXT_BYTES,
            max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
        })
    );
    assert_eq!(
        err_slots_zero,
        Err(Aes256GcmAtRestSettingsError::ManagedKeySlotsOutOfBounds {
            actual_slots: 0_u64,
            min_slots: MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
            max_slots: MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
        })
    );
    assert_eq!(
        err_slots_high,
        Err(Aes256GcmAtRestSettingsError::ManagedKeySlotsOutOfBounds {
            actual_slots: slots_high,
            min_slots: MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
            max_slots: MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
        })
    );
    assert_eq!(
        err_slots_u64_max,
        Err(Aes256GcmAtRestSettingsError::ManagedKeySlotsOutOfBounds {
            actual_slots: u64::MAX,
            min_slots: MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
            max_slots: MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
        })
    );
    assert_eq!(
        err_slots_pairwise_only,
        Err(
            Aes256GcmAtRestSettingsError::ManagedKeySlotsForbiddenForPairwiseOnlyScope {
                configured_slots: 1_u64,
            }
        )
    );
} // admit_refuses_out_of_bounds_deadlines_plaintext_ceilings_and_managed_key_slots

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OR-DEFAULT-SETTINGS
/// Contract: admit_aes_256_gcm_at_rest_settings applies declared shipped defaults for omitted optional fields (including 0 managed key slots for PairwiseReaderSync-only scopes) and preserves explicit boundary extremes exactly.
/// Arrange: minimal omitted-option documents (lease-only and pairwise-only) plus explicit minimum and maximum boundary documents.
/// Act: invoke admit_aes_256_gcm_at_rest_settings across all four documents.
/// Assert: omitted optional fields receive exact shipped defaults and explicit boundary extremes round-trip unchanged.
#[test]
fn admit_applies_shipped_defaults_and_preserves_explicit_boundary_extremes() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let lease_defaults_doc =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            allowed_device_roles: Some(None),
            allowed_operations: Some(None),
            call_deadline_millis: Some(None),
            max_plaintext_bytes: Some(None),
            max_managed_key_slots: Some(None),
            ..Default::default()
        });
    let pairwise_defaults_doc =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
            allowed_device_roles: Some(Some(BTreeSet::from([DeviceCustodyRole::Reader]))),
            allowed_operations: Some(None),
            call_deadline_millis: Some(None),
            max_plaintext_bytes: Some(None),
            max_managed_key_slots: Some(None),
            ..Default::default()
        });
    let explicit_min_doc =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::SettledOutcomeSlot])),
            allowed_device_roles: Some(Some(BTreeSet::new())),
            allowed_operations: Some(Some(BTreeSet::from([AtRestCipherOperation::Erase]))),
            call_deadline_millis: Some(Some(MIN_AES_256_GCM_CALL_DEADLINE_MILLIS)),
            max_plaintext_bytes: Some(Some(
                u64::try_from(MIN_AT_REST_PLAINTEXT_BYTES).expect("min plaintext fits in u64"),
            )),
            max_managed_key_slots: Some(Some(
                u64::try_from(MIN_AES_256_GCM_MANAGED_KEY_SLOTS).expect("min slots fits in u64"),
            )),
            ..Default::default()
        });
    let explicit_max_pairwise_doc =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
            allowed_device_roles: Some(Some(BTreeSet::from([DeviceCustodyRole::Reader]))),
            allowed_operations: Some(Some(BTreeSet::from([AtRestCipherOperation::Seal]))),
            call_deadline_millis: Some(Some(MAX_AES_256_GCM_CALL_DEADLINE_MILLIS)),
            max_plaintext_bytes: Some(Some(
                u64::try_from(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES)
                    .expect("pairwise min fits in u64"),
            )),
            max_managed_key_slots: Some(Some(0_u64)),
            ..Default::default()
        });

    // Act
    let lease_settings = admit_aes_256_gcm_at_rest_settings(&deps, params, lease_defaults_doc)
        .expect("lease defaults admit")
        .settings;
    let pairwise_settings =
        admit_aes_256_gcm_at_rest_settings(&deps, params, pairwise_defaults_doc)
            .expect("pairwise defaults admit")
            .settings;
    let min_settings = admit_aes_256_gcm_at_rest_settings(&deps, params, explicit_min_doc)
        .expect("explicit mins admit")
        .settings;
    let max_pairwise_settings =
        admit_aes_256_gcm_at_rest_settings(&deps, params, explicit_max_pairwise_doc)
            .expect("explicit pairwise bounds admit")
            .settings;

    // Assert
    assert_eq!(
        lease_settings.schema_version(),
        Aes256GcmAtRestSettingsSchemaVersion::V1
    );
    assert!(lease_settings.allowed_device_roles().is_empty());
    assert_eq!(
        lease_settings.allowed_operations(),
        &BTreeSet::from(AtRestCipherOperation::ALL)
    );
    assert_eq!(
        lease_settings.call_deadline_millis(),
        DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        lease_settings.max_plaintext_bytes(),
        DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES
    );
    assert_eq!(
        lease_settings.max_managed_key_slots(),
        DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS
    );

    assert_eq!(pairwise_settings.max_managed_key_slots(), 0);
    assert!(!pairwise_settings.has_holder_managed_slot_purpose());

    assert_eq!(
        min_settings.call_deadline(),
        Duration::from_millis(MIN_AES_256_GCM_CALL_DEADLINE_MILLIS)
    );
    assert_eq!(
        min_settings.max_plaintext_bytes(),
        MIN_AT_REST_PLAINTEXT_BYTES
    );
    assert_eq!(
        min_settings.max_managed_key_slots(),
        MIN_AES_256_GCM_MANAGED_KEY_SLOTS
    );

    assert_eq!(
        max_pairwise_settings.call_deadline_millis(),
        MAX_AES_256_GCM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        max_pairwise_settings.max_plaintext_bytes(),
        MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
    );
    assert_eq!(max_pairwise_settings.max_managed_key_slots(), 0);
} // admit_applies_shipped_defaults_and_preserves_explicit_boundary_extremes

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OR-DEFAULT-SETTINGS, BRANCH-ADMIT-REFUSE-NON-OBJECT-ROOT, BRANCH-ADMIT-REFUSE-TOO-MANY-OR-UNKNOWN-KEYS@v2, BRANCH-ADMIT-REFUSE-MISSING-REQUIRED-OR-WRONG-TYPE, BRANCH-ADMIT-REFUSE-INVALID-SCHEMA-OR-IDENTIFIER@v2, BRANCH-ADMIT-REFUSE-EMPTY-OR-INCOHERENT-HOLDER-SCOPE, BRANCH-ADMIT-REFUSE-OUT-OF-BOUNDS-OPERATIONAL-SETTING@v2
/// Contract: after replaying all persisted regression fixtures, every document from arb_valid_aes_256_gcm_settings_document admits with coherent invariants and every document from arb_malformed_aes_256_gcm_settings_document fails closed.
/// Arrange: deterministic seeded TestRunner (64 bounded cases each), persisted AES_256_GCM_SETTINGS_REGRESSION_CASES, and both proptest strategies.
/// Act: replay every persisted regression case first, then run bounded seeded proptest loops over valid and malformed document generators.
/// Assert: every regression fixture fails admission, every generated valid document admits with non-empty purposes/operations/context-forms and in-bounds settings, and every generated malformed document returns Err.
#[test]
fn seeded_proptest_admits_all_valid_documents_and_refuses_all_malformed_documents() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    for case in AES_256_GCM_SETTINGS_REGRESSION_CASES {
        let parsed: serde_json::Value =
            serde_json::from_str(case.raw_json).expect("persisted regression case parses as JSON");
        assert!(admit_aes_256_gcm_at_rest_settings(&deps, params, parsed).is_err());
    }

    let valid_seed = [0xA5_u8; 32];
    let malformed_seed = [0x5A_u8; 32];
    let mut valid_runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &valid_seed),
    );
    let mut malformed_runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &malformed_seed),
    );

    // Act
    let valid_result = valid_runner.run(&arb_valid_aes_256_gcm_settings_document(), |doc| {
        let admitted = admit_aes_256_gcm_at_rest_settings(&deps, params, doc)
            .expect("generated valid document must admit");
        let settings = admitted.settings;
        assert!(!settings.allowed_purposes().is_empty());
        assert!(!settings.allowed_operations().is_empty());
        assert!(!settings.admitted_context_forms().is_empty());
        assert!(
            (MIN_AES_256_GCM_CALL_DEADLINE_MILLIS..=MAX_AES_256_GCM_CALL_DEADLINE_MILLIS)
                .contains(&settings.call_deadline_millis())
        );
        if settings.has_holder_managed_slot_purpose() {
            assert!(
                (MIN_AES_256_GCM_MANAGED_KEY_SLOTS..=MAX_AES_256_GCM_MANAGED_KEY_SLOTS)
                    .contains(&settings.max_managed_key_slots())
            );
        } else {
            assert_eq!(settings.max_managed_key_slots(), 0);
        }
        Ok(())
    });
    let malformed_result =
        malformed_runner.run(&arb_malformed_aes_256_gcm_settings_document(), |doc| {
            let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, doc);
            assert!(outcome.is_err());
            Ok(())
        });

    // Assert
    assert!(valid_result.is_ok());
    assert!(malformed_result.is_ok());
} // seeded_proptest_admits_all_valid_documents_and_refuses_all_malformed_documents
