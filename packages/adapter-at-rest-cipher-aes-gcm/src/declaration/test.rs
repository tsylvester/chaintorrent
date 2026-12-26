//! Unit tests for `declare_aes_256_gcm_at_rest_cipher` holder scopes and `Aes256GcmAtRestDeclaration` and inner-selection accessors (`CR-07`, `IW-05`).

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestCrashRepetitionPolicy,
    AtRestCustodyPurpose, AtRestInnerDependencyKind, AtRestPlaintextTargetKind,
    AtRestSlotRelationRule, DeviceCustodyRole,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
    ClockTimestampForm,
};
use entropy_port::declaration::{
    EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptor,
    EntropyHandleScopeConstructorParamsOverrides, EntropyIdentifier, EntropyRequestFormDescriptor,
    build_entropy_draw_bounds, build_entropy_handle_scope,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::AES_256_GCM_NONCE_BYTES;

use crate::settings::{Aes256GcmAtRestSettingsOverrides, build_aes_256_gcm_at_rest_settings};

use super::{
    AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES, AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    AES_256_GCM_NONCE_ENTROPY_BYTES, AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
    AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM, DeclareAes256GcmAtRestCipherDepsOverrides,
    DeclareAes256GcmAtRestCipherParamsOverrides, DeclareAes256GcmAtRestCipherPayloadOverrides,
    build_declare_aes_256_gcm_at_rest_cipher_deps, build_declare_aes_256_gcm_at_rest_cipher_params,
    build_declare_aes_256_gcm_at_rest_cipher_payload, declare_aes_256_gcm_at_rest_cipher,
};

/// Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARE-HOLDER-MANAGED-SLOT-SCOPE
/// Contract: declare_aes_256_gcm_at_rest_cipher for HolderManagedSlot scopes derives the exact non-MemoryOnly accepted_plaintext_target_kinds per (purpose, device_role), preserves full cohesive port operations on member_declaration while narrowing context forms and max_plaintext_bytes, and builds [12, 64] {12, 32, 64} Os entropy and MonotonicReadOnly OsClock inner selections.
/// Arrange: four holder-managed settings scopes: HolderKeyring+Root with narrowed max_plaintext_bytes, HolderKeyring+Reader only, InFlightLease only, and SettledOutcomeSlot only.
/// Act: invoke declare_aes_256_gcm_at_rest_cipher on all four settings scopes.
/// Assert: each declaration's accepted_plaintext_target_kinds matches the exact documented non-MemoryOnly set (excluding all five always-MemoryOnly kinds), member_declaration holds cohesive operations/relations/dependencies and non-irreversible metadata, entropy selection requires [12, 64] bounds/scope and {12, 32, 64} forms, and clock selection requires OsClock MonotonicReadOnly {MonotonicSample}.
#[test]
fn declare_holder_managed_slot_scope_derives_plaintext_targets_and_inner_selections() {
    // Arrange
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let root_keyring_settings =
        build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
            allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Root])),
            max_plaintext_bytes: Some(4_096),
            ..Aes256GcmAtRestSettingsOverrides::default()
        });
    let reader_keyring_settings =
        build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
            allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
            ..Aes256GcmAtRestSettingsOverrides::default()
        });
    let lease_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
        allowed_device_roles: Some(BTreeSet::new()),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let settled_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::SettledOutcomeSlot])),
        allowed_device_roles: Some(BTreeSet::new()),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });

    // Act
    let root_decl = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides {
                settings: Some(root_keyring_settings.clone()),
            },
        ),
    )
    .expect("root keyring scope declares cleanly")
    .declaration;
    let reader_decl = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides {
                settings: Some(reader_keyring_settings),
            },
        ),
    )
    .expect("reader keyring scope declares cleanly")
    .declaration;
    let lease_decl = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides {
                settings: Some(lease_settings),
            },
        ),
    )
    .expect("in-flight lease scope declares cleanly")
    .declaration;
    let settled_decl = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides {
                settings: Some(settled_settings),
            },
        ),
    )
    .expect("settled outcome slot scope declares cleanly")
    .declaration;

    // Assert
    let expected_root_targets = BTreeSet::from([
        AtRestPlaintextTargetKind::SecretBuffer,
        AtRestPlaintextTargetKind::EnvelopeSecretKey,
        AtRestPlaintextTargetKind::IssuanceSecret,
    ]);
    let expected_reader_targets = BTreeSet::from([
        AtRestPlaintextTargetKind::SecretBuffer,
        AtRestPlaintextTargetKind::EnvelopeSecretKey,
    ]);
    let expected_lease_targets = BTreeSet::from([
        AtRestPlaintextTargetKind::SingleUseBuffer,
        AtRestPlaintextTargetKind::IssuanceSecret,
        AtRestPlaintextTargetKind::AllocatedDeploymentId,
        AtRestPlaintextTargetKind::SignedIntent,
        AtRestPlaintextTargetKind::ClaimVoucher,
    ]);
    let expected_all_non_memory_only: BTreeSet<AtRestPlaintextTargetKind> =
        AtRestPlaintextTargetKind::ALL
            .into_iter()
            .filter(|kind| !kind.is_always_memory_only())
            .collect();
    assert_eq!(
        root_decl
            .member_declaration()
            .accepted_plaintext_target_kinds(),
        &expected_root_targets
    );
    assert_eq!(
        reader_decl
            .member_declaration()
            .accepted_plaintext_target_kinds(),
        &expected_reader_targets
    );
    assert_eq!(
        lease_decl
            .member_declaration()
            .accepted_plaintext_target_kinds(),
        &expected_lease_targets
    );
    assert_eq!(
        settled_decl
            .member_declaration()
            .accepted_plaintext_target_kinds(),
        &expected_all_non_memory_only
    );
    assert_eq!(expected_all_non_memory_only.len(), 7);
    for always_memory_only in AtRestPlaintextTargetKind::ALL
        .into_iter()
        .filter(|kind| kind.is_always_memory_only())
    {
        assert!(!settled_decl.admits_plaintext_target_kind(always_memory_only));
    }

    let member = root_decl.member_declaration();
    assert_eq!(
        member.member_identifier(),
        AtRestCipherIdentifier::Aes256Gcm
    );
    assert_eq!(
        member.supported_suite(),
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag
    );
    assert_eq!(
        member.accepted_operations(),
        &BTreeSet::from(AtRestCipherOperation::ALL)
    );
    assert_eq!(
        member.accepted_context_forms(),
        &root_keyring_settings.admitted_context_forms()
    );
    assert_eq!(member.max_plaintext_bytes(), 4_096);
    assert_eq!(
        member.required_slot_relations(),
        &BTreeSet::from(AtRestSlotRelationRule::ALL)
    );
    assert_eq!(
        member.declared_inner_dependencies(),
        &BTreeSet::from(AtRestInnerDependencyKind::ALL)
    );
    assert!(!member.performs_irreversible_side_effect());
    assert_eq!(member.finality_mode(), None);
    assert_eq!(
        member.crash_repetition_policy(),
        AtRestCrashRepetitionPolicy::FreshNoncePerSealIdempotentErase
    );
    assert!(member.can_raise_runtime_refusal_or_failure());
    assert!(!member.can_refuse_after_irreversible_effect());

    let entropy = root_decl.inner_entropy_selection();
    let expected_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(AES_256_GCM_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(AES_256_GCM_MAX_ENTROPY_DRAW_BYTES),
    });
    let expected_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(expected_bounds),
        holder_draw_bounds: Some(expected_bounds),
    });
    assert_eq!(entropy.member_identifier(), EntropyIdentifier::Os);
    assert_eq!(entropy.required_draw_bounds(), expected_bounds);
    assert_eq!(entropy.required_handle_scope(), expected_scope);
    assert_eq!(
        entropy.required_request_forms(),
        &BTreeSet::from([
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: AES_256_GCM_NONCE_ENTROPY_BYTES,
            },
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
            },
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
            },
        ])
    );
    assert_eq!(
        entropy.expected_draw_forms(),
        &BTreeSet::from([
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: AES_256_GCM_NONCE_ENTROPY_BYTES,
            },
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
            },
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
            },
        ])
    );

    let clock = root_decl.inner_clock_selection();
    assert_eq!(clock.member_identifier(), ClockIdentifier::OsClock);
    assert_eq!(
        clock.required_authority_scope(),
        AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE
    );
    assert_eq!(
        clock.required_request_forms(),
        &BTreeSet::from([AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM])
    );
    assert_eq!(
        clock.expected_output_forms(),
        &BTreeSet::from([ClockTimestampForm::Monotonic])
    );
    assert_eq!(
        clock.stage_plan_params(),
        ClockStagePlanParams {
            required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
            requested_form: ClockRequestForm::MonotonicSample,
        }
    );
} // declare_holder_managed_slot_scope_derives_plaintext_targets_and_inner_selections

/// Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARE-PAIRWISE-ONLY-SCOPE
/// Contract: declare_aes_256_gcm_at_rest_cipher for PairwiseReaderSync-only settings restricts accepted_plaintext_target_kinds to {SecretBuffer, EnvelopeSecretKey}, limits context forms to PairwiseReaderSync Reader forms, omits 32-byte key-slot entropy forms, and declares OsClock MonotonicReadOnly.
/// Arrange: PairwiseReaderSync-only settings scoped to Reader with max_managed_key_slots = 0.
/// Act: invoke declare_aes_256_gcm_at_rest_cipher on the pairwise-only payload.
/// Assert: accepted_plaintext_target_kinds equals {SecretBuffer, EnvelopeSecretKey}, accepted_context_forms contains only the 4 PairwiseReaderSync Reader forms, inner_entropy_selection holds {12, 64} forms (omitting 32), and inner_clock_selection requires MonotonicReadOnly {MonotonicSample}.
#[test]
fn declare_pairwise_only_scope_omits_key_slot_entropy_and_limits_targets_and_contexts() {
    // Arrange
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let pairwise_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
        max_managed_key_slots: Some(0),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let payload = build_declare_aes_256_gcm_at_rest_cipher_payload(
        DeclareAes256GcmAtRestCipherPayloadOverrides {
            settings: Some(pairwise_settings.clone()),
        },
    );

    // Act
    let declaration = declare_aes_256_gcm_at_rest_cipher(&deps, params, payload)
        .expect("pairwise-only scope declares cleanly")
        .declaration;

    // Assert
    assert!(!declaration.settings().has_holder_managed_slot_purpose());
    assert_eq!(
        declaration
            .member_declaration()
            .accepted_plaintext_target_kinds(),
        &BTreeSet::from([
            AtRestPlaintextTargetKind::SecretBuffer,
            AtRestPlaintextTargetKind::EnvelopeSecretKey,
        ])
    );
    assert_eq!(
        declaration.member_declaration().accepted_context_forms(),
        &pairwise_settings.admitted_context_forms()
    );
    assert_eq!(
        declaration
            .member_declaration()
            .accepted_context_forms()
            .len(),
        4
    );
    assert!(
        declaration
            .member_declaration()
            .accepted_context_forms()
            .iter()
            .all(
                |cf| cf.purpose() == AtRestCustodyPurpose::PairwiseReaderSync
                    && cf.device_role() == Some(DeviceCustodyRole::Reader)
            )
    );
    assert_eq!(
        declaration
            .inner_entropy_selection()
            .required_request_forms(),
        &BTreeSet::from([
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: AES_256_GCM_NONCE_ENTROPY_BYTES,
            },
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
            },
        ])
    );
    assert_eq!(
        declaration.inner_entropy_selection().expected_draw_forms(),
        &BTreeSet::from([
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: AES_256_GCM_NONCE_ENTROPY_BYTES,
            },
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
            },
        ])
    );
    assert_eq!(
        declaration.inner_clock_selection().member_identifier(),
        ClockIdentifier::OsClock
    );
    assert_eq!(
        declaration
            .inner_clock_selection()
            .required_authority_scope(),
        ClockAuthorityScope::MonotonicReadOnly
    );
    assert_eq!(
        declaration.inner_clock_selection().required_request_forms(),
        &BTreeSet::from([ClockRequestForm::MonotonicSample])
    );
} // declare_pairwise_only_scope_omits_key_slot_entropy_and_limits_targets_and_contexts

/// Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARATION-ACCESSOR-PROJECTIONS
/// Contract: every accessor on Aes256GcmAtRestDeclaration, Aes256GcmInnerEntropySelection, and Aes256GcmInnerClockSelection projects its exact constant, field reference, or delegated membership predicate (with admits_operation honoring narrowed settings.allowed_operations).
/// Arrange: HolderKeyring Root settings narrowed to {Seal, Open} operations (excluding Erase).
/// Act: declare Aes256GcmAtRestDeclaration and query every declared constant, declaration projection accessor, and inner-selection identifier accessor.
/// Assert: constants match upstream widths and clock defaults, member_identifier/supported_suite/settings and inner-selection identifiers project exact values, admits_operation returns true for Seal/Open and false for Erase (even though member_declaration keeps all 3 operations), admits_context_form admits HolderKeyringRootEvm and rejects PairwiseMlKem1024ReaderEvm, and admits_plaintext_target_kind admits SecretBuffer and rejects DecryptedCredential.
#[test]
fn declaration_and_inner_selection_accessors_project_exact_values() {
    // Arrange
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Root])),
        allowed_operations: Some(BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
        ])),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let payload = build_declare_aes_256_gcm_at_rest_cipher_payload(
        DeclareAes256GcmAtRestCipherPayloadOverrides {
            settings: Some(settings.clone()),
        },
    );

    // Act
    let declaration = declare_aes_256_gcm_at_rest_cipher(&deps, params, payload)
        .expect("narrowed operation settings declare cleanly")
        .declaration;

    // Assert
    assert_eq!(AES_256_GCM_NONCE_ENTROPY_BYTES, AES_256_GCM_NONCE_BYTES);
    assert_eq!(
        AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
        AT_REST_AES_256_KEY_BYTES
    );
    assert_eq!(
        AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
        BYTES64_IDENTIFIER_BYTES
    );
    assert_eq!(AES_256_GCM_MIN_ENTROPY_DRAW_BYTES, 12);
    assert_eq!(AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, 64);
    assert_eq!(
        AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
        ClockAuthorityScope::MonotonicReadOnly
    );
    assert_eq!(
        AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM,
        ClockRequestForm::MonotonicSample
    );
    assert_eq!(
        declaration.member_identifier(),
        AtRestCipherIdentifier::Aes256Gcm
    );
    assert_eq!(
        declaration.supported_suite(),
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag
    );
    assert_eq!(declaration.settings(), &settings);
    assert_eq!(
        declaration.inner_entropy_selection().member_identifier(),
        EntropyIdentifier::Os
    );
    assert_eq!(
        declaration.inner_clock_selection().member_identifier(),
        ClockIdentifier::OsClock
    );
    assert!(declaration.admits_operation(AtRestCipherOperation::Seal));
    assert!(declaration.admits_operation(AtRestCipherOperation::Open));
    assert!(!declaration.admits_operation(AtRestCipherOperation::Erase));
    assert!(
        declaration
            .member_declaration()
            .accepted_operations()
            .contains(&AtRestCipherOperation::Erase)
    );
    assert!(declaration.admits_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm));
    assert!(
        !declaration.admits_context_form(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm)
    );
    assert!(declaration.admits_plaintext_target_kind(AtRestPlaintextTargetKind::SecretBuffer));
    assert!(
        !declaration.admits_plaintext_target_kind(AtRestPlaintextTargetKind::DecryptedCredential)
    );
} // declaration_and_inner_selection_accessors_project_exact_values
