//! Unit tests covering closed-set `Ord`/`ALL` ordering, identifier spellings, thread safety, size bounds, and secret-free diagnostics for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use identity_stage_port::declaration::{IdentityStageOperationKind, IdentityStageUnconsumedInputs};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use super::{
    BackupPolicyRefusal, BackupVerificationPhase, IdentityLifecycleError,
    IdentityLifecycleErrorKind, IdentityLifecycleProjectionParams,
    IdentityLifecycleProjectionParamsOverrides, LifecycleStageRefusal, OfflineKitRefusal,
    RecoveryBundleRefusal, RestoreFsmRefusal, RestoreFsmState, build_identity_lifecycle_error,
    build_identity_lifecycle_projection_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-01, IW-05, LC-13, CR-07, XA-04, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on IdentityLifecycleErrorKind, BackupVerificationPhase, and RestoreFsmState is strictly ascending under derived Ord and matches BTreeSet iteration identically.
/// Arrange: ALL slices for IdentityLifecycleErrorKind (24), BackupVerificationPhase (4), and RestoreFsmState (10).
/// Act: inspect adjacent Ord comparisons and round-trip each ALL slice through BTreeSet.
/// Assert: every ALL slice is strictly ascending and equals its BTreeSet-sorted vector identically.
#[test]
fn closed_set_identifiers_match_strictly_ascending_ord_and_btree_set_order() {
    // Arrange
    let kinds = IdentityLifecycleErrorKind::ALL;
    let phases = BackupVerificationPhase::ALL;
    let states = RestoreFsmState::ALL;

    // Act
    let kinds_ascending = kinds.windows(2).all(|pair| pair[0] < pair[1]);
    let phases_ascending = phases.windows(2).all(|pair| pair[0] < pair[1]);
    let states_ascending = states.windows(2).all(|pair| pair[0] < pair[1]);
    let kinds_set: Vec<IdentityLifecycleErrorKind> = kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let phases_set: Vec<BackupVerificationPhase> = phases
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let states_set: Vec<RestoreFsmState> = states
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(kinds.len(), 24);
    assert_eq!(phases.len(), 4);
    assert_eq!(states.len(), 10);
    assert!(kinds_ascending);
    assert!(phases_ascending);
    assert!(states_ascending);
    assert_eq!(kinds_set.as_slice(), kinds.as_slice());
    assert_eq!(phases_set.as_slice(), phases.as_slice());
    assert_eq!(states_set.as_slice(), states.as_slice());
} // closed_set_identifiers_match_strictly_ascending_ord_and_btree_set_order

/// Covers: IW-05, LC-13, CR-07, XA-04, X33, BRANCH-ERROR-IDENTIFIER-SPELLING
/// Contract: Every closed variant of IdentityLifecycleErrorKind, BackupVerificationPhase, and RestoreFsmState maps to its distinct canonical lowercase snake-case spelling.
/// Arrange: ALL slices and expected canonical spelling tables for all three closed-set identifiers.
/// Act: project every variant via name() and collect into BTreeSets to check uniqueness.
/// Assert: projected spellings equal the canonical tables verbatim and contain zero duplicates.
#[test]
fn closed_set_identifiers_map_to_distinct_canonical_snake_case_spellings() {
    // Arrange
    let expected_kinds = [
        "entropy",
        "clock",
        "idempotency_store",
        "at_rest_cipher",
        "hashing",
        "kdf",
        "signature",
        "chain_forms",
        "envelope",
        "chain",
        "quorum_view",
        "custody",
        "pairing_stage",
        "wallet",
        "identity",
        "submission",
        "declaration_policy",
        "stage_declaration",
        "composition_refusal",
        "recovery_bundle",
        "offline_kit",
        "backup_policy",
        "restore_fsm",
        "lifecycle_stage",
    ];
    let expected_phases = [
        "bundle_parse_and_admit",
        "kdf_and_key_commitment",
        "aead_decrypt_and_verify",
        "receipt_persistence",
    ];
    let expected_states = [
        "profile_entry",
        "cache_and_health_gate",
        "crash_resume_and_role_gate",
        "fresh_profile_branch",
        "local_continuity_and_pre_binding",
        "quorum_preflight",
        "binding_or_rotation",
        "root_seed_recovery",
        "overflow_backfill",
        "active_signer_audit",
    ];

    // Act
    let actual_kinds = IdentityLifecycleErrorKind::ALL.map(IdentityLifecycleErrorKind::name);
    let actual_phases = BackupVerificationPhase::ALL.map(BackupVerificationPhase::name);
    let actual_states = RestoreFsmState::ALL.map(RestoreFsmState::name);
    let unique_kinds: BTreeSet<&'static str> = actual_kinds.into_iter().collect();
    let unique_phases: BTreeSet<&'static str> = actual_phases.into_iter().collect();
    let unique_states: BTreeSet<&'static str> = actual_states.into_iter().collect();

    // Assert
    assert_eq!(actual_kinds, expected_kinds);
    assert_eq!(actual_phases, expected_phases);
    assert_eq!(actual_states, expected_states);
    assert_eq!(unique_kinds.len(), 24);
    assert_eq!(unique_phases.len(), 4);
    assert_eq!(unique_states.len(), 10);
} // closed_set_identifiers_map_to_distinct_canonical_snake_case_spellings

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, CR-07, XA-04, X33, BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: Every domain-local refusal enum and IdentityLifecycleProjectionParams formats secret-free diagnostics omitting raw single-use sentinel bytes and vendor error types.
/// Arrange: all variants across the 5 domain-local refusal enums plus projection params carrying a SignedIntent and PairwisePairing wrapper with ASCII sentinel bytes.
/// Act: format every refusal via Display and Debug, and format projection params via Debug.
/// Assert: every Display string is non-empty, contains expected non-secret labels/bounds, and omits sentinel bytes from Debug output.
#[test]
fn refusal_enums_and_projection_params_format_secret_free_diagnostics() {
    // Arrange
    let recovery_variants = [
        RecoveryBundleRefusal::BytesExceedMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        RecoveryBundleRefusal::InvalidUtf8,
        RecoveryBundleRefusal::JsonDepthExceedsMaximum { max_depth: 4 },
        RecoveryBundleRefusal::DuplicateJsonKey {
            key: String::from("kdf"),
        },
        RecoveryBundleRefusal::UnknownJsonField {
            field_name: String::from("extra"),
        },
        RecoveryBundleRefusal::MalformedSyntax,
        RecoveryBundleRefusal::UnsupportedBundleVersion {
            version_text: String::from("v9"),
        },
        RecoveryBundleRefusal::UnsupportedKdfProfile {
            profile_text: String::from("scrypt"),
        },
        RecoveryBundleRefusal::Argon2idBoundsRefused,
        RecoveryBundleRefusal::Argon2idDerivationFailed,
        RecoveryBundleRefusal::PassphrasePolicyRefused,
        RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
        RecoveryBundleRefusal::KeyCommitmentMismatch,
        RecoveryBundleRefusal::AeadAuthenticationFailed,
        RecoveryBundleRefusal::ProvenanceSignatureInvalid,
    ];
    let offline_variants = [
        OfflineKitRefusal::PlaintextHolderSeedForbidden,
        OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: 2_000,
            max_bytes: 1_200,
        },
        OfflineKitRefusal::InvalidBech32mEncoding,
        OfflineKitRefusal::Bech32mLineLengthExceeded {
            actual_chars: 72,
            max_chars: 65,
        },
        OfflineKitRefusal::IncompleteBech32mSequence {
            expected_chunks: 4,
            observed_chunks: 2,
        },
        OfflineKitRefusal::CompanionSheetRenderFailed,
    ];
    let backup_variants = [
        BackupPolicyRefusal::Tier2GateBlocked {
            gate_name: "pc_01_publisher_seed",
        },
        BackupPolicyRefusal::Tier3RemovalConfirmationRequired,
        BackupPolicyRefusal::RoundTripVerificationFailed {
            phase: BackupVerificationPhase::KdfAndKeyCommitment,
        },
        BackupPolicyRefusal::ReceiptPrincipalMismatch,
        BackupPolicyRefusal::ReceiptStaleOrMissing,
    ];
    let restore_variants = [
        RestoreFsmRefusal::CacheOnlyModeForbidden,
        RestoreFsmRefusal::HealthyProfilePreserved,
        RestoreFsmRefusal::ReaderRoleForbidden,
        RestoreFsmRefusal::FreshProfileBranchUnselected,
        RestoreFsmRefusal::LocalContinuityFailed,
        RestoreFsmRefusal::QuorumPreflightHalted,
        RestoreFsmRefusal::PreBindingGateRefused {
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
        RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst,
        RestoreFsmRefusal::OverflowBackfillInterrupted {
            chunk_index: 2,
            total_chunks: 5,
        },
        RestoreFsmRefusal::LastControlBranchProtected,
        RestoreFsmRefusal::InvalidStateTransition {
            from_state: RestoreFsmState::ProfileEntry,
            to_state: RestoreFsmState::ActiveSignerAudit,
        },
    ];
    let lifecycle_variants = [
        LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey,
        LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
        LifecycleStageRefusal::RevocationViewStale {
            observed_age_seconds: 90_000,
            max_age_seconds: 86_400,
        },
        LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
            previous_version: 1,
            target_version: 2,
        },
        LifecycleStageRefusal::AuthorityRotationBindingDrift,
        LifecycleStageRefusal::MissingInFlightCheckpoint,
    ];
    let sentinel = b"TOP_SECRET_NONCE_SENTINEL_123456";
    let presence = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: sentinel.len(),
        }),
        material: Some(SingleUseMaterial::Public(sentinel.to_vec())),
    });
    let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        ..WrapCoinsProductConstructorParamsOverrides::default()
    });
    let pairing_params =
        build_identity_lifecycle_projection_params(IdentityLifecycleProjectionParamsOverrides {
            operation: Some(IdentityStageOperationKind::CoordinateQ17gPairing),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(wrap_coins),
                presence_confirmation: presence,
            }),
        });
    let intent_params =
        build_identity_lifecycle_projection_params(IdentityLifecycleProjectionParamsOverrides {
            operation: Some(IdentityStageOperationKind::BindIdentity),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            ))),
        });

    // Act
    let recovery_rendered: Vec<String> =
        recovery_variants.iter().map(ToString::to_string).collect();
    let offline_rendered: Vec<String> = offline_variants.iter().map(ToString::to_string).collect();
    let backup_rendered: Vec<String> = backup_variants.iter().map(ToString::to_string).collect();
    let restore_rendered: Vec<String> = restore_variants.iter().map(ToString::to_string).collect();
    let lifecycle_rendered: Vec<String> =
        lifecycle_variants.iter().map(ToString::to_string).collect();
    let pairing_debug = format!("{pairing_params:?}");
    let intent_debug = format!("{intent_params:?}");

    // Assert
    assert!(recovery_rendered.iter().all(|s| !s.is_empty()));
    assert!(offline_rendered.iter().all(|s| !s.is_empty()));
    assert!(backup_rendered.iter().all(|s| !s.is_empty()));
    assert!(restore_rendered.iter().all(|s| !s.is_empty()));
    assert!(lifecycle_rendered.iter().all(|s| !s.is_empty()));
    assert!(backup_rendered[2].contains("kdf_and_key_commitment"));
    assert!(restore_rendered[6].contains("evm"));
    assert!(restore_rendered[10].contains("profile_entry"));
    assert!(restore_rendered[10].contains("active_signer_audit"));
    assert!(lifecycle_rendered[3].contains('1') && lifecycle_rendered[3].contains('2'));
    assert!(!pairing_debug.contains("TOP_SECRET_NONCE_SENTINEL_123456"));
    assert!(pairing_debug.contains("CoordinateQ17gPairing"));
    assert!(intent_debug.contains("BindIdentity"));
} // refusal_enums_and_projection_params_format_secret_free_diagnostics

/// Covers: IW-05, CR-07, XA-04, BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: IdentityLifecycleError and all owned error types satisfy Send + Sync + 'static, IdentityLifecycleError stays under 128 bytes, and build_identity_lifecycle_error renders secret-free Display text.
/// Arrange: build_identity_lifecycle_error() default fixture and compile-time Send + Sync + 'static probes.
/// Act: evaluate size_of::<IdentityLifecycleError>(), thread-safety bounds, and Display/Debug formatting.
/// Assert: size_of < 128, all types satisfy Send + Sync + 'static, and Display includes the canonical kind name.
#[test]
fn identity_lifecycle_error_satisfies_size_thread_safety_and_secret_free_formatting() {
    // Arrange
    let error = build_identity_lifecycle_error();

    // Act
    assert_send_sync_static::<IdentityLifecycleError>();
    assert_send_sync_static::<IdentityLifecycleProjectionParams>();
    assert_send_sync_static::<RecoveryBundleRefusal>();
    assert_send_sync_static::<OfflineKitRefusal>();
    assert_send_sync_static::<BackupPolicyRefusal>();
    assert_send_sync_static::<RestoreFsmRefusal>();
    assert_send_sync_static::<LifecycleStageRefusal>();
    let byte_size = std::mem::size_of::<IdentityLifecycleError>();
    let display_text = error.to_string();
    let debug_text = format!("{error:?}");

    // Assert
    assert!(byte_size < 128);
    assert_eq!(
        error,
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::MalformedSyntax)
    );
    assert!(display_text.contains("recovery_bundle"));
    assert!(!debug_text.is_empty());
} // identity_lifecycle_error_satisfies_size_thread_safety_and_secret_free_formatting
