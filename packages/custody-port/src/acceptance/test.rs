//! Core unit tests covering canonical record ordering, secret-free refusal formatting, error-source delegation, and `test-support` builders and function mock for [`super`].

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUseFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyDeclarationError, CustodyIdentifier,
    CustodyInputFormDescriptor, CustodyInputSlot, CustodyKdfProfile,
    CustodyMemberDeclarationOverrides, CustodyOperationKind, CustodyOutputFormDescriptor,
    CustodyRecoveryMode, CustodyStagePlanParamsOverrides, CustodyUserPresenceMode, DeviceRole,
    RecipientEnvelopeAlgebra, WrappingKeyProtectionKind, build_custody_member_declaration,
    build_custody_stage_plan_params,
};

use super::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceFn, CustodyAcceptanceParams,
    CustodyAcceptanceParamsOverrides, CustodyAcceptancePayload, CustodyAcceptancePayloadOverrides,
    CustodyCompositionRefusal, accept_custody, build_custody_acceptance_deps,
    build_custody_acceptance_params, build_custody_acceptance_payload, mock_accept_custody,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

const LOCAL_REFUSAL_SAMPLES: [(CustodyCompositionRefusal, &str); 25] = [
    (
        CustodyCompositionRefusal::UnsupportedOperation {
            identifier: CustodyIdentifier::Keyring,
            operation: CustodyOperationKind::ProvisionRootAuthority,
        },
        "provision_root_authority",
    ),
    (
        CustodyCompositionRefusal::OperationKindMismatch {
            planned_operation: CustodyOperationKind::ProvisionRootAuthority,
            input_operation: CustodyOperationKind::ReadCustodiedMaterial,
        },
        "read_custodied_material",
    ),
    (
        CustodyCompositionRefusal::UnsupportedDeviceRole {
            identifier: CustodyIdentifier::Keyring,
            device_role: DeviceRole::Reader,
        },
        "reader",
    ),
    (
        CustodyCompositionRefusal::DeviceRoleMismatch {
            planned_role: DeviceRole::Root,
            input_role: DeviceRole::Reader,
        },
        "reader",
    ),
    (
        CustodyCompositionRefusal::UnsupportedWrappingProtection {
            identifier: CustodyIdentifier::Keyring,
            wrapping_key_protection: WrappingKeyProtectionKind::HardwareSecurityModule,
        },
        "hardware_security_module",
    ),
    (
        CustodyCompositionRefusal::WrappingProtectionMismatch {
            planned_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            input_protection: WrappingKeyProtectionKind::HardwareSecurityModule,
        },
        "hardware_security_module",
    ),
    (
        CustodyCompositionRefusal::UnsupportedKdfProfile {
            identifier: CustodyIdentifier::Keyring,
            kdf_profile: CustodyKdfProfile::Blake3Keyed,
        },
        "blake3_keyed",
    ),
    (
        CustodyCompositionRefusal::KdfProfileMismatch {
            planned_kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            input_kdf_profile: CustodyKdfProfile::Blake3Keyed,
        },
        "blake3_keyed",
    ),
    (
        CustodyCompositionRefusal::UnsupportedUserPresenceMode {
            identifier: CustodyIdentifier::Keyring,
            user_presence_mode: CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
        },
        "keystore_and_daemon_prompt",
    ),
    (
        CustodyCompositionRefusal::ReadOnlyForbidsCrashRepetitionAdmission {
            operation: CustodyOperationKind::ReadCustodiedMaterial,
        },
        "read_custodied_material",
    ),
    (
        CustodyCompositionRefusal::UnadmittedCrashRepetition {
            identifier: CustodyIdentifier::Keyring,
            operation: CustodyOperationKind::ProvisionRootAuthority,
            behavior: CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
        },
        "may_repeat_requires_plan_admission",
    ),
    (
        CustodyCompositionRefusal::IdempotencyScopeMismatch {
            expected_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
            actual_scope: IdempotencyScopeKind::SagaRun,
        },
        "saga_run",
    ),
    (
        CustodyCompositionRefusal::IdempotencyScopeMismatch {
            expected_scope: None,
            actual_scope: IdempotencyScopeKind::StageExecution,
        },
        "stage_execution",
    ),
    (
        CustodyCompositionRefusal::UnexpectedSlotDescriptor {
            operation: CustodyOperationKind::ReadCustodiedMaterial,
            slot: CustodyInputSlot::HolderSeedMaterial,
        },
        "holder_seed_material",
    ),
    (
        CustodyCompositionRefusal::SecretByteLengthOutOfBounds {
            secret_form: SecretFormDescriptor::HolderSeed {
                declared_byte_length: 0,
            },
            min_bytes: MIN_SECRET_BYTE_LENGTH,
            max_bytes: MAX_SECRET_BYTE_LENGTH,
        },
        "holder_seed:custody_protected:0B",
    ),
    (
        CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: 0,
                },
            },
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
        },
        "asset_scope:issuance_secret:custody_protected:0B",
    ),
    (
        CustodyCompositionRefusal::UnsupportedPrincipalIdForm {
            identifier: CustodyIdentifier::Keyring,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        "protocol_bytes64",
    ),
    (
        CustodyCompositionRefusal::UnsupportedSigningScheme {
            identifier: CustodyIdentifier::Keyring,
            signing_scheme: SignatureSchemeId::Ed25519,
        },
        "ed25519",
    ),
    (
        CustodyCompositionRefusal::UnsupportedHandshakeCommitmentForm {
            identifier: CustodyIdentifier::Keyring,
            handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        },
        "handshake_key_commitment_any_scheme_signer",
    ),
    (
        CustodyCompositionRefusal::UnsupportedPqAnchorForm {
            identifier: CustodyIdentifier::Keyring,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        "pq_key_commitment_rotation_guarded_ml_dsa_87",
    ),
    (
        CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra {
            identifier: CustodyIdentifier::Keyring,
            recipient_algebra: RecipientEnvelopeAlgebra::ElGamalBn254,
        },
        "elgamal_bn254",
    ),
    (
        CustodyCompositionRefusal::UnsupportedRecoveryMode {
            identifier: CustodyIdentifier::Keyring,
            recovery_mode: CustodyRecoveryMode::ExplicitRotation,
        },
        "explicit_rotation",
    ),
    (
        CustodyCompositionRefusal::PublisherSeedUnsupported {
            identifier: CustodyIdentifier::Keyring,
        },
        "keyring",
    ),
    (
        CustodyCompositionRefusal::UnsupportedIssuanceSecretForm {
            identifier: CustodyIdentifier::Keyring,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat3Asset,
        },
        "issuance_secret_c12_mp_cat3_asset",
    ),
    (
        CustodyCompositionRefusal::UnsupportedUpgradeVerificationSuite {
            identifier: CustodyIdentifier::Keyring,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
        },
        "alternative_d_dual_entitlement",
    ),
];

/// Covers: IC-05, BRANCH-ACCEPTANCE-RECORDS-ORDER
/// Contract: CustodyAcceptanceDeps, CustodyAcceptanceParams, and CustodyAcceptancePayload order deterministically across single-field differences in declared field order and iterate canonically inside BTreeSet.
/// Arrange: paired CustodyAcceptanceDeps values, single-field CustodyAcceptanceParams pairs differing in declaration and plan_params, and single-field CustodyAcceptancePayload pairs differing in input_form, observed_key_scope, secret_slot_forms, single_use_issuance_form, and envelope_secret_key_forms.
/// Act: compare each pair via Ord::cmp and insert reversed sequences into BTreeSet collections.
/// Assert: CustodyAcceptanceDeps compares Equal and deduplicates in BTreeSet, every single-field lesser record compares Less than its higher counterpart, and BTreeSet iteration yields strictly ascending declared-field order.
#[test]
fn acceptance_records_order_deterministically_in_btreeset() {
    // Arrange
    let deps_a = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let deps_b = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);

    let params_base = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let params_high_decl = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(build_custody_member_declaration(
            CustodyMemberDeclarationOverrides {
                crash_repetition_behavior: Some(
                    CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params_high_plan = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                kdf_profile: Some(CustodyKdfProfile::Blake3Keyed),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    let payload_base =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides::default());
    let payload_high_input = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        ..Default::default()
    });
    let payload_high_scope = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        observed_key_scope: Some(Some(IdempotencyScopeKind::StageExecution)),
        ..Default::default()
    });
    let payload_high_secret = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        secret_slot_forms: Some(BTreeSet::from([SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }])),
        ..Default::default()
    });
    let payload_high_single_use =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            single_use_issuance_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: 1_024,
                },
            })),
            ..Default::default()
        });
    let payload_high_envelope =
        build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
            envelope_secret_key_forms: Some(BTreeSet::from([
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            ])),
            ..Default::default()
        });

    // Act
    let deps_cmp = deps_a.cmp(&deps_b);
    let deps_set = BTreeSet::from([deps_b, deps_a]);
    let decl_cmp = params_base.cmp(&params_high_decl);
    let plan_cmp = params_base.cmp(&params_high_plan);
    let input_cmp = payload_base.cmp(&payload_high_input);
    let scope_cmp = payload_base.cmp(&payload_high_scope);
    let secret_cmp = payload_base.cmp(&payload_high_secret);
    let single_use_cmp = payload_base.cmp(&payload_high_single_use);
    let envelope_cmp = payload_base.cmp(&payload_high_envelope);
    let ordered_params: Vec<CustodyAcceptanceParams> = BTreeSet::from([
        params_high_decl.clone(),
        params_high_plan.clone(),
        params_base.clone(),
    ])
    .into_iter()
    .collect();
    let ordered_payloads: Vec<CustodyAcceptancePayload> = BTreeSet::from([
        payload_high_input.clone(),
        payload_high_scope.clone(),
        payload_high_secret.clone(),
        payload_high_single_use.clone(),
        payload_high_envelope.clone(),
        payload_base.clone(),
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(deps_cmp, Ordering::Equal);
    assert_eq!(deps_set.len(), 1);
    assert_eq!(decl_cmp, Ordering::Less);
    assert_eq!(plan_cmp, Ordering::Less);
    assert_eq!(input_cmp, Ordering::Less);
    assert_eq!(scope_cmp, Ordering::Less);
    assert_eq!(secret_cmp, Ordering::Less);
    assert_eq!(single_use_cmp, Ordering::Less);
    assert_eq!(envelope_cmp, Ordering::Less);
    assert_eq!(
        ordered_params,
        vec![params_base, params_high_plan, params_high_decl]
    );
    assert_eq!(
        ordered_payloads,
        vec![
            payload_base,
            payload_high_envelope,
            payload_high_single_use,
            payload_high_secret,
            payload_high_scope,
            payload_high_input,
        ]
    );
} // acceptance_records_order_deterministically_in_btreeset

/// Covers: CR-07, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: CustodyCompositionRefusal formats every closed variant through Display using non-secret spellings, form summaries, bounds, or CustodyDeclarationError Display text while implementing Send + Sync + 'static.
/// Arrange: one Declaration refusal carrying CustodyDeclarationError::WrappingKeyManagedByCredentialStore and all 24 local refusal variants (including both Some and None expected_scope on IdempotencyScopeMismatch).
/// Act: format every variant via Display::to_string and assert compile-time Send + Sync + 'static bounds.
/// Assert: every formatted message is non-empty, contains its expected non-secret identifier or bound token, and contains no raw secret marker.
#[test]
fn refusal_display_formats_all_variants_without_secrets() {
    // Arrange
    assert_send_sync_static::<CustodyCompositionRefusal>();
    let decl_refusal = CustodyCompositionRefusal::Declaration(
        CustodyDeclarationError::WrappingKeyManagedByCredentialStore,
    );

    // Act
    let decl_text = decl_refusal.to_string();
    let rendered: Vec<(String, &str)> = LOCAL_REFUSAL_SAMPLES
        .iter()
        .map(|(refusal, expected)| (refusal.to_string(), *expected))
        .collect();

    // Assert
    assert!(decl_text.contains("wrapping_key"));
    assert!(!decl_text.is_empty());
    assert!(!decl_text.contains("RAW_SECRET"));
    for (text, expected_token) in rendered {
        assert!(!text.is_empty());
        assert!(
            text.contains(expected_token),
            "expected '{expected_token}' in rendered refusal '{text}'"
        );
        assert!(!text.contains("RAW_SECRET"));
    }
} // refusal_display_formats_all_variants_without_secrets

/// Covers: IC-05, CR-07, BRANCH-REFUSAL-SOURCE-DELEGATION
/// Contract: CustodyCompositionRefusal::source returns Some(&CustodyDeclarationError) on Declaration and None on every local composition-refusal variant.
/// Arrange: one Declaration refusal wrapping CustodyDeclarationError::NonSecretSingleUseIssuanceRefused and all 24 local refusal variants.
/// Act: invoke std::error::Error::source on Declaration and downcast it, then invoke Error::source on every local variant.
/// Assert: Declaration yields Some downcastable to &CustodyDeclarationError::NonSecretSingleUseIssuanceRefused and every local variant yields None.
#[test]
fn refusal_source_delegates_declaration_and_returns_none_for_local_variants() {
    // Arrange
    let inner = CustodyDeclarationError::NonSecretSingleUseIssuanceRefused;
    let decl_refusal = CustodyCompositionRefusal::Declaration(inner.clone());

    // Act
    let decl_source = decl_refusal.source();
    let downcast_inner = decl_source.and_then(|err| err.downcast_ref::<CustodyDeclarationError>());
    let local_sources: Vec<bool> = LOCAL_REFUSAL_SAMPLES
        .iter()
        .map(|(refusal, _)| refusal.source().is_some())
        .collect();

    // Assert
    assert_eq!(downcast_inner, Some(&inner));
    assert!(local_sources.into_iter().all(|has_source| !has_source));
} // refusal_source_delegates_declaration_and_returns_none_for_local_variants

/// Covers: IC-05, IW-02, BRANCH-ACCEPT-PROVISION-ROOT-AUTHORITY
/// Contract: test-support builders produce valid default inputs accepted by accept_custody, and mock_accept_custody conforms to CustodyAcceptanceFn with identical default ProvisionRootAuthority output.
/// Arrange: default CustodyAcceptanceDeps, CustodyAcceptanceParams, and CustodyAcceptancePayload built via test-support builders plus function pointers for accept_custody and mock_accept_custody.
/// Act: invoke both function pointers with identical default inputs.
/// Assert: both return Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority) with matching V1, EvmBytes20, PostQuantumOrHybridHandshake, and InitialMlDsa87Anchor fields.
#[test]
fn builders_and_function_mock_conform_to_custody_acceptance_fn() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides::default());
    let real_fn: CustodyAcceptanceFn = accept_custody;
    let mock_fn: CustodyAcceptanceFn = mock_accept_custody;

    // Act
    let real_result = real_fn(&deps, params.clone(), payload.clone());
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    let expected = Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority {
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    });
    assert_eq!(real_result, expected);
    assert_eq!(mock_result, expected);
} // builders_and_function_mock_conform_to_custody_acceptance_fn
