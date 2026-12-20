//! Multi-sample seeded `proptest` form builders for custody blob headers, upgrade forms, input forms, and stage plan parameters in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, InputFingerprint, InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use proptest::collection::btree_set;
use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    AdmittedHandshakeSchemePair, CustodyBlobHeader, CustodyBlobHeaderInfallibleParams,
    CustodyBlobHeaderStrategy, CustodyBlobVersion, CustodyBlobVersionProgression,
    CustodyDerivationBranch, CustodyIdentifier, CustodyInputFormDescriptor,
    CustodyInputFormStrategy, CustodyKdfProfile, CustodyRecordKind, CustodyRecoveryMode,
    CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyStagePlanParamsStrategy,
    CustodyUserPresenceMode, DeviceRole, IssuanceCustodyOrigin, LaunchStageHandshakeScheme,
    MIN_CUSTODY_KEY_GENERATION, PqOrHybridHandshakeScheme, ReaderCustodyRecordKind,
    ReaderDerivationBranch, RecipientEnvelopeAlgebra, RoleAndFinalityScopedOperationPlan,
    RoleScopedRecordAndBranch, RootOnlyCompensableOperation, SharedCompensableOperation,
    SharedResumableOperation, UpgradeVerificationFormDescriptor,
    UpgradeVerificationFormInfallibleParams, UpgradeVerificationFormStrategy,
    VerifiedUpgradeRoleBindings, WrappingKeyProtectionKind,
};

fn arb_non_zero_u64() -> BoxedStrategy<NonZeroU64> {
    prop_oneof![
        proptest::strategy::Just(MIN_CUSTODY_KEY_GENERATION),
        proptest::strategy::Just(u64::MAX),
        MIN_CUSTODY_KEY_GENERATION..=u64::MAX,
    ]
    .prop_map(|v| NonZeroU64::new(v).expect("range starts at MIN_CUSTODY_KEY_GENERATION"))
    .boxed()
}

fn arb_non_zero_fingerprint() -> BoxedStrategy<InputFingerprint> {
    (
        any::<[u8; BYTES64_IDENTIFIER_BYTES]>(),
        1_u8..=u8::MAX,
        0_usize..BYTES64_IDENTIFIER_BYTES,
    )
        .prop_map(|(mut bytes, nonzero_byte, idx)| {
            if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                bytes[idx] = nonzero_byte;
            }
            InputFingerprint::try_new(InputFingerprintConstructorParams {
                digest: KeyedDigest { bytes },
            })
            .expect("non-zero 64-byte digest constructs valid InputFingerprint")
        })
        .boxed()
}

fn arb_admitted_handshake_scheme_pair() -> BoxedStrategy<AdmittedHandshakeSchemePair> {
    prop_oneof![
        select(&PqOrHybridHandshakeScheme::ALL)
            .prop_map(AdmittedHandshakeSchemePair::PostQuantumOrHybrid),
        select(&LaunchStageHandshakeScheme::ALL).prop_map(AdmittedHandshakeSchemePair::LaunchStage),
        select(&SignatureSchemeId::ALL).prop_map(AdmittedHandshakeSchemePair::AnySigner),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`CustodyBlobHeader`] values for `device_role`.
pub fn arb_custody_blob_header_for_role(device_role: DeviceRole) -> CustodyBlobHeaderStrategy {
    let role_scoped = match device_role {
        DeviceRole::Root => (
            select(&CustodyRecordKind::ALL),
            select(&CustodyDerivationBranch::ALL),
        )
            .prop_map(
                |(record_kind, derivation_branch)| RoleScopedRecordAndBranch::Root {
                    record_kind,
                    derivation_branch,
                },
            )
            .boxed(),
        DeviceRole::Reader => (
            select(&ReaderCustodyRecordKind::ALL),
            select(&ReaderDerivationBranch::ALL),
        )
            .prop_map(
                |(record_kind, derivation_branch)| RoleScopedRecordAndBranch::Reader {
                    record_kind,
                    derivation_branch,
                },
            )
            .boxed(),
    };
    (
        select(&CustodyBlobVersion::ALL),
        select(&CustodyIdentifier::ALL),
        role_scoped,
        select(&WrappingKeyProtectionKind::ALL),
        select(&CustodyKdfProfile::ALL),
        select(&PrincipalIdFormDescriptor::ALL),
        arb_non_zero_u64(),
        arb_non_zero_u64(),
        arb_non_zero_fingerprint(),
        arb_non_zero_fingerprint(),
    )
        .prop_map(
            |(
                blob_version,
                adapter_identifier,
                role_scoped,
                wrapping_key_protection,
                kdf_profile,
                principal_id_form,
                wrapping_key_generation,
                derivation_generation,
                wrapping_key_reference_digest,
                derivation_salt_digest,
            )| {
                CustodyBlobHeader::new(CustodyBlobHeaderInfallibleParams {
                    blob_version,
                    adapter_identifier,
                    role_scoped,
                    wrapping_key_protection,
                    kdf_profile,
                    principal_id_form,
                    wrapping_key_generation,
                    derivation_generation,
                    wrapping_key_reference_digest,
                    derivation_salt_digest,
                })
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`CustodyBlobHeader`] values across both `DeviceRole` variants.
pub fn arb_custody_blob_header() -> CustodyBlobHeaderStrategy {
    prop_oneof![
        arb_custody_blob_header_for_role(DeviceRole::Root),
        arb_custody_blob_header_for_role(DeviceRole::Reader),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`UpgradeVerificationFormDescriptor`] instances.
pub fn arb_upgrade_verification_form_descriptor() -> UpgradeVerificationFormStrategy {
    let role_bindings = prop_oneof![
        (
            arb_admitted_handshake_scheme_pair(),
            select(&PqKeyCommitmentFormDescriptor::ALL),
        )
            .prop_map(|(handshake_scheme, pq_anchor_commitment_form)| {
                VerifiedUpgradeRoleBindings::Root {
                    handshake_scheme,
                    pq_anchor_commitment_form,
                }
            }),
        select(&HandshakeKeyCommitmentFormDescriptor::ALL).prop_map(|handshake_commitment_form| {
            VerifiedUpgradeRoleBindings::Reader {
                handshake_commitment_form,
            }
        }),
    ];
    (
        select(&CustodyBlobVersionProgression::ALL),
        role_bindings,
        select(&WrappingKeyProtectionKind::ALL),
        select(&CustodyKdfProfile::ALL),
        select(&PrincipalIdFormDescriptor::ALL),
        select(&RecipientEnvelopeAlgebra::ALL),
        btree_set(select(&RecipientEnvelopeAlgebra::ALL), 0..=5),
        btree_set(select(&CredentialForm::ALL), 0..=7),
    )
        .prop_map(
            |(
                version_progression,
                role_bindings,
                wrapping_key_protection,
                kdf_profile,
                principal_id_form,
                primary_envelope_algebra,
                additional_envelope_algebras,
                held_envelope_suites,
            )| {
                UpgradeVerificationFormDescriptor::new(UpgradeVerificationFormInfallibleParams {
                    version_progression,
                    role_bindings,
                    wrapping_key_protection,
                    kdf_profile,
                    principal_id_form,
                    primary_envelope_algebra,
                    additional_envelope_algebras,
                    held_envelope_suites,
                })
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`CustodyInputFormDescriptor`] instances across all nine operations.
pub fn arb_custody_input_form_descriptor() -> CustodyInputFormStrategy {
    let provision_root = (
        select(&CustodyBlobVersion::ALL),
        select(&PrincipalIdFormDescriptor::ALL),
        arb_admitted_handshake_scheme_pair(),
        select(&PqKeyCommitmentFormDescriptor::ALL),
    )
        .prop_map(|(blob_version, principal_id_form, pair, pq_anchor_form)| {
            CustodyInputFormDescriptor::ProvisionRootAuthority {
                blob_version,
                principal_id_form,
                handshake_commitment_form: pair.commitment_form(),
                signing_scheme: pair.signing_scheme(),
                pq_anchor_form,
            }
        });
    let provision_device = (
        select(&DeviceRole::ALL),
        select(&CustodyBlobVersion::ALL),
        select(&PrincipalIdFormDescriptor::ALL),
        select(&HandshakeKeyCommitmentFormDescriptor::ALL),
        select(&RecipientEnvelopeAlgebra::ALL),
    )
        .prop_map(
            |(
                device_role,
                blob_version,
                principal_id_form,
                handshake_commitment_form,
                recipient_envelope_algebra,
            )| {
                CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                    device_role,
                    blob_version,
                    principal_id_form,
                    handshake_commitment_form,
                    recipient_envelope_algebra,
                }
            },
        );
    let store_issuance = (
        select(&CustodyBlobVersion::ALL),
        select(&IssuanceCustodyOrigin::ALL),
        select(&IssuanceSecretFormDescriptor::ALL),
    )
        .prop_map(|(blob_version, issuance_origin, issuance_secret_form)| {
            CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
                blob_version,
                issuance_origin,
                issuance_secret_form,
            }
        });
    let persist_envelope = (
        select(&DeviceRole::ALL),
        select(&CustodyBlobVersion::ALL),
        select(&EntitlementIdFormDescriptor::ALL),
        select(&IntervalIndexFormDescriptor::ALL),
        select(&CredentialForm::ALL),
    )
        .prop_map(
            |(
                device_role,
                blob_version,
                entitlement_id_form,
                interval_index_form,
                credential_form,
            )| {
                CustodyInputFormDescriptor::PersistEntitlementEnvelope {
                    device_role,
                    blob_version,
                    entitlement_id_form,
                    interval_index_form,
                    envelope_form: EnvelopeProductFormDescriptor::from_credential_form(
                        credential_form,
                    ),
                }
            },
        );
    let verify_upgrade = arb_upgrade_verification_form_descriptor()
        .prop_map(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade);
    let finalize_upgrade = (
        select(&DeviceRole::ALL),
        select(&CustodyBlobVersionProgression::ALL),
        select(&PrincipalIdFormDescriptor::ALL),
    )
        .prop_map(|(device_role, progression, principal_id_form)| {
            CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
                device_role,
                source_blob_version: progression.source_blob_version(),
                target_blob_version: progression.target_blob_version(),
                principal_id_form,
            }
        });
    let recover_root = prop_oneof![
        (
            select(&CustodyBlobVersion::ALL),
            select(&PrincipalIdFormDescriptor::ALL),
            arb_admitted_handshake_scheme_pair(),
            select(&PqKeyCommitmentFormDescriptor::ALL),
        )
            .prop_map(|(blob_version, principal_id_form, pair, pq_anchor_form)| {
                CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
                    blob_version,
                    principal_id_form,
                    recovery_mode: CustodyRecoveryMode::PreserveBindings,
                    handshake_commitment_form: pair.commitment_form(),
                    signing_scheme: pair.signing_scheme(),
                    pq_anchor_form,
                }
            }),
        (
            select(&CustodyBlobVersion::ALL),
            select(&PrincipalIdFormDescriptor::ALL),
            select(&HandshakeKeyCommitmentFormDescriptor::ALL),
        )
            .prop_map(
                |(blob_version, principal_id_form, handshake_commitment_form)| {
                    CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
                        blob_version,
                        principal_id_form,
                        recovery_mode: CustodyRecoveryMode::ExplicitRotation,
                        handshake_commitment_form,
                        signing_scheme: SignatureSchemeId::MlDsa87,
                        pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    }
                },
            ),
    ];
    let purge = (
        select(&DeviceRole::ALL),
        select(&CustodyBlobVersion::ALL),
        select(&PrincipalIdFormDescriptor::ALL),
    )
        .prop_map(|(device_role, blob_version, principal_id_form)| {
            CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
                device_role,
                blob_version,
                principal_id_form,
            }
        });
    let read = prop_oneof![
        (
            select(&CustodyBlobVersion::ALL),
            select(&CustodyRecordKind::ALL),
            select(&PrincipalIdFormDescriptor::ALL),
        )
            .prop_map(|(blob_version, record_kind, principal_id_form)| {
                CustodyInputFormDescriptor::ReadCustodiedMaterial {
                    device_role: DeviceRole::Root,
                    blob_version,
                    record_kind,
                    principal_id_form,
                }
            }),
        (
            select(&CustodyBlobVersion::ALL),
            select(&ReaderCustodyRecordKind::ALL),
            select(&PrincipalIdFormDescriptor::ALL),
        )
            .prop_map(|(blob_version, reader_record, principal_id_form)| {
                CustodyInputFormDescriptor::ReadCustodiedMaterial {
                    device_role: DeviceRole::Reader,
                    blob_version,
                    record_kind: reader_record.into_record_kind(),
                    principal_id_form,
                }
            }),
    ];
    prop_oneof![
        provision_root,
        provision_device,
        store_issuance,
        persist_envelope,
        verify_upgrade,
        finalize_upgrade,
        recover_root,
        purge,
        read,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`CustodyStagePlanParams`] values.
pub fn arb_custody_stage_plan_params() -> CustodyStagePlanParamsStrategy {
    let operation_plan = prop_oneof![
        select(&DeviceRole::ALL)
            .prop_map(|device_role| RoleAndFinalityScopedOperationPlan::ReadOnly { device_role }),
        (
            select(&RootOnlyCompensableOperation::ALL),
            select(&ExecutionIdempotencyScopeKind::ALL),
        )
            .prop_map(|(operation, execution_scope)| {
                RoleAndFinalityScopedOperationPlan::RootCompensable {
                    operation,
                    execution_scope,
                }
            }),
        (
            select(&DeviceRole::ALL),
            select(&SharedCompensableOperation::ALL),
            select(&ExecutionIdempotencyScopeKind::ALL),
        )
            .prop_map(|(device_role, operation, execution_scope)| {
                RoleAndFinalityScopedOperationPlan::SharedCompensable {
                    device_role,
                    operation,
                    execution_scope,
                }
            }),
        (
            select(&DeviceRole::ALL),
            select(&SharedResumableOperation::ALL),
            select(&ExecutionIdempotencyScopeKind::ALL),
        )
            .prop_map(|(device_role, operation, execution_scope)| {
                RoleAndFinalityScopedOperationPlan::SharedResumable {
                    device_role,
                    operation,
                    execution_scope,
                }
            }),
    ];
    (
        operation_plan,
        select(&CustodyBlobVersion::ALL),
        select(&WrappingKeyProtectionKind::ALL),
        select(&CustodyKdfProfile::ALL),
        select(&CustodyUserPresenceMode::ALL),
        any::<bool>(),
    )
        .prop_map(
            |(
                operation_plan,
                expected_blob_version,
                wrapping_key_protection,
                kdf_profile,
                user_presence_mode,
                admits_crash_repetition,
            )| {
                CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
                    operation_plan,
                    expected_blob_version,
                    wrapping_key_protection,
                    kdf_profile,
                    user_presence_mode,
                    admits_crash_repetition,
                })
            },
        )
        .boxed()
}
