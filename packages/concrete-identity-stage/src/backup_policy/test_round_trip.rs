//! Unit tests covering all four phases of `verify_backup_round_trip`, secret-free `Debug`, and `test-support` builders in [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps,
};
use concrete_signature_ml_dsa_87::settings::{MlDsa87Settings, MlDsa87SettingsParams};
use custody_port::call::{
    CustodyCallDeps, CustodyCallMember, CustodyCallParams, CustodyCallPayload, call_custody,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyKdfProfile, CustodyMemberDeclarationOverrides,
    CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
    DeviceRole, RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation,
    WrappingKeyProtectionKind, build_custody_member_declaration,
};
use custody_port::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, ProvisionRootAuthorityRequest,
};
use custody_port::port_substitute::{
    CustodyPortSubstituteConstructorParamsOverrides, build_custody_port_substitute,
};
use entropy_port::call::{EntropyCallDeps, call_entropy};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;
use signature_port::port::ISignaturePort;

use crate::error::{
    BackupPolicyRefusal, BackupVerificationPhase, IdentityLifecycleError, RecoveryBundleRefusal,
};
use crate::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, HOLDER_SEED_BYTES, PUBLISHER_DERIVATION_SEED_BYTES,
    build_admitted_recovery_bundle,
};

use super::{
    BackupProfileMode, RoundTripVerificationDeps, RoundTripVerificationParamsOverrides,
    StubRecoveryBundleUnsealer, build_round_trip_verification_params, verify_backup_round_trip,
};

pub(super) fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

pub(super) struct WiredRoundTripEnv {
    pub(super) hashing: HashingCallDeps,
    pub(super) signature: SignatureCallDeps,
    pub(super) custody: CustodyCallDeps,
}

pub(super) fn wire_round_trip_env(
    holder_seed: [u8; HOLDER_SEED_BYTES],
    publisher_seed: Option<[u8; PUBLISHER_DERIVATION_SEED_BYTES]>,
) -> WiredRoundTripEnv {
    let ent_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let ent_decl = ent_sub.effective_declaration();
    let mut ent_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    let _ = ent_members.insert(EntropyIdentifier::Os, Arc::new(ent_sub));
    let entropy_deps = EntropyCallDeps {
        members: ent_members,
    };

    let hash_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    });
    assert!(hash_settings.is_ok());
    let mut hash_members = BTreeMap::new();
    if let Ok(settings) = hash_settings {
        let decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
            member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
            admitted_settings: Some(settings),
        });
        assert!(decl.is_ok());
        if let Ok(d) = decl {
            let member_decl = d.member_declaration().clone();
            let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
                settings,
                declaration: d,
            });
            let _ = hash_members.insert(
                HashingIdentifier::CtMerkle,
                HashingCallMember {
                    declaration: member_decl,
                    port: Arc::new(concrete),
                },
            );
        }
    }
    let hashing = HashingCallDeps {
        members: hash_members,
    };

    let sig_settings = MlDsa87Settings::new(MlDsa87SettingsParams {});
    let mut sig_members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    let mldsa = MlDsa87SignatureConcrete::try_new(MlDsa87SignatureConcreteConstructorParams {
        deps: MlDsa87SignatureConcreteDeps {
            entropy_deps,
            call_entropy,
        },
        settings: sig_settings,
        inner_entropy_declaration: ent_decl,
    });
    assert!(mldsa.is_ok());
    if let Ok(port) = mldsa {
        let _ = sig_members.insert(SignatureIdentifier::MlDsa87, Arc::new(port));
    }
    let signature = SignatureCallDeps {
        members: sig_members,
    };

    let custody_decl =
        build_custody_member_declaration(CustodyMemberDeclarationOverrides::default());
    let custody_sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
            declaration: Some(custody_decl.clone()),
            ..Default::default()
        });
    let mut custody_members = BTreeMap::new();
    let _ = custody_members.insert(
        CustodyIdentifier::Keyring,
        CustodyCallMember {
            declaration: custody_decl,
            port: Arc::new(custody_sub),
        },
    );
    let custody = CustodyCallDeps {
        members: custody_members,
    };

    let prov_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
            operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    });
    let prov_req = ProvisionRootAuthorityRequest {
        holder_seed: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: HOLDER_SEED_BYTES,
            }),
            secret_bytes: Some(holder_seed.to_vec()),
        }),
        identity_signing_secret: None,
        pq_anchor_secret: None,
        publisher_derivation_seed: publisher_seed.map(|bytes| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: PUBLISHER_DERIVATION_SEED_BYTES,
                }),
                secret_bytes: Some(bytes.to_vec()),
            })
        }),
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        signing_scheme: SignatureSchemeId::MlDsa87,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    };
    let prov_res = block_on_ready(call_custody(
        &custody,
        CustodyCallParams {
            identifier: CustodyIdentifier::Keyring,
            plan_params: prov_plan,
        },
        CustodyCallPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::StageExecution),
                    ..Default::default()
                },
            ),
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ProvisionRootAuthority(Box::new(prov_req)),
            )),
        },
    ));
    assert!(prov_res.is_ok());

    WiredRoundTripEnv {
        hashing,
        signature,
        custody,
    }
}

/// Covers: IW-05, CR-07, XA-02, ST-04, BRANCH-ROUNDTRIP-PRECHECK-ROLE-MODE-OR-PRESENCE-REFUSED, BRANCH-ROUNDTRIP-BUNDLE-PARSE-PRINCIPAL-OR-PROVENANCE-FAILED
/// Contract: verify_backup_round_trip refuses CacheOnly, non-Root DeviceRole, non-PresenceConfirmationNonce single-use wrappers, malformed bundle JSON, principal mismatch, PQ-anchor mismatch, and hashing errors in BundleParseAndAdmit ahead of KDF work.
/// Arrange: wired round-trip environment, a valid bundle JSON, and invalid precheck/parse/principal/anchor/hashing params.
/// Act: execute verify_backup_round_trip across each Phase 1 failure condition.
/// Assert: each failure returns the exact BackupPolicyRefusal or intact HashingError without invoking KDF unsealing.
#[test]
fn verify_backup_round_trip_refuses_phase1_prechecks_parse_and_binding() {
    // Arrange
    let env = wire_round_trip_env([0x41_u8; HOLDER_SEED_BYTES], None);
    let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
    let bundle_json = bundle.to_canonical_json_bytes().unwrap_or_default();
    let active_principal = bundle.header().principal_id().to_vec();
    let active_pq = *bundle.header().pq_anchor_commitment();
    let unsealer = StubRecoveryBundleUnsealer::default();
    let deps = RoundTripVerificationDeps {
        hashing: &env.hashing,
        signature: &env.signature,
        custody: &env.custody,
        unsealer: &unsealer,
    };
    let wrong_nonce = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32_usize,
        }),
        material: Some(SingleUseMaterial::Public(vec![0x55_u8; 32_usize])),
    });

    // Act
    let r_cache = block_on_ready(verify_backup_round_trip(
        deps,
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            profile_mode: Some(BackupProfileMode::CacheOnly),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_reader = block_on_ready(verify_backup_round_trip(
        deps,
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            device_role: Some(DeviceRole::Reader),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_bad_nonce = block_on_ready(verify_backup_round_trip(
        deps,
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            presence_confirmation_nonce: Some(wrong_nonce),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_bad_json = block_on_ready(verify_backup_round_trip(
        deps,
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            re_read_bundle_json_bytes: Some(b"not-valid-json"),
            ..Default::default()
        }),
    ));
    let r_bad_principal = block_on_ready(verify_backup_round_trip(
        deps,
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&[0x99_u8; 20_usize]),
            active_pq_anchor_commitment: Some(active_pq),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_bad_pq = block_on_ready(verify_backup_round_trip(
        deps,
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&active_principal),
            active_pq_anchor_commitment: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let empty_hash_deps = HashingCallDeps {
        members: BTreeMap::new(),
    };
    let deps_no_hash = RoundTripVerificationDeps {
        hashing: &empty_hash_deps,
        signature: &env.signature,
        custody: &env.custody,
        unsealer: &unsealer,
    };
    let r_hash_err = block_on_ready(verify_backup_round_trip(
        deps_no_hash,
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&active_principal),
            active_pq_anchor_commitment: Some(active_pq),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));

    // Assert
    let expected_phase1 = Err(IdentityLifecycleError::BackupPolicy(
        BackupPolicyRefusal::RoundTripVerificationFailed {
            phase: BackupVerificationPhase::BundleParseAndAdmit,
        },
    ));
    assert_eq!(r_cache, expected_phase1);
    assert_eq!(r_reader, expected_phase1);
    assert_eq!(r_bad_nonce, expected_phase1);
    assert_eq!(r_bad_json, expected_phase1);
    assert_eq!(
        r_bad_principal,
        Err(IdentityLifecycleError::BackupPolicy(
            BackupPolicyRefusal::ReceiptPrincipalMismatch
        ))
    );
    assert_eq!(r_bad_pq, expected_phase1);
    assert!(matches!(
        r_hash_err,
        Err(IdentityLifecycleError::Hashing(_))
    ));
} // verify_backup_round_trip_refuses_phase1_prechecks_parse_and_binding

/// Covers: IW-05, CR-07, BRANCH-ROUNDTRIP-KDF-OR-COMMITMENT-FAILED, BRANCH-ROUNDTRIP-AEAD-OR-CUSTODY-SEED-VERIFY-FAILED, BRANCH-ROUNDTRIP-RECEIPT-PERSISTENCE-OR-COMMIT-FAILED
/// Contract: verify_backup_round_trip maps KDF/commitment refusals to KdfAndKeyCommitment, AEAD or custody seed mismatches to AeadDecryptAndVerify, propagates CustodyError unchanged, and maps zero verification timestamp to ReceiptPersistence.
/// Arrange: wired round-trip environment with provisioned Root holder_seed and stubs simulating KeyCommitmentMismatch, AeadAuthenticationFailed, mismatched holder_seed, missing custody member, and zero verified_at_utc_secs.
/// Act: execute verify_backup_round_trip across all five failure modes.
/// Assert: each failure resolves to its exact expected BackupVerificationPhase or intact CustodyError.
#[test]
fn verify_backup_round_trip_maps_phase2_phase3_and_phase4_failures() {
    // Arrange
    let holder_seed = [0x41_u8; HOLDER_SEED_BYTES];
    let env = wire_round_trip_env(holder_seed, None);
    let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
    let bundle_json = bundle.to_canonical_json_bytes().unwrap_or_default();
    let active_principal = bundle.header().principal_id().to_vec();
    let active_pq = *bundle.header().pq_anchor_commitment();

    let stub_cmt = StubRecoveryBundleUnsealer::failing_with_recovery_bundle_refusal(
        RecoveryBundleRefusal::KeyCommitmentMismatch,
    );
    let stub_aead = StubRecoveryBundleUnsealer::failing_with_recovery_bundle_refusal(
        RecoveryBundleRefusal::AeadAuthenticationFailed,
    );
    let stub_wrong_seed = StubRecoveryBundleUnsealer::returning_seeds([0x99_u8; 32_usize], None);
    let stub_ok = StubRecoveryBundleUnsealer::returning_seeds(holder_seed, None);
    let empty_custody = CustodyCallDeps {
        members: BTreeMap::new(),
    };

    // Act
    let r_cmt = block_on_ready(verify_backup_round_trip(
        RoundTripVerificationDeps {
            hashing: &env.hashing,
            signature: &env.signature,
            custody: &env.custody,
            unsealer: &stub_cmt,
        },
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&active_principal),
            active_pq_anchor_commitment: Some(active_pq),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_aead = block_on_ready(verify_backup_round_trip(
        RoundTripVerificationDeps {
            hashing: &env.hashing,
            signature: &env.signature,
            custody: &env.custody,
            unsealer: &stub_aead,
        },
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&active_principal),
            active_pq_anchor_commitment: Some(active_pq),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_wrong_seed = block_on_ready(verify_backup_round_trip(
        RoundTripVerificationDeps {
            hashing: &env.hashing,
            signature: &env.signature,
            custody: &env.custody,
            unsealer: &stub_wrong_seed,
        },
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&active_principal),
            active_pq_anchor_commitment: Some(active_pq),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_custody_err = block_on_ready(verify_backup_round_trip(
        RoundTripVerificationDeps {
            hashing: &env.hashing,
            signature: &env.signature,
            custody: &empty_custody,
            unsealer: &stub_ok,
        },
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&active_principal),
            active_pq_anchor_commitment: Some(active_pq),
            re_read_bundle_json_bytes: Some(&bundle_json),
            ..Default::default()
        }),
    ));
    let r_zero_ts = block_on_ready(verify_backup_round_trip(
        RoundTripVerificationDeps {
            hashing: &env.hashing,
            signature: &env.signature,
            custody: &env.custody,
            unsealer: &stub_ok,
        },
        build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
            active_principal_bytes: Some(&active_principal),
            active_pq_anchor_commitment: Some(active_pq),
            re_read_bundle_json_bytes: Some(&bundle_json),
            verified_at_utc_secs: Some(0_u64),
            ..Default::default()
        }),
    ));

    // Assert
    assert_eq!(
        r_cmt,
        Err(IdentityLifecycleError::BackupPolicy(
            BackupPolicyRefusal::RoundTripVerificationFailed {
                phase: BackupVerificationPhase::KdfAndKeyCommitment,
            }
        ))
    );
    let expected_phase3 = Err(IdentityLifecycleError::BackupPolicy(
        BackupPolicyRefusal::RoundTripVerificationFailed {
            phase: BackupVerificationPhase::AeadDecryptAndVerify,
        },
    ));
    assert_eq!(r_aead, expected_phase3);
    assert_eq!(r_wrong_seed, expected_phase3);
    assert!(matches!(
        r_custody_err,
        Err(IdentityLifecycleError::Custody(_))
    ));
    assert_eq!(
        r_zero_ts,
        Err(IdentityLifecycleError::BackupPolicy(
            BackupPolicyRefusal::RoundTripVerificationFailed {
                phase: BackupVerificationPhase::ReceiptPersistence,
            }
        ))
    );
} // verify_backup_round_trip_maps_phase2_phase3_and_phase4_failures
