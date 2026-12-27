//! Unit tests covering provenance verification refusals, invalid seal inputs, and KDF failure propagation in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use kdf_port::call::KdfCallDeps;
use signature_port::call::SignatureCallDeps;

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};
use crate::settings::Argon2idPresetIdentifier;

use super::test_crypto_and_provenance::{
    block_on_ready, make_mldsa87_signing_fixture, wire_real_ports,
};
use super::{
    AdmittedRecoveryBundleOverrides, HOLDER_SEED_BYTES, RECOVERY_KEY_BYTES,
    RecoveryBundleAadHeaderOverrides, RecoveryBundleKdfParams, RecoveryBundlePqProvenanceOverrides,
    RecoveryBundleProvenanceDeps, RecoveryBundleSealDeps, RecoveryBundleSealKdfSelection,
    RecoveryBundleSecretMaterialOverrides, RecoveryBundleUnsealDeps, RecoveryUnlockSecret,
    SealRecoveryBundleParamsOverrides, UnsealRecoveryBundleParamsOverrides,
    VerifyBundleProvenanceParams, build_admitted_recovery_bundle, build_recovery_bundle_aad_header,
    build_recovery_bundle_execution_key, build_recovery_bundle_pq_provenance,
    build_recovery_bundle_secret_material, build_recovery_bundle_stage_key,
    build_seal_recovery_bundle_params, build_unseal_recovery_bundle_params, seal_recovery_bundle,
    unseal_recovery_bundle, verify_bundle_provenance_pre_kdf,
};

/// Covers: IW-05, CR-07, X33, BRANCH-PROVENANCE-KEY-COMMITMENT-MISMATCH, BRANCH-PROVENANCE-SIGNATURE-REFUSED, BRANCH-SEAL-INVALID-SEEDS-OR-PASSPHRASE-POLICY, BRANCH-SEAL-OR-UNSEAL-KDF-FAILURE
/// Contract: Pre-KDF provenance refuses mismatched key commitments and forged signatures with ProvenanceSignatureInvalid while propagating non-ValueRefusal SignatureError unchanged; seal refuses invalid seeds/passphrases ahead of entropy; and missing KMAC256 member propagates KdfError unchanged.
/// Arrange: wired ports, empty KdfCallDeps, empty SignatureCallDeps, mismatched provenance key commitment, valid key commitment with forged signature, invalid zero holder seed, and short custom passphrase.
/// Act: invoke verify_bundle_provenance_pre_kdf, seal_recovery_bundle, and unseal_recovery_bundle on each failure case.
/// Assert: exact expected RecoveryBundleRefusal, Signature, and Kdf error variants are returned.
#[test]
fn provenance_refusals_invalid_seal_inputs_and_kdf_failures_surface_exact_errors() {
    // Arrange
    let ports = wire_real_ports();
    let fixture = make_mldsa87_signing_fixture();
    assert!(fixture.is_some());
    let Some((pq_commitment, prov_signing)) = fixture else {
        return;
    };
    let prov_deps = RecoveryBundleProvenanceDeps {
        hashing_deps: &ports.hashing_deps,
        signature_deps: &ports.signature_deps,
    };
    let empty_sig_deps = SignatureCallDeps {
        members: BTreeMap::new(),
    };
    let prov_unwired_sig = RecoveryBundleProvenanceDeps {
        hashing_deps: &ports.hashing_deps,
        signature_deps: &empty_sig_deps,
    };

    let mismatched_prov_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        pq_provenance: Some(Some(build_recovery_bundle_pq_provenance(
            RecoveryBundlePqProvenanceOverrides::default(),
        ))),
        ..AdmittedRecoveryBundleOverrides::default()
    });
    let matching_pk_forged_sig_bundle =
        build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
            header: Some(build_recovery_bundle_aad_header(
                RecoveryBundleAadHeaderOverrides {
                    pq_anchor_commitment: Some(pq_commitment),
                    ..RecoveryBundleAadHeaderOverrides::default()
                },
            )),
            pq_provenance: Some(Some(build_recovery_bundle_pq_provenance(
                RecoveryBundlePqProvenanceOverrides {
                    mldsa87_public_key: Some(prov_signing.mldsa87_public_key),
                    mldsa87_signature: Some(vec![0x55_u8; 4_627]),
                },
            ))),
            ..AdmittedRecoveryBundleOverrides::default()
        });

    let seal_deps = RecoveryBundleSealDeps {
        entropy_deps: &ports.entropy_deps,
        hashing_deps: &ports.hashing_deps,
        kdf_deps: &ports.kdf_deps,
        signature_deps: &ports.signature_deps,
    };
    let short_pass = RecoveryUnlockSecret::Passphrase(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 5,
            }),
            secret_bytes: Some(b"short".to_vec()),
        },
    ));
    let zero_holder =
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides {
            holder_seed: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: HOLDER_SEED_BYTES,
                    }),
                    secret_bytes: Some(vec![0_u8; HOLDER_SEED_BYTES]),
                },
            )),
            publisher_derivation_seed: None,
        });
    let valid_rk = RecoveryUnlockSecret::RecoveryKey256(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: RECOVERY_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0x33_u8; RECOVERY_KEY_BYTES]),
        },
    ));
    let empty_kdf_deps = KdfCallDeps {
        members: BTreeMap::new(),
    };
    let unwired_unseal_deps = RecoveryBundleUnsealDeps {
        kdf_deps: &empty_kdf_deps,
    };
    let rk_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(build_recovery_bundle_aad_header(
            RecoveryBundleAadHeaderOverrides {
                kdf_params: Some(RecoveryBundleKdfParams::RecoveryKeyKmac256 {
                    salt: [0x11_u8; 32],
                }),
                ..RecoveryBundleAadHeaderOverrides::default()
            },
        )),
        ..AdmittedRecoveryBundleOverrides::default()
    });

    // Act
    let r_mismatch = block_on_ready(verify_bundle_provenance_pre_kdf(
        &prov_deps,
        VerifyBundleProvenanceParams {
            bundle: &mismatched_prov_bundle,
            execution_key: build_recovery_bundle_execution_key(),
        },
    ));
    let r_forged = block_on_ready(verify_bundle_provenance_pre_kdf(
        &prov_deps,
        VerifyBundleProvenanceParams {
            bundle: &matching_pk_forged_sig_bundle,
            execution_key: build_recovery_bundle_execution_key(),
        },
    ));
    let r_unwired_sig = block_on_ready(verify_bundle_provenance_pre_kdf(
        &prov_unwired_sig,
        VerifyBundleProvenanceParams {
            bundle: &matching_pk_forged_sig_bundle,
            execution_key: build_recovery_bundle_execution_key(),
        },
    ));
    let r_short_pass = block_on_ready(seal_recovery_bundle(
        &seal_deps,
        build_seal_recovery_bundle_params(
            &short_pass,
            SealRecoveryBundleParamsOverrides {
                kdf_selection: Some(RecoveryBundleSealKdfSelection::Argon2id(
                    Argon2idPresetIdentifier::LowRam19MiB.parameter_set(),
                )),
                ..SealRecoveryBundleParamsOverrides::default()
            },
        ),
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides::default()),
    ));
    let r_zero_seed = block_on_ready(seal_recovery_bundle(
        &seal_deps,
        build_seal_recovery_bundle_params(&valid_rk, SealRecoveryBundleParamsOverrides::default()),
        zero_holder,
    ));
    let r_kdf_err = unseal_recovery_bundle(
        &unwired_unseal_deps,
        build_unseal_recovery_bundle_params(
            &rk_bundle,
            &valid_rk,
            UnsealRecoveryBundleParamsOverrides {
                stage_key: Some(build_recovery_bundle_stage_key()),
            },
        ),
    );

    // Assert
    assert_eq!(
        r_mismatch,
        Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::ProvenanceSignatureInvalid
        ))
    );
    assert_eq!(
        r_forged,
        Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::ProvenanceSignatureInvalid
        ))
    );
    assert!(matches!(
        r_unwired_sig,
        Err(IdentityLifecycleError::Signature(_))
    ));
    assert_eq!(
        r_short_pass,
        Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::PassphrasePolicyRefused
        ))
    );
    assert_eq!(
        r_zero_seed,
        Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::InvalidAadOrCiphertextFraming
        ))
    );
    assert!(matches!(r_kdf_err, Err(IdentityLifecycleError::Kdf(_))));
} // provenance_refusals_invalid_seal_inputs_and_kdf_failures_surface_exact_errors
