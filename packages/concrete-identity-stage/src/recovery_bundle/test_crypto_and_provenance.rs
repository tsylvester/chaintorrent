//! Unit tests covering `decrypt_recovery_bundle_framing`, `verify_bundle_provenance_pre_kdf`, `seal_recovery_bundle`, and `unseal_recovery_bundle` in [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use concrete_kdf_kmac256::concrete::{Kmac256Kdf, Kmac256KdfConstructorParams};
use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps,
};
use concrete_signature_ml_dsa_87::settings::{MlDsa87Settings, MlDsa87SettingsParams};
use entropy_port::call::{EntropyCallDeps, call_entropy};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use fips204::ml_dsa_87::KG;
use fips204::traits::{KeyGen, SerDes};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{KEY_COMMITMENT_DOMAIN_TAG, SignatureSchemeId};
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::{
    SignatureIdentifier, SignatureKeyUsageIsolation, SigningKeyConstructorParams,
    SigningKeyFormDescriptor, SigningKeyProduct, SigningKeyView,
};
use signature_port::port::ISignaturePort;
use tiny_keccak::{CShake, Hasher};

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};
use crate::settings::Argon2idPresetIdentifier;

use super::{
    RECOVERY_KEY_BYTES, RecoveryBundleProvenanceDeps, RecoveryBundleProvenanceStatus,
    RecoveryBundleSealDeps, RecoveryBundleSealKdfSelection, RecoveryBundleSecretMaterialOverrides,
    RecoveryBundleUnsealDeps, RecoveryUnlockSecret, SealProvenanceSigningParams,
    SealRecoveryBundleParamsOverrides, UnsealRecoveryBundleParamsOverrides,
    VerifyBundleProvenanceParams, build_publisher_derivation_seed_wrapper,
    build_recovery_bundle_execution_key, build_recovery_bundle_secret_material,
    build_seal_recovery_bundle_params, build_unseal_recovery_bundle_params,
    decrypt_recovery_bundle_framing, parse_and_admit_recovery_bundle_json,
    persisted_recovery_bundle_decrypt_framing_regression_cases, seal_recovery_bundle,
    unseal_recovery_bundle, verify_bundle_provenance_pre_kdf,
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

pub(super) struct WiredCryptoPorts {
    pub(super) entropy_deps: EntropyCallDeps,
    pub(super) hashing_deps: HashingCallDeps,
    pub(super) kdf_deps: KdfCallDeps,
    pub(super) signature_deps: SignatureCallDeps,
}

pub(super) fn wire_real_ports() -> WiredCryptoPorts {
    let ent_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let ent_decl = ent_sub.effective_declaration();
    let mut ent_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    ent_members.insert(EntropyIdentifier::Os, Arc::new(ent_sub));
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
            hash_members.insert(
                HashingIdentifier::CtMerkle,
                HashingCallMember {
                    declaration: member_decl,
                    port: Arc::new(concrete),
                },
            );
        }
    }
    let hashing_deps = HashingCallDeps {
        members: hash_members,
    };

    let kdf_settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
        document: serde_json::Value::Object(serde_json::Map::new()),
    });
    assert!(kdf_settings.is_ok());
    let mut kdf_members = BTreeMap::new();
    if let Ok(settings) = kdf_settings {
        let kmac = Kmac256Kdf::try_new(Kmac256KdfConstructorParams {
            member: KdfIdentifier::Kmac256,
            settings,
        });
        assert!(kmac.is_ok());
        if let Ok(k) = kmac {
            kdf_members.insert(KdfIdentifier::Kmac256, k.into_port_handle());
        }
    }
    let kdf_deps = KdfCallDeps {
        members: kdf_members,
    };

    let sig_settings = MlDsa87Settings::new(MlDsa87SettingsParams {});
    let mut sig_members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    let mldsa = MlDsa87SignatureConcrete::try_new(MlDsa87SignatureConcreteConstructorParams {
        deps: MlDsa87SignatureConcreteDeps {
            entropy_deps: entropy_deps.clone(),
            call_entropy,
        },
        settings: sig_settings,
        inner_entropy_declaration: ent_decl,
    });
    assert!(mldsa.is_ok());
    if let Ok(s) = mldsa {
        sig_members.insert(SignatureIdentifier::MlDsa87, Arc::new(s));
    }
    let signature_deps = SignatureCallDeps {
        members: sig_members,
    };

    WiredCryptoPorts {
        entropy_deps,
        hashing_deps,
        kdf_deps,
        signature_deps,
    }
}

pub(super) fn make_mldsa87_signing_fixture()
-> Option<([u8; BYTES64_IDENTIFIER_BYTES], SealProvenanceSigningParams)> {
    let seed = [0x42_u8; 32];
    let (pk, _sk) = KG::keygen_from_seed(&seed);
    let pk_bytes = pk.into_bytes().to_vec();
    let preimage = SignatureSchemeId::MlDsa87
        .frame_commitment_preimage(&pk_bytes)
        .ok()?;
    let mut cshake = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    cshake.update(&preimage);
    let mut commitment = [0_u8; BYTES64_IDENTIFIER_BYTES];
    cshake.finalize(&mut commitment);

    let key_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(seed.to_vec()),
    });
    let signing_key = SigningKeyProduct::try_new(SigningKeyConstructorParams {
        form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
        view: SigningKeyView {
            scheme_id: SignatureSchemeId::MlDsa87,
            usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            public_key_commitment: commitment,
            composite_component_commitments: None,
            signing_key_material: key_secret,
        },
    })
    .ok()?;
    Some((
        commitment,
        SealProvenanceSigningParams {
            mldsa87_public_key: pk_bytes,
            signing_key,
        },
    ))
}

/// Covers: IW-05, CR-07, XA-01, BRANCH-DECRYPT-FRAMING-INVALID-KEY-LENGTH, BRANCH-DECRYPT-FRAMING-CMT4-MISMATCH, BRANCH-DECRYPT-FRAMING-AEAD-AUTH-FAILED, BRANCH-DECRYPT-FRAMING-INVALID-PLAINTEXT-OR-ZERO-SEED
/// Contract: decrypt_recovery_bundle_framing enforces 32-byte key width, constant-time CMT-4 commitment match ahead of AES-256-GCM, GCM tag authentication, and plaintext framing/non-zero seed validation.
/// Arrange: all persisted decrypt-framing regression cases covering wrong key length, CMT-4 mismatch, bit-flipped GCM tag, invalid plaintext version byte, and all-zero decrypted holder seed.
/// Act: invoke decrypt_recovery_bundle_framing on each regression case and collect (outcome, expected_refusal) pairs.
/// Assert: results is non-empty and every case returns Err(expected_refusal).
#[test]
fn decrypt_framing_enforces_key_width_cmt4_aead_and_plaintext_framing() {
    // Arrange
    let cases = persisted_recovery_bundle_decrypt_framing_regression_cases();

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|case| {
            let key_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: case.aead_key_bytes.len(),
                }),
                secret_bytes: Some(case.aead_key_bytes),
            });
            let outcome = decrypt_recovery_bundle_framing(
                &case.bundle,
                &key_wrapper,
                &case.expected_key_commitment,
            );
            (outcome, case.expected_refusal)
        })
        .collect();

    // Assert
    assert!(!results.is_empty());
    for (outcome, expected) in results {
        assert_eq!(outcome, Err(expected));
    }
} // decrypt_framing_enforces_key_width_cmt4_aead_and_plaintext_framing

/// Covers: IW-05, CR-07, X33, NF-M13, BRANCH-SEAL-SUCCESS-WITH-OPTIONAL-PROVENANCE, BRANCH-UNSEAL-DELEGATE-DECRYPT-FRAMING, BRANCH-DECRYPT-FRAMING-SUCCESS, BRANCH-PROVENANCE-VERIFIED
/// Contract: seal_recovery_bundle and unseal_recovery_bundle round-trip holder+publisher secrets under RecoveryKeyKmac256 with ML-DSA-87 provenance, passing canonical JSON re-parse, pre-KDF provenance verification, and wrong-secret CMT-4 refusal.
/// Arrange: wired real CtMerkle, Kmac256, MlDsa87, and EntropyPortSubstitute ports; an ML-DSA-87 provenance keypair; a 256-bit recovery key and wrong recovery key; and holder + publisher seeds.
/// Act: seal the bundle, re-parse canonical JSON, verify pre-KDF provenance, unseal with the valid key, and attempt unseal with the wrong key.
/// Assert: seal succeeds, JSON re-parses identically, provenance is VerifiedMlDsa87, valid unseal recovers exact holder and publisher seeds, and wrong key returns KeyCommitmentMismatch.
#[test]
fn seal_unseal_and_provenance_round_trip_recovery_key_with_mldsa87() {
    // Arrange
    let ports = wire_real_ports();
    let fixture = make_mldsa87_signing_fixture();
    let seal_deps = RecoveryBundleSealDeps {
        entropy_deps: &ports.entropy_deps,
        hashing_deps: &ports.hashing_deps,
        kdf_deps: &ports.kdf_deps,
        signature_deps: &ports.signature_deps,
    };
    let unseal_deps = RecoveryBundleUnsealDeps {
        kdf_deps: &ports.kdf_deps,
    };
    let prov_deps = RecoveryBundleProvenanceDeps {
        hashing_deps: &ports.hashing_deps,
        signature_deps: &ports.signature_deps,
    };
    let rk_secret = RecoveryUnlockSecret::RecoveryKey256(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: RECOVERY_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0x77_u8; RECOVERY_KEY_BYTES]),
        },
    ));
    let wrong_rk = RecoveryUnlockSecret::RecoveryKey256(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: RECOVERY_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0x78_u8; RECOVERY_KEY_BYTES]),
        },
    ));
    let pub_seed = build_publisher_derivation_seed_wrapper(0x9A_u8);
    let secrets_with_pub =
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides {
            holder_seed: None,
            publisher_derivation_seed: Some(Some(pub_seed)),
        });
    let expected_holder = secrets_with_pub.holder_seed.expose_secret_bytes().to_vec();
    let expected_pub = secrets_with_pub
        .publisher_derivation_seed
        .as_ref()
        .map(|s| s.expose_secret_bytes().to_vec());

    // Act
    let round_trip = fixture.map(|(pq_commitment, prov_signing)| {
        let sealed = block_on_ready(seal_recovery_bundle(
            &seal_deps,
            build_seal_recovery_bundle_params(
                &rk_secret,
                SealRecoveryBundleParamsOverrides {
                    pq_anchor_commitment: Some(pq_commitment),
                    kdf_selection: Some(RecoveryBundleSealKdfSelection::RecoveryKeyKmac256),
                    provenance_signing: Some(Some(prov_signing)),
                    ..SealRecoveryBundleParamsOverrides::default()
                },
            ),
            secrets_with_pub,
        ));
        let follow_up = sealed.as_ref().ok().map(|out| {
            let reparsed = parse_and_admit_recovery_bundle_json(&out.canonical_json_bytes);
            let prov_status = block_on_ready(verify_bundle_provenance_pre_kdf(
                &prov_deps,
                VerifyBundleProvenanceParams {
                    bundle: &out.bundle,
                    execution_key: build_recovery_bundle_execution_key(),
                },
            ));
            let unsealed = unseal_recovery_bundle(
                &unseal_deps,
                build_unseal_recovery_bundle_params(
                    &out.bundle,
                    &rk_secret,
                    UnsealRecoveryBundleParamsOverrides::default(),
                ),
            );
            let wrong_unseal = unseal_recovery_bundle(
                &unseal_deps,
                build_unseal_recovery_bundle_params(
                    &out.bundle,
                    &wrong_rk,
                    UnsealRecoveryBundleParamsOverrides::default(),
                ),
            );
            (reparsed, prov_status, unsealed, wrong_unseal)
        });
        (sealed, follow_up)
    });

    // Assert
    assert!(round_trip.is_some());
    if let Some((sealed, follow_up)) = round_trip {
        assert!(sealed.is_ok());
        assert!(follow_up.is_some());
        if let (Ok(out), Some((reparsed, prov_status, unsealed, wrong_unseal))) =
            (sealed, follow_up)
        {
            assert_eq!(reparsed, Ok(out.bundle));
            assert_eq!(
                prov_status,
                Ok(RecoveryBundleProvenanceStatus::VerifiedMlDsa87)
            );
            assert!(unsealed.is_ok());
            if let Ok(recovered) = unsealed {
                assert_eq!(recovered.holder_seed.expose_secret_bytes(), expected_holder);
                assert_eq!(
                    recovered
                        .publisher_derivation_seed
                        .as_ref()
                        .map(SecretWrapper::expose_secret_bytes),
                    expected_pub.as_deref()
                );
            }
            assert_eq!(
                wrong_unseal,
                Err(IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::KeyCommitmentMismatch
                ))
            );
        }
    }
} // seal_unseal_and_provenance_round_trip_recovery_key_with_mldsa87

/// Covers: IW-05, CR-07, NF-M13, BRANCH-SEAL-SUCCESS-WITH-OPTIONAL-PROVENANCE, BRANCH-UNSEAL-DELEGATE-DECRYPT-FRAMING, BRANCH-DECRYPT-FRAMING-SUCCESS, BRANCH-PROVENANCE-ABSENT
/// Contract: seal_recovery_bundle and unseal_recovery_bundle round-trip holder-only secrets under Argon2id LowRam19MiB without provenance, reporting Absent pre-KDF provenance.
/// Arrange: wired real CtMerkle, Kmac256, MlDsa87, and EntropyPortSubstitute ports; a strong custom passphrase; and holder-only seed material.
/// Act: seal the bundle under Argon2id LowRam19MiB, verify pre-KDF provenance, and unseal with the passphrase.
/// Assert: seal succeeds, provenance status is Absent, and unseal recovers exact holder seed with publisher_derivation_seed == None.
#[test]
fn seal_unseal_and_provenance_round_trip_argon2id_holder_only() {
    // Arrange
    let ports = wire_real_ports();
    let seal_deps = RecoveryBundleSealDeps {
        entropy_deps: &ports.entropy_deps,
        hashing_deps: &ports.hashing_deps,
        kdf_deps: &ports.kdf_deps,
        signature_deps: &ports.signature_deps,
    };
    let unseal_deps = RecoveryBundleUnsealDeps {
        kdf_deps: &ports.kdf_deps,
    };
    let prov_deps = RecoveryBundleProvenanceDeps {
        hashing_deps: &ports.hashing_deps,
        signature_deps: &ports.signature_deps,
    };
    let pass_bytes = b"correct horse battery staple 2026!".to_vec();
    let pass_secret = RecoveryUnlockSecret::Passphrase(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: pass_bytes.len(),
            }),
            secret_bytes: Some(pass_bytes),
        },
    ));
    let holder_only =
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides::default());
    let expected_holder = holder_only.holder_seed.expose_secret_bytes().to_vec();

    // Act
    let sealed_argon = block_on_ready(seal_recovery_bundle(
        &seal_deps,
        build_seal_recovery_bundle_params(
            &pass_secret,
            SealRecoveryBundleParamsOverrides {
                kdf_selection: Some(RecoveryBundleSealKdfSelection::Argon2id(
                    Argon2idPresetIdentifier::LowRam19MiB.parameter_set(),
                )),
                ..SealRecoveryBundleParamsOverrides::default()
            },
        ),
        holder_only,
    ));
    let follow_up = sealed_argon.as_ref().ok().map(|out| {
        let prov_status = block_on_ready(verify_bundle_provenance_pre_kdf(
            &prov_deps,
            VerifyBundleProvenanceParams {
                bundle: &out.bundle,
                execution_key: build_recovery_bundle_execution_key(),
            },
        ));
        let unsealed = unseal_recovery_bundle(
            &unseal_deps,
            build_unseal_recovery_bundle_params(
                &out.bundle,
                &pass_secret,
                UnsealRecoveryBundleParamsOverrides::default(),
            ),
        );
        (prov_status, unsealed)
    });

    // Assert
    assert!(sealed_argon.is_ok());
    assert!(follow_up.is_some());
    if let Some((prov_status, unsealed)) = follow_up {
        assert_eq!(prov_status, Ok(RecoveryBundleProvenanceStatus::Absent));
        assert!(unsealed.is_ok());
        if let Ok(recovered) = unsealed {
            assert_eq!(recovered.holder_seed.expose_secret_bytes(), expected_holder);
            assert!(recovered.publisher_derivation_seed.is_none());
        }
    }
} // seal_unseal_and_provenance_round_trip_argon2id_holder_only
