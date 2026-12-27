//! Unit tests for custody blob framing, `KeyringCustodyAdapter::try_new`, regression replay, and `proptest` malformed framing for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use at_rest_cipher_port::call::{AtRestCipherCallDeps, SharedAtRestCipherPort};
use at_rest_cipher_port::declaration::{
    AtRestCipherDeclaration, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestCipherIdentifier, build_at_rest_cipher_declaration,
};
use at_rest_cipher_port::port_substitute::{
    InMemoryAtRestCipherPortConstructorParamsOverrides, build_in_memory_at_rest_cipher_port,
};
use concrete_kdf_blake3_keyed::concrete::{Blake3KeyedKdf, Blake3KeyedKdfConstructorParams};
use concrete_kdf_blake3_keyed::declaration::{
    DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload, declare_member,
};
use concrete_kdf_blake3_keyed::settings::{AdmitSettingsDeps, AdmitSettingsParams, admit_settings};
use concrete_kdf_kmac256::concrete::{Kmac256Kdf, Kmac256KdfConstructorParams};
use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps,
};
use concrete_signature_ml_dsa_87::settings::{MlDsa87Settings, MlDsa87SettingsParams};
use credential_store_port::call::{CredentialStoreCallDeps, CredentialStoreMemberHandle};
use credential_store_port::declaration::CredentialStoreIdentifier;
use credential_store_port::port_substitute::{
    CredentialStorePortSubstituteConstructorParamsOverrides, build_credential_store_port_substitute,
};
use custody_port::declaration::{
    CustodyBlobHeaderOverrides, CustodyBlobVersion, CustodyRecordKind, DeviceRole,
    build_custody_blob_header,
};
use custody_port::error::{
    CustodyDisposition, CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
};
use entropy_port::call::{EntropyCallDeps, call_entropy};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemDeclarationOverrides, FilesystemIdentifier,
    build_filesystem_declaration,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use kdf_port::call::{KdfCallDeps, KdfPortHandle};
use kdf_port::declaration::KdfIdentifier;
use proptest::prelude::*;
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;
use signature_port::port::ISignaturePort;

use crate::declaration::{KEYRING_CUSTODY_IDENTIFIER, KEYRING_EMITTED_BLOB_VERSION};
use crate::error::{
    KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyError, KeyringCustodyErrorOutcome,
    KeyringCustodyErrorParams,
};
use crate::settings::{KeyringCustodySettingsOverrides, build_keyring_custody_settings};

use super::{
    CUSTODY_BLOB_FRAME_PREFIX_BYTES, DecodeCustodyBlobFrameFn, DecodeCustodyBlobFrameParams,
    DecodeCustodyBlobFrameParamsOverrides, EncodeCustodyBlobFrameFn,
    EncodeCustodyBlobFrameParamsOverrides, EncodeCustodyBlobFramePayloadOverrides,
    KeyringCustodyAdapter, KeyringCustodyAdapterDeps, KeyringCustodyAdapterDepsOverrides,
    KeyringCustodyAdapterParamsOverrides, KeyringCustodyInnerPortSelectorsOverrides,
    MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES, StubBackupExportPresenceMode,
    StubBackupExportPresenceVerifier, arb_malformed_custody_blob_frame_bytes,
    build_decode_custody_blob_frame_deps, build_decode_custody_blob_frame_params,
    build_encode_custody_blob_frame_deps, build_encode_custody_blob_frame_params,
    build_encode_custody_blob_frame_payload, build_keyring_custody_adapter_deps,
    build_keyring_custody_adapter_params, build_keyring_custody_inner_port_selectors,
    decode_custody_blob_frame, encode_custody_blob_frame, mock_decode_custody_blob_frame,
    mock_encode_custody_blob_frame, persisted_custody_blob_frame_regression_cases,
};

pub(super) fn build_wired_test_deps(
    presence: Arc<StubBackupExportPresenceVerifier>,
) -> (KeyringCustodyAdapterDeps, FilesystemDeclaration) {
    let entropy_sub: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides::default(),
    ));
    let entropy_deps = EntropyCallDeps {
        members: BTreeMap::from([(EntropyIdentifier::Os, entropy_sub)]),
    };
    let entropy_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());

    let cred_sub: CredentialStoreMemberHandle = Arc::new(build_credential_store_port_substitute(
        CredentialStorePortSubstituteConstructorParamsOverrides::default(),
    ));
    let cred_deps = CredentialStoreCallDeps {
        members: BTreeMap::from([(CredentialStoreIdentifier::LinuxSecretService, cred_sub)]),
    };

    let fs_decl = build_filesystem_declaration(FilesystemDeclarationOverrides::default());
    let fs_sub = Arc::new(build_filesystem_port_substitute(
        FilesystemPortSubstituteConstructorParamsOverrides::default(),
    ));

    let idem_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let idem_sub = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    ));
    let idem_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: idem_decl,
                port: idem_sub,
            },
        )]),
    };

    let at_rest_decl: AtRestCipherDeclaration = build_at_rest_cipher_declaration(
        AtRestCipherDeclarationConstructorParamsOverrides::default(),
    );
    let at_rest_sub: SharedAtRestCipherPort = Arc::new(build_in_memory_at_rest_cipher_port(
        InMemoryAtRestCipherPortConstructorParamsOverrides {
            declaration: Some(at_rest_decl),
            ..Default::default()
        },
    ));
    let at_rest_deps = AtRestCipherCallDeps {
        members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, at_rest_sub)]),
    };

    let empty_obj = serde_json::Value::Object(serde_json::Map::new());
    let kmac_settings = match Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
        document: empty_obj.clone(),
    }) {
        Ok(s) => s,
        Err(e) => panic!("valid Kmac256Settings: {e}"),
    };
    let kmac = match Kmac256Kdf::try_new(Kmac256KdfConstructorParams {
        member: KdfIdentifier::Kmac256,
        settings: kmac_settings,
    }) {
        Ok(k) => k,
        Err(e) => panic!("valid Kmac256Kdf: {e}"),
    };
    let blake3_settings = match admit_settings(
        &AdmitSettingsDeps {},
        AdmitSettingsParams {},
        empty_obj.clone(),
    ) {
        Ok(s) => s.settings,
        Err(e) => panic!("valid Blake3KeyedSettings: {e}"),
    };
    let blake3_decl = match declare_member(
        &DeclareMemberDeps {},
        DeclareMemberParams {},
        DeclareMemberPayload {
            settings: blake3_settings,
        },
    ) {
        Ok(d) => d.declaration,
        Err(e) => panic!("valid Blake3KeyedKdfDeclaration: {e}"),
    };
    let blake3: KdfPortHandle = Arc::new(Blake3KeyedKdf::new(Blake3KeyedKdfConstructorParams {
        declaration: blake3_decl,
    }));
    let kdf_deps = KdfCallDeps {
        members: BTreeMap::from([
            (KdfIdentifier::Kmac256, kmac.into_port_handle()),
            (KdfIdentifier::Blake3Keyed, blake3),
        ]),
    };

    let mldsa_settings = MlDsa87Settings::new(MlDsa87SettingsParams {});
    let mldsa: Arc<dyn ISignaturePort> =
        match MlDsa87SignatureConcrete::try_new(MlDsa87SignatureConcreteConstructorParams {
            deps: MlDsa87SignatureConcreteDeps {
                entropy_deps: entropy_deps.clone(),
                call_entropy,
            },
            settings: mldsa_settings,
            inner_entropy_declaration: entropy_decl,
        }) {
            Ok(s) => Arc::new(s),
            Err(e) => panic!("valid MlDsa87SignatureConcrete: {e}"),
        };
    let sig_deps = SignatureCallDeps {
        members: BTreeMap::from([(SignatureIdentifier::MlDsa87, mldsa)]),
    };

    let deps = build_keyring_custody_adapter_deps(
        fs_sub,
        fs_decl.clone(),
        KeyringCustodyAdapterDepsOverrides {
            credential_store: Some(cred_deps),
            idempotency_store: Some(idem_deps),
            at_rest_cipher: Some(at_rest_deps),
            entropy: Some(entropy_deps),
            kdf: Some(kdf_deps),
            signature: Some(sig_deps),
            chain: Some(None),
            backup_export_presence: Some(presence),
        },
    );
    (deps, fs_decl)
}

fn framing_error(
    reason: KeyringBlobFramingReason,
    blob_version: Option<CustodyBlobVersion>,
    record_kind: Option<CustodyRecordKind>,
) -> KeyringCustodyError {
    KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: None,
        failed_capability: CustodyFailedCapability::SlotFormAcceptance,
        recovery_action: CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BlobFraming {
            reason,
            blob_version,
            record_kind,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::ValueRefusal,
            unconsumed_inputs: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::Empty,
                },
            ),
        },
    })
}

// Covers: IW-02@v4, CR-07@v4, BRANCH-BLOB-FRAME-ENCODE-VALID-OR-REFUSED, BRANCH-BLOB-FRAME-DECODE-VALID
// Contract: encode_custody_blob_frame and decode_custody_blob_frame round-trip valid frames, refuse tagless or oversized payloads, and format metadata-only Debug without raw ciphertext bytes.
#[test]
fn blob_frame_encode_decode_round_trip_and_refusals() {
    // Arrange
    let encode_fn: EncodeCustodyBlobFrameFn = encode_custody_blob_frame;
    let decode_fn: DecodeCustodyBlobFrameFn = decode_custody_blob_frame;
    let _mock_enc: EncodeCustodyBlobFrameFn = mock_encode_custody_blob_frame;
    let _mock_dec: DecodeCustodyBlobFrameFn = mock_decode_custody_blob_frame;
    let enc_deps = build_encode_custody_blob_frame_deps(Default::default());
    let dec_deps = build_decode_custody_blob_frame_deps(Default::default());
    let header = build_custody_blob_header(CustodyBlobHeaderOverrides::default());
    let ct = b"CIPHERTEXT_SENTINEL_SECRET_BYTES".to_vec();
    let payload = build_encode_custody_blob_frame_payload(EncodeCustodyBlobFramePayloadOverrides {
        header: Some(header),
        ciphertext_bytes: Some(ct.clone()),
    });
    let enc_params =
        build_encode_custody_blob_frame_params(EncodeCustodyBlobFrameParamsOverrides::default());
    let dec_params =
        build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides {
            expected_record_kind: Some(Some(CustodyRecordKind::HolderSeed)),
            ..Default::default()
        });

    // Act
    let encoded = encode_fn(&enc_deps, enc_params, payload);
    let tagless_err = encode_fn(
        &enc_deps,
        enc_params,
        build_encode_custody_blob_frame_payload(EncodeCustodyBlobFramePayloadOverrides {
            header: Some(header),
            ciphertext_bytes: Some(vec![0x11_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES - 1]),
        }),
    );
    let oversized_err = encode_fn(
        &enc_deps,
        build_encode_custody_blob_frame_params(EncodeCustodyBlobFrameParamsOverrides {
            max_custody_blob_bytes: Some(CUSTODY_BLOB_FRAME_PREFIX_BYTES + 16),
        }),
        build_encode_custody_blob_frame_payload(EncodeCustodyBlobFramePayloadOverrides {
            header: Some(header),
            ciphertext_bytes: Some(vec![0x22_u8; 32]),
        }),
    );

    // Assert
    let bytes = match encoded {
        Ok(b) => b,
        Err(e) => panic!("expected Ok encoded frame, got {e}"),
    };
    assert_eq!(bytes.len(), CUSTODY_BLOB_FRAME_PREFIX_BYTES + ct.len());
    let decoded = match decode_fn(&dec_deps, dec_params, &bytes) {
        Ok(f) => f,
        Err(e) => panic!("expected Ok decoded frame, got {e}"),
    };
    assert_eq!(decoded.header(), &header);
    assert_eq!(decoded.ciphertext_bytes(), ct.as_slice());
    let dbg = format!("{decoded:?}");
    assert!(!dbg.contains("CIPHERTEXT_SENTINEL"));
    assert_eq!(
        tagless_err,
        Err(framing_error(
            KeyringBlobFramingReason::CiphertextLengthInvalid,
            Some(header.blob_version()),
            Some(header.record_kind()),
        ))
    );
    assert_eq!(
        oversized_err,
        Err(framing_error(
            KeyringBlobFramingReason::OversizedPayload,
            Some(header.blob_version()),
            Some(header.record_kind()),
        ))
    );
}

// Covers: IW-02@v4, IW-04@v4, CR-07@v4, BRANCH-BLOB-FRAME-DECODE-TRUNCATED-OR-OVERSIZED, BRANCH-BLOB-FRAME-DECODE-HEADER-VERSION-OR-ROLE-MISMATCH, BRANCH-BLOB-FRAME-DECODE-CIPHERTEXT-LENGTH-MISMATCH
// Contract: decode_custody_blob_frame replays all persisted malformed regression cases with exact whole-error equality.
#[test]
fn blob_frame_persisted_regression_cases_fail_closed() {
    // Arrange
    let deps = build_decode_custody_blob_frame_deps(Default::default());
    let cases = persisted_custody_blob_frame_regression_cases();

    // Act & Assert
    assert!(!cases.is_empty());
    for case in cases {
        let outcome = decode_custody_blob_frame(&deps, case.params, &case.raw_bytes);
        assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
    }
}

// Covers: IW-02@v4, CR-07@v4, BRANCH-BLOB-FRAME-DECODE-TRUNCATED-OR-OVERSIZED, BRANCH-BLOB-FRAME-DECODE-HEADER-VERSION-OR-ROLE-MISMATCH, BRANCH-BLOB-FRAME-DECODE-CIPHERTEXT-LENGTH-MISMATCH
// Contract: arb_malformed_custody_blob_frame_bytes yields inputs that always fail closed under decode_custody_blob_frame with ValueRefusal and empty unconsumed inputs.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn blob_frame_malformed_generator_always_refuses(raw in arb_malformed_custody_blob_frame_bytes()) {
        // Arrange
        let deps = build_decode_custody_blob_frame_deps(Default::default());
        let params = DecodeCustodyBlobFrameParams {
            max_custody_blob_bytes: crate::settings::DEFAULT_MAX_CUSTODY_BLOB_BYTES,
            expected_device_role: DeviceRole::Root,
            readable_blob_versions: BTreeSet::from([CustodyBlobVersion::V1]),
            expected_record_kind: Some(CustodyRecordKind::HolderSeed),
        };

        // Act
        let outcome = decode_custody_blob_frame(&deps, params, &raw);

        // Assert
        match outcome {
            Ok(_) => prop_assert!(false, "malformed blob frame unexpectedly decoded"),
            Err(err) => {
                prop_assert_eq!(err.disposition(), CustodyDisposition::ValueRefusal);
                prop_assert!(!err.has_unconsumed_inputs());
            }
        }
    }
}

// Covers: IW-02@v4, IW-04@v4, IW-05@v4, CR-07@v4, XA-04, BRANCH-ADAPTER-TRY-NEW-MISSING-INNER-PORT-SELECTION, BRANCH-ADAPTER-TRY-NEW-VALID
// Contract: KeyringCustodyAdapter::try_new refuses missing inner port selections or mismatched filesystem declaration with PreEffectFailure and succeeds when all declared inner ports are wired.
#[test]
fn adapter_try_new_validates_inner_port_wiring() {
    // Arrange
    let presence = Arc::new(StubBackupExportPresenceVerifier::new(
        StubBackupExportPresenceMode::Approve,
    ));
    let (valid_deps, fs_decl) = build_wired_test_deps(presence);
    let valid_params =
        build_keyring_custody_adapter_params(KeyringCustodyAdapterParamsOverrides::default());
    let mut missing_cred_deps = valid_deps.clone();
    missing_cred_deps.credential_store.members.clear();
    let missing_chain_params =
        build_keyring_custody_adapter_params(KeyringCustodyAdapterParamsOverrides {
            selectors: Some(build_keyring_custody_inner_port_selectors(
                KeyringCustodyInnerPortSelectorsOverrides {
                    chain: Some(Some(chain_port::ledger_views::ChainIdentifier::Base)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let settings = build_keyring_custody_settings(KeyringCustodySettingsOverrides::default());

    // Act
    let ok_adapter = KeyringCustodyAdapter::try_new(valid_deps.clone(), valid_params.clone());
    let err_cred = KeyringCustodyAdapter::try_new(missing_cred_deps, valid_params);
    let err_chain = KeyringCustodyAdapter::try_new(valid_deps, missing_chain_params);

    // Assert
    let adapter = match ok_adapter {
        Ok(a) => a,
        Err(e) => panic!("expected Ok adapter, got {e}"),
    };
    assert_eq!(
        adapter.declaration().identifier(),
        KEYRING_CUSTODY_IDENTIFIER
    );
    assert_eq!(
        adapter.declaration().emitted_blob_version(),
        KEYRING_EMITTED_BLOB_VERSION
    );
    assert_eq!(adapter.settings(), &settings);
    assert_eq!(fs_decl.identifier(), FilesystemIdentifier::Os);
    assert!(format!("{adapter:?}").contains("KeyringCustodyAdapter"));
    match err_cred {
        Err(err) => assert_eq!(err.disposition(), CustodyDisposition::PreEffectFailure),
        Ok(_) => panic!("expected missing credential_store error"),
    }
    match err_chain {
        Err(err) => assert_eq!(err.disposition(), CustodyDisposition::PreEffectFailure),
        Ok(_) => panic!("expected missing optional chain error"),
    }
}
