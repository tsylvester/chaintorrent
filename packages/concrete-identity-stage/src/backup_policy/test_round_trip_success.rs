//! Unit tests covering four-phase verified round-trip success, secret-free `Debug`, and `test-support` builders in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, HOLDER_SEED_BYTES, PUBLISHER_DERIVATION_SEED_BYTES,
    RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES, RecoveryBundleAadHeaderOverrides,
    RecoveryBundleProvenanceStatus, RecoveryUnlockSecret, build_admitted_recovery_bundle,
    build_recovery_bundle_aad_header,
};

use super::test_round_trip::{block_on_ready, wire_round_trip_env};
use super::{
    BackupStatus, BackupVerificationReceipt, RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME,
    RecoveryBundleUnsealerParamsOverrides, RecoveryBundleUnsealerPayloadOverrides,
    RoundTripVerificationDeps, RoundTripVerificationOutputOverrides,
    RoundTripVerificationParamsOverrides, StubRecoveryBundleUnsealer,
    build_recovery_bundle_unsealer_params, build_recovery_bundle_unsealer_payload,
    build_round_trip_verification_output, build_round_trip_verification_params,
    verify_backup_round_trip,
};

/// Covers: IW-05, CR-07, ST-04, SI-19, XA-02, BRANCH-ROUNDTRIP-VERIFIED-SUCCESS
/// Contract: verify_backup_round_trip succeeds across all four phases (including publisher derivation seed verification), emits BackupStatus::Verified with canonical ST-04 receipt JSON and recovery_confirmation consent payload (shown_at_install = false), commits the XA-02 presence nonce via OutputEmission, and keeps Debug output secret-free.
/// Arrange: wired round-trip environment provisioned with both holder_seed and publisher_derivation_seed, matching bundle JSON, StubRecoveryBundleUnsealer returning both seeds, and a secret-marker RecoveryUnlockSecret.
/// Act: format Debug on RoundTripVerificationParams and RecoveryBundleUnsealerPayload, then execute verify_backup_round_trip.
/// Assert: Debug output omits raw secret bytes, verify_backup_round_trip resolves to Ok(RoundTripVerificationOutput) with Verified status, valid round-tripping receipt JSON, recovery_confirmation consent metadata, OutputEmission commit receipt, and Absent provenance.
#[test]
fn verify_backup_round_trip_succeeds_with_publisher_seed_and_secret_free_debug() {
    // Arrange
    let holder_seed = [0x41_u8; HOLDER_SEED_BYTES];
    let publisher_seed = [0x52_u8; PUBLISHER_DERIVATION_SEED_BYTES];
    let env = wire_round_trip_env(holder_seed, Some(publisher_seed));
    let header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
        has_publisher_derivation_seed: Some(true),
        ..Default::default()
    });
    let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(header),
        ciphertext: Some(vec![
            0xAB_u8;
            RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
        ]),
        ..Default::default()
    });
    let bundle_json = bundle.to_canonical_json_bytes().unwrap_or_default();
    let active_principal = bundle.header().principal_id().to_vec();
    let active_pq = *bundle.header().pq_anchor_commitment();
    let secret_marker = b"SUPER_SECRET_PASSPHRASE_MARKER_99";
    let unlock = RecoveryUnlockSecret::Passphrase(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: secret_marker.len(),
            }),
            secret_bytes: Some(secret_marker.to_vec()),
        },
    ));
    let unsealer_params =
        build_recovery_bundle_unsealer_params(RecoveryBundleUnsealerParamsOverrides::default());
    let unsealer_payload = build_recovery_bundle_unsealer_payload(
        &bundle,
        &unlock,
        RecoveryBundleUnsealerPayloadOverrides::default(),
    );
    let payload_debug = format!("{unsealer_payload:?}");
    let default_out =
        build_round_trip_verification_output(RoundTripVerificationOutputOverrides::default());

    let params = build_round_trip_verification_params(RoundTripVerificationParamsOverrides {
        active_principal_bytes: Some(&active_principal),
        active_pq_anchor_commitment: Some(active_pq),
        has_active_publisher_derivation_seed: Some(true),
        re_read_bundle_json_bytes: Some(&bundle_json),
        freshly_entered_unlock_secret: Some(unlock),
        ..Default::default()
    });
    let params_debug = format!("{params:?}");
    let stub = StubRecoveryBundleUnsealer::returning_seeds(holder_seed, Some(publisher_seed));
    let deps = RoundTripVerificationDeps {
        hashing: &env.hashing,
        signature: &env.signature,
        custody: &env.custody,
        unsealer: &stub,
    };

    // Act
    let result = block_on_ready(verify_backup_round_trip(deps, params));

    // Assert
    assert!(!payload_debug.contains("SUPER_SECRET_PASSPHRASE_MARKER"));
    assert!(!params_debug.contains("SUPER_SECRET_PASSPHRASE_MARKER"));
    assert_eq!(default_out.status, BackupStatus::Verified);
    assert_eq!(
        unsealer_params.execution_key.scope_kind(),
        unsealer_params
            .execution_key
            .execution_scope_kind()
            .into_scope_kind()
    );
    assert!(result.is_ok());
    if let Ok(output) = result {
        assert_eq!(output.status, BackupStatus::Verified);
        assert_eq!(
            output.persistence_payload.consent_item_name,
            RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME
        );
        assert!(!output.persistence_payload.shown_at_install);
        assert!(output.persistence_payload.xa02_presence_verified);
        assert!(
            output
                .persistence_payload
                .receipt
                .includes_publisher_derivation_seed()
        );
        assert_eq!(
            output.presence_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            output.provenance_status,
            RecoveryBundleProvenanceStatus::Absent
        );
        let parsed = BackupVerificationReceipt::parse_and_admit_json(
            &output.persistence_payload.receipt_canonical_json_bytes,
        );
        assert_eq!(parsed, Ok(output.persistence_payload.receipt));
    }
} // verify_backup_round_trip_succeeds_with_publisher_seed_and_secret_free_debug
