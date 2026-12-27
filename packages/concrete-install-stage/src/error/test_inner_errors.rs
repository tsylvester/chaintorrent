//! Unit tests for [`InstallCoordinatorInnerError`] across all `32` declared [`InstallStageInnerFamilyKind::ALL`] ports.

use std::error::Error;

use artifact_verifier_port::error::{ArtifactVerifierError, build_artifact_verifier_error};
use at_rest_cipher_port::error::{AtRestCipherError, build_at_rest_cipher_error};
use cas_port::error::{CasError, build_cas_error};
use chain_forms_port::error::{ChainFormsError, build_chain_forms_error};
use chain_port::error::{ChainError, build_chain_error};
use claim_verifier_port::error::{ClaimVerifierError, build_claim_verifier_error};
use credential_store_port::error::{CredentialStoreError, build_credential_store_error};
use custody_port::error::{CustodyError, build_custody_error};
use discovery_port::error::{DiscoveryError, build_discovery_error};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
    build_entropy_error,
};
use envelope_port::error::{EnvelopeError, build_envelope_error};
use filesystem_port::error::{FilesystemError, build_filesystem_error};
use firewall_port::error::{FirewallError, build_firewall_error};
use hashing_port::error::{HashingError, build_hashing_error};
use idempotency_store_port::error::{IdempotencyStoreError, build_idempotency_store_error};
use identity_port::error::{IdentityError, build_identity_error};
use ingest_port::error::{IngestError, build_ingest_error};
use install_stage_port::declaration::InstallStageInnerFamilyKind;
use install_stage_port::error::InstallStageDisposition;
use ipc_port::error::{IpcError, build_ipc_error};
use kdf_port::error::{KdfError, build_kdf_error};
use lifecycle_port::error::{LifecycleError, build_lifecycle_error};
use package_host_port::error::{PackageHostError, build_package_host_error};
use pairing_stage_port::error::{PairingStageError, build_pairing_stage_error};
use payment_port::error::{PaymentError, build_payment_refusal_error};
use platform_paths_port::error::{PlatformPathsError, build_platform_paths_error};
use publisher_proof_port::error::{PublisherProofError, build_publisher_proof_refusal_error};
use redirect_port::error::{RedirectError, build_redirect_error};
use seed_host_port::error::{SeedHostError, build_seed_host_error};
use signature_port::error::{SignatureError, build_signature_error};
use storage_port::error::{StorageError, build_storage_error};
use submission_port::error::{SubmissionError, build_submission_error};
use transport_port::error::{TransportError, build_transport_error};
use wallet_port::error::{WalletError, build_wallet_error};

use super::InstallCoordinatorInnerError;

fn all_32_confined_inner_errors() -> Vec<InstallCoordinatorInnerError> {
    vec![
        InstallCoordinatorInnerError::from(build_platform_paths_error(Default::default())),
        InstallCoordinatorInnerError::from(build_ipc_error(Default::default())),
        InstallCoordinatorInnerError::from(build_artifact_verifier_error(Default::default())),
        InstallCoordinatorInnerError::from(build_lifecycle_error(Default::default())),
        InstallCoordinatorInnerError::from(build_credential_store_error(Default::default())),
        InstallCoordinatorInnerError::from(build_firewall_error(Default::default())),
        InstallCoordinatorInnerError::from(build_redirect_error(Default::default())),
        InstallCoordinatorInnerError::from(build_cas_error(Default::default())),
        InstallCoordinatorInnerError::from(build_package_host_error(Default::default())),
        InstallCoordinatorInnerError::from(build_ingest_error(Default::default())),
        InstallCoordinatorInnerError::from(build_custody_error(Default::default())),
        InstallCoordinatorInnerError::from(build_pairing_stage_error(Default::default())),
        InstallCoordinatorInnerError::from(build_wallet_error(Default::default())),
        InstallCoordinatorInnerError::from(build_identity_error(Default::default())),
        InstallCoordinatorInnerError::from(build_payment_refusal_error(Default::default())),
        InstallCoordinatorInnerError::from(build_submission_error(Default::default())),
        InstallCoordinatorInnerError::from(build_publisher_proof_refusal_error(Default::default())),
        InstallCoordinatorInnerError::from(build_claim_verifier_error(Default::default())),
        InstallCoordinatorInnerError::from(build_chain_error(Default::default())),
        InstallCoordinatorInnerError::from(build_storage_error(Default::default())),
        InstallCoordinatorInnerError::from(build_transport_error(Default::default())),
        InstallCoordinatorInnerError::from(build_discovery_error(Default::default())),
        InstallCoordinatorInnerError::from(build_seed_host_error(Default::default())),
        InstallCoordinatorInnerError::from(build_hashing_error(Default::default())),
        InstallCoordinatorInnerError::from(build_kdf_error(Default::default())),
        InstallCoordinatorInnerError::from(build_signature_error(Default::default())),
        InstallCoordinatorInnerError::from(build_chain_forms_error(Default::default())),
        InstallCoordinatorInnerError::from(build_envelope_error(Default::default())),
        InstallCoordinatorInnerError::from(build_entropy_error(Default::default())),
        InstallCoordinatorInnerError::from(build_filesystem_error(Default::default())),
        InstallCoordinatorInnerError::from(build_idempotency_store_error(Default::default())),
        InstallCoordinatorInnerError::from(build_at_rest_cipher_error(Default::default())),
    ]
}

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, XA-04, BRANCH-INNER-ERROR-FAMILY-MAPPING, BRANCH-INNER-ERROR-DISPOSITION-PROJECTION, BRANCH-INNER-ERROR-SOURCE-AND-DISPLAY
/// Contract: all `32` `InstallCoordinatorInnerError` variants map 1-to-1 onto `InstallStageInnerFamilyKind::ALL`, project valid `InstallStageDisposition`, surface `Some(inner)` from `Error::source`, and include `inner_family().name()` in redacted `Display` output.
/// Arrange: one `InstallCoordinatorInnerError` for every one of the `32` declared inner families in `InstallStageInnerFamilyKind::ALL` order.
/// Act: inspect `inner_family()`, `disposition()`, `Error::source()`, and `Display` across all `32` confined errors.
/// Assert: families match `InstallStageInnerFamilyKind::ALL` verbatim, every disposition is a declared `InstallStageDisposition`, every `source()` is `Some`, and every `Display` contains the family's canonical name.
#[test]
fn all_32_inner_errors_map_family_disposition_source_and_display() {
    // Arrange
    let errors = all_32_confined_inner_errors();

    // Act
    let families: Vec<InstallStageInnerFamilyKind> = errors
        .iter()
        .map(InstallCoordinatorInnerError::inner_family)
        .collect();
    let dispositions: Vec<InstallStageDisposition> = errors
        .iter()
        .map(InstallCoordinatorInnerError::disposition)
        .collect();
    let all_have_source = errors.iter().all(|err| err.source().is_some());
    let all_displays_include_family = errors
        .iter()
        .all(|err| err.to_string().contains(err.inner_family().name()));

    // Assert
    assert_eq!(families, InstallStageInnerFamilyKind::ALL);
    assert_eq!(dispositions.len(), InstallStageInnerFamilyKind::ALL.len());
    for disposition in dispositions {
        assert!(InstallStageDisposition::ALL.contains(&disposition));
    }
    assert!(all_have_source);
    assert!(all_displays_include_family);
} // all_32_inner_errors_map_family_disposition_source_and_display

/// Covers: XA-04, BRANCH-INNER-ERROR-DISPOSITION-PROJECTION
/// Contract: `InstallCoordinatorInnerError::disposition()` projects all four inner `<Family>Disposition` arms identically onto `InstallStageDisposition`.
/// Arrange: four `EntropyError` instances covering `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`.
/// Act: wrap each in `InstallCoordinatorInnerError` via `From` and call `disposition()`.
/// Assert: every arm projects onto the matching `InstallStageDisposition` variant.
#[test]
fn inner_error_disposition_projects_all_four_arms() {
    // Arrange
    let cases = [
        (
            EntropyDisposition::ValueRefusal,
            InstallStageDisposition::ValueRefusal,
        ),
        (
            EntropyDisposition::PreEffectFailure,
            InstallStageDisposition::PreEffectFailure,
        ),
        (
            EntropyDisposition::SettledPostEffectFailure,
            InstallStageDisposition::SettledPostEffectFailure,
        ),
        (
            EntropyDisposition::AmbiguousInFlightFailure,
            InstallStageDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let results: Vec<(InstallStageDisposition, InstallStageDisposition)> = cases
        .into_iter()
        .map(|(inner_disp, expected_stage_disp)| {
            let confined = InstallCoordinatorInnerError::from(EntropyError::from_refusal_detail(
                EntropyRefusalParams {
                    disposition: inner_disp,
                    detail: EntropyRefusalDetail::LiveLeaseConflict,
                },
            ));
            (confined.disposition(), expected_stage_disp)
        })
        .collect();

    // Assert
    for (projected, expected_stage_disp) in results {
        assert_eq!(projected, expected_stage_disp);
    }
} // inner_error_disposition_projects_all_four_arms

/// Covers: XA-04, BRANCH-INNER-ERROR-DOWNCAST-MATCH, BRANCH-INNER-ERROR-DOWNCAST-MISMATCH
/// Contract: `InstallCoordinatorInnerError::downcast_ref::<E>()` returns `Some(&E)` when `E` matches the confined inner error type and `None` on type mismatch.
/// Arrange: confined inner errors spanning representative families across all eight inner port groups.
/// Act: call `downcast_ref` with both the matching concrete inner error type and a distinct inner error type.
/// Assert: matching downcasts return `Some` and mismatched downcasts return `None`.
#[test]
fn inner_error_downcast_ref_matches_exact_type_and_rejects_mismatch() {
    // Arrange
    let platform =
        InstallCoordinatorInnerError::from(build_platform_paths_error(Default::default()));
    let ipc = InstallCoordinatorInnerError::from(build_ipc_error(Default::default()));
    let verifier =
        InstallCoordinatorInnerError::from(build_artifact_verifier_error(Default::default()));
    let lifecycle = InstallCoordinatorInnerError::from(build_lifecycle_error(Default::default()));
    let cred = InstallCoordinatorInnerError::from(build_credential_store_error(Default::default()));
    let firewall = InstallCoordinatorInnerError::from(build_firewall_error(Default::default()));
    let redirect = InstallCoordinatorInnerError::from(build_redirect_error(Default::default()));
    let cas = InstallCoordinatorInnerError::from(build_cas_error(Default::default()));
    let pkg = InstallCoordinatorInnerError::from(build_package_host_error(Default::default()));
    let ingest = InstallCoordinatorInnerError::from(build_ingest_error(Default::default()));
    let custody = InstallCoordinatorInnerError::from(build_custody_error(Default::default()));
    let pairing = InstallCoordinatorInnerError::from(build_pairing_stage_error(Default::default()));
    let wallet = InstallCoordinatorInnerError::from(build_wallet_error(Default::default()));
    let identity = InstallCoordinatorInnerError::from(build_identity_error(Default::default()));
    let payment =
        InstallCoordinatorInnerError::from(build_payment_refusal_error(Default::default()));
    let submission = InstallCoordinatorInnerError::from(build_submission_error(Default::default()));
    let proof =
        InstallCoordinatorInnerError::from(build_publisher_proof_refusal_error(Default::default()));
    let claim = InstallCoordinatorInnerError::from(build_claim_verifier_error(Default::default()));
    let chain = InstallCoordinatorInnerError::from(build_chain_error(Default::default()));
    let storage = InstallCoordinatorInnerError::from(build_storage_error(Default::default()));
    let transport = InstallCoordinatorInnerError::from(build_transport_error(Default::default()));
    let discovery = InstallCoordinatorInnerError::from(build_discovery_error(Default::default()));
    let seed = InstallCoordinatorInnerError::from(build_seed_host_error(Default::default()));
    let hashing = InstallCoordinatorInnerError::from(build_hashing_error(Default::default()));
    let kdf = InstallCoordinatorInnerError::from(build_kdf_error(Default::default()));
    let sig = InstallCoordinatorInnerError::from(build_signature_error(Default::default()));
    let forms = InstallCoordinatorInnerError::from(build_chain_forms_error(Default::default()));
    let env = InstallCoordinatorInnerError::from(build_envelope_error(Default::default()));
    let entropy = InstallCoordinatorInnerError::from(build_entropy_error(Default::default()));
    let fs = InstallCoordinatorInnerError::from(build_filesystem_error(Default::default()));
    let idem =
        InstallCoordinatorInnerError::from(build_idempotency_store_error(Default::default()));
    let cipher = InstallCoordinatorInnerError::from(build_at_rest_cipher_error(Default::default()));

    // Act
    let matches = [
        platform.downcast_ref::<PlatformPathsError>().is_some(),
        ipc.downcast_ref::<IpcError>().is_some(),
        verifier.downcast_ref::<ArtifactVerifierError>().is_some(),
        lifecycle.downcast_ref::<LifecycleError>().is_some(),
        cred.downcast_ref::<CredentialStoreError>().is_some(),
        firewall.downcast_ref::<FirewallError>().is_some(),
        redirect.downcast_ref::<RedirectError>().is_some(),
        cas.downcast_ref::<CasError>().is_some(),
        pkg.downcast_ref::<PackageHostError>().is_some(),
        ingest.downcast_ref::<IngestError>().is_some(),
        custody.downcast_ref::<CustodyError>().is_some(),
        pairing.downcast_ref::<PairingStageError>().is_some(),
        wallet.downcast_ref::<WalletError>().is_some(),
        identity.downcast_ref::<IdentityError>().is_some(),
        payment.downcast_ref::<PaymentError>().is_some(),
        submission.downcast_ref::<SubmissionError>().is_some(),
        proof.downcast_ref::<PublisherProofError>().is_some(),
        claim.downcast_ref::<ClaimVerifierError>().is_some(),
        chain.downcast_ref::<ChainError>().is_some(),
        storage.downcast_ref::<StorageError>().is_some(),
        transport.downcast_ref::<TransportError>().is_some(),
        discovery.downcast_ref::<DiscoveryError>().is_some(),
        seed.downcast_ref::<SeedHostError>().is_some(),
        hashing.downcast_ref::<HashingError>().is_some(),
        kdf.downcast_ref::<KdfError>().is_some(),
        sig.downcast_ref::<SignatureError>().is_some(),
        forms.downcast_ref::<ChainFormsError>().is_some(),
        env.downcast_ref::<EnvelopeError>().is_some(),
        entropy.downcast_ref::<EntropyError>().is_some(),
        fs.downcast_ref::<FilesystemError>().is_some(),
        idem.downcast_ref::<IdempotencyStoreError>().is_some(),
        cipher.downcast_ref::<AtRestCipherError>().is_some(),
    ];
    let mismatches = [
        platform.downcast_ref::<IpcError>().is_none(),
        entropy.downcast_ref::<FilesystemError>().is_none(),
        cipher.downcast_ref::<EntropyError>().is_none(),
    ];

    // Assert
    assert!(matches.into_iter().all(|matched| matched));
    assert!(mismatches.into_iter().all(|mismatched| mismatched));
} // inner_error_downcast_ref_matches_exact_type_and_rejects_mismatch
