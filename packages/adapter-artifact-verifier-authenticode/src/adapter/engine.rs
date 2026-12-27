//! Private Authenticode PKCS#7, `SHA-512`, `ECDSA P-256`, `ML-DSA-87`, RFC 3161 countersignature, and bounded retry/deadline verification engine confined inside [`super`] (`S30@v2`).

#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering;
use std::time::Duration;

use artifact_verifier_port::declaration::{ArtifactProvenanceBundleView, SignedArtifactBundleView};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier as FipsVerifier};
use p256::ecdsa::{
    Signature as P256Signature, VerifyingKey as P256VerifyingKey,
    signature::Verifier as P256Verifier,
};
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{
    AuthenticodeCryptoDetail, AuthenticodeTimestampDetail, AuthenticodeTrustDetail,
    AuthenticodeVerifierFailure,
};
use crate::settings::{
    AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU, AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE,
    AuthenticodeVerifierSettings, MIN_AUTHENTICODE_CERT_CHAIN_DEPTH,
    MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
};

use super::interface::{
    AUTHENTICODE_VERIFIER_TELEMETRY_TARGET, AuthenticodeEngineMode, AuthenticodeVerificationEngine,
};
use super::wire::{
    AUTHENTICODE_SPC_SIGNING_CONTEXT, CERT_E_EXPIRED, CERT_E_REVOKED, PKCS7_DIGEST_ALG_SHA512,
    PKCS7_EKU_CODE_SIGNING_BIT, PKCS7_ENVELOPE_MAGIC, PKCS7_STATUS_BAD_DIGEST,
    PKCS7_STATUS_EXPIRED_OR_NOT_YET_VALID, PKCS7_STATUS_GOOD, PKCS7_STATUS_NO_SIGNATURE,
    PKCS7_STATUS_REVOKED, PKCS7_STATUS_SUBJECT_NOT_TRUSTED, RFC3161_MISSING_MAGIC,
    RFC3161_TOKEN_EXACT_BYTES, RFC3161_TOKEN_MAGIC, RFC3161_TSA_TRUSTED_BIT, SpcTranscriptParams,
    TRUST_E_BAD_DIGEST, TRUST_E_SUBJECT_NOT_TRUSTED, WINTRUST_E_NOSIGNATURE,
    build_spc_signing_transcript, compute_public_key_commitment, compute_rfc3161_imprint_digest,
};

impl AuthenticodeVerificationEngine {
    pub(super) async fn verify_bounded(
        &self,
        settings: &AuthenticodeVerifierSettings,
        bundle_view: &SignedArtifactBundleView,
        provenance_view: &ArtifactProvenanceBundleView,
    ) -> Result<(), AuthenticodeVerifierFailure> {
        let deadline_millis = settings.call_deadline_millis();
        let deadline = Duration::from_millis(deadline_millis);
        match tokio::time::timeout(
            deadline,
            self.run_with_bounded_retries(settings, bundle_view, provenance_view),
        )
        .await
        {
            Ok(result) => result,
            Err(_elapsed) => {
                tracing::warn!(
                    target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
                    disposition = "pre_effect_failure",
                    governing_setting = "call_deadline_millis",
                    call_deadline_millis = deadline_millis,
                    "authenticode verification deadline exceeded"
                );
                Err(AuthenticodeVerifierFailure::VerificationDeadlineExceeded { deadline_millis })
            }
        }
    }

    async fn run_with_bounded_retries(
        &self,
        settings: &AuthenticodeVerifierSettings,
        bundle_view: &SignedArtifactBundleView,
        provenance_view: &ArtifactProvenanceBundleView,
    ) -> Result<(), AuthenticodeVerifierFailure> {
        let max_retries = settings.max_retry_attempts();
        let mut attempt: u8 = 0;
        loop {
            match self
                .attempt_once(settings, bundle_view, provenance_view)
                .await
            {
                Ok(()) => return Ok(()),
                Err(failure) => {
                    let is_transient = matches!(
                        failure,
                        AuthenticodeVerifierFailure::TrustProviderUnavailable { .. }
                            | AuthenticodeVerifierFailure::RevocationCheckUnavailable { .. }
                    );
                    if !is_transient {
                        return Err(failure);
                    }
                    if attempt >= max_retries {
                        let governing_setting = if matches!(
                            failure,
                            AuthenticodeVerifierFailure::RevocationCheckUnavailable { .. }
                        ) {
                            "revocation_check_mode"
                        } else {
                            "max_retry_attempts"
                        };
                        tracing::warn!(
                            target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
                            disposition = "pre_effect_failure",
                            governing_setting = governing_setting,
                            max_retry_attempts = max_retries,
                            revocation_check_mode = settings.revocation_check_mode().name(),
                            "authenticode transient verification failure exhausted retry budget"
                        );
                        return Err(failure);
                    }
                    let base = settings
                        .retry_base_backoff_millis()
                        .unwrap_or(MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS);
                    let max_backoff = settings.retry_max_backoff_millis().unwrap_or(base);
                    let shift = u32::from(attempt);
                    let multiplier = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
                    let backoff_millis = base.saturating_mul(multiplier).min(max_backoff);
                    tracing::warn!(
                        target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
                        retry_attempt = attempt.saturating_add(1),
                        max_retry_attempts = max_retries,
                        retry_base_backoff_millis = base,
                        retry_max_backoff_millis = max_backoff,
                        "retrying transient authenticode verification failure"
                    );
                    tokio::time::sleep(Duration::from_millis(backoff_millis)).await;
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    async fn attempt_once(
        &self,
        settings: &AuthenticodeVerifierSettings,
        bundle_view: &SignedArtifactBundleView,
        provenance_view: &ArtifactProvenanceBundleView,
    ) -> Result<(), AuthenticodeVerifierFailure> {
        match &self.mode {
            AuthenticodeEngineMode::Operational => {
                verify_pkcs7_and_countersignature(settings, bundle_view, provenance_view)
            }
            #[cfg(any(test, feature = "test-support"))]
            AuthenticodeEngineMode::HostPlatformNotWindows => {
                Err(AuthenticodeVerifierFailure::HostPlatformNotWindows)
            }
            #[cfg(any(test, feature = "test-support"))]
            AuthenticodeEngineMode::TrustProviderUnavailable {
                os_error_code,
                remaining_failures,
            } => {
                if consume_fault_budget(remaining_failures) {
                    Err(AuthenticodeVerifierFailure::TrustProviderUnavailable {
                        os_error_code: *os_error_code,
                    })
                } else {
                    verify_pkcs7_and_countersignature(settings, bundle_view, provenance_view)
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            AuthenticodeEngineMode::RevocationCheckUnavailable {
                os_error_code,
                remaining_failures,
            } => {
                if consume_fault_budget(remaining_failures) {
                    Err(AuthenticodeVerifierFailure::RevocationCheckUnavailable {
                        os_error_code: *os_error_code,
                    })
                } else {
                    verify_pkcs7_and_countersignature(settings, bundle_view, provenance_view)
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            AuthenticodeEngineMode::VerificationDeadlineExceeded => {
                let over_deadline = settings.call_deadline_millis().saturating_add(1_000);
                tokio::time::sleep(Duration::from_millis(over_deadline)).await;
                Err(AuthenticodeVerifierFailure::VerificationDeadlineExceeded {
                    deadline_millis: settings.call_deadline_millis(),
                })
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn consume_fault_budget(remaining: &std::sync::atomic::AtomicU8) -> bool {
    let current = remaining.load(Ordering::Acquire);
    if current == 0 {
        return false;
    }
    if current == u8::MAX {
        return true;
    }
    let _ = remaining.compare_exchange(
        current,
        current.saturating_sub(1),
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    true
}

fn verify_pkcs7_and_countersignature(
    settings: &AuthenticodeVerifierSettings,
    bundle_view: &SignedArtifactBundleView,
    provenance_view: &ArtifactProvenanceBundleView,
) -> Result<(), AuthenticodeVerifierFailure> {
    let raw = bundle_view.signature_bundle_bytes.as_slice();
    if raw.len() < 80 || &raw[..6] != PKCS7_ENVELOPE_MAGIC {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::MalformedPkcs7Container,
        });
    }
    let digest_alg = raw[6];
    let eku_flags = raw[7];
    let chain_depth = raw[8];
    let revocation_status = raw[9];
    if digest_alg != PKCS7_DIGEST_ALG_SHA512 {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::UnsupportedDigestAlgorithm,
        });
    }
    if AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU && (eku_flags & PKCS7_EKU_CODE_SIGNING_BIT) == 0 {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::CodeSigningEkuAbsent,
        });
    }
    if chain_depth < MIN_AUTHENTICODE_CERT_CHAIN_DEPTH
        || chain_depth > settings.max_certificate_chain_depth()
    {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::CertificateChainUntrusted,
        });
    }
    check_win_verify_trust_status(revocation_status)?;

    let embedded_digest = &raw[10..74];
    if !bool::from(embedded_digest.ct_eq(&bundle_view.artifact_sha512_digest)) {
        return Err(AuthenticodeVerifierFailure::ArtifactDigestMismatch);
    }
    let scheme_wire_code = u16::from_be_bytes([raw[74], raw[75]]);
    if scheme_wire_code != bundle_view.signer_scheme.wire_code() {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
        });
    }
    let pk_len = usize::from(u16::from_be_bytes([raw[76], raw[77]]));
    let pk_end =
        78_usize
            .checked_add(pk_len)
            .ok_or(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                detail: AuthenticodeCryptoDetail::MalformedPkcs7Container,
            })?;
    let sig_len_end =
        pk_end
            .checked_add(2)
            .ok_or(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                detail: AuthenticodeCryptoDetail::MalformedPkcs7Container,
            })?;
    if raw.len() < sig_len_end {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::MalformedPkcs7Container,
        });
    }
    let pk_bytes = Zeroizing::new(raw[78..pk_end].to_vec());
    let sig_len = usize::from(u16::from_be_bytes([
        raw[pk_end],
        raw[pk_end.saturating_add(1)],
    ]));
    let sig_end = sig_len_end.checked_add(sig_len).ok_or(
        AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::MalformedPkcs7Container,
        },
    )?;
    if raw.len() != sig_end {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::MalformedPkcs7Container,
        });
    }
    let sig_bytes = Zeroizing::new(raw[sig_len_end..sig_end].to_vec());

    let computed_commitment = compute_public_key_commitment(bundle_view.signer_scheme, &pk_bytes)
        .ok_or(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
        detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
    })?;
    if !bool::from(computed_commitment.ct_eq(&bundle_view.signer_key_commitment)) {
        return Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
        });
    }

    let transcript = build_spc_signing_transcript(&SpcTranscriptParams {
        target_os: bundle_view.target_os,
        target_arch: bundle_view.target_arch,
        artifact_role: bundle_view.artifact_role,
        update_channel: bundle_view.update_channel,
        release_version: bundle_view.release_version,
        artifact_byte_length: bundle_view.artifact_byte_length,
        artifact_sha512_digest: bundle_view.artifact_sha512_digest,
        signer_scheme: bundle_view.signer_scheme,
        signer_key_commitment: bundle_view.signer_key_commitment,
    });
    verify_signature_bytes(
        bundle_view.signer_scheme,
        &pk_bytes,
        &transcript,
        &sig_bytes,
    )?;
    verify_rfc3161_countersignature(settings, provenance_view, &sig_bytes)
}

fn check_win_verify_trust_status(status: u8) -> Result<(), AuthenticodeVerifierFailure> {
    match status {
        PKCS7_STATUS_GOOD => Ok(()),
        PKCS7_STATUS_REVOKED => Err(AuthenticodeVerifierFailure::WinVerifyTrustRefused {
            trust_status_code: CERT_E_REVOKED,
            detail: AuthenticodeTrustDetail::CertificateRevoked,
        }),
        PKCS7_STATUS_EXPIRED_OR_NOT_YET_VALID => {
            Err(AuthenticodeVerifierFailure::WinVerifyTrustRefused {
                trust_status_code: CERT_E_EXPIRED,
                detail: AuthenticodeTrustDetail::CertificateExpiredOrNotYetValid,
            })
        }
        PKCS7_STATUS_SUBJECT_NOT_TRUSTED => {
            Err(AuthenticodeVerifierFailure::WinVerifyTrustRefused {
                trust_status_code: TRUST_E_SUBJECT_NOT_TRUSTED,
                detail: AuthenticodeTrustDetail::SubjectNotTrusted,
            })
        }
        PKCS7_STATUS_NO_SIGNATURE => Err(AuthenticodeVerifierFailure::WinVerifyTrustRefused {
            trust_status_code: WINTRUST_E_NOSIGNATURE,
            detail: AuthenticodeTrustDetail::NoSignaturePresent,
        }),
        PKCS7_STATUS_BAD_DIGEST => Err(AuthenticodeVerifierFailure::WinVerifyTrustRefused {
            trust_status_code: TRUST_E_BAD_DIGEST,
            detail: AuthenticodeTrustDetail::BadDigest,
        }),
        _ => Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::MalformedPkcs7Container,
        }),
    }
}

fn verify_signature_bytes(
    scheme: SignatureSchemeId,
    pk_bytes: &[u8],
    transcript: &[u8],
    sig_bytes: &[u8],
) -> Result<(), AuthenticodeVerifierFailure> {
    match scheme {
        SignatureSchemeId::EcdsaP256 => {
            let vk = P256VerifyingKey::from_sec1_bytes(pk_bytes).map_err(|_| {
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
                }
            })?;
            let sig = P256Signature::from_slice(sig_bytes).map_err(|_| {
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
                }
            })?;
            vk.verify(transcript, &sig).map_err(|_| {
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
                }
            })
        }
        SignatureSchemeId::MlDsa87 => {
            let pk_array: [u8; ML_DSA_87_PUBLIC_KEY_BYTES] = pk_bytes.try_into().map_err(|_| {
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
                }
            })?;
            let sig_array: [u8; ML_DSA_87_SIGNATURE_BYTES] =
                sig_bytes.try_into().map_err(|_| {
                    AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                        detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
                    }
                })?;
            let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_array).map_err(|_| {
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
                }
            })?;
            if pk.verify(transcript, &sig_array, AUTHENTICODE_SPC_SIGNING_CONTEXT) {
                Ok(())
            } else {
                Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
                })
            }
        }
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP384 => Err(AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
        }),
    }
}

fn verify_rfc3161_countersignature(
    settings: &AuthenticodeVerifierSettings,
    provenance_view: &ArtifactProvenanceBundleView,
    sig_bytes: &[u8],
) -> Result<(), AuthenticodeVerifierFailure> {
    let raw = provenance_view.provenance_payload_bytes.as_slice();
    if AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE
        && (raw == RFC3161_MISSING_MAGIC || raw == b"\x00")
    {
        return Err(
            AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                detail: AuthenticodeTimestampDetail::MissingCountersignature,
            },
        );
    }
    if raw.len() != RFC3161_TOKEN_EXACT_BYTES || &raw[..6] != RFC3161_TOKEN_MAGIC {
        return Err(
            AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                detail: AuthenticodeTimestampDetail::MalformedRfc3161Token,
            },
        );
    }
    let tsa_flags = raw[6];
    if (tsa_flags & RFC3161_TSA_TRUSTED_BIT) == 0 {
        return Err(
            AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                detail: AuthenticodeTimestampDetail::UntrustedTimestampAuthority,
            },
        );
    }
    let token_ts = u64::from_be_bytes([
        raw[7], raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14],
    ]);
    let max_skew_millis = settings
        .max_countersignature_clock_skew_seconds()
        .saturating_mul(1_000);
    if token_ts == 0 || token_ts.abs_diff(provenance_view.signed_at_unix_millis) > max_skew_millis {
        return Err(
            AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                detail: AuthenticodeTimestampDetail::MalformedRfc3161Token,
            },
        );
    }
    let expected_imprint = compute_rfc3161_imprint_digest(sig_bytes);
    if !bool::from(raw[15..79].ct_eq(&expected_imprint)) {
        return Err(
            AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                detail: AuthenticodeTimestampDetail::ImprintDigestMismatch,
            },
        );
    }
    Ok(())
}
