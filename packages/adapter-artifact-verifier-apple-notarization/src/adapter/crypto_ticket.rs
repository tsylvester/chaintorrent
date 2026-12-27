//! Private Apple Developer ID ticket and stapled notarization receipt JSON parsing and cryptographic verification for [`super`] (`SI-04@v2`, `S30@v2`).

use artifact_verifier_port::declaration::{ArtifactProvenanceBundleView, SignedArtifactBundleView};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::AppleNotarizationFailureDetail;
use crate::settings::{AppleNotarizationVerifierSettings, StapledTicketPolicy};

use super::crypto::{
    CryptoBoundHit, CryptoVerifyError, build_dev_id_signing_transcript,
    build_notary_ticket_transcript, compute_bundle_digest, compute_signer_key_commitment,
    hex_decode, verify_signature_bytes,
};

fn decode_hex_64(text: &str) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let decoded = hex_decode(text)?;
    if decoded.len() != BYTES64_IDENTIFIER_BYTES {
        return None;
    }
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(&decoded);
    Some(out)
}

fn require_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    match map.get(key) {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        )
        | None => None,
    }
}

fn require_bool(map: &Map<String, Value>, key: &str) -> Option<bool> {
    match map.get(key) {
        Some(Value::Bool(b)) => Some(*b),
        Some(
            Value::Null | Value::Number(_) | Value::String(_) | Value::Array(_) | Value::Object(_),
        )
        | None => None,
    }
}

fn require_u64(map: &Map<String, Value>, key: &str) -> Option<u64> {
    match map.get(key) {
        Some(Value::Number(n)) => n.as_u64(),
        Some(
            Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_),
        )
        | None => None,
    }
}

fn require_u8(map: &Map<String, Value>, key: &str) -> Option<u8> {
    let v = require_u64(map, key)?;
    u8::try_from(v).ok()
}

fn verify_developer_id_ticket(
    settings: &AppleNotarizationVerifierSettings,
    bundle_view: &SignedArtifactBundleView,
) -> Result<(), CryptoVerifyError> {
    let parsed: Value =
        serde_json::from_slice(&bundle_view.signature_bundle_bytes).map_err(|_| {
            CryptoVerifyError::without_bound(
                AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
            )
        })?;
    let Value::Object(map) = parsed else {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        ));
    };
    let trusted_root_id = require_str(&map, "trusted_root_id").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    let cert_chain_depth = require_u8(&map, "cert_chain_depth").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    if cert_chain_depth == 0 {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        ));
    }
    let hardened_runtime = require_bool(&map, "hardened_runtime").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    let artifact_sha512_hex = require_str(&map, "artifact_sha512_hex").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    let ticket_artifact_digest = decode_hex_64(artifact_sha512_hex).ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    let signer_scheme_str = require_str(&map, "signer_scheme").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    let public_key_hex = require_str(&map, "public_key_hex").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    let signature_hex = require_str(&map, "signature_hex").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?;
    let public_key_bytes = Zeroizing::new(hex_decode(public_key_hex).ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?);
    let signature_bytes = Zeroizing::new(hex_decode(signature_hex).ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        )
    })?);

    if cert_chain_depth > settings.max_certificate_chain_depth() {
        return Err(CryptoVerifyError::with_bound(
            AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
            CryptoBoundHit::MaxCertificateChainDepth {
                limit: settings.max_certificate_chain_depth(),
                actual: cert_chain_depth,
            },
        ));
    }
    if settings.stapled_ticket_policy() == StapledTicketPolicy::HardenedRuntime && !hardened_runtime
    {
        return Err(CryptoVerifyError::with_bound(
            AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
            CryptoBoundHit::StapledTicketPolicy {
                required: StapledTicketPolicy::HardenedRuntime,
            },
        ));
    }
    if trusted_root_id != settings.trusted_root_id() {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        ));
    }
    if !bool::from(ticket_artifact_digest.ct_eq(&bundle_view.artifact_sha512_digest)) {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::ArtifactSha512DigestMismatch,
        ));
    }
    if signer_scheme_str != bundle_view.signer_scheme.name() {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        ));
    }
    let derived_commitment =
        compute_signer_key_commitment(bundle_view.signer_scheme, &public_key_bytes);
    if !bool::from(derived_commitment.ct_eq(&bundle_view.signer_key_commitment)) {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        ));
    }
    let transcript = build_dev_id_signing_transcript(
        bundle_view,
        trusted_root_id,
        cert_chain_depth,
        hardened_runtime,
    );
    if !verify_signature_bytes(
        bundle_view.signer_scheme,
        &public_key_bytes,
        &signature_bytes,
        &transcript,
    ) {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        ));
    }
    Ok(())
}

fn verify_stapled_notarization_receipt(
    settings: &AppleNotarizationVerifierSettings,
    bundle_view: &SignedArtifactBundleView,
    provenance_view: &ArtifactProvenanceBundleView,
) -> Result<(), CryptoVerifyError> {
    let parsed: Value =
        serde_json::from_slice(&provenance_view.provenance_payload_bytes).map_err(|_| {
            CryptoVerifyError::without_bound(
                AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
            )
        })?;
    let Value::Object(map) = parsed else {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        ));
    };
    let ticket_version = require_u8(&map, "ticket_version").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    if ticket_version == 0 {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        ));
    }
    let trusted_root_id = require_str(&map, "trusted_root_id").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let hardened_runtime = require_bool(&map, "hardened_runtime").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let bundle_digest_hex = require_str(&map, "bundle_digest_hex").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let receipt_bundle_digest = decode_hex_64(bundle_digest_hex).ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let ticket_sequence = require_u64(&map, "ticket_sequence").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let signed_at_unix_millis = require_u64(&map, "signed_at_unix_millis").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let notary_scheme_str = require_str(&map, "notary_scheme").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let notary_scheme = SignatureSchemeId::try_from_name(notary_scheme_str).map_err(|_| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let notary_pk_hex = require_str(&map, "notary_public_key_hex").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let notary_sig_hex = require_str(&map, "notary_signature_hex").ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?;
    let notary_pk_bytes = Zeroizing::new(hex_decode(notary_pk_hex).ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?);
    let notary_sig_bytes = Zeroizing::new(hex_decode(notary_sig_hex).ok_or_else(|| {
        CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        )
    })?);

    if ticket_version < settings.min_notarization_ticket_version() {
        return Err(CryptoVerifyError::with_bound(
            AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
            CryptoBoundHit::MinNotarizationTicketVersion {
                min_version: settings.min_notarization_ticket_version(),
                actual_version: ticket_version,
            },
        ));
    }
    if settings.stapled_ticket_policy() == StapledTicketPolicy::HardenedRuntime && !hardened_runtime
    {
        return Err(CryptoVerifyError::with_bound(
            AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
            CryptoBoundHit::StapledTicketPolicy {
                required: StapledTicketPolicy::HardenedRuntime,
            },
        ));
    }
    if trusted_root_id != settings.trusted_root_id() {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
        ));
    }
    let expected_bundle_digest = compute_bundle_digest(
        &bundle_view.artifact_sha512_digest,
        &bundle_view.signature_bundle_bytes,
    );
    let provenance_matches =
        bool::from(expected_bundle_digest.ct_eq(&provenance_view.bundle_digest));
    let receipt_matches = bool::from(expected_bundle_digest.ct_eq(&receipt_bundle_digest));
    if !provenance_matches || !receipt_matches {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::ProvenanceBundleDigestMismatch,
        ));
    }
    if ticket_sequence != provenance_view.transparency_or_ticket_sequence
        || signed_at_unix_millis != provenance_view.signed_at_unix_millis
    {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
        ));
    }
    let transcript = build_notary_ticket_transcript(
        ticket_version,
        trusted_root_id,
        hardened_runtime,
        &expected_bundle_digest,
        &provenance_view.compatibility_suite_digest,
        signed_at_unix_millis,
        ticket_sequence,
    );
    if !verify_signature_bytes(
        notary_scheme,
        &notary_pk_bytes,
        &notary_sig_bytes,
        &transcript,
    ) {
        return Err(CryptoVerifyError::without_bound(
            AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
        ));
    }
    Ok(())
}

/// Runs full private Apple Developer ID ticket and stapled notarization receipt verification (`SI-04@v2`, `S30@v2`).
pub(super) fn verify_apple_notarization_crypto(
    settings: &AppleNotarizationVerifierSettings,
    bundle_view: &SignedArtifactBundleView,
    provenance_view: &ArtifactProvenanceBundleView,
) -> Result<(), CryptoVerifyError> {
    verify_developer_id_ticket(settings, bundle_view)?;
    verify_stapled_notarization_receipt(settings, bundle_view, provenance_view)?;
    Ok(())
}
