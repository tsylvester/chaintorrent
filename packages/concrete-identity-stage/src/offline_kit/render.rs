//! Zero-secret WCAG 2.2 AA companion-sheet and encrypted paper QR kit renderers with `IC-10` UTF-8 CLI parity for [`super`].

use std::fmt::Write as _;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams, HashingByteInputForm,
    HashingByteInputProduct, HashingByteInputProductConstructorParams, HashingByteInputRole,
    HashingByteInputView, HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams,
    HashingIdentifier, HashingInput, HashingOutput, HashingSecurityTier, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};

use crate::error::{IdentityLifecycleError, OfflineKitRefusal};
use crate::recovery_bundle::{AdmittedRecoveryBundle, parse_and_admit_recovery_bundle_json};

use super::bech32m::encode_chunked_bech32m_lines;
use super::identifiers::reject_plaintext_seed_export;
use super::interface::{
    COMPANION_SHEET_ANTI_RESET_WARNING, COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER,
    CompanionSheetRenderParams, CompanionSheetWithFingerprintParams,
    EncryptedPaperQrKitRenderParams, MAX_COMPANION_SHEET_HTML_BYTES,
    MAX_COMPANION_SHEET_LABEL_BYTES, MAX_COMPANION_SHEET_TEXT_BYTES,
    OFFLINE_KIT_BUNDLE_FINGERPRINT_DOMAIN, OfflineKitCompanionSheetPureReturn,
    OfflineKitCompanionSheetReturn, OfflineKitEncryptedPaperQrReturn, OfflineKitHashDeps,
    OfflineKitKind, RenderedCompanionSheet, RenderedEncryptedPaperQrKit,
};
use super::qr_record::encode_encrypted_paper_qr_record;

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";
const HASHING_BUNDLE_MAX_PAYLOAD_BYTES: u32 = 65_536_u32;

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let hi = usize::from(byte >> 4_u8);
        let lo = usize::from(byte & 0x0f_u8);
        if let Some(&d) = LOWERCASE_HEX_DIGITS.get(hi) {
            out.push(char::from(d));
        }
        if let Some(&d) = LOWERCASE_HEX_DIGITS.get(lo) {
            out.push(char::from(d));
        }
    }
    out
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn validate_storage_label(storage_label: Option<&str>) -> Result<Option<&str>, OfflineKitRefusal> {
    let Some(label) = storage_label else {
        return Ok(None);
    };
    if label.trim().is_empty()
        || label.len() > MAX_COMPANION_SHEET_LABEL_BYTES
        || label.bytes().any(|b| b < 0x20_u8 || b == 0x7F_u8)
    {
        return Err(OfflineKitRefusal::CompanionSheetRenderFailed);
    }
    Ok(Some(label))
}

fn compute_bundle_fingerprint(
    hashing_deps: &HashingCallDeps,
    bundle: &AdmittedRecoveryBundle,
    canonical_bundle_json: &[u8],
) -> Result<[u8; BYTES64_DIGEST_BYTE_LENGTH], IdentityLifecycleError> {
    let issued_at_unix_millis = bundle
        .header()
        .created_at_utc_secs()
        .saturating_mul(1_000_u64)
        .max(MIN_ISSUED_AT_UNIX_MILLIS);
    let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
        correlation_id: *bundle.key_commitment(),
        stage_identity_digest: *bundle.header().handshake_commitment(),
        issued_at_unix_millis,
    })
    .map_err(|_| {
        IdentityLifecycleError::OfflineKit(OfflineKitRefusal::CompanionSheetRenderFailed)
    })?;

    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: OFFLINE_KIT_BUNDLE_FINGERPRINT_DOMAIN.to_vec(),
    })
    .map_err(|_| {
        IdentityLifecycleError::OfflineKit(OfflineKitRefusal::CompanionSheetRenderFailed)
    })?;

    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes: HASHING_BUNDLE_MAX_PAYLOAD_BYTES,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::DomainMessage,
            payload_bytes: canonical_bundle_json.to_vec(),
        },
    })
    .map_err(|_| {
        IdentityLifecycleError::OfflineKit(OfflineKitRefusal::CompanionSheetRenderFailed)
    })?;

    let output = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(byte_input),
            }),
        },
    )
    .map_err(|err| IdentityLifecycleError::Hashing(Box::new(err)))?;

    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(digest_product),
    } = output
    else {
        return Err(IdentityLifecycleError::OfflineKit(
            OfflineKitRefusal::CompanionSheetRenderFailed,
        ));
    };

    let decoded = digest_product
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: HashingBytes64DigestForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
        })
        .map_err(|_| {
            IdentityLifecycleError::OfflineKit(OfflineKitRefusal::CompanionSheetRenderFailed)
        })?;
    Ok(decoded.view.digest_bytes)
}

fn format_companion_metadata_text(
    bundle: &AdmittedRecoveryBundle,
    fingerprint_hex: &str,
    storage_label: Option<&str>,
) -> String {
    let header = bundle.header();
    let principal_hex = encode_lowercase_hex(header.principal_id());
    let handshake_hex = encode_lowercase_hex(header.handshake_commitment());
    let pq_anchor_hex = encode_lowercase_hex(header.pq_anchor_commitment());
    let label_text = storage_label.unwrap_or("(none)");

    let mut text = String::new();
    let _ = writeln!(text, "ChainTorrent Offline Recovery Companion Sheet");
    let _ = writeln!(text, "Kit Kind: {}", OfflineKitKind::CompanionSheet.name());
    let _ = writeln!(text, "Storage Label: {label_text}");
    let _ = writeln!(text, "Bundle Version: {}", header.bundle_version().name());
    let _ = writeln!(
        text,
        "Principal Form: {}",
        header.principal_id_form().name()
    );
    let _ = writeln!(text, "Principal ID: {principal_hex}");
    let _ = writeln!(text, "CAIP-2 Chain ID: {}", header.caip2_chain_id());
    let _ = writeln!(
        text,
        "Binding Status At Export: {}",
        header.binding_status_at_backup().name()
    );
    let _ = writeln!(
        text,
        "KDF Profile: {}",
        header.kdf_params().kdf_profile().name()
    );
    let _ = writeln!(text, "Cipher Profile: {}", header.cipher_profile().name());
    let _ = writeln!(
        text,
        "Created At UTC Secs: {}",
        header.created_at_utc_secs()
    );
    let _ = writeln!(text, "Handshake Commitment: {handshake_hex}");
    let _ = writeln!(text, "PQ Anchor Commitment: {pq_anchor_hex}");
    let _ = writeln!(text, "Bundle Fingerprint (bytes64): {fingerprint_hex}");
    let _ = writeln!(
        text,
        "Anti-Reset Warning: {COMPANION_SHEET_ANTI_RESET_WARNING}"
    );
    let _ = writeln!(
        text,
        "Storage Checklist: [ ] Verify .ctrecovery.json fingerprint [ ] Store file separately from paper sheet [ ] Test restore before deleting old device"
    );
    let _ = writeln!(
        text,
        "Passphrase Write-In Box: {COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER}"
    );
    text
}

fn format_companion_metadata_html(
    bundle: &AdmittedRecoveryBundle,
    fingerprint_hex: &str,
    storage_label: Option<&str>,
    extra_qr_section: Option<(&str, &str, usize, &[String])>,
) -> String {
    let header = bundle.header();
    let principal_hex = encode_lowercase_hex(header.principal_id());
    let handshake_hex = encode_lowercase_hex(header.handshake_commitment());
    let pq_anchor_hex = encode_lowercase_hex(header.pq_anchor_commitment());
    let label_escaped = escape_html(storage_label.unwrap_or("(none)"));
    let caip2_escaped = escape_html(header.caip2_chain_id());
    let title = if extra_qr_section.is_some() {
        "ChainTorrent Encrypted Paper QR Recovery Kit"
    } else {
        "ChainTorrent Offline Recovery Companion Sheet"
    };
    let kind_name = if extra_qr_section.is_some() {
        OfflineKitKind::EncryptedPaperQr.name()
    } else {
        OfflineKitKind::CompanionSheet.name()
    };

    let mut html = String::new();
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    let _ = write!(html, "<title>{title}</title>");
    html.push_str("<style>@media print{body{color:#000;background:#fff;font-family:sans-serif;}}pre{font-family:monospace;white-space:pre-wrap;}.box{border:2px solid #000;padding:12px;margin:12px 0;}</style></head><body>");
    let _ = write!(html, "<header><h1>{title}</h1></header><main>");
    html.push_str("<section aria-label=\"Public Recovery Metadata\"><dl>");
    let _ = write!(html, "<dt>Kit Kind</dt><dd>{kind_name}</dd>");
    let _ = write!(html, "<dt>Storage Label</dt><dd>{label_escaped}</dd>");
    let _ = write!(
        html,
        "<dt>Bundle Version</dt><dd>{}</dd>",
        header.bundle_version().name()
    );
    let _ = write!(
        html,
        "<dt>Principal Form</dt><dd>{}</dd>",
        header.principal_id_form().name()
    );
    let _ = write!(
        html,
        "<dt>Principal ID</dt><dd><code>{principal_hex}</code></dd>"
    );
    let _ = write!(html, "<dt>CAIP-2 Chain ID</dt><dd>{caip2_escaped}</dd>");
    let _ = write!(
        html,
        "<dt>Binding Status At Export</dt><dd>{}</dd>",
        header.binding_status_at_backup().name()
    );
    let _ = write!(
        html,
        "<dt>KDF Profile</dt><dd>{}</dd>",
        header.kdf_params().kdf_profile().name()
    );
    let _ = write!(
        html,
        "<dt>Cipher Profile</dt><dd>{}</dd>",
        header.cipher_profile().name()
    );
    let _ = write!(
        html,
        "<dt>Created At UTC Secs</dt><dd>{}</dd>",
        header.created_at_utc_secs()
    );
    let _ = write!(
        html,
        "<dt>Handshake Commitment</dt><dd><code>{handshake_hex}</code></dd>"
    );
    let _ = write!(
        html,
        "<dt>PQ Anchor Commitment</dt><dd><code>{pq_anchor_hex}</code></dd>"
    );
    let _ = write!(
        html,
        "<dt>Bundle Fingerprint (bytes64)</dt><dd><code>{fingerprint_hex}</code></dd>"
    );
    html.push_str("</dl></section>");

    if let Some((qr_version, ec_name, payload_bytes, lines)) = extra_qr_section {
        html.push_str("<section aria-label=\"Encrypted Paper QR And Chunked Bech32m\">");
        let _ = write!(
            html,
            "<p>QR Symbol Version: {qr_version} | Error Correction: {ec_name} | Record Bytes: {payload_bytes}</p>"
        );
        html.push_str("<pre aria-label=\"Chunked BIP-350 Bech32m Text Alternative\">");
        for line in lines {
            let _ = writeln!(html, "{line}");
        }
        html.push_str("</pre></section>");
    }

    let _ = write!(
        html,
        "<section aria-label=\"Anti-Reset Warning\"><p role=\"alert\">{COMPANION_SHEET_ANTI_RESET_WARNING}</p></section>"
    );
    html.push_str("<section aria-label=\"Storage Checklist\"><ul><li>Verify .ctrecovery.json fingerprint</li><li>Store encrypted file separately from paper sheet</li><li>Test restore before deleting old device</li></ul></section>");
    let _ = write!(
        html,
        "<section aria-label=\"Blank Analog Passphrase Box\" class=\"box\"><p>{COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER}</p></section>"
    );
    html.push_str("</main></body></html>");
    html
}

/// Pure renderer producing a zero-secret WCAG 2.2 AA `C-KIT-COMPANION-SHEET` with exact `IC-10` UTF-8 CLI parity over an already-admitted bundle and `bytes64` fingerprint (`IW-05`, `IC-10`, `CR-07`).
pub fn render_companion_sheet_with_fingerprint(
    params: CompanionSheetWithFingerprintParams<'_>,
) -> OfflineKitCompanionSheetPureReturn {
    if let Some(secret) = params.forbidden_plaintext_secret {
        reject_plaintext_seed_export(secret)?;
    }
    let validated_label = validate_storage_label(params.storage_label)?;
    let fingerprint_hex = encode_lowercase_hex(&params.bundle_fingerprint);
    let html_document =
        format_companion_metadata_html(params.bundle, &fingerprint_hex, validated_label, None);
    let utf8_cli_text =
        format_companion_metadata_text(params.bundle, &fingerprint_hex, validated_label);

    if html_document.len() > MAX_COMPANION_SHEET_HTML_BYTES
        || utf8_cli_text.len() > MAX_COMPANION_SHEET_TEXT_BYTES
    {
        return Err(OfflineKitRefusal::CompanionSheetRenderFailed);
    }

    Ok(RenderedCompanionSheet {
        kit_kind: OfflineKitKind::CompanionSheet,
        bundle_fingerprint_hex: fingerprint_hex,
        html_document,
        utf8_cli_text,
    })
}

/// Parses `.ctrecovery.json`, computes its `hashing-port` `bytes64` fingerprint, and renders the default zero-secret `C-KIT-COMPANION-SHEET` (`IW-05`, `IC-10`, `CR-07`).
pub fn render_companion_sheet(
    deps: &OfflineKitHashDeps<'_>,
    params: CompanionSheetRenderParams<'_>,
) -> OfflineKitCompanionSheetReturn {
    if let Some(secret) = params.forbidden_plaintext_secret {
        reject_plaintext_seed_export(secret).map_err(IdentityLifecycleError::OfflineKit)?;
    }
    let bundle = parse_and_admit_recovery_bundle_json(params.canonical_bundle_json)
        .map_err(IdentityLifecycleError::RecoveryBundle)?;
    let fingerprint =
        compute_bundle_fingerprint(deps.hashing, &bundle, params.canonical_bundle_json)?;
    render_companion_sheet_with_fingerprint(CompanionSheetWithFingerprintParams {
        bundle: &bundle,
        bundle_fingerprint: fingerprint,
        storage_label: params.storage_label,
        forbidden_plaintext_secret: None,
    })
    .map_err(IdentityLifecycleError::OfflineKit)
}

/// Parses `.ctrecovery.json`, computes its `hashing-port` `bytes64` fingerprint, encodes the QR v12–16 binary record and `<= 65`-char chunked BIP-350 Bech32m lines, and renders `C-KIT-ENCRYPTED-PAPER-QR` (`IW-05`, `IC-10`, `CR-07`, `XA-01`).
pub fn render_encrypted_paper_qr_kit(
    deps: &OfflineKitHashDeps<'_>,
    params: EncryptedPaperQrKitRenderParams<'_>,
) -> OfflineKitEncryptedPaperQrReturn {
    if let Some(secret) = params.forbidden_plaintext_secret {
        reject_plaintext_seed_export(secret).map_err(IdentityLifecycleError::OfflineKit)?;
    }
    let bundle = parse_and_admit_recovery_bundle_json(params.canonical_bundle_json)
        .map_err(IdentityLifecycleError::RecoveryBundle)?;
    let fingerprint =
        compute_bundle_fingerprint(deps.hashing, &bundle, params.canonical_bundle_json)?;
    let validated_label =
        validate_storage_label(params.storage_label).map_err(IdentityLifecycleError::OfflineKit)?;
    let companion_sheet =
        render_companion_sheet_with_fingerprint(CompanionSheetWithFingerprintParams {
            bundle: &bundle,
            bundle_fingerprint: fingerprint,
            storage_label: validated_label,
            forbidden_plaintext_secret: None,
        })
        .map_err(IdentityLifecycleError::OfflineKit)?;

    let qr_record = encode_encrypted_paper_qr_record(&bundle, params.ec_level)
        .map_err(IdentityLifecycleError::OfflineKit)?;
    let bech32m_lines = encode_chunked_bech32m_lines(qr_record.record_bytes())
        .map_err(IdentityLifecycleError::OfflineKit)?;

    let html_document = format_companion_metadata_html(
        &bundle,
        companion_sheet.bundle_fingerprint_hex(),
        validated_label,
        Some((
            qr_record.symbol_version().name(),
            qr_record.ec_level().name(),
            qr_record.record_bytes().len(),
            &bech32m_lines,
        )),
    );

    let mut utf8_cli_text = companion_sheet.utf8_cli_text().to_owned();
    let _ = writeln!(
        utf8_cli_text,
        "Encrypted Paper QR Kit Kind: {}",
        OfflineKitKind::EncryptedPaperQr.name()
    );
    let _ = writeln!(
        utf8_cli_text,
        "QR Symbol Version: {}",
        qr_record.symbol_version().name()
    );
    let _ = writeln!(
        utf8_cli_text,
        "QR Error Correction: {}",
        qr_record.ec_level().name()
    );
    let _ = writeln!(
        utf8_cli_text,
        "QR Record Bytes: {}",
        qr_record.record_bytes().len()
    );
    let _ = writeln!(utf8_cli_text, "Chunked BIP-350 Bech32m Lines:");
    for line in &bech32m_lines {
        let _ = writeln!(utf8_cli_text, "{line}");
    }

    if html_document.len() > MAX_COMPANION_SHEET_HTML_BYTES
        || utf8_cli_text.len() > MAX_COMPANION_SHEET_TEXT_BYTES
    {
        return Err(IdentityLifecycleError::OfflineKit(
            OfflineKitRefusal::CompanionSheetRenderFailed,
        ));
    }

    Ok(RenderedEncryptedPaperQrKit {
        kit_kind: OfflineKitKind::EncryptedPaperQr,
        companion_sheet,
        qr_record,
        bech32m_lines,
        html_document,
        utf8_cli_text,
    })
}
