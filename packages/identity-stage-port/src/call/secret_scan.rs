//! Internal `#[cfg(any(test, feature = "test-support"))]` raw-secret byte extraction and diagnostic leak scanning shared by producer and consumer contract runners in [`super`].

use std::error::Error;
use std::fmt::Write as _;

use protocol_products::envelope_and_pop_forms::{WrapCoinsProductReceiptParams, WrapCoinsView};

use crate::declaration::IdentityStageFreshInput;
use crate::error::IdentityStageError;

const MIN_SECRET_LEAK_SCAN_BYTES: usize = 8;

pub(super) fn collect_secret_samples_from_fresh(input: &IdentityStageFreshInput) -> Vec<Vec<u8>> {
    let mut secrets = Vec::new();
    match input {
        IdentityStageFreshInput::BindIdentity(b) => {
            if let Ok(bytes) = b.signed_intent.expose_for_custody() {
                secrets.push(bytes.to_vec());
            }
        }
        IdentityStageFreshInput::RegisterEnvelopeKeys(r) => {
            if let Ok(bytes) = r.signed_intent.expose_for_custody() {
                secrets.push(bytes.to_vec());
            }
        }
        IdentityStageFreshInput::RotatePqKeyCommitment(r) => {
            if let Ok(bytes) = r.signed_intent.expose_for_custody() {
                secrets.push(bytes.to_vec());
            }
        }
        IdentityStageFreshInput::CoordinateQ17gPairing(p) => {
            if let Ok(bytes) = p.recipient_envelope_secret().expose_for_custody() {
                secrets.push(bytes.to_vec());
            }
            secrets.push(p.presence_confirmation().expose_secret_bytes().to_vec());
            if let Ok(view) =
                p.pairwise_wrap_coins()
                    .decode_receipt(WrapCoinsProductReceiptParams {
                        accepted_form: p.pairwise_wrap_coins().form_descriptor(),
                    })
            {
                match view {
                    WrapCoinsView::MlKem1024PairwiseSecretSync(v) => {
                        secrets.push(v.hedged_mlkem_coin_m.expose_secret_bytes().to_vec());
                    }
                    WrapCoinsView::MlKem1024P384PairwiseSecretSync(v) => {
                        secrets.push(v.hedged_mlkem_coin_m.expose_secret_bytes().to_vec());
                        secrets.push(v.p384_ephemeral_scalar.expose_secret_bytes().to_vec());
                    }
                    WrapCoinsView::C12MpCat5AssetMlwe(_)
                    | WrapCoinsView::C12MpCat3AssetMlwe(_)
                    | WrapCoinsView::BonehBoyenBls12_381AssetElGamal(_)
                    | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(_)
                    | WrapCoinsView::BonehBoyenBn254AssetElGamal(_)
                    | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(_)
                    | WrapCoinsView::AlternativeDDualEntitlement(_) => {}
                }
            }
        }
        IdentityStageFreshInput::AdmitDevice(d)
        | IdentityStageFreshInput::RescopeDevice(d)
        | IdentityStageFreshInput::RevokeDevice(d) => {
            if let Ok(bytes) = d.signed_intent.expose_for_custody() {
                secrets.push(bytes.to_vec());
            }
        }
        IdentityStageFreshInput::UpgradeCustodyInPlace(u) => {
            secrets.push(u.custody_secret().expose_secret_bytes().to_vec());
        }
        IdentityStageFreshInput::RotateAuthority(r) => {
            if let Ok(bytes) = r.signed_intent().expose_for_custody() {
                secrets.push(bytes.to_vec());
            }
        }
        IdentityStageFreshInput::PurgeRevokedDeviceLocalState(_)
        | IdentityStageFreshInput::RecoverIdentity(_) => {}
    }
    secrets
}

fn format_hex_pair(bytes: &[u8]) -> (String, String) {
    let mut lower = String::with_capacity(bytes.len().saturating_mul(2));
    let mut upper = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(&mut lower, "{byte:02x}");
        let _ = write!(&mut upper, "{byte:02X}");
    }
    (lower, upper)
}

fn format_decimal_slice_body(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (idx, &byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(&mut out, "{byte}");
    }
    out
}

pub(super) fn contains_leaked_secret_bytes(text: &str, secrets: &[Vec<u8>]) -> bool {
    for secret in secrets {
        if secret.len() < MIN_SECRET_LEAK_SCAN_BYTES {
            continue;
        }
        let (lower_hex, upper_hex) = format_hex_pair(secret);
        if text.contains(&lower_hex) || text.contains(&upper_hex) {
            return true;
        }
        let dec_body = format_decimal_slice_body(secret);
        if text.contains(&dec_body) {
            return true;
        }
        if let Ok(utf8) = std::str::from_utf8(secret)
            && utf8.bytes().all(|b| (0x21..=0x7E).contains(&b))
            && text.contains(utf8)
        {
            return true;
        }
    }
    false
}

pub(super) fn error_diagnostics_leak_secrets(
    err: &IdentityStageError,
    secrets: &[Vec<u8>],
) -> bool {
    let outer_debug = format!("{err:?}");
    let outer_display = err.to_string();
    if contains_leaked_secret_bytes(&outer_debug, secrets)
        || contains_leaked_secret_bytes(&outer_display, secrets)
    {
        return true;
    }
    if let Some(source) = err.source() {
        let source_debug = format!("{source:?}");
        let source_display = source.to_string();
        if contains_leaked_secret_bytes(&source_debug, secrets)
            || contains_leaked_secret_bytes(&source_display, secrets)
        {
            return true;
        }
    }
    false
}
