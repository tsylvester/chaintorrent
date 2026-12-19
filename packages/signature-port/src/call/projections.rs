//! Secret-free `Debug` formatting on [`SignatureCallDeps`], form projections and single-use recovery on [`SignatureCallInput`] and [`SignatureCallOutput`], pre-dispatch slot-form checks, and structured `tracing` outcome telemetry (`CR-03`, `LC08`, `S40`, `X33`).

use std::fmt::{Debug, Formatter};

use protocol_products::intent_and_voucher_forms::signature_byte_bounds_for_scheme;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::{
    SignatureEmittedOutputForm, SignatureInputForms, SignatureSignInputForms,
    SignatureSigningCustodyForm, SignatureVerifyInputForms,
};
use crate::declaration::{
    SignatureOperationKind, SignatureSignInputSlot, SignatureStagePlanParams,
    SignatureVerifyInputSlot, SigningKeyFormDescriptor, SigningMaterialSlot,
    SingleUseSigningMaterial,
};
use crate::error::{SignatureError, SignatureRefusalDetail};

use super::interface::{SignatureCallDeps, SignatureCallInput, SignatureCallOutput};

const HEX_LOWER_ALPHABET: [u8; 16] = *b"0123456789abcdef";

impl Debug for SignatureCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureCallDeps")
            .field("members", &self.members.keys())
            .finish()
    }
}

impl SignatureCallInput {
    pub(super) fn project_sign_forms(
        sign_input: &crate::port::SignatureSignInput,
    ) -> SignatureSignInputForms {
        let signing_key_form = sign_input.signing_material.form_descriptor();
        let signing_custody_form = match &sign_input.signing_material {
            SigningMaterialSlot::Persistent(key) => SignatureSigningCustodyForm::Persistent {
                secret_form: key.form_descriptor().secret_form_descriptor(),
            },
            SigningMaterialSlot::SingleUse(material) => SignatureSigningCustodyForm::SingleUse {
                single_use_form: material.single_use_form_descriptor(),
            },
        };
        SignatureSignInputForms {
            signing_key_form,
            signing_custody_form,
            message_form: sign_input.message.form_descriptor(),
        }
    }

    pub(super) const fn project_verify_forms(
        verify_input: &crate::port::SignatureVerifyInput,
    ) -> SignatureVerifyInputForms {
        SignatureVerifyInputForms {
            verifying_key_form: verify_input.verifying_key.form_descriptor(),
            message_form: verify_input.message.form_descriptor(),
            signature_form: verify_input.signature.form_descriptor(),
        }
    }

    /// Projects the closed [`SignatureOperationKind`] (`Sign` or `Verify`) without decoding wire bytes or consuming single-use custody.
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        match self {
            Self::Sign(_) => SignatureOperationKind::Sign,
            Self::Verify(_) => SignatureOperationKind::Verify,
        }
    }

    /// Projects received input-slot form descriptors into [`SignatureInputForms`] without decoding wire bytes or consuming [`SingleUseSigningMaterial`].
    #[must_use]
    pub fn input_forms(&self) -> SignatureInputForms {
        match self {
            Self::Sign(sign_input) => {
                SignatureInputForms::Sign(Self::project_sign_forms(sign_input))
            }
            Self::Verify(verify_input) => {
                SignatureInputForms::Verify(Self::project_verify_forms(verify_input))
            }
        }
    }

    /// Consumes `self` and moves out unconsumed [`SingleUseSigningMaterial`] when `self` is `Sign` carrying `SigningMaterialSlot::SingleUse`.
    #[must_use]
    pub fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial> {
        match self {
            Self::Sign(sign_input) => sign_input.signing_material.into_single_use(),
            Self::Verify(_) => None,
        }
    }
}

impl SignatureCallOutput {
    /// Projects the closed [`SignatureOperationKind`] (`Sign` for `DigitalSignature`, `Verify` for `VerificationReceipt`).
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        match self {
            Self::DigitalSignature(_) => SignatureOperationKind::Sign,
            Self::VerificationReceipt(_) => SignatureOperationKind::Verify,
        }
    }

    /// Projects the closed [`SignatureEmittedOutputForm`] of the emitted boundary product.
    #[must_use]
    pub fn emitted_form(&self) -> SignatureEmittedOutputForm {
        match self {
            Self::DigitalSignature(sig) => {
                SignatureEmittedOutputForm::DigitalSignature(sig.form_descriptor())
            }
            Self::VerificationReceipt(receipt) => {
                SignatureEmittedOutputForm::VerificationReceipt(receipt.form_descriptor())
            }
        }
    }

    /// Projects the cryptographic [`SignatureSchemeId`] of the emitted boundary product.
    #[must_use]
    pub fn scheme_id(&self) -> SignatureSchemeId {
        self.emitted_form().scheme_id()
    }
}

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte.wrapping_shr(4));
        let lo = usize::from(byte & 0x0F_u8);
        if let Some(&hi_ch) = HEX_LOWER_ALPHABET.get(hi) {
            out.push(char::from(hi_ch));
        }
        if let Some(&lo_ch) = HEX_LOWER_ALPHABET.get(lo) {
            out.push(char::from(lo_ch));
        }
    }
    out
}

pub(super) struct CallElapsedTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl CallElapsedTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u128 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started_at.elapsed().as_micros()
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u128
        }
    }
}

pub(super) fn find_refused_sign_slot(
    plan_params: &SignatureStagePlanParams,
    sign_forms: SignatureSignInputForms,
) -> Option<SignatureSignInputSlot> {
    if plan_params.operation() != SignatureOperationKind::Sign {
        return Some(SignatureSignInputSlot::SigningKey);
    }
    let layer_role = plan_params.layer_role();
    let context_policy = plan_params.context_policy();
    let scheme_id = sign_forms.signing_key_form.scheme_id();
    if !layer_role.admits_scheme(scheme_id)
        || !layer_role.admits_context_policy(scheme_id, context_policy)
        || sign_forms.signing_key_form.material_kind() != layer_role.required_secret_material_kind()
    {
        return Some(SignatureSignInputSlot::SigningKey);
    }
    let msg_form = sign_forms.message_form;
    if msg_form.layer_role() != layer_role
        || msg_form.context_policy() != context_policy
        || msg_form.required_replay_keying_mode() != plan_params.required_replay_mode()
        || !msg_form.admits_scheme(scheme_id)
    {
        return Some(SignatureSignInputSlot::MessageTranscript);
    }
    None
}

pub(super) fn find_refused_verify_slot(
    plan_params: &SignatureStagePlanParams,
    verify_forms: SignatureVerifyInputForms,
) -> Option<SignatureVerifyInputSlot> {
    if plan_params.operation() != SignatureOperationKind::Verify {
        return Some(SignatureVerifyInputSlot::VerifyingKey);
    }
    let layer_role = plan_params.layer_role();
    let context_policy = plan_params.context_policy();
    let scheme_id = verify_forms.verifying_key_form.scheme_id();
    if !layer_role.admits_scheme(scheme_id)
        || !layer_role.admits_context_policy(scheme_id, context_policy)
    {
        return Some(SignatureVerifyInputSlot::VerifyingKey);
    }
    let sig_form = verify_forms.signature_form;
    let sig_bounds = sig_form.signature_byte_bounds();
    let expected_bounds = signature_byte_bounds_for_scheme(scheme_id);
    if sig_form.scheme_id() != scheme_id
        || sig_form.usage_isolation() != verify_forms.verifying_key_form.usage_isolation()
        || sig_bounds.min_bytes() != expected_bounds.min_bytes
        || sig_bounds.max_bytes() != expected_bounds.max_bytes
    {
        return Some(SignatureVerifyInputSlot::DigitalSignature);
    }
    let msg_form = verify_forms.message_form;
    if msg_form.layer_role() != layer_role
        || msg_form.context_policy() != context_policy
        || msg_form.required_replay_keying_mode() != plan_params.required_replay_mode()
        || !msg_form.admits_scheme(scheme_id)
    {
        return Some(SignatureVerifyInputSlot::MessageTranscript);
    }
    None
}

pub(super) fn emit_call_error_event(err: &SignatureError, duration_micros: u128) {
    let disposition = err.disposition().name();
    let cause_kind = err.cause_kind().name();
    let safe_recovery_action = err.safe_recovery_action().name();
    let unconsumed_signing_key_form = err
        .unconsumed_signing_key_form()
        .map_or("none", SigningKeyFormDescriptor::name);

    let (
        refusal_kind,
        expected_slot,
        unselected_identifier,
        observed_fact_kind,
        outcome_record_version,
    ) = match err.refusal_detail() {
        None => ("none", "none", "none", "none", "none"),
        Some(detail) => {
            let rk = detail.kind().name();
            match detail {
                SignatureRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                    (rk, expected_slot.name(), "none", "none", "none")
                }
                SignatureRefusalDetail::UnselectedIdentifier { identifier } => {
                    (rk, "none", identifier.name(), "none", "none")
                }
                SignatureRefusalDetail::ReplayedFailure { outcome } => (
                    rk,
                    "none",
                    "none",
                    outcome.observation().fact_kind().name(),
                    outcome.record_version().name(),
                ),
                SignatureRefusalDetail::LiveLeaseConflict
                | SignatureRefusalDetail::KeyPayloadMismatch
                | SignatureRefusalDetail::AlreadyClaimedSingleUseOutput => {
                    (rk, "none", "none", "none", "none")
                }
            }
        }
    };

    tracing::warn!(
        duration_micros = duration_micros,
        outcome = "err",
        disposition = disposition,
        cause_kind = cause_kind,
        refusal_kind = refusal_kind,
        expected_slot = expected_slot,
        unselected_identifier = unselected_identifier,
        observed_fact_kind = observed_fact_kind,
        outcome_record_version = outcome_record_version,
        safe_recovery_action = safe_recovery_action,
        unconsumed_signing_key_form = unconsumed_signing_key_form,
        "signature call failed"
    );
}
