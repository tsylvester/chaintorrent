//! [`KeyedVerificationSidecarEntryView`] projections and [`KeyedVerificationSidecarEntry`] form encoder (`try_new`) and receipt-decoder conformance check (`decode_receipt`).

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProductReceiptParams, SidecarEntryFormDescriptor,
    SidecarEntryFormResolveReturn, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::VERIFICATION_SECRET_BYTE_LENGTH;

use super::canonical_wire::{
    FrameReader, decode_capsule_product_subframe, decode_deployment_id_bytes,
    decode_parameter_set_digest_bytes, encode_capsule_view_subframe, encode_deployment_id_bytes,
    encode_parameter_set_digest_bytes, push_checked_bytes, push_length_delimited,
    unwrap_outer_v1_frame, wrap_outer_v1_frame,
};
use super::interface::{
    DecodeKeyedVerificationSidecarEntryParams, DecodeKeyedVerificationSidecarEntryReturn,
    KeyedVerificationSidecarEntry, KeyedVerificationSidecarEntryConstructorParams,
    KeyedVerificationSidecarEntryTryNewReturn, KeyedVerificationSidecarEntryView,
    MAX_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES, SidecarStageDeclarationError,
};
use super::interface_error::InternalBytesReturn;

impl KeyedVerificationSidecarEntryView {
    /// Resolves the [`SidecarEntryFormDescriptor`] matching `(self.credential_form(), self.wrap_suite)`, refusing disallowed Option H1 combinations.
    pub fn form(&self) -> SidecarEntryFormResolveReturn {
        SidecarEntryFormDescriptor::resolve(self.credential_form(), self.wrap_suite)
    }

    /// Projects the [`CredentialForm`] of `self.capsule`.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.capsule.form_descriptor().credential_form()
    }

    /// Projects the [`CapsuleFormDescriptor`] of `self.capsule`.
    #[must_use]
    pub const fn capsule_form(&self) -> CapsuleFormDescriptor {
        self.capsule.form_descriptor()
    }
}

pub(super) fn encode_keyed_entry_v1(
    form: SidecarEntryFormDescriptor,
    view: &KeyedVerificationSidecarEntryView,
) -> InternalBytesReturn {
    let dep_bytes = decode_deployment_id_bytes(&view.deployment_id)?;
    let digest_bytes = decode_parameter_set_digest_bytes(&view.parameter_set_digest)?;

    let cred_form = view.credential_form();
    if !view.wrap_suite.admits_credential_form(cred_form) {
        return Err(SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
            credential_form: cred_form,
            wrap_suite: view.wrap_suite,
        });
    }
    let resolved_form = SidecarEntryFormDescriptor::resolve(cred_form, view.wrap_suite)
        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
    if form != resolved_form {
        return Err(
            SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement {
                expected_form: form,
                actual_form: resolved_form,
            },
        );
    }

    let capsule_view = view
        .capsule
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: form.capsule_form(),
        })
        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
    let capsule_digest_bytes =
        decode_parameter_set_digest_bytes(capsule_view.parameter_set_digest())?;
    if capsule_digest_bytes != digest_bytes {
        return Err(SidecarStageDeclarationError::KeyedVerificationParameterSetDisagreement);
    }

    if view.wrapped_verification_secret_bytes == [0_u8; VERIFICATION_SECRET_BYTE_LENGTH] {
        return Err(SidecarStageDeclarationError::ZeroKeyedVerificationWrappedMask);
    }

    let capsule_subframe = encode_capsule_view_subframe(&capsule_view)?;
    let mut body = Vec::new();
    push_checked_bytes(&mut body, &[form.wire_code(), view.wrap_suite.wire_code()])?;
    push_length_delimited(&mut body, &dep_bytes)?;
    push_length_delimited(&mut body, &digest_bytes)?;
    push_length_delimited(&mut body, &capsule_subframe)?;
    push_length_delimited(&mut body, &view.wrapped_verification_secret_bytes)?;
    wrap_outer_v1_frame(&body, MAX_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES)
}

impl KeyedVerificationSidecarEntry {
    /// Validates constituent receipts, Option H1 wrap-suite compatibility, `ParameterSetDigest` parity, non-zero `32`-byte mask, and bounded `V1` framing to construct a [`KeyedVerificationSidecarEntry`].
    pub fn try_new(
        params: KeyedVerificationSidecarEntryConstructorParams,
    ) -> KeyedVerificationSidecarEntryTryNewReturn {
        let encoding = encode_keyed_entry_v1(params.form, &params.view)?;
        Ok(Self {
            form: params.form,
            encoding,
        })
    }

    /// Returns the closed [`SidecarEntryFormDescriptor`] of this entry without exposing private encoding bytes.
    #[must_use]
    pub const fn form(&self) -> SidecarEntryFormDescriptor {
        self.form
    }

    /// Receipt-decoder conformance check validating `accepted_form`, `SidecarObjectEncodingVersion::V1` `u32le` framing, constituent receipts, Option H1 and `ParameterSetDigest` invariants, and canonical re-encoding byte equality.
    pub fn decode_receipt(
        &self,
        params: DecodeKeyedVerificationSidecarEntryParams,
    ) -> DecodeKeyedVerificationSidecarEntryReturn {
        if params.accepted_form != self.form {
            return Err(
                SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement {
                    expected_form: params.accepted_form,
                    actual_form: self.form,
                },
            );
        }
        let body =
            unwrap_outer_v1_frame(&self.encoding, MAX_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES)?;
        let mut reader = FrameReader::new(body);
        let form_code = reader.read_u8()?;
        let suite_code = reader.read_u8()?;
        let decoded_form = SidecarEntryFormDescriptor::try_from_wire_code(form_code)
            .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        let wrap_suite = SidecarWrapSuiteIdentifier::try_from_wire_code(suite_code)
            .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        if decoded_form != params.accepted_form {
            return Err(
                SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement {
                    expected_form: params.accepted_form,
                    actual_form: decoded_form,
                },
            );
        }
        let deployment_id = encode_deployment_id_bytes(reader.read_delimited_bytes64()?)?;
        let parameter_set_digest =
            encode_parameter_set_digest_bytes(reader.read_delimited_bytes64()?)?;
        let capsule_raw = reader.read_length_delimited()?;
        let wrapped_verification_secret_bytes = reader.read_delimited_bytes32()?;
        reader.finish_exact()?;

        let decoded_capsule =
            decode_capsule_product_subframe(capsule_raw, params.accepted_form.capsule_form())?;
        if !wrap_suite.admits_credential_form(decoded_capsule.view.credential_form()) {
            return Err(SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
                credential_form: decoded_capsule.view.credential_form(),
                wrap_suite,
            });
        }
        if wrap_suite != params.accepted_form.wrap_suite() {
            let actual = SidecarEntryFormDescriptor::resolve(
                decoded_capsule.view.credential_form(),
                wrap_suite,
            )
            .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
            return Err(
                SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement {
                    expected_form: params.accepted_form,
                    actual_form: actual,
                },
            );
        }
        if decoded_capsule.view.parameter_set_digest() != &parameter_set_digest {
            return Err(SidecarStageDeclarationError::KeyedVerificationParameterSetDisagreement);
        }
        if wrapped_verification_secret_bytes == [0_u8; VERIFICATION_SECRET_BYTE_LENGTH] {
            return Err(SidecarStageDeclarationError::ZeroKeyedVerificationWrappedMask);
        }

        let view = KeyedVerificationSidecarEntryView {
            deployment_id,
            parameter_set_digest,
            wrap_suite,
            capsule: decoded_capsule.product,
            wrapped_verification_secret_bytes,
        };
        let reencoded = encode_keyed_entry_v1(params.accepted_form, &view)?;
        if reencoded != self.encoding {
            return Err(SidecarStageDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }
}
