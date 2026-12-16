//! `DigestBytes64` and `ExpandXof` security-tier, domain-tag, source-bound, confidentiality, and output-width
//! acceptance helpers for [`super::accept_hashing_forms`].

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUsePayloadKind,
};

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingBoundedField, HashingByteInputForm,
    HashingBytes64DigestForm, HashingCrossSlotRelation, HashingDigestOutputForm,
    HashingDigestSourceForm, HashingDomainTag, HashingInputSlot, HashingMemberDeclaration,
    HashingOperationKind, HashingOutputForm, HashingSecretInputForm, HashingSecretXofOutputForm,
    HashingSecurityTier, HashingSingleUseInputForm, HashingXofOutputEnvelopeForm,
    HashingXofOutputForm, HashingXofOutputTarget, MAX_HASHING_DOMAIN_TAG_BYTES,
    MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
};

use super::interface::{HashingAcceptanceReturn, HashingCompositionRefusal};
use super::operations::check_byte_input_slot;

fn check_digest_or_xof_header(
    decl: &HashingMemberDeclaration,
    expected_security_tier: HashingSecurityTier,
    domain_tag: &HashingDomainTag,
    public_prefix: Option<HashingByteInputForm>,
) -> Option<HashingCompositionRefusal> {
    if expected_security_tier != decl.security_tier() {
        return Some(HashingCompositionRefusal::SecurityTierMismatch {
            expected_security_tier,
            member_security_tier: decl.security_tier(),
        });
    }
    let customization_mode = domain_tag.customization_mode();
    if !decl
        .accepted_customization_modes()
        .contains(&customization_mode)
    {
        return Some(HashingCompositionRefusal::UnacceptedCustomizationMode { customization_mode });
    }
    let max_domain_bytes = decl
        .max_domain_tag_bytes()
        .min(MAX_HASHING_DOMAIN_TAG_BYTES);
    let actual_domain_bytes = domain_tag.as_bytes().len();
    if actual_domain_bytes > max_domain_bytes {
        return Some(HashingCompositionRefusal::FormBoundOutOfRange {
            slot: None,
            field: HashingBoundedField::MaxDomainTagBytes,
            min_bytes: 0,
            max_bytes: max_domain_bytes,
            actual_bytes: actual_domain_bytes,
        });
    }
    if let Some(prefix_form) = public_prefix {
        return check_byte_input_slot(
            decl,
            HashingInputSlot::PublicPrefix,
            prefix_form,
            None,
            false,
        );
    }
    None
}

fn check_digest_or_xof_source_and_confidentiality(
    decl: &HashingMemberDeclaration,
    operation: HashingOperationKind,
    source: HashingDigestSourceForm,
    targets_secret_output: bool,
) -> Option<HashingCompositionRefusal> {
    let is_confidential = match source {
        HashingDigestSourceForm::PublicBytes(byte_form) => {
            if let Some(refusal) =
                check_byte_input_slot(decl, HashingInputSlot::DigestSource, byte_form, None, false)
            {
                return Some(refusal);
            }
            false
        }
        HashingDigestSourceForm::SecretMaterial(HashingSecretInputForm { secret_form }) => {
            let max_bytes = decl
                .max_secret_input_bytes()
                .min(MAX_HASHING_SECRET_INPUT_BYTES)
                .min(MAX_SECRET_BYTE_LENGTH);
            let actual_bytes = secret_form.declared_byte_length();
            if actual_bytes < MIN_SECRET_BYTE_LENGTH || actual_bytes > max_bytes {
                return Some(HashingCompositionRefusal::FormBoundOutOfRange {
                    slot: Some(HashingInputSlot::DigestSource),
                    field: HashingBoundedField::SecretInputDeclaredBytes,
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes,
                    actual_bytes,
                });
            }
            true
        }
        HashingDigestSourceForm::SingleUseMaterial(HashingSingleUseInputForm {
            single_use_form,
        }) => {
            let max_bytes = decl
                .max_single_use_input_bytes()
                .min(MAX_HASHING_SINGLE_USE_INPUT_BYTES)
                .min(MAX_SINGLE_USE_BYTE_LENGTH);
            let actual_bytes = single_use_form.declared_byte_length();
            if actual_bytes < MIN_SINGLE_USE_BYTE_LENGTH || actual_bytes > max_bytes {
                return Some(HashingCompositionRefusal::FormBoundOutOfRange {
                    slot: Some(HashingInputSlot::DigestSource),
                    field: HashingBoundedField::SingleUseDeclaredBytes,
                    min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                    max_bytes,
                    actual_bytes,
                });
            }
            match single_use_form.payload_kind() {
                SingleUsePayloadKind::Secret => true,
                SingleUsePayloadKind::Public => false,
            }
        }
    };

    if is_confidential {
        if !targets_secret_output {
            return Some(
                HashingCompositionRefusal::ConfidentialSourceRequiresSecretOutput { operation },
            );
        }
        if !decl
            .cross_slot_relations()
            .contains(&HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput)
        {
            return Some(
                HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                    required_relation:
                        HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput,
                },
            );
        }
    } else if targets_secret_output {
        return Some(HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput { operation });
    }
    None
}

pub(super) fn accept_digest_bytes64(
    decl: &HashingMemberDeclaration,
    expected_security_tier: HashingSecurityTier,
    domain_tag: &HashingDomainTag,
    secret_output_form: Option<SecretFormDescriptor>,
    public_prefix: Option<HashingByteInputForm>,
    source: HashingDigestSourceForm,
) -> HashingAcceptanceReturn {
    if let Some(refusal) =
        check_digest_or_xof_header(decl, expected_security_tier, domain_tag, public_prefix)
    {
        return Err(refusal);
    }
    if let Some(refusal) = check_digest_or_xof_source_and_confidentiality(
        decl,
        HashingOperationKind::DigestBytes64,
        source,
        secret_output_form.is_some(),
    ) {
        return Err(refusal);
    }

    let customization_mode = domain_tag.customization_mode();
    let digest = match secret_output_form {
        None => HashingDigestOutputForm::PublicDigest(HashingBytes64DigestForm {
            security_tier: expected_security_tier,
            customization_mode,
        }),
        Some(output_secret_form) => {
            let max_bytes = decl
                .max_secret_xof_output_bytes()
                .min(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES)
                .min(MAX_SECRET_BYTE_LENGTH);
            let actual_bytes = output_secret_form.declared_byte_length();
            if actual_bytes < MIN_SECRET_BYTE_LENGTH || actual_bytes > max_bytes {
                return Err(HashingCompositionRefusal::FormBoundOutOfRange {
                    slot: None,
                    field: HashingBoundedField::SecretXofDeclaredBytes,
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes,
                    actual_bytes,
                });
            }
            if actual_bytes != BYTES64_DIGEST_BYTE_LENGTH {
                return Err(HashingCompositionRefusal::SecretDigestWidthMismatch {
                    expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                    actual_bytes,
                });
            }
            HashingDigestOutputForm::SecretDigest(HashingSecretXofOutputForm {
                security_tier: expected_security_tier,
                customization_mode,
                output_secret_form,
            })
        }
    };

    Ok(HashingOutputForm::DigestBytes64 { digest })
}

pub(super) fn accept_expand_xof(
    decl: &HashingMemberDeclaration,
    expected_security_tier: HashingSecurityTier,
    domain_tag: &HashingDomainTag,
    output_target: HashingXofOutputTarget,
    public_prefix: Option<HashingByteInputForm>,
    source: HashingDigestSourceForm,
) -> HashingAcceptanceReturn {
    if let Some(refusal) =
        check_digest_or_xof_header(decl, expected_security_tier, domain_tag, public_prefix)
    {
        return Err(refusal);
    }
    let targets_secret_output = match output_target {
        HashingXofOutputTarget::SecretMaterial { .. } => true,
        HashingXofOutputTarget::PublicBytes { .. } => false,
    };
    if let Some(refusal) = check_digest_or_xof_source_and_confidentiality(
        decl,
        HashingOperationKind::ExpandXof,
        source,
        targets_secret_output,
    ) {
        return Err(refusal);
    }

    let customization_mode = domain_tag.customization_mode();
    let xof_output = match output_target {
        HashingXofOutputTarget::PublicBytes { output_byte_length } => {
            let max_bytes = decl
                .max_xof_output_bytes()
                .min(MAX_HASHING_XOF_OUTPUT_BYTES);
            match usize::try_from(output_byte_length) {
                Ok(actual_bytes) if (1..=max_bytes).contains(&actual_bytes) => {
                    HashingXofOutputEnvelopeForm::PublicStream(HashingXofOutputForm {
                        security_tier: expected_security_tier,
                        customization_mode,
                        output_byte_length,
                    })
                }
                Ok(actual_bytes) => {
                    return Err(HashingCompositionRefusal::FormBoundOutOfRange {
                        slot: None,
                        field: HashingBoundedField::XofOutputByteLength,
                        min_bytes: 1,
                        max_bytes,
                        actual_bytes,
                    });
                }
                Err(_) => {
                    return Err(HashingCompositionRefusal::FormBoundOutOfRange {
                        slot: None,
                        field: HashingBoundedField::XofOutputByteLength,
                        min_bytes: 1,
                        max_bytes,
                        actual_bytes: usize::MAX,
                    });
                }
            }
        }
        HashingXofOutputTarget::SecretMaterial { output_secret_form } => {
            let max_bytes = decl
                .max_secret_xof_output_bytes()
                .min(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES)
                .min(MAX_SECRET_BYTE_LENGTH);
            let actual_bytes = output_secret_form.declared_byte_length();
            if actual_bytes < MIN_SECRET_BYTE_LENGTH || actual_bytes > max_bytes {
                return Err(HashingCompositionRefusal::FormBoundOutOfRange {
                    slot: None,
                    field: HashingBoundedField::SecretXofDeclaredBytes,
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes,
                    actual_bytes,
                });
            }
            HashingXofOutputEnvelopeForm::SecretStream(HashingSecretXofOutputForm {
                security_tier: expected_security_tier,
                customization_mode,
                output_secret_form,
            })
        }
    };

    Ok(HashingOutputForm::ExpandXof { xof_output })
}
