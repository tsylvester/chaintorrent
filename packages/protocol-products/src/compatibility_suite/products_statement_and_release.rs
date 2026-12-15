//! Canonical `EvmAbiCodec` frame helpers and form encoder (`try_new`), pre-decode descriptor reader (`form_descriptor`), and receipt-decoder conformance checks (`decode_receipt`) for [`CompatibilityStatementProduct`].

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec,
};

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, IdentityScope};
use crate::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, ENCODING_VERSION_TAG_BYTES,
};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteEncodingVersion,
    InternalAdmissionReturn, InternalBytesReturn, InternalFrameReturn, InternalStatementViewReturn,
    InternalUnitReturn, PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES, SuiteCanonicalCodecIdentifier,
    SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
    SuiteProofConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_products::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementDecodeReceiptReturn, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, CompatibilityStatementTryNewReturn,
    CompatibilityStatementView, PairingCollaboratorBindingView, PairingCompatibilityStatementView,
    PurePostQuantumCompatibilityStatementView,
};

pub(super) fn encode_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(CompatibilitySuiteError::CanonicalCodec)?;
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map(|encoded| encoded.bytes)
        .map_err(CompatibilitySuiteError::CanonicalCodec)
}

pub(super) fn encode_versioned_evm_frame(
    schema: FieldFrameSchema,
    max_outer_bytes: usize,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let abi_bytes = encode_evm_frame(schema, fields)?;
    let Some(versioned_len) = ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len()) else {
        return Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: max_outer_bytes,
                actual_bytes: abi_bytes.len(),
            },
        ));
    };
    if versioned_len > max_outer_bytes {
        return Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: max_outer_bytes,
                actual_bytes: versioned_len,
            },
        ));
    }
    let mut versioned = Vec::with_capacity(versioned_len);
    versioned.push(CompatibilitySuiteEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&abi_bytes);
    Ok(versioned)
}

pub(super) fn extract_v1_abi_slice(versioned_bytes: &[u8]) -> InternalAdmissionReturn<&[u8]> {
    let Some((&wire_code, abi_slice)) = versioned_bytes.split_first() else {
        return Err(CompatibilitySuiteError::EmptyProductEncoding);
    };
    let version = CompatibilitySuiteEncodingVersion::try_from_wire_code(wire_code)
        .map_err(|_| CompatibilitySuiteError::UnsupportedEncodingVersion { wire_code })?;
    match version {
        CompatibilitySuiteEncodingVersion::V1 => Ok(abi_slice),
    }
}

pub(super) fn expect_bytes_field(field: &FieldValue) -> InternalAdmissionReturn<&[u8]> {
    match field {
        FieldValue::Bytes(bytes) => Ok(bytes.as_slice()),
        FieldValue::Bool(_)
        | FieldValue::Uint8(_)
        | FieldValue::Uint16(_)
        | FieldValue::Uint32(_)
        | FieldValue::Uint64(_)
        | FieldValue::Uint256(_)
        | FieldValue::Bytes20(_)
        | FieldValue::Bytes32(_)
        | FieldValue::Bytes64(_) => Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe),
    }
}

pub(super) fn decode_evm_frame(schema: FieldFrameSchema, bytes: &[u8]) -> InternalFrameReturn {
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .decode_frame(DecodeFrameParams { schema }, DecodeFramePayload { bytes })
        .map(|decoded| decoded.frame)
        .map_err(CompatibilitySuiteError::CanonicalCodec)
}

pub(super) fn decode_subframe_strict(
    schema: FieldFrameSchema,
    raw_subframe: &[u8],
) -> InternalFrameReturn {
    let frame = decode_evm_frame(schema.clone(), raw_subframe)
        .map_err(|_| CompatibilitySuiteError::NonCanonicalEmbeddedSubframe)?;
    let reencoded = encode_evm_frame(schema, frame.fields().to_vec())
        .map_err(|_| CompatibilitySuiteError::NonCanonicalEmbeddedSubframe)?;
    if reencoded.as_slice() != raw_subframe {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    }
    Ok(frame)
}

pub(super) fn extract_suite_id_bytes(
    suite_id: &CompatibilitySuiteId,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(CompatibilitySuiteError::DeploymentIdentity)
}

pub(super) fn validate_statement_composition(
    statement_form: CompatibilityStatementFormDescriptor,
    common: &CompatibilityStatementCommonContext,
    pairing_collaborators: Option<PairingCollaboratorBindingView>,
) -> InternalUnitReturn {
    let expected_stmt_form = CompatibilityStatementFormDescriptor::from_capability_choice(
        common.credential_form.capability_choice(),
    );
    if expected_stmt_form != statement_form
        || !common
            .kem_construction
            .admits_credential_form(common.credential_form)
    {
        return Err(CompatibilitySuiteError::IncompatibleKemForStatementForm {
            statement_form,
            kem_construction: common.kem_construction,
            credential_form: common.credential_form,
        });
    }
    let expected_scope = common.credential_form.identity_scope();
    if common.identity_scope != expected_scope {
        return Err(CompatibilitySuiteError::IdentityScopeMismatch {
            expected_scope,
            actual_scope: common.identity_scope,
        });
    }
    let expected_choice = common.credential_form.capability_choice();
    if common.capability_choice != expected_choice {
        return Err(CompatibilitySuiteError::CapabilityChoiceMismatch {
            expected_choice,
            actual_choice: common.capability_choice,
        });
    }
    if !common
        .envelope_construction
        .admits_envelope_algebra(common.envelope_algebra)
        || !common
            .envelope_algebra
            .admits_credential_form(common.credential_form)
    {
        return Err(
            CompatibilitySuiteError::IncompatibleEnvelopeForCredentialForm {
                envelope_construction: common.envelope_construction,
                envelope_algebra: common.envelope_algebra,
                credential_form: common.credential_form,
            },
        );
    }
    if !common
        .proof_construction
        .admits_verifier_form(common.verifier_form)
        || !common
            .verifier_form
            .admits_credential_form(common.credential_form)
        || common.statement_version != common.verifier_form.statement_version()
    {
        return Err(
            CompatibilitySuiteError::IncompatibleProofForCredentialForm {
                proof_construction: common.proof_construction,
                verifier_form: common.verifier_form,
                statement_version: common.statement_version,
                credential_form: common.credential_form,
            },
        );
    }
    if !common
        .kdf
        .admits_capability_choice(common.capability_choice)
    {
        return Err(CompatibilitySuiteError::DisallowedKdfForCapabilityChoice {
            kdf: common.kdf,
            capability_choice: common.capability_choice,
        });
    }
    if common.capability_choice.uses_lattice_algebra()
        && common.commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1
    {
        return Err(
            CompatibilitySuiteError::DisallowedCommitmentSchemeForCapabilityChoice {
                commitment_scheme: common.commitment_scheme,
                capability_choice: common.capability_choice,
            },
        );
    }
    if !common
        .chain_forms
        .admits_capability_choice(common.capability_choice)
    {
        return Err(
            CompatibilitySuiteError::DisallowedChainFormsForCapabilityChoice {
                chain_forms: common.chain_forms,
                capability_choice: common.capability_choice,
            },
        );
    }
    if let Some(collab) = pairing_collaborators {
        if !collab
            .hash_to_scalar
            .admits_capability_choice(common.capability_choice)
        {
            return Err(
                CompatibilitySuiteError::DisallowedHashToScalarForCapabilityChoice {
                    hash_to_scalar: collab.hash_to_scalar,
                    capability_choice: common.capability_choice,
                },
            );
        }
        let expected_curve = match common.capability_choice {
            AlgebraicCapabilityChoice::Bn254 => AlgebraicCapabilityChoice::Bn254,
            AlgebraicCapabilityChoice::Bls12_381
            | AlgebraicCapabilityChoice::DualModuleLweBls12_381
            | AlgebraicCapabilityChoice::ModuleLweCat5
            | AlgebraicCapabilityChoice::ModuleLweCat3 => AlgebraicCapabilityChoice::Bls12_381,
        };
        if collab.target_group_encoding.capability_choice() != expected_curve {
            return Err(CompatibilitySuiteError::IncompatibleTargetGroupEncoding {
                target_group_encoding: collab.target_group_encoding,
                capability_choice: common.capability_choice,
            });
        }
    }
    Ok(())
}

fn decode_common_wire_fields(
    expected_form: CompatibilityStatementFormDescriptor,
    fields: &[FieldValue],
) -> InternalAdmissionReturn<CompatibilityStatementCommonContext> {
    let [
        FieldValue::Uint8(raw_stmt_form),
        FieldValue::Bytes64(raw_suite_id),
        FieldValue::Uint8(raw_kem),
        FieldValue::Uint8(raw_cred_form),
        FieldValue::Uint8(raw_scope),
        FieldValue::Uint8(raw_cap_choice),
        FieldValue::Uint8(raw_env),
        FieldValue::Uint8(raw_env_alg),
        FieldValue::Uint8(raw_proof),
        FieldValue::Uint16(raw_stmt_ver),
        FieldValue::Uint8(raw_verifier),
        FieldValue::Uint8(raw_cipher),
        FieldValue::Uint8(raw_kdf),
        FieldValue::Uint8(raw_scheme),
        FieldValue::Uint8(raw_codec),
        FieldValue::Uint8(raw_chain),
    ] = fields
    else {
        return Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 16,
                actual_fields: fields.len(),
            },
        ));
    };

    let wire_form = CompatibilityStatementFormDescriptor::try_from_wire_code(*raw_stmt_form)?;
    let kem_construction = SuiteKemConstructionIdentifier::try_from_wire_code(*raw_kem)?;
    let credential_form = CredentialForm::try_from_wire_code(*raw_cred_form)
        .map_err(CompatibilitySuiteError::CredentialForms)?;
    let identity_scope = IdentityScope::try_from_wire_code(*raw_scope)
        .map_err(CompatibilitySuiteError::CredentialForms)?;
    let capability_choice = AlgebraicCapabilityChoice::try_from_wire_code(*raw_cap_choice)
        .map_err(CompatibilitySuiteError::CredentialForms)?;
    let envelope_construction = SuiteEnvelopeConstructionIdentifier::try_from_wire_code(*raw_env)?;
    let envelope_algebra = EnvelopeAlgebraIdentifier::try_from_wire_code(*raw_env_alg)
        .map_err(CompatibilitySuiteError::EnvelopeForms)?;
    let proof_construction = SuiteProofConstructionIdentifier::try_from_wire_code(*raw_proof)?;
    let statement_version = DeliveryStatementVersion::try_from_wire_code(*raw_stmt_ver)
        .map_err(CompatibilitySuiteError::DeliveryStatements)?;
    let verifier_form = VerifierForm::try_from_wire_code(*raw_verifier)
        .map_err(CompatibilitySuiteError::DeliveryStatements)?;
    let payload_cipher = SuitePayloadCipherIdentifier::try_from_wire_code(*raw_cipher)?;
    let kdf = SuiteKdfIdentifier::try_from_wire_code(*raw_kdf)?;
    let commitment_scheme = CommitmentSchemeId::try_from_wire_code(*raw_scheme)
        .map_err(CompatibilitySuiteError::MerkleCommitment)?;
    let canonical_codec = SuiteCanonicalCodecIdentifier::try_from_wire_code(*raw_codec)?;
    let chain_forms = SuiteChainFormsIdentifier::try_from_wire_code(*raw_chain)?;

    if wire_form != expected_form {
        return Err(
            CompatibilitySuiteError::CompatibilityStatementFormMismatch {
                expected_form,
                actual_form: wire_form,
            },
        );
    }

    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: *raw_suite_id,
        },
    })
    .map_err(CompatibilitySuiteError::DeploymentIdentity)?;

    Ok(CompatibilityStatementCommonContext {
        suite_id,
        kem_construction,
        credential_form,
        identity_scope,
        capability_choice,
        envelope_construction,
        envelope_algebra,
        proof_construction,
        statement_version,
        verifier_form,
        payload_cipher,
        kdf,
        commitment_scheme,
        canonical_codec,
        chain_forms,
    })
}

pub(super) fn decode_statement_wire_bytes(
    accepted_form: CompatibilityStatementFormDescriptor,
    raw_bytes: &[u8],
) -> InternalStatementViewReturn {
    let schema = accepted_form.schema()?;
    let frame = decode_evm_frame(schema, raw_bytes)?;
    let fields = frame.fields();

    match accepted_form {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            let common = decode_common_wire_fields(accepted_form, fields)?;
            validate_statement_composition(accepted_form, &common, None)?;
            Ok(CompatibilityStatementView::PurePostQuantumLattice(
                PurePostQuantumCompatibilityStatementView { common },
            ))
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner
        | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            if fields.len() != 18 {
                return Err(CompatibilitySuiteError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 18,
                        actual_fields: fields.len(),
                    },
                ));
            }
            let [FieldValue::Uint8(raw_h2s), FieldValue::Uint8(raw_tg)] = &fields[16..18] else {
                return Err(CompatibilitySuiteError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 18,
                        actual_fields: fields.len(),
                    },
                ));
            };
            let hash_to_scalar = SuiteHashToScalarIdentifier::try_from_wire_code(*raw_h2s)?;
            let target_group_encoding =
                SuiteTargetGroupEncodingIdentifier::try_from_wire_code(*raw_tg)?;
            let common = decode_common_wire_fields(accepted_form, &fields[..16])?;
            let pairing_collaborators = PairingCollaboratorBindingView {
                hash_to_scalar,
                target_group_encoding,
            };
            validate_statement_composition(accepted_form, &common, Some(pairing_collaborators))?;
            let inner = PairingCompatibilityStatementView {
                common,
                pairing_collaborators,
            };
            match accepted_form {
                CompatibilityStatementFormDescriptor::HybridDualCombiner => {
                    Ok(CompatibilityStatementView::HybridDualCombiner(inner))
                }
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
                | CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
                    Ok(CompatibilityStatementView::ClassicalPairingLaunch(inner))
                }
            }
        }
    }
}

impl CompatibilityStatementProduct {
    /// Validates cross-family suite composition invariants (`IC-05@v2`, `CR-06@v2`) and canonically ABI-encodes [`CompatibilityStatementProduct`] with leading [`CompatibilitySuiteEncodingVersion::V1`].
    pub fn try_new(
        params: CompatibilityStatementConstructorParams,
    ) -> CompatibilityStatementTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(
                CompatibilitySuiteError::CompatibilityStatementFormMismatch {
                    expected_form: params.form_descriptor,
                    actual_form,
                },
            );
        }
        let common = params.view.common();
        let collab = params.view.pairing_collaborators();
        validate_statement_composition(params.form_descriptor, common, collab)?;
        let suite_bytes = extract_suite_id_bytes(&common.suite_id)?;

        let mut fields = vec![
            FieldValue::Uint8(params.form_descriptor.wire_code()),
            FieldValue::Bytes64(suite_bytes),
            FieldValue::Uint8(common.kem_construction.wire_code()),
            FieldValue::Uint8(common.credential_form.wire_code()),
            FieldValue::Uint8(common.identity_scope.wire_code()),
            FieldValue::Uint8(common.capability_choice.wire_code()),
            FieldValue::Uint8(common.envelope_construction.wire_code()),
            FieldValue::Uint8(common.envelope_algebra.wire_code()),
            FieldValue::Uint8(common.proof_construction.wire_code()),
            FieldValue::Uint16(common.statement_version.wire_code()),
            FieldValue::Uint8(common.verifier_form.wire_code()),
            FieldValue::Uint8(common.payload_cipher.wire_code()),
            FieldValue::Uint8(common.kdf.wire_code()),
            FieldValue::Uint8(common.commitment_scheme.wire_code()),
            FieldValue::Uint8(common.canonical_codec.wire_code()),
            FieldValue::Uint8(common.chain_forms.wire_code()),
        ];
        if let Some(c) = collab {
            fields.push(FieldValue::Uint8(c.hash_to_scalar.wire_code()));
            fields.push(FieldValue::Uint8(c.target_group_encoding.wire_code()));
        }

        let max_outer_bytes = match params.form_descriptor {
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
                PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES
            }
            CompatibilityStatementFormDescriptor::HybridDualCombiner
            | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
                PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES
            }
        };
        let schema = params.form_descriptor.schema()?;
        let encoding = encode_versioned_evm_frame(schema, max_outer_bytes, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`CompatibilityStatementFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> CompatibilityStatementFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check validating `accepted_form`, leading [`CompatibilitySuiteEncodingVersion::V1`], canonical `32`-byte-word EVM ABI framing, wire codes, non-zero `suite_id`, and `IC-05@v2` composition rules.
    pub fn decode_receipt(
        &self,
        params: CompatibilityStatementReceiptParams,
    ) -> CompatibilityStatementDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(
                CompatibilitySuiteError::CompatibilityStatementFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        let abi_bytes = extract_v1_abi_slice(&self.encoding)?;
        decode_statement_wire_bytes(params.accepted_form, abi_bytes)
    }
}
