//! Canonical `EvmAbiCodec` sub-frame helpers for `swarm_locators` and `compatibility_suite` wrappers in [`super`].

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, CompatibilityStatementView, MAX_LOCATORS_PER_SWARM_OBJECT,
    PairingCollaboratorBindingView, PairingCompatibilityStatementView,
    PurePostQuantumCompatibilityStatementView, SuiteCanonicalCodecIdentifier,
    SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
    SuiteProofConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BitTorrentV1LocatorView, DecodeSwarmLocatorParams, MAX_SWARM_LOCATOR_ENCODED_BYTES,
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParams,
    SwarmLocatorScope, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::contract_subframes::{
    construct_deployment_id, construct_parameter_set_digest, decode_abi_fields,
    decode_deployment_id_bytes, decode_parameter_set_digest_bytes, encode_abi_fields,
};
use super::interface::{BaseAbiBindingError, BaseAbiProductErrorKind};

fn single_locator_descriptors() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes20,
        FieldDescriptor::Bool,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 0,
            max_bytes: MAX_SWARM_LOCATOR_ENCODED_BYTES,
        }),
    ]
}

pub(super) fn encode_locator_list_subframe(
    locators: &[SwarmLocatorProduct],
    payload_len: usize,
) -> Result<Vec<u8>, BaseAbiBindingError> {
    if locators.is_empty() || locators.len() > MAX_LOCATORS_PER_SWARM_OBJECT {
        return Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator {
            payload_byte_length: payload_len,
        });
    }
    let mut descriptors = Vec::with_capacity(locators.len().saturating_add(1));
    let mut fields = Vec::with_capacity(locators.len().saturating_add(1));
    descriptors.push(FieldDescriptor::Uint8);
    fields.push(FieldValue::Uint8(
        u8::try_from(locators.len()).unwrap_or(0_u8),
    ));
    for locator in locators {
        let form = locator.form();
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: form,
            })
            .map_err(|_| BaseAbiBindingError::ProductReceipt {
                payload_byte_length: payload_len,
                kind: BaseAbiProductErrorKind::SwarmLocators,
            })?;
        let (dep_bytes, param_bytes, root_bytes) = match &decoded.view.target {
            SwarmLocatorTargetView::RootOnly { object_root } => (
                [0_u8; BYTES64_IDENTIFIER_BYTES],
                [0_u8; BYTES64_IDENTIFIER_BYTES],
                *object_root.as_bytes(),
            ),
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id,
                object_root,
            } => (
                decode_deployment_id_bytes(deployment_id, payload_len)?,
                [0_u8; BYTES64_IDENTIFIER_BYTES],
                *object_root.as_bytes(),
            ),
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            } => (
                decode_deployment_id_bytes(deployment_id, payload_len)?,
                decode_parameter_set_digest_bytes(parameter_set_digest, payload_len)?,
                *object_root.as_bytes(),
            ),
        };
        let (btih, has_uri, uri_bytes) = match &decoded.view.addressing {
            SwarmLocatorPayloadView::BitTorrentV1(v) => {
                (v.btih, true, v.magnet_uri.clone().into_bytes())
            }
            SwarmLocatorPayloadView::MerkleStreamNative(v) => match &v.relay_hint_uri {
                Some(uri) => ([0_u8; 20], true, uri.clone().into_bytes()),
                None => ([0_u8; 20], false, Vec::new()),
            },
        };
        let entry_bytes = encode_abi_fields(
            single_locator_descriptors(),
            vec![
                FieldValue::Uint8(form.locator_kind().wire_code()),
                FieldValue::Uint8(form.scope().wire_code()),
                FieldValue::Uint8(form.scheme_id().wire_code()),
                FieldValue::Uint8(form.codec_kind().wire_code()),
                FieldValue::Bytes64(dep_bytes),
                FieldValue::Bytes64(param_bytes),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Bytes20(btih),
                FieldValue::Bool(has_uri),
                FieldValue::Bytes(uri_bytes),
            ],
            8_192,
        )?;
        descriptors.push(FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 1,
            max_bytes: 8_192,
        }));
        fields.push(FieldValue::Bytes(entry_bytes));
    }
    encode_abi_fields(descriptors, fields, 70_000)
}

pub(super) fn decode_locator_list_subframe(
    raw: &[u8],
    outer_len: usize,
) -> Result<Vec<SwarmLocatorProduct>, BaseAbiBindingError> {
    if raw.len() < 32 {
        return Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator {
            payload_byte_length: outer_len,
        });
    }
    let count = usize::from(raw[31]);
    if count == 0 || count > MAX_LOCATORS_PER_SWARM_OBJECT {
        return Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator {
            payload_byte_length: outer_len,
        });
    }
    let mut descriptors = Vec::with_capacity(count.saturating_add(1));
    descriptors.push(FieldDescriptor::Uint8);
    for _ in 0..count {
        descriptors.push(FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 1,
            max_bytes: 8_192,
        }));
    }
    let outer_fields = decode_abi_fields(descriptors, 70_000, raw, outer_len)?;
    let mut locators = Vec::with_capacity(count);
    for field in outer_fields.iter().skip(1) {
        let FieldValue::Bytes(entry_bytes) = field else {
            return Err(BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::SwarmLocators,
            });
        };
        let ef = decode_abi_fields(single_locator_descriptors(), 8_192, entry_bytes, outer_len)?;
        let (
            Some(FieldValue::Uint8(kind_code)),
            Some(FieldValue::Uint8(scope_code)),
            Some(FieldValue::Uint8(scheme_code)),
            Some(FieldValue::Uint8(codec_code)),
            Some(FieldValue::Bytes64(dep_bytes)),
            Some(FieldValue::Bytes64(param_bytes)),
            Some(FieldValue::Bytes64(root_bytes)),
            Some(FieldValue::Bytes20(btih)),
            Some(FieldValue::Bool(has_uri)),
            Some(FieldValue::Bytes(uri_bytes)),
        ) = (
            ef.first(),
            ef.get(1),
            ef.get(2),
            ef.get(3),
            ef.get(4),
            ef.get(5),
            ef.get(6),
            ef.get(7),
            ef.get(8),
            ef.get(9),
        )
        else {
            return Err(BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::SwarmLocators,
            });
        };
        let locator_kind = SwarmLocatorKind::try_from_wire_code(*kind_code).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::SwarmLocators,
            }
        })?;
        let scope = SwarmLocatorScope::try_from_wire_code(*scope_code).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::SwarmLocators,
            }
        })?;
        let scheme_id = CommitmentSchemeId::try_from_wire_code(*scheme_code).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::MerkleCommitment,
            }
        })?;
        let codec_kind = SwarmCodecKind::try_from_wire_code(*codec_code).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::SwarmLocators,
            }
        })?;
        let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id,
            bytes: *root_bytes,
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::MerkleCommitment,
        })?;
        let form = match (locator_kind, scope) {
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::MerkleStreamRootOnly {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id,
                    codec_kind,
                }
            }
        };
        let target = match scope {
            SwarmLocatorScope::RootOnly => SwarmLocatorTargetView::RootOnly { object_root },
            SwarmLocatorScope::DeploymentCiphertext => {
                SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: construct_deployment_id(*dep_bytes, outer_len)?,
                    object_root,
                }
            }
            SwarmLocatorScope::DeploymentSidecar => SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: construct_deployment_id(*dep_bytes, outer_len)?,
                parameter_set_digest: construct_parameter_set_digest(*param_bytes, outer_len)?,
                object_root,
            },
        };
        let uri_str = String::from_utf8(uri_bytes.clone()).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::SwarmLocators,
            }
        })?;
        let addressing = match locator_kind {
            SwarmLocatorKind::BitTorrentV1 => {
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih: *btih,
                    magnet_uri: uri_str,
                })
            }
            SwarmLocatorKind::MerkleStreamNative => {
                SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: if *has_uri { Some(uri_str) } else { None },
                })
            }
        };
        let product = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form,
            view: SwarmLocatorView { target, addressing },
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: outer_len,
            kind: BaseAbiProductErrorKind::SwarmLocators,
        })?;
        locators.push(product);
    }
    Ok(locators)
}

fn compatibility_statement_descriptors() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint16,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
    ]
}

pub(super) fn encode_compatibility_statement_subframe(
    product: &CompatibilityStatementProduct,
    payload_len: usize,
) -> Result<Vec<u8>, BaseAbiBindingError> {
    let form = product.form_descriptor();
    let view = product
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: form,
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::CompatibilitySuite,
        })?;
    let common = view.common();
    let suite_bytes = common
        .suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(|_| BaseAbiBindingError::ProductReceipt {
            payload_byte_length: payload_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })?
        .bytes;
    let (h2s, tg) = match view.pairing_collaborators() {
        Some(pc) => (
            pc.hash_to_scalar.wire_code(),
            pc.target_group_encoding.wire_code(),
        ),
        None => (0_u8, 0_u8),
    };
    encode_abi_fields(
        compatibility_statement_descriptors(),
        vec![
            FieldValue::Uint8(form.wire_code()),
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
            FieldValue::Uint8(h2s),
            FieldValue::Uint8(tg),
        ],
        640,
    )
}

pub(super) fn decode_compatibility_statement_subframe(
    raw: &[u8],
    outer_len: usize,
) -> Result<CompatibilityStatementProduct, BaseAbiBindingError> {
    let f = decode_abi_fields(compatibility_statement_descriptors(), 640, raw, outer_len)?;
    let cs_err = || BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::CompatibilitySuite,
    };
    let get_u8 = |idx: usize| -> Result<u8, BaseAbiBindingError> {
        match f.get(idx) {
            Some(FieldValue::Uint8(v)) => Ok(*v),
            _ => Err(cs_err()),
        }
    };
    let get_u16 = |idx: usize| -> Result<u16, BaseAbiBindingError> {
        match f.get(idx) {
            Some(FieldValue::Uint16(v)) => Ok(*v),
            _ => Err(cs_err()),
        }
    };
    let form = CompatibilityStatementFormDescriptor::try_from_wire_code(get_u8(0)?)
        .map_err(|_| cs_err())?;
    let suite_bytes = match f.get(1) {
        Some(FieldValue::Bytes64(b)) => *b,
        _ => return Err(cs_err()),
    };
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes: suite_bytes },
    })
    .map_err(|_| BaseAbiBindingError::ProductReceipt {
        payload_byte_length: outer_len,
        kind: BaseAbiProductErrorKind::DeploymentIdentity,
    })?;
    let common = CompatibilityStatementCommonContext {
        suite_id,
        kem_construction: SuiteKemConstructionIdentifier::try_from_wire_code(get_u8(2)?)
            .map_err(|_| cs_err())?,
        credential_form: CredentialForm::try_from_wire_code(get_u8(3)?).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::CredentialForms,
            }
        })?,
        identity_scope: IdentityScope::try_from_wire_code(get_u8(4)?).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::CredentialForms,
            }
        })?,
        capability_choice: AlgebraicCapabilityChoice::try_from_wire_code(get_u8(5)?).map_err(
            |_| BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::CredentialForms,
            },
        )?,
        envelope_construction: SuiteEnvelopeConstructionIdentifier::try_from_wire_code(get_u8(6)?)
            .map_err(|_| cs_err())?,
        envelope_algebra: EnvelopeAlgebraIdentifier::try_from_wire_code(get_u8(7)?).map_err(
            |_| BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::EnvelopeForms,
            },
        )?,
        proof_construction: SuiteProofConstructionIdentifier::try_from_wire_code(get_u8(8)?)
            .map_err(|_| cs_err())?,
        statement_version: DeliveryStatementVersion::try_from_wire_code(get_u16(9)?).map_err(
            |_| BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::DeliveryStatements,
            },
        )?,
        verifier_form: VerifierForm::try_from_wire_code(get_u8(10)?).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::DeliveryStatements,
            }
        })?,
        payload_cipher: SuitePayloadCipherIdentifier::try_from_wire_code(get_u8(11)?)
            .map_err(|_| cs_err())?,
        kdf: SuiteKdfIdentifier::try_from_wire_code(get_u8(12)?).map_err(|_| cs_err())?,
        commitment_scheme: CommitmentSchemeId::try_from_wire_code(get_u8(13)?).map_err(|_| {
            BaseAbiBindingError::ProductReceipt {
                payload_byte_length: outer_len,
                kind: BaseAbiProductErrorKind::MerkleCommitment,
            }
        })?,
        canonical_codec: SuiteCanonicalCodecIdentifier::try_from_wire_code(get_u8(14)?)
            .map_err(|_| cs_err())?,
        chain_forms: SuiteChainFormsIdentifier::try_from_wire_code(get_u8(15)?)
            .map_err(|_| cs_err())?,
    };
    let view = match form {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            CompatibilityStatementView::PurePostQuantumLattice(
                PurePostQuantumCompatibilityStatementView { common },
            )
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner => {
            let pairing_collaborators = PairingCollaboratorBindingView {
                hash_to_scalar: SuiteHashToScalarIdentifier::try_from_wire_code(get_u8(16)?)
                    .map_err(|_| cs_err())?,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::try_from_wire_code(
                    get_u8(17)?,
                )
                .map_err(|_| cs_err())?,
            };
            CompatibilityStatementView::HybridDualCombiner(PairingCompatibilityStatementView {
                common,
                pairing_collaborators,
            })
        }
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            let pairing_collaborators = PairingCollaboratorBindingView {
                hash_to_scalar: SuiteHashToScalarIdentifier::try_from_wire_code(get_u8(16)?)
                    .map_err(|_| cs_err())?,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::try_from_wire_code(
                    get_u8(17)?,
                )
                .map_err(|_| cs_err())?,
            };
            CompatibilityStatementView::ClassicalPairingLaunch(PairingCompatibilityStatementView {
                common,
                pairing_collaborators,
            })
        }
    };
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| cs_err())
}
