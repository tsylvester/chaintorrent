//! Canonical `EvmAbiCodec` swarm-locator sub-frame serialization and ciphertext/sidecar target-binding validation for [`super::DeploymentHashCardProduct`].

use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, FieldDescriptor, FieldValue,
};

use crate::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdView,
    ENCODING_VERSION_TAG_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};
use crate::swarm_locators::{
    BitTorrentV1LocatorView, DecodeSwarmLocatorParams, MAX_SWARM_LOCATOR_ENCODED_BYTES,
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorEncodingVersion, SwarmLocatorForm,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorScope, SwarmLocatorTargetView,
    SwarmLocatorView, SwarmLocatorsError,
};

use super::descriptors_and_views::build_schema;
use super::hash_card_subframes::extract_deployment_id_bytes;
use super::interface::{
    CompatibilitySuiteSchemaReturn, InternalAdmissionReturn, InternalBytesReturn,
    InternalUnitReturn, MAX_HASH_CARD_LIVE_PARAMETER_SETS, MAX_LOCATOR_SUBFRAME_ENCODED_BYTES,
    MAX_LOCATORS_PER_SWARM_OBJECT,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_products::HashCardSidecarBindingView;
use super::products_statement_and_release::{decode_subframe_strict, encode_evm_frame};

fn swarm_locator_form_from_parts(
    locator_kind: SwarmLocatorKind,
    scope: SwarmLocatorScope,
    scheme_id: CommitmentSchemeId,
    codec_kind: SwarmCodecKind,
) -> SwarmLocatorForm {
    match (locator_kind, scope) {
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
    }
}

fn locator_subframe_schema() -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SWARM_LOCATOR_ENCODED_BYTES,
            }),
        ],
        MAX_LOCATOR_SUBFRAME_ENCODED_BYTES,
    )
}

pub(super) fn encode_locator_subframe(locator: &SwarmLocatorProduct) -> InternalBytesReturn {
    let form = locator.form();
    let decoded = locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: form,
        })
        .map_err(CompatibilitySuiteError::SwarmLocators)?;
    let view = decoded.view;

    let mut inner_fields = vec![
        FieldValue::Uint8(form.locator_kind().wire_code()),
        FieldValue::Uint8(form.scope().wire_code()),
        FieldValue::Uint8(form.scheme_id().wire_code()),
    ];
    match &view.target {
        SwarmLocatorTargetView::RootOnly { object_root } => {
            inner_fields.push(FieldValue::Bytes64(object_root.to_bytes()));
        }
        SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id,
            object_root,
        } => {
            let dep_bytes = extract_deployment_id_bytes(deployment_id)?;
            inner_fields.push(FieldValue::Bytes64(dep_bytes));
            inner_fields.push(FieldValue::Bytes64(object_root.to_bytes()));
        }
        SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id,
            parameter_set_digest,
            object_root,
        } => {
            let dep_bytes = extract_deployment_id_bytes(deployment_id)?;
            let param_bytes = parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(CompatibilitySuiteError::DeploymentIdentity)?
                .bytes;
            inner_fields.push(FieldValue::Bytes64(dep_bytes));
            inner_fields.push(FieldValue::Bytes64(param_bytes));
            inner_fields.push(FieldValue::Bytes64(object_root.to_bytes()));
        }
    }
    match &view.addressing {
        SwarmLocatorPayloadView::BitTorrentV1(bt) => {
            inner_fields.push(FieldValue::Bytes20(bt.btih));
            inner_fields.push(FieldValue::Bytes(bt.magnet_uri.as_bytes().to_vec()));
        }
        SwarmLocatorPayloadView::MerkleStreamNative(ms) => match &ms.relay_hint_uri {
            None => {
                inner_fields.push(FieldValue::Bool(false));
                inner_fields.push(FieldValue::Bytes(Vec::new()));
            }
            Some(uri) => {
                inner_fields.push(FieldValue::Bool(true));
                inner_fields.push(FieldValue::Bytes(uri.as_bytes().to_vec()));
            }
        },
    }

    let inner_schema = form
        .schema()
        .map_err(CompatibilitySuiteError::SwarmLocators)?;
    let inner_evm = encode_evm_frame(inner_schema, inner_fields)?;
    let Some(versioned_inner_len) = ENCODING_VERSION_TAG_BYTES.checked_add(inner_evm.len()) else {
        return Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: MAX_SWARM_LOCATOR_ENCODED_BYTES,
                actual_bytes: inner_evm.len(),
            },
        ));
    };
    let mut versioned_inner = Vec::with_capacity(versioned_inner_len);
    versioned_inner.push(SwarmLocatorEncodingVersion::V1.wire_code());
    versioned_inner.extend_from_slice(&inner_evm);
    let outer_schema = locator_subframe_schema()?;
    encode_evm_frame(
        outer_schema,
        vec![
            FieldValue::Uint8(form.locator_kind().wire_code()),
            FieldValue::Uint8(form.scope().wire_code()),
            FieldValue::Uint8(form.scheme_id().wire_code()),
            FieldValue::Uint8(form.codec_kind().wire_code()),
            FieldValue::Bytes(versioned_inner),
        ],
    )
}

pub(super) fn decode_locator_subframe(
    raw_subframe: &[u8],
) -> InternalAdmissionReturn<SwarmLocatorProduct> {
    let outer_schema = locator_subframe_schema()?;
    let outer_frame = decode_subframe_strict(outer_schema, raw_subframe)?;
    let [
        FieldValue::Uint8(raw_kind),
        FieldValue::Uint8(raw_scope),
        FieldValue::Uint8(raw_scheme),
        FieldValue::Uint8(raw_codec),
        FieldValue::Bytes(raw_inner),
    ] = outer_frame.fields()
    else {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    };
    let locator_kind = SwarmLocatorKind::try_from_wire_code(*raw_kind)
        .map_err(CompatibilitySuiteError::SwarmLocators)?;
    let scope = SwarmLocatorScope::try_from_wire_code(*raw_scope)
        .map_err(CompatibilitySuiteError::SwarmLocators)?;
    let scheme_id = CommitmentSchemeId::try_from_wire_code(*raw_scheme)
        .map_err(CompatibilitySuiteError::MerkleCommitment)?;
    let codec_kind = SwarmCodecKind::try_from_wire_code(*raw_codec)
        .map_err(CompatibilitySuiteError::SwarmLocators)?;

    let Some((&ver_byte, inner_abi)) = raw_inner.split_first() else {
        return Err(CompatibilitySuiteError::SwarmLocators(
            SwarmLocatorsError::EmptyCanonicalEncoding,
        ));
    };
    let version = SwarmLocatorEncodingVersion::try_from_wire_code(ver_byte).map_err(|_| {
        CompatibilitySuiteError::SwarmLocators(SwarmLocatorsError::UnsupportedEncodingVersion {
            wire_code: ver_byte,
        })
    })?;
    let SwarmLocatorEncodingVersion::V1 = version;

    let target_form = swarm_locator_form_from_parts(locator_kind, scope, scheme_id, codec_kind);
    let inner_schema = target_form
        .schema()
        .map_err(CompatibilitySuiteError::SwarmLocators)?;
    let inner_frame = decode_subframe_strict(inner_schema, inner_abi)?;
    let fields = inner_frame.fields();
    if fields.first() != Some(&FieldValue::Uint8(*raw_kind))
        || fields.get(1) != Some(&FieldValue::Uint8(*raw_scope))
        || fields.get(2) != Some(&FieldValue::Uint8(*raw_scheme))
    {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    }

    let (target, next_idx) = match scope {
        SwarmLocatorScope::RootOnly => {
            let Some(FieldValue::Bytes64(root_bytes)) = fields.get(3) else {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            };
            let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: *root_bytes,
            })
            .map_err(CompatibilitySuiteError::MerkleCommitment)?;
            (SwarmLocatorTargetView::RootOnly { object_root }, 4_usize)
        }
        SwarmLocatorScope::DeploymentCiphertext => {
            let (Some(FieldValue::Bytes64(dep_bytes)), Some(FieldValue::Bytes64(root_bytes))) =
                (fields.get(3), fields.get(4))
            else {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            };
            let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes: *dep_bytes },
            })
            .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
            let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: *root_bytes,
            })
            .map_err(CompatibilitySuiteError::MerkleCommitment)?;
            (
                SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id,
                    object_root,
                },
                5_usize,
            )
        }
        SwarmLocatorScope::DeploymentSidecar => {
            let (
                Some(FieldValue::Bytes64(dep_bytes)),
                Some(FieldValue::Bytes64(param_bytes)),
                Some(FieldValue::Bytes64(root_bytes)),
            ) = (fields.get(3), fields.get(4), fields.get(5))
            else {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            };
            let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes: *dep_bytes },
            })
            .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
            let parameter_set_digest =
                ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                    form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    view: ParameterSetDigestView {
                        bytes: *param_bytes,
                    },
                })
                .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
            let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: *root_bytes,
            })
            .map_err(CompatibilitySuiteError::MerkleCommitment)?;
            (
                SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id,
                    parameter_set_digest,
                    object_root,
                },
                6_usize,
            )
        }
    };

    let second_idx = next_idx
        .checked_add(1)
        .ok_or(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe)?;
    let addressing = match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let (Some(FieldValue::Bytes20(btih)), Some(FieldValue::Bytes(raw_magnet))) =
                (fields.get(next_idx), fields.get(second_idx))
            else {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            };
            let magnet_uri = std::str::from_utf8(raw_magnet)
                .map(str::to_owned)
                .map_err(|_| {
                    CompatibilitySuiteError::SwarmLocators(SwarmLocatorsError::InvalidMagnetUri {
                        byte_length: raw_magnet.len(),
                    })
                })?;
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih: *btih,
                magnet_uri,
            })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            let (Some(FieldValue::Bool(has_hint)), Some(FieldValue::Bytes(raw_hint))) =
                (fields.get(next_idx), fields.get(second_idx))
            else {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            };
            let relay_hint_uri = if *has_hint {
                let uri = std::str::from_utf8(raw_hint)
                    .map(str::to_owned)
                    .map_err(|_| {
                        CompatibilitySuiteError::SwarmLocators(
                            SwarmLocatorsError::InvalidRelayHintUri {
                                byte_length: raw_hint.len(),
                            },
                        )
                    })?;
                Some(uri)
            } else {
                if !raw_hint.is_empty() {
                    return Err(CompatibilitySuiteError::SwarmLocators(
                        SwarmLocatorsError::NonCanonicalEmptyRelayHint {
                            actual_bytes: raw_hint.len(),
                        },
                    ));
                }
                None
            };
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView { relay_hint_uri })
        }
    };

    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: target_form,
        view: SwarmLocatorView { target, addressing },
    })
    .map_err(CompatibilitySuiteError::SwarmLocators)
}

pub(super) fn validate_ciphertext_locators(
    deployment_id: &DeploymentId,
    deployment_scheme: CommitmentSchemeId,
    ciphertext_root: MerkleRoot,
    locators: &[SwarmLocatorProduct],
) -> InternalUnitReturn {
    let actual_locators = locators.len();
    if !(1..=MAX_LOCATORS_PER_SWARM_OBJECT).contains(&actual_locators) {
        return Err(CompatibilitySuiteError::SwarmLocatorCountOutOfBounds {
            min_locators: 1,
            max_locators: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_locators,
        });
    }
    let mut seen_views: Vec<SwarmLocatorView> = Vec::with_capacity(actual_locators);
    for (idx, locator) in locators.iter().enumerate() {
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: locator.form(),
            })
            .map_err(CompatibilitySuiteError::SwarmLocators)?;
        if locators[..idx].contains(locator) || seen_views.contains(&decoded.view) {
            return Err(CompatibilitySuiteError::DuplicateSwarmLocator);
        }
        let target_matches = locator.form().scheme_id() == deployment_scheme
            && match &decoded.view.target {
                SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: d,
                    object_root: r,
                } => d == deployment_id && *r == ciphertext_root,
                SwarmLocatorTargetView::RootOnly { .. }
                | SwarmLocatorTargetView::DeploymentSidecar { .. } => false,
            };
        if !target_matches {
            return Err(CompatibilitySuiteError::CiphertextLocatorTargetMismatch);
        }
        seen_views.push(decoded.view);
    }
    Ok(())
}

pub(super) fn validate_live_sidecars(
    deployment_id: &DeploymentId,
    statement_scheme: CommitmentSchemeId,
    deployment_scheme: CommitmentSchemeId,
    sidecars: &[HashCardSidecarBindingView],
) -> InternalUnitReturn {
    let actual_sidecars = sidecars.len();
    if !(1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS).contains(&actual_sidecars) {
        return Err(CompatibilitySuiteError::LiveSidecarCountOutOfBounds {
            min_sidecars: 1,
            max_sidecars: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            actual_sidecars,
        });
    }
    for (s_idx, sidecar) in sidecars.iter().enumerate() {
        let _ = sidecar
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
        if sidecars[..s_idx]
            .iter()
            .any(|earlier| earlier.parameter_set_digest == sidecar.parameter_set_digest)
        {
            return Err(CompatibilitySuiteError::DuplicateLiveParameterSetSidecar {
                parameter_set_digest: sidecar.parameter_set_digest.clone(),
            });
        }
        if sidecar.sidecar_root.scheme_id() != deployment_scheme {
            return Err(CompatibilitySuiteError::CommitmentSchemeMismatch {
                statement_scheme,
                actual_scheme: sidecar.sidecar_root.scheme_id(),
            });
        }
        let loc_count = sidecar.sidecar_locators.len();
        if !(1..=MAX_LOCATORS_PER_SWARM_OBJECT).contains(&loc_count) {
            return Err(CompatibilitySuiteError::SwarmLocatorCountOutOfBounds {
                min_locators: 1,
                max_locators: MAX_LOCATORS_PER_SWARM_OBJECT,
                actual_locators: loc_count,
            });
        }
        let mut seen_views: Vec<SwarmLocatorView> = Vec::with_capacity(loc_count);
        for (l_idx, locator) in sidecar.sidecar_locators.iter().enumerate() {
            let decoded = locator
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: locator.form(),
                })
                .map_err(CompatibilitySuiteError::SwarmLocators)?;
            if sidecar.sidecar_locators[..l_idx].contains(locator)
                || seen_views.contains(&decoded.view)
            {
                return Err(CompatibilitySuiteError::DuplicateSwarmLocator);
            }
            let target_matches = locator.form().scheme_id() == deployment_scheme
                && match &decoded.view.target {
                    SwarmLocatorTargetView::DeploymentSidecar {
                        deployment_id: d,
                        parameter_set_digest: p,
                        object_root: r,
                    } => {
                        d == deployment_id
                            && p == &sidecar.parameter_set_digest
                            && *r == sidecar.sidecar_root
                    }
                    SwarmLocatorTargetView::RootOnly { .. }
                    | SwarmLocatorTargetView::DeploymentCiphertext { .. } => false,
                };
            if !target_matches {
                return Err(CompatibilitySuiteError::SidecarLocatorTargetMismatch {
                    parameter_set_digest: sidecar.parameter_set_digest.clone(),
                });
            }
            seen_views.push(decoded.view);
        }
    }
    Ok(())
}
