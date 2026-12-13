//! Canonical `EvmAbiCodec` locator-set bundles, sidecar-binding sub-frames, sidecar-set bundles, and `extensions_and_bindings_bundle` packing and receipt decoding for [`super::DeploymentHashCardProduct`].

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};

use crate::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProduct, MAX_CONTENT_TERMS_ENCODED_BYTES,
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};
use crate::swarm_locators::SwarmLocatorProduct;

use super::descriptors_and_views::build_schema;
use super::hash_card_attestation_and_terms::{
    decode_advisory_backlink_wire, decode_content_terms_subframe,
    decode_upstream_attestation_subframe, encode_content_terms_subframe,
    encode_upstream_attestation_subframe, validate_advisory_backlink,
};
use super::hash_card_bundles::{decode_locator_subframe, encode_locator_subframe};
use super::interface::{
    CompatibilitySuiteSchemaReturn, InternalAdmissionReturn, InternalBytesReturn,
    MAX_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES, MAX_HASH_CARD_LIVE_PARAMETER_SETS,
    MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES, MAX_LOCATOR_SUBFRAME_ENCODED_BYTES,
    MAX_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES, MAX_LOCATORS_PER_SWARM_OBJECT,
    MAX_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES, MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
    MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES, MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
    MIN_LOCATOR_SUBFRAME_ENCODED_BYTES, MIN_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES,
    MIN_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES, MIN_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
    MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_products::{
    HashCardAdvisoryBacklinkView, HashCardSidecarBindingView, HashCardUpstreamAttestationView,
};
use super::products_statement_and_release::{decode_subframe_strict, encode_evm_frame};

pub(super) struct DecodedExtensionsBundle {
    pub(super) content_terms: ContentTermsProduct,
    pub(super) upstream_attestation: HashCardUpstreamAttestationView,
    pub(super) advisory_backlink: HashCardAdvisoryBacklinkView,
    pub(super) ciphertext_locators: Vec<SwarmLocatorProduct>,
    pub(super) live_sidecars: Vec<HashCardSidecarBindingView>,
}

fn locator_set_bundle_schema(count: usize) -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_LOCATOR_SUBFRAME_ENCODED_BYTES,
                max_bytes: MAX_LOCATOR_SUBFRAME_ENCODED_BYTES,
            });
            count
        ],
        MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
    )
}

fn sidecar_binding_schema() -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
                max_bytes: MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
            }),
        ],
        MAX_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES,
    )
}

fn sidecar_set_bundle_schema(count: usize) -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES,
                max_bytes: MAX_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES,
            });
            count
        ],
        MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
    )
}

fn locators_and_sidecars_bundle_schema() -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
                max_bytes: MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
            }),
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
                max_bytes: MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
            }),
        ],
        MAX_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES,
    )
}

fn extensions_and_bindings_bundle_schema() -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 32,
                max_bytes: MAX_CONTENT_TERMS_ENCODED_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
                max_bytes: MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
            }),
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES,
                max_bytes: MAX_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES,
            }),
        ],
        MAX_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES,
    )
}

fn encode_locator_set_bundle(locators: &[SwarmLocatorProduct]) -> InternalBytesReturn {
    let mut subframes = Vec::with_capacity(locators.len());
    for locator in locators {
        subframes.push(FieldValue::Bytes(encode_locator_subframe(locator)?));
    }
    let schema = locator_set_bundle_schema(subframes.len())?;
    encode_evm_frame(schema, subframes)
}

fn decode_locator_set_bundle(
    expected_count: usize,
    raw_bundle: &[u8],
) -> InternalAdmissionReturn<Vec<SwarmLocatorProduct>> {
    if !(1..=MAX_LOCATORS_PER_SWARM_OBJECT).contains(&expected_count) {
        return Err(CompatibilitySuiteError::SwarmLocatorCountOutOfBounds {
            min_locators: 1,
            max_locators: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_locators: expected_count,
        });
    }
    let schema = locator_set_bundle_schema(expected_count)?;
    let frame = decode_subframe_strict(schema, raw_bundle)?;
    let mut out = Vec::with_capacity(expected_count);
    for field in frame.fields() {
        let FieldValue::Bytes(raw_loc) = field else {
            return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
        };
        out.push(decode_locator_subframe(raw_loc)?);
    }
    Ok(out)
}

fn encode_sidecar_binding_subframe(sidecar: &HashCardSidecarBindingView) -> InternalBytesReturn {
    let param_bytes = sidecar
        .parameter_set_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?
        .bytes;
    let loc_count_u16 = u16::try_from(sidecar.sidecar_locators.len()).map_err(|_| {
        CompatibilitySuiteError::SwarmLocatorCountOutOfBounds {
            min_locators: 1,
            max_locators: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_locators: sidecar.sidecar_locators.len(),
        }
    })?;
    let loc_bundle = encode_locator_set_bundle(&sidecar.sidecar_locators)?;
    let schema = sidecar_binding_schema()?;
    encode_evm_frame(
        schema,
        vec![
            FieldValue::Bytes64(param_bytes),
            FieldValue::Uint8(sidecar.sidecar_root.scheme_id().wire_code()),
            FieldValue::Bytes64(sidecar.sidecar_root.to_bytes()),
            FieldValue::Uint16(loc_count_u16),
            FieldValue::Bytes(loc_bundle),
        ],
    )
}

fn decode_sidecar_binding_subframe(
    raw_subframe: &[u8],
) -> InternalAdmissionReturn<HashCardSidecarBindingView> {
    let schema = sidecar_binding_schema()?;
    let frame = decode_subframe_strict(schema, raw_subframe)?;
    let [
        FieldValue::Bytes64(param_bytes),
        FieldValue::Uint8(raw_scheme),
        FieldValue::Bytes64(root_bytes),
        FieldValue::Uint16(raw_loc_count),
        FieldValue::Bytes(raw_loc_bundle),
    ] = frame.fields()
    else {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    };
    let parameter_set_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: *param_bytes,
        },
    })
    .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
    let scheme_id = CommitmentSchemeId::try_from_wire_code(*raw_scheme)
        .map_err(CompatibilitySuiteError::MerkleCommitment)?;
    let sidecar_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: *root_bytes,
    })
    .map_err(CompatibilitySuiteError::MerkleCommitment)?;
    let sidecar_locators = decode_locator_set_bundle(usize::from(*raw_loc_count), raw_loc_bundle)?;
    Ok(HashCardSidecarBindingView {
        parameter_set_digest,
        sidecar_root,
        sidecar_locators,
    })
}

pub(super) fn encode_extensions_and_bindings_bundle(
    content_terms: &ContentTermsProduct,
    upstream_attestation: &HashCardUpstreamAttestationView,
    advisory_backlink: &HashCardAdvisoryBacklinkView,
    ciphertext_locators: &[SwarmLocatorProduct],
    live_sidecars: &[HashCardSidecarBindingView],
) -> InternalBytesReturn {
    validate_advisory_backlink(advisory_backlink)?;
    let terms_subframe = encode_content_terms_subframe(content_terms)?;
    let attestation_subframe = encode_upstream_attestation_subframe(upstream_attestation)?;
    let ct_loc_bundle = encode_locator_set_bundle(ciphertext_locators)?;
    let ct_loc_count_u16 = u16::try_from(ciphertext_locators.len()).map_err(|_| {
        CompatibilitySuiteError::SwarmLocatorCountOutOfBounds {
            min_locators: 1,
            max_locators: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_locators: ciphertext_locators.len(),
        }
    })?;

    let mut sidecar_subframes = Vec::with_capacity(live_sidecars.len());
    for sidecar in live_sidecars {
        sidecar_subframes.push(FieldValue::Bytes(encode_sidecar_binding_subframe(sidecar)?));
    }
    let sidecar_count_u16 = u16::try_from(live_sidecars.len()).map_err(|_| {
        CompatibilitySuiteError::LiveSidecarCountOutOfBounds {
            min_sidecars: 1,
            max_sidecars: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            actual_sidecars: live_sidecars.len(),
        }
    })?;
    let sidecars_bundle = encode_evm_frame(
        sidecar_set_bundle_schema(sidecar_subframes.len())?,
        sidecar_subframes,
    )?;
    let loc_and_side_bundle = encode_evm_frame(
        locators_and_sidecars_bundle_schema()?,
        vec![
            FieldValue::Uint16(ct_loc_count_u16),
            FieldValue::Bytes(ct_loc_bundle),
            FieldValue::Uint16(sidecar_count_u16),
            FieldValue::Bytes(sidecars_bundle),
        ],
    )?;

    encode_evm_frame(
        extensions_and_bindings_bundle_schema()?,
        vec![
            FieldValue::Uint8(content_terms.form_descriptor().wire_code()),
            FieldValue::Bytes(terms_subframe),
            FieldValue::Bytes(attestation_subframe),
            FieldValue::Uint8(advisory_backlink.presence().wire_code()),
            FieldValue::Bytes64(advisory_backlink.wire_root_bytes()),
            FieldValue::Bytes(loc_and_side_bundle),
        ],
    )
}

pub(super) fn decode_extensions_and_bindings_bundle(
    raw_bundle: &[u8],
) -> InternalAdmissionReturn<DecodedExtensionsBundle> {
    let ext_frame = decode_subframe_strict(extensions_and_bindings_bundle_schema()?, raw_bundle)?;
    let [
        FieldValue::Uint8(raw_terms_form),
        FieldValue::Bytes(raw_terms_subframe),
        FieldValue::Bytes(raw_att_subframe),
        FieldValue::Uint8(raw_adv_presence),
        FieldValue::Bytes64(raw_adv_root),
        FieldValue::Bytes(raw_loc_and_side),
    ] = ext_frame.fields()
    else {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    };

    let terms_form = ContentTermsFormDescriptor::try_from_wire_code(*raw_terms_form)
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
    let content_terms = decode_content_terms_subframe(terms_form, raw_terms_subframe)?;
    let upstream_attestation = decode_upstream_attestation_subframe(raw_att_subframe)?;
    let advisory_backlink = decode_advisory_backlink_wire(*raw_adv_presence, *raw_adv_root)?;

    let loc_side_frame =
        decode_subframe_strict(locators_and_sidecars_bundle_schema()?, raw_loc_and_side)?;
    let [
        FieldValue::Uint16(raw_ct_loc_count),
        FieldValue::Bytes(raw_ct_loc_bundle),
        FieldValue::Uint16(raw_sidecar_count),
        FieldValue::Bytes(raw_sidecars_bundle),
    ] = loc_side_frame.fields()
    else {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    };

    let ciphertext_locators =
        decode_locator_set_bundle(usize::from(*raw_ct_loc_count), raw_ct_loc_bundle)?;
    let sidecar_count = usize::from(*raw_sidecar_count);
    if !(1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS).contains(&sidecar_count) {
        return Err(CompatibilitySuiteError::LiveSidecarCountOutOfBounds {
            min_sidecars: 1,
            max_sidecars: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            actual_sidecars: sidecar_count,
        });
    }
    let sidecar_bundle_frame = decode_subframe_strict(
        sidecar_set_bundle_schema(sidecar_count)?,
        raw_sidecars_bundle,
    )?;
    let mut live_sidecars = Vec::with_capacity(sidecar_count);
    for field in sidecar_bundle_frame.fields() {
        let FieldValue::Bytes(raw_sidecar) = field else {
            return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
        };
        live_sidecars.push(decode_sidecar_binding_subframe(raw_sidecar)?);
    }

    Ok(DecodedExtensionsBundle {
        content_terms,
        upstream_attestation,
        advisory_backlink,
        ciphertext_locators,
        live_sidecars,
    })
}
