//! Per-case algebraic property and boundary-fixture checks for `run_hash_to_scalar_conformance`.

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldValue, ICanonicalWordCodec, build_field_frame,
};

use super::interface::{
    HashBytesToScalarParams, HashBytesToScalarPayload, HashBytesToScalarReturn,
    HashFrameToScalarParams, HashFrameToScalarPayload, HashFrameToScalarReturn,
    IHashToScalarCapability, MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, MAX_SCALAR_HASH_PAYLOAD_BYTES,
    ScalarFieldElement, ScalarFieldModulusId, ScalarHashDomainTag,
    ScalarHashDomainTagConstructorParams,
};
use super::mock::{ScalarHashDomainTagConstructorParamsOverrides, build_scalar_hash_domain_tag};
use super::mock_conformance::{
    ScalarHashConformanceCheck, ScalarHashConformanceError, ScalarHashConformanceReturn,
    ScalarHashConformanceSuccessReturn,
};
use super::mock_proptest::{sample_max_frame_for_schema, sample_min_frame_for_schema};

pub(super) fn verify_admitted_bytes_scalar(
    outcome: HashBytesToScalarReturn,
    modulus_id: ScalarFieldModulusId,
    context: &str,
) -> Result<ScalarFieldElement, ScalarHashConformanceError> {
    let ok = outcome.map_err(|err| ScalarHashConformanceError {
        failed_check: ScalarHashConformanceCheck::CanonicalModulusBounds,
        modulus_id,
        detail: format!("{context}: unexpected hash_bytes_to_scalar error: {err}"),
    })?;
    inspect_scalar_bounds_and_modulus(ok.scalar, modulus_id, context)
}

pub(super) fn verify_admitted_frame_scalar(
    outcome: HashFrameToScalarReturn,
    modulus_id: ScalarFieldModulusId,
    context: &str,
) -> Result<ScalarFieldElement, ScalarHashConformanceError> {
    let ok = outcome.map_err(|err| ScalarHashConformanceError {
        failed_check: ScalarHashConformanceCheck::CanonicalModulusBounds,
        modulus_id,
        detail: format!("{context}: unexpected hash_frame_to_scalar error: {err}"),
    })?;
    inspect_scalar_bounds_and_modulus(ok.scalar, modulus_id, context)
}

fn inspect_scalar_bounds_and_modulus(
    scalar: ScalarFieldElement,
    expected_modulus_id: ScalarFieldModulusId,
    context: &str,
) -> Result<ScalarFieldElement, ScalarHashConformanceError> {
    if *scalar.as_be_bytes() >= expected_modulus_id.modulus_be_bytes() {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::CanonicalModulusBounds,
            modulus_id: expected_modulus_id,
            detail: format!(
                "{context}: returned scalar bytes are not reduced below {}",
                expected_modulus_id.name()
            ),
        });
    }
    if scalar.modulus_id() != expected_modulus_id {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::ModulusParameterSensitivity,
            modulus_id: expected_modulus_id,
            detail: format!(
                "{context}: expected scalar modulus {}, got {}",
                expected_modulus_id.name(),
                scalar.modulus_id().name()
            ),
        });
    }
    Ok(scalar)
}

fn derive_distinct_domain_tag(domain_tag: &ScalarHashDomainTag) -> ScalarHashDomainTag {
    let tag = if domain_tag.byte_len() < MAX_SCALAR_HASH_DOMAIN_TAG_BYTES {
        let mut extended = String::from(domain_tag.as_str());
        extended.push('!');
        extended
    } else {
        let mut bytes = domain_tag.as_bytes().to_vec();
        bytes[0] = if bytes[0] == b'!' { b'~' } else { b'!' };
        String::from_utf8(bytes).expect("toggled visible ASCII byte remains valid UTF-8")
    };
    ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams { tag })
        .expect("derived distinct domain tag satisfies ScalarHashDomainTag invariants")
}

fn derive_distinct_raw_bytes(raw_bytes: &[u8]) -> Vec<u8> {
    if raw_bytes.len() < MAX_SCALAR_HASH_PAYLOAD_BYTES {
        let mut extended = raw_bytes.to_vec();
        extended.push(0x01_u8);
        extended
    } else {
        let mut mutated = raw_bytes.to_vec();
        mutated[0] ^= 0xFF_u8;
        mutated
    }
}

fn derive_distinct_frame(schema: &FieldFrameSchema, frame: &FieldFrame) -> Option<FieldFrame> {
    let mut mutated_fields = frame.fields().to_vec();
    for (index, descriptor) in schema.descriptors().iter().enumerate() {
        let changed = match (*descriptor, &mut mutated_fields[index]) {
            (FieldDescriptor::Bool, FieldValue::Bool(flag)) => {
                *flag = !*flag;
                true
            }
            (FieldDescriptor::Uint8, FieldValue::Uint8(val)) => {
                *val = val.wrapping_add(1);
                true
            }
            (FieldDescriptor::Uint16, FieldValue::Uint16(val)) => {
                *val = val.wrapping_add(1);
                true
            }
            (FieldDescriptor::Uint32, FieldValue::Uint32(val)) => {
                *val = val.wrapping_add(1);
                true
            }
            (FieldDescriptor::Uint64, FieldValue::Uint64(val)) => {
                *val = val.wrapping_add(1);
                true
            }
            (FieldDescriptor::Uint256, FieldValue::Uint256(arr)) => {
                arr[31] ^= 0x01_u8;
                true
            }
            (FieldDescriptor::Bytes20, FieldValue::Bytes20(arr)) => {
                arr[19] ^= 0x01_u8;
                true
            }
            (FieldDescriptor::Bytes32, FieldValue::Bytes32(arr)) => {
                arr[31] ^= 0x01_u8;
                true
            }
            (FieldDescriptor::Bytes64, FieldValue::Bytes64(arr)) => {
                arr[63] ^= 0x01_u8;
                true
            }
            (FieldDescriptor::Bytes(bounds), FieldValue::Bytes(bytes)) => {
                if !bytes.is_empty() {
                    bytes[0] ^= 0x01_u8;
                    true
                } else if bounds.max_bytes >= 1 {
                    bytes.push(0x01_u8);
                    true
                } else {
                    false
                }
            }
            (
                FieldDescriptor::Bool
                | FieldDescriptor::Uint8
                | FieldDescriptor::Uint16
                | FieldDescriptor::Uint32
                | FieldDescriptor::Uint64
                | FieldDescriptor::Uint256
                | FieldDescriptor::Bytes20
                | FieldDescriptor::Bytes32
                | FieldDescriptor::Bytes64
                | FieldDescriptor::Bytes(_),
                _,
            ) => false,
        };
        if changed {
            return Some(build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(mutated_fields),
            }));
        }
    }
    None
}

pub(super) fn verify_case_properties<H: IHashToScalarCapability>(
    capability: &H,
    modulus_id: ScalarFieldModulusId,
    domain_tag: &ScalarHashDomainTag,
    raw_bytes: &[u8],
    schema: &FieldFrameSchema,
    frame: &FieldFrame,
) -> ScalarHashConformanceReturn {
    let first_bytes = verify_admitted_bytes_scalar(
        capability.hash_bytes_to_scalar(
            HashBytesToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashBytesToScalarPayload { bytes: raw_bytes },
        ),
        modulus_id,
        "hash_bytes_to_scalar primary",
    )?;
    let second_bytes = verify_admitted_bytes_scalar(
        capability.hash_bytes_to_scalar(
            HashBytesToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashBytesToScalarPayload { bytes: raw_bytes },
        ),
        modulus_id,
        "hash_bytes_to_scalar repeat",
    )?;
    if first_bytes != second_bytes {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::DeterministicRepeatability,
            modulus_id,
            detail: String::from(
                "hash_bytes_to_scalar produced divergent outputs on identical inputs",
            ),
        });
    }

    let alt_domain = derive_distinct_domain_tag(domain_tag);
    let alt_domain_bytes_scalar = verify_admitted_bytes_scalar(
        capability.hash_bytes_to_scalar(
            HashBytesToScalarParams {
                modulus_id,
                domain_tag: alt_domain.clone(),
            },
            HashBytesToScalarPayload { bytes: raw_bytes },
        ),
        modulus_id,
        "hash_bytes_to_scalar domain separation",
    )?;
    if alt_domain_bytes_scalar == first_bytes {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::DomainTagSeparation,
            modulus_id,
            detail: String::from(
                "hash_bytes_to_scalar collided across distinct ScalarHashDomainTag values",
            ),
        });
    }

    let alt_raw = derive_distinct_raw_bytes(raw_bytes);
    let alt_payload_bytes_scalar = verify_admitted_bytes_scalar(
        capability.hash_bytes_to_scalar(
            HashBytesToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashBytesToScalarPayload { bytes: &alt_raw },
        ),
        modulus_id,
        "hash_bytes_to_scalar payload sensitivity",
    )?;
    if alt_payload_bytes_scalar == first_bytes {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::PayloadSensitivity,
            modulus_id,
            detail: String::from("hash_bytes_to_scalar collided across distinct raw byte slices"),
        });
    }

    let first_frame = verify_admitted_frame_scalar(
        capability.hash_frame_to_scalar(
            HashFrameToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashFrameToScalarPayload { schema, frame },
        ),
        modulus_id,
        "hash_frame_to_scalar primary",
    )?;
    let second_frame = verify_admitted_frame_scalar(
        capability.hash_frame_to_scalar(
            HashFrameToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashFrameToScalarPayload { schema, frame },
        ),
        modulus_id,
        "hash_frame_to_scalar repeat",
    )?;
    if first_frame != second_frame {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::DeterministicRepeatability,
            modulus_id,
            detail: String::from(
                "hash_frame_to_scalar produced divergent outputs on identical inputs",
            ),
        });
    }

    let alt_domain_frame_scalar = verify_admitted_frame_scalar(
        capability.hash_frame_to_scalar(
            HashFrameToScalarParams {
                modulus_id,
                domain_tag: alt_domain,
            },
            HashFrameToScalarPayload { schema, frame },
        ),
        modulus_id,
        "hash_frame_to_scalar domain separation",
    )?;
    if alt_domain_frame_scalar == first_frame {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::DomainTagSeparation,
            modulus_id,
            detail: String::from(
                "hash_frame_to_scalar collided across distinct ScalarHashDomainTag values",
            ),
        });
    }

    if let Some(alt_frame) = derive_distinct_frame(schema, frame) {
        let alt_frame_scalar = verify_admitted_frame_scalar(
            capability.hash_frame_to_scalar(
                HashFrameToScalarParams {
                    modulus_id,
                    domain_tag: domain_tag.clone(),
                },
                HashFrameToScalarPayload {
                    schema,
                    frame: &alt_frame,
                },
            ),
            modulus_id,
            "hash_frame_to_scalar payload sensitivity",
        )?;
        if alt_frame_scalar == first_frame {
            return Err(ScalarHashConformanceError {
                failed_check: ScalarHashConformanceCheck::PayloadSensitivity,
                modulus_id,
                detail: String::from(
                    "hash_frame_to_scalar collided across distinct structured FieldFrame values",
                ),
            });
        }
    }

    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
    let encoded_inner = codec
        .encode_frame(
            EncodeFrameParams {
                schema: schema.clone(),
            },
            EncodeFramePayload { frame },
        )
        .expect("conformance fixture frame encodes under its schema");
    if encoded_inner.bytes.len() <= MAX_SCALAR_HASH_PAYLOAD_BYTES {
        let raw_over_encoded_frame = verify_admitted_bytes_scalar(
            capability.hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id,
                    domain_tag: domain_tag.clone(),
                },
                HashBytesToScalarPayload {
                    bytes: &encoded_inner.bytes,
                },
            ),
            modulus_id,
            "raw_bytes_vs_structured_frame_separation",
        )?;
        if raw_over_encoded_frame == first_frame {
            return Err(ScalarHashConformanceError {
                failed_check: ScalarHashConformanceCheck::RawBytesVsStructuredFrameSeparation,
                modulus_id,
                detail: String::from(
                    "raw bytes identical to serialized FieldFrame collided with hash_frame_to_scalar",
                ),
            });
        }
    }

    Ok(ScalarHashConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_boundary_fixtures<H: IHashToScalarCapability>(
    capability: &H,
    schemas: &[FieldFrameSchema],
) -> ScalarHashConformanceReturn {
    let min_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("!")),
    });
    let max_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some("~".repeat(MAX_SCALAR_HASH_DOMAIN_TAG_BYTES)),
    });
    let mut verified: usize = 0;

    for modulus_id in ScalarFieldModulusId::ALL {
        for schema in schemas {
            let min_frame = sample_min_frame_for_schema(schema);
            let step_min =
                verify_case_properties(capability, modulus_id, &min_tag, &[], schema, &min_frame)?;
            verified = verified
                .checked_add(step_min.cases_verified)
                .expect("conformance case count fits in usize");

            let max_frame = sample_max_frame_for_schema(schema);
            let step_max = verify_case_properties(
                capability,
                modulus_id,
                &max_tag,
                &[0xFF_u8; 64],
                schema,
                &max_frame,
            )?;
            verified = verified
                .checked_add(step_max.cases_verified)
                .expect("conformance case count fits in usize");
        }
    }

    Ok(ScalarHashConformanceSuccessReturn {
        cases_verified: verified,
    })
}
