//! Shrinking malformed-encoding `proptest` generators for [`CompatibilityStatementProduct`] and [`ReleaseCompatibilitySetProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::evm_abi::{
    EvmAbiCodec, EvmAbiCodecConstructorParams, MalformedEvmAbiStrategyParams,
    arb_malformed_evm_abi_bytes,
};
use canonical_codec::field_frame::{
    ByteLengthBounds, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams, EncodeFramePayload,
    FieldDescriptor, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use crate::delivery_statements::VerifierForm;
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteEncodingVersion,
    MAX_RELEASE_ADMITTED_SUITES, MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
    MAX_RELEASE_STATEMENTS_BUNDLE_BYTES, MIN_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
    PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES, PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    RawBytesStrategy, ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
    SuiteHashToScalarIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use super::interface_error::{
    CompatibilityStatementProductStrategy, ReleaseCompatibilitySetProductStrategy,
};
use super::interface_products::{
    CompatibilityStatementConstructorParams, CompatibilityStatementProduct,
    ReleaseCompatibilitySetProduct,
};
use super::mock::{
    CompatibilityStatementConstructorParamsOverrides, build_compatibility_statement_product,
    default_statement_view_for_form_and_chain,
};
use super::mock_release_and_conformance::{
    ReleaseCompatibilitySetConstructorParamsOverrides, build_release_compatibility_set_product,
};

pub(super) fn prepend_encoding_version(version_byte: u8, abi_bytes: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES + abi_bytes.len());
    out.push(version_byte);
    out.extend_from_slice(&abi_bytes);
    out
}

pub(super) fn encode_raw_evm_fields(schema: &FieldFrameSchema, fields: Vec<FieldValue>) -> Vec<u8> {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("synthetic FieldFrame satisfies structural bounds");
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams {
                schema: schema.clone(),
            },
            EncodeFramePayload { frame: &frame },
        )
        .expect("synthetic FieldFrame encodes under schema")
        .bytes
}

pub(super) fn encode_v1_raw_evm_fields(
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    prepend_encoding_version(
        CompatibilitySuiteEncodingVersion::V1.wire_code(),
        encode_raw_evm_fields(schema, fields),
    )
}

pub(super) fn decode_raw_evm_fields(schema: &FieldFrameSchema, bytes: &[u8]) -> Vec<FieldValue> {
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .decode_frame(
            DecodeFrameParams {
                schema: schema.clone(),
            },
            DecodeFramePayload { bytes },
        )
        .expect("valid canonical bytes decode under schema")
        .frame
        .fields()
        .to_vec()
}

pub(super) fn decode_v1_raw_evm_fields(
    schema: &FieldFrameSchema,
    versioned_bytes: &[u8],
) -> Vec<FieldValue> {
    decode_raw_evm_fields(schema, &versioned_bytes[ENCODING_VERSION_TAG_BYTES..])
}

/// Shrinking malformed-encoding `proptest` generator for [`CompatibilityStatementProduct`] wrapped under `form_descriptor`.
pub fn arb_malformed_compatibility_statement_product(
    form_descriptor: CompatibilityStatementFormDescriptor,
) -> CompatibilityStatementProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("statement schema builds validly");
    let valid =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_abi = valid.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let base_fields = decode_v1_raw_evm_fields(&schema, &valid.encoding);

    let abi_for_zero_ver = canonical_abi.clone();
    let abi_for_high_ver = canonical_abi.clone();
    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        Just(vec![CompatibilitySuiteEncodingVersion::V1.wire_code()]).boxed(),
        Just(prepend_encoding_version(0_u8, abi_for_zero_ver)).boxed(),
        (2_u8..=u8::MAX)
            .prop_map(move |ver| prepend_encoding_version(ver, abi_for_high_ver.clone()))
            .boxed(),
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: canonical_abi,
        })
        .prop_map(|abi| {
            prepend_encoding_version(CompatibilitySuiteEncodingVersion::V1.wire_code(), abi)
        })
        .boxed(),
    ];

    // Unknown and mismatched statement_form wire codes (slot 0).
    let mut unknown_form = base_fields.clone();
    unknown_form[0] = FieldValue::Uint8(0);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, unknown_form)).boxed());

    let wrong_form_code = match form_descriptor {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            CompatibilityStatementFormDescriptor::HybridDualCombiner.wire_code()
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner
        | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice.wire_code()
        }
    };
    let mut mismatched_form = base_fields.clone();
    mismatched_form[0] = FieldValue::Uint8(wrong_form_code);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, mismatched_form)).boxed());

    // All-zero suite_id (slot 1).
    let mut zero_suite = base_fields.clone();
    zero_suite[1] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, zero_suite)).boxed());

    // Cross-algebra KEM mismatch (slot 2).
    let wrong_kem = match form_descriptor {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            SuiteKemConstructionIdentifier::Bb1DepthOne.wire_code()
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner
        | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            SuiteKemConstructionIdentifier::C12Mp.wire_code()
        }
    };
    let mut bad_kem = base_fields.clone();
    bad_kem[2] = FieldValue::Uint8(wrong_kem);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_kem)).boxed());

    // IdentityScope mismatch (slot 4) and CapabilityChoice mismatch (slot 5).
    let mut bad_scope = base_fields.clone();
    bad_scope[4] = FieldValue::Uint8(match form_descriptor {
        CompatibilityStatementFormDescriptor::HybridDualCombiner => {
            IdentityScope::Asset.wire_code()
        }
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
        | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            IdentityScope::Entitlement.wire_code()
        }
    });
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_scope)).boxed());

    let mut bad_cap = base_fields.clone();
    bad_cap[5] = FieldValue::Uint8(AlgebraicCapabilityChoice::Bn254.wire_code());
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_cap)).boxed());

    // Cross-category Cat5 vs Cat3 mismatches on PurePostQuantumLattice.
    if form_descriptor == CompatibilityStatementFormDescriptor::PurePostQuantumLattice {
        let mut cross_cat_env = base_fields.clone();
        cross_cat_env[7] = FieldValue::Uint8(EnvelopeAlgebraIdentifier::ModuleLweCat3.wire_code());
        arms.push(Just(encode_v1_raw_evm_fields(&schema, cross_cat_env)).boxed());

        let mut cross_cat_proof = base_fields.clone();
        cross_cat_proof[10] = FieldValue::Uint8(VerifierForm::Lnp22VeCat3RegimeB.wire_code());
        arms.push(Just(encode_v1_raw_evm_fields(&schema, cross_cat_proof)).boxed());
    }

    // Q17g pairwise envelope algebra (slot 7) and unknown statement_version u16 wire code (slot 9).
    let mut pairwise_alg = base_fields.clone();
    pairwise_alg[7] = FieldValue::Uint8(EnvelopeAlgebraIdentifier::MlKem1024Pairwise.wire_code());
    arms.push(Just(encode_v1_raw_evm_fields(&schema, pairwise_alg)).boxed());

    let mut bad_ver = base_fields.clone();
    bad_ver[9] = FieldValue::Uint16(0x9999);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_ver)).boxed());

    // Option H1 and ChainPq violations.
    if form_descriptor.uses_lattice_algebra() {
        let mut blake_kdf = base_fields.clone();
        blake_kdf[12] = FieldValue::Uint8(SuiteKdfIdentifier::Blake3Keyed.wire_code());
        arms.push(Just(encode_v1_raw_evm_fields(&schema, blake_kdf)).boxed());

        let mut bao_scheme = base_fields.clone();
        bao_scheme[13] = FieldValue::Uint8(CommitmentSchemeId::Blake3Bao1k.wire_code());
        arms.push(Just(encode_v1_raw_evm_fields(&schema, bao_scheme)).boxed());
    } else {
        let mut classical_on_pq = base_fields.clone();
        classical_on_pq[15] = FieldValue::Uint8(SuiteChainFormsIdentifier::ChainPq.wire_code());
        arms.push(Just(encode_v1_raw_evm_fields(&schema, classical_on_pq)).boxed());
    }

    // Pairing hash_to_scalar (slot 16) and target-group curve (slot 17) mismatches.
    if form_descriptor.uses_pairing_collaborators() {
        let mut bad_h2s = base_fields.clone();
        bad_h2s[16] = FieldValue::Uint8(match form_descriptor {
            CompatibilityStatementFormDescriptor::HybridDualCombiner => {
                SuiteHashToScalarIdentifier::Keccak256.wire_code()
            }
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
            | CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
                SuiteHashToScalarIdentifier::CShake256Wide.wire_code()
            }
        });
        arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_h2s)).boxed());

        let mut bad_tg = base_fields;
        bad_tg[17] = FieldValue::Uint8(SuiteTargetGroupEncodingIdentifier::Bn254Eip197.wire_code());
        arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_tg)).boxed());
    }

    Union::new(arms)
        .prop_map(move |encoding| CompatibilityStatementProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

pub(super) fn pack_raw_release_entry(statement: &CompatibilityStatementProduct) -> Vec<u8> {
    let entry_schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
                max_bytes: PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
            }),
        ],
        max_encoded_bytes: MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
    })
    .expect("release entry schema builds");
    encode_raw_evm_fields(
        &entry_schema,
        vec![
            FieldValue::Uint8(statement.form_descriptor().wire_code()),
            FieldValue::Bytes(statement.encoding.clone()),
        ],
    )
}

pub(super) fn pack_raw_release_bundle(entries: Vec<Vec<u8>>) -> Vec<u8> {
    let count = entries.len();
    let bundle_schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
                max_bytes: MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
            });
            count
        ],
        max_encoded_bytes: MAX_RELEASE_STATEMENTS_BUNDLE_BYTES,
    })
    .expect("release bundle schema builds");
    let fields = entries.into_iter().map(FieldValue::Bytes).collect();
    encode_raw_evm_fields(&bundle_schema, fields)
}

/// Shrinking malformed-encoding `proptest` generator for [`ReleaseCompatibilitySetProduct`] wrapped under `form_descriptor`.
pub fn arb_malformed_release_compatibility_set_product(
    form_descriptor: ReleaseCompatibilitySetFormDescriptor,
) -> ReleaseCompatibilitySetProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("release-set schema builds validly");
    let valid = build_release_compatibility_set_product(
        ReleaseCompatibilitySetConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        },
    );
    let canonical_abi = valid.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let base_fields = decode_v1_raw_evm_fields(&schema, &valid.encoding);

    let abi_for_zero_ver = canonical_abi.clone();
    let abi_for_high_ver = canonical_abi.clone();
    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        Just(vec![CompatibilitySuiteEncodingVersion::V1.wire_code()]).boxed(),
        Just(prepend_encoding_version(0_u8, abi_for_zero_ver)).boxed(),
        (2_u8..=u8::MAX)
            .prop_map(move |ver| prepend_encoding_version(ver, abi_for_high_ver.clone()))
            .boxed(),
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: canonical_abi,
        })
        .prop_map(|abi| {
            prepend_encoding_version(CompatibilitySuiteEncodingVersion::V1.wire_code(), abi)
        })
        .boxed(),
    ];

    // Unknown and mismatched release_form wire codes (slot 0).
    let mut unknown_form = base_fields.clone();
    unknown_form[0] = FieldValue::Uint8(0);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, unknown_form)).boxed());

    let wrong_form_code = match form_descriptor {
        ReleaseCompatibilitySetFormDescriptor::DualStage => {
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly.wire_code()
        }
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly => {
            ReleaseCompatibilitySetFormDescriptor::DualStage.wire_code()
        }
    };
    let mut mismatched_form = base_fields.clone();
    mismatched_form[0] = FieldValue::Uint8(wrong_form_code);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, mismatched_form)).boxed());

    // All-zero release_set_digest (slot 1).
    let mut zero_digest = base_fields.clone();
    zero_digest[1] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, zero_digest)).boxed());

    // Out-of-bounds statement_count (0 and MAX + 1 in slot 2).
    let mut zero_count = base_fields.clone();
    zero_count[2] = FieldValue::Uint16(0);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, zero_count)).boxed());

    let over_u16 = u16::try_from(MAX_RELEASE_ADMITTED_SUITES + 1).expect("MAX + 1 fits in u16");
    let mut over_count = base_fields.clone();
    over_count[2] = FieldValue::Uint16(over_u16);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, over_count)).boxed());

    let pq_low = CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        view: default_statement_view_for_form_and_chain(
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            Some(SuiteChainFormsIdentifier::ChainPq),
            Some(0x11),
        ),
    })
    .expect("pq_low statement builds");
    let pq_high = CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        view: default_statement_view_for_form_and_chain(
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            Some(SuiteChainFormsIdentifier::ChainPq),
            Some(0x22),
        ),
    })
    .expect("pq_high statement builds");
    let classical_evm =
        CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
            form_descriptor: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            view: default_statement_view_for_form_and_chain(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                Some(SuiteChainFormsIdentifier::Evm),
                Some(0x33),
            ),
        })
        .expect("classical_evm statement builds");

    // Unsupported embedded statement CompatibilitySuiteEncodingVersion byte (2_u8).
    let mut bad_ver_stmt = pq_low.clone();
    bad_ver_stmt.encoding[0] = 2_u8;
    let bad_ver_bundle = pack_raw_release_bundle(vec![pack_raw_release_entry(&bad_ver_stmt)]);
    let mut bad_ver_fields = base_fields.clone();
    bad_ver_fields[2] = FieldValue::Uint16(1);
    bad_ver_fields[3] = FieldValue::Bytes(bad_ver_bundle);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_ver_fields)).boxed());

    // Duplicate suite_id entries.
    let dup_bundle = pack_raw_release_bundle(vec![
        pack_raw_release_entry(&pq_low),
        pack_raw_release_entry(&pq_low),
    ]);
    let mut dup_fields = base_fields.clone();
    dup_fields[2] = FieldValue::Uint16(2);
    dup_fields[3] = FieldValue::Bytes(dup_bundle);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, dup_fields)).boxed());

    // Unsorted descending suite_id entries.
    let unsorted_bundle = pack_raw_release_bundle(vec![
        pack_raw_release_entry(&pq_high),
        pack_raw_release_entry(&pq_low),
    ]);
    let mut unsorted_fields = base_fields.clone();
    unsorted_fields[2] = FieldValue::Uint16(2);
    unsorted_fields[3] = FieldValue::Bytes(unsorted_bundle);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, unsorted_fields)).boxed());

    // Non-canonical trailing word inside an entry sub-frame.
    let mut dirty_entry = pack_raw_release_entry(&pq_low);
    dirty_entry.extend_from_slice(&[0_u8; 32]);
    let dirty_bundle = pack_raw_release_bundle(vec![dirty_entry]);
    let mut dirty_fields = base_fields.clone();
    dirty_fields[2] = FieldValue::Uint16(1);
    dirty_fields[3] = FieldValue::Bytes(dirty_bundle);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, dirty_fields)).boxed());

    // Stage-coverage / classical-in-PQ-cutover violations.
    match form_descriptor {
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly => {
            let classical_bundle =
                pack_raw_release_bundle(vec![pack_raw_release_entry(&classical_evm)]);
            let mut classical_fields = base_fields;
            classical_fields[2] = FieldValue::Uint16(1);
            classical_fields[3] = FieldValue::Bytes(classical_bundle);
            arms.push(Just(encode_v1_raw_evm_fields(&schema, classical_fields)).boxed());
        }
        ReleaseCompatibilitySetFormDescriptor::DualStage => {
            let pq_only_bundle = pack_raw_release_bundle(vec![pack_raw_release_entry(&pq_low)]);
            let mut missing_classical = base_fields;
            missing_classical[2] = FieldValue::Uint16(1);
            missing_classical[3] = FieldValue::Bytes(pq_only_bundle);
            arms.push(Just(encode_v1_raw_evm_fields(&schema, missing_classical)).boxed());
        }
    }

    Union::new(arms)
        .prop_map(move |encoding| ReleaseCompatibilitySetProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
