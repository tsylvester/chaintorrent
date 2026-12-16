//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) across all six single-family boundary products in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{SignatureEncodingVersion, SignatureKeyUsageIsolation};
use super::interface_descriptors::{SigningKeyFormDescriptor, VerifyingKeyFormDescriptor};
use super::interface_error::{
    InternalByteVecStrategy, SigningKeyProductStrategy, SingleUseSigningMaterialStrategy,
    VerifyingKeyProductStrategy,
};
use super::interface_products::{SigningKeyProduct, SingleUseSigningMaterial, VerifyingKeyProduct};
use super::mock::{
    SigningKeyConstructorParamsOverrides, VerifyingKeyConstructorParamsOverrides,
    build_signing_key_product, build_verifying_key_product,
};

pub(super) fn other_scheme(scheme_id: SignatureSchemeId) -> SignatureSchemeId {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => SignatureSchemeId::Ed25519,
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::EcdsaP384 => SignatureSchemeId::MlDsa87,
    }
}

pub(super) fn other_isolation(isolation: SignatureKeyUsageIsolation) -> SignatureKeyUsageIsolation {
    match isolation {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => {
            SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse
        }
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
            SignatureKeyUsageIsolation::SingleSchemeIsolated
        }
    }
}

pub(super) fn raw_wire_corruptions(canonical_bytes: Vec<u8>) -> InternalByteVecStrategy {
    let for_bad_version = canonical_bytes.clone();
    let bad_version = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |ver| {
        let mut out = for_bad_version.clone();
        if out.is_empty() {
            out.push(ver);
        } else {
            out[0] = ver;
        }
        out
    });
    let max_trunc = canonical_bytes.len().saturating_sub(1).max(1);
    let for_trunc = canonical_bytes.clone();
    let truncated = (1_usize..=max_trunc).prop_map(move |cut| for_trunc[..cut].to_vec());
    let for_trailing = canonical_bytes;
    let trailing = collection::vec(any::<u8>(), 1..=16).prop_map(move |extra| {
        let mut out = for_trailing.clone();
        out.extend_from_slice(&extra);
        out
    });
    prop_oneof![
        Just(Vec::new()),
        Just(vec![SignatureEncodingVersion::V1.wire_code()]),
        bad_version,
        truncated,
        trailing,
    ]
    .boxed()
}

fn secret_form_for_signing_key_len(
    form_descriptor: SigningKeyFormDescriptor,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    if form_descriptor.material_kind() == SecretMaterialKind::PostQuantumAnchorKey {
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        }
    } else {
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        }
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`SigningKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_signing_key_product(
    form_descriptor: SigningKeyFormDescriptor,
) -> SigningKeyProductStrategy {
    let valid_seed = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid_bytes = valid_seed.custody.expose_secret_bytes().to_vec();
    let wrong_material_form =
        if form_descriptor.material_kind() == SecretMaterialKind::PostQuantumAnchorKey {
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: valid_bytes.len(),
            }
        } else {
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: valid_bytes.len(),
            }
        };
    let mut bad_version_bytes = valid_bytes.clone();
    bad_version_bytes[0] = 0_u8;

    let mut bad_scheme_bytes = valid_bytes.clone();
    let wrong_scheme_be = other_scheme(form_descriptor.scheme_id())
        .wire_code()
        .to_be_bytes();
    bad_scheme_bytes[1] = wrong_scheme_be[0];
    bad_scheme_bytes[2] = wrong_scheme_be[1];

    let mut unknown_scheme_bytes = valid_bytes.clone();
    unknown_scheme_bytes[1] = 0xFF;
    unknown_scheme_bytes[2] = 0xFF;

    let mut bad_isolation_bytes = valid_bytes.clone();
    bad_isolation_bytes[3] = other_isolation(form_descriptor.usage_isolation()).wire_code();

    let mut zero_commitment_bytes = valid_bytes.clone();
    zero_commitment_bytes[4..68].fill(0_u8);

    let mut non_canonical_presence_bytes = valid_bytes.clone();
    non_canonical_presence_bytes[68] = 2_u8;

    let key_len = form_descriptor.key_byte_length();
    let key_start = valid_bytes.len() - key_len;
    let mut zero_key_bytes = valid_bytes.clone();
    zero_key_bytes[key_start..].fill(0_u8);

    let mut bad_key_len_header_bytes = valid_bytes.clone();
    let short_u32 = u32::try_from(key_len.saturating_sub(1)).expect("key_len fits in u32");
    bad_key_len_header_bytes[key_start - 4..key_start].copy_from_slice(&short_u32.to_be_bytes());

    let truncated_bytes = valid_bytes[..ENCODING_VERSION_TAG_BYTES].to_vec();
    let mut trailing_bytes = valid_bytes.clone();
    trailing_bytes.push(0xAA);

    let mut arms: Vec<(SecretFormDescriptor, Vec<u8>)> = vec![
        (wrong_material_form, valid_bytes.clone()),
        (form_descriptor.secret_form_descriptor(), bad_version_bytes),
        (form_descriptor.secret_form_descriptor(), bad_scheme_bytes),
        (
            form_descriptor.secret_form_descriptor(),
            unknown_scheme_bytes,
        ),
        (
            form_descriptor.secret_form_descriptor(),
            bad_isolation_bytes,
        ),
        (
            form_descriptor.secret_form_descriptor(),
            zero_commitment_bytes,
        ),
        (
            form_descriptor.secret_form_descriptor(),
            non_canonical_presence_bytes,
        ),
        (form_descriptor.secret_form_descriptor(), zero_key_bytes),
        (
            form_descriptor.secret_form_descriptor(),
            bad_key_len_header_bytes,
        ),
        (
            secret_form_for_signing_key_len(form_descriptor, truncated_bytes.len()),
            truncated_bytes,
        ),
        (
            secret_form_for_signing_key_len(form_descriptor, trailing_bytes.len()),
            trailing_bytes,
        ),
    ];

    if form_descriptor.usage_isolation()
        == SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse
    {
        let mut zero_component = valid_bytes.clone();
        zero_component[69..133].fill(0_u8);
        arms.push((form_descriptor.secret_form_descriptor(), zero_component));

        let mut duplicate_component = valid_bytes;
        let first_comp = duplicate_component[69..133].to_vec();
        duplicate_component[133..197].copy_from_slice(&first_comp);
        arms.push((
            form_descriptor.secret_form_descriptor(),
            duplicate_component,
        ));
    }

    (0_usize..arms.len(), 2_u8..=u8::MAX)
        .prop_map(move |(idx, alt_ver)| {
            let (mut secret_form, mut raw) = arms[idx].clone();
            if idx == 1 && (alt_ver & 1) == 1 {
                raw[0] = alt_ver;
            }
            if secret_form.declared_byte_length() != raw.len() {
                secret_form = SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: raw.len(),
                };
            }
            let custody = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(raw),
            });
            SigningKeyProduct {
                form_descriptor,
                custody,
            }
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for move-only [`SingleUseSigningMaterial`] under `form_descriptor`.
pub fn arb_malformed_single_use_signing_material(
    form_descriptor: SigningKeyFormDescriptor,
) -> SingleUseSigningMaterialStrategy {
    let valid_seed = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid_bytes = valid_seed.custody.expose_secret_bytes().to_vec();
    let expected_su_form = form_descriptor.single_use_form_descriptor();
    let public_wrong_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: valid_bytes.len(),
    };
    let asset_wrong_su_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: form_descriptor.secret_form_descriptor(),
    };

    prop_oneof![
        Just((0_u8, valid_bytes.clone())),
        Just((1_u8, valid_bytes)),
        arb_malformed_signing_key_product(form_descriptor)
            .prop_map(|malformed_sk| (2_u8, malformed_sk.custody.expose_secret_bytes().to_vec())),
    ]
    .prop_map(move |(mode, raw_bytes)| {
        let custody = match mode {
            0 => build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(public_wrong_su_form),
                material: Some(SingleUseMaterial::Public(raw_bytes)),
            }),
            1 => {
                let inner = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor.secret_form_descriptor()),
                    secret_bytes: Some(raw_bytes),
                });
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(asset_wrong_su_form),
                    material: Some(SingleUseMaterial::Secret(inner)),
                })
            }
            _ => {
                let secret_form = secret_form_for_signing_key_len(form_descriptor, raw_bytes.len());
                let su_form = if raw_bytes.len() == form_descriptor.encoded_byte_length() {
                    expected_su_form
                } else {
                    SingleUseFormDescriptor::Unscoped { secret_form }
                };
                let inner = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(raw_bytes),
                });
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(inner)),
                })
            }
        };
        SingleUseSigningMaterial {
            form_descriptor,
            custody,
        }
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`VerifyingKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_verifying_key_product(
    form_descriptor: VerifyingKeyFormDescriptor,
) -> VerifyingKeyProductStrategy {
    let valid_seed = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid_bytes = valid_seed.encoding;

    let mut wrong_scheme = valid_bytes.clone();
    let ws = other_scheme(form_descriptor.scheme_id())
        .wire_code()
        .to_be_bytes();
    wrong_scheme[1] = ws[0];
    wrong_scheme[2] = ws[1];

    let mut unknown_scheme = valid_bytes.clone();
    unknown_scheme[1] = 0x7F;
    unknown_scheme[2] = 0xFF;

    let mut wrong_isolation = valid_bytes.clone();
    wrong_isolation[3] = other_isolation(form_descriptor.usage_isolation()).wire_code();

    let mut zero_commitment = valid_bytes.clone();
    zero_commitment[4..68].fill(0_u8);

    let mut non_canonical_presence = valid_bytes.clone();
    non_canonical_presence[68] = 9_u8;

    let pk_header_offset = match form_descriptor.usage_isolation() {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => 69,
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => 197,
    };
    let mut zero_pk = valid_bytes.clone();
    zero_pk[pk_header_offset + 4..].fill(0_u8);

    let invalid_pk_len: usize = match form_descriptor.scheme_id() {
        SignatureSchemeId::Secp256k1 | SignatureSchemeId::EcdsaP256 => 40,
        SignatureSchemeId::EcdsaP384 => 60,
        SignatureSchemeId::MlDsa87
        | SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519 => 16,
    };
    let mut invalid_width_frame = valid_bytes[..pk_header_offset].to_vec();
    let invalid_len_u32 = u32::try_from(invalid_pk_len).expect("invalid_pk_len fits in u32");
    invalid_width_frame.extend_from_slice(&invalid_len_u32.to_be_bytes());
    invalid_width_frame.extend_from_slice(&vec![0x55_u8; invalid_pk_len]);

    let mut domain_corruptions = vec![
        wrong_scheme,
        unknown_scheme,
        wrong_isolation,
        zero_commitment,
        non_canonical_presence,
        zero_pk,
        invalid_width_frame,
    ];

    match form_descriptor.usage_isolation() {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => {
            let mut unexpected_comp = valid_bytes[..68].to_vec();
            unexpected_comp.push(1_u8);
            unexpected_comp.extend_from_slice(&[0x42_u8; BYTES64_IDENTIFIER_BYTES]);
            unexpected_comp.extend_from_slice(&[0x53_u8; BYTES64_IDENTIFIER_BYTES]);
            unexpected_comp.extend_from_slice(&valid_bytes[69..]);
            domain_corruptions.push(unexpected_comp);
        }
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
            let mut missing_comp = valid_bytes[..68].to_vec();
            missing_comp.push(0_u8);
            missing_comp.extend_from_slice(&valid_bytes[197..]);
            domain_corruptions.push(missing_comp);

            let mut zero_comp = valid_bytes.clone();
            zero_comp[69..133].fill(0_u8);
            domain_corruptions.push(zero_comp);

            let mut dup_comp = valid_bytes.clone();
            let outer = dup_comp[4..68].to_vec();
            dup_comp[69..133].copy_from_slice(&outer);
            domain_corruptions.push(dup_comp);
        }
    }

    let domain_strategy =
        (0_usize..domain_corruptions.len()).prop_map(move |idx| domain_corruptions[idx].clone());
    prop_oneof![raw_wire_corruptions(valid_bytes), domain_strategy]
        .prop_map(move |encoding| VerifyingKeyProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
