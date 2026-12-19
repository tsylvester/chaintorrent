//! Persisted minimal regression fixtures (`malformed_*_regression_fixtures`) and shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for [`KeyedVerificationSidecarEntry`], [`HeaderSidecarBundle`], and [`ValidatedSidecarGateProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use proptest::sample::select;
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
};

use super::interface::{
    HeaderSidecarBundle, HeaderSidecarBundleForm, HeaderSidecarBundleStrategy,
    KeyedVerificationSidecarEntry, KeyedVerificationSidecarEntryStrategy,
    SidecarObjectEncodingVersion, SidecarValidationTargetScope, ValidatedSidecarGateForm,
    ValidatedSidecarGateProduct, ValidatedSidecarGateStrategy,
};
use super::mock_fixtures::{
    build_aligned_bundle_view_for_form, build_aligned_gate_fixture_context,
};
use super::mock_products::{
    HeaderSidecarBundleConstructorParamsOverrides,
    KeyedVerificationSidecarEntryConstructorParamsOverrides, ValidatedSidecarGateProductOverrides,
    build_header_sidecar_bundle, build_keyed_verification_sidecar_entry,
    build_validated_sidecar_gate_product,
};
use super::mock_proptest::{arb_header_sidecar_bundle_form, arb_validated_sidecar_gate_form};

fn replace_version_tag(canonical: &[u8], bad_tag: u8) -> Vec<u8> {
    let mut out = canonical.to_vec();
    if let Some(first) = out.first_mut() {
        *first = bad_tag;
    } else {
        out.push(bad_tag);
    }
    out
}

fn corrupt_outer_u32le_overflow(canonical: &[u8]) -> Vec<u8> {
    let mut out = canonical.to_vec();
    if out.len() >= 5 {
        out[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    out
}

/// Deterministic persisted minimal regression fixtures for [`KeyedVerificationSidecarEntry`] under `form`, replayed ahead of seeded `proptest` generation.
#[must_use]
pub fn malformed_keyed_verification_entry_regression_fixtures(
    form: SidecarEntryFormDescriptor,
) -> Vec<KeyedVerificationSidecarEntry> {
    let valid = build_keyed_verification_sidecar_entry(
        KeyedVerificationSidecarEntryConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let seed = valid.encoding;
    let mut trailing = seed.clone();
    trailing.push(0_u8);

    let mut bad_form_tag = seed.clone();
    bad_form_tag[5] = 0_u8;

    let mut bad_suite_tag = seed.clone();
    bad_suite_tag[6] = if bad_suite_tag[6] == 1_u8 { 2_u8 } else { 1_u8 };

    let mut zero_dep_id = seed.clone();
    zero_dep_id[11..75].fill(0_u8);

    let mut mismatched_param_digest = seed.clone();
    mismatched_param_digest[79] ^= 0xFF;

    let mut zero_param_digest = seed.clone();
    zero_param_digest[79..143].fill(0_u8);

    let mut zero_mask = seed.clone();
    let mask_start = zero_mask.len().saturating_sub(32);
    zero_mask[mask_start..].fill(0_u8);

    let raw_encodings = vec![
        Vec::new(),
        replace_version_tag(&seed, 0_u8),
        replace_version_tag(&seed, 2_u8),
        replace_version_tag(&seed, u8::MAX),
        vec![SidecarObjectEncodingVersion::V1.wire_tag()],
        seed[..4].to_vec(),
        seed[..seed.len() - 1].to_vec(),
        corrupt_outer_u32le_overflow(&seed),
        trailing,
        bad_form_tag,
        bad_suite_tag,
        zero_dep_id,
        mismatched_param_digest,
        zero_param_digest,
        zero_mask,
    ];
    raw_encodings
        .into_iter()
        .map(|encoding| KeyedVerificationSidecarEntry { form, encoding })
        .collect()
}

/// Shrinking malformed-encoding `proptest` generator emitting corrupt [`KeyedVerificationSidecarEntry`] wrappers under `form`.
pub fn arb_malformed_keyed_verification_sidecar_entry_for_form(
    form: SidecarEntryFormDescriptor,
) -> KeyedVerificationSidecarEntryStrategy {
    let fixtures = malformed_keyed_verification_entry_regression_fixtures(form);
    let valid = build_keyed_verification_sidecar_entry(
        KeyedVerificationSidecarEntryConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let seed = valid.encoding;
    let max_trunc = seed.len().saturating_sub(1).max(1);

    let fixture_arm = select(fixtures).boxed();
    let seed_ver = seed.clone();
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX]
        .prop_map(move |tag| KeyedVerificationSidecarEntry {
            form,
            encoding: replace_version_tag(&seed_ver, tag),
        })
        .boxed();
    let seed_trunc = seed.clone();
    let trunc_arm = (0_usize..max_trunc)
        .prop_map(move |cut| KeyedVerificationSidecarEntry {
            form,
            encoding: seed_trunc[..cut].to_vec(),
        })
        .boxed();
    let seed_trail = seed;
    let trailing_arm = proptest::collection::vec(proptest::num::u8::ANY, 1..=8)
        .prop_map(move |extra| {
            let mut out = seed_trail.clone();
            out.extend_from_slice(&extra);
            KeyedVerificationSidecarEntry {
                form,
                encoding: out,
            }
        })
        .boxed();

    prop_oneof![fixture_arm, bad_version_arm, trunc_arm, trailing_arm].boxed()
}

/// Shrinking malformed-encoding `proptest` generator sampling across all `11` [`SidecarEntryFormDescriptor::ALL`] variants.
pub fn arb_malformed_keyed_verification_sidecar_entry() -> KeyedVerificationSidecarEntryStrategy {
    Union::new(
        SidecarEntryFormDescriptor::ALL
            .into_iter()
            .map(arb_malformed_keyed_verification_sidecar_entry_for_form),
    )
    .boxed()
}

/// Deterministic persisted minimal regression fixtures for [`HeaderSidecarBundle`] under `form`, replayed ahead of seeded `proptest` generation.
#[must_use]
pub fn malformed_header_sidecar_bundle_regression_fixtures(
    form: HeaderSidecarBundleForm,
) -> Vec<HeaderSidecarBundle> {
    let group_bytes = if form
        .credential_form()
        .capability_choice()
        .uses_lattice_algebra()
    {
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
    } else {
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
    };
    let valid_view = build_aligned_bundle_view_for_form(form, group_bytes, 2, 0x52);
    let valid = build_header_sidecar_bundle(HeaderSidecarBundleConstructorParamsOverrides {
        form: Some(form),
        view: Some(valid_view),
    });
    let seed = valid.encoding;

    let mut trailing = seed.clone();
    trailing.push(0_u8);

    // `encoding[9]` is `merkle[0]` (inner Merkle version tag).
    let mut bad_merkle_version = seed.clone();
    bad_merkle_version[9] = 0_u8;

    // `encoding[10]` is `merkle[1]` (`entry_form.wire_code()`).
    let mut bad_entry_form_code = seed.clone();
    bad_entry_form_code[10] = 0_u8;

    // `encoding[13]` is `merkle[4]` (`plaintext_disclosure_mode.wire_code()`).
    let mut bad_disclosure_code = seed.clone();
    bad_disclosure_code[13] = if bad_disclosure_code[13] == 1_u8 {
        2_u8
    } else {
        1_u8
    };

    // `encoding[14..78]` is `merkle[5..69]` (`deployment_id` 64 bytes).
    let mut zero_dep_id = seed.clone();
    zero_dep_id[14..78].fill(0_u8);

    // `encoding[142..150]` is `merkle[133..141]` (`group_count` u64le).
    let mut wrong_group_count = seed.clone();
    wrong_group_count[142..150].copy_from_slice(&99_u64.to_le_bytes());

    // Entry 0 starts at `encoding[158]` (`9 + 149 + 4 = 162` body): `[entry_form, suite, layout] + u32le(64) + dep[64] + u64le(group_index)`.
    // Offset of entry 0 `group_index` = `162 + 3 + 4 + 64 = 233..241`.
    let mut non_contiguous_group_index = seed.clone();
    if non_contiguous_group_index.len() >= 241 {
        non_contiguous_group_index[233..241].copy_from_slice(&1_u64.to_le_bytes());
    }

    // Corrupt byte 0 of `sidecar_outboard.root` inside `outboard_subframe` (`[scheme_code, codec_code, root[0..64], ...]`).
    let mut corrupt_outboard = seed.clone();
    let merkle_len =
        usize::try_from(u32::from_le_bytes([seed[5], seed[6], seed[7], seed[8]])).unwrap_or(0);
    let geom_hdr = 9 + merkle_len;
    let geom_len = usize::try_from(u32::from_le_bytes([
        seed[geom_hdr],
        seed[geom_hdr + 1],
        seed[geom_hdr + 2],
        seed[geom_hdr + 3],
    ]))
    .unwrap_or(0);
    let root_hdr = geom_hdr + 4 + geom_len;
    let root_len = usize::try_from(u32::from_le_bytes([
        seed[root_hdr],
        seed[root_hdr + 1],
        seed[root_hdr + 2],
        seed[root_hdr + 3],
    ]))
    .unwrap_or(0);
    let outboard_root_byte0 = root_hdr + 4 + root_len + 4 + 2;
    if outboard_root_byte0 < corrupt_outboard.len() {
        corrupt_outboard[outboard_root_byte0] ^= 0xFF;
    }

    let raw_encodings = vec![
        Vec::new(),
        replace_version_tag(&seed, 0_u8),
        replace_version_tag(&seed, 2_u8),
        replace_version_tag(&seed, u8::MAX),
        vec![SidecarObjectEncodingVersion::V1.wire_tag()],
        seed[..4].to_vec(),
        seed[..seed.len() - 1].to_vec(),
        corrupt_outer_u32le_overflow(&seed),
        trailing,
        bad_merkle_version,
        bad_entry_form_code,
        bad_disclosure_code,
        zero_dep_id,
        wrong_group_count,
        non_contiguous_group_index,
        corrupt_outboard,
    ];
    raw_encodings
        .into_iter()
        .map(|encoding| HeaderSidecarBundle { form, encoding })
        .collect()
}

/// Shrinking malformed-encoding `proptest` generator emitting corrupt [`HeaderSidecarBundle`] wrappers under `form`.
pub fn arb_malformed_header_sidecar_bundle_for_form(
    form: HeaderSidecarBundleForm,
) -> HeaderSidecarBundleStrategy {
    let fixtures = malformed_header_sidecar_bundle_regression_fixtures(form);
    let seed = build_header_sidecar_bundle(HeaderSidecarBundleConstructorParamsOverrides {
        form: Some(form),
        view: None,
    })
    .encoding;
    let max_trunc = seed.len().saturating_sub(1).max(1);

    let fixture_arm = select(fixtures).boxed();
    let seed_ver = seed.clone();
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX]
        .prop_map(move |tag| HeaderSidecarBundle {
            form,
            encoding: replace_version_tag(&seed_ver, tag),
        })
        .boxed();
    let seed_trunc = seed.clone();
    let trunc_arm = (0_usize..max_trunc)
        .prop_map(move |cut| HeaderSidecarBundle {
            form,
            encoding: seed_trunc[..cut].to_vec(),
        })
        .boxed();
    let seed_trail = seed;
    let trailing_arm = proptest::collection::vec(proptest::num::u8::ANY, 1..=8)
        .prop_map(move |extra| {
            let mut out = seed_trail.clone();
            out.extend_from_slice(&extra);
            HeaderSidecarBundle {
                form,
                encoding: out,
            }
        })
        .boxed();

    prop_oneof![fixture_arm, bad_version_arm, trunc_arm, trailing_arm].boxed()
}

/// Shrinking malformed-encoding `proptest` generator sampling across admitted [`HeaderSidecarBundleForm`] variants.
pub fn arb_malformed_header_sidecar_bundle() -> HeaderSidecarBundleStrategy {
    arb_header_sidecar_bundle_form()
        .prop_flat_map(arb_malformed_header_sidecar_bundle_for_form)
        .boxed()
}

/// Deterministic persisted minimal regression fixtures for [`ValidatedSidecarGateProduct`] under `form`, replayed ahead of seeded `proptest` generation.
#[must_use]
pub fn malformed_validated_sidecar_gate_regression_fixtures(
    form: ValidatedSidecarGateForm,
) -> Vec<ValidatedSidecarGateProduct> {
    let group_bytes = if form
        .credential_form()
        .capability_choice()
        .uses_lattice_algebra()
    {
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
    } else {
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
    };
    let group_count = match form.target_scope {
        SidecarValidationTargetScope::FullSidecarBundle => 2_u64,
        SidecarValidationTargetScope::SingleGroupVerifiedSlice => 2_u64,
    };
    let ctx = build_aligned_gate_fixture_context(form, group_bytes, group_count, 0, 0x58);
    let valid = build_validated_sidecar_gate_product(ValidatedSidecarGateProductOverrides {
        hash_card: Some(ctx.hash_card),
        admitted_release_set: Some(ctx.admitted_release_set),
        parameter_set: Some(ctx.parameter_set),
        form: Some(form),
        view: Some(ctx.gate_view),
    });
    let seed = valid.encoding;

    let mut trailing = seed.clone();
    trailing.push(0_u8);

    // `encoding[5]` = `hash_card_form.wire_code()`.
    let mut bad_hc_tag = seed.clone();
    bad_hc_tag[5] = 0_u8;

    // `encoding[13]` = `locator_set_kind.wire_code()`.
    let mut bad_locator_set_tag = seed.clone();
    bad_locator_set_tag[13] = 0_u8;

    // `encoding[14]` = `target_scope.wire_code()`.
    let mut bad_scope_tag = seed.clone();
    bad_scope_tag[14] = if bad_scope_tag[14] == 1_u8 {
        2_u8
    } else {
        1_u8
    };

    // `encoding[19..83]` = `deployment_id` 64 bytes (`5 + 10 + 4 = 19`).
    let mut zero_dep_id = seed.clone();
    zero_dep_id[19..83].fill(0_u8);

    // `encoding[87..151]` = `compatibility_suite_id` 64 bytes (`83 + 4 = 87`).
    let mut zero_suite_id = seed.clone();
    zero_suite_id[87..151].fill(0_u8);

    // `encoding[155..219]` = `parameter_set_digest` 64 bytes (`151 + 4 = 155`).
    let mut mismatched_param_digest = seed.clone();
    mismatched_param_digest[155] ^= 0xFF;

    // Corrupt final byte (`has_target_group_index` / `target_group_index` or `has_keyed_entry` flag).
    let mut corrupt_tail_flag = seed.clone();
    if let Some(last) = corrupt_tail_flag.last_mut() {
        *last = 0xFF;
    }

    let raw_encodings = vec![
        Vec::new(),
        replace_version_tag(&seed, 0_u8),
        replace_version_tag(&seed, 2_u8),
        replace_version_tag(&seed, u8::MAX),
        vec![SidecarObjectEncodingVersion::V1.wire_tag()],
        seed[..4].to_vec(),
        seed[..seed.len() - 1].to_vec(),
        corrupt_outer_u32le_overflow(&seed),
        trailing,
        bad_hc_tag,
        bad_locator_set_tag,
        bad_scope_tag,
        zero_dep_id,
        zero_suite_id,
        mismatched_param_digest,
        corrupt_tail_flag,
    ];
    raw_encodings
        .into_iter()
        .map(|encoding| ValidatedSidecarGateProduct { form, encoding })
        .collect()
}

/// Shrinking malformed-encoding `proptest` generator emitting corrupt [`ValidatedSidecarGateProduct`] wrappers under `form`.
pub fn arb_malformed_validated_sidecar_gate_for_form(
    form: ValidatedSidecarGateForm,
) -> ValidatedSidecarGateStrategy {
    let fixtures = malformed_validated_sidecar_gate_regression_fixtures(form);
    let seed = build_validated_sidecar_gate_product(ValidatedSidecarGateProductOverrides {
        form: Some(form),
        ..ValidatedSidecarGateProductOverrides::default()
    })
    .encoding;
    let max_trunc = seed.len().saturating_sub(1).max(1);

    let fixture_arm = select(fixtures).boxed();
    let seed_ver = seed.clone();
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX]
        .prop_map(move |tag| ValidatedSidecarGateProduct {
            form,
            encoding: replace_version_tag(&seed_ver, tag),
        })
        .boxed();
    let seed_trunc = seed.clone();
    let trunc_arm = (0_usize..max_trunc)
        .prop_map(move |cut| ValidatedSidecarGateProduct {
            form,
            encoding: seed_trunc[..cut].to_vec(),
        })
        .boxed();
    let seed_trail = seed;
    let trailing_arm = proptest::collection::vec(proptest::num::u8::ANY, 1..=8)
        .prop_map(move |extra| {
            let mut out = seed_trail.clone();
            out.extend_from_slice(&extra);
            ValidatedSidecarGateProduct {
                form,
                encoding: out,
            }
        })
        .boxed();

    prop_oneof![fixture_arm, bad_version_arm, trunc_arm, trailing_arm].boxed()
}

/// Shrinking malformed-encoding `proptest` generator sampling across admitted [`ValidatedSidecarGateForm`] variants.
pub fn arb_malformed_validated_sidecar_gate() -> ValidatedSidecarGateStrategy {
    arb_validated_sidecar_gate_form()
        .prop_flat_map(arb_malformed_validated_sidecar_gate_for_form)
        .boxed()
}
