//! Coverage-guided fuzz target over `adapter_entropy_os::settings` untrusted JSON configuration admission, JSON value-kind boundary spellings, and holder handle-scope bounds, seeded from `build_os_entropy_settings_fuzz_seed_corpus`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_entropy_os::settings::{
    AdmitOsEntropySettingsDepsOverrides, AdmitOsEntropySettingsParamsOverrides,
    AdmitOsEntropySettingsPayload, OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
    OS_ENTROPY_MIN_DRAW_BYTE_LENGTH, OsEntropyConfigurationRefusal, OsEntropyJsonValueKind,
    OsEntropySettings, OsEntropySettingsConstructorParams, OsEntropySettingsFuzzSeedCorpus,
    admit_os_entropy_settings, build_admit_os_entropy_settings_deps,
    build_admit_os_entropy_settings_params, build_os_entropy_settings_fuzz_seed_corpus,
};
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
    EntropyIdentifier,
};
use libfuzzer_sys::fuzz_target;

static SEED_REPLAY_ONCE: Once = Once::new();

fn exercise_json_kind_boundary(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        let by_method = OsEntropyJsonValueKind::try_from_name(text);
        let by_trait = OsEntropyJsonValueKind::try_from(text);
        assert_eq!(by_method, by_trait);
        if let Ok(kind) = by_method {
            assert_eq!(kind.name(), text);
            assert_eq!(kind.to_string(), text);
        }
    }
}

fn exercise_settings_and_narrowing(
    min_width: usize,
    max_width: usize,
    narrow_min: usize,
    narrow_max: usize,
) {
    let settings_result = OsEntropySettings::try_new(OsEntropySettingsConstructorParams {
        min_draw_byte_length: min_width,
        max_draw_byte_length: max_width,
    });
    let expected_valid = min_width >= OS_ENTROPY_MIN_DRAW_BYTE_LENGTH
        && max_width <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH
        && min_width <= max_width;
    assert_eq!(settings_result.is_ok(), expected_valid);

    match settings_result {
        Ok(settings) => {
            assert_eq!(settings.identifier(), EntropyIdentifier::Os);
            assert_eq!(
                settings.member_draw_bounds().min_draw_byte_length(),
                OS_ENTROPY_MIN_DRAW_BYTE_LENGTH
            );
            assert_eq!(
                settings.member_draw_bounds().max_draw_byte_length(),
                OS_ENTROPY_MAX_DRAW_BYTE_LENGTH
            );
            assert!(settings.admits_draw_byte_length(min_width));
            assert!(settings.admits_draw_byte_length(max_width));
            if let Ok(candidate_bounds) =
                EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
                    min_draw_byte_length: narrow_min,
                    max_draw_byte_length: narrow_max,
                })
            {
                let narrow_result = settings.try_narrow_handle_scope(candidate_bounds);
                assert_eq!(
                    narrow_result.is_ok(),
                    settings.allowed_draw_bounds().encloses(candidate_bounds)
                );
            }
        }
        Err(refusal) => {
            let _formatted = refusal.to_string();
            let recovered = refusal
                .source()
                .and_then(|source| source.downcast_ref::<EntropyDeclarationError>());
            assert!(recovered.is_some());
        }
    }
}

fn exercise_json_admission(
    min_width: usize,
    max_width: usize,
    narrow_min: usize,
    narrow_max: usize,
    raw_json: &[u8],
) {
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(raw_json) else {
        return;
    };
    let is_empty_object = matches!(&document, serde_json::Value::Object(map) if map.is_empty());
    let payload_result = AdmitOsEntropySettingsPayload::try_from_json(document.clone());
    assert_eq!(payload_result.is_ok(), is_empty_object);

    let deps = build_admit_os_entropy_settings_deps(AdmitOsEntropySettingsDepsOverrides::default());
    let params = build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
        min_draw_byte_length: Some(min_width),
        max_draw_byte_length: Some(max_width),
    });
    let admit_result = admit_os_entropy_settings(&deps, params, document);
    if !is_empty_object {
        assert!(matches!(
            admit_result,
            Err(OsEntropyConfigurationRefusal::NonObjectDocument { .. }
                | OsEntropyConfigurationRefusal::UnexpectedKeys { .. })
        ));
    } else {
        exercise_settings_and_narrowing(min_width, max_width, narrow_min, narrow_max);
    }
}

fn run_fuzz_input(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let (min_width, max_width, narrow_min, narrow_max, tail) =
        if let Some((&[a0, a1, b0, b1, c0, c1, d0, d1], payload_tail)) =
            rest.split_first_chunk::<8>()
        {
            (
                usize::from(u16::from_le_bytes([a0, a1])),
                usize::from(u16::from_le_bytes([b0, b1])),
                usize::from(u16::from_le_bytes([c0, c1])),
                usize::from(u16::from_le_bytes([d0, d1])),
                payload_tail,
            )
        } else {
            (32_usize, 64_usize, 32_usize, 64_usize, rest)
        };

    match mode & 0x03_u8 {
        0 | 3 => exercise_json_admission(min_width, max_width, narrow_min, narrow_max, tail),
        1 => exercise_json_kind_boundary(tail),
        _ => exercise_settings_and_narrowing(min_width, max_width, narrow_min, narrow_max),
    }
}

fuzz_target!(|data: &[u8]| {
    SEED_REPLAY_ONCE.call_once(|| {
        let seeds: OsEntropySettingsFuzzSeedCorpus = build_os_entropy_settings_fuzz_seed_corpus();
        for entry in seeds {
            run_fuzz_input(&entry.fuzzer_input);
        }
    });
    run_fuzz_input(data);
});
