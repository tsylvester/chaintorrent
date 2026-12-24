//! Coverage-guided `libfuzzer-sys` fuzz target exercising `plan_orchestrator::plan_intake` public and `test-support` untrusted-input boundaries (`admit_plan_document`, `PlanDocumentVersion::try_from_name`, `PlanName::try_new`, `StageParameterKey::try_new`, `BoundedPlanText::try_new`, and `AdmittedMemberSelection::try_from_family_and_name`), seeded from `generate_malformed_plan_document_inputs` and canonical `render_admitted_plan_document_json_for_test`.
//!
//! Configuration: `-max_len=16384 -max_total_time=60 -runs=100000`, cadence: per plan-intake change and milestone verification (bounded per-input length and run/duration budget; reduced failing cases are persisted as unit-test regression fixtures in `src/plan_intake/mock_generators.rs`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use plan_orchestrator::error::{
    ConfigurationRefusal, OrchestratorFamilyIdentifier, OrchestratorRecoveryAction,
    StageIdConstructorParamsOverrides, build_stage_id,
};
use plan_orchestrator::plan_intake::{
    AdmitPlanDocumentDepsOverrides, AdmitPlanDocumentParamsOverrides,
    AdmitPlanDocumentPayloadOverrides, AdmittedMemberSelection, AdmittedPlanDocumentOverrides,
    BoundedPlanText, BoundedPlanTextConstructorParams, MemberSpellingAdmissionParamsOverrides,
    PlanDocumentVersion, PlanName, PlanNameConstructorParams, StageParameterKey,
    StageParameterKeyConstructorParams, admit_plan_document, build_admit_plan_document_deps,
    build_admit_plan_document_params, build_admit_plan_document_payload,
    build_admitted_plan_document, build_member_spelling_admission_params,
    generate_malformed_plan_document_inputs, render_admitted_plan_document_json_for_test,
};

const MAX_FUZZ_INPUT_BYTES: usize = 16_384;
const SEED_CORPUS_SEED: u64 = 0x0000_0000_504C_414E;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_refusal_invariants(refusal: &ConfigurationRefusal) {
    assert!(!refusal.to_string().is_empty());
    assert_eq!(
        refusal.recovery_action(),
        OrchestratorRecoveryAction::FixPlanDocumentAndRetry
    );
    assert!(refusal.source().is_none());
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
        let standard =
            build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());

        let valid_doc = build_admitted_plan_document(AdmittedPlanDocumentOverrides::default());
        let valid_json = render_admitted_plan_document_json_for_test(&valid_doc);
        let admitted = admit_plan_document(
            &deps,
            standard,
            build_admit_plan_document_payload(
                valid_json.as_bytes(),
                AdmitPlanDocumentPayloadOverrides::default(),
            ),
        );
        assert!(admitted.is_ok(), "canonical rendered seed must admit");

        for sample in generate_malformed_plan_document_inputs(SEED_CORPUS_SEED) {
            let result = admit_plan_document(
                &deps,
                sample.params,
                build_admit_plan_document_payload(
                    &sample.raw_bytes,
                    AdmitPlanDocumentPayloadOverrides::default(),
                ),
            );
            match result {
                Ok(_) => panic!("malformed seed '{}' unexpectedly admitted", sample.label),
                Err(refusal) => assert_refusal_invariants(&refusal),
            }
        }
    });
}

fn exercise_string_primitives(raw: &[u8]) {
    let Ok(text) = std::str::from_utf8(raw) else {
        return;
    };

    if let Ok(version) = PlanDocumentVersion::try_from_name(text) {
        assert_eq!(version.name(), text);
    }
    if let Ok(plan_name) = PlanName::try_new(PlanNameConstructorParams {
        raw: text.to_owned(),
    }) {
        assert_eq!(plan_name.as_str(), text);
    }
    if let Ok(key) = StageParameterKey::try_new(StageParameterKeyConstructorParams {
        raw: text.to_owned(),
    }) {
        assert_eq!(key.as_str(), text);
    }
    if let Ok(plan_text) = BoundedPlanText::try_new(BoundedPlanTextConstructorParams {
        raw: text.to_owned(),
    }) {
        assert_eq!(plan_text.as_str(), text);
    }

    let stage_id = build_stage_id(StageIdConstructorParamsOverrides::default());
    if let Some(&first_byte) = raw.first() {
        let family_idx = usize::from(first_byte)
            .checked_rem(OrchestratorFamilyIdentifier::ALL.len())
            .unwrap_or(0);
        let family = OrchestratorFamilyIdentifier::ALL[family_idx];
        let params = build_member_spelling_admission_params(
            text,
            MemberSpellingAdmissionParamsOverrides {
                stage_id: Some(stage_id),
                family: Some(family),
            },
        );
        match AdmittedMemberSelection::try_from_family_and_name(params) {
            Ok(selection) => {
                assert_eq!(selection.family(), family);
                assert_eq!(selection.member_name(), text);
            }
            Err(refusal) => assert_refusal_invariants(&refusal),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_string_primitives(bounded);

    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let payload =
        build_admit_plan_document_payload(bounded, AdmitPlanDocumentPayloadOverrides::default());

    match admit_plan_document(&deps, params, payload) {
        Ok(document) => {
            assert_eq!(
                document.admitted_byte_length().actual_byte_length(),
                bounded.len()
            );
            assert!(!document.stages().is_empty());
        }
        Err(refusal) => assert_refusal_invariants(&refusal),
    }
});
