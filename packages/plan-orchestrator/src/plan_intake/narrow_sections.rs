//! Strict entry-narrowing functions for scalars, `compatibility_suite`, `stages`, and `parameters` in [`super`].

use std::collections::BTreeMap;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use serde_json::{Map, Value};

use crate::error::{
    ConfigurationRefusal, ConfigurationSectionKind, OrchestratorFamilyIdentifier, StageId,
    StageIdConstructorParams, ValidatedIntakeConfigurationRefusalDetail,
    ValidatedIntakeConfigurationRefusalParams,
};

use super::interface::{
    BoundedPlanText, BoundedPlanTextConstructorParams, MAX_PLAN_STAGES,
    MAX_STAGE_PARAMETER_ENTRIES, MAX_STAGE_PARAMETER_LIST_ITEMS, StageParameterKey,
    StageParameterKeyConstructorParams,
};
use super::interface_document::{
    AdmittedPlanCompatibilityBinding, AdmittedPlanStage, AdmittedStageMap, NarrowedPlanScalar,
    NarrowedPlanValue, PlanCompatibilityReleaseBinding, StageParameterMap,
};
use super::interface_selection::{AdmittedMemberSelection, MemberSpellingAdmissionParams};

pub(super) fn malformed_structure_refusal(
    section: ConfigurationSectionKind,
    stage_id: Option<StageId>,
) -> ConfigurationRefusal {
    ConfigurationRefusal::from_intake(ValidatedIntakeConfigurationRefusalParams {
        detail: ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section, stage_id },
    })
}

pub(super) fn required_string<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    section: ConfigurationSectionKind,
    stage_id: Option<&StageId>,
) -> Result<&'a str, ConfigurationRefusal> {
    map.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| malformed_structure_refusal(section, stage_id.cloned()))
}

pub(super) fn narrow_scalar(
    value: &Value,
    section: ConfigurationSectionKind,
    stage_id: Option<&StageId>,
) -> Result<NarrowedPlanScalar, ConfigurationRefusal> {
    match value {
        Value::Bool(flag) => Ok(NarrowedPlanScalar::Bool(*flag)),
        Value::Number(num) => {
            if let Some(unsigned) = num.as_u64() {
                Ok(NarrowedPlanScalar::UnsignedInt(unsigned))
            } else if let Some(signed) = num.as_i64() {
                Ok(NarrowedPlanScalar::SignedInt(signed))
            } else {
                Err(malformed_structure_refusal(section, stage_id.cloned()))
            }
        }
        Value::String(raw) => {
            let text =
                BoundedPlanText::try_new(BoundedPlanTextConstructorParams { raw: raw.clone() })
                    .map_err(|_| malformed_structure_refusal(section, stage_id.cloned()))?;
            Ok(NarrowedPlanScalar::Text(text))
        }
        Value::Null | Value::Array(_) | Value::Object(_) => {
            Err(malformed_structure_refusal(section, stage_id.cloned()))
        }
    }
}

pub(super) fn narrow_scalar_list(
    items: &[Value],
    section: ConfigurationSectionKind,
    stage_id: Option<&StageId>,
) -> Result<Vec<NarrowedPlanScalar>, ConfigurationRefusal> {
    if items.len() > MAX_STAGE_PARAMETER_LIST_ITEMS {
        return Err(malformed_structure_refusal(section, stage_id.cloned()));
    }
    let mut narrowed = Vec::with_capacity(items.len());
    for item in items {
        narrowed.push(narrow_scalar(item, section, stage_id)?);
    }
    Ok(narrowed)
}

pub(super) fn narrow_compatibility_suite(
    value: &Value,
) -> Result<AdmittedPlanCompatibilityBinding, ConfigurationRefusal> {
    let section = ConfigurationSectionKind::RootObject;
    let map = value
        .as_object()
        .ok_or_else(|| malformed_structure_refusal(section, None))?;

    for key in map.keys() {
        let admitted_key = matches!(
            key.as_str(),
            "release_set_form"
                | "statement_form"
                | "chain_forms"
                | "kem"
                | "envelope"
                | "proof"
                | "payload_cipher"
                | "kdf"
                | "canonical_codec"
                | "hash_to_scalar"
                | "target_group_encoding"
        );
        if !admitted_key {
            return Err(malformed_structure_refusal(section, None));
        }
    }

    let release_set_form = ReleaseCompatibilitySetFormDescriptor::try_from_name(required_string(
        map,
        "release_set_form",
        section,
        None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;
    let statement_form = CompatibilityStatementFormDescriptor::try_from_name(required_string(
        map,
        "statement_form",
        section,
        None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;

    if !release_set_form.admits_statement_form(statement_form) {
        return Err(malformed_structure_refusal(section, None));
    }

    let release_binding = match (release_set_form, statement_form) {
        (
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        ) => {
            if map.contains_key("hash_to_scalar") || map.contains_key("target_group_encoding") {
                return Err(malformed_structure_refusal(section, None));
            }
            PlanCompatibilityReleaseBinding::DualStagePurePostQuantumLattice
        }
        (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        ) => {
            if map.contains_key("hash_to_scalar") || map.contains_key("target_group_encoding") {
                return Err(malformed_structure_refusal(section, None));
            }
            PlanCompatibilityReleaseBinding::PostQuantumOnlyPurePostQuantumLattice
        }
        (
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
        ) => {
            let (hash_to_scalar, target_group_encoding) =
                admit_pairing_collaborators(map, section)?;
            PlanCompatibilityReleaseBinding::DualStageHybridDualCombiner {
                hash_to_scalar,
                target_group_encoding,
            }
        }
        (
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ) => {
            let (hash_to_scalar, target_group_encoding) =
                admit_pairing_collaborators(map, section)?;
            PlanCompatibilityReleaseBinding::DualStageClassicalPairingLaunch {
                hash_to_scalar,
                target_group_encoding,
            }
        }
        (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
        ) => {
            let (hash_to_scalar, target_group_encoding) =
                admit_pairing_collaborators(map, section)?;
            PlanCompatibilityReleaseBinding::PostQuantumOnlyHybridDualCombiner {
                hash_to_scalar,
                target_group_encoding,
            }
        }
        (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ) => return Err(malformed_structure_refusal(section, None)),
    };

    let chain_forms = SuiteChainFormsIdentifier::try_from_name(required_string(
        map,
        "chain_forms",
        section,
        None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;
    let kem =
        SuiteKemConstructionIdentifier::try_from_name(required_string(map, "kem", section, None)?)
            .map_err(|_| malformed_structure_refusal(section, None))?;
    let envelope = SuiteEnvelopeConstructionIdentifier::try_from_name(required_string(
        map, "envelope", section, None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;
    let proof = SuiteProofConstructionIdentifier::try_from_name(required_string(
        map, "proof", section, None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;
    let payload_cipher = SuitePayloadCipherIdentifier::try_from_name(required_string(
        map,
        "payload_cipher",
        section,
        None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;
    let kdf = SuiteKdfIdentifier::try_from_name(required_string(map, "kdf", section, None)?)
        .map_err(|_| malformed_structure_refusal(section, None))?;
    let canonical_codec = SuiteCanonicalCodecIdentifier::try_from_name(required_string(
        map,
        "canonical_codec",
        section,
        None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;

    Ok(AdmittedPlanCompatibilityBinding {
        release_binding,
        chain_forms,
        kem,
        envelope,
        proof,
        payload_cipher,
        kdf,
        canonical_codec,
    })
}

fn admit_pairing_collaborators(
    map: &Map<String, Value>,
    section: ConfigurationSectionKind,
) -> Result<
    (
        SuiteHashToScalarIdentifier,
        SuiteTargetGroupEncodingIdentifier,
    ),
    ConfigurationRefusal,
> {
    let hash_to_scalar = SuiteHashToScalarIdentifier::try_from_name(required_string(
        map,
        "hash_to_scalar",
        section,
        None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;
    let target_group_encoding = SuiteTargetGroupEncodingIdentifier::try_from_name(required_string(
        map,
        "target_group_encoding",
        section,
        None,
    )?)
    .map_err(|_| malformed_structure_refusal(section, None))?;
    Ok((hash_to_scalar, target_group_encoding))
}

fn narrow_stage_parameters(
    value: Option<&Value>,
    stage_id: &StageId,
) -> Result<StageParameterMap, ConfigurationRefusal> {
    let section = ConfigurationSectionKind::StageParameters;
    let map = value
        .and_then(Value::as_object)
        .ok_or_else(|| malformed_structure_refusal(section, Some(stage_id.clone())))?;
    if map.len() > MAX_STAGE_PARAMETER_ENTRIES {
        return Err(malformed_structure_refusal(section, Some(stage_id.clone())));
    }
    let mut narrowed = BTreeMap::new();
    for (raw_key, raw_val) in map {
        let key = StageParameterKey::try_new(StageParameterKeyConstructorParams {
            raw: raw_key.clone(),
        })
        .map_err(|_| malformed_structure_refusal(section, Some(stage_id.clone())))?;
        let narrowed_val = match raw_val {
            Value::Array(items) => {
                NarrowedPlanValue::ScalarList(narrow_scalar_list(items, section, Some(stage_id))?)
            }
            Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                NarrowedPlanValue::Scalar(narrow_scalar(raw_val, section, Some(stage_id))?)
            }
            Value::Null | Value::Object(_) => {
                return Err(malformed_structure_refusal(section, Some(stage_id.clone())));
            }
        };
        narrowed.insert(key, narrowed_val);
    }
    Ok(narrowed)
}

pub(super) fn narrow_stages(
    value: Option<&Value>,
) -> Result<AdmittedStageMap, ConfigurationRefusal> {
    let items = value
        .and_then(Value::as_array)
        .ok_or_else(|| malformed_structure_refusal(ConfigurationSectionKind::Stages, None))?;
    if items.is_empty() || items.len() > MAX_PLAN_STAGES {
        return Err(malformed_structure_refusal(
            ConfigurationSectionKind::Stages,
            None,
        ));
    }

    let mut stages = BTreeMap::new();
    for entry in items {
        let map = entry.as_object().ok_or_else(|| {
            malformed_structure_refusal(ConfigurationSectionKind::StageEntry, None)
        })?;

        let raw_stage_id =
            required_string(map, "stage_id", ConfigurationSectionKind::StageEntry, None)?;
        let stage_id = StageId::try_new(StageIdConstructorParams {
            raw: raw_stage_id.to_owned(),
        })
        .map_err(|_| malformed_structure_refusal(ConfigurationSectionKind::StageEntry, None))?;

        for key in map.keys() {
            let admitted_key = matches!(
                key.as_str(),
                "stage_id" | "family" | "member" | "parameters"
            );
            if !admitted_key {
                return Err(malformed_structure_refusal(
                    ConfigurationSectionKind::StageEntry,
                    Some(stage_id),
                ));
            }
        }

        let family_str = required_string(
            map,
            "family",
            ConfigurationSectionKind::StageEntry,
            Some(&stage_id),
        )?;
        let member_str = required_string(
            map,
            "member",
            ConfigurationSectionKind::StageEntry,
            Some(&stage_id),
        )?;

        if stages.contains_key(&stage_id) {
            return Err(ConfigurationRefusal::from_intake(
                ValidatedIntakeConfigurationRefusalParams {
                    detail: ValidatedIntakeConfigurationRefusalDetail::DuplicateStage { stage_id },
                },
            ));
        }

        let family = OrchestratorFamilyIdentifier::try_from_name(family_str).map_err(|_| {
            ConfigurationRefusal::from_intake(ValidatedIntakeConfigurationRefusalParams {
                detail: ValidatedIntakeConfigurationRefusalDetail::UnknownFamily {
                    stage_id: Some(stage_id.clone()),
                    spelling_byte_length: family_str.len(),
                },
            })
        })?;

        let selection =
            AdmittedMemberSelection::try_from_family_and_name(MemberSpellingAdmissionParams {
                stage_id: stage_id.clone(),
                family,
                member_spelling: member_str,
            })?;

        let parameters = narrow_stage_parameters(map.get("parameters"), &stage_id)?;
        stages.insert(
            stage_id.clone(),
            AdmittedPlanStage {
                stage_id,
                selection,
                parameters,
            },
        );
    }

    Ok(stages)
}
