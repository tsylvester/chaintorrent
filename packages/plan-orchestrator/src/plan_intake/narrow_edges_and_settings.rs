//! Strict entry-narrowing functions for `edges` and depth-bounded `member_settings` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::error::{
    ConfigurationRefusal, ConfigurationSectionKind, SlotName, SlotNameConstructorParams, StageId,
    StageIdConstructorParams,
};

use super::interface::{
    MAX_MEMBER_SETTINGS_ENTRY_COUNT, MAX_MEMBER_SETTINGS_NESTING_DEPTH,
    MAX_MEMBER_SETTINGS_SECTIONS, MAX_PLAN_EDGES, StageParameterKey,
    StageParameterKeyConstructorParams,
};
use super::interface_document::{
    AdmittedEdgeSet, AdmittedPlanEdge, MemberSettingsMap, NarrowedSettingsValue, StageSettingsMap,
};
use super::narrow_sections::{
    malformed_structure_refusal, narrow_scalar, narrow_scalar_list, required_string,
};

pub(super) fn narrow_edges(value: Option<&Value>) -> Result<AdmittedEdgeSet, ConfigurationRefusal> {
    let items = value
        .and_then(Value::as_array)
        .ok_or_else(|| malformed_structure_refusal(ConfigurationSectionKind::Edges, None))?;
    if items.len() > MAX_PLAN_EDGES {
        return Err(malformed_structure_refusal(
            ConfigurationSectionKind::Edges,
            None,
        ));
    }

    let mut edges = BTreeSet::new();
    let mut input_targets: BTreeSet<(StageId, SlotName)> = BTreeSet::new();

    for entry in items {
        let map = entry.as_object().ok_or_else(|| {
            malformed_structure_refusal(ConfigurationSectionKind::EdgeEntry, None)
        })?;

        let raw_to_stage =
            required_string(map, "to_stage", ConfigurationSectionKind::EdgeEntry, None)?;
        let to_stage = StageId::try_new(StageIdConstructorParams {
            raw: raw_to_stage.to_owned(),
        })
        .map_err(|_| malformed_structure_refusal(ConfigurationSectionKind::EdgeEntry, None))?;

        for key in map.keys() {
            let admitted_key = matches!(
                key.as_str(),
                "from_stage" | "from_output_slot" | "to_stage" | "to_input_slot"
            );
            if !admitted_key {
                return Err(malformed_structure_refusal(
                    ConfigurationSectionKind::EdgeEntry,
                    Some(to_stage),
                ));
            }
        }

        let raw_from_stage = required_string(
            map,
            "from_stage",
            ConfigurationSectionKind::EdgeEntry,
            Some(&to_stage),
        )?;
        let from_stage = StageId::try_new(StageIdConstructorParams {
            raw: raw_from_stage.to_owned(),
        })
        .map_err(|_| {
            malformed_structure_refusal(ConfigurationSectionKind::EdgeEntry, Some(to_stage.clone()))
        })?;

        let raw_from_slot = required_string(
            map,
            "from_output_slot",
            ConfigurationSectionKind::EdgeEntry,
            Some(&to_stage),
        )?;
        let from_output_slot = SlotName::try_new(SlotNameConstructorParams {
            raw: raw_from_slot.to_owned(),
        })
        .map_err(|_| {
            malformed_structure_refusal(ConfigurationSectionKind::EdgeEntry, Some(to_stage.clone()))
        })?;

        let raw_to_slot = required_string(
            map,
            "to_input_slot",
            ConfigurationSectionKind::EdgeEntry,
            Some(&to_stage),
        )?;
        let to_input_slot = SlotName::try_new(SlotNameConstructorParams {
            raw: raw_to_slot.to_owned(),
        })
        .map_err(|_| {
            malformed_structure_refusal(ConfigurationSectionKind::EdgeEntry, Some(to_stage.clone()))
        })?;

        if !input_targets.insert((to_stage.clone(), to_input_slot.clone())) {
            return Err(malformed_structure_refusal(
                ConfigurationSectionKind::Edges,
                Some(to_stage),
            ));
        }

        edges.insert(AdmittedPlanEdge {
            from_stage,
            from_output_slot,
            to_stage,
            to_input_slot,
        });
    }

    Ok(edges)
}

fn narrow_settings_object(
    map: &Map<String, Value>,
    stage_id: &StageId,
    depth: usize,
) -> Result<StageSettingsMap, ConfigurationRefusal> {
    let section = ConfigurationSectionKind::MemberSettings;
    if depth > MAX_MEMBER_SETTINGS_NESTING_DEPTH || map.len() > MAX_MEMBER_SETTINGS_ENTRY_COUNT {
        return Err(malformed_structure_refusal(section, Some(stage_id.clone())));
    }

    let mut narrowed = BTreeMap::new();
    for (raw_key, raw_val) in map {
        let key = StageParameterKey::try_new(StageParameterKeyConstructorParams {
            raw: raw_key.clone(),
        })
        .map_err(|_| malformed_structure_refusal(section, Some(stage_id.clone())))?;
        let val = match raw_val {
            Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                NarrowedSettingsValue::Scalar(narrow_scalar(raw_val, section, Some(stage_id))?)
            }
            Value::Array(items) => NarrowedSettingsValue::ScalarList(narrow_scalar_list(
                items,
                section,
                Some(stage_id),
            )?),
            Value::Object(nested_map) => {
                let next_depth = depth
                    .checked_add(1)
                    .ok_or_else(|| malformed_structure_refusal(section, Some(stage_id.clone())))?;
                NarrowedSettingsValue::Object(narrow_settings_object(
                    nested_map, stage_id, next_depth,
                )?)
            }
            Value::Null => {
                return Err(malformed_structure_refusal(section, Some(stage_id.clone())));
            }
        };
        narrowed.insert(key, val);
    }
    Ok(narrowed)
}

pub(super) fn narrow_member_settings(
    value: Option<&Value>,
) -> Result<MemberSettingsMap, ConfigurationRefusal> {
    let Some(raw_settings) = value else {
        return Ok(BTreeMap::new());
    };
    let section = ConfigurationSectionKind::MemberSettings;
    let root_map = raw_settings
        .as_object()
        .ok_or_else(|| malformed_structure_refusal(section, None))?;
    if root_map.len() > MAX_MEMBER_SETTINGS_SECTIONS {
        return Err(malformed_structure_refusal(section, None));
    }

    let mut settings = BTreeMap::new();
    for (raw_stage_id, stage_val) in root_map {
        let stage_id = StageId::try_new(StageIdConstructorParams {
            raw: raw_stage_id.clone(),
        })
        .map_err(|_| malformed_structure_refusal(section, None))?;
        let stage_obj = stage_val
            .as_object()
            .ok_or_else(|| malformed_structure_refusal(section, Some(stage_id.clone())))?;
        let narrowed = narrow_settings_object(stage_obj, &stage_id, 1)?;
        settings.insert(stage_id, narrowed);
    }
    Ok(settings)
}
