//! `AdmittedPlanDocument` accessors and core `admit_plan_document` validation pipeline for [`super`].

use serde_json::Value;

use crate::error::{
    AdmittedDocumentByteLength, AdmittedDocumentByteLengthParams, ConfigurationRefusal,
    ConfigurationSectionKind, StageId, ValidatedIntakeConfigurationRefusalDetail,
    ValidatedIntakeConfigurationRefusalParams,
};

use super::interface::{PlanDocumentVersion, PlanName, PlanNameConstructorParams};
use super::interface_document::{
    AdmitPlanDocumentParams, AdmitPlanDocumentPayload, AdmitPlanDocumentReturn, AdmittedEdgeSet,
    AdmittedPlanCompatibilityBinding, AdmittedPlanDocument, AdmittedPlanStage, AdmittedStageMap,
    MemberSettingsMap, StageSettingsMap,
};
use super::{json_scan, narrow_edges_and_settings, narrow_sections};

impl AdmittedPlanDocument {
    /// Returns the admitted pre-parse document byte-length witness.
    #[must_use]
    pub const fn admitted_byte_length(&self) -> AdmittedDocumentByteLength {
        self.admitted_byte_length
    }

    /// Returns the admitted additive [`PlanDocumentVersion`].
    #[must_use]
    pub const fn schema_version(&self) -> PlanDocumentVersion {
        self.schema_version
    }

    /// Borrows the validated canonical [`PlanName`].
    #[must_use]
    pub fn plan_name(&self) -> &PlanName {
        &self.plan_name
    }

    /// Returns the optional narrowed [`AdmittedPlanCompatibilityBinding`].
    #[must_use]
    pub const fn compatibility_suite(&self) -> Option<AdmittedPlanCompatibilityBinding> {
        self.compatibility_suite
    }

    /// Borrows the validated deterministic map of admitted stages keyed by [`StageId`].
    #[must_use]
    pub fn stages(&self) -> &AdmittedStageMap {
        &self.stages
    }

    /// Looks up a single admitted stage by [`StageId`].
    #[must_use]
    pub fn stage(&self, stage_id: &StageId) -> Option<&AdmittedPlanStage> {
        self.stages.get(stage_id)
    }

    /// Borrows the validated deterministic set of admitted directed product-flow edges.
    #[must_use]
    pub fn edges(&self) -> &AdmittedEdgeSet {
        &self.edges
    }

    /// Borrows the validated deterministic map of narrowed per-stage operational settings.
    #[must_use]
    pub fn member_settings(&self) -> &MemberSettingsMap {
        &self.member_settings
    }

    /// Looks up narrowed operational settings for a single stage by [`StageId`].
    #[must_use]
    pub fn member_settings_for_stage(&self, stage_id: &StageId) -> Option<&StageSettingsMap> {
        self.member_settings.get(stage_id)
    }
}

pub(super) fn admit_plan_document_inner(
    params: AdmitPlanDocumentParams,
    payload: AdmitPlanDocumentPayload<'_>,
) -> AdmitPlanDocumentReturn {
    let admitted_byte_length =
        AdmittedDocumentByteLength::try_new(AdmittedDocumentByteLengthParams {
            actual_byte_length: payload.raw_document_bytes.len(),
            max_byte_length: params.byte_ceiling.as_non_zero(),
        })
        .map_err(|exceedance| {
            ConfigurationRefusal::from_intake(ValidatedIntakeConfigurationRefusalParams {
                detail: ValidatedIntakeConfigurationRefusalDetail::DocumentByteCeilingExceeded(
                    exceedance,
                ),
            })
        })?;

    let root_value =
        serde_json::from_slice::<Value>(payload.raw_document_bytes).map_err(|json_err| {
            ConfigurationRefusal::from_intake(ValidatedIntakeConfigurationRefusalParams {
                detail: ValidatedIntakeConfigurationRefusalDetail::JsonSyntax {
                    line: json_err.line(),
                    column: json_err.column(),
                },
            })
        })?;

    json_scan::scan_for_duplicate_json_keys(payload.raw_document_bytes)
        .map_err(|section| narrow_sections::malformed_structure_refusal(section, None))?;

    let root_map = root_value.as_object().ok_or_else(|| {
        narrow_sections::malformed_structure_refusal(ConfigurationSectionKind::RootObject, None)
    })?;

    for key in root_map.keys() {
        let admitted_key = matches!(
            key.as_str(),
            "schema_version"
                | "plan_name"
                | "stages"
                | "edges"
                | "compatibility_suite"
                | "member_settings"
        );
        if !admitted_key {
            return Err(narrow_sections::malformed_structure_refusal(
                ConfigurationSectionKind::RootObject,
                None,
            ));
        }
    }

    let raw_schema_version = root_map.get("schema_version").ok_or_else(|| {
        ConfigurationRefusal::from_intake(ValidatedIntakeConfigurationRefusalParams {
            detail: ValidatedIntakeConfigurationRefusalDetail::MissingSchemaVersion,
        })
    })?;
    let schema_version_str = raw_schema_version.as_str().ok_or_else(|| {
        narrow_sections::malformed_structure_refusal(ConfigurationSectionKind::SchemaVersion, None)
    })?;
    let schema_version = PlanDocumentVersion::try_from_name(schema_version_str)?;
    if !params.admitted_versions.contains(&schema_version) {
        return Err(ConfigurationRefusal::from_intake(
            ValidatedIntakeConfigurationRefusalParams {
                detail: ValidatedIntakeConfigurationRefusalDetail::UnsupportedSchemaVersion {
                    declared_version_byte_length: schema_version_str.len(),
                },
            },
        ));
    }

    let raw_plan_name = root_map
        .get("plan_name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            narrow_sections::malformed_structure_refusal(ConfigurationSectionKind::RootObject, None)
        })?;
    let plan_name = PlanName::try_new(PlanNameConstructorParams {
        raw: raw_plan_name.to_owned(),
    })
    .map_err(|_| {
        narrow_sections::malformed_structure_refusal(ConfigurationSectionKind::RootObject, None)
    })?;

    let compatibility_suite = match root_map.get("compatibility_suite") {
        Some(raw_suite) => Some(narrow_sections::narrow_compatibility_suite(raw_suite)?),
        None => None,
    };

    let stages = narrow_sections::narrow_stages(root_map.get("stages"))?;
    let edges = narrow_edges_and_settings::narrow_edges(root_map.get("edges"))?;
    let member_settings =
        narrow_edges_and_settings::narrow_member_settings(root_map.get("member_settings"))?;

    Ok(AdmittedPlanDocument {
        admitted_byte_length,
        schema_version,
        plan_name,
        compatibility_suite,
        stages,
        edges,
        member_settings,
    })
}
