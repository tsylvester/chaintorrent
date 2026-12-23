//! Reusable `test-support` opaque fixture error and owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};
use std::num::NonZeroUsize;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use super::interface::{
    OrchestratorFamilyIdentifier, ServiceDeclarationRefusalKind, SlotName,
    SlotNameConstructorParams, StageId, StageIdConstructorParams,
};
use super::interface_refusals::{
    AdmittedDocumentByteLength, AdmittedDocumentByteLengthParams, CompositionRefusal,
    CompositionRefusalDetail, ConfigurationRefusal, ConfigurationRefusalDetail,
    DocumentByteCeilingExceedance, DocumentByteCeilingExceedanceParams,
    FamilyAcceptanceRefusalParams, FoldCompositionRefusalParams, IntakeConfigurationRefusalParams,
    MemberSettingsRefusalParams, ServiceDeclarationRefusal, ServiceDeclarationRefusalParams,
    ValidatedIntakeConfigurationRefusalDetail, ValidatedIntakeConfigurationRefusalParams,
};
use super::interface_runtime::StageFailureContext;

const DEFAULT_STAGE_ID_RAW: &str = "stage_alpha";
const DEFAULT_SLOT_NAME_RAW: &str = "primary_input";
const DEFAULT_SAMPLE_ERROR_CODE: u16 = 1;
const DEFAULT_MAX_DOCUMENT_BYTE_LENGTH: usize = 1024;
const DEFAULT_MAX_DOCUMENT_BYTE_LENGTH_NON_ZERO: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(1023);
const DEFAULT_ADMITTED_DOCUMENT_BYTE_LENGTH: usize = 512;

/// Deterministic secret-free opaque fixture error proving typed reference downcasting without per-family wrappers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleOpaqueFamilyError {
    /// Upstream family port identifier attributed to the sample error.
    pub family: OrchestratorFamilyIdentifier,
    /// Deterministic non-secret diagnostic code distinguishing sample instances.
    pub code: u16,
}

impl Display for SampleOpaqueFamilyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample opaque family error (family={}, code={})",
            self.family.name(),
            self.code
        )
    }
}

impl std::error::Error for SampleOpaqueFamilyError {}

/// Optional field overrides for [`build_sample_opaque_family_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleOpaqueFamilyErrorOverrides {
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement deterministic diagnostic code.
    pub code: Option<u16>,
}

/// Builds a valid deterministic [`SampleOpaqueFamilyError`] with documented defaults and overrides.
#[must_use]
pub fn build_sample_opaque_family_error(
    overrides: SampleOpaqueFamilyErrorOverrides,
) -> SampleOpaqueFamilyError {
    SampleOpaqueFamilyError {
        family: overrides
            .family
            .unwrap_or(OrchestratorFamilyIdentifier::Chain),
        code: overrides.code.unwrap_or(DEFAULT_SAMPLE_ERROR_CODE),
    }
}

/// Optional field overrides for [`build_stage_id_constructor_params`] and [`build_stage_id`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StageIdConstructorParamsOverrides {
    /// Optional replacement raw stage identifier string.
    pub raw: Option<String>,
}

/// Builds a valid [`StageIdConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_stage_id_constructor_params(
    overrides: StageIdConstructorParamsOverrides,
) -> StageIdConstructorParams {
    StageIdConstructorParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_STAGE_ID_RAW.to_owned()),
    }
}

/// Builds a valid real [`StageId`] instance from [`build_stage_id_constructor_params`].
#[must_use]
pub fn build_stage_id(overrides: StageIdConstructorParamsOverrides) -> StageId {
    StageId::try_new(build_stage_id_constructor_params(overrides))
        .expect("built StageIdConstructorParams satisfy bounded identifier invariants")
}

/// Optional field overrides for [`build_slot_name_constructor_params`] and [`build_slot_name`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SlotNameConstructorParamsOverrides {
    /// Optional replacement raw slot name string.
    pub raw: Option<String>,
}

/// Builds a valid [`SlotNameConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_slot_name_constructor_params(
    overrides: SlotNameConstructorParamsOverrides,
) -> SlotNameConstructorParams {
    SlotNameConstructorParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_SLOT_NAME_RAW.to_owned()),
    }
}

/// Builds a valid real [`SlotName`] instance from [`build_slot_name_constructor_params`].
#[must_use]
pub fn build_slot_name(overrides: SlotNameConstructorParamsOverrides) -> SlotName {
    SlotName::try_new(build_slot_name_constructor_params(overrides))
        .expect("built SlotNameConstructorParams satisfy bounded slot-name invariants")
}

/// Optional field overrides for [`build_stage_failure_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StageFailureContextOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement for the optional stage-scoped [`StageIdempotencyKey`].
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds a valid [`StageFailureContext`] instance with documented defaults and overrides.
#[must_use]
pub fn build_stage_failure_context(overrides: StageFailureContextOverrides) -> StageFailureContext {
    StageFailureContext {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(Default::default())),
        family: overrides
            .family
            .unwrap_or(OrchestratorFamilyIdentifier::Chain),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_document_byte_ceiling_exceedance_params`] and [`build_document_byte_ceiling_exceedance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentByteCeilingExceedanceParamsOverrides {
    /// Optional replacement observed raw document byte length.
    pub actual_byte_length: Option<usize>,
    /// Optional replacement configured maximum byte ceiling.
    pub max_byte_length: Option<usize>,
}

/// Builds a valid [`DocumentByteCeilingExceedanceParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_document_byte_ceiling_exceedance_params(
    overrides: DocumentByteCeilingExceedanceParamsOverrides,
) -> DocumentByteCeilingExceedanceParams {
    let max_byte_length = overrides
        .max_byte_length
        .unwrap_or(DEFAULT_MAX_DOCUMENT_BYTE_LENGTH);
    DocumentByteCeilingExceedanceParams {
        actual_byte_length: overrides
            .actual_byte_length
            .unwrap_or_else(|| max_byte_length.saturating_add(1)),
        max_byte_length,
    }
}

/// Builds a valid real [`DocumentByteCeilingExceedance`] instance from [`build_document_byte_ceiling_exceedance_params`].
#[must_use]
pub fn build_document_byte_ceiling_exceedance(
    overrides: DocumentByteCeilingExceedanceParamsOverrides,
) -> DocumentByteCeilingExceedance {
    DocumentByteCeilingExceedance::try_new(build_document_byte_ceiling_exceedance_params(overrides))
        .expect("built DocumentByteCeilingExceedanceParams satisfy positive ceiling exceedance invariants")
}

/// Optional field overrides for [`build_admitted_document_byte_length_params`] and [`build_admitted_document_byte_length`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedDocumentByteLengthParamsOverrides {
    /// Optional replacement observed raw document byte length.
    pub actual_byte_length: Option<usize>,
    /// Optional replacement configured positive maximum byte ceiling.
    pub max_byte_length: Option<NonZeroUsize>,
}

/// Builds a valid [`AdmittedDocumentByteLengthParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_admitted_document_byte_length_params(
    overrides: AdmittedDocumentByteLengthParamsOverrides,
) -> AdmittedDocumentByteLengthParams {
    let max_byte_length = overrides
        .max_byte_length
        .unwrap_or(DEFAULT_MAX_DOCUMENT_BYTE_LENGTH_NON_ZERO);
    AdmittedDocumentByteLengthParams {
        actual_byte_length: overrides.actual_byte_length.unwrap_or_else(|| {
            max_byte_length
                .get()
                .min(DEFAULT_ADMITTED_DOCUMENT_BYTE_LENGTH)
        }),
        max_byte_length,
    }
}

/// Builds a valid real [`AdmittedDocumentByteLength`] instance from [`build_admitted_document_byte_length_params`].
#[must_use]
pub fn build_admitted_document_byte_length(
    overrides: AdmittedDocumentByteLengthParamsOverrides,
) -> AdmittedDocumentByteLength {
    AdmittedDocumentByteLength::try_new(build_admitted_document_byte_length_params(overrides))
        .expect("built AdmittedDocumentByteLengthParams satisfy bounded document byte-length invariants")
}

/// Optional field overrides for [`build_intake_configuration_refusal_params`] and [`build_configuration_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntakeConfigurationRefusalParamsOverrides {
    /// Optional replacement [`ConfigurationRefusalDetail`].
    pub detail: Option<ConfigurationRefusalDetail>,
}

/// Builds a valid [`IntakeConfigurationRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_intake_configuration_refusal_params(
    overrides: IntakeConfigurationRefusalParamsOverrides,
) -> IntakeConfigurationRefusalParams {
    IntakeConfigurationRefusalParams {
        detail: overrides
            .detail
            .unwrap_or(ConfigurationRefusalDetail::MissingSchemaVersion),
    }
}

/// Optional field overrides for [`build_validated_intake_configuration_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedIntakeConfigurationRefusalParamsOverrides {
    /// Optional replacement [`ValidatedIntakeConfigurationRefusalDetail`].
    pub detail: Option<ValidatedIntakeConfigurationRefusalDetail>,
}

/// Builds a valid [`ValidatedIntakeConfigurationRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_validated_intake_configuration_refusal_params(
    overrides: ValidatedIntakeConfigurationRefusalParamsOverrides,
) -> ValidatedIntakeConfigurationRefusalParams {
    ValidatedIntakeConfigurationRefusalParams {
        detail: overrides
            .detail
            .unwrap_or(ValidatedIntakeConfigurationRefusalDetail::MissingSchemaVersion),
    }
}

/// Optional field overrides for [`build_member_settings_refusal_params`].
#[derive(Debug, Default)]
pub struct MemberSettingsRefusalParamsOverrides {
    /// Optional replacement for the optional attributed [`StageId`].
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement opaque member settings-admission error source.
    pub source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Builds a valid [`MemberSettingsRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_member_settings_refusal_params(
    overrides: MemberSettingsRefusalParamsOverrides,
) -> MemberSettingsRefusalParams {
    let family = overrides
        .family
        .unwrap_or(OrchestratorFamilyIdentifier::Chain);
    MemberSettingsRefusalParams {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| Some(build_stage_id(Default::default()))),
        family,
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_opaque_family_error(
                SampleOpaqueFamilyErrorOverrides {
                    family: Some(family),
                    code: None,
                },
            ))
        }),
    }
}

/// Builds a valid real [`ConfigurationRefusal`] instance from [`build_intake_configuration_refusal_params`].
#[must_use]
pub fn build_configuration_refusal(
    overrides: IntakeConfigurationRefusalParamsOverrides,
) -> ConfigurationRefusal {
    ConfigurationRefusal::try_from_intake(build_intake_configuration_refusal_params(overrides))
        .expect("built IntakeConfigurationRefusalParams satisfy intake refusal invariants")
}

/// Optional field overrides for [`build_service_declaration_refusal_params`] and [`build_service_declaration_refusal`].
#[derive(Debug, Default)]
pub struct ServiceDeclarationRefusalParamsOverrides {
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement for the optional attributed [`StageId`].
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement [`ServiceDeclarationRefusalKind`].
    pub kind: Option<ServiceDeclarationRefusalKind>,
    /// Optional replacement for the optional opaque pre-fold read error source.
    pub source: Option<Option<Box<dyn std::error::Error + Send + Sync + 'static>>>,
}

/// Builds a valid [`ServiceDeclarationRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_service_declaration_refusal_params(
    overrides: ServiceDeclarationRefusalParamsOverrides,
) -> ServiceDeclarationRefusalParams {
    let family = overrides
        .family
        .unwrap_or(OrchestratorFamilyIdentifier::Chain);
    ServiceDeclarationRefusalParams {
        family,
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| Some(build_stage_id(Default::default()))),
        kind: overrides
            .kind
            .unwrap_or(ServiceDeclarationRefusalKind::CapabilityReadFailed),
        source: overrides.source.unwrap_or_else(|| {
            Some(Box::new(build_sample_opaque_family_error(
                SampleOpaqueFamilyErrorOverrides {
                    family: Some(family),
                    code: None,
                },
            )))
        }),
    }
}

/// Builds a valid real [`ServiceDeclarationRefusal`] instance from [`build_service_declaration_refusal_params`].
#[must_use]
pub fn build_service_declaration_refusal(
    overrides: ServiceDeclarationRefusalParamsOverrides,
) -> ServiceDeclarationRefusal {
    ServiceDeclarationRefusal::new(build_service_declaration_refusal_params(overrides))
}

/// Optional field overrides for [`build_fold_composition_refusal_params`] and [`build_composition_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoldCompositionRefusalParamsOverrides {
    /// Optional replacement [`CompositionRefusalDetail`].
    pub detail: Option<CompositionRefusalDetail>,
}

/// Builds a valid [`FoldCompositionRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_fold_composition_refusal_params(
    overrides: FoldCompositionRefusalParamsOverrides,
) -> FoldCompositionRefusalParams {
    FoldCompositionRefusalParams {
        detail: overrides.detail.unwrap_or_else(|| {
            CompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: build_stage_id(Default::default()),
                family: OrchestratorFamilyIdentifier::Chain,
            }
        }),
    }
}

/// Optional field overrides for [`build_family_acceptance_refusal_params`].
#[derive(Debug, Default)]
pub struct FamilyAcceptanceRefusalParamsOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement opaque family acceptance error source.
    pub acceptance_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Builds a valid [`FamilyAcceptanceRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_family_acceptance_refusal_params(
    overrides: FamilyAcceptanceRefusalParamsOverrides,
) -> FamilyAcceptanceRefusalParams {
    let family = overrides
        .family
        .unwrap_or(OrchestratorFamilyIdentifier::Chain);
    FamilyAcceptanceRefusalParams {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(Default::default())),
        family,
        acceptance_source: overrides.acceptance_source.unwrap_or_else(|| {
            Box::new(build_sample_opaque_family_error(
                SampleOpaqueFamilyErrorOverrides {
                    family: Some(family),
                    code: None,
                },
            ))
        }),
    }
}

/// Builds a valid real [`CompositionRefusal`] instance from [`build_fold_composition_refusal_params`].
#[must_use]
pub fn build_composition_refusal(
    overrides: FoldCompositionRefusalParamsOverrides,
) -> CompositionRefusal {
    CompositionRefusal::try_from_fold_violation(build_fold_composition_refusal_params(overrides))
        .expect("built FoldCompositionRefusalParams satisfy fold composition refusal invariants")
}
