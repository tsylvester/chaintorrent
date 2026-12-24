//! Public pre-run refusal detail enums, document byte-ceiling primitives, parameter structs, return aliases, and distinct refusal types for [`super`].

use std::num::NonZeroUsize;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    ConfigurationSectionKind, ErrorPrimitiveValidationError, MissingCompensableHandlerKind,
    OrchestratorFamilyIdentifier, ServiceDeclarationRefusalKind, SlotName, StageFinalityMode,
    StageId,
};

/// Constructor parameters for [`DocumentByteCeilingExceedance::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentByteCeilingExceedanceParams {
    /// Observed raw document byte length (must strictly exceed `max_byte_length`).
    pub actual_byte_length: usize,
    /// Configured positive maximum byte ceiling (`>= 1`).
    pub max_byte_length: usize,
}

/// Validated pre-parse document byte-ceiling witness guaranteeing `actual_byte_length > max_byte_length >= 1`.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, XA-04@v3, BRANCH-CEILING-EXCEEDANCE-VALID, BRANCH-CEILING-EXCEEDANCE-ACCESSORS-AND-DISPLAY
/// // Contract: DocumentByteCeilingExceedance::try_new admits strictly exceeding lengths over a positive ceiling and exposes const accessors and secret-free Display.
/// // Arrange: DocumentByteCeilingExceedanceParams with actual_byte_length = 2048 and max_byte_length = 1024.
/// // Act: construct DocumentByteCeilingExceedance via try_new and inspect accessors and Display output.
/// // Assert: accessors return 2048 and 1024 (including NonZeroUsize) and Display cites both numeric lengths.
/// use std::num::NonZeroUsize;
/// use plan_orchestrator::error::{
///     DocumentByteCeilingExceedance, DocumentByteCeilingExceedanceParams,
///     ErrorPrimitiveValidationError,
/// };
///
/// // Arrange
/// let params = DocumentByteCeilingExceedanceParams {
///     actual_byte_length: 2048,
///     max_byte_length: 1024,
/// };
///
/// // Act
/// let exceedance = DocumentByteCeilingExceedance::try_new(params)?;
/// let display = exceedance.to_string();
///
/// // Assert
/// assert_eq!(exceedance.actual_byte_length(), 2048);
/// assert_eq!(exceedance.max_byte_length(), 1024);
/// assert_eq!(exceedance.max_byte_length_non_zero(), NonZeroUsize::MIN.saturating_add(1023));
/// assert!(display.contains("2048"));
/// assert!(display.contains("1024"));
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentByteCeilingExceedance {
    pub(super) actual_byte_length: usize,
    pub(super) max_byte_length: NonZeroUsize,
}

/// Two-arm constructor return type for [`DocumentByteCeilingExceedance::try_new`].
pub type DocumentByteCeilingExceedanceReturn =
    Result<DocumentByteCeilingExceedance, ErrorPrimitiveValidationError>;

/// Constructor parameters for [`AdmittedDocumentByteLength::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedDocumentByteLengthParams {
    /// Observed raw document byte length checked against `max_byte_length`.
    pub actual_byte_length: usize,
    /// Configured positive maximum byte ceiling.
    pub max_byte_length: NonZeroUsize,
}

/// Pre-parse boundary byte-length witness guaranteeing `actual_byte_length <= max_byte_length`.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, XA-04@v3, BRANCH-ADMITTED-DOC-LEN-VALID, BRANCH-ADMITTED-DOC-LEN-EXCEEDED
/// // Contract: AdmittedDocumentByteLength::try_new admits byte lengths at or below the positive ceiling and returns DocumentByteCeilingExceedance when exceeded.
/// // Arrange: a positive NonZeroUsize ceiling (1024) with one bounded length (1024) and one exceeding length (1025).
/// // Act: call AdmittedDocumentByteLength::try_new for both lengths.
/// // Assert: the bounded length returns Ok with matching accessors and the exceeding length returns Err with matching exceedance bounds.
/// use std::num::NonZeroUsize;
/// use plan_orchestrator::error::{
///     AdmittedDocumentByteLength, AdmittedDocumentByteLengthParams,
///     DocumentByteCeilingExceedance, DocumentByteCeilingExceedanceParams,
/// };
///
/// // Arrange
/// let ceiling = NonZeroUsize::MIN.saturating_add(1023);
/// let admitted_params = AdmittedDocumentByteLengthParams {
///     actual_byte_length: 1024,
///     max_byte_length: ceiling,
/// };
/// let exceeded_params = AdmittedDocumentByteLengthParams {
///     actual_byte_length: 1025,
///     max_byte_length: ceiling,
/// };
/// let expected_exceedance = DocumentByteCeilingExceedance::try_new(
///     DocumentByteCeilingExceedanceParams {
///         actual_byte_length: 1025,
///         max_byte_length: 1024,
///     },
/// )?;
///
/// // Act
/// let admitted = AdmittedDocumentByteLength::try_new(admitted_params)?;
/// let refused = AdmittedDocumentByteLength::try_new(exceeded_params);
///
/// // Assert
/// assert_eq!(admitted.actual_byte_length(), 1024);
/// assert_eq!(admitted.max_byte_length(), 1024);
/// assert_eq!(admitted.max_byte_length_non_zero(), ceiling);
/// assert_eq!(refused, Err(expected_exceedance));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedDocumentByteLength {
    pub(super) actual_byte_length: usize,
    pub(super) max_byte_length: NonZeroUsize,
}

/// Two-arm constructor return type for [`AdmittedDocumentByteLength::try_new`].
pub type AdmittedDocumentByteLengthReturn =
    Result<AdmittedDocumentByteLength, DocumentByteCeilingExceedance>;

/// Closed configuration and settings-admission refusal detail carried by [`ConfigurationRefusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigurationRefusalDetail {
    /// Raw plan document byte length exceeded the configured intake ceiling.
    DocumentByteCeilingExceeded {
        /// Observed raw document byte length (`> max_byte_length`).
        actual_byte_length: usize,
        /// Configured positive maximum byte ceiling (`>= 1`).
        max_byte_length: usize,
    },
    /// Plan document failed JSON syntax parsing at `line` and `column`.
    JsonSyntax {
        /// One-based syntax error line number.
        line: usize,
        /// One-based syntax error column number.
        column: usize,
    },
    /// Plan document omitted the required schema-version declaration.
    MissingSchemaVersion,
    /// Plan document declared an unsupported additive schema version.
    UnsupportedSchemaVersion {
        /// Byte length of the unsupported version string (omits raw untrusted text).
        declared_version_byte_length: usize,
    },
    /// Plan document section failed structural validation.
    MalformedStructure {
        /// Plan document section where structural validation failed.
        section: ConfigurationSectionKind,
        /// Optional attributed workflow stage identifier.
        stage_id: Option<StageId>,
    },
    /// Plan document declared two stages with the same [`StageId`].
    DuplicateStage {
        /// Duplicated workflow stage identifier.
        stage_id: StageId,
    },
    /// Plan document named an unrecognized family spelling.
    UnknownFamily {
        /// Optional attributed workflow stage identifier.
        stage_id: Option<StageId>,
        /// Byte length of the rejected family spelling (omits raw untrusted text).
        spelling_byte_length: usize,
    },
    /// Plan document named an unrecognized member spelling within an admitted family.
    UnknownMember {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Admitted family identifier whose member lookup failed.
        family: OrchestratorFamilyIdentifier,
        /// Byte length of the rejected member spelling (omits raw untrusted text).
        spelling_byte_length: usize,
    },
    /// Member settings admission rejected the stage or family configuration (always accompanied by an opaque source).
    MemberSettings {
        /// Optional attributed workflow stage identifier.
        stage_id: Option<StageId>,
        /// Family identifier whose member settings admission failed.
        family: OrchestratorFamilyIdentifier,
    },
}

/// Closed 8-variant plan-intake refusal detail structurally excluding `MemberSettings` and carrying a validated [`DocumentByteCeilingExceedance`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, XA-04@v3, BRANCH-VALIDATED-INTAKE-DETAIL-WIDEN, BRANCH-CONFIG-INTAKE-FROM-VALIDATED
/// // Contract: ValidatedIntakeConfigurationRefusalDetail widens losslessly into ConfigurationRefusalDetail and constructs ConfigurationRefusal infallibly via ConfigurationRefusal::from_intake.
/// // Arrange: a validated DocumentByteCeilingExceedance wrapped in ValidatedIntakeConfigurationRefusalParams.
/// // Act: call ConfigurationRefusal::from_intake and inspect detail() and recovery_action().
/// // Assert: detail equals ConfigurationRefusalDetail::DocumentByteCeilingExceeded with matching lengths and recovery_action equals FixPlanDocumentAndRetry.
/// use plan_orchestrator::error::{
///     ConfigurationRefusal, ConfigurationRefusalDetail, DocumentByteCeilingExceedance,
///     DocumentByteCeilingExceedanceParams, ErrorPrimitiveValidationError,
///     OrchestratorRecoveryAction, ValidatedIntakeConfigurationRefusalDetail,
///     ValidatedIntakeConfigurationRefusalParams,
/// };
///
/// // Arrange
/// let exceedance = DocumentByteCeilingExceedance::try_new(
///     DocumentByteCeilingExceedanceParams {
///         actual_byte_length: 4097,
///         max_byte_length: 4096,
///     },
/// )?;
/// let params = ValidatedIntakeConfigurationRefusalParams {
///     detail: ValidatedIntakeConfigurationRefusalDetail::DocumentByteCeilingExceeded(exceedance),
/// };
///
/// // Act
/// let refusal = ConfigurationRefusal::from_intake(params);
///
/// // Assert
/// assert_eq!(
///     refusal.detail(),
///     &ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
///         actual_byte_length: 4097,
///         max_byte_length: 4096,
///     }
/// );
/// assert_eq!(
///     refusal.recovery_action(),
///     OrchestratorRecoveryAction::FixPlanDocumentAndRetry
/// );
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedIntakeConfigurationRefusalDetail {
    /// Raw plan document byte length exceeded the configured positive intake ceiling.
    DocumentByteCeilingExceeded(DocumentByteCeilingExceedance),
    /// Plan document failed JSON syntax parsing at `line` and `column`.
    JsonSyntax {
        /// One-based syntax error line number.
        line: usize,
        /// One-based syntax error column number.
        column: usize,
    },
    /// Plan document omitted the required schema-version declaration.
    MissingSchemaVersion,
    /// Plan document declared an unsupported additive schema version.
    UnsupportedSchemaVersion {
        /// Byte length of the unsupported version string (omits raw untrusted text).
        declared_version_byte_length: usize,
    },
    /// Plan document section failed structural validation.
    MalformedStructure {
        /// Plan document section where structural validation failed.
        section: ConfigurationSectionKind,
        /// Optional attributed workflow stage identifier.
        stage_id: Option<StageId>,
    },
    /// Plan document declared two stages with the same [`StageId`].
    DuplicateStage {
        /// Duplicated workflow stage identifier.
        stage_id: StageId,
    },
    /// Plan document named an unrecognized family spelling.
    UnknownFamily {
        /// Optional attributed workflow stage identifier.
        stage_id: Option<StageId>,
        /// Byte length of the rejected family spelling (omits raw untrusted text).
        spelling_byte_length: usize,
    },
    /// Plan document named an unrecognized member spelling within an admitted family.
    UnknownMember {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Admitted family identifier whose member lookup failed.
        family: OrchestratorFamilyIdentifier,
        /// Byte length of the rejected member spelling (omits raw untrusted text).
        spelling_byte_length: usize,
    },
}

/// Constructor parameters for infallible [`ConfigurationRefusal::from_intake`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedIntakeConfigurationRefusalParams {
    /// Validated non-`MemberSettings` plan-intake refusal detail.
    pub detail: ValidatedIntakeConfigurationRefusalDetail,
}

/// Constructor parameters for [`ConfigurationRefusal::try_from_intake`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntakeConfigurationRefusalParams {
    /// Non-`MemberSettings` plan-intake refusal detail.
    pub detail: ConfigurationRefusalDetail,
}

/// Constructor parameters for [`ConfigurationRefusal::from_member_settings`].
#[derive(Debug)]
pub struct MemberSettingsRefusalParams {
    /// Optional attributed workflow stage identifier.
    pub stage_id: Option<StageId>,
    /// Family identifier whose member settings admission failed.
    pub family: OrchestratorFamilyIdentifier,
    /// Uniquely owned opaque member settings-admission error preserved unchanged.
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Two-arm constructor return type for [`ConfigurationRefusal::try_from_intake`].
pub type ConfigurationRefusalReturn = Result<ConfigurationRefusal, ErrorPrimitiveValidationError>;

/// Distinct pre-run refusal for Phase (1) plan intake and member settings admission.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, XA-04@v3, BRANCH-CONFIG-INTAKE-ADMITTED, BRANCH-CONFIG-RECOVERY-PLAN-DOCUMENT
/// // Contract: ConfigurationRefusal::try_from_intake admits valid intake refusals and assigns FixPlanDocumentAndRetry.
/// // Arrange: IntakeConfigurationRefusalParams carrying MissingSchemaVersion.
/// // Act: construct ConfigurationRefusal via try_from_intake and inspect recovery_action().
/// // Assert: detail equals MissingSchemaVersion and recovery_action equals FixPlanDocumentAndRetry.
/// use plan_orchestrator::error::{
///     ConfigurationRefusal, ConfigurationRefusalDetail, ErrorPrimitiveValidationError,
///     IntakeConfigurationRefusalParams, OrchestratorRecoveryAction,
/// };
///
/// // Arrange
/// let params = IntakeConfigurationRefusalParams {
///     detail: ConfigurationRefusalDetail::MissingSchemaVersion,
/// };
///
/// // Act
/// let refusal = ConfigurationRefusal::try_from_intake(params)?;
/// let action = refusal.recovery_action();
///
/// // Assert
/// assert_eq!(refusal.detail(), &ConfigurationRefusalDetail::MissingSchemaVersion);
/// assert_eq!(action, OrchestratorRecoveryAction::FixPlanDocumentAndRetry);
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
pub struct ConfigurationRefusal {
    pub(super) detail: ConfigurationRefusalDetail,
    pub(super) member_settings_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Constructor parameters for [`ServiceDeclarationRefusal::new`].
#[derive(Debug)]
pub struct ServiceDeclarationRefusalParams {
    /// Family identifier whose pre-fold service declaration read failed.
    pub family: OrchestratorFamilyIdentifier,
    /// Optional attributed workflow stage identifier.
    pub stage_id: Option<StageId>,
    /// Classification of the pre-fold service declaration read failure.
    pub kind: ServiceDeclarationRefusalKind,
    /// Optional uniquely owned opaque pre-fold read error preserved unchanged.
    pub source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Distinct pre-run refusal for pre-fold external service-declaration reads.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, XA-04@v3, BRANCH-SERVICE-DECL-NEW, BRANCH-SERVICE-DECL-ACCESSORS
/// // Contract: ServiceDeclarationRefusal preserves family, kind, and RestoreServiceReachabilityAndRetry recovery guidance.
/// // Arrange: ServiceDeclarationRefusalParams for OrchestratorFamilyIdentifier::Chain with DeclarationUnavailable.
/// // Act: construct ServiceDeclarationRefusal via new and read family(), kind(), and recovery_action().
/// // Assert: family is Chain, kind is DeclarationUnavailable, and recovery_action is RestoreServiceReachabilityAndRetry.
/// use plan_orchestrator::error::{
///     OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, ServiceDeclarationRefusal,
///     ServiceDeclarationRefusalKind, ServiceDeclarationRefusalParams,
/// };
///
/// // Arrange
/// let params = ServiceDeclarationRefusalParams {
///     family: OrchestratorFamilyIdentifier::Chain,
///     stage_id: None,
///     kind: ServiceDeclarationRefusalKind::DeclarationUnavailable,
///     source: None,
/// };
///
/// // Act
/// let refusal = ServiceDeclarationRefusal::new(params);
///
/// // Assert
/// assert_eq!(refusal.family(), OrchestratorFamilyIdentifier::Chain);
/// assert_eq!(refusal.kind(), ServiceDeclarationRefusalKind::DeclarationUnavailable);
/// assert_eq!(
///     refusal.recovery_action(),
///     OrchestratorRecoveryAction::RestoreServiceReachabilityAndRetry
/// );
/// ```
pub struct ServiceDeclarationRefusal {
    pub(super) family: OrchestratorFamilyIdentifier,
    pub(super) stage_id: Option<StageId>,
    pub(super) kind: ServiceDeclarationRefusalKind,
    pub(super) source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Closed pre-construction composition and DAG fold refusal detail carried by [`CompositionRefusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompositionRefusalDetail {
    /// Declaration-graph inner-selection cycle ordered by traversal with closing family repeated (`1..=MAX_CYCLE_PATH_LENGTH`).
    DeclarationGraphCycle {
        /// Traversal-ordered cycle path of family identifiers with the closing family repeated.
        family_cycle: Vec<OrchestratorFamilyIdentifier>,
    },
    /// Plan DAG stage dependency cycle ordered by traversal with closing stage repeated (`1..=MAX_CYCLE_PATH_LENGTH`).
    PlanDagCycle {
        /// Traversal-ordered cycle path of stage identifiers with the closing stage repeated.
        stage_cycle: Vec<StageId>,
    },
    /// Stage declared a dependency on an upstream stage absent from the plan.
    MissingStageDependency {
        /// Downstream stage declaring the missing dependency.
        stage_id: StageId,
        /// Missing upstream stage identifier.
        missing_upstream_stage: StageId,
    },
    /// Stage selected a family member whose static or service declaration was absent.
    MissingMemberDeclaration {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier lacking the member declaration.
        family: OrchestratorFamilyIdentifier,
    },
    /// Family `acceptance` refused the stage composition (always accompanied by an opaque acceptance source).
    FamilyAcceptance {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier whose `acceptance` function refused the stage.
        family: OrchestratorFamilyIdentifier,
    },
    /// Outer stage's inner service-adapter form expectation did not match the wired inner family's declaration.
    InnerServiceExpectationMismatch {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Outer family identifier declaring the inner expectation.
        family: OrchestratorFamilyIdentifier,
        /// Inner family identifier whose declaration failed the expectation.
        inner_family: OrchestratorFamilyIdentifier,
    },
    /// Stage compatibility-suite alignment failed against the immutable release compatibility suite.
    CompatibilitySuiteMismatch {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier whose member failed compatibility-suite alignment.
        family: OrchestratorFamilyIdentifier,
    },
    /// More than one consumer stage claimed the same single-use output slot.
    SingleUseMultipleConsumers {
        /// Stage producing the single-use output slot.
        producer_stage: StageId,
        /// Canonical output slot identifier carrying the single-use product.
        output_slot: SlotName,
        /// First consumer stage bound to the single-use output slot.
        existing_consumer_stage: StageId,
        /// Second conflicting consumer stage attempting to consume the same single-use slot.
        conflicting_consumer_stage: StageId,
        /// Closed form descriptor of the contested single-use output.
        form_descriptor: SingleUseFormDescriptor,
    },
    /// Secret-bearing input or output form descriptor disagreed with the stage's expected secret form.
    SecretFormMismatch {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier whose secret form expectation failed.
        family: OrchestratorFamilyIdentifier,
        /// Expected closed secret form descriptor.
        expected_form: SecretFormDescriptor,
        /// Actual closed secret form descriptor produced upstream.
        actual_form: SecretFormDescriptor,
    },
    /// Stage required crash-repetition admission not declared by its family member.
    UnadmittedCrashRepetition {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier whose member lacked crash-repetition admission.
        family: OrchestratorFamilyIdentifier,
    },
    /// Stage finality ordering violated `compensable`/`terminal`/`resumable` DAG ordering rules.
    FinalityOrderingViolation {
        /// Stage at which finality ordering was violated.
        refusal_stage: StageId,
        /// Conflicting upstream or peer stage causing the ordering violation.
        conflicting_stage: StageId,
        /// Family identifier of the conflicting stage.
        conflicting_family: OrchestratorFamilyIdentifier,
        /// Finality mode of the conflicting stage.
        conflicting_finality: StageFinalityMode,
    },
    /// Compensable stage lacked its required compensation handler, finalizer handler, or both.
    UnwiredCompensableHandler {
        /// Attributed compensable workflow stage identifier.
        stage_id: StageId,
        /// Family identifier of the compensable stage.
        family: OrchestratorFamilyIdentifier,
        /// Classification of the missing compensable handler(s).
        missing_handler: MissingCompensableHandlerKind,
    },
}

/// Constructor parameters for [`CompositionRefusal::try_from_fold_violation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldCompositionRefusalParams {
    /// Non-`FamilyAcceptance` DAG fold or declaration-graph composition refusal detail.
    pub detail: CompositionRefusalDetail,
}

/// Constructor parameters for [`CompositionRefusal::from_family_acceptance`].
#[derive(Debug)]
pub struct FamilyAcceptanceRefusalParams {
    /// Attributed workflow stage identifier.
    pub stage_id: StageId,
    /// Family identifier whose `acceptance` function refused the stage.
    pub family: OrchestratorFamilyIdentifier,
    /// Uniquely owned opaque family acceptance refusal preserved unchanged.
    pub acceptance_source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Two-arm constructor return type for [`CompositionRefusal::try_from_fold_violation`].
pub type CompositionRefusalReturn = Result<CompositionRefusal, ErrorPrimitiveValidationError>;

pub(super) struct CompositionRefusalState {
    pub(super) detail: CompositionRefusalDetail,
    pub(super) acceptance_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Distinct pre-run refusal for Phase (1) declaration-graph cycle checks and Phase (3) pre-construction DAG folding.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-COMP-FOLD-ADMITTED@v2, BRANCH-COMP-RECOVERY-ACTION
/// // Contract: CompositionRefusal::try_from_fold_violation admits bounded cycle refusals inside pointer-sized boxed state and recommends ResolveIncompatibleCompositionAndRetry.
/// // Arrange: FoldCompositionRefusalParams carrying a 3-node DeclarationGraphCycle.
/// // Act: construct CompositionRefusal via try_from_fold_violation and read size_of::<CompositionRefusal>(), failed_family(), and recovery_action().
/// // Assert: size_of::<CompositionRefusal>() equals size_of::<usize>() (< 128 bytes), failed_family equals Some(Chain), and recovery_action equals ResolveIncompatibleCompositionAndRetry.
/// use plan_orchestrator::error::{
///     CompositionRefusal, CompositionRefusalDetail, ErrorPrimitiveValidationError,
///     FoldCompositionRefusalParams, OrchestratorFamilyIdentifier, OrchestratorRecoveryAction,
/// };
///
/// // Arrange
/// let params = FoldCompositionRefusalParams {
///     detail: CompositionRefusalDetail::DeclarationGraphCycle {
///         family_cycle: vec![
///             OrchestratorFamilyIdentifier::Chain,
///             OrchestratorFamilyIdentifier::Payment,
///             OrchestratorFamilyIdentifier::Chain,
///         ],
///     },
/// };
///
/// // Act
/// let refusal = CompositionRefusal::try_from_fold_violation(params)?;
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<CompositionRefusal>(),
///     std::mem::size_of::<usize>()
/// );
/// assert!(std::mem::size_of::<CompositionRefusal>() < 128);
/// assert_eq!(refusal.failed_family(), Some(OrchestratorFamilyIdentifier::Chain));
/// assert_eq!(
///     refusal.recovery_action(),
///     OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry
/// );
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
pub struct CompositionRefusal {
    pub(super) state: Box<CompositionRefusalState>,
}
