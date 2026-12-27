//! Canonical member declaration, conformance verification, plan-parameter projection, output-form derivation, and mode-scoped inner-slot and operation projections for [`super`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::MerkleRootForm;
use resolution_stage_port::declaration::{
    ResolutionInnerFamilySlot, ResolutionStageInputForm, ResolutionStageMemberDeclaration,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePlanParameters,
    ResolutionStagePlanParametersConstructorParams,
};

use crate::settings::Settings;

use super::interface::{
    DeriveOutputFormParams, DeriveOutputFormReturn, HEDGED_RESOLUTION_MEMBER_ID,
    HedgedResolutionDeclarationError, MemberDeclarationConformanceReturn,
    PlanParametersFromSettingsParams, PlanParametersFromSettingsReturn,
};

/// Returns the canonical static [`ResolutionStageMemberDeclaration`] for [`HEDGED_RESOLUTION_MEMBER_ID`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-DECLARATION-CANONICAL-HEDGED-RESOLUTION
/// // Contract: hedged_resolution_member_declaration returns the canonical static declaration for HedgedResolution matching all cardinality constants.
/// // Arrange: HEDGED_RESOLUTION_MEMBER_ID constant.
/// // Act: call hedged_resolution_member_declaration().
/// // Assert: returned declaration carries HEDGED_RESOLUTION_MEMBER_ID, 134 accepted input forms, 90 emitted output forms, 12 inner slots, and 10 cross-slot relations.
/// use concrete_resolution_stage::declaration::{
///     HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT, HEDGED_RESOLUTION_CROSS_SLOT_RELATION_COUNT,
///     HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT, HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT,
///     HEDGED_RESOLUTION_MEMBER_ID, hedged_resolution_member_declaration,
/// };
///
/// // Arrange
/// let expected_member = HEDGED_RESOLUTION_MEMBER_ID;
///
/// // Act
/// let declaration = hedged_resolution_member_declaration();
///
/// // Assert
/// assert_eq!(declaration.member_id(), expected_member);
/// assert_eq!(
///     declaration.accepted_input_forms().len(),
///     HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT
/// );
/// assert_eq!(
///     declaration.emitted_output_forms().len(),
///     HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT
/// );
/// assert_eq!(
///     declaration.inner_family_slots().len(),
///     HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT
/// );
/// assert_eq!(
///     declaration.required_cross_slot_relations().len(),
///     HEDGED_RESOLUTION_CROSS_SLOT_RELATION_COUNT
/// );
/// ```
#[must_use]
pub fn hedged_resolution_member_declaration() -> ResolutionStageMemberDeclaration {
    ResolutionStageMemberDeclaration::for_member(HEDGED_RESOLUTION_MEMBER_ID)
}

/// Verifies that `declaration` matches the canonical [`HEDGED_RESOLUTION_MEMBER_ID`] static member declaration.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PR-03, SI-20, BRANCH-CONFORMANCE-DECLARATION-MATCHES, BRANCH-CONFORMANCE-DECLARATION-MISMATCH
/// // Contract: verify_member_declaration_conformance accepts the canonical declaration and rejects any drifted declaration.
/// // Arrange: canonical declaration from hedged_resolution_member_declaration() and a drifted declaration restricted to DefaultHedged.
/// // Act: invoke verify_member_declaration_conformance on both declarations.
/// // Assert: canonical returns Ok(()) and drifted returns Err(DeclarationDoesNotMatchCanonicalMember).
/// use std::collections::BTreeSet;
/// use concrete_resolution_stage::declaration::{
///     HedgedResolutionDeclarationError, hedged_resolution_member_declaration,
///     verify_member_declaration_conformance,
/// };
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionStageMemberDeclaration,
///     ResolutionStageMemberDeclarationConstructorParams,
/// };
///
/// // Arrange
/// let canonical = hedged_resolution_member_declaration();
/// let drifted = ResolutionStageMemberDeclaration::try_new(
///     ResolutionStageMemberDeclarationConstructorParams {
///         member_id: canonical.member_id(),
///         supported_operating_modes: BTreeSet::from([ResolutionOperatingMode::DefaultHedged]),
///         supported_operations: canonical.supported_operations().clone(),
///         accepted_input_forms: canonical.accepted_input_forms().clone(),
///         emitted_output_forms: canonical.emitted_output_forms().clone(),
///         required_cross_slot_relations: canonical.required_cross_slot_relations().clone(),
///         inner_family_slots: canonical.inner_family_slots().clone(),
///         supported_finality_modes: canonical.supported_finality_modes().clone(),
///         performs_irreversible_side_effect: canonical.performs_irreversible_side_effect(),
///         crash_repetition_policy: canonical.crash_repetition_policy(),
///         can_raise_post_admission_refusal: canonical.can_raise_post_admission_refusal(),
///         refusal_can_follow_own_effect: canonical.refusal_can_follow_own_effect(),
///     },
/// )?;
///
/// // Act
/// let ok_result = verify_member_declaration_conformance(&canonical);
/// let err_result = verify_member_declaration_conformance(&drifted);
///
/// // Assert
/// assert_eq!(ok_result, Ok(()));
/// assert_eq!(
///     err_result,
///     Err(HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn verify_member_declaration_conformance(
    declaration: &ResolutionStageMemberDeclaration,
) -> MemberDeclarationConformanceReturn {
    if *declaration == hedged_resolution_member_declaration() {
        Ok(())
    } else {
        Err(HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember)
    }
}

/// Projects validated [`Settings`] and operation/finality parameters into validated [`ResolutionStagePlanParameters`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PR-03, SI-20, BRANCH-PLAN-FROM-SETTINGS-VALID, BRANCH-PLAN-FROM-SETTINGS-DECLARATION-REFUSED
/// // Contract: build_plan_parameters_from_settings admits mode-valid plan parameters and wraps upstream policy refusals in DeclarationPolicy.
/// // Arrange: admitted DefaultHedged Settings with DualStage release set, and admitted CacheOnly Settings paired with PrefetchSetMatch.
/// // Act: invoke build_plan_parameters_from_settings on both parameter sets.
/// // Assert: DefaultHedged succeeds with ResolvePackage; CacheOnly returns Err(DeclarationPolicy(OperationDisallowedInOperatingMode)).
/// use concrete_resolution_stage::declaration::{
///     HedgedResolutionDeclarationError, PlanParametersFromSettingsParams,
///     build_plan_parameters_from_settings,
/// };
/// use concrete_resolution_stage::settings::Settings;
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionStageDeclarationError, ResolutionStageFinalityMode,
///     ResolutionStageOperationKind,
/// };
///
/// // Arrange
/// let hedged = Settings::admit_json_bytes(b"{}")?;
/// let cache_only = Settings::admit_json_bytes(br#"{"operating_mode":"cache_only"}"#)?;
/// let valid_params = PlanParametersFromSettingsParams {
///     settings: &hedged,
///     operation_kind: ResolutionStageOperationKind::ResolvePackage,
///     finality_mode: ResolutionStageFinalityMode::Compensable,
///     admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
/// };
/// let invalid_params = PlanParametersFromSettingsParams {
///     settings: &cache_only,
///     operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
///     finality_mode: ResolutionStageFinalityMode::Compensable,
///     admitted_release_set_form: None,
/// };
///
/// // Act
/// let plan = build_plan_parameters_from_settings(valid_params)?;
/// let refused = build_plan_parameters_from_settings(invalid_params);
///
/// // Assert
/// assert_eq!(plan.operation_kind(), ResolutionStageOperationKind::ResolvePackage);
/// assert_eq!(
///     refused,
///     Err(HedgedResolutionDeclarationError::DeclarationPolicy(
///         ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
///             operating_mode: ResolutionOperatingMode::CacheOnly,
///             operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
///         }
///     ))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn build_plan_parameters_from_settings(
    params: PlanParametersFromSettingsParams<'_>,
) -> PlanParametersFromSettingsReturn {
    ResolutionStagePlanParameters::try_new(ResolutionStagePlanParametersConstructorParams {
        operating_mode: params.settings.operating_mode(),
        operation_kind: params.operation_kind,
        consent_state: params.settings.consent_state(),
        hedge_policy: params.settings.hedge_policy().clone(),
        grant_batch_policy: params.settings.grant_batch_policy(),
        prefetch_policy: params.settings.prefetch_policy(),
        health_probe_policy: params.settings.health_probe_policy().clone(),
        finality_mode: params.finality_mode,
        outage_packument_max_versions: params.settings.outage_packument_max_versions(),
        admitted_release_set_form: params.admitted_release_set_form,
    })
    .map_err(HedgedResolutionDeclarationError::DeclarationPolicy)
}

/// Derives the mode-aligned inherited [`ResolutionStageOutputForm`] for an admitted [`ResolutionStageInputForm`] without reading runtime payload values.
///
/// # Examples
///
/// ```
/// // Covers: PR-06, PR-08, SI-13, SI-20, BRANCH-DERIVE-OUTPUT-FORM-ADMITTED, BRANCH-DERIVE-OUTPUT-CUSTODY-CLASS-MISMATCH
/// // Contract: derive_output_form_for_input projects admitted input forms into canonical output forms and refuses health-probe custody-class mismatches.
/// // Arrange: admitted CacheOnly Settings paired with a valid PlaintextPublic input form and a CustodyProtected health-probe input form.
/// // Act: invoke derive_output_form_for_input on both parameter sets.
/// // Assert: PlaintextPublic derives ResolvedPackageCacheOnly; CustodyProtected returns Err(HealthProbeCustodyClassMismatch).
/// use boundary_wrappers::secret_wrapper::SecretCustodyClass;
/// use concrete_resolution_stage::declaration::{
///     DeriveOutputFormParams, HedgedResolutionDeclarationError, derive_output_form_for_input,
/// };
/// use concrete_resolution_stage::settings::Settings;
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionStageInputForm, ResolutionStageOutputForm,
/// };
///
/// // Arrange
/// let cache_only = Settings::admit_json_bytes(br#"{"operating_mode":"cache_only"}"#)?;
/// let plaintext_root_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let valid_params = DeriveOutputFormParams {
///     settings: &cache_only,
///     input_form: ResolutionStageInputForm::ResolvePackageCacheOnly {
///         plaintext_root_form,
///     },
/// };
/// let wrong_custody_params = DeriveOutputFormParams {
///     settings: &cache_only,
///     input_form: ResolutionStageInputForm::EvaluateIndependenceHealth {
///         operating_mode: ResolutionOperatingMode::CacheOnly,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///         secret_custody_class: SecretCustodyClass::CustodyProtected,
///     },
/// };
///
/// // Act
/// let output = derive_output_form_for_input(valid_params)?;
/// let refused = derive_output_form_for_input(wrong_custody_params);
///
/// // Assert
/// assert_eq!(
///     output,
///     ResolutionStageOutputForm::ResolvedPackageCacheOnly {
///         plaintext_root_form,
///     }
/// );
/// assert_eq!(
///     refused,
///     Err(
///         HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch {
///             expected_custody_class: SecretCustodyClass::MemoryOnly,
///             actual_custody_class: SecretCustodyClass::CustodyProtected,
///         }
///     )
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn derive_output_form_for_input(params: DeriveOutputFormParams<'_>) -> DeriveOutputFormReturn {
    let settings_mode = params.settings.operating_mode();
    let form_required_mode = params.input_form.required_operating_mode();
    if form_required_mode != settings_mode {
        return Err(HedgedResolutionDeclarationError::InputFormModeMismatch {
            settings_mode,
            form_required_mode,
        });
    }

    match params.input_form {
        ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form,
        } => match plaintext_root_form {
            MerkleRootForm::PlaintextPublic { codec_kind } => {
                Ok(ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                    plaintext_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
                })
            }
            MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. } => Err(
                HedgedResolutionDeclarationError::InputFormNotAdmittedByMember {
                    input_form: params.input_form,
                },
            ),
        },
        ResolutionStageInputForm::ResolvePackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            principal_form: _,
        } => Ok(ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            non_blocking_upstream_serve: true,
        }),
        ResolutionStageInputForm::SynthesizeOutagePackument {
            commitment_scheme,
            hash_card_form: _,
            principal_form: _,
        } => Ok(ResolutionStageOutputForm::SynthesizedOutagePackument {
            commitment_scheme,
            dist_tags_best_effort: true,
        }),
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form,
            signed_intent_form,
            caip2_namespace,
            finality_mode,
        } => {
            if signed_intent_form.principal_form() != principal_form
                || signed_intent_form.caip2_namespace() != caip2_namespace
            {
                return Err(
                    HedgedResolutionDeclarationError::InputFormNotAdmittedByMember {
                        input_form: params.input_form,
                    },
                );
            }
            Ok(ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form,
                caip2_namespace,
                finality_mode,
                open_request_authorizes_nothing: true,
            })
        }
        ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        } => Ok(ResolutionStageOutputForm::PrefetchedSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        }),
        ResolutionStageInputForm::EvaluateIndependenceHealth {
            operating_mode,
            tls_profile_form: _,
            secret_custody_class,
        } => {
            let expected_custody_class = params.settings.health_probe_secret_custody_class();
            if secret_custody_class != expected_custody_class {
                return Err(
                    HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch {
                        expected_custody_class,
                        actual_custody_class: secret_custody_class,
                    },
                );
            }
            Ok(ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode,
                active_probe_verified: true,
            })
        }
    }
}

/// Projects the set of [`ResolutionInnerFamilySlot`] dependencies admitted by `settings.operating_mode()`.
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-07, PR-10, PR-11, SI-20, BRANCH-ACTIVE-INNER-SLOTS-DEFAULT-HEDGED, BRANCH-ACTIVE-INNER-SLOTS-CACHE-ONLY
/// // Contract: active_inner_family_slots_for_settings admits all 12 slots in DefaultHedged and strictly 4 local/ingest slots in CacheOnly.
/// // Arrange: admitted DefaultHedged Settings and CacheOnly Settings.
/// // Act: call active_inner_family_slots_for_settings on both.
/// // Assert: DefaultHedged yields 12 slots; CacheOnly yields 4 slots excluding ConsumptionStage and Chain.
/// use concrete_resolution_stage::declaration::{
///     HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT,
///     HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT, active_inner_family_slots_for_settings,
/// };
/// use concrete_resolution_stage::settings::Settings;
/// use resolution_stage_port::declaration::ResolutionInnerFamilySlot;
///
/// // Arrange
/// let hedged = Settings::admit_json_bytes(b"{}")?;
/// let cache_only = Settings::admit_json_bytes(br#"{"operating_mode":"cache_only"}"#)?;
///
/// // Act
/// let hedged_slots = active_inner_family_slots_for_settings(&hedged);
/// let cache_only_slots = active_inner_family_slots_for_settings(&cache_only);
///
/// // Assert
/// assert_eq!(hedged_slots.len(), HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT);
/// assert_eq!(
///     cache_only_slots.len(),
///     HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT
/// );
/// assert!(!cache_only_slots.contains(&ResolutionInnerFamilySlot::ConsumptionStage));
/// assert!(!cache_only_slots.contains(&ResolutionInnerFamilySlot::Chain));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn active_inner_family_slots_for_settings(
    settings: &Settings,
) -> BTreeSet<ResolutionInnerFamilySlot> {
    let mode = settings.operating_mode();
    ResolutionInnerFamilySlot::ALL
        .into_iter()
        .filter(|slot| slot.is_admitted_in_mode(mode))
        .collect()
}

/// Projects the set of [`ResolutionStageOperationKind`] operations admitted by `settings.operating_mode()`.
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-ADMITTED-OPERATIONS-DEFAULT-HEDGED, BRANCH-ADMITTED-OPERATIONS-CACHE-ONLY
/// // Contract: admitted_operations_for_settings admits all 5 operations in DefaultHedged and strictly ResolvePackage and EvaluateIndependenceHealth in CacheOnly.
/// // Arrange: admitted DefaultHedged Settings and CacheOnly Settings.
/// // Act: call admitted_operations_for_settings on both.
/// // Assert: DefaultHedged yields 5 operations; CacheOnly yields 2 operations excluding EnqueueGrantRequestBatch.
/// use concrete_resolution_stage::declaration::{
///     HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT, HEDGED_RESOLUTION_OPERATION_COUNT,
///     admitted_operations_for_settings,
/// };
/// use concrete_resolution_stage::settings::Settings;
/// use resolution_stage_port::declaration::ResolutionStageOperationKind;
///
/// // Arrange
/// let hedged = Settings::admit_json_bytes(b"{}")?;
/// let cache_only = Settings::admit_json_bytes(br#"{"operating_mode":"cache_only"}"#)?;
///
/// // Act
/// let hedged_ops = admitted_operations_for_settings(&hedged);
/// let cache_only_ops = admitted_operations_for_settings(&cache_only);
///
/// // Assert
/// assert_eq!(hedged_ops.len(), HEDGED_RESOLUTION_OPERATION_COUNT);
/// assert_eq!(
///     cache_only_ops.len(),
///     HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT
/// );
/// assert!(!cache_only_ops.contains(&ResolutionStageOperationKind::EnqueueGrantRequestBatch));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn admitted_operations_for_settings(
    settings: &Settings,
) -> BTreeSet<ResolutionStageOperationKind> {
    let mode = settings.operating_mode();
    ResolutionStageOperationKind::ALL
        .into_iter()
        .filter(|op| op.is_admitted_in_mode(mode))
        .collect()
}
