//! Publisher-proof strength-class, provenance-availability, authority-posture, principal-form, and validity-window acceptance function over [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port acceptance folder sits in `publisher-proof-port` with zero process-boundary dependencies, zero concrete or adapter dependencies, zero secret-byte inspection, and zero payload decoding.
//! It owns the single synchronous publisher-proof family acceptance function `admit_publisher_proof_composition` invoked both by pre-run DAG composition folding (`IC-05`) and by `publisher-proof-port` callers and adapters on receipt ahead of `PublisherProofEvidenceProduct::decode_receipt`.
//! Given a validated `PublisherProofMemberDeclaration`, validated `PublisherProofPlanParams`, and the `PublisherProofInputSlot::Evidence` form descriptor, it enforces strict Sigstore provenance precedence over maintainer OAuth wherever provenance applies (`PC-01`, `PC-03`), enforces explicit-publisher versus First Finder escrow authority posture separation so escrow records never authorize explicit publishing (`PC-01`, `PC-02`), verifies `Base` `EvmBytes20` versus `Chain_PQ` `ProtocolBytes64` principal-form alignment and member-supported validity-window bounds (`PC-03`), checks member declaration form-set admission, and returns the computed `PublisherProofAcceptedForms` output descriptors or a distinct pre-run `PublisherProofCompositionRefusal` directly with zero per-function return wrapper.
//!
//! Requirements:
//! - `IC-05`
//! - `PC-01`
//! - `PC-02`
//! - `PC-03`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Entrypoint function and named signature aliases:
//!   - `PublisherProofAcceptanceReturn = Result<PublisherProofAcceptedForms, PublisherProofCompositionRefusal>` returning the computed output form bundle or distinct pre-run composition refusal directly with zero per-function return wrapper.
//!   - `AdmitPublisherProofCompositionFn = fn(&PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload) -> PublisherProofAcceptanceReturn`.
//!   - `admit_publisher_proof_composition(deps: &PublisherProofAcceptanceDeps, params: PublisherProofAcceptanceParams, payload: PublisherProofAcceptancePayload) -> PublisherProofAcceptanceReturn`.
//! - Owned four-slot input and output bundles:
//!   - `PublisherProofAcceptanceDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless because acceptance evaluates declarations, plan parameters, and form descriptors purely synchronously with zero external port calls or payload decoding, preserving the four-slot signature without carrying uncalled handles.
//!   - `PublisherProofAcceptanceParams { pub declaration: PublisherProofMemberDeclaration, pub plan_params: PublisherProofPlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Copy` because `PublisherProofMemberDeclaration` carries ordered `BTreeSet` form collections from [`crate::declaration`]).
//!   - `PublisherProofAcceptancePayload { pub evidence_form: PublisherProofEvidenceFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): per-slot form bundle carrying the `PublisherProofInputSlot::Evidence` form descriptor from [`crate::declaration`].
//!   - `PublisherProofAcceptedForms { pub identifier: PublisherProofIdentifier, pub evidence_form: PublisherProofEvidenceFormDescriptor, pub verdict_form: PublisherProofVerdictFormDescriptor, pub finality_mode: PublisherProofFinalityMode, pub crash_repetition_policy: PublisherProofCrashRepetitionPolicy, pub effective_max_proof_validity_window_seconds: u64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Per-slot output bundle computed deterministically from declaration, plan parameters, and evidence form, carrying the emitted verdict form (whose `inherited_fields()` bind `PrincipalForm`, `ProofPurpose`, `ProofClass`, and `UpstreamAttestationPresence` to `PublisherProofInputSlot::Evidence`), `NonIrreversible` finality, `SafeIdempotentRetry` crash-repetition policy, and `effective_max_proof_validity_window_seconds == plan_params.max_proof_validity_window_seconds()` without silent clamping so unsupported plan windows fail closed instead of introducing hidden defaults.
//! - Distinct pre-run composition refusal `PublisherProofCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero closed-set names as text; separate from runtime family errors so composition roots refuse incompatible plans ahead of member construction or side effects without conflating pre-run composition refusal with post-admission verification failure):
//!   - `MemberBelowMinimumStrength { member: PublisherProofIdentifier, member_proof_class: ClaimProofClassIdentifier, minimum_proof_class: ClaimProofClassIdentifier }`
//!   - `WeakerFallbackWhileProvenanceAvailable { member: PublisherProofIdentifier, provenance_availability: PackageProvenanceAvailability }`
//!   - `ValidityWindowExceedsMemberLimit { member: PublisherProofIdentifier, requested_seconds: u64, member_max_seconds: u64 }`
//!   - `EvidenceProofClassMismatch { slot: PublisherProofInputSlot, member: PublisherProofIdentifier, expected_proof_class: ClaimProofClassIdentifier, actual_proof_class: ClaimProofClassIdentifier }`
//!   - `EvidencePurposeMismatch { slot: PublisherProofInputSlot, expected_purpose: PublisherProofPurpose, actual_purpose: PublisherProofPurpose, expected_authority_posture: DeploymentAuthorityPosture, actual_authority_posture: DeploymentAuthorityPosture }`
//!   - `EvidencePrincipalFormMismatch { slot: PublisherProofInputSlot, expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`
//!   - `UndeclaredEvidenceForm { slot: PublisherProofInputSlot, member: PublisherProofIdentifier, evidence_form: PublisherProofEvidenceFormDescriptor }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (zero enum builders on `PublisherProofCompositionRefusal`): `PublisherProofAcceptanceDepsOverrides` / `build_publisher_proof_acceptance_deps`, `PublisherProofAcceptanceParamsOverrides` / `build_publisher_proof_acceptance_params` (composing `build_publisher_proof_member_declaration` and `build_publisher_proof_plan_params` from [`crate::declaration`]), `PublisherProofAcceptancePayloadOverrides` / `build_publisher_proof_acceptance_payload`, and `PublisherProofAcceptedFormsOverrides` / `build_publisher_proof_accepted_forms`.
//!   - Function mock `mock_admit_publisher_proof_composition` matching `AdmitPublisherProofCompositionFn` identically with zero extra parameters and returning `Ok(build_publisher_proof_accepted_forms(Default::default()))`.
//!
//! Branches (`admit_publisher_proof_composition` — member strength, provenance availability, and validity-window checks run ahead of `Evidence` slot checks so an inadmissible member selection never masquerades as a slot form mismatch):
//! - `BRANCH-REFUSE-BELOW-MINIMUM-STRENGTH`: Condition: `!params.declaration.identifier().is_at_least_as_strong_as(params.plan_params.minimum_proof_class())` (member `MaintainerOauth` selected while plan requires `ClaimProofClassIdentifier::Provenance`).
//!   Decision: refuses any member whose proof class falls below the plan's declared minimum strength rank (`IC-05`, `PC-01`, `PC-03`). Dependency: `PublisherProofMemberDeclaration::identifier`, `PublisherProofPlanParams::minimum_proof_class`, `PublisherProofIdentifier::is_at_least_as_strong_as`, and `PublisherProofIdentifier::proof_class` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofCompositionRefusal::MemberBelowMinimumStrength { member, member_proof_class, minimum_proof_class })`.
//! - `BRANCH-REFUSE-WEAKER-FALLBACK-WHEN-PROVENANCE-AVAILABLE`: Condition: member satisfies `minimum_proof_class` and `!params.declaration.identifier().satisfies_availability(params.plan_params.provenance_availability())` (member `MaintainerOauth` selected while `PackageProvenanceAvailability::Available`).
//!   Decision: enforces Sigstore provenance precedence so weaker maintainer OAuth fallback never launders over an available provenance proof (`IC-05`, `PC-01`, `PC-03`). Dependency: `PublisherProofMemberDeclaration::identifier`, `PublisherProofPlanParams::provenance_availability`, and `PublisherProofIdentifier::satisfies_availability` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable { member, provenance_availability })`.
//! - `BRANCH-REFUSE-VALIDITY-WINDOW-EXCEEDS-MEMBER-LIMIT`: Condition: member passes strength and availability checks (`params.plan_params.admits_member(params.declaration.identifier())`) and `params.plan_params.max_proof_validity_window_seconds() > params.declaration.max_supported_validity_window_seconds()`.
//!   Decision: fails closed rather than clamping when the stage plan requests a longer verdict freshness window than the selected member declaration supports (`IC-05`, `PC-03`). Dependency: `PublisherProofPlanParams::max_proof_validity_window_seconds` and `PublisherProofMemberDeclaration::max_supported_validity_window_seconds` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofCompositionRefusal::ValidityWindowExceedsMemberLimit { member, requested_seconds, member_max_seconds })`.
//! - `BRANCH-REFUSE-EVIDENCE-PROOF-CLASS-MISMATCH`: Condition: member admission and validity-window checks pass and `payload.evidence_form.proof_class() != params.declaration.identifier().proof_class()`.
//!   Decision: refuses cross-proof-class evidence descriptors (`NpmMaintainerOauth` routed to `Provenance` or `SigstoreProvenance` routed to `MaintainerOauth`) ahead of member form lookup and receipt decoding (`IC-05`, `PC-01`, `PC-03`). Dependency: `PublisherProofEvidenceFormDescriptor::proof_class` and `PublisherProofIdentifier::proof_class` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofCompositionRefusal::EvidenceProofClassMismatch { slot: PublisherProofInputSlot::Evidence, member, expected_proof_class, actual_proof_class })`.
//! - `BRANCH-REFUSE-EVIDENCE-PURPOSE-MISMATCH`: Condition: proof-class alignment holds and `payload.evidence_form.purpose() != params.plan_params.proof_purpose()` (equivalently `payload.evidence_form.required_authority_posture() != params.plan_params.authority_posture()`).
//!   Decision: enforces strict separation between explicit publishing (`ExplicitPublishing` / `DeploymentAuthorityPosture::ExplicitPublisher`, `PC-01`) and First Finder escrow claims (`EscrowClaim` / `DeploymentAuthorityPosture::FirstFinderEscrow`, `PC-02`, `PC-03`) so escrow evidence never authorizes explicit publishing and publishing evidence never substitutes for escrow claim verification (`IC-05`). Dependency: `PublisherProofEvidenceFormDescriptor::purpose`, `PublisherProofEvidenceFormDescriptor::required_authority_posture`, `PublisherProofPlanParams::proof_purpose`, and `PublisherProofPlanParams::authority_posture` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofCompositionRefusal::EvidencePurposeMismatch { slot: PublisherProofInputSlot::Evidence, expected_purpose, actual_purpose, expected_authority_posture, actual_authority_posture })`.
//! - `BRANCH-REFUSE-EVIDENCE-PRINCIPAL-FORM-MISMATCH`: Condition: purpose and authority posture match and `payload.evidence_form.principal_form() != params.plan_params.principal_form()`.
//!   Decision: refuses cross-chain principal-width disagreement between `PrincipalIdFormDescriptor::EvmBytes20` (`Base`) and `PrincipalIdFormDescriptor::ProtocolBytes64` (`Chain_PQ`) ahead of receipt decoding (`IC-05`, `PC-01`, `PC-03`). Dependency: `PublisherProofEvidenceFormDescriptor::principal_form` and `PublisherProofPlanParams::principal_form` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofCompositionRefusal::EvidencePrincipalFormMismatch { slot: PublisherProofInputSlot::Evidence, expected_principal_form, actual_principal_form })`.
//! - `BRANCH-REFUSE-UNDECLARED-EVIDENCE-FORM`: Condition: all member, validity-window, proof-class, purpose/posture, and principal-form checks pass and `params.declaration.emitted_verdict_form_for(payload.evidence_form)` returns `None`.
//!   Decision: fails closed when the member declaration's `accepted_evidence_forms` set does not declare support for `payload.evidence_form` rather than synthesizing an undeclared verdict form (`IC-05`). Dependency: `PublisherProofMemberDeclaration::emitted_verdict_form_for` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofCompositionRefusal::UndeclaredEvidenceForm { slot: PublisherProofInputSlot::Evidence, member, evidence_form: payload.evidence_form })`.
//! - `BRANCH-ADMIT-PROVENANCE`: Condition: all checks pass and `params.declaration.emitted_verdict_form_for(payload.evidence_form)` returns `Some(verdict_form @ PublisherProofVerdictFormDescriptor::Provenance { .. })` (admitted under both `PackageProvenanceAvailability::Available` and `PackageProvenanceAvailability::Absent`).
//!   Decision: exhaustive `match` over `PublisherProofVerdictFormDescriptor` computes the accepted `Provenance` output bundle propagating `params.declaration.identifier()` (so further provenance-class members require zero acceptance changes), `NonIrreversible` finality, `SafeIdempotentRetry` crash-repetition policy, and validated plan validity window (`IC-05`, `PC-01`, `PC-02`, `PC-03`). Dependency: `PublisherProofMemberDeclaration::identifier`, `PublisherProofMemberDeclaration::emitted_verdict_form_for`, `PublisherProofMemberDeclaration::finality_mode`, `PublisherProofMemberDeclaration::crash_repetition_policy`, and `PublisherProofPlanParams::max_proof_validity_window_seconds` from [`crate::declaration`].
//!   Outcome: returns `Ok(PublisherProofAcceptedForms { identifier: params.declaration.identifier(), evidence_form, verdict_form, finality_mode, crash_repetition_policy, effective_max_proof_validity_window_seconds })`.
//! - `BRANCH-ADMIT-MAINTAINER-OAUTH`: Condition: all checks pass (requiring `minimum_proof_class == ClaimProofClassIdentifier::MaintainerOauth` and `provenance_availability == PackageProvenanceAvailability::Absent`) and `params.declaration.emitted_verdict_form_for(payload.evidence_form)` returns `Some(verdict_form @ PublisherProofVerdictFormDescriptor::MaintainerOauth { .. })`.
//!   Decision: exhaustive `match` over `PublisherProofVerdictFormDescriptor` computes the accepted `MaintainerOauth` output bundle solely where Sigstore provenance does not apply, propagating `params.declaration.identifier()` (so further maintainer-OAuth-class members require zero acceptance changes), `NonIrreversible` finality, `SafeIdempotentRetry` crash-repetition policy, and validated plan validity window (`IC-05`, `PC-01`, `PC-02`, `PC-03`). Dependency: `PublisherProofMemberDeclaration::identifier`, `PublisherProofMemberDeclaration::emitted_verdict_form_for`, `PublisherProofMemberDeclaration::finality_mode`, `PublisherProofMemberDeclaration::crash_repetition_policy`, and `PublisherProofPlanParams::max_proof_validity_window_seconds` from [`crate::declaration`].
//!   Outcome: returns `Ok(PublisherProofAcceptedForms { identifier: params.declaration.identifier(), evidence_form, verdict_form, finality_mode, crash_repetition_policy, effective_max_proof_validity_window_seconds })`.
//!
//! Branches (`PublisherProofAcceptancePayload` and `PublisherProofAcceptedForms` canonical `Ord` ordering):
//! - `BRANCH-FORM-BUNDLE-ORDER`: Condition: distinct `PublisherProofAcceptancePayload` or `PublisherProofAcceptedForms` instances are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks both per-slot form bundles lexicographically by declared field order over their closed-set descriptors and bounded `u64` validity window. Dependency: `Ord::cmp`.
//!   Outcome: deterministic total order agrees with declared field order and `BTreeSet` iteration order.
//!
//! Branches (`PublisherProofCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `PublisherProofCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats canonical `.name()` and `.variant_name()` spellings alongside `u64` bounds with zero raw OAuth token or secret bytes. Dependency: `PublisherProofIdentifier::name`, `PackageProvenanceAvailability::name`, `PublisherProofInputSlot::name`, `PublisherProofPurpose::name`, and `PublisherProofEvidenceFormDescriptor::variant_name` from [`crate::declaration`], `ClaimProofClassIdentifier::name` from [`protocol_products::intent_and_voucher_forms`], `DeploymentAuthorityPosture::name` from [`protocol_products::compatibility_suite`], `PrincipalIdFormDescriptor::name` from [`protocol_products::deployment_identity`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-SOURCE-NONE`: Condition: `std::error::Error::source` is queried on any `PublisherProofCompositionRefusal` variant.
//!   Decision: reports zero underlying callee error because every composition refusal originates directly in `publisher-proof-port/acceptance`. Dependency: none.
//!   Outcome: returns `None`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_refusal;
#[cfg(test)]
mod test_slot_refusal;

use crate::declaration::{PublisherProofInputSlot, PublisherProofVerdictFormDescriptor};

pub use self::interface::{
    AdmitPublisherProofCompositionFn, PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams,
    PublisherProofAcceptancePayload, PublisherProofAcceptanceReturn, PublisherProofAcceptedForms,
    PublisherProofCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherProofAcceptanceDepsOverrides, PublisherProofAcceptanceParamsOverrides,
    PublisherProofAcceptancePayloadOverrides, PublisherProofAcceptedFormsOverrides,
    build_publisher_proof_acceptance_deps, build_publisher_proof_acceptance_params,
    build_publisher_proof_acceptance_payload, build_publisher_proof_accepted_forms,
    mock_admit_publisher_proof_composition,
};

/// Evaluates `publisher-proof-port` member strength rank, Sigstore provenance precedence, validity-window ceiling, and `Evidence` slot form alignment ahead of DAG execution or receipt decoding (`IC-05`, `PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-ADMIT-PROVENANCE
/// // Contract: admit_publisher_proof_composition admits a Provenance member whose declaration, plan parameters, and SigstoreProvenance evidence form align.
/// // Arrange: validated Provenance member declaration, ExplicitPublishing ProtocolBytes64 plan parameters, and matching SigstoreProvenance evidence form.
/// // Act: invoke admit_publisher_proof_composition.
/// // Assert: returns Ok(PublisherProofAcceptedForms) carrying Provenance identifier, emitted Provenance verdict form, NonIrreversible finality, SafeIdempotentRetry policy, and exact plan validity window.
/// use std::collections::BTreeSet;
///
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use publisher_proof_port::acceptance::{
///     PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams,
///     PublisherProofAcceptancePayload, admit_publisher_proof_composition,
/// };
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofCrashRepetitionPolicy,
///     PublisherProofEvidenceFormDescriptor, PublisherProofFinalityMode, PublisherProofIdentifier,
///     PublisherProofMemberDeclaration, PublisherProofMemberDeclarationConstructorParams,
///     PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
///     PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
/// };
///
/// // Arrange
/// let evidence_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
///     purpose: PublisherProofPurpose::ExplicitPublishing,
///     principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
/// };
/// let declaration = PublisherProofMemberDeclaration::try_new(
///     PublisherProofMemberDeclarationConstructorParams {
///         identifier: PublisherProofIdentifier::Provenance,
///         accepted_evidence_forms: BTreeSet::from([evidence_form]),
///         emitted_verdict_forms: BTreeSet::from([evidence_form.emitted_verdict_form()]),
///         finality_mode: PublisherProofFinalityMode::NonIrreversible,
///         crash_repetition_policy: PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry,
///         performs_irreversible_side_effect: false,
///         can_raise_post_admission_refusal: true,
///         refusal_can_follow_own_effect: false,
///         has_inner_family_selections: false,
///         max_supported_validity_window_seconds: 3_600,
///     },
/// )?;
/// let plan_params = PublisherProofPlanParams::try_new(
///     PublisherProofPlanParamsConstructorParams {
///         proof_purpose: PublisherProofPurpose::ExplicitPublishing,
///         authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         provenance_availability: PackageProvenanceAvailability::Available,
///         minimum_proof_class: ClaimProofClassIdentifier::Provenance,
///         max_proof_validity_window_seconds: 1_800,
///     },
/// )?;
///
/// // Act
/// let accepted = admit_publisher_proof_composition(
///     &PublisherProofAcceptanceDeps {},
///     PublisherProofAcceptanceParams {
///         declaration,
///         plan_params,
///     },
///     PublisherProofAcceptancePayload { evidence_form },
/// )?;
///
/// // Assert
/// assert_eq!(accepted.identifier, PublisherProofIdentifier::Provenance);
/// assert_eq!(
///     accepted.verdict_form,
///     PublisherProofVerdictFormDescriptor::Provenance {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///     }
/// );
/// assert_eq!(
///     accepted.finality_mode,
///     PublisherProofFinalityMode::NonIrreversible
/// );
/// assert_eq!(
///     accepted.crash_repetition_policy,
///     PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry
/// );
/// assert_eq!(accepted.effective_max_proof_validity_window_seconds, 1_800);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-ADMIT-MAINTAINER-OAUTH, BRANCH-REFUSE-WEAKER-FALLBACK-WHEN-PROVENANCE-AVAILABLE
/// // Contract: admit_publisher_proof_composition admits MaintainerOauth when provenance is Absent and refuses it when provenance is Available.
/// // Arrange: MaintainerOauth declaration and EscrowClaim EvmBytes20 evidence paired first with Absent provenance and then with Available provenance.
/// // Act: invoke admit_publisher_proof_composition for both provenance availability postures.
/// // Assert: Absent provenance admits MaintainerOauth verdict form while Available provenance fails closed with WeakerFallbackWhileProvenanceAvailable.
/// use std::collections::BTreeSet;
///
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use publisher_proof_port::acceptance::{
///     PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams,
///     PublisherProofAcceptancePayload, PublisherProofCompositionRefusal,
///     admit_publisher_proof_composition,
/// };
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofCrashRepetitionPolicy,
///     PublisherProofEvidenceFormDescriptor, PublisherProofFinalityMode, PublisherProofIdentifier,
///     PublisherProofMemberDeclaration, PublisherProofMemberDeclarationConstructorParams,
///     PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
///     PublisherProofVerdictFormDescriptor,
/// };
///
/// // Arrange
/// let evidence_form = PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
///     purpose: PublisherProofPurpose::EscrowClaim,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
/// };
/// let declaration = PublisherProofMemberDeclaration::try_new(
///     PublisherProofMemberDeclarationConstructorParams {
///         identifier: PublisherProofIdentifier::MaintainerOauth,
///         accepted_evidence_forms: BTreeSet::from([evidence_form]),
///         emitted_verdict_forms: BTreeSet::from([evidence_form.emitted_verdict_form()]),
///         finality_mode: PublisherProofFinalityMode::NonIrreversible,
///         crash_repetition_policy: PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry,
///         performs_irreversible_side_effect: false,
///         can_raise_post_admission_refusal: true,
///         refusal_can_follow_own_effect: false,
///         has_inner_family_selections: false,
///         max_supported_validity_window_seconds: 3_600,
///     },
/// )?;
/// let absent_plan = PublisherProofPlanParams::try_new(
///     PublisherProofPlanParamsConstructorParams {
///         proof_purpose: PublisherProofPurpose::EscrowClaim,
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         provenance_availability: PackageProvenanceAvailability::Absent,
///         minimum_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
///         max_proof_validity_window_seconds: 1_800,
///     },
/// )?;
/// let available_plan = PublisherProofPlanParams::try_new(
///     PublisherProofPlanParamsConstructorParams {
///         proof_purpose: PublisherProofPurpose::EscrowClaim,
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         provenance_availability: PackageProvenanceAvailability::Available,
///         minimum_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
///         max_proof_validity_window_seconds: 1_800,
///     },
/// )?;
///
/// // Act
/// let admitted = admit_publisher_proof_composition(
///     &PublisherProofAcceptanceDeps {},
///     PublisherProofAcceptanceParams {
///         declaration: declaration.clone(),
///         plan_params: absent_plan,
///     },
///     PublisherProofAcceptancePayload { evidence_form },
/// )?;
/// let refused = admit_publisher_proof_composition(
///     &PublisherProofAcceptanceDeps {},
///     PublisherProofAcceptanceParams {
///         declaration,
///         plan_params: available_plan,
///     },
///     PublisherProofAcceptancePayload { evidence_form },
/// );
///
/// // Assert
/// assert_eq!(
///     admitted.verdict_form,
///     PublisherProofVerdictFormDescriptor::MaintainerOauth {
///         purpose: PublisherProofPurpose::EscrowClaim,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     }
/// );
/// assert_eq!(
///     refused,
///     Err(
///         PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable {
///             member: PublisherProofIdentifier::MaintainerOauth,
///             provenance_availability: PackageProvenanceAvailability::Available,
///         }
///     )
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_publisher_proof_composition(
    deps: &PublisherProofAcceptanceDeps,
    params: PublisherProofAcceptanceParams,
    payload: PublisherProofAcceptancePayload,
) -> PublisherProofAcceptanceReturn {
    let PublisherProofAcceptanceDeps {} = deps;
    let member = params.declaration.identifier();
    let member_proof_class = member.proof_class();
    let minimum_proof_class = params.plan_params.minimum_proof_class();
    if !member.is_at_least_as_strong_as(minimum_proof_class) {
        return Err(
            PublisherProofCompositionRefusal::MemberBelowMinimumStrength {
                member,
                member_proof_class,
                minimum_proof_class,
            },
        );
    }

    let provenance_availability = params.plan_params.provenance_availability();
    if !member.satisfies_availability(provenance_availability) {
        return Err(
            PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable {
                member,
                provenance_availability,
            },
        );
    }

    let requested_seconds = params.plan_params.max_proof_validity_window_seconds();
    let member_max_seconds = params.declaration.max_supported_validity_window_seconds();
    if requested_seconds > member_max_seconds {
        return Err(
            PublisherProofCompositionRefusal::ValidityWindowExceedsMemberLimit {
                member,
                requested_seconds,
                member_max_seconds,
            },
        );
    }

    let actual_proof_class = payload.evidence_form.proof_class();
    if actual_proof_class != member_proof_class {
        return Err(
            PublisherProofCompositionRefusal::EvidenceProofClassMismatch {
                slot: PublisherProofInputSlot::Evidence,
                member,
                expected_proof_class: member_proof_class,
                actual_proof_class,
            },
        );
    }

    let expected_purpose = params.plan_params.proof_purpose();
    let actual_purpose = payload.evidence_form.purpose();
    let expected_authority_posture = params.plan_params.authority_posture();
    let actual_authority_posture = payload.evidence_form.required_authority_posture();
    if actual_purpose != expected_purpose || actual_authority_posture != expected_authority_posture
    {
        return Err(PublisherProofCompositionRefusal::EvidencePurposeMismatch {
            slot: PublisherProofInputSlot::Evidence,
            expected_purpose,
            actual_purpose,
            expected_authority_posture,
            actual_authority_posture,
        });
    }

    let expected_principal_form = params.plan_params.principal_form();
    let actual_principal_form = payload.evidence_form.principal_form();
    if actual_principal_form != expected_principal_form {
        return Err(
            PublisherProofCompositionRefusal::EvidencePrincipalFormMismatch {
                slot: PublisherProofInputSlot::Evidence,
                expected_principal_form,
                actual_principal_form,
            },
        );
    }

    let Some(verdict_form) = params
        .declaration
        .emitted_verdict_form_for(payload.evidence_form)
    else {
        return Err(PublisherProofCompositionRefusal::UndeclaredEvidenceForm {
            slot: PublisherProofInputSlot::Evidence,
            member,
            evidence_form: payload.evidence_form,
        });
    };

    match verdict_form {
        PublisherProofVerdictFormDescriptor::Provenance { .. }
        | PublisherProofVerdictFormDescriptor::MaintainerOauth { .. } => {
            Ok(PublisherProofAcceptedForms {
                identifier: member,
                evidence_form: payload.evidence_form,
                verdict_form,
                finality_mode: params.declaration.finality_mode(),
                crash_repetition_policy: params.declaration.crash_repetition_policy(),
                effective_max_proof_validity_window_seconds: requested_seconds,
            })
        }
    }
}
