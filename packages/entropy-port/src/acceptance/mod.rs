//! Operating-system entropy slot form acceptance computing output form descriptors or composition refusals directly over [`crate::declaration`] and [`boundary_wrappers::secret_wrapper`].
//!
//! This pure pre-construction and pre-decode folder of `entropy-port` depends exclusively on [`crate::declaration`] and [`boundary_wrappers::secret_wrapper`] and owns the single family acceptance contract invoked by DAG fold admission ahead of collaborator construction and by entropy port members on receipt ahead of request product decoding:
//! - Fieldless collaborator slot `EntropyAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) preserving the standalone four-slot signature with zero runtime port collaborators so fold admission executes over declarations, stage plan parameters, and form descriptors alone.
//! - Typed stage parameter slot `EntropyAcceptanceParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) binding `declaration: EntropyDeclaration` and `plan_params: EntropyPlanParams`, paired with input-descriptor payload slot `EntropyAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) carrying `input_forms: EntropyInputForms` (`request: EntropyRequestFormDescriptor`).
//! - Distinct pre-run and receipt-admission refusal enum `EntropyCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, with zero `Arc` or `Rc` sharing, zero text member fields, and zero secret bytes), separate from runtime family errors, configuration refusals, and service-declaration refusals:
//!   - Plan-width refusal variants `ZeroPlanDrawByteLength { identifier: EntropyIdentifier }`, `PlanDrawByteLengthExceedsFamilyCeiling { identifier: EntropyIdentifier, plan_draw_byte_length: usize, ceiling_byte_length: usize }`, and `PlanDrawByteLengthOutsideDeclaredBounds { identifier: EntropyIdentifier, plan_draw_byte_length: usize, declared_bounds: EntropyDrawBounds }`.
//!   - Request-slot and cross-slot relation refusal variants `ZeroRequestDrawByteLength { identifier: EntropyIdentifier }`, `RequestDrawByteLengthExceedsFamilyCeiling { identifier: EntropyIdentifier, request_draw_byte_length: usize, ceiling_byte_length: usize }`, `RequestDrawByteLengthOutsideDeclaredBounds { identifier: EntropyIdentifier, request_form: EntropyRequestFormDescriptor, declared_bounds: EntropyDrawBounds }`, and `RequestWidthMismatchesPlanDrawWidth { identifier: EntropyIdentifier, slot_relation: EntropySlotRelation, plan_draw_byte_length: usize, request_form: EntropyRequestFormDescriptor }`.
//! - Direct two-arm acceptance outcome `EntropyAcceptanceReturn` (`Result<EntropyOutputForms, EntropyCompositionRefusal>`, with zero per-function return wrapper), function-pointer alias `EntropyAcceptanceFn` (`fn(&EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload) -> EntropyAcceptanceReturn`), and primary acceptance entrypoint `accept_entropy(deps: &EntropyAcceptanceDeps, params: EntropyAcceptanceParams, payload: EntropyAcceptancePayload) -> EntropyAcceptanceReturn` returning `EntropyOutputForms` (`random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length }` mapping deterministically to `SecretFormDescriptor::EntropyDraw` under `SecretCustodyClass::MemoryOnly`) or `EntropyCompositionRefusal` directly.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and function mock (`EntropyAcceptanceDepsOverrides`, `build_entropy_acceptance_deps`, `EntropyAcceptanceParamsOverrides`, `build_entropy_acceptance_params`, `EntropyAcceptancePayloadOverrides`, `build_entropy_acceptance_payload`, and `mock_accept_entropy`).
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`accept_entropy`):
//! - `BRANCH-ACCEPT-ZERO-PLAN-DRAW-WIDTH`:
//!   Condition: `params.plan_params.draw_byte_length < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`, below `MIN_SECRET_BYTE_LENGTH`).
//!   Decision: rejects zero-width stage plan parameter below `MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`) and `MIN_SECRET_BYTE_LENGTH` (`1`) prior to slot-relation evaluation or output-form computation.
//!   Dependency: `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::ZeroPlanDrawByteLength { identifier: params.declaration.identifier() })`.
//! - `BRANCH-ACCEPT-PLAN-DRAW-WIDTH-EXCEEDS-CEILING`:
//!   Condition: `params.plan_params.draw_byte_length > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Decision: rejects stage plan parameter exceeding the entropy family draw-width ceiling `MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Dependency: `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::PlanDrawByteLengthExceedsFamilyCeiling { identifier: params.declaration.identifier(), plan_draw_byte_length: params.plan_params.draw_byte_length, ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-PLAN-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS`:
//!   Condition: `params.plan_params.draw_byte_length` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` and `!params.declaration.draw_bounds().admits_draw_byte_length(params.plan_params.draw_byte_length)`.
//!   Decision: refuses stage plan parameter lying outside the member declaration's inclusive `EntropyDrawBounds` interval.
//!   Dependency: `EntropyDeclaration::draw_bounds`, `EntropyDrawBounds::admits_draw_byte_length`, and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds { identifier: params.declaration.identifier(), plan_draw_byte_length: params.plan_params.draw_byte_length, declared_bounds: params.declaration.draw_bounds() })`.
//! - `BRANCH-ACCEPT-ZERO-REQUEST-DRAW-WIDTH`:
//!   Condition: `params.plan_params.draw_byte_length` is admitted by `params.declaration.draw_bounds()`, and `payload.input_forms.request.draw_byte_length() < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`, below `MIN_SECRET_BYTE_LENGTH`).
//!   Decision: rejects zero-width `request` slot form descriptor below `MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`) and `MIN_SECRET_BYTE_LENGTH` (`1`).
//!   Dependency: `EntropyRequestFormDescriptor::draw_byte_length` and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::ZeroRequestDrawByteLength { identifier: params.declaration.identifier() })`.
//! - `BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-EXCEEDS-CEILING`:
//!   Condition: `params.plan_params.draw_byte_length` is admitted by `params.declaration.draw_bounds()`, and `payload.input_forms.request.draw_byte_length() > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Decision: rejects `request` slot form descriptor exceeding the entropy family draw-width ceiling `MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Dependency: `EntropyRequestFormDescriptor::draw_byte_length` and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::RequestDrawByteLengthExceedsFamilyCeiling { identifier: params.declaration.identifier(), request_draw_byte_length: payload.input_forms.request.draw_byte_length(), ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS`:
//!   Condition: `params.plan_params.draw_byte_length` is admitted by `params.declaration.draw_bounds()`, `payload.input_forms.request.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`, and `!params.declaration.draw_bounds().admits_draw_byte_length(payload.input_forms.request.draw_byte_length())`.
//!   Decision: refuses `request` slot form descriptor lying outside the member declaration's inclusive `EntropyDrawBounds` interval.
//!   Dependency: `EntropyRequestFormDescriptor::draw_byte_length`, `EntropyDeclaration::draw_bounds`, `EntropyDrawBounds::admits_draw_byte_length`, and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::RequestDrawByteLengthOutsideDeclaredBounds { identifier: params.declaration.identifier(), request_form: payload.input_forms.request, declared_bounds: params.declaration.draw_bounds() })`.
//! - `BRANCH-ACCEPT-REQUEST-PLAN-WIDTH-MISMATCH`:
//!   Condition: both `params.plan_params.draw_byte_length` and `payload.input_forms.request.draw_byte_length()` are admitted by `params.declaration.draw_bounds()`, and under `EntropySlotRelation::RequestWidthMatchesPlanDrawWidth` (`params.declaration.slot_relation()`), `payload.input_forms.request.draw_byte_length() != params.plan_params.draw_byte_length`.
//!   Decision: exhaustive `match` on `params.declaration.slot_relation()` enforces equality between `payload.input_forms.request.draw_byte_length()` and `params.plan_params.draw_byte_length`, refusing mismatched request-slot and stage-plan widths.
//!   Dependency: `EntropyDeclaration::slot_relation`, `EntropyRequestFormDescriptor::draw_byte_length`, and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth { identifier: params.declaration.identifier(), slot_relation: params.declaration.slot_relation(), plan_draw_byte_length: params.plan_params.draw_byte_length, request_form: payload.input_forms.request })`.
//! - `BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS`:
//!   Condition: both `params.plan_params.draw_byte_length` and `payload.input_forms.request.draw_byte_length()` lie within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` (and `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`), both are admitted by `params.declaration.draw_bounds()`, and `payload.input_forms.request.draw_byte_length() == params.plan_params.draw_byte_length` under `params.declaration.slot_relation()`.
//!   Decision: exhaustive `match` on `params.declaration.output_inheritance()` (`EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams`) computes `EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: params.plan_params.draw_byte_length }` whose `secret_form_descriptor()` carries `SecretMaterialKind::EntropyDraw`, `SecretCustodyClass::MemoryOnly`, and `declared_byte_length` equal to `params.plan_params.draw_byte_length` within `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`, without reading runtime payload bytes.
//!   Dependency: `EntropyDeclaration::slot_relation`, `EntropyDeclaration::output_inheritance`, `EntropyDrawFormDescriptor::secret_form_descriptor`, `SecretFormDescriptor::material_kind`, `SecretFormDescriptor::custody_class`, and `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Ok(EntropyOutputForms { random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: params.plan_params.draw_byte_length } })`.
//!
//! Branches (`EntropyCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE`:
//!   Condition: any `EntropyCompositionRefusal` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret member identifier spelling (`EntropyIdentifier::name`), `REQUEST_SLOT_NAME`, declared `EntropyDrawBounds` endpoints (`min_draw_byte_length`, `max_draw_byte_length`), `EntropyRequestFormDescriptor`, and draw-width bounds without reading or emitting any secret byte.
//!   Dependency: `EntropyIdentifier::name`, `EntropyDrawBounds::min_draw_byte_length`, `EntropyDrawBounds::max_draw_byte_length`, `EntropyRequestFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_refusal_and_mocks;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretMaterialKind,
};

use crate::declaration::{
    EntropyDrawFormDescriptor, EntropyOutputForms, EntropyOutputInheritance, EntropySlotRelation,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH, REQUEST_SLOT_NAME,
};

pub use self::interface::{
    EntropyAcceptanceDeps, EntropyAcceptanceFn, EntropyAcceptanceParams, EntropyAcceptancePayload,
    EntropyAcceptanceReturn, EntropyCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EntropyAcceptanceDepsOverrides, EntropyAcceptanceParamsOverrides,
    EntropyAcceptancePayloadOverrides, build_entropy_acceptance_deps,
    build_entropy_acceptance_params, build_entropy_acceptance_payload, mock_accept_entropy,
};

/// Validates stage plan draw width, `request` slot form bounds, and cross-slot relation against `params.declaration`, computing [`EntropyOutputForms`] or [`EntropyCompositionRefusal`] without accessing wire or secret payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS, BRANCH-ACCEPT-ZERO-PLAN-DRAW-WIDTH, BRANCH-ACCEPT-REQUEST-PLAN-WIDTH-MISMATCH
/// // Contract: accept_entropy computes SecretRandomBytes output forms for matching admitted plan and request widths and refuses zero-width or mismatched stage inputs.
/// // Arrange: Os declaration over [1, 4096], a 32-byte FreshDraw request form, and stage plans of 32 bytes, 0 bytes, and 64 bytes.
/// // Act: evaluate accept_entropy on the matching 32-byte plan, zero-width plan, and mismatched 64-byte plan.
/// // Assert: 32-byte plan returns Ok(SecretRandomBytes(32)); 0-byte plan returns Err(ZeroPlanDrawByteLength); 64-byte plan returns Err(RequestWidthMismatchesPlanDrawWidth).
/// use entropy_port::acceptance::{
///     EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload,
///     EntropyCompositionRefusal, accept_entropy,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationError,
///     EntropyDeclarationOrigin, EntropyDrawFormDescriptor, EntropyEffectProfile,
///     EntropyIdentifier, EntropyInnerSelections, EntropyInputForms, EntropyOutputForms,
///     EntropyOutputInheritance, EntropyPlanParams, EntropyPostAdmissionFailureCapability,
///     EntropyRequestFormDescriptor, EntropySlotRelation,
/// };
///
/// // Arrange
/// let declaration = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
///     identifier: EntropyIdentifier::Os,
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 4096,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///     inner_selections: EntropyInnerSelections::None,
///     effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///     post_admission_failure: EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///     origin: EntropyDeclarationOrigin::Static,
/// })?;
/// let deps = EntropyAcceptanceDeps;
/// let request_form = EntropyRequestFormDescriptor::FreshDraw {
///     draw_byte_length: 32,
/// };
/// let payload = EntropyAcceptancePayload {
///     input_forms: EntropyInputForms {
///         request: request_form,
///     },
/// };
///
/// // Act
/// let accepted = accept_entropy(
///     &deps,
///     EntropyAcceptanceParams {
///         declaration,
///         plan_params: EntropyPlanParams {
///             draw_byte_length: 32,
///         },
///     },
///     payload,
/// );
/// let zero_plan = accept_entropy(
///     &deps,
///     EntropyAcceptanceParams {
///         declaration,
///         plan_params: EntropyPlanParams {
///             draw_byte_length: 0,
///         },
///     },
///     payload,
/// );
/// let mismatched = accept_entropy(
///     &deps,
///     EntropyAcceptanceParams {
///         declaration,
///         plan_params: EntropyPlanParams {
///             draw_byte_length: 64,
///         },
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(
///     accepted,
///     Ok(EntropyOutputForms {
///         random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes {
///             draw_byte_length: 32,
///         },
///     })
/// );
/// assert_eq!(
///     zero_plan,
///     Err(EntropyCompositionRefusal::ZeroPlanDrawByteLength {
///         identifier: EntropyIdentifier::Os,
///     })
/// );
/// assert_eq!(
///     mismatched,
///     Err(EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth {
///         identifier: EntropyIdentifier::Os,
///         slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///         plan_draw_byte_length: 64,
///         request_form,
///     })
/// );
/// Ok::<(), EntropyDeclarationError>(())
/// ```
pub fn accept_entropy(
    _deps: &EntropyAcceptanceDeps,
    params: EntropyAcceptanceParams,
    payload: EntropyAcceptancePayload,
) -> EntropyAcceptanceReturn {
    let identifier = params.declaration.identifier();
    let plan_draw_byte_length = params.plan_params.draw_byte_length;
    if plan_draw_byte_length < MIN_ENTROPY_DRAW_BYTE_LENGTH
        || plan_draw_byte_length < MIN_SECRET_BYTE_LENGTH
    {
        return Err(EntropyCompositionRefusal::ZeroPlanDrawByteLength { identifier });
    }
    if plan_draw_byte_length > MAX_ENTROPY_DRAW_BYTE_LENGTH
        || plan_draw_byte_length > MAX_SECRET_BYTE_LENGTH
    {
        return Err(
            EntropyCompositionRefusal::PlanDrawByteLengthExceedsFamilyCeiling {
                identifier,
                plan_draw_byte_length,
                ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        );
    }
    let declared_bounds = params.declaration.draw_bounds();
    if !declared_bounds.admits_draw_byte_length(plan_draw_byte_length) {
        return Err(
            EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds {
                identifier,
                plan_draw_byte_length,
                declared_bounds,
            },
        );
    }

    let request_form = payload.input_forms.request;
    let request_draw_byte_length = request_form.draw_byte_length();
    if request_draw_byte_length < MIN_ENTROPY_DRAW_BYTE_LENGTH
        || request_draw_byte_length < MIN_SECRET_BYTE_LENGTH
    {
        return Err(EntropyCompositionRefusal::ZeroRequestDrawByteLength { identifier });
    }
    if request_draw_byte_length > MAX_ENTROPY_DRAW_BYTE_LENGTH
        || request_draw_byte_length > MAX_SECRET_BYTE_LENGTH
    {
        return Err(
            EntropyCompositionRefusal::RequestDrawByteLengthExceedsFamilyCeiling {
                identifier,
                request_draw_byte_length,
                ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        );
    }
    if !declared_bounds.admits_draw_byte_length(request_draw_byte_length) {
        return Err(
            EntropyCompositionRefusal::RequestDrawByteLengthOutsideDeclaredBounds {
                identifier,
                request_form,
                declared_bounds,
            },
        );
    }

    let slot_relation = params.declaration.slot_relation();
    match slot_relation {
        EntropySlotRelation::RequestWidthMatchesPlanDrawWidth => {
            if request_draw_byte_length != plan_draw_byte_length {
                return Err(
                    EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth {
                        identifier,
                        slot_relation,
                        plan_draw_byte_length,
                        request_form,
                    },
                );
            }
        }
    }

    let random_bytes = match params.declaration.output_inheritance() {
        EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams => {
            let candidate = EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: plan_draw_byte_length,
            };
            let secret_form = candidate.secret_form_descriptor();
            let secret_byte_length = secret_form.declared_byte_length();
            if secret_form.material_kind() != SecretMaterialKind::EntropyDraw
                || secret_form.custody_class() != SecretCustodyClass::MemoryOnly
                || secret_byte_length < MIN_SECRET_BYTE_LENGTH
            {
                return Err(EntropyCompositionRefusal::ZeroPlanDrawByteLength { identifier });
            }
            if secret_byte_length > MAX_SECRET_BYTE_LENGTH {
                return Err(
                    EntropyCompositionRefusal::PlanDrawByteLengthExceedsFamilyCeiling {
                        identifier,
                        plan_draw_byte_length: secret_byte_length,
                        ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
                    },
                );
            }
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: secret_byte_length,
            }
        }
    };
    Ok(EntropyOutputForms { random_bytes })
}

impl std::fmt::Display for EntropyCompositionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroPlanDrawByteLength { identifier } => write!(
                f,
                "entropy member '{}' stage plan draw byte length must be at least {MIN_ENTROPY_DRAW_BYTE_LENGTH}",
                identifier.name()
            ),
            Self::PlanDrawByteLengthExceedsFamilyCeiling {
                identifier,
                plan_draw_byte_length,
                ceiling_byte_length,
            } => write!(
                f,
                "entropy member '{}' stage plan draw byte length {plan_draw_byte_length} exceeds family ceiling {ceiling_byte_length}",
                identifier.name()
            ),
            Self::PlanDrawByteLengthOutsideDeclaredBounds {
                identifier,
                plan_draw_byte_length,
                declared_bounds,
            } => write!(
                f,
                "entropy member '{}' stage plan draw byte length {plan_draw_byte_length} lies outside declared bounds [{}..={}]",
                identifier.name(),
                declared_bounds.min_draw_byte_length(),
                declared_bounds.max_draw_byte_length()
            ),
            Self::ZeroRequestDrawByteLength { identifier } => write!(
                f,
                "entropy member '{}' slot '{REQUEST_SLOT_NAME}' draw byte length must be at least {MIN_ENTROPY_DRAW_BYTE_LENGTH}",
                identifier.name()
            ),
            Self::RequestDrawByteLengthExceedsFamilyCeiling {
                identifier,
                request_draw_byte_length,
                ceiling_byte_length,
            } => write!(
                f,
                "entropy member '{}' slot '{REQUEST_SLOT_NAME}' draw byte length {request_draw_byte_length} exceeds family ceiling {ceiling_byte_length}",
                identifier.name()
            ),
            Self::RequestDrawByteLengthOutsideDeclaredBounds {
                identifier,
                request_form,
                declared_bounds,
            } => write!(
                f,
                "entropy member '{}' slot '{REQUEST_SLOT_NAME}' form {request_form} lies outside declared bounds [{}..={}]",
                identifier.name(),
                declared_bounds.min_draw_byte_length(),
                declared_bounds.max_draw_byte_length()
            ),
            Self::RequestWidthMismatchesPlanDrawWidth {
                identifier,
                slot_relation,
                plan_draw_byte_length,
                request_form,
            } => {
                let relation_label = match slot_relation {
                    EntropySlotRelation::RequestWidthMatchesPlanDrawWidth => {
                        "request_width_matches_plan_draw_width"
                    }
                };
                write!(
                    f,
                    "entropy member '{}' slot '{REQUEST_SLOT_NAME}' form {request_form} mismatches stage plan draw byte length {plan_draw_byte_length} under {relation_label}",
                    identifier.name()
                )
            }
        }
    }
}

impl std::error::Error for EntropyCompositionRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ZeroPlanDrawByteLength { .. }
            | Self::PlanDrawByteLengthExceedsFamilyCeiling { .. }
            | Self::PlanDrawByteLengthOutsideDeclaredBounds { .. }
            | Self::ZeroRequestDrawByteLength { .. }
            | Self::RequestDrawByteLengthExceedsFamilyCeiling { .. }
            | Self::RequestDrawByteLengthOutsideDeclaredBounds { .. }
            | Self::RequestWidthMismatchesPlanDrawWidth { .. } => None,
        }
    }
}
