//! Unit tests proving [`super::EntropyCompositionRefusal`] secret-free diagnostic formatting and error traits alongside `test-support` builders and [`super::mock_accept_entropy`].

use std::error::Error;

use crate::declaration::{
    EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptor, EntropyIdentifier,
    EntropyInputFormsOverrides, EntropyOutputForms, EntropyPlanParamsOverrides,
    EntropyRequestFormDescriptor, EntropyRequestFormDescriptorOverrides, EntropySlotRelation,
    build_entropy_draw_bounds, build_entropy_input_forms, build_entropy_plan_params,
    build_entropy_request_form_descriptor,
};

use super::accept_entropy;
use super::interface::{EntropyAcceptanceFn, EntropyCompositionRefusal};
use super::mock::{
    EntropyAcceptanceDepsOverrides, EntropyAcceptanceParamsOverrides,
    EntropyAcceptancePayloadOverrides, build_entropy_acceptance_deps,
    build_entropy_acceptance_params, build_entropy_acceptance_payload, mock_accept_entropy,
};

const fn assert_refusal_value_and_error_bounds<
    T: Clone
        + Copy
        + std::fmt::Debug
        + PartialEq
        + Eq
        + std::hash::Hash
        + Error
        + Send
        + Sync
        + 'static,
>() {
}

/// Covers: CR-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: EntropyCompositionRefusal formats all seven variants via Display with non-secret member identifier spelling, slot name, request form descriptor, and draw-width bounds, exposes None from Error::source, and satisfies Copy + Eq + Hash + Error + Send + Sync + 'static.
/// Arrange: table of all seven EntropyCompositionRefusal variants paired with their exact independent expected Display messages.
/// Act: format each variant through std::fmt::Display and inspect std::error::Error::source.
/// Assert: each variant renders its exact secret-free diagnostic message, Error::source is None, and compile-time trait bounds hold.
#[test]
fn composition_refusal_display_formats_secret_free_diagnostics_and_error_traits() {
    // Arrange
    assert_refusal_value_and_error_bounds::<EntropyCompositionRefusal>();
    let cases = [
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE:zero-plan-width",
            EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                identifier: EntropyIdentifier::Os,
            },
            "entropy member 'os' stage plan draw byte length must be at least 1",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE:plan-exceeds-ceiling",
            EntropyCompositionRefusal::PlanDrawByteLengthExceedsFamilyCeiling {
                identifier: EntropyIdentifier::Os,
                plan_draw_byte_length: 8192,
                ceiling_byte_length: 4096,
            },
            "entropy member 'os' stage plan draw byte length 8192 exceeds family ceiling 4096",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE:plan-outside-declared-bounds",
            EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds {
                identifier: EntropyIdentifier::Os,
                plan_draw_byte_length: 8,
                declared_bounds: build_entropy_draw_bounds(
                    EntropyDrawBoundsConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                    },
                ),
            },
            "entropy member 'os' stage plan draw byte length 8 lies outside declared bounds [16..=64]",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE:zero-request-width",
            EntropyCompositionRefusal::ZeroRequestDrawByteLength {
                identifier: EntropyIdentifier::Os,
            },
            "entropy member 'os' slot 'request' draw byte length must be at least 1",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE:request-exceeds-ceiling",
            EntropyCompositionRefusal::RequestDrawByteLengthExceedsFamilyCeiling {
                identifier: EntropyIdentifier::Os,
                request_draw_byte_length: 5000,
                ceiling_byte_length: 4096,
            },
            "entropy member 'os' slot 'request' draw byte length 5000 exceeds family ceiling 4096",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE:request-outside-declared-bounds",
            EntropyCompositionRefusal::RequestDrawByteLengthOutsideDeclaredBounds {
                identifier: EntropyIdentifier::Os,
                request_form: EntropyRequestFormDescriptor::FreshDraw {
                    draw_byte_length: 128,
                },
                declared_bounds: build_entropy_draw_bounds(
                    EntropyDrawBoundsConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                    },
                ),
            },
            "entropy member 'os' slot 'request' form entropy_request:fresh_draw:128B lies outside declared bounds [16..=64]",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE:request-plan-width-mismatch",
            EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth {
                identifier: EntropyIdentifier::Os,
                slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
                plan_draw_byte_length: 48,
                request_form: EntropyRequestFormDescriptor::FreshDraw {
                    draw_byte_length: 24,
                },
            },
            "entropy member 'os' slot 'request' form entropy_request:fresh_draw:24B mismatches stage plan draw byte length 48 under request_width_matches_plan_draw_width",
        ),
    ];

    for (case_name, refusal, expected_message) in cases {
        // Act
        let rendered = format!("{refusal}");
        let source = refusal.source();

        // Assert
        assert_eq!(rendered, expected_message, "{case_name}");
        assert!(source.is_none(), "{case_name}");
    }
} // composition_refusal_display_formats_secret_free_diagnostics_and_error_traits

/// Covers: CR-05, BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS, BRANCH-ACCEPT-REQUEST-PLAN-WIDTH-MISMATCH
/// Contract: accept_entropy and mock_accept_entropy both satisfy EntropyAcceptanceFn; accept_entropy computes 32-byte SecretRandomBytes output forms on default built acceptance slots and refuses overridden mismatched 64-byte plan and 96-byte request slots with RequestWidthMismatchesPlanDrawWidth, while mock_accept_entropy returns 32-byte SecretRandomBytes output forms regardless of overrides.
/// Arrange: EntropyAcceptanceFn pointers bound to accept_entropy and mock_accept_entropy, default built deps, params, and payload slots, and overridden params (64-byte plan) and payload (96-byte FreshDraw request) slots.
/// Act: invoke accept_entropy via EntropyAcceptanceFn on the default slots and on the overridden slots, and invoke mock_accept_entropy via EntropyAcceptanceFn on the overridden slots.
/// Assert: default_accepted equals Ok(EntropyOutputForms { random_bytes: SecretRandomBytes { draw_byte_length: 32 } }), mismatched_refused equals Err(RequestWidthMismatchesPlanDrawWidth) for Os with RequestWidthMatchesPlanDrawWidth, plan width 64, and FreshDraw(96), and mock_outcome equals Ok(EntropyOutputForms { random_bytes: SecretRandomBytes { draw_byte_length: 32 } }).
#[test]
fn test_support_builders_and_mock_accept_entropy_match_acceptance_signature() {
    // Arrange
    let accept_fn: EntropyAcceptanceFn = accept_entropy;
    let mock_fn: EntropyAcceptanceFn = mock_accept_entropy;
    let deps = build_entropy_acceptance_deps(EntropyAcceptanceDepsOverrides::default());
    let default_params =
        build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides::default());
    let default_payload =
        build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides::default());
    let overridden_params = build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(64),
        })),
        ..Default::default()
    });
    let overridden_payload = build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
        input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
            request: Some(build_entropy_request_form_descriptor(
                EntropyRequestFormDescriptorOverrides {
                    draw_byte_length: Some(96),
                },
            )),
        })),
    });

    // Act
    let default_accepted = accept_fn(&deps, default_params, default_payload);
    let mismatched_refused = accept_fn(&deps, overridden_params, overridden_payload);
    let mock_outcome = mock_fn(&deps, overridden_params, overridden_payload);

    // Assert
    assert_eq!(
        default_accepted,
        Ok(EntropyOutputForms {
            random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: 32,
            },
        })
    );
    assert_eq!(
        mismatched_refused,
        Err(
            EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth {
                identifier: EntropyIdentifier::Os,
                slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
                plan_draw_byte_length: 64,
                request_form: EntropyRequestFormDescriptor::FreshDraw {
                    draw_byte_length: 96,
                },
            }
        )
    );
    assert_eq!(
        mock_outcome,
        Ok(EntropyOutputForms {
            random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: 32,
            },
        })
    );
} // test_support_builders_and_mock_accept_entropy_match_acceptance_signature
