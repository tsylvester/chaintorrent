//! Unit tests proving every refusal and output-form computation branch of [`super::accept_entropy`].

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretMaterialKind,
};

use crate::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptor, EntropyDrawFormDescriptorOverrides, EntropyIdentifier,
    EntropyInputFormsOverrides, EntropyOutputFormsOverrides, EntropyPlanParamsOverrides,
    EntropyRequestFormDescriptor, EntropyRequestFormDescriptorOverrides, EntropySlotRelation,
    build_entropy_declaration, build_entropy_draw_bounds, build_entropy_draw_form_descriptor,
    build_entropy_input_forms, build_entropy_output_forms, build_entropy_plan_params,
    build_entropy_request_form_descriptor,
};

use super::accept_entropy;
use super::interface::{EntropyAcceptanceFn, EntropyCompositionRefusal};
use super::mock::{
    EntropyAcceptanceDepsOverrides, EntropyAcceptanceParamsOverrides,
    EntropyAcceptancePayloadOverrides, build_entropy_acceptance_deps,
    build_entropy_acceptance_params, build_entropy_acceptance_payload,
};

/// Covers: CR-05, BRANCH-ACCEPT-ZERO-PLAN-DRAW-WIDTH, BRANCH-ACCEPT-PLAN-DRAW-WIDTH-EXCEEDS-CEILING, BRANCH-ACCEPT-PLAN-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS, BRANCH-ACCEPT-ZERO-REQUEST-DRAW-WIDTH, BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-EXCEEDS-CEILING, BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS, BRANCH-ACCEPT-REQUEST-PLAN-WIDTH-MISMATCH
/// Contract: accept_entropy refuses zero or above-ceiling plan widths ahead of request checks, plan widths outside narrowed member bounds, zero or above-ceiling request widths, request widths outside narrowed member bounds, and mismatched admitted request and plan widths with their exact typed EntropyCompositionRefusal variants.
/// Arrange: table of ten invalid acceptance cases constructed directly via builders with scoped overrides covering zero, above-4096 ceiling, outside-[16, 64] member bounds, precedence over invalid request forms, and mismatched admitted widths (24 vs 48).
/// Act: invoke accept_entropy on each row's built deps, params, and payload.
/// Assert: each row returns Err matching its exact independent EntropyCompositionRefusal variant.
#[test]
fn accept_entropy_refuses_invalid_plan_and_request_forms() {
    // Arrange
    let cases = [
        (
            "BRANCH-ACCEPT-ZERO-PLAN-DRAW-WIDTH:zero-plan-width",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(0),
                })),
                ..Default::default()
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides::default()),
            EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                identifier: EntropyIdentifier::Os,
            },
        ),
        (
            "BRANCH-ACCEPT-ZERO-PLAN-DRAW-WIDTH:precedes-oversized-request-check",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(0),
                })),
                ..Default::default()
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(4097),
                        },
                    )),
                })),
            }),
            EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                identifier: EntropyIdentifier::Os,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-DRAW-WIDTH-EXCEEDS-CEILING:above-family-ceiling-4096",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(4097),
                })),
                ..Default::default()
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides::default()),
            EntropyCompositionRefusal::PlanDrawByteLengthExceedsFamilyCeiling {
                identifier: EntropyIdentifier::Os,
                plan_draw_byte_length: 4097,
                ceiling_byte_length: 4096,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS:below-member-lower-bound",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(15),
                })),
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides::default()),
            EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds {
                identifier: EntropyIdentifier::Os,
                plan_draw_byte_length: 15,
                declared_bounds: build_entropy_draw_bounds(
                    EntropyDrawBoundsConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                    },
                ),
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS:above-member-upper-bound",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(65),
                })),
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides::default()),
            EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds {
                identifier: EntropyIdentifier::Os,
                plan_draw_byte_length: 65,
                declared_bounds: build_entropy_draw_bounds(
                    EntropyDrawBoundsConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                    },
                ),
            },
        ),
        (
            "BRANCH-ACCEPT-ZERO-REQUEST-DRAW-WIDTH:zero-request-width",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides::default()),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(0),
                        },
                    )),
                })),
            }),
            EntropyCompositionRefusal::ZeroRequestDrawByteLength {
                identifier: EntropyIdentifier::Os,
            },
        ),
        (
            "BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-EXCEEDS-CEILING:above-family-ceiling-4096",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides::default()),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(4097),
                        },
                    )),
                })),
            }),
            EntropyCompositionRefusal::RequestDrawByteLengthExceedsFamilyCeiling {
                identifier: EntropyIdentifier::Os,
                request_draw_byte_length: 4097,
                ceiling_byte_length: 4096,
            },
        ),
        (
            "BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS:below-member-lower-bound",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(15),
                        },
                    )),
                })),
            }),
            EntropyCompositionRefusal::RequestDrawByteLengthOutsideDeclaredBounds {
                identifier: EntropyIdentifier::Os,
                request_form: EntropyRequestFormDescriptor::FreshDraw {
                    draw_byte_length: 15,
                },
                declared_bounds: build_entropy_draw_bounds(
                    EntropyDrawBoundsConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                    },
                ),
            },
        ),
        (
            "BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS:above-member-upper-bound",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(65),
                        },
                    )),
                })),
            }),
            EntropyCompositionRefusal::RequestDrawByteLengthOutsideDeclaredBounds {
                identifier: EntropyIdentifier::Os,
                request_form: EntropyRequestFormDescriptor::FreshDraw {
                    draw_byte_length: 65,
                },
                declared_bounds: build_entropy_draw_bounds(
                    EntropyDrawBoundsConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                    },
                ),
            },
        ),
        (
            "BRANCH-ACCEPT-REQUEST-PLAN-WIDTH-MISMATCH:admitted-widths-differ",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(48),
                })),
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(24),
                        },
                    )),
                })),
            }),
            EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth {
                identifier: EntropyIdentifier::Os,
                slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
                plan_draw_byte_length: 48,
                request_form: EntropyRequestFormDescriptor::FreshDraw {
                    draw_byte_length: 24,
                },
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        let deps = build_entropy_acceptance_deps(EntropyAcceptanceDepsOverrides::default());

        // Act
        let result = accept_entropy(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // accept_entropy_refuses_invalid_plan_and_request_forms

/// Covers: CR-05, BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS
/// Contract: accept_entropy computes EntropyOutputForms carrying SecretRandomBytes of the reconciled stage plan and request draw width, mapping deterministically to MemoryOnly SecretFormDescriptor::EntropyDraw within secret wrapper bounds.
/// Arrange: table of five non-default admitted boundary cases (1B family minimum, 16B narrowed lower bound, 48B narrowed interior, 64B narrowed upper bound, and 4096B family ceiling) plus an EntropyAcceptanceFn function-pointer binding.
/// Act: invoke accept_entropy directly and via EntropyAcceptanceFn on each row's built deps, params, and payload.
/// Assert: each row returns Ok(EntropyOutputForms) matching its independent non-32 width, both call paths agree, and secret_form_descriptor exposes SecretMaterialKind::EntropyDraw, SecretCustodyClass::MemoryOnly, and declared_byte_length within [MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH].
#[test]
fn accept_entropy_computes_secret_random_bytes_output_forms_across_admitted_boundaries() {
    // Arrange
    let accept_fn: EntropyAcceptanceFn = accept_entropy;
    let cases = [
        (
            "BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS:family-minimum-1B",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(1),
                })),
                ..Default::default()
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(1),
                        },
                    )),
                })),
            }),
            1_usize,
        ),
        (
            "BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS:narrowed-lower-bound-16B",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(16),
                })),
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(16),
                        },
                    )),
                })),
            }),
            16_usize,
        ),
        (
            "BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS:narrowed-interior-48B",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(48),
                })),
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(48),
                        },
                    )),
                })),
            }),
            48_usize,
        ),
        (
            "BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS:narrowed-upper-bound-64B",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(16),
                        max_draw_byte_length: Some(64),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(64),
                })),
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(64),
                        },
                    )),
                })),
            }),
            64_usize,
        ),
        (
            "BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS:family-ceiling-4096B",
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(4096),
                })),
                ..Default::default()
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(build_entropy_input_forms(EntropyInputFormsOverrides {
                    request: Some(build_entropy_request_form_descriptor(
                        EntropyRequestFormDescriptorOverrides {
                            draw_byte_length: Some(4096),
                        },
                    )),
                })),
            }),
            4096_usize,
        ),
    ];

    for (case_name, params, payload, expected_width) in cases {
        let deps = build_entropy_acceptance_deps(EntropyAcceptanceDepsOverrides::default());

        // Act
        let direct_outcome = accept_entropy(&deps, params, payload);
        let pointer_outcome = accept_fn(&deps, params, payload);

        // Assert
        let expected_output = build_entropy_output_forms(EntropyOutputFormsOverrides {
            random_bytes: Some(build_entropy_draw_form_descriptor(
                EntropyDrawFormDescriptorOverrides {
                    draw_byte_length: Some(expected_width),
                },
            )),
        });
        assert_eq!(direct_outcome, Ok(expected_output), "{case_name}");
        assert_eq!(pointer_outcome, direct_outcome, "{case_name}");
        let output_forms = direct_outcome.expect("admitted stage forms succeed");
        assert_eq!(
            output_forms.random_bytes,
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: expected_width,
            },
            "{case_name}"
        );
        assert_ne!(
            output_forms.random_bytes.draw_byte_length(),
            32,
            "{case_name}"
        );
        let secret_form = output_forms.random_bytes.secret_form_descriptor();
        assert_eq!(
            secret_form.material_kind(),
            SecretMaterialKind::EntropyDraw,
            "{case_name}"
        );
        assert_eq!(
            secret_form.custody_class(),
            SecretCustodyClass::MemoryOnly,
            "{case_name}"
        );
        assert_eq!(
            secret_form.declared_byte_length(),
            expected_width,
            "{case_name}"
        );
        assert!(
            (MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH)
                .contains(&secret_form.declared_byte_length()),
            "{case_name}"
        );
    }
} // accept_entropy_computes_secret_random_bytes_output_forms_across_admitted_boundaries
