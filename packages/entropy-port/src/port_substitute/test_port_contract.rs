//! Unit tests proving [`EntropyPortContractDeps`] collaborator-presence `Debug` formatting and [`super::run_entropy_port_contract`] pre-flight validation.

use std::future::ready;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use crate::call::MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT;
use crate::declaration::{
    ENTROPY_DRAW_ENCODING_TAG, EncodeEntropyDrawParamsOverrides, EntropyDeclaration,
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError,
    EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptorOverrides,
    EntropyDrawViewOverrides, EntropyHandleScopeConstructorParamsOverrides, EntropyOutputOverrides,
    build_entropy_declaration, build_entropy_draw_bounds, build_entropy_draw_form_descriptor,
    build_entropy_draw_product, build_entropy_draw_view, build_entropy_handle_scope,
    build_entropy_output, wrap_malformed_entropy_draw_product,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, EntropySlot, build_entropy_member_source_params,
    build_entropy_refusal_params,
};
use crate::port::{
    EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
    IEntropyPort,
};

use super::interface::{
    EntropyPortContractErrorReturn, EntropyPortDeterminismMode, EntropyPortFaultContractMode,
    EntropySubstituteMemberError,
};
use super::mock::{
    EntropyPortContractDepsOverrides, EntropyPortContractParamsOverrides,
    EntropyPortContractPayloadOverrides, EntropyPortSubstituteConstructorParamsOverrides,
    build_entropy_port_contract_deps, build_entropy_port_contract_params,
    build_entropy_port_contract_payload, build_entropy_port_substitute,
};
use super::run_entropy_port_contract;
use super::test::poll_future_to_completion;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestPortDefect {
    ConstantFillByte(u8),
    AcceptAllBoundaryAndMalformed,
    AcceptBoundaryOnly,
    BoundaryRefusalWithPreEffectDisposition,
    CorruptDrawReceiptOnCallIndex(usize),
    FaultWithRefusalDetailInsteadOfMemberSource,
}

pub(super) struct TestDefectiveEntropyPort {
    pub(super) declaration: EntropyDeclaration,
    pub(super) defect: TestPortDefect,
    pub(super) call_counter: AtomicUsize,
}

impl TestDefectiveEntropyPort {
    pub(super) const fn new(declaration: EntropyDeclaration, defect: TestPortDefect) -> Self {
        Self {
            declaration,
            defect,
            call_counter: AtomicUsize::new(0),
        }
    }

    fn emit_constant_output(width: usize, fill_byte: u8) -> crate::declaration::EntropyOutput {
        let clamped_width = width.clamp(1, 4096);
        let draw_form = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(clamped_width),
        });
        let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: clamped_width,
            }),
            secret_bytes: Some(vec![fill_byte; clamped_width]),
        });
        let product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
            form_descriptor: Some(draw_form),
            view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                random_bytes: Some(secret),
            })),
        });
        build_entropy_output(EntropyOutputOverrides {
            random_bytes: Some(product),
        })
    }

    fn emit_corrupt_draw_output(width: usize) -> crate::declaration::EntropyOutput {
        let draw_form = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(width),
        });
        let truncated = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 3,
            }),
            secret_bytes: Some(vec![ENTROPY_DRAW_ENCODING_TAG, 1, 0]),
        });
        build_entropy_output(EntropyOutputOverrides {
            random_bytes: Some(wrap_malformed_entropy_draw_product(draw_form, truncated)),
        })
    }
}

impl IEntropyPort for TestDefectiveEntropyPort {
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        let current_index = self.call_counter.fetch_add(1, Ordering::SeqCst);
        let EntropyInvocationEnvelope::Fresh(input) = payload.envelope;
        let input_forms = input.input_forms();
        let acceptance = accept_entropy(
            &EntropyAcceptanceDeps,
            EntropyAcceptanceParams {
                declaration: self.declaration,
                plan_params: params.plan_params,
            },
            EntropyAcceptancePayload { input_forms },
        );

        if acceptance.is_err() {
            return match self.defect {
                TestPortDefect::AcceptAllBoundaryAndMalformed
                | TestPortDefect::AcceptBoundaryOnly => Box::pin(ready(Ok(
                    Self::emit_constant_output(input_forms.request.draw_byte_length(), 0xEE),
                ))),
                TestPortDefect::BoundaryRefusalWithPreEffectDisposition => {
                    Box::pin(ready(Err(EntropyError::from_refusal_detail(
                        build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                            disposition: Some(EntropyDisposition::PreEffectFailure),
                            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: EntropySlot::Request,
                            }),
                        }),
                    ))))
                }
                TestPortDefect::ConstantFillByte(_)
                | TestPortDefect::CorruptDrawReceiptOnCallIndex(_)
                | TestPortDefect::FaultWithRefusalDetailInsteadOfMemberSource => {
                    Box::pin(ready(Err(EntropyError::from_refusal_detail(
                        build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                            disposition: Some(EntropyDisposition::ValueRefusal),
                            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: EntropySlot::Request,
                            }),
                        }),
                    ))))
                }
            };
        }

        let decoded = match input.request.decode_receipt(input_forms.request) {
            Ok(view) => view,
            Err(decode_err) => {
                return match self.defect {
                    TestPortDefect::AcceptAllBoundaryAndMalformed => Box::pin(ready(Ok(
                        Self::emit_constant_output(input_forms.request.draw_byte_length(), 0xDD),
                    ))),
                    TestPortDefect::ConstantFillByte(_)
                    | TestPortDefect::AcceptBoundaryOnly
                    | TestPortDefect::BoundaryRefusalWithPreEffectDisposition
                    | TestPortDefect::CorruptDrawReceiptOnCallIndex(_)
                    | TestPortDefect::FaultWithRefusalDetailInsteadOfMemberSource => {
                        Box::pin(ready(Err(EntropyError::from_member_source(
                            build_entropy_member_source_params(
                                EntropySubstituteMemberError::MalformedRequestReceipt(decode_err),
                                EntropyMemberSourceParamsOverrides {
                                    disposition: Some(EntropyDisposition::ValueRefusal),
                                },
                            ),
                        ))))
                    }
                };
            }
        };

        let result = match self.defect {
            TestPortDefect::ConstantFillByte(fill) => {
                Ok(Self::emit_constant_output(decoded.draw_byte_length, fill))
            }
            TestPortDefect::AcceptAllBoundaryAndMalformed
            | TestPortDefect::AcceptBoundaryOnly
            | TestPortDefect::BoundaryRefusalWithPreEffectDisposition => {
                Ok(Self::emit_constant_output(decoded.draw_byte_length, 0xAA))
            }
            TestPortDefect::CorruptDrawReceiptOnCallIndex(target) if current_index == target => {
                Ok(Self::emit_corrupt_draw_output(decoded.draw_byte_length))
            }
            TestPortDefect::CorruptDrawReceiptOnCallIndex(_) => {
                let seq_byte = u8::try_from(current_index & 0xFF).unwrap_or(0x11);
                Ok(Self::emit_constant_output(
                    decoded.draw_byte_length,
                    seq_byte,
                ))
            }
            TestPortDefect::FaultWithRefusalDetailInsteadOfMemberSource => {
                Err(EntropyError::from_refusal_detail(
                    build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                    }),
                ))
            }
        };
        Box::pin(ready(result))
    }
}

/// Covers: CR-05, BRANCH-PORT-CONTRACT-DEPS-DEBUG-PRESENCE-ONLY
/// Contract: EntropyPortContractDeps formats only boolean collaborator-presence flags (has_active_member, has_narrowed_scope_member, has_pre_effect_fault_member, has_deterministic_replay_peer) in Debug without requiring Debug on IEntropyPort or exposing private member state.
/// Arrange: an IEntropyPort implementer without Debug carrying a private marker string, assembled into minimal and fully populated EntropyPortContractDeps instances via build_entropy_port_contract_deps.
/// Act: format both EntropyPortContractDeps instances via std::fmt::Debug.
/// Assert: minimal deps reports (true, false, false, false), populated deps reports (true, true, true, true), and neither output contains the private marker string.
#[test]
fn port_contract_deps_debug_emits_collaborator_presence_flags_without_inspecting_members() {
    struct NoDebugPort {
        marker: &'static str,
    }

    impl IEntropyPort for NoDebugPort {
        fn invoke<'a>(
            &'a self,
            _params: EntropyPortParams,
            _payload: EntropyPortPayload,
        ) -> EntropyCallFuture<'a> {
            let _ = self.marker;
            Box::pin(ready(Ok(build_entropy_output(
                EntropyOutputOverrides::default(),
            ))))
        }
    }

    // Arrange
    let handle: Arc<dyn IEntropyPort> = Arc::new(NoDebugPort {
        marker: "CONFIDENTIAL_PORT_STATE_991",
    });
    let minimal = build_entropy_port_contract_deps(
        Arc::clone(&handle),
        EntropyPortContractDepsOverrides::default(),
    );
    let full = build_entropy_port_contract_deps(
        Arc::clone(&handle),
        EntropyPortContractDepsOverrides {
            narrowed_scope_member: Some(Arc::clone(&handle)),
            pre_effect_fault_member: Some(Arc::clone(&handle)),
            deterministic_replay_peer: Some(handle),
        },
    );

    // Act
    let minimal_text = format!("{minimal:?}");
    let full_text = format!("{full:?}");

    // Assert
    assert_eq!(
        minimal_text,
        "EntropyPortContractDeps { has_active_member: true, has_narrowed_scope_member: false, has_pre_effect_fault_member: false, has_deterministic_replay_peer: false }"
    );
    assert_eq!(
        full_text,
        "EntropyPortContractDeps { has_active_member: true, has_narrowed_scope_member: true, has_pre_effect_fault_member: true, has_deterministic_replay_peer: true }"
    );
    assert!(!full_text.contains("CONFIDENTIAL_PORT_STATE_991"));
} // port_contract_deps_debug_emits_collaborator_presence_flags_without_inspecting_members

/// Covers: CR-05, BRANCH-PORT-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM, BRANCH-PORT-CONTRACT-INVALID-NARROWED-HANDLE-SCOPE, BRANCH-PORT-CONTRACT-UNRESTRICTED-NARROWED-HANDLE-SCOPE, BRANCH-PORT-CONTRACT-MISSING-NARROWED-SCOPE-MEMBER, BRANCH-PORT-CONTRACT-UNEXPECTED-NARROWED-SCOPE-MEMBER, BRANCH-PORT-CONTRACT-MISSING-REPLAY-PEER, BRANCH-PORT-CONTRACT-UNEXPECTED-REPLAY-PEER, BRANCH-PORT-CONTRACT-ALIASED-REPLAY-PEER, BRANCH-PORT-CONTRACT-MISSING-FAULT-MEMBER, BRANCH-PORT-CONTRACT-UNEXPECTED-FAULT-MEMBER
/// Contract: run_entropy_port_contract validates sample bounds, narrowed handle-scope containment and strictness, and exact Some/None alignment and pointer distinctness of every optional collaborator handle prior to invoking any port member.
/// Arrange: an active EntropyPortSubstitute handle, an independent peer handle, a [16, 64] member declaration, a widening [8, 64] handle scope, a vacuous [16, 64] handle scope, a strictly narrower [24, 48] handle scope, and a table of all 10 pre-flight error configurations.
/// Act: poll run_entropy_port_contract on each pre-flight violation configuration and inspect active_sub.snapshot().
/// Assert: every pre-flight configuration returns its exact expected EntropyPortContractErrorReturn variant and active_sub.snapshot().total_call_count remains 0.
#[test]
fn port_contract_preflight_refuses_excessive_samples_invalid_or_vacuous_narrowed_scopes_and_misaligned_or_aliased_collaborators()
 {
    // Arrange
    let decl_16_64 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
        ..Default::default()
    });
    let active_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl_16_64),
            ..Default::default()
        },
    ));
    let active_handle: Arc<dyn IEntropyPort> = active_sub.clone();
    let other_handle: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl_16_64),
            ..Default::default()
        },
    ));

    let wider_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(8),
        max_draw_byte_length: Some(64),
    });
    let wider_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(build_entropy_draw_bounds(
            EntropyDrawBoundsConstructorParamsOverrides::default(),
        )),
        holder_draw_bounds: Some(wider_bounds),
    });
    let vacuous_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(decl_16_64.draw_bounds()),
        holder_draw_bounds: Some(decl_16_64.draw_bounds()),
    });
    let strict_narrow_scope =
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: Some(decl_16_64.draw_bounds()),
            holder_draw_bounds: Some(build_entropy_draw_bounds(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(24),
                    max_draw_byte_length: Some(48),
                },
            )),
        });

    let payload =
        build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());

    let cases = [
        (
            "BRANCH-PORT-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides::default(),
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                interior_sample_count: Some(
                    MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT.saturating_add(1),
                ),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: 65,
                max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-INVALID-NARROWED-HANDLE-SCOPE",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides {
                    narrowed_scope_member: Some(Arc::clone(&other_handle)),
                    ..Default::default()
                },
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                narrowed_handle_scope: Some(wider_scope),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::InvalidNarrowedHandleScope(
                EntropyDeclarationError::HandleScopeExceedsBounds {
                    allowed_bounds: decl_16_64.draw_bounds(),
                    requested_bounds: wider_bounds,
                },
            ),
        ),
        (
            "BRANCH-PORT-CONTRACT-UNRESTRICTED-NARROWED-HANDLE-SCOPE",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides {
                    narrowed_scope_member: Some(Arc::clone(&other_handle)),
                    ..Default::default()
                },
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                narrowed_handle_scope: Some(vacuous_scope),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::NarrowedScopeDoesNotRestrictDeclaration {
                declaration_bounds: decl_16_64.draw_bounds(),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-MISSING-NARROWED-SCOPE-MEMBER",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides::default(),
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                narrowed_handle_scope: Some(strict_narrow_scope),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::MissingNarrowedScopeMember,
        ),
        (
            "BRANCH-PORT-CONTRACT-UNEXPECTED-NARROWED-SCOPE-MEMBER",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides {
                    narrowed_scope_member: Some(Arc::clone(&other_handle)),
                    ..Default::default()
                },
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::UnexpectedNarrowedScopeMember,
        ),
        (
            "BRANCH-PORT-CONTRACT-MISSING-REPLAY-PEER",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides::default(),
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                determinism_mode: Some(EntropyPortDeterminismMode::VerifySeededReplayParity),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::MissingReplayPeerMember,
        ),
        (
            "BRANCH-PORT-CONTRACT-UNEXPECTED-REPLAY-PEER",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides {
                    deterministic_replay_peer: Some(Arc::clone(&other_handle)),
                    ..Default::default()
                },
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                determinism_mode: Some(EntropyPortDeterminismMode::LiveNonRepeatingEntropy),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::UnexpectedReplayPeerForLiveMode,
        ),
        (
            "BRANCH-PORT-CONTRACT-ALIASED-REPLAY-PEER",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides {
                    deterministic_replay_peer: Some(Arc::clone(&active_handle)),
                    ..Default::default()
                },
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                determinism_mode: Some(EntropyPortDeterminismMode::VerifySeededReplayParity),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::AliasedReplayPeerHandle,
        ),
        (
            "BRANCH-PORT-CONTRACT-MISSING-FAULT-MEMBER",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides::default(),
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                fault_mode: Some(EntropyPortFaultContractMode::VerifyPreEffectMemberFault),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::MissingPreEffectFaultMember,
        ),
        (
            "BRANCH-PORT-CONTRACT-UNEXPECTED-FAULT-MEMBER",
            build_entropy_port_contract_deps(
                Arc::clone(&active_handle),
                EntropyPortContractDepsOverrides {
                    pre_effect_fault_member: Some(other_handle),
                    ..Default::default()
                },
            ),
            build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
                declaration: Some(decl_16_64),
                fault_mode: Some(EntropyPortFaultContractMode::OmitLiveFaultInjection),
                ..Default::default()
            }),
            EntropyPortContractErrorReturn::UnexpectedFaultMemberWhenOmitted,
        ),
    ];

    // Act / Assert
    for (branch_label, deps, params, expected_error) in cases {
        // Act
        let outcome = poll_future_to_completion(run_entropy_port_contract(&deps, params, payload));

        // Assert
        assert_eq!(outcome, Err(expected_error), "case: {branch_label}");
    }
    assert_eq!(
        active_sub
            .snapshot()
            .expect("snapshot succeeds")
            .total_call_count,
        0
    );
} // port_contract_preflight_refuses_excessive_samples_invalid_or_vacuous_narrowed_scopes_and_misaligned_or_aliased_collaborators
