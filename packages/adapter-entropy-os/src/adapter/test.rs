//! Unit tests proving [`OsEntropyAdapter`] construction, inspection accessors, draw-width admission, monotonic handle-scope narrowing, secret-free `Debug` diagnostics, `test-support` builders, and internal form-resolution, CSPRNG-fill, and secret-output encoding branches.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptor, EntropyIdentifier, EntropyRequestFormDescriptor,
    build_entropy_draw_bounds,
};
use entropy_port::error::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use entropy_port::port::EntropyCallFuture;

use crate::declaration::{
    OsEntropyDeclarationConstructorParamsOverrides, OsEntropyDeclarationError,
    OsEntropyDeclarationScope, OsEntropyResolvedFormsOverrides, build_os_entropy_declaration,
    build_os_entropy_resolved_forms,
};
use crate::error::{OsCsprngFailureOverrides, OsEntropyError, build_os_csprng_failure};
use crate::settings::{OsEntropySettingsConstructorParamsOverrides, build_os_entropy_settings};

use super::interface::{
    OsCsprngSource, OsEntropyAdapter, OsEntropyAdapterConstructorParams, OsEntropyAdapterReturn,
};
use super::mock::{
    OsEntropyAdapterConstructorParamsOverrides, build_os_entropy_adapter,
    build_os_entropy_adapter_constructor_params,
};
use super::{encode_drawn_entropy_output, fill_os_csprng_bytes, resolve_adapter_draw_forms};

const fn assert_send_sync<T: Send + Sync + ?Sized>() {}
const fn assert_send<T: Send>() {}

pub(super) fn poll_future_to_completion<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..32 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
    panic!("sendable test future did not resolve within 32 polls")
}

/// Covers: CR-05@v2, BRANCH-ADAPTER-TRY-NEW-SCOPE-EXCEEDS-DECLARATION
/// Contract: when params.settings requests draw-width authority wider than params.declaration's active EntropyHandleScope, OsEntropyAdapter::try_new refuses construction with Err(OsEntropyError::DeclarationScope) carrying HandleScopeExceedsBounds intact.
/// Arrange: default 32..=64 OsEntropyDeclaration paired in table rows with lower-widened 16..=64 settings, upper-widened 32..=128 settings, and disjoint 128..=256 settings.
/// Act: invoke OsEntropyAdapter::try_new on each widening OsEntropyAdapterConstructorParams case.
/// Assert: every case returns Err(OsEntropyError::DeclarationScope(OsEntropyDeclarationError::PortDeclaration(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds, requested_bounds }))) with ValueRefusal disposition.
#[test]
fn try_new_refuses_settings_wider_than_declaration_handle_scope() {
    // Arrange
    let narrow_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let cases = [
        (
            "BRANCH-ADAPTER-TRY-NEW-SCOPE-EXCEEDS-DECLARATION:lower-widening",
            build_os_entropy_adapter_constructor_params(
                OsEntropyAdapterConstructorParamsOverrides {
                    settings: Some(build_os_entropy_settings(
                        OsEntropySettingsConstructorParamsOverrides {
                            min_draw_byte_length: Some(16),
                            max_draw_byte_length: Some(64),
                        },
                    )),
                    declaration: Some(narrow_declaration),
                },
            ),
        ),
        (
            "BRANCH-ADAPTER-TRY-NEW-SCOPE-EXCEEDS-DECLARATION:upper-widening",
            build_os_entropy_adapter_constructor_params(
                OsEntropyAdapterConstructorParamsOverrides {
                    settings: Some(build_os_entropy_settings(
                        OsEntropySettingsConstructorParamsOverrides {
                            min_draw_byte_length: Some(32),
                            max_draw_byte_length: Some(128),
                        },
                    )),
                    declaration: Some(narrow_declaration),
                },
            ),
        ),
        (
            "BRANCH-ADAPTER-TRY-NEW-SCOPE-EXCEEDS-DECLARATION:disjoint-widening",
            build_os_entropy_adapter_constructor_params(
                OsEntropyAdapterConstructorParamsOverrides {
                    settings: Some(build_os_entropy_settings(
                        OsEntropySettingsConstructorParamsOverrides {
                            min_draw_byte_length: Some(128),
                            max_draw_byte_length: Some(256),
                        },
                    )),
                    declaration: Some(narrow_declaration),
                },
            ),
        ),
    ];

    for (case_name, params) in cases {
        // Act
        let outcome: OsEntropyAdapterReturn = OsEntropyAdapter::try_new(params);

        // Assert
        let expected_error =
            OsEntropyError::DeclarationScope(OsEntropyDeclarationError::PortDeclaration(
                EntropyDeclarationError::HandleScopeExceedsBounds {
                    allowed_bounds: narrow_declaration.allowed_draw_bounds(),
                    requested_bounds: params.settings.allowed_draw_bounds(),
                },
            ));
        let actual_error = outcome.expect_err(case_name);
        assert_eq!(actual_error, expected_error, "{case_name}");
        assert_eq!(
            actual_error.disposition(),
            EntropyDisposition::ValueRefusal,
            "{case_name}"
        );
    }
} // try_new_refuses_settings_wider_than_declaration_handle_scope

/// Covers: CR-05@v2, BRANCH-ADAPTER-TRY-NEW-VALID, BRANCH-ADAPTER-INSPECT-IDENTIFIER, BRANCH-ADAPTER-INSPECT-DECLARATIONS, BRANCH-ADAPTER-INSPECT-BOUNDS-AND-SCOPE
/// Contract: when params.declaration encloses params.settings, OsEntropyAdapter::try_new binds the narrowed effective declaration and OperatingSystemKernel draw source and exposes EntropyIdentifier::Os, full 1..=4096 member metadata, and settings-scoped declaration, bounds, and handle_scope.
/// Arrange: FullMemberDomain (1..=4096) OsEntropyDeclaration paired with default 32..=64 OsEntropySettings, default built OsEntropyAdapter, and settings-overridden 24..=96 built OsEntropyAdapterConstructorParams.
/// Act: construct OsEntropyAdapter via OsEntropyAdapter::try_new over FullMemberDomain + 32..=64 settings, build default and 24..=96 instances via test-support builders, and read every inspection accessor.
/// Assert: Send/Sync bounds hold, identifier() equals EntropyIdentifier::Os, member_declaration() and member_draw_bounds() preserve 1..=4096, declaration(), scoped_declaration(), handle_scope(), and allowed_draw_bounds() match 32..=64, settings-overridden built adapter matches 24..=96 allowed_draw_bounds(), draw_source matches OperatingSystemKernel, and OsEntropyAdapterConstructorParams deduplicates in BTreeSet.
#[test]
fn try_new_narrows_declaration_to_settings_and_exposes_inspection_accessors() {
    // Arrange
    assert_send_sync::<OsEntropyAdapterConstructorParams>();
    assert_send_sync::<OsEntropyAdapter>();
    assert_send::<EntropyCallFuture<'_>>();

    let full_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::FullMemberDomain),
        });
    let default_params = build_os_entropy_adapter_constructor_params(
        OsEntropyAdapterConstructorParamsOverrides::default(),
    );
    let enclosing_params =
        build_os_entropy_adapter_constructor_params(OsEntropyAdapterConstructorParamsOverrides {
            declaration: Some(full_declaration),
            ..Default::default()
        });
    let custom_settings = build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
        min_draw_byte_length: Some(24),
        max_draw_byte_length: Some(96),
    });
    let custom_params =
        build_os_entropy_adapter_constructor_params(OsEntropyAdapterConstructorParamsOverrides {
            settings: Some(custom_settings),
            declaration: None,
        });

    // Act
    let narrowed_from_full =
        OsEntropyAdapter::try_new(enclosing_params).expect("1..=4096 encloses 32..=64 settings");
    let built_default =
        build_os_entropy_adapter(OsEntropyAdapterConstructorParamsOverrides::default());
    let built_custom = build_os_entropy_adapter(OsEntropyAdapterConstructorParamsOverrides {
        settings: Some(custom_settings),
        declaration: None,
    });
    let mut param_set = BTreeSet::new();
    param_set.insert(default_params);
    param_set.insert(default_params);
    param_set.insert(custom_params);

    // Assert
    assert_eq!(param_set.len(), 2);
    assert_eq!(narrowed_from_full.identifier(), EntropyIdentifier::Os);
    assert_eq!(
        narrowed_from_full.declaration(),
        built_default.declaration()
    );
    assert_eq!(
        narrowed_from_full.member_declaration(),
        full_declaration.member_declaration()
    );
    assert_eq!(
        narrowed_from_full.scoped_declaration().draw_bounds(),
        default_params.settings.allowed_draw_bounds()
    );
    assert_eq!(
        narrowed_from_full.member_draw_bounds(),
        full_declaration.member_draw_bounds()
    );
    assert_eq!(
        narrowed_from_full.handle_scope(),
        default_params.settings.handle_scope()
    );
    assert_eq!(
        narrowed_from_full.allowed_draw_bounds(),
        default_params.settings.allowed_draw_bounds()
    );
    assert_eq!(
        built_custom.allowed_draw_bounds(),
        custom_settings.allowed_draw_bounds()
    );
    assert!(matches!(
        narrowed_from_full.draw_source,
        OsCsprngSource::OperatingSystemKernel
    ));
} // try_new_narrows_declaration_to_settings_and_exposes_inspection_accessors

/// Covers: CR-05@v2, BRANCH-ADAPTER-ADMITS-DRAW-WIDTH, BRANCH-ADAPTER-REJECTS-DRAW-WIDTH
/// Contract: OsEntropyAdapter::admits_draw_byte_length returns true across its active holder-scoped draw bounds and false below, above, or at zero/ceiling widths outside that holder scope.
/// Arrange: default 32..=64 OsEntropyAdapter and boundary table covering 32, 48, 64 (admitted) and 0, 1, 31, 65, 4096, 4097 (rejected).
/// Act: evaluate OsEntropyAdapter::admits_draw_byte_length on each candidate draw_byte_length.
/// Assert: 32, 48, and 64 return true while 0, 1, 31, 65, 4096, and 4097 return false.
#[test]
fn admits_draw_byte_length_enforces_holder_handle_scope_endpoints() {
    // Arrange
    let adapter = build_os_entropy_adapter(OsEntropyAdapterConstructorParamsOverrides::default());
    let cases = [
        ("BRANCH-ADAPTER-ADMITS-DRAW-WIDTH:lower-bound-32", 32, true),
        ("BRANCH-ADAPTER-ADMITS-DRAW-WIDTH:interior-48", 48, true),
        ("BRANCH-ADAPTER-ADMITS-DRAW-WIDTH:upper-bound-64", 64, true),
        ("BRANCH-ADAPTER-REJECTS-DRAW-WIDTH:zero", 0, false),
        ("BRANCH-ADAPTER-REJECTS-DRAW-WIDTH:family-min-1", 1, false),
        ("BRANCH-ADAPTER-REJECTS-DRAW-WIDTH:just-below-31", 31, false),
        ("BRANCH-ADAPTER-REJECTS-DRAW-WIDTH:just-above-65", 65, false),
        (
            "BRANCH-ADAPTER-REJECTS-DRAW-WIDTH:family-max-4096",
            4096,
            false,
        ),
        (
            "BRANCH-ADAPTER-REJECTS-DRAW-WIDTH:above-ceiling-4097",
            4097,
            false,
        ),
    ];

    for (case_name, candidate_width, expected) in cases {
        // Act
        let actual = adapter.admits_draw_byte_length(candidate_width);

        // Assert
        assert_eq!(actual, expected, "{case_name}");
    }
} // admits_draw_byte_length_enforces_holder_handle_scope_endpoints

/// Covers: CR-05@v2, BRANCH-ADAPTER-NARROW-WIDENING-REFUSED, BRANCH-ADAPTER-NARROW-VALID
/// Contract: OsEntropyAdapter::try_narrow_handle_scope narrows holder draw-width authority monotonically while preserving member_draw_bounds and the active OsCsprngSource, and refuses any widening interval with OsEntropyError::DeclarationScope.
/// Arrange: 32..=64 SeededStream adapter advanced once at 32 bytes, valid narrower sub-interval 40..=48, and widening interval 16..=48.
/// Act: narrow the seeded adapter to 40..=48, draw 40 bytes from both original and narrowed handles to verify preserved stream state, and attempt widening the narrowed handle to 16..=48.
/// Assert: narrowed handle preserves 1..=4096 member_draw_bounds with 40..=48 allowed_draw_bounds, scoped_declaration, and handle_scope and matching deterministic KMAC256 draw output at sequence 1, while widening returns Err(OsEntropyError::DeclarationScope(PortDeclaration(HandleScopeExceedsBounds))).
#[test]
fn try_narrow_handle_scope_refuses_widening_and_narrows_monotonically_preserving_draw_source() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let seeded_adapter = OsEntropyAdapter::new_seeded_for_test(declaration, 0xCAFE_1234_5678_9ABC);
    let _initial_draw = fill_os_csprng_bytes(&seeded_adapter.draw_source, 32)
        .expect("initial seeded draw succeeds at sequence 0");
    let narrower_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(40),
        max_draw_byte_length: Some(48),
    });
    let widening_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(48),
    });

    // Act
    let narrowed = seeded_adapter
        .try_narrow_handle_scope(narrower_bounds)
        .expect("40..=48 lies inside 32..=64");
    let parent_next_bytes = fill_os_csprng_bytes(&seeded_adapter.draw_source, 40)
        .expect("parent seeded draw at sequence 1");
    let narrowed_next_bytes = fill_os_csprng_bytes(&narrowed.draw_source, 40)
        .expect("narrowed seeded draw preserves sequence 1");
    let widening_outcome = narrowed.try_narrow_handle_scope(widening_bounds);

    // Assert
    assert_eq!(
        narrowed.member_draw_bounds(),
        declaration.member_draw_bounds()
    );
    assert_eq!(narrowed.allowed_draw_bounds(), narrower_bounds);
    assert_eq!(narrowed.scoped_declaration().draw_bounds(), narrower_bounds);
    assert_eq!(
        narrowed.handle_scope().allowed_draw_bounds(),
        narrower_bounds
    );
    assert_eq!(narrowed_next_bytes, parent_next_bytes);
    assert_eq!(
        widening_outcome.expect_err("16..=48 widens beyond 40..=48"),
        OsEntropyError::DeclarationScope(OsEntropyDeclarationError::PortDeclaration(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: narrower_bounds,
                requested_bounds: widening_bounds,
            }
        ))
    );
} // try_narrow_handle_scope_refuses_widening_and_narrows_monotonically_preserving_draw_source

/// Covers: CR-05@v2, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// Contract: std::fmt::Debug on OsEntropyAdapter formats struct "OsEntropyAdapter" with non-secret identifier, member_draw_bounds, allowed_draw_bounds, and handle_scope fields while omitting internal OsCsprngSource state and secret material.
/// Arrange: a 32..=64 SeededStream OsEntropyAdapter seeded with a recognizable 64-bit seed literal.
/// Act: format the adapter with std::fmt::Debug.
/// Assert: formatted output names OsEntropyAdapter, identifier, member_draw_bounds, allowed_draw_bounds, and handle_scope, and omits SeededStream, draw_source, and the seed value.
#[test]
fn debug_formats_non_secret_adapter_bounds_and_omits_draw_source() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let adapter = OsEntropyAdapter::new_seeded_for_test(declaration, 9_876_543_210_123_456_789);
    let expected = format!(
        "OsEntropyAdapter {{ identifier: {:?}, member_draw_bounds: {:?}, allowed_draw_bounds: {:?}, handle_scope: {:?} }}",
        adapter.identifier(),
        adapter.member_draw_bounds(),
        adapter.allowed_draw_bounds(),
        adapter.handle_scope(),
    );

    // Act
    let rendered = format!("{adapter:?}");

    // Assert
    assert_eq!(rendered, expected);
    assert!(!rendered.contains("draw_source"));
    assert!(!rendered.contains("SeededStream"));
    assert!(!rendered.contains("9876543210123456789"));
} // debug_formats_non_secret_adapter_bounds_and_omits_draw_source

/// Covers: CR-05@v2, BRANCH-RESOLVE-ADAPTER-FORMS-REFUSED, BRANCH-RESOLVE-ADAPTER-FORMS-ADMITTED
/// Contract: resolve_adapter_draw_forms projects pre-validated slot and memory-only secret-wrapper descriptors for admitted holder widths and packages zero, above-ceiling, and out-of-scope refusals into ValueRefusal EntropyError carrying OsEntropyError::DeclarationScope.
/// Arrange: default 32..=64 OsEntropyDeclaration, admitted width 32, and refused widths 0, 4097, and 16.
/// Act: evaluate resolve_adapter_draw_forms on admitted width 32 and on each refused width.
/// Assert: width 32 returns Ok(OsEntropyResolvedForms) matching FreshDraw(32), SecretRandomBytes(32), and MemoryOnly EntropyDraw(32); refused widths return whole outer ValueRefusal EntropyError recovering exact OsEntropyError::DeclarationScope variants.
#[test]
fn resolve_adapter_draw_forms_projects_admitted_forms_and_packages_scope_refusals() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let expected_admitted =
        build_os_entropy_resolved_forms(OsEntropyResolvedFormsOverrides::default());
    let refusal_cases = [
        (
            "BRANCH-RESOLVE-ADAPTER-FORMS-REFUSED:zero-width",
            0_usize,
            OsEntropyDeclarationError::ZeroRequestedDrawWidth,
        ),
        (
            "BRANCH-RESOLVE-ADAPTER-FORMS-REFUSED:exceeds-ceiling",
            4097_usize,
            OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
                draw_byte_length: 4097,
                ceiling_byte_length: 4096,
            },
        ),
        (
            "BRANCH-RESOLVE-ADAPTER-FORMS-REFUSED:outside-handle-scope",
            16_usize,
            OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
                draw_byte_length: 16,
                allowed_bounds: declaration.allowed_draw_bounds(),
            },
        ),
    ];

    // Act
    let admitted =
        resolve_adapter_draw_forms(&declaration, 32).expect("32 lies inside 32..=64 scope");

    // Assert
    assert_eq!(admitted, expected_admitted);
    assert_eq!(
        admitted.request_form,
        EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: 32
        }
    );
    assert_eq!(
        admitted.draw_form,
        EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: 32
        }
    );
    assert_eq!(
        admitted.payload_secret_form.material_kind(),
        SecretMaterialKind::EntropyDraw
    );
    assert_eq!(
        admitted.payload_secret_form.custody_class(),
        SecretCustodyClass::MemoryOnly
    );

    for (case_name, width, expected_inner) in refusal_cases {
        // Act
        let error = resolve_adapter_draw_forms(&declaration, width).expect_err(case_name);

        // Assert
        let expected_member = OsEntropyError::DeclarationScope(expected_inner);
        let expected_outer = EntropyError::from_member_source(build_entropy_member_source_params(
            expected_member,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
            },
        ));
        assert_eq!(error, expected_outer, "{case_name}");
        assert_eq!(
            error.cause_kind(),
            EntropyCauseKind::MemberSource,
            "{case_name}"
        );
        assert_eq!(
            OsEntropyError::recover_from_entropy_error(&error),
            Some(&expected_member),
            "{case_name}"
        );
    }
} // resolve_adapter_draw_forms_projects_admitted_forms_and_packages_scope_refusals

/// Covers: CR-05@v2, BRANCH-CSPRNG-FILL-KERNEL-FAILURE, BRANCH-CSPRNG-FILL-SUCCESS
/// Contract: fill_os_csprng_bytes packages kernel or injected getrandom failures as PreEffectFailure EntropyError carrying OsEntropyError::KernelCsprng with exact requested_byte_length, and fills exact requested_byte_length buffers across SeededStream multi-block KMAC256 and OperatingSystemKernel sources.
/// Arrange: InjectedFailure source with custom error code 17, two independent SeededStream sources seeded with 0x5150_ABCD_0001_0002, and OperatingSystemKernel source.
/// Act: invoke fill_os_csprng_bytes for 48 bytes on InjectedFailure, two consecutive 100-byte draws on the first SeededStream, one 100-byte draw on the replay SeededStream, and one 32-byte draw on OperatingSystemKernel.
/// Assert: InjectedFailure returns PreEffectFailure EntropyError recovering OsEntropyError::KernelCsprng(failure) with requested_byte_length() == 48; SeededStream returns deterministic 100-byte multi-block KMAC256 draws matching across replay peers and differing across consecutive draws; OperatingSystemKernel returns 32 bytes.
#[test]
fn fill_os_csprng_bytes_packages_kernel_failures_and_fills_exact_byte_lengths() {
    // Arrange
    let failing_source = OsCsprngSource::InjectedFailure {
        vendor_error: getrandom::Error::new_custom(17),
    };
    let seeded_primary = OsCsprngSource::SeededStream {
        seed: 0x5150_ABCD_0001_0002,
        next_draw_sequence: Mutex::new(0),
    };
    let seeded_peer = OsCsprngSource::SeededStream {
        seed: 0x5150_ABCD_0001_0002,
        next_draw_sequence: Mutex::new(0),
    };
    let kernel_source = OsCsprngSource::OperatingSystemKernel;
    let expected_failure = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(48),
        custom_error_code: Some(17),
    });
    let expected_member = OsEntropyError::KernelCsprng(expected_failure);
    let expected_outer = EntropyError::from_member_source(build_entropy_member_source_params(
        expected_member,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
        },
    ));

    // Act
    let kernel_error =
        fill_os_csprng_bytes(&failing_source, 48).expect_err("InjectedFailure must fail closed");
    let first_seeded =
        fill_os_csprng_bytes(&seeded_primary, 100).expect("100-byte seeded multi-block draw");
    let second_seeded =
        fill_os_csprng_bytes(&seeded_primary, 100).expect("second 100-byte seeded draw");
    let peer_first_seeded =
        fill_os_csprng_bytes(&seeded_peer, 100).expect("replay peer 100-byte seeded draw");
    let os_bytes = fill_os_csprng_bytes(&kernel_source, 32).expect("OS CSPRNG 32-byte draw");

    // Assert
    assert_eq!(kernel_error, expected_outer);
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&kernel_error),
        Some(&expected_member)
    );
    if let Some(OsEntropyError::KernelCsprng(failure)) =
        OsEntropyError::recover_from_entropy_error(&kernel_error)
    {
        assert_eq!(failure.requested_byte_length(), 48);
    }
    assert_eq!(first_seeded.len(), 100);
    assert_eq!(second_seeded.len(), 100);
    assert_eq!(first_seeded, peer_first_seeded);
    assert_ne!(first_seeded, second_seeded);
    assert_eq!(os_bytes.len(), 32);
} // fill_os_csprng_bytes_packages_kernel_failures_and_fills_exact_byte_lengths

/// Covers: CR-05@v2, BRANCH-ENCODE-ADAPTER-OUTPUT-REFUSED, BRANCH-ENCODE-ADAPTER-OUTPUT-SUCCESS
/// Contract: encode_drawn_entropy_output packages SecretWrapper::try_new and EntropyDrawProduct::encode validation failures into PreEffectFailure EntropyError carrying OsEntropyError::OutputProduct, and wraps admitted raw bytes into memory-only SecretRandomBytes EntropyOutput.
/// Arrange: default 32-byte OsEntropyResolvedForms, mismatched 48-byte draw_form OsEntropyResolvedForms over 32-byte payload_secret_form, a short 16-byte raw payload, and a valid 32-byte raw payload.
/// Act: invoke encode_drawn_entropy_output on the short 16-byte payload, on the mismatched draw_form configuration with 32 bytes, and on the aligned 32-byte configuration.
/// Assert: short payload fails with PreEffectFailure OutputProduct(SecretWrapper(ByteLengthMismatch)); mismatched draw_form fails with PreEffectFailure OutputProduct(DrawViewWidthMismatch); aligned 32-byte payload decodes to the exact 32 bytes under MemoryOnly EntropyDraw custody and refuses expose_for_custody.
#[test]
fn encode_drawn_entropy_output_packages_wrapper_and_frame_refusals_and_encodes_memory_only_draws() {
    // Arrange
    let aligned_forms = build_os_entropy_resolved_forms(OsEntropyResolvedFormsOverrides::default());
    let mismatched_draw_forms = build_os_entropy_resolved_forms(OsEntropyResolvedFormsOverrides {
        draw_form: Some(EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: 48,
        }),
        payload_secret_form: Some(aligned_forms.payload_secret_form),
        ..Default::default()
    });
    let expected_wrapper_member = OsEntropyError::OutputProduct(
        EntropyDeclarationError::SecretWrapper(SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 32,
            actual_byte_length: 16,
        }),
    );
    let expected_encode_member =
        OsEntropyError::OutputProduct(EntropyDeclarationError::DrawViewWidthMismatch {
            descriptor_byte_length: 48,
            actual_byte_length: 32,
        });
    let expected_pre_effect_outer =
        EntropyError::from_member_source(build_entropy_member_source_params(
            expected_wrapper_member,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        ));
    let raw_secret = vec![0x6B_u8; 32];

    // Act
    let wrapper_error = encode_drawn_entropy_output(aligned_forms, vec![0xAA_u8; 16])
        .expect_err("16-byte raw draw mismatches 32-byte SecretFormDescriptor");
    let encode_error = encode_drawn_entropy_output(mismatched_draw_forms, vec![0xBB_u8; 32])
        .expect_err("48-byte draw_form mismatches 32-byte SecretWrapper");
    let encoded_output = encode_drawn_entropy_output(aligned_forms, raw_secret.clone())
        .expect("aligned 32-byte raw draw encodes cleanly");

    // Assert
    assert_eq!(wrapper_error, expected_pre_effect_outer);
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&wrapper_error),
        Some(&expected_wrapper_member)
    );
    assert_eq!(encode_error, expected_pre_effect_outer);
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&encode_error),
        Some(&expected_encode_member)
    );
    assert_eq!(
        encoded_output.output_forms().random_bytes,
        aligned_forms.draw_form
    );
    let decoded = encoded_output
        .random_bytes
        .decode_receipt(aligned_forms.draw_form)
        .expect("encoded EntropyDrawProduct passes decode_receipt");
    assert_eq!(
        decoded.random_bytes.form_descriptor(),
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32
        }
    );
    assert_eq!(
        decoded.random_bytes.expose_secret_bytes(),
        raw_secret.as_slice()
    );
    assert_eq!(
        decoded.random_bytes.expose_for_custody(),
        Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::EntropyDraw,
        })
    );
} // encode_drawn_entropy_output_packages_wrapper_and_frame_refusals_and_encodes_memory_only_draws
