//! Reusable `test-support` `Option`-override builders and standalone function mock for [`super`] (`CR-07`, `IW-05`).

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclaration, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestPlaintextFormDescriptor, build_at_rest_cipher_declaration,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
    ClockTimestampForm,
};
use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptor,
    EntropyHandleScope, EntropyHandleScopeConstructorParamsOverrides, EntropyIdentifier,
    EntropyRequestFormDescriptor, build_entropy_draw_bounds, build_entropy_handle_scope,
};

use crate::settings::{
    Aes256GcmAtRestSettings, Aes256GcmAtRestSettingsOverrides, build_aes_256_gcm_at_rest_settings,
};

use super::interface::{
    AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES, AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    AES_256_GCM_NONCE_ENTROPY_BYTES, AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
    AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM, Aes256GcmAtRestDeclaration,
    Aes256GcmInnerClockSelection, Aes256GcmInnerEntropySelection,
    Aes256GcmPlaintextAdmissionParams, DeclareAes256GcmAtRestCipherDeps,
    DeclareAes256GcmAtRestCipherFn, DeclareAes256GcmAtRestCipherParams,
    DeclareAes256GcmAtRestCipherPayload, DeclareAes256GcmAtRestCipherReturn,
    DeclareAes256GcmAtRestCipherSuccessReturn,
};

/// Optional field overrides for [`build_declare_aes_256_gcm_at_rest_cipher_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256GcmAtRestCipherDepsOverrides {}

/// Builds a valid fieldless [`DeclareAes256GcmAtRestCipherDeps`] instance.
#[must_use]
pub const fn build_declare_aes_256_gcm_at_rest_cipher_deps(
    overrides: DeclareAes256GcmAtRestCipherDepsOverrides,
) -> DeclareAes256GcmAtRestCipherDeps {
    let DeclareAes256GcmAtRestCipherDepsOverrides {} = overrides;
    DeclareAes256GcmAtRestCipherDeps {}
}

/// Optional field overrides for [`build_declare_aes_256_gcm_at_rest_cipher_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256GcmAtRestCipherParamsOverrides {}

/// Builds a valid fieldless [`DeclareAes256GcmAtRestCipherParams`] instance.
#[must_use]
pub const fn build_declare_aes_256_gcm_at_rest_cipher_params(
    overrides: DeclareAes256GcmAtRestCipherParamsOverrides,
) -> DeclareAes256GcmAtRestCipherParams {
    let DeclareAes256GcmAtRestCipherParamsOverrides {} = overrides;
    DeclareAes256GcmAtRestCipherParams {}
}

/// Optional field overrides for [`build_declare_aes_256_gcm_at_rest_cipher_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareAes256GcmAtRestCipherPayloadOverrides {
    /// Optional replacement admitted [`Aes256GcmAtRestSettings`].
    pub settings: Option<Aes256GcmAtRestSettings>,
}

/// Builds a valid [`DeclareAes256GcmAtRestCipherPayload`] defaulting to built holder-scoped settings.
#[must_use]
pub fn build_declare_aes_256_gcm_at_rest_cipher_payload(
    overrides: DeclareAes256GcmAtRestCipherPayloadOverrides,
) -> DeclareAes256GcmAtRestCipherPayload {
    DeclareAes256GcmAtRestCipherPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_aes_256_gcm_plaintext_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmPlaintextAdmissionParamsOverrides {
    /// Optional replacement [`AtRestPlaintextFormDescriptor`].
    pub plaintext_form: Option<AtRestPlaintextFormDescriptor>,
    /// Optional replacement [`AtRestContextFormDescriptor`].
    pub context_form: Option<AtRestContextFormDescriptor>,
}

/// Builds a valid [`Aes256GcmPlaintextAdmissionParams`] defaulting to a `32`-byte `HolderSeed` under `HolderKeyringRootEvm`.
#[must_use]
pub fn build_aes_256_gcm_plaintext_admission_params(
    overrides: Aes256GcmPlaintextAdmissionParamsOverrides,
) -> Aes256GcmPlaintextAdmissionParams {
    Aes256GcmPlaintextAdmissionParams {
        plaintext_form: overrides.plaintext_form.unwrap_or(
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
                },
            },
        ),
        context_form: overrides
            .context_form
            .unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm),
    }
}

/// Optional field overrides for [`build_aes_256_gcm_inner_entropy_selection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmInnerEntropySelectionOverrides {
    /// Optional replacement [`EntropyIdentifier`].
    pub member_identifier: Option<EntropyIdentifier>,
    /// Optional replacement [`EntropyDrawBounds`] (defaults to `[12, 64]`).
    pub required_draw_bounds: Option<EntropyDrawBounds>,
    /// Optional replacement [`EntropyHandleScope`] (defaults to `required_draw_bounds`).
    pub required_handle_scope: Option<EntropyHandleScope>,
    /// Optional replacement required [`EntropyRequestFormDescriptor`] set (defaults to `{12, 32, 64}`).
    pub required_request_forms: Option<BTreeSet<EntropyRequestFormDescriptor>>,
    /// Optional replacement expected [`EntropyDrawFormDescriptor`] set (defaults to `{12, 32, 64}`).
    pub expected_draw_forms: Option<BTreeSet<EntropyDrawFormDescriptor>>,
}

/// Builds a valid [`Aes256GcmInnerEntropySelection`] defaulting to `EntropyIdentifier::Os` over `[12, 64]` bytes with `{12, 32, 64}` forms.
#[must_use]
pub fn build_aes_256_gcm_inner_entropy_selection(
    overrides: Aes256GcmInnerEntropySelectionOverrides,
) -> Aes256GcmInnerEntropySelection {
    let required_draw_bounds = overrides.required_draw_bounds.unwrap_or_else(|| {
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
            min_draw_byte_length: Some(AES_256_GCM_MIN_ENTROPY_DRAW_BYTES),
            max_draw_byte_length: Some(AES_256_GCM_MAX_ENTROPY_DRAW_BYTES),
        })
    });
    let required_handle_scope = overrides.required_handle_scope.unwrap_or_else(|| {
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: Some(required_draw_bounds),
            holder_draw_bounds: Some(required_draw_bounds),
        })
    });
    let default_widths = [
        AES_256_GCM_NONCE_ENTROPY_BYTES,
        AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
        AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
    ];
    let required_request_forms = overrides.required_request_forms.unwrap_or_else(|| {
        default_widths
            .into_iter()
            .map(|draw_byte_length| EntropyRequestFormDescriptor::FreshDraw { draw_byte_length })
            .collect()
    });
    let expected_draw_forms = overrides.expected_draw_forms.unwrap_or_else(|| {
        default_widths
            .into_iter()
            .map(
                |draw_byte_length| EntropyDrawFormDescriptor::SecretRandomBytes {
                    draw_byte_length,
                },
            )
            .collect()
    });
    Aes256GcmInnerEntropySelection {
        member_identifier: overrides.member_identifier.unwrap_or(EntropyIdentifier::Os),
        required_draw_bounds,
        required_handle_scope,
        required_request_forms,
        expected_draw_forms,
    }
}

/// Optional field overrides for [`build_aes_256_gcm_inner_clock_selection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmInnerClockSelectionOverrides {
    /// Optional replacement [`ClockIdentifier`].
    pub member_identifier: Option<ClockIdentifier>,
    /// Optional replacement [`ClockAuthorityScope`] (defaults to `MonotonicReadOnly`).
    pub required_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement required [`ClockRequestForm`] set (defaults to `{ MonotonicSample }`).
    pub required_request_forms: Option<BTreeSet<ClockRequestForm>>,
    /// Optional replacement expected [`ClockTimestampForm`] set (defaults to `{ Monotonic }`).
    pub expected_output_forms: Option<BTreeSet<ClockTimestampForm>>,
    /// Optional replacement [`ClockStagePlanParams`].
    pub stage_plan_params: Option<ClockStagePlanParams>,
}

/// Builds a valid [`Aes256GcmInnerClockSelection`] defaulting to `ClockIdentifier::OsClock`, `MonotonicReadOnly`, and `{ MonotonicSample }`.
#[must_use]
pub fn build_aes_256_gcm_inner_clock_selection(
    overrides: Aes256GcmInnerClockSelectionOverrides,
) -> Aes256GcmInnerClockSelection {
    let required_authority_scope = overrides
        .required_authority_scope
        .unwrap_or(AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE);
    let required_request_forms = overrides
        .required_request_forms
        .unwrap_or_else(|| BTreeSet::from([AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM]));
    let expected_output_forms = overrides.expected_output_forms.unwrap_or_else(|| {
        BTreeSet::from([AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM.expected_output_form()])
    });
    let stage_plan_params = overrides.stage_plan_params.unwrap_or(ClockStagePlanParams {
        required_authority_scope,
        requested_form: AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM,
    });
    Aes256GcmInnerClockSelection {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        required_authority_scope,
        required_request_forms,
        expected_output_forms,
        stage_plan_params,
    }
}

/// Optional field overrides for [`build_aes_256_gcm_at_rest_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmAtRestDeclarationOverrides {
    /// Optional replacement port-level [`AtRestCipherDeclaration`].
    pub member_declaration: Option<AtRestCipherDeclaration>,
    /// Optional replacement admitted [`Aes256GcmAtRestSettings`].
    pub settings: Option<Aes256GcmAtRestSettings>,
    /// Optional replacement [`Aes256GcmInnerEntropySelection`].
    pub inner_entropy_selection: Option<Aes256GcmInnerEntropySelection>,
    /// Optional replacement [`Aes256GcmInnerClockSelection`].
    pub inner_clock_selection: Option<Aes256GcmInnerClockSelection>,
}

/// Builds a valid [`Aes256GcmAtRestDeclaration`] with coherent member declaration, settings, and inner selections.
#[must_use]
pub fn build_aes_256_gcm_at_rest_declaration(
    overrides: Aes256GcmAtRestDeclarationOverrides,
) -> Aes256GcmAtRestDeclaration {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides::default())
    });
    let member_declaration = overrides.member_declaration.unwrap_or_else(|| {
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(settings.admitted_context_forms()),
            accepted_plaintext_target_kinds: Some(super::derive_accepted_plaintext_target_kinds(
                &settings,
            )),
            max_plaintext_bytes: Some(settings.max_plaintext_bytes()),
            ..AtRestCipherDeclarationConstructorParamsOverrides::default()
        })
    });
    let inner_entropy_selection = overrides.inner_entropy_selection.unwrap_or_else(|| {
        if settings.has_holder_managed_slot_purpose() {
            build_aes_256_gcm_inner_entropy_selection(
                Aes256GcmInnerEntropySelectionOverrides::default(),
            )
        } else {
            let pairwise_widths = [
                AES_256_GCM_NONCE_ENTROPY_BYTES,
                AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
            ];
            build_aes_256_gcm_inner_entropy_selection(Aes256GcmInnerEntropySelectionOverrides {
                required_request_forms: Some(
                    pairwise_widths
                        .into_iter()
                        .map(|draw_byte_length| EntropyRequestFormDescriptor::FreshDraw {
                            draw_byte_length,
                        })
                        .collect(),
                ),
                expected_draw_forms: Some(
                    pairwise_widths
                        .into_iter()
                        .map(
                            |draw_byte_length| EntropyDrawFormDescriptor::SecretRandomBytes {
                                draw_byte_length,
                            },
                        )
                        .collect(),
                ),
                ..Aes256GcmInnerEntropySelectionOverrides::default()
            })
        }
    });
    let inner_clock_selection = overrides.inner_clock_selection.unwrap_or_else(|| {
        build_aes_256_gcm_inner_clock_selection(Aes256GcmInnerClockSelectionOverrides::default())
    });
    Aes256GcmAtRestDeclaration {
        member_declaration,
        settings,
        inner_entropy_selection,
        inner_clock_selection,
    }
}

/// Optional field overrides for [`build_declare_aes_256_gcm_at_rest_cipher_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareAes256GcmAtRestCipherSuccessReturnOverrides {
    /// Optional replacement [`Aes256GcmAtRestDeclaration`].
    pub declaration: Option<Aes256GcmAtRestDeclaration>,
}

/// Builds a valid [`DeclareAes256GcmAtRestCipherSuccessReturn`] instance.
#[must_use]
pub fn build_declare_aes_256_gcm_at_rest_cipher_success_return(
    overrides: DeclareAes256GcmAtRestCipherSuccessReturnOverrides,
) -> DeclareAes256GcmAtRestCipherSuccessReturn {
    DeclareAes256GcmAtRestCipherSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_aes_256_gcm_at_rest_declaration(Aes256GcmAtRestDeclarationOverrides::default())
        }),
    }
}

/// Standalone function mock implementing [`DeclareAes256GcmAtRestCipherFn`] with built success defaults.
pub fn mock_declare_aes_256_gcm_at_rest_cipher(
    _deps: &DeclareAes256GcmAtRestCipherDeps,
    _params: DeclareAes256GcmAtRestCipherParams,
    _payload: DeclareAes256GcmAtRestCipherPayload,
) -> DeclareAes256GcmAtRestCipherReturn {
    Ok(build_declare_aes_256_gcm_at_rest_cipher_success_return(
        DeclareAes256GcmAtRestCipherSuccessReturnOverrides::default(),
    ))
}

const _: DeclareAes256GcmAtRestCipherFn = mock_declare_aes_256_gcm_at_rest_cipher;
