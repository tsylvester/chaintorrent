//! Inner `entropy-port` and `clock-port` selection builders, accessors, and narrowing validators for [`super`].

use std::collections::BTreeSet;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm, ClockStagePlanParams, ClockTimestampForm,
};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
    EntropyDrawFormDescriptor, EntropyHandleScope, EntropyHandleScopeConstructorParams,
    EntropyIdentifier, EntropyRequestFormDescriptor,
};

use super::interface::{
    AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES, AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    AES_256_GCM_NONCE_ENTROPY_BYTES, AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
    AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM, Aes256GcmAtRestDeclarationError,
    Aes256GcmInnerClockDeclarationReturn, Aes256GcmInnerClockSelection,
    Aes256GcmInnerEntropyDeclarationReturn, Aes256GcmInnerEntropySelection,
    InnerEntropySelectionBuildReturn,
};

impl Aes256GcmInnerEntropySelection {
    /// Returns the fixed inner `entropy-port` member identifier (`EntropyIdentifier::Os`).
    #[must_use]
    pub const fn member_identifier(&self) -> EntropyIdentifier {
        self.member_identifier
    }

    /// Returns the required least-authority draw-width bounds (`[12, 64]` bytes).
    #[must_use]
    pub const fn required_draw_bounds(&self) -> EntropyDrawBounds {
        self.required_draw_bounds
    }

    /// Returns the required least-authority [`EntropyHandleScope`] (`[12, 64]` bytes).
    #[must_use]
    pub const fn required_handle_scope(&self) -> EntropyHandleScope {
        self.required_handle_scope
    }

    /// Borrows the ordered set of required [`EntropyRequestFormDescriptor`] widths.
    #[must_use]
    pub fn required_request_forms(&self) -> &BTreeSet<EntropyRequestFormDescriptor> {
        &self.required_request_forms
    }

    /// Borrows the ordered set of expected [`EntropyDrawFormDescriptor`] widths.
    #[must_use]
    pub fn expected_draw_forms(&self) -> &BTreeSet<EntropyDrawFormDescriptor> {
        &self.expected_draw_forms
    }

    /// Validates and narrows an inner [`EntropyDeclaration`] to `[12, 64]`-byte least-authority bounds.
    pub fn validate_entropy_declaration(
        &self,
        entropy_declaration: &EntropyDeclaration,
    ) -> Aes256GcmInnerEntropyDeclarationReturn {
        match entropy_declaration.identifier() {
            EntropyIdentifier::Os => entropy_declaration
                .try_with_handle_scope(self.required_handle_scope)
                .map_err(Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration),
        }
    }
}

impl Aes256GcmInnerClockSelection {
    /// Returns the fixed inner `clock-port` member identifier (`ClockIdentifier::OsClock`).
    #[must_use]
    pub const fn member_identifier(&self) -> ClockIdentifier {
        self.member_identifier
    }

    /// Returns the required least-authority [`ClockAuthorityScope`] (`MonotonicReadOnly`).
    #[must_use]
    pub const fn required_authority_scope(&self) -> ClockAuthorityScope {
        self.required_authority_scope
    }

    /// Borrows the ordered set of required [`ClockRequestForm`] descriptors.
    #[must_use]
    pub fn required_request_forms(&self) -> &BTreeSet<ClockRequestForm> {
        &self.required_request_forms
    }

    /// Borrows the ordered set of expected [`ClockTimestampForm`] descriptors.
    #[must_use]
    pub fn expected_output_forms(&self) -> &BTreeSet<ClockTimestampForm> {
        &self.expected_output_forms
    }

    /// Returns the stage plan parameters fixing the inner monotonic clock request form and authority.
    #[must_use]
    pub const fn stage_plan_params(&self) -> ClockStagePlanParams {
        self.stage_plan_params
    }

    /// Validates and narrows an inner [`ClockDeclaration`] strictly to `MonotonicReadOnly` and `{ MonotonicSample }`.
    pub fn validate_clock_declaration(
        &self,
        clock_declaration: &ClockDeclaration,
    ) -> Aes256GcmInnerClockDeclarationReturn {
        let identifier = match clock_declaration.identifier() {
            ClockIdentifier::OsClock => ClockIdentifier::OsClock,
        };
        let granted_scope = clock_declaration.granted_authority_scope();
        if !granted_scope.permits_scope(self.required_authority_scope) {
            return Err(
                Aes256GcmAtRestDeclarationError::InsufficientInnerClockAuthorityScope {
                    required_scope: self.required_authority_scope,
                    granted_scope,
                },
            );
        }
        for &required_form in &self.required_request_forms {
            if !clock_declaration.accepts_request_form(required_form) {
                return Err(
                    Aes256GcmAtRestDeclarationError::UnsupportedInnerClockRequestForm {
                        required_form,
                    },
                );
            }
        }
        ClockDeclaration::try_new(ClockDeclarationConstructorParams {
            identifier,
            granted_authority_scope: self.required_authority_scope,
            accepted_request_forms: self.required_request_forms.clone(),
            can_raise_post_admission_refusal_or_failure: clock_declaration
                .can_raise_post_admission_refusal_or_failure(),
        })
        .map_err(Aes256GcmAtRestDeclarationError::InnerClockDeclaration)
    }
}

pub(super) fn build_inner_entropy_selection(
    has_holder_managed_slot_purpose: bool,
) -> InnerEntropySelectionBuildReturn {
    let required_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
        max_draw_byte_length: AES_256_GCM_MAX_ENTROPY_DRAW_BYTES,
    })
    .map_err(Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration)?;
    let required_handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
        member_draw_bounds: required_draw_bounds,
        holder_draw_bounds: required_draw_bounds,
    })
    .map_err(Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration)?;

    let mut required_request_forms = BTreeSet::from([
        EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: AES_256_GCM_NONCE_ENTROPY_BYTES,
        },
        EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
        },
    ]);
    let mut expected_draw_forms = BTreeSet::from([
        EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: AES_256_GCM_NONCE_ENTROPY_BYTES,
        },
        EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES,
        },
    ]);
    if has_holder_managed_slot_purpose {
        required_request_forms.insert(EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
        });
        expected_draw_forms.insert(EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: AES_256_GCM_KEY_SLOT_ENTROPY_BYTES,
        });
    }

    Ok(Aes256GcmInnerEntropySelection {
        member_identifier: EntropyIdentifier::Os,
        required_draw_bounds,
        required_handle_scope,
        required_request_forms,
        expected_draw_forms,
    })
}

pub(super) fn build_inner_clock_selection() -> Aes256GcmInnerClockSelection {
    Aes256GcmInnerClockSelection {
        member_identifier: ClockIdentifier::OsClock,
        required_authority_scope: AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
        required_request_forms: BTreeSet::from([AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM]),
        expected_output_forms: BTreeSet::from([
            AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM.expected_output_form()
        ]),
        stage_plan_params: ClockStagePlanParams {
            required_authority_scope: AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
            requested_form: AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM,
        },
    }
}
