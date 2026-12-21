//! Outcome boundary product wrapper, durable outcome-slot packaging, and family input/envelope implementations for [`super`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
};

use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationSlotForm, LifecycleInputFormBundle, LifecycleOutcomeFormDescriptor,
};
use super::interface_products::{
    LifecycleFamilyInput, LifecycleInvocationEnvelope, LifecycleOutcomeDecodeFromSlotParams,
    LifecycleOutcomeDecodeFromSlotReturn, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeProductDecodeReceiptReturn,
    LifecycleOutcomeProductReceiptParams, LifecycleOutcomeProductTryNewReturn,
    LifecycleOutcomeToSettledSlotParams, LifecycleOutcomeToSettledSlotReturn, LifecycleOutcomeView,
    LifecycleProductInputFingerprintReturn, LifecycleProductKeyedDigestParams,
    LifecycleProductKeyedDigestReturn,
};
use super::wire_codec_auth_outcome::{decode_outcome_v1, encode_outcome_v1};
use super::wire_digest::{
    OUTCOME_PRODUCT_KIND_TAG, compute_product_input_fingerprint, compute_product_keyed_digest,
};

impl LifecycleOutcomeView {
    /// Projects this outcome view onto its closed bounded [`LifecycleOutcomeFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> LifecycleOutcomeFormDescriptor {
        match self {
            Self::LockOutcome(view) => LifecycleOutcomeFormDescriptor::LockOutcome {
                host_platform: view.host_platform,
                privilege_scope: view.privilege_scope,
                lock_scope: view.lock_scope,
                principal_id_form: view.owner_principal.form_descriptor(),
                provisional: view.provisional,
            },
            Self::ServiceOutcome(view) => LifecycleOutcomeFormDescriptor::ServiceOutcome {
                host_platform: view.host_platform,
                privilege_scope: view.privilege_scope,
                lock_scope: view.lock_scope,
                principal_id_form: view.owner_principal.form_descriptor(),
                suite_id_form: view.compatibility_suite_id.form_descriptor(),
                binary_root_codec: view.binary_root_codec,
                provisional: view.provisional,
            },
        }
    }
}

impl LifecycleOutcomeProduct {
    /// Form-encodes a validated [`LifecycleOutcomeView`] into a private `V1` canonical [`LifecycleOutcomeProduct`].
    pub fn try_new(
        params: LifecycleOutcomeProductConstructorParams,
    ) -> LifecycleOutcomeProductTryNewReturn {
        let encoding = encode_outcome_v1(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the closed bounded [`LifecycleOutcomeFormDescriptor`] carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> LifecycleOutcomeFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decodes and validates this outcome product against `params.accepted_form`.
    pub fn decode_receipt(
        &self,
        params: LifecycleOutcomeProductReceiptParams,
    ) -> LifecycleOutcomeProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(LifecycleDeclarationError::OutcomeFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        decode_outcome_v1(params.accepted_form, &self.encoding)
    }

    /// Packages this outcome product into a `PublicMultiUse` [`SettledOutputSlot`].
    pub fn to_settled_output_slot(
        &self,
        params: LifecycleOutcomeToSettledSlotParams,
    ) -> LifecycleOutcomeToSettledSlotReturn {
        SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: params.slot_index,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: self.encoding.clone(),
        })
        .map_err(LifecycleDeclarationError::IdempotencyPrimitive)
    }

    /// Restores and validates a [`LifecycleOutcomeProduct`] from a durable `PublicMultiUse` [`SettledOutputSlot`].
    pub fn decode_from_outcome_slot(
        params: LifecycleOutcomeDecodeFromSlotParams<'_>,
    ) -> LifecycleOutcomeDecodeFromSlotReturn {
        let actual_mode = params.slot.custody_mode();
        if actual_mode != OutputSlotCustodyMode::PublicMultiUse {
            return Err(
                LifecycleDeclarationError::UnexpectedOutcomeSlotCustodyMode { actual_mode },
            );
        }
        let candidate = Self {
            form_descriptor: params.accepted_form,
            encoding: params.slot.encoded_bytes().to_vec(),
        };
        let _validated = candidate.decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: params.accepted_form,
        })?;
        Ok(candidate)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` keyed digest over this outcome product.
    pub fn keyed_digest(
        &self,
        params: LifecycleProductKeyedDigestParams<'_>,
    ) -> LifecycleProductKeyedDigestReturn {
        compute_product_keyed_digest(
            OUTCOME_PRODUCT_KIND_TAG,
            self.form_descriptor.target_kind().wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Derives a secret-safe [`boundary_wrappers::idempotency_primitives::InputFingerprint`] for this outcome product.
    pub fn input_fingerprint(
        &self,
        params: LifecycleProductKeyedDigestParams<'_>,
    ) -> LifecycleProductInputFingerprintReturn {
        compute_product_input_fingerprint(
            OUTCOME_PRODUCT_KIND_TAG,
            self.form_descriptor.target_kind().wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl LifecycleFamilyInput {
    /// Projects this family input bundle onto its [`LifecycleInputFormBundle`] without consuming `self`.
    #[must_use]
    pub const fn input_forms(&self) -> LifecycleInputFormBundle {
        let authorization_slot = match &self.authorization {
            None => LifecycleAuthorizationSlotForm::Absent,
            Some(auth) => LifecycleAuthorizationSlotForm::Required(auth.form_descriptor()),
        };
        LifecycleInputFormBundle {
            command_form: self.command.form_descriptor(),
            authorization_slot,
        }
    }
}

impl Debug for LifecycleFamilyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleFamilyInput")
            .field("command", &self.command)
            .field("authorization", &self.authorization)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LifecycleFamilyInput {
    fn eq(&self, other: &Self) -> bool {
        self.command == other.command && self.authorization == other.authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LifecycleFamilyInput {}

impl Debug for LifecycleInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => f.debug_tuple("Fresh").field(input).finish(),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LifecycleInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left == right,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LifecycleInvocationEnvelope {}
