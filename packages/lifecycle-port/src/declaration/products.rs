//! Owned boundary product wrappers, views, single-use commit custody, durable outcome-slot packaging, and family input/envelope implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::PrincipalId;
#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use super::interface::LifecycleOperationKind;
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleInputFormBundle, LifecycleOutcomeFormDescriptor,
    LifecycleUnitName,
};
use super::interface_products::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationView, LifecycleCommandProduct,
    LifecycleCommandProductConstructorParams, LifecycleCommandProductDecodeReceiptReturn,
    LifecycleCommandProductReceiptParams, LifecycleCommandProductTryNewReturn,
    LifecycleCommandView, LifecycleFamilyInput, LifecycleInvocationEnvelope,
    LifecycleOutcomeDecodeFromSlotParams, LifecycleOutcomeDecodeFromSlotReturn,
    LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
    LifecycleOutcomeProductDecodeReceiptReturn, LifecycleOutcomeProductReceiptParams,
    LifecycleOutcomeProductTryNewReturn, LifecycleOutcomeToSettledSlotParams,
    LifecycleOutcomeToSettledSlotReturn, LifecycleOutcomeView,
    LifecycleProductInputFingerprintReturn, LifecycleProductKeyedDigestParams,
    LifecycleProductKeyedDigestReturn, SingleUseLifecycleAuthorizationCommitError,
    SingleUseLifecycleAuthorizationCommitOutcome, SingleUseLifecycleAuthorizationCommitReturn,
    SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationDecodeReceiptReturn, SingleUseLifecycleAuthorizationProduct,
    SingleUseLifecycleAuthorizationTryNewReturn,
};
use super::wire_codec::{decode_command_v1, encode_command_v1};
use super::wire_codec_auth_outcome::{
    decode_authorization_v1, decode_outcome_v1, encode_authorization_v1, encode_outcome_v1,
};
use super::wire_digest::{
    AUTHORIZATION_PRODUCT_KIND_TAG, COMMAND_PRODUCT_KIND_TAG, OUTCOME_PRODUCT_KIND_TAG,
    compute_product_input_fingerprint, compute_product_keyed_digest,
};

impl LifecycleCommandView {
    /// Projects this command view onto its closed bounded [`LifecycleCommandFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> LifecycleCommandFormDescriptor {
        match self {
            Self::SingleInstanceLock(view) => LifecycleCommandFormDescriptor::SingleInstanceLock {
                host_platform: view.host_platform,
                privilege_scope: view.privilege_scope,
                lock_scope: view.lock_scope,
                principal_id_form: view.owner_principal.form_descriptor(),
            },
            Self::DaemonService(view) => LifecycleCommandFormDescriptor::DaemonService {
                host_platform: view.host_platform,
                privilege_scope: view.privilege_scope,
                lock_scope: view.lock_scope,
                principal_id_form: view.owner_principal.form_descriptor(),
                suite_id_form: view.compatibility_suite_id.form_descriptor(),
                binary_root_codec: view.binary_commitment.form().codec_kind(),
            },
        }
    }

    /// Returns the lifecycle operation carried by this command view.
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        match self {
            Self::SingleInstanceLock(view) => view.operation,
            Self::DaemonService(view) => view.operation,
        }
    }

    /// Borrows the holder principal bound to this command view.
    #[must_use]
    pub const fn owner_principal(&self) -> &PrincipalId {
        match self {
            Self::SingleInstanceLock(view) => &view.owner_principal,
            Self::DaemonService(view) => &view.owner_principal,
        }
    }

    /// Borrows the canonical OS unit or lock name bound to this command view.
    #[must_use]
    pub const fn service_unit_id(&self) -> &LifecycleUnitName {
        match self {
            Self::SingleInstanceLock(view) => &view.service_unit_id,
            Self::DaemonService(view) => &view.service_unit_id,
        }
    }

    /// Returns the authoritative lease [`FencingToken`] carried by this command view.
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        match self {
            Self::SingleInstanceLock(view) => view.fencing_token,
            Self::DaemonService(view) => view.fencing_token,
        }
    }
}

impl LifecycleCommandProduct {
    /// Form-encodes a validated [`LifecycleCommandView`] into a private `V1` canonical [`LifecycleCommandProduct`].
    pub fn try_new(
        params: LifecycleCommandProductConstructorParams,
    ) -> LifecycleCommandProductTryNewReturn {
        let encoding = encode_command_v1(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the closed bounded [`LifecycleCommandFormDescriptor`] carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> LifecycleCommandFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decodes and validates this command product against `params.accepted_form`.
    pub fn decode_receipt(
        &self,
        params: LifecycleCommandProductReceiptParams,
    ) -> LifecycleCommandProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(LifecycleDeclarationError::CommandFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        decode_command_v1(params.accepted_form, &self.encoding)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` keyed digest over this command product.
    pub fn keyed_digest(
        &self,
        params: LifecycleProductKeyedDigestParams<'_>,
    ) -> LifecycleProductKeyedDigestReturn {
        compute_product_keyed_digest(
            COMMAND_PRODUCT_KIND_TAG,
            self.form_descriptor.target_kind().wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Derives a secret-safe [`boundary_wrappers::idempotency_primitives::InputFingerprint`] for this command product.
    pub fn input_fingerprint(
        &self,
        params: LifecycleProductKeyedDigestParams<'_>,
    ) -> LifecycleProductInputFingerprintReturn {
        compute_product_input_fingerprint(
            COMMAND_PRODUCT_KIND_TAG,
            self.form_descriptor.target_kind().wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl LifecycleAuthorizationView {
    /// Projects this authorization view onto its closed bounded [`LifecycleAuthorizationFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> LifecycleAuthorizationFormDescriptor {
        LifecycleAuthorizationFormDescriptor {
            authorization_kind: self.authorization_kind,
            privilege_scope: self.privilege_scope,
            lock_scope: self.lock_scope,
            principal_id_form: self.owner_principal.form_descriptor(),
        }
    }
}

impl SingleUseLifecycleAuthorizationProduct {
    /// Form-encodes a validated [`LifecycleAuthorizationView`] into move-only [`SingleUseWrapper`] custody.
    pub fn try_new(
        params: SingleUseLifecycleAuthorizationConstructorParams,
    ) -> SingleUseLifecycleAuthorizationTryNewReturn {
        let encoding = encode_authorization_v1(params.form_descriptor, &params.view)?;
        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: params.form_descriptor.single_use_form_descriptor(),
            material: SingleUseMaterial::Public(encoding),
        })
        .map_err(LifecycleDeclarationError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            wrapper,
        })
    }

    /// Returns the closed bounded [`LifecycleAuthorizationFormDescriptor`] carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> LifecycleAuthorizationFormDescriptor {
        self.form_descriptor
    }

    /// Returns the underlying `PublicUnscoped` [`SingleUseFormDescriptor`].
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Borrow-only standalone and relational receipt decoder leaving `self` unconsumed.
    pub fn decode_receipt(
        &self,
        params: LifecycleAuthorizationReceiptParams<'_>,
    ) -> SingleUseLifecycleAuthorizationDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(LifecycleDeclarationError::AuthorizationFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let bytes = self
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: params.accepted_form.single_use_form_descriptor(),
            })
            .map_err(LifecycleDeclarationError::SingleUseWrapper)?;
        let auth_view = decode_authorization_v1(params.accepted_form, bytes)?;
        if let Some(rel) = params.expected_command {
            let cmd_view = rel
                .command
                .decode_receipt(LifecycleCommandProductReceiptParams {
                    accepted_form: rel.accepted_command_form,
                })?;
            let principal_matches = cmd_view.owner_principal() == &auth_view.owner_principal;
            let unit_matches = cmd_view.service_unit_id() == &auth_view.service_unit_id;
            let fencing_not_superseded = !matches!(
                cmd_view
                    .fencing_token()
                    .compare_to_grant(auth_view.minimum_fencing_token),
                FencingTokenComparison::Superseded
            );
            if !principal_matches || !unit_matches || !fencing_not_superseded {
                return Err(LifecycleDeclarationError::AuthorizationCommandRelationMismatch);
            }
        }
        Ok(auth_view)
    }

    /// Computes a borrow-only domain-separated `64`-byte `KMAC256` keyed digest without consuming `self`.
    pub fn keyed_digest(
        &self,
        params: LifecycleProductKeyedDigestParams<'_>,
    ) -> LifecycleProductKeyedDigestReturn {
        compute_product_keyed_digest(
            AUTHORIZATION_PRODUCT_KIND_TAG,
            self.form_descriptor.authorization_kind.wire_code(),
            self.wrapper.expose_secret_bytes(),
            params,
        )
    }

    /// Derives a borrow-only secret-safe [`boundary_wrappers::idempotency_primitives::InputFingerprint`] without consuming `self`.
    pub fn input_fingerprint(
        &self,
        params: LifecycleProductKeyedDigestParams<'_>,
    ) -> LifecycleProductInputFingerprintReturn {
        compute_product_input_fingerprint(
            AUTHORIZATION_PRODUCT_KIND_TAG,
            self.form_descriptor.authorization_kind.wire_code(),
            self.wrapper.expose_secret_bytes(),
            params,
        )
    }

    /// Consumes this single-use authorization under `params`, returning `self` intact on pre-effect refusal.
    pub fn commit(
        self,
        params: SingleUseCommitParams,
    ) -> SingleUseLifecycleAuthorizationCommitReturn {
        let authorization_view = match self.decode_receipt(LifecycleAuthorizationReceiptParams {
            accepted_form: self.form_descriptor,
            expected_command: None,
        }) {
            Ok(view) => view,
            Err(reason) => {
                return Err(SingleUseLifecycleAuthorizationCommitError {
                    reason,
                    unconsumed: Box::new(self),
                });
            }
        };
        let Self {
            form_descriptor,
            wrapper,
        } = self;
        match wrapper.commit(params) {
            Ok(commit_receipt) => Ok(SingleUseLifecycleAuthorizationCommitOutcome {
                commit_receipt,
                authorization_view,
            }),
            Err(commit_err) => {
                let reason = LifecycleDeclarationError::SingleUseWrapper(commit_err.reason);
                let unconsumed_wrapper = commit_err.into_unconsumed();
                Err(SingleUseLifecycleAuthorizationCommitError {
                    reason,
                    unconsumed: Box::new(Self {
                        form_descriptor,
                        wrapper: unconsumed_wrapper,
                    }),
                })
            }
        }
    }
}

impl Debug for SingleUseLifecycleAuthorizationProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseLifecycleAuthorizationProduct")
            .field("form_descriptor", &self.form_descriptor)
            .field("wrapper", &self.wrapper)
            .finish()
    }
}

impl Display for SingleUseLifecycleAuthorizationProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseLifecycleAuthorizationProduct({}:{}:{}:{}:{})",
            self.form_descriptor.authorization_kind.name(),
            self.form_descriptor.privilege_scope.name(),
            self.form_descriptor.lock_scope.name(),
            self.form_descriptor.principal_id_form.name(),
            self.wrapper
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SingleUseLifecycleAuthorizationProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.form_descriptor
            .authorization_kind
            .wire_code()
            .ct_eq(&other.form_descriptor.authorization_kind.wire_code())
            & self
                .form_descriptor
                .privilege_scope
                .wire_code()
                .ct_eq(&other.form_descriptor.privilege_scope.wire_code())
            & self
                .form_descriptor
                .lock_scope
                .wire_code()
                .ct_eq(&other.form_descriptor.lock_scope.wire_code())
            & self
                .form_descriptor
                .principal_id_form
                .wire_code()
                .ct_eq(&other.form_descriptor.principal_id_form.wire_code())
            & self.wrapper.ct_eq(&other.wrapper)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseLifecycleAuthorizationProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseLifecycleAuthorizationProduct {}

impl SingleUseLifecycleAuthorizationCommitError {
    /// Borrows the secret-free [`LifecycleDeclarationError`] explaining why commit refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &LifecycleDeclarationError {
        &self.reason
    }

    /// Moves out the intact unconsumed [`SingleUseLifecycleAuthorizationProduct`] for pre-effect recovery.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseLifecycleAuthorizationProduct {
        *self.unconsumed
    }
}

impl Debug for SingleUseLifecycleAuthorizationCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseLifecycleAuthorizationCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SingleUseLifecycleAuthorizationCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use lifecycle authorization commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for SingleUseLifecycleAuthorizationCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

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
