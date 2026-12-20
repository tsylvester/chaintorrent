//! Constructors and accessors for [`WrappingKeySlotId`], [`DistinctWrappingKeySlotPair`], [`CredentialStoreHolderScope`], and [`CredentialStoreOutputSlotForms`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use super::interface::{
    AdmittedOutputFormsParams, CredentialStoreDeclarationError, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreHolderScopeReturn,
    CredentialStoreInputSlot, CredentialStoreOperationKind, CredentialStoreOutputSlotForms,
    DistinctWrappingKeySlotPair, DistinctWrappingKeySlotPairParams,
    DistinctWrappingKeySlotPairReturn, MAX_HOLDER_SCOPE_PRINCIPALS,
    MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
    WrappingKeySlotIdConstructorParams, WrappingKeySlotIdReturn, WrappingKeyWidthProvenance,
};

const VISIBLE_ASCII_MIN: u8 = 0x21;
const VISIBLE_ASCII_MAX: u8 = 0x7E;

impl WrappingKeySlotId {
    /// Validates and constructs a nonzero `64`-byte [`WrappingKeySlotId`].
    pub fn try_new(params: WrappingKeySlotIdConstructorParams) -> WrappingKeySlotIdReturn {
        if params.bytes == [0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH] {
            return Err(CredentialStoreDeclarationError::ZeroWrappingKeySlotId);
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Borrows the private validated `64`-byte wrapping-key slot identifier array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH] {
        &self.bytes
    }
}

impl DistinctWrappingKeySlotPair {
    /// Validates and constructs a [`DistinctWrappingKeySlotPair`] refusing coincident slots.
    pub fn try_new(params: DistinctWrappingKeySlotPairParams) -> DistinctWrappingKeySlotPairReturn {
        if params.origin_slot_id == params.target_slot_id {
            return Err(
                CredentialStoreDeclarationError::CoincidentTransitionSlotIds {
                    slot_id: params.origin_slot_id,
                },
            );
        }
        Ok(Self {
            origin_slot_id: params.origin_slot_id,
            target_slot_id: params.target_slot_id,
        })
    }

    /// Returns the origin slot identifier (prior active slot on rotation, retired slot on retirement).
    #[must_use]
    pub const fn origin_slot_id(&self) -> WrappingKeySlotId {
        self.origin_slot_id
    }

    /// Returns the target slot identifier (provisional replacement slot on rotation, active replacement slot on retirement).
    #[must_use]
    pub const fn target_slot_id(&self) -> WrappingKeySlotId {
        self.target_slot_id
    }
}

impl CredentialStoreHolderScope {
    /// Validates and constructs a least-authority [`CredentialStoreHolderScope`].
    pub fn try_new(
        params: CredentialStoreHolderScopeConstructorParams,
    ) -> CredentialStoreHolderScopeReturn {
        if params.keystore_namespace.is_empty() {
            return Err(CredentialStoreDeclarationError::EmptyKeystoreNamespace);
        }
        if params.keystore_namespace.len() > MAX_KEYSTORE_NAMESPACE_LABEL_BYTES {
            return Err(
                CredentialStoreDeclarationError::KeystoreNamespaceExceedsMaximum {
                    actual_byte_length: params.keystore_namespace.len(),
                    max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
                },
            );
        }
        for (byte_offset, offending_byte) in params
            .keystore_namespace
            .as_bytes()
            .iter()
            .copied()
            .enumerate()
        {
            if !(VISIBLE_ASCII_MIN..=VISIBLE_ASCII_MAX).contains(&offending_byte) {
                return Err(
                    CredentialStoreDeclarationError::InvalidKeystoreNamespaceByte {
                        byte_offset,
                        offending_byte,
                    },
                );
            }
        }
        if params.authorized_principals.is_empty() {
            return Err(CredentialStoreDeclarationError::EmptyAuthorizedPrincipals);
        }
        if params.authorized_principals.len() > MAX_HOLDER_SCOPE_PRINCIPALS {
            return Err(
                CredentialStoreDeclarationError::AuthorizedPrincipalsExceedMaximum {
                    actual_count: params.authorized_principals.len(),
                    max_count: MAX_HOLDER_SCOPE_PRINCIPALS,
                },
            );
        }
        Ok(Self {
            keystore_namespace: params.keystore_namespace,
            authorized_principals: params.authorized_principals,
        })
    }

    /// Borrows the validated visible-ASCII keystore namespace prefix.
    #[must_use]
    pub fn keystore_namespace(&self) -> &str {
        self.keystore_namespace.as_str()
    }

    /// Borrows the bounded ordered allowlist of authorized holder principals.
    #[must_use]
    pub const fn authorized_principals(&self) -> &BTreeSet<PrincipalId> {
        &self.authorized_principals
    }

    /// Reports whether `principal` is explicitly present in this holder scope's allowlist.
    #[must_use]
    pub fn contains_principal(&self, principal: &PrincipalId) -> bool {
        self.authorized_principals.contains(principal)
    }

    /// Reports whether any authorized principal in this holder scope carries `principal_form`.
    #[must_use]
    pub fn admits_principal_form(&self, principal_form: PrincipalIdFormDescriptor) -> bool {
        self.authorized_principals
            .iter()
            .any(|principal| principal.form_descriptor() == principal_form)
    }
}

impl CredentialStoreOutputSlotForms {
    /// Statically derives output slot forms for an admitted credential-store stage without reading runtime payload bytes.
    #[must_use]
    pub const fn from_admitted_stage(params: AdmittedOutputFormsParams) -> Self {
        let (wrapping_key_width_provenance, loaded_wrapping_key_secret_form) =
            match params.operation_kind {
                CredentialStoreOperationKind::StoreWrappingKey
                | CredentialStoreOperationKind::RotateWrappingKey => (
                    WrappingKeyWidthProvenance::InheritedFromInputSlot(
                        CredentialStoreInputSlot::SingleUseWrappingKey,
                    ),
                    None,
                ),
                CredentialStoreOperationKind::LoadWrappingKey => (
                    WrappingKeyWidthProvenance::FixedByStagePlanParams,
                    Some(params.wrapping_key_width.secret_form_descriptor()),
                ),
                CredentialStoreOperationKind::FinalizeWrappingKey
                | CredentialStoreOperationKind::CompensateWrappingKey
                | CredentialStoreOperationKind::RetireWrappingKey => {
                    (WrappingKeyWidthProvenance::FixedByStagePlanParams, None)
                }
            };
        Self {
            holder_principal_form: params.holder_principal_form,
            holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
            wrapping_key_width: params.wrapping_key_width,
            wrapping_key_width_provenance,
            resulting_slot_state: params.operation_kind.resulting_slot_state(),
            loaded_wrapping_key_secret_form,
            outcome_custody_mode: params.operation_kind.output_custody_mode(),
        }
    }
}
