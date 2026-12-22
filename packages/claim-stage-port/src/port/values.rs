//! Implementations of validated non-single-use port value objects (`ClaimVerifierKeyRecord`, `ClaimVoucherSpendKey`, `ClaimStageDeduplicationIdentity`, `ClaimStageEscrowHashCardSlot`, and `ClaimStageSidecarBundle`) for [`super`].

use protocol_products::capsule_and_key_forms::SidecarEntryProduct;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardProduct, MAX_LOCATORS_PER_SWARM_OBJECT,
    SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentNonce, VoucherNonce};
use protocol_products::key_commitment::{HandshakeKeyCommitment, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    MerkleObjectRole, MerkleRootProduct, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageOperation, SidecarMutationPolicy,
    VerifierKeyStatusPolicy,
};

use super::error_and_kind::{principal_matches_caip2_namespace, validate_swarm_locators};
use super::interface_error::{ClaimStagePortValidationError, MAX_SIDECAR_ENTRIES_PER_BUNDLE};
use super::interface_values::{
    ClaimStageDeduplicationIdentity, ClaimStageDeduplicationIdentityConstructorParams,
    ClaimStageDeduplicationIdentityReturn, ClaimStageEscrowHashCardSlot,
    ClaimStageEscrowHashCardSlotConstructorParams, ClaimStageEscrowHashCardSlotReturn,
    ClaimStageSidecarBundle, ClaimStageSidecarBundleConstructorParams,
    ClaimStageSidecarBundleReturn, ClaimVerifierKeyRecord, ClaimVerifierKeyRecordConstructorParams,
    ClaimVerifierKeyRecordReturn, ClaimVoucherSpendKey, ClaimVoucherSpendKeyConstructorParams,
    ClaimVoucherSpendKeyReturn,
};

impl ClaimVerifierKeyRecord {
    /// Validates non-zero `verifier_key_id`, commitment-admitted `verifier_scheme`, and strictly positive validity window (`valid_from >= 1 && valid_until > valid_from`, `PC-07`).
    pub fn try_new(
        params: ClaimVerifierKeyRecordConstructorParams,
    ) -> ClaimVerifierKeyRecordReturn {
        if params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimStagePortValidationError::ZeroVerifierKeyId);
        }
        let form_descriptor = params.commitment.form_descriptor();
        if !form_descriptor.admits_scheme(params.verifier_scheme) {
            return Err(ClaimStagePortValidationError::DisallowedVerifierKeyScheme {
                form_descriptor,
                scheme_id: params.verifier_scheme,
            });
        }
        if params.valid_from_unix_seconds == 0
            || params.valid_until_unix_seconds <= params.valid_from_unix_seconds
        {
            return Err(
                ClaimStagePortValidationError::InvalidVerifierKeyValidityWindow {
                    valid_from_unix_seconds: params.valid_from_unix_seconds,
                    valid_until_unix_seconds: params.valid_until_unix_seconds,
                },
            );
        }
        Ok(Self {
            verifier_key_id: params.verifier_key_id,
            commitment: params.commitment,
            verifier_scheme: params.verifier_scheme,
            status_policy: params.status_policy,
            valid_from_unix_seconds: params.valid_from_unix_seconds,
            valid_until_unix_seconds: params.valid_until_unix_seconds,
        })
    }

    /// Borrows the validated non-zero `64`-byte `verifier_key_id`.
    #[must_use]
    pub const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.verifier_key_id
    }

    /// Borrows the verifier key [`HandshakeKeyCommitment`].
    #[must_use]
    pub const fn commitment(&self) -> &HandshakeKeyCommitment {
        &self.commitment
    }

    /// Returns the admitted [`SignatureSchemeId`].
    #[must_use]
    pub const fn verifier_scheme(&self) -> SignatureSchemeId {
        self.verifier_scheme
    }

    /// Returns the declared [`VerifierKeyStatusPolicy`].
    #[must_use]
    pub const fn status_policy(&self) -> VerifierKeyStatusPolicy {
        self.status_policy
    }

    /// Returns the inclusive validity-window start in Unix seconds.
    #[must_use]
    pub const fn valid_from_unix_seconds(&self) -> u64 {
        self.valid_from_unix_seconds
    }

    /// Returns the inclusive validity-window end in Unix seconds.
    #[must_use]
    pub const fn valid_until_unix_seconds(&self) -> u64 {
        self.valid_until_unix_seconds
    }

    /// Checks whether `unix_seconds` falls within `[valid_from_unix_seconds, valid_until_unix_seconds]` inclusive.
    #[must_use]
    pub const fn contains_timestamp(&self, unix_seconds: u64) -> bool {
        unix_seconds >= self.valid_from_unix_seconds
            && unix_seconds <= self.valid_until_unix_seconds
    }

    /// Projects [`ClaimStageInputFormDescriptor::VerifierKey`] from closed descriptors without decoding payload bytes.
    #[must_use]
    pub const fn input_form_descriptor(&self) -> ClaimStageInputFormDescriptor {
        ClaimStageInputFormDescriptor::VerifierKey {
            handshake_form: self.commitment.form_descriptor(),
            verifier_scheme: self.verifier_scheme,
            key_status_policy: self.status_policy,
        }
    }
}

impl ClaimVoucherSpendKey {
    /// Validates non-zero `verifier_key_id` paired with a validated explicit [`VoucherNonce`] (`PC-03`, `PC-07`, `X33`).
    pub fn try_new(params: ClaimVoucherSpendKeyConstructorParams) -> ClaimVoucherSpendKeyReturn {
        if params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimStagePortValidationError::ZeroVerifierKeyId);
        }
        Ok(Self {
            verifier_key_id: params.verifier_key_id,
            voucher_nonce: params.voucher_nonce,
        })
    }

    /// Borrows the validated non-zero `64`-byte `verifier_key_id`.
    #[must_use]
    pub const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.verifier_key_id
    }

    /// Returns the explicit non-zero [`VoucherNonce`].
    #[must_use]
    pub const fn voucher_nonce(&self) -> VoucherNonce {
        self.voucher_nonce
    }
}

impl ClaimStageDeduplicationIdentity {
    /// Validates `CAIP-2` namespace alignment with `acting_identity` and requires `voucher_spend` solely when `operation.requires_claim_voucher()` is `true` (`PC-03`, `PC-04`, `PC-07`, `X33`).
    pub fn try_new(
        params: ClaimStageDeduplicationIdentityConstructorParams,
    ) -> ClaimStageDeduplicationIdentityReturn {
        let caip2_namespace = params.caip2_chain_id.namespace();
        let principal_form = params.acting_identity.form_descriptor();
        if !principal_matches_caip2_namespace(caip2_namespace, principal_form) {
            return Err(ClaimStagePortValidationError::PrincipalNamespaceMismatch {
                caip2_namespace,
                principal_form,
            });
        }
        if params.operation.requires_claim_voucher() {
            if params.voucher_spend.is_none() {
                return Err(ClaimStagePortValidationError::MissingVoucherSpendKey);
            }
        } else if params.voucher_spend.is_some() {
            return Err(ClaimStagePortValidationError::UnexpectedVoucherSpendKey {
                operation: params.operation,
            });
        }
        Ok(Self {
            operation: params.operation,
            caip2_chain_id: params.caip2_chain_id,
            acting_identity: params.acting_identity,
            intent_nonce: params.intent_nonce,
            voucher_spend: params.voucher_spend,
        })
    }

    /// Returns the target [`ClaimStageOperation`].
    #[must_use]
    pub const fn operation(&self) -> ClaimStageOperation {
        self.operation
    }

    /// Borrows the settlement [`Caip2ChainId`].
    #[must_use]
    pub const fn caip2_chain_id(&self) -> &Caip2ChainId {
        &self.caip2_chain_id
    }

    /// Borrows the namespace-aligned acting [`PrincipalId`].
    #[must_use]
    pub const fn acting_identity(&self) -> &PrincipalId {
        &self.acting_identity
    }

    /// Returns the explicit monotonic [`IntentNonce`].
    #[must_use]
    pub const fn intent_nonce(&self) -> IntentNonce {
        self.intent_nonce
    }

    /// Returns the optional explicit [`ClaimVoucherSpendKey`].
    #[must_use]
    pub const fn voucher_spend(&self) -> Option<ClaimVoucherSpendKey> {
        self.voucher_spend
    }
}

impl ClaimStageEscrowHashCardSlot {
    /// Validates `hash_card.form_descriptor().admits_disclosure_mode(plaintext_disclosure)` and admits the slot (`PC-05`, `CD-06`, `LC-09`).
    pub fn try_new(
        params: ClaimStageEscrowHashCardSlotConstructorParams,
    ) -> ClaimStageEscrowHashCardSlotReturn {
        let hash_card_form = params.hash_card.form_descriptor();
        if !hash_card_form.admits_disclosure_mode(params.plaintext_disclosure) {
            return Err(
                ClaimStagePortValidationError::HashCardDisclosureDisallowed {
                    hash_card_form,
                    disclosure_mode: params.plaintext_disclosure,
                },
            );
        }
        Ok(Self {
            hash_card: params.hash_card,
            statement_form: params.statement_form,
            chain_forms: params.chain_forms,
            geometry_form: params.geometry_form,
            plaintext_disclosure: params.plaintext_disclosure,
        })
    }

    /// Borrows the underlying [`DeploymentHashCardProduct`].
    #[must_use]
    pub const fn hash_card(&self) -> &DeploymentHashCardProduct {
        &self.hash_card
    }

    /// Returns the declared [`CompatibilityStatementFormDescriptor`].
    #[must_use]
    pub const fn statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.statement_form
    }

    /// Returns the declared [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the declared [`PieceGeometryForm`].
    #[must_use]
    pub const fn geometry_form(&self) -> PieceGeometryForm {
        self.geometry_form
    }

    /// Returns the declared [`PlaintextRootDisclosureMode`].
    #[must_use]
    pub const fn plaintext_disclosure(&self) -> PlaintextRootDisclosureMode {
        self.plaintext_disclosure
    }

    /// Projects [`ClaimStageInputFormDescriptor::EscrowHashCard`] purely from closed descriptors without decoding hash-card bytes.
    #[must_use]
    pub const fn input_form_descriptor(&self) -> ClaimStageInputFormDescriptor {
        let hash_card_form = self.hash_card.form_descriptor();
        ClaimStageInputFormDescriptor::EscrowHashCard {
            hash_card_form,
            statement_form: self.statement_form,
            chain_forms: self.chain_forms,
            authority_posture: hash_card_form.authority_posture(),
            geometry_form: self.geometry_form,
            plaintext_disclosure: self.plaintext_disclosure,
        }
    }
}

impl ClaimStageSidecarBundle {
    /// Validates `Sidecar` Merkle root role, bounded uniform duplicate-free `DeploymentSidecar` locators, and bounded uniform sidecar entries (`LC-09`, `PC-05`, `CD-06`).
    pub fn try_new(
        params: ClaimStageSidecarBundleConstructorParams,
    ) -> ClaimStageSidecarBundleReturn {
        let root_role = params.sidecar_root.form().role();
        if root_role != MerkleObjectRole::Sidecar {
            return Err(ClaimStagePortValidationError::InvalidSidecarRootRole {
                actual_role: root_role,
            });
        }
        let sidecar_locator_form = validate_swarm_locators(
            &params.sidecar_locators,
            SwarmLocatorScope::DeploymentSidecar,
            MAX_LOCATORS_PER_SWARM_OBJECT,
        )?;
        let Some(first_entry) = params.sidecar_entries.first() else {
            return Err(
                ClaimStagePortValidationError::SidecarEntryCountOutOfBounds {
                    min_count: 1,
                    max_count: MAX_SIDECAR_ENTRIES_PER_BUNDLE,
                    actual_count: 0,
                },
            );
        };
        if params.sidecar_entries.len() > MAX_SIDECAR_ENTRIES_PER_BUNDLE {
            return Err(
                ClaimStagePortValidationError::SidecarEntryCountOutOfBounds {
                    min_count: 1,
                    max_count: MAX_SIDECAR_ENTRIES_PER_BUNDLE,
                    actual_count: params.sidecar_entries.len(),
                },
            );
        }
        let sidecar_entry_form = first_entry.form_descriptor();
        for entry in &params.sidecar_entries {
            if entry.form_descriptor() != sidecar_entry_form {
                return Err(ClaimStagePortValidationError::MixedSidecarEntryForms);
            }
        }
        Ok(Self {
            parameter_set_digest: params.parameter_set_digest,
            sidecar_root: params.sidecar_root,
            sidecar_locators: params.sidecar_locators,
            sidecar_entries: params.sidecar_entries,
            mutation_policy: params.mutation_policy,
            sidecar_locator_form,
            sidecar_entry_form,
        })
    }

    /// Borrows the bound live [`ParameterSetDigest`].
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }

    /// Borrows the validated `Sidecar` [`MerkleRootProduct`].
    #[must_use]
    pub const fn sidecar_root(&self) -> &MerkleRootProduct {
        &self.sidecar_root
    }

    /// Borrows the validated `DeploymentSidecar` [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn sidecar_locators(&self) -> &[SwarmLocatorProduct] {
        &self.sidecar_locators
    }

    /// Borrows the validated uniform [`SidecarEntryProduct`] slice.
    #[must_use]
    pub fn sidecar_entries(&self) -> &[SidecarEntryProduct] {
        &self.sidecar_entries
    }

    /// Returns the declared [`SidecarMutationPolicy`].
    #[must_use]
    pub const fn mutation_policy(&self) -> SidecarMutationPolicy {
        self.mutation_policy
    }

    /// Projects [`ClaimStageInputFormDescriptor::SidecarBundle`] purely from closed descriptors without decoding sidecar bytes.
    #[must_use]
    pub fn input_form_descriptor(&self) -> ClaimStageInputFormDescriptor {
        ClaimStageInputFormDescriptor::SidecarBundle {
            sidecar_entry_form: self.sidecar_entry_form,
            capsule_form: self.sidecar_entry_form.capsule_form(),
            wrap_suite: self.sidecar_entry_form.wrap_suite(),
            sidecar_root_form: self.sidecar_root.form(),
            sidecar_locator_form: self.sidecar_locator_form,
            mutation_policy: self.mutation_policy,
        }
    }
}
