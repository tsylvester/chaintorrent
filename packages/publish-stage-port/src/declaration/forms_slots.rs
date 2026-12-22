//! Validation constructors and getters for [`PublishStageInputForms`], [`PublishStageOutputInheritance`], and [`PublishStageOutputForms`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRootForm};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use super::forms_plan::validate_publisher_seed_form;
use super::interface::{
    PublishStageDeclarationError, PublishStageInputForms, PublishStageInputFormsConstructorParams,
    PublishStageInputFormsReturn, PublishStageInputSlotRole, PublishStageOutputForms,
    PublishStageOutputFormsConstructorParams, PublishStageOutputFormsReturn,
    PublishStageOutputInheritance, PublishStageOutputInheritanceParams, PublishStageOutputSlotRole,
};

impl PublishStageInputForms {
    /// Validates Merkle root slot roles, shared `CredentialForm`, counter layout, wrap suite, delivery/envelope/PoP coherence, and optional publisher derivation seed bounds (`PC-01`, `CR-05`, `R10`).
    pub fn try_new(
        params: PublishStageInputFormsConstructorParams,
    ) -> PublishStageInputFormsReturn {
        for (form, expected_role) in [
            (params.plaintext_root_form, MerkleObjectRole::Plaintext),
            (params.ciphertext_root_form, MerkleObjectRole::Ciphertext),
            (params.sidecar_root_form, MerkleObjectRole::Sidecar),
        ] {
            if form.role() != expected_role {
                return Err(PublishStageDeclarationError::InvalidMerkleRootSlotRole {
                    slot: PublishStageInputSlotRole::MerkleCommitments,
                    form,
                });
            }
        }
        let expected_credential = params.parameter_set_form.credential_form();
        for actual_credential in [
            params.issuance_secret_form.credential_form(),
            params.capsule_form.credential_form(),
            params.encapsulated_key_form.credential_form(),
            params.sidecar_entry_form.credential_form(),
            params.delivery_statement_form.credential_form(),
        ] {
            if actual_credential != expected_credential {
                return Err(PublishStageDeclarationError::CredentialFormSlotMismatch {
                    expected: expected_credential,
                    actual: actual_credential,
                });
            }
        }
        let expected_counter = params.piece_geometry_form.counter_layout();
        for actual_counter in [
            params.piece_group_key_form.counter_layout(),
            params.wrapped_piece_group_key_form.counter_layout(),
        ] {
            if actual_counter != expected_counter {
                return Err(PublishStageDeclarationError::CounterLayoutSlotMismatch {
                    expected: expected_counter,
                    actual: actual_counter,
                });
            }
        }
        let wrapped_suite = params.wrapped_piece_group_key_form.wrap_suite();
        let sidecar_suite = params.sidecar_entry_form.wrap_suite();
        if wrapped_suite != sidecar_suite {
            return Err(PublishStageDeclarationError::WrapSuiteSlotMismatch {
                expected: wrapped_suite,
                actual: sidecar_suite,
            });
        }
        let expected_proof = params.delivery_statement_form.expected_proof_form();
        if expected_proof != params.delivery_proof_form {
            return Err(
                PublishStageDeclarationError::DeliveryProofFormSlotMismatch {
                    expected: expected_proof,
                    actual: params.delivery_proof_form,
                },
            );
        }
        let expected_recipient_pk = params.delivery_statement_form.recipient_public_key_form();
        if expected_recipient_pk != params.envelope_public_key_form {
            return Err(
                PublishStageDeclarationError::EnvelopePublicKeySlotMismatch {
                    expected: expected_recipient_pk,
                    actual: params.envelope_public_key_form,
                },
            );
        }
        let expected_envelope = params.delivery_statement_form.envelope_form();
        if expected_envelope != params.envelope_product_form {
            return Err(PublishStageDeclarationError::EnvelopeFormSlotMismatch {
                expected: expected_envelope,
                actual: params.envelope_product_form,
            });
        }
        let expected_pop_algebra = params.envelope_public_key_form.envelope_algebra();
        let actual_pop_algebra = params.pop_statement_form.envelope_algebra();
        if actual_pop_algebra != expected_pop_algebra {
            return Err(PublishStageDeclarationError::PopAlgebraSlotMismatch {
                expected: expected_pop_algebra,
                actual: actual_pop_algebra,
            });
        }
        if let Some(seed_form) = params.publisher_seed_form {
            validate_publisher_seed_form(seed_form)?;
        }
        Ok(Self {
            deployment_id_form: params.deployment_id_form,
            compatibility_statement_form: params.compatibility_statement_form,
            release_set_form: params.release_set_form,
            piece_geometry_form: params.piece_geometry_form,
            group_index_form: params.group_index_form,
            plaintext_root_form: params.plaintext_root_form,
            ciphertext_root_form: params.ciphertext_root_form,
            sidecar_root_form: params.sidecar_root_form,
            content_terms_form: params.content_terms_form,
            swarm_locator_form: params.swarm_locator_form,
            payment_asset_form: params.payment_asset_form,
            upstream_attestation_presence: params.upstream_attestation_presence,
            publisher_seed_form: params.publisher_seed_form,
            parameter_set_form: params.parameter_set_form,
            issuance_secret_form: params.issuance_secret_form,
            capsule_form: params.capsule_form,
            encapsulated_key_form: params.encapsulated_key_form,
            piece_group_key_form: params.piece_group_key_form,
            wrapped_piece_group_key_form: params.wrapped_piece_group_key_form,
            sidecar_entry_form: params.sidecar_entry_form,
            envelope_public_key_form: params.envelope_public_key_form,
            envelope_product_form: params.envelope_product_form,
            pop_statement_form: params.pop_statement_form,
            delivery_statement_form: params.delivery_statement_form,
            delivery_proof_form: params.delivery_proof_form,
            signed_intent_form: params.signed_intent_form,
            authority_proof_class: params.authority_proof_class,
            claim_voucher_form: params.claim_voucher_form,
            pq_key_commitment_form: params.pq_key_commitment_form,
            did_document_anchor_form: params.did_document_anchor_form,
            handshake_key_commitment_form: params.handshake_key_commitment_form,
        })
    }

    /// Returns the deployment-identifier slot form descriptor.
    #[must_use]
    pub const fn deployment_id_form(&self) -> DeploymentIdFormDescriptor {
        self.deployment_id_form
    }

    /// Returns the compatibility-statement slot form descriptor.
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Returns the release compatibility-set slot form descriptor.
    #[must_use]
    pub const fn release_set_form(&self) -> ReleaseCompatibilitySetFormDescriptor {
        self.release_set_form
    }

    /// Returns the piece-geometry slot form descriptor.
    #[must_use]
    pub const fn piece_geometry_form(&self) -> PieceGeometryForm {
        self.piece_geometry_form
    }

    /// Returns the piece-group index slot form descriptor.
    #[must_use]
    pub const fn group_index_form(&self) -> GroupIndexForm {
        self.group_index_form
    }

    /// Returns the plaintext Merkle root slot form descriptor.
    #[must_use]
    pub const fn plaintext_root_form(&self) -> MerkleRootForm {
        self.plaintext_root_form
    }

    /// Returns the ciphertext Merkle root slot form descriptor.
    #[must_use]
    pub const fn ciphertext_root_form(&self) -> MerkleRootForm {
        self.ciphertext_root_form
    }

    /// Returns the verification sidecar Merkle root slot form descriptor.
    #[must_use]
    pub const fn sidecar_root_form(&self) -> MerkleRootForm {
        self.sidecar_root_form
    }

    /// Returns the content-terms slot form descriptor.
    #[must_use]
    pub const fn content_terms_form(&self) -> ContentTermsFormDescriptor {
        self.content_terms_form
    }

    /// Returns the swarm-locator input slot form descriptor.
    #[must_use]
    pub const fn swarm_locator_form(&self) -> SwarmLocatorForm {
        self.swarm_locator_form
    }

    /// Returns the optional payment-asset slot form descriptor.
    #[must_use]
    pub const fn payment_asset_form(&self) -> Option<PaymentAssetIdFormDescriptor> {
        self.payment_asset_form
    }

    /// Returns the upstream attestation presence tag.
    #[must_use]
    pub const fn upstream_attestation_presence(&self) -> UpstreamAttestationPresence {
        self.upstream_attestation_presence
    }

    /// Returns the optional publisher derivation seed slot form descriptor.
    #[must_use]
    pub const fn publisher_seed_form(&self) -> Option<SecretFormDescriptor> {
        self.publisher_seed_form
    }

    /// Returns the parameter-set slot form descriptor.
    #[must_use]
    pub const fn parameter_set_form(&self) -> ParameterSetFormDescriptor {
        self.parameter_set_form
    }

    /// Returns the issuance-secret slot form descriptor.
    #[must_use]
    pub const fn issuance_secret_form(&self) -> IssuanceSecretFormDescriptor {
        self.issuance_secret_form
    }

    /// Returns the capsule slot form descriptor.
    #[must_use]
    pub const fn capsule_form(&self) -> CapsuleFormDescriptor {
        self.capsule_form
    }

    /// Returns the encapsulated-key slot form descriptor.
    #[must_use]
    pub const fn encapsulated_key_form(&self) -> EncapsulatedKeyFormDescriptor {
        self.encapsulated_key_form
    }

    /// Returns the piece-group symmetric key slot form descriptor.
    #[must_use]
    pub const fn piece_group_key_form(&self) -> PieceGroupKeyFormDescriptor {
        self.piece_group_key_form
    }

    /// Returns the wrapped piece-group key slot form descriptor.
    #[must_use]
    pub const fn wrapped_piece_group_key_form(&self) -> WrappedPieceGroupKeyFormDescriptor {
        self.wrapped_piece_group_key_form
    }

    /// Returns the header-sidecar entry slot form descriptor.
    #[must_use]
    pub const fn sidecar_entry_form(&self) -> SidecarEntryFormDescriptor {
        self.sidecar_entry_form
    }

    /// Returns the recipient envelope public-key slot form descriptor.
    #[must_use]
    pub const fn envelope_public_key_form(&self) -> EnvelopePublicKeyFormDescriptor {
        self.envelope_public_key_form
    }

    /// Returns the wrapped-credential envelope slot form descriptor.
    #[must_use]
    pub const fn envelope_product_form(&self) -> EnvelopeProductFormDescriptor {
        self.envelope_product_form
    }

    /// Returns the proof-of-possession statement slot form descriptor.
    #[must_use]
    pub const fn pop_statement_form(&self) -> PopStatementFormDescriptor {
        self.pop_statement_form
    }

    /// Returns the delivery-statement slot form descriptor.
    #[must_use]
    pub const fn delivery_statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.delivery_statement_form
    }

    /// Returns the delivery-proof slot form descriptor.
    #[must_use]
    pub const fn delivery_proof_form(&self) -> DeliveryProofFormDescriptor {
        self.delivery_proof_form
    }

    /// Returns the signed-intent slot form descriptor.
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the optional publisher authority claim-proof class.
    #[must_use]
    pub const fn authority_proof_class(&self) -> Option<ClaimProofClassIdentifier> {
        self.authority_proof_class
    }

    /// Returns the optional signed claim-voucher slot form descriptor.
    #[must_use]
    pub const fn claim_voucher_form(&self) -> Option<ClaimVoucherFormDescriptor> {
        self.claim_voucher_form
    }

    /// Returns the post-quantum key-commitment anchor slot form descriptor.
    #[must_use]
    pub const fn pq_key_commitment_form(&self) -> PqKeyCommitmentFormDescriptor {
        self.pq_key_commitment_form
    }

    /// Returns the DID document anchor slot form descriptor.
    #[must_use]
    pub const fn did_document_anchor_form(&self) -> DidDocumentAnchorFormDescriptor {
        self.did_document_anchor_form
    }

    /// Returns the handshake key-commitment slot form descriptor.
    #[must_use]
    pub const fn handshake_key_commitment_form(&self) -> HandshakeKeyCommitmentFormDescriptor {
        self.handshake_key_commitment_form
    }
}

impl PublishStageOutputInheritance {
    /// Constructs a [`PublishStageOutputInheritance`] directly from eight input-slot provenance roles.
    #[must_use]
    pub const fn from_params(params: PublishStageOutputInheritanceParams) -> Self {
        Self {
            hash_card_terms_source: params.hash_card_terms_source,
            hash_card_statement_source: params.hash_card_statement_source,
            hash_card_geometry_source: params.hash_card_geometry_source,
            hash_card_commitments_source: params.hash_card_commitments_source,
            hash_card_authority_source: params.hash_card_authority_source,
            sidecar_credential_source: params.sidecar_credential_source,
            locator_commitment_source: params.locator_commitment_source,
            delivery_envelope_source: params.delivery_envelope_source,
        }
    }

    /// Returns the input slot sourcing emitted hash-card content terms.
    #[must_use]
    pub const fn hash_card_terms_source(&self) -> PublishStageInputSlotRole {
        self.hash_card_terms_source
    }

    /// Returns the input slot sourcing emitted hash-card compatibility statement.
    #[must_use]
    pub const fn hash_card_statement_source(&self) -> PublishStageInputSlotRole {
        self.hash_card_statement_source
    }

    /// Returns the input slot sourcing emitted hash-card piece geometry.
    #[must_use]
    pub const fn hash_card_geometry_source(&self) -> PublishStageInputSlotRole {
        self.hash_card_geometry_source
    }

    /// Returns the input slot sourcing emitted hash-card Merkle commitments.
    #[must_use]
    pub const fn hash_card_commitments_source(&self) -> PublishStageInputSlotRole {
        self.hash_card_commitments_source
    }

    /// Returns the input slot sourcing emitted hash-card authority posture and proof.
    #[must_use]
    pub const fn hash_card_authority_source(&self) -> PublishStageInputSlotRole {
        self.hash_card_authority_source
    }

    /// Returns the input slot sourcing emitted header-sidecar credential form.
    #[must_use]
    pub const fn sidecar_credential_source(&self) -> PublishStageInputSlotRole {
        self.sidecar_credential_source
    }

    /// Returns the input slot sourcing emitted swarm-locator Merkle commitments.
    #[must_use]
    pub const fn locator_commitment_source(&self) -> PublishStageInputSlotRole {
        self.locator_commitment_source
    }

    /// Returns the input slot sourcing emitted delivery-statement envelope metadata.
    #[must_use]
    pub const fn delivery_envelope_source(&self) -> PublishStageInputSlotRole {
        self.delivery_envelope_source
    }
}

impl PublishStageOutputForms {
    /// Validates emitted locator scopes, delivery-proof parity, and sidecar credential parity (`PC-01`, `FF-09`, `R10`).
    pub fn try_new(
        params: PublishStageOutputFormsConstructorParams,
    ) -> PublishStageOutputFormsReturn {
        let ct_scope = params.ciphertext_locator_form.scope();
        if ct_scope != SwarmLocatorScope::DeploymentCiphertext {
            return Err(PublishStageDeclarationError::LocatorScopeMismatch {
                slot: PublishStageOutputSlotRole::CiphertextLocator,
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                actual_scope: ct_scope,
            });
        }
        let sc_scope = params.sidecar_locator_form.scope();
        if sc_scope != SwarmLocatorScope::DeploymentSidecar {
            return Err(PublishStageDeclarationError::LocatorScopeMismatch {
                slot: PublishStageOutputSlotRole::SidecarLocator,
                expected_scope: SwarmLocatorScope::DeploymentSidecar,
                actual_scope: sc_scope,
            });
        }
        let expected_proof = params.delivery_statement_form.expected_proof_form();
        if expected_proof != params.delivery_proof_form {
            return Err(
                PublishStageDeclarationError::DeliveryProofFormSlotMismatch {
                    expected: expected_proof,
                    actual: params.delivery_proof_form,
                },
            );
        }
        let expected_credential = params.delivery_statement_form.credential_form();
        let actual_credential = params.sidecar_entry_form.credential_form();
        if actual_credential != expected_credential {
            return Err(PublishStageDeclarationError::CredentialFormSlotMismatch {
                expected: expected_credential,
                actual: actual_credential,
            });
        }
        Ok(Self {
            hash_card_form: params.hash_card_form,
            sidecar_entry_form: params.sidecar_entry_form,
            ciphertext_locator_form: params.ciphertext_locator_form,
            sidecar_locator_form: params.sidecar_locator_form,
            delivery_statement_form: params.delivery_statement_form,
            delivery_proof_form: params.delivery_proof_form,
            outcome_record_version: params.outcome_record_version,
            output_slot_custody_mode: params.output_slot_custody_mode,
            inheritance: params.inheritance,
        })
    }

    /// Returns the emitted deployment hash-card form descriptor.
    #[must_use]
    pub const fn hash_card_form(&self) -> DeploymentHashCardFormDescriptor {
        self.hash_card_form
    }

    /// Returns the emitted header-sidecar entry form descriptor.
    #[must_use]
    pub const fn sidecar_entry_form(&self) -> SidecarEntryFormDescriptor {
        self.sidecar_entry_form
    }

    /// Returns the emitted ciphertext swarm-locator form descriptor.
    #[must_use]
    pub const fn ciphertext_locator_form(&self) -> SwarmLocatorForm {
        self.ciphertext_locator_form
    }

    /// Returns the emitted sidecar swarm-locator form descriptor.
    #[must_use]
    pub const fn sidecar_locator_form(&self) -> SwarmLocatorForm {
        self.sidecar_locator_form
    }

    /// Returns the emitted delivery-statement form descriptor.
    #[must_use]
    pub const fn delivery_statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.delivery_statement_form
    }

    /// Returns the emitted delivery-proof form descriptor.
    #[must_use]
    pub const fn delivery_proof_form(&self) -> DeliveryProofFormDescriptor {
        self.delivery_proof_form
    }

    /// Returns the retained settlement outcome-record schema version.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns the settled output-slot persistence custody mode.
    #[must_use]
    pub const fn output_slot_custody_mode(&self) -> OutputSlotCustodyMode {
        self.output_slot_custody_mode
    }

    /// Returns the explicit input-slot provenance record for inherited output properties.
    #[must_use]
    pub const fn inheritance(&self) -> PublishStageOutputInheritance {
        self.inheritance
    }
}
