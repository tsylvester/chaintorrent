//! Validated constructors and read-only accessors for escrow KEM/delivery and registration/seeding input slot forms in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use super::interface_error::FirstFinderStageDeclarationError;
use super::interface_forms::{
    EscrowKemAndDeliveryInputForm, EscrowKemAndDeliveryInputFormConstructorParams,
    EscrowKemAndDeliveryInputFormReturn, RegistrationAndSeedingInputForm,
    RegistrationAndSeedingInputFormConstructorParams, RegistrationAndSeedingInputFormReturn,
};

impl EscrowKemAndDeliveryInputForm {
    /// Validates and constructs an [`EscrowKemAndDeliveryInputForm`] (`FF-04`, `FF-06`, `FF-07`, `CR-05`).
    pub fn try_new(
        params: EscrowKemAndDeliveryInputFormConstructorParams,
    ) -> EscrowKemAndDeliveryInputFormReturn {
        let actual_scope = params.parameter_set_form.identity_scope();
        if actual_scope != IdentityScope::Asset {
            return Err(
                FirstFinderStageDeclarationError::NonAssetEscrowIdentityScope { actual_scope },
            );
        }

        if params.issuance_secret_custody_form.scope() != SingleUseScope::AssetScope
            || params.issuance_secret_custody_form.material_kind()
                != Some(SecretMaterialKind::IssuanceSecret)
            || params.issuance_secret_custody_form.custody_class()
                != Some(SecretCustodyClass::CustodyProtected)
        {
            return Err(
                FirstFinderStageDeclarationError::NonCustodyProtectedIssuanceSecret {
                    actual_form: params.issuance_secret_custody_form,
                },
            );
        }

        let credential_form = params.parameter_set_form.credential_form();
        for mismatched_form in [
            params.issuance_secret_form.credential_form(),
            params.credential_product_form.credential_form(),
            params.reissue_witness_form.credential_form(),
            params.capsule_form.credential_form(),
            params.encapsulated_key_form.credential_form(),
            params.sidecar_entry_form.credential_form(),
            params.self_grant_statement_form.credential_form(),
        ] {
            if mismatched_form != credential_form {
                return Err(
                    FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                        parameter_set_form: credential_form,
                        mismatched_form,
                    },
                );
            }
        }

        let actual_origin = params.reissue_witness_form.witness_origin();
        if actual_origin != WitnessOrigin::MintIssuance {
            return Err(FirstFinderStageDeclarationError::NonMintWitnessOrigin { actual_origin });
        }

        let wrapped_key_suite = params.wrapped_piece_group_key_form.wrap_suite();
        let sidecar_suite = params.sidecar_entry_form.wrap_suite();
        if wrapped_key_suite != sidecar_suite
            || !sidecar_suite.admits_credential_form(credential_form)
        {
            return Err(
                FirstFinderStageDeclarationError::IncompatibleSidecarWrapSuite {
                    credential_form,
                    wrap_suite: wrapped_key_suite,
                },
            );
        }

        let expected_pk_form = EnvelopePublicKeyFormDescriptor::from_algebra(
            EnvelopeAlgebraIdentifier::for_credential_form(credential_form),
        );
        if params.finder_envelope_public_key_form != expected_pk_form {
            return Err(
                FirstFinderStageDeclarationError::IncompatibleFinderEnvelopePublicKeyForm {
                    expected_form: expected_pk_form,
                    actual_form: params.finder_envelope_public_key_form,
                },
            );
        }

        let expected_envelope_form =
            EnvelopeProductFormDescriptor::from_credential_form(credential_form);
        if params.self_grant_envelope_form != expected_envelope_form {
            return Err(
                FirstFinderStageDeclarationError::IncompatibleSelfGrantEnvelopeForm {
                    expected_form: expected_envelope_form,
                    actual_form: params.self_grant_envelope_form,
                },
            );
        }

        if params.self_grant_wrap_coins_form.envelope_form() != params.self_grant_envelope_form {
            return Err(
                FirstFinderStageDeclarationError::IncompatibleEnvelopeOrWrapCoinsForm {
                    envelope_form: params.self_grant_envelope_form,
                    wrap_coins_form: params.self_grant_wrap_coins_form,
                },
            );
        }

        if !params
            .self_grant_statement_form
            .admits_purpose(DeliveryPurpose::Mint)
        {
            return Err(
                FirstFinderStageDeclarationError::SelfGrantStatementRefusesMint {
                    statement_form: params.self_grant_statement_form,
                },
            );
        }

        let expected_proof_form = params.self_grant_statement_form.expected_proof_form();
        if params.self_grant_proof_form != expected_proof_form {
            return Err(
                FirstFinderStageDeclarationError::IncompatibleSelfGrantDeliveryForm {
                    expected_proof_form,
                    actual_proof_form: params.self_grant_proof_form,
                },
            );
        }

        if params.self_grant_interval_form != IntervalIndexFormDescriptor::GenesisZero {
            return Err(
                FirstFinderStageDeclarationError::NonGenesisSelfGrantIntervalForm {
                    actual_form: params.self_grant_interval_form,
                },
            );
        }

        Ok(Self {
            parameter_set_form: params.parameter_set_form,
            issuance_secret_form: params.issuance_secret_form,
            issuance_secret_custody_form: params.issuance_secret_custody_form,
            credential_product_form: params.credential_product_form,
            reissue_witness_form: params.reissue_witness_form,
            capsule_form: params.capsule_form,
            encapsulated_key_form: params.encapsulated_key_form,
            wrapped_piece_group_key_form: params.wrapped_piece_group_key_form,
            sidecar_entry_form: params.sidecar_entry_form,
            finder_envelope_public_key_form: params.finder_envelope_public_key_form,
            self_grant_envelope_form: params.self_grant_envelope_form,
            self_grant_wrap_coins_form: params.self_grant_wrap_coins_form,
            self_grant_statement_form: params.self_grant_statement_form,
            self_grant_proof_form: params.self_grant_proof_form,
            self_grant_interval_form: params.self_grant_interval_form,
        })
    }

    /// Returns the asset-scoped parameter-set form descriptor.
    #[must_use]
    pub const fn parameter_set_form(self) -> ParameterSetFormDescriptor {
        self.parameter_set_form
    }

    /// Returns the escrow issuance-secret form descriptor.
    #[must_use]
    pub const fn issuance_secret_form(self) -> IssuanceSecretFormDescriptor {
        self.issuance_secret_form
    }

    /// Returns the `AssetScoped` `CustodyProtected` issuance-secret single-use form descriptor.
    #[must_use]
    pub const fn issuance_secret_custody_form(self) -> SingleUseFormDescriptor {
        self.issuance_secret_custody_form
    }

    /// Returns the credential product form descriptor.
    #[must_use]
    pub const fn credential_product_form(self) -> CredentialProductFormDescriptor {
        self.credential_product_form
    }

    /// Returns the mint reissue-witness form descriptor.
    #[must_use]
    pub const fn reissue_witness_form(self) -> ReissueWitnessFormDescriptor {
        self.reissue_witness_form
    }

    /// Returns the KEM capsule form descriptor.
    #[must_use]
    pub const fn capsule_form(self) -> CapsuleFormDescriptor {
        self.capsule_form
    }

    /// Returns the encapsulated-key form descriptor.
    #[must_use]
    pub const fn encapsulated_key_form(self) -> EncapsulatedKeyFormDescriptor {
        self.encapsulated_key_form
    }

    /// Returns the wrapped piece-group key form descriptor.
    #[must_use]
    pub const fn wrapped_piece_group_key_form(self) -> WrappedPieceGroupKeyFormDescriptor {
        self.wrapped_piece_group_key_form
    }

    /// Returns the header-sidecar entry form descriptor.
    #[must_use]
    pub const fn sidecar_entry_form(self) -> SidecarEntryFormDescriptor {
        self.sidecar_entry_form
    }

    /// Returns the finder recipient envelope public-key form descriptor.
    #[must_use]
    pub const fn finder_envelope_public_key_form(self) -> EnvelopePublicKeyFormDescriptor {
        self.finder_envelope_public_key_form
    }

    /// Returns the self-grant credential envelope form descriptor.
    #[must_use]
    pub const fn self_grant_envelope_form(self) -> EnvelopeProductFormDescriptor {
        self.self_grant_envelope_form
    }

    /// Returns the self-grant wrap-coins form descriptor.
    #[must_use]
    pub const fn self_grant_wrap_coins_form(self) -> WrapCoinsFormDescriptor {
        self.self_grant_wrap_coins_form
    }

    /// Returns the self-grant delivery-statement form descriptor.
    #[must_use]
    pub const fn self_grant_statement_form(self) -> DeliveryStatementFormDescriptor {
        self.self_grant_statement_form
    }

    /// Returns the self-grant delivery-proof form descriptor.
    #[must_use]
    pub const fn self_grant_proof_form(self) -> DeliveryProofFormDescriptor {
        self.self_grant_proof_form
    }

    /// Returns the self-grant genesis interval form descriptor.
    #[must_use]
    pub const fn self_grant_interval_form(self) -> IntervalIndexFormDescriptor {
        self.self_grant_interval_form
    }
}

impl RegistrationAndSeedingInputForm {
    /// Validates and constructs a [`RegistrationAndSeedingInputForm`] (`FF-03`, `FF-05`, `FF-06`, `FF-07`, `FF-08`).
    pub fn try_new(
        params: RegistrationAndSeedingInputFormConstructorParams,
    ) -> RegistrationAndSeedingInputFormReturn {
        if params.authority_posture != DeploymentAuthorityPosture::FirstFinderEscrow {
            return Err(
                FirstFinderStageDeclarationError::NonEscrowAuthorityPosture {
                    actual_posture: params.authority_posture,
                },
            );
        }

        if params.hash_card_form != DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic {
            return Err(FirstFinderStageDeclarationError::NonEscrowHashCardForm {
                actual_form: params.hash_card_form,
            });
        }

        if params.content_terms_form != ContentTermsFormDescriptor::RightsHolder
            || !params
                .hash_card_form
                .admits_content_terms_form(params.content_terms_form)
        {
            return Err(
                FirstFinderStageDeclarationError::DisallowedEscrowContentTermsForm {
                    actual_form: params.content_terms_form,
                },
            );
        }

        if params.authority_pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
            return Err(FirstFinderStageDeclarationError::NonInitialPqAnchorForm {
                actual_form: params.authority_pq_anchor_form,
            });
        }

        let actual_principal_form = params.signed_intent_form.principal_form();
        if actual_principal_form != params.principal_form {
            return Err(
                FirstFinderStageDeclarationError::SignedIntentPrincipalFormMismatch {
                    expected_principal_form: params.principal_form,
                    actual_principal_form,
                },
            );
        }

        let expected_namespace = params.signed_intent_form.caip2_namespace();
        if params.caip2_namespace != expected_namespace {
            return Err(FirstFinderStageDeclarationError::Caip2NamespaceMismatch {
                expected_namespace,
                actual_namespace: params.caip2_namespace,
            });
        }

        if params.ciphertext_locator_form.scope() != SwarmLocatorScope::DeploymentCiphertext {
            return Err(FirstFinderStageDeclarationError::InvalidSwarmLocatorScope {
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                actual_form: params.ciphertext_locator_form,
            });
        }

        if params.sidecar_locator_form.scope() != SwarmLocatorScope::DeploymentSidecar {
            return Err(FirstFinderStageDeclarationError::InvalidSwarmLocatorScope {
                expected_scope: SwarmLocatorScope::DeploymentSidecar,
                actual_form: params.sidecar_locator_form,
            });
        }

        let ciphertext_scheme = params.ciphertext_locator_form.scheme_id();
        let sidecar_scheme = params.sidecar_locator_form.scheme_id();
        if ciphertext_scheme != sidecar_scheme {
            return Err(
                FirstFinderStageDeclarationError::SwarmLocatorSchemeDisagreement {
                    ciphertext_scheme,
                    sidecar_scheme,
                },
            );
        }

        if params.idempotency_scope != ExecutionIdempotencyScopeKind::StageExecution {
            return Err(
                FirstFinderStageDeclarationError::NonStageExecutionIdempotencyScope {
                    actual_scope: params.idempotency_scope,
                },
            );
        }

        Ok(Self {
            authority_posture: params.authority_posture,
            hash_card_form: params.hash_card_form,
            suite_id_form: params.suite_id_form,
            parameter_set_digest_form: params.parameter_set_digest_form,
            principal_form: params.principal_form,
            entitlement_form: params.entitlement_form,
            min_settlement_tier: params.min_settlement_tier,
            content_terms_form: params.content_terms_form,
            handshake_key_commitment_form: params.handshake_key_commitment_form,
            authority_pq_anchor_form: params.authority_pq_anchor_form,
            signed_intent_form: params.signed_intent_form,
            caip2_namespace: params.caip2_namespace,
            ciphertext_locator_form: params.ciphertext_locator_form,
            sidecar_locator_form: params.sidecar_locator_form,
            idempotency_scope: params.idempotency_scope,
            outcome_record_version: params.outcome_record_version,
            output_slot_custody_mode: params.output_slot_custody_mode,
        })
    }

    /// Returns the deployment authority posture.
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        self.authority_posture
    }

    /// Returns the deployment hash-card form descriptor.
    #[must_use]
    pub const fn hash_card_form(self) -> DeploymentHashCardFormDescriptor {
        self.hash_card_form
    }

    /// Returns the compatibility-suite identifier form descriptor.
    #[must_use]
    pub const fn suite_id_form(self) -> CompatibilitySuiteIdFormDescriptor {
        self.suite_id_form
    }

    /// Returns the parameter-set digest form descriptor.
    #[must_use]
    pub const fn parameter_set_digest_form(self) -> ParameterSetDigestFormDescriptor {
        self.parameter_set_digest_form
    }

    /// Returns the principal identifier form descriptor.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.principal_form
    }

    /// Returns the entitlement identifier form descriptor.
    #[must_use]
    pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor {
        self.entitlement_form
    }

    /// Returns the minimum settlement finality tier.
    #[must_use]
    pub const fn min_settlement_tier(self) -> SettlementTierIdentifier {
        self.min_settlement_tier
    }

    /// Returns the content-terms form descriptor.
    #[must_use]
    pub const fn content_terms_form(self) -> ContentTermsFormDescriptor {
        self.content_terms_form
    }

    /// Returns the handshake key-commitment form descriptor.
    #[must_use]
    pub const fn handshake_key_commitment_form(self) -> HandshakeKeyCommitmentFormDescriptor {
        self.handshake_key_commitment_form
    }

    /// Returns the authority post-quantum anchor form descriptor.
    #[must_use]
    pub const fn authority_pq_anchor_form(self) -> PqKeyCommitmentFormDescriptor {
        self.authority_pq_anchor_form
    }

    /// Returns the signed-intent form descriptor.
    #[must_use]
    pub const fn signed_intent_form(self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the `CAIP-2` chain namespace.
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        self.caip2_namespace
    }

    /// Returns the ciphertext swarm locator form descriptor.
    #[must_use]
    pub const fn ciphertext_locator_form(self) -> SwarmLocatorForm {
        self.ciphertext_locator_form
    }

    /// Returns the sidecar swarm locator form descriptor.
    #[must_use]
    pub const fn sidecar_locator_form(self) -> SwarmLocatorForm {
        self.sidecar_locator_form
    }

    /// Returns the durable execution idempotency scope.
    #[must_use]
    pub const fn idempotency_scope(self) -> ExecutionIdempotencyScopeKind {
        self.idempotency_scope
    }

    /// Returns the durable settlement outcome record version.
    #[must_use]
    pub const fn outcome_record_version(self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns the durable output-slot custody mode.
    #[must_use]
    pub const fn output_slot_custody_mode(self) -> OutputSlotCustodyMode {
        self.output_slot_custody_mode
    }
}
