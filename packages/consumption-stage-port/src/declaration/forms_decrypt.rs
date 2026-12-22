//! Closed bounded [`AttemptAuthorizationFormDescriptor`] and [`DecryptAndZeroizationFormDescriptor`] constructors and getters for [`super`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use super::forms::is_memory_only_decrypt_single_use_form;
use super::interface::{
    AttemptAuthorizationFormDescriptor, AttemptAuthorizationFormParams,
    AttemptAuthorizationFormReturn, ConsumptionDeclarationError,
    DecryptAndZeroizationFormDescriptor, DecryptAndZeroizationFormParams,
    DecryptAndZeroizationFormReturn,
};

const fn is_chain_pq(chain_forms: SuiteChainFormsIdentifier) -> bool {
    match chain_forms {
        SuiteChainFormsIdentifier::ChainPq => true,
        SuiteChainFormsIdentifier::Evm => false,
    }
}

const fn chain_admits_handshake_or_device_key_form(
    chain_forms: SuiteChainFormsIdentifier,
    key_form: HandshakeKeyCommitmentFormDescriptor,
) -> bool {
    match (chain_forms, key_form) {
        (
            SuiteChainFormsIdentifier::ChainPq,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        )
        | (
            SuiteChainFormsIdentifier::Evm,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ) => true,
        (
            SuiteChainFormsIdentifier::ChainPq,
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            | HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        )
        | (SuiteChainFormsIdentifier::Evm, HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner) => {
            false
        }
    }
}

impl AttemptAuthorizationFormDescriptor {
    /// Validates pricing tier, chain principal/entitlement widths, handshake/device key forms, and `Chain_PQ` proof requirements (`EC-03`, `EC-04`, `EC-05`, `XA-06`).
    pub fn try_new(params: AttemptAuthorizationFormParams) -> AttemptAuthorizationFormReturn {
        params
            .min_settlement_tier
            .validate_for_deployment_pricing(params.is_priced)
            .map_err(ConsumptionDeclarationError::DeploymentIdentity)?;
        let aligned = params.principal_form == params.chain_forms.principal_form()
            && params.entitlement_form == params.chain_forms.entitlement_form()
            && chain_admits_handshake_or_device_key_form(
                params.chain_forms,
                params.handshake_key_form,
            )
            && chain_admits_handshake_or_device_key_form(
                params.chain_forms,
                params.device_key_form,
            )
            && params.require_chain_pq_state_and_receipt_proofs == is_chain_pq(params.chain_forms);
        if !aligned {
            return Err(ConsumptionDeclarationError::AuthorizationFormInconsistent);
        }
        Ok(Self {
            chain_forms: params.chain_forms,
            principal_form: params.principal_form,
            entitlement_form: params.entitlement_form,
            interval_form: params.interval_form,
            handshake_key_form: params.handshake_key_form,
            device_key_form: params.device_key_form,
            min_settlement_tier: params.min_settlement_tier,
            is_priced: params.is_priced,
            require_chain_pq_state_and_receipt_proofs: params
                .require_chain_pq_state_and_receipt_proofs,
        })
    }

    /// Returns the settlement chain-forms profile identifier.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the principal identifier form descriptor.
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_form
    }

    /// Returns the entitlement identifier form descriptor.
    #[must_use]
    pub const fn entitlement_form(&self) -> EntitlementIdFormDescriptor {
        self.entitlement_form
    }

    /// Returns the interval index form descriptor.
    #[must_use]
    pub const fn interval_form(&self) -> IntervalIndexFormDescriptor {
        self.interval_form
    }

    /// Returns the bound handshake-key commitment form descriptor.
    #[must_use]
    pub const fn handshake_key_form(&self) -> HandshakeKeyCommitmentFormDescriptor {
        self.handshake_key_form
    }

    /// Returns the device-key commitment form descriptor.
    #[must_use]
    pub const fn device_key_form(&self) -> HandshakeKeyCommitmentFormDescriptor {
        self.device_key_form
    }

    /// Returns the declared minimum settlement tier.
    #[must_use]
    pub const fn min_settlement_tier(&self) -> SettlementTierIdentifier {
        self.min_settlement_tier
    }

    /// Returns whether the deployment is priced.
    #[must_use]
    pub const fn is_priced(&self) -> bool {
        self.is_priced
    }

    /// Returns whether `Chain_PQ` `ct_getProof` and `receipts_root_64B` proofs are mandatory.
    #[must_use]
    pub const fn require_chain_pq_state_and_receipt_proofs(&self) -> bool {
        self.require_chain_pq_state_and_receipt_proofs
    }
}

impl DecryptAndZeroizationFormDescriptor {
    /// Validates recipient-only envelope algebras, `MemoryOnly` single-use decrypt form, `HARD`-tier zeroization, and suite/wrap/counter-layout alignment (`EC-06`, `EC-07`, `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`).
    pub fn try_new(params: DecryptAndZeroizationFormParams) -> DecryptAndZeroizationFormReturn {
        let env_algebra = params.envelope_form.envelope_algebra();
        if env_algebra.is_pairwise_device_pairing_algebra() {
            return Err(
                ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused {
                    algebra: env_algebra,
                },
            );
        }
        let sk_algebra = params.envelope_secret_key_form.envelope_algebra();
        if sk_algebra.is_pairwise_device_pairing_algebra() {
            return Err(
                ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused {
                    algebra: sk_algebra,
                },
            );
        }
        if !is_memory_only_decrypt_single_use_form(params.single_use_decrypt_input_form) {
            return Err(
                ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
                    actual_form: params.single_use_decrypt_input_form,
                },
            );
        }
        if params.zeroization_tier != SettlementTierIdentifier::Hard {
            return Err(ConsumptionDeclarationError::ZeroizationTierMustBeHard {
                actual_tier: params.zeroization_tier,
            });
        }
        if params.stop_attempts_tier > SettlementTierIdentifier::Hard {
            return Err(ConsumptionDeclarationError::StopAttemptsTierExceedsHard {
                actual_tier: params.stop_attempts_tier,
            });
        }
        let expected_envelope_form =
            EnvelopeProductFormDescriptor::from_credential_form(params.credential_form);
        let expected_sk_form = EnvelopeSecretKeyFormDescriptor::from_algebra(
            expected_envelope_form.envelope_algebra(),
        );
        let aligned = params.envelope_form == expected_envelope_form
            && params.envelope_secret_key_form == expected_sk_form
            && params.envelope_secret_key_form.custody_class()
                == SecretCustodyClass::CustodyProtected
            && params.parameter_set_form.credential_form() == params.credential_form
            && params.credential_product_form.credential_form() == params.credential_form
            && params.capsule_form.credential_form() == params.credential_form
            && params.encapsulated_key_form.credential_form() == params.credential_form
            && params
                .wrapped_key_form
                .wrap_suite()
                .admits_credential_form(params.credential_form)
            && params.wrapped_key_form.counter_layout()
                == params.piece_group_key_form.counter_layout();
        if !aligned {
            return Err(ConsumptionDeclarationError::DecryptFormInconsistent);
        }
        Ok(Self {
            credential_form: params.credential_form,
            envelope_form: params.envelope_form,
            envelope_secret_key_form: params.envelope_secret_key_form,
            parameter_set_form: params.parameter_set_form,
            credential_product_form: params.credential_product_form,
            capsule_form: params.capsule_form,
            encapsulated_key_form: params.encapsulated_key_form,
            piece_group_key_form: params.piece_group_key_form,
            wrapped_key_form: params.wrapped_key_form,
            single_use_decrypt_input_form: params.single_use_decrypt_input_form,
            stop_attempts_tier: params.stop_attempts_tier,
            zeroization_tier: params.zeroization_tier,
        })
    }

    /// Returns the credential-KEM form identifier.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }

    /// Returns the recipient credential-envelope form descriptor.
    #[must_use]
    pub const fn envelope_form(&self) -> EnvelopeProductFormDescriptor {
        self.envelope_form
    }

    /// Returns the recipient envelope secret-key form descriptor.
    #[must_use]
    pub const fn envelope_secret_key_form(&self) -> EnvelopeSecretKeyFormDescriptor {
        self.envelope_secret_key_form
    }

    /// Returns the parameter-set form descriptor.
    #[must_use]
    pub const fn parameter_set_form(&self) -> ParameterSetFormDescriptor {
        self.parameter_set_form
    }

    /// Returns the credential product form descriptor.
    #[must_use]
    pub const fn credential_product_form(&self) -> CredentialProductFormDescriptor {
        self.credential_product_form
    }

    /// Returns the capsule form descriptor.
    #[must_use]
    pub const fn capsule_form(&self) -> CapsuleFormDescriptor {
        self.capsule_form
    }

    /// Returns the encapsulated-key form descriptor.
    #[must_use]
    pub const fn encapsulated_key_form(&self) -> EncapsulatedKeyFormDescriptor {
        self.encapsulated_key_form
    }

    /// Returns the piece-group symmetric key form descriptor.
    #[must_use]
    pub const fn piece_group_key_form(&self) -> PieceGroupKeyFormDescriptor {
        self.piece_group_key_form
    }

    /// Returns the wrapped piece-group key form descriptor.
    #[must_use]
    pub const fn wrapped_key_form(&self) -> WrappedPieceGroupKeyFormDescriptor {
        self.wrapped_key_form
    }

    /// Returns the strictly `MemoryOnly` single-use decrypt input form descriptor.
    #[must_use]
    pub const fn single_use_decrypt_input_form(&self) -> SingleUseFormDescriptor {
        self.single_use_decrypt_input_form
    }

    /// Returns the attempt-stop settlement tier (`<= Hard`).
    #[must_use]
    pub const fn stop_attempts_tier(&self) -> SettlementTierIdentifier {
        self.stop_attempts_tier
    }

    /// Returns the decrypt-material destruction settlement tier (`Hard`).
    #[must_use]
    pub const fn zeroization_tier(&self) -> SettlementTierIdentifier {
        self.zeroization_tier
    }
}
