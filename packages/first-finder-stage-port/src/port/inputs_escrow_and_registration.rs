//! Validated constructor, read-only accessors, form projection, and move destructuring for [`EscrowKemAndDeliveryInput`] in [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, SidecarEntryProduct, WrappedPieceGroupKeyProduct,
};
use protocol_products::credential_forms::{
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialProduct, IdentityScope,
    IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
    ParameterSetProduct, ReissueWitnessProduct, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct,
};
use protocol_products::deployment_identity::{IntervalIndex, IntervalIndexFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, WrapCoinsFormDescriptor, WrapCoinsProduct,
};

use crate::declaration::{
    EscrowKemAndDeliveryInputForm, EscrowKemAndDeliveryInputFormConstructorParams,
};
use crate::error::{
    NonEmptyRecoveredEncapsulatedKeys, NonEmptyRecoveredEncapsulatedKeysConstructorParams,
};

use super::interface_error::FirstFinderStagePortValidationError;
use super::interface_identifiers::MAX_BOOTSTRAP_SIDECAR_ENTRIES;
use super::interface_inputs::{
    EscrowKemAndDeliveryInput, EscrowKemAndDeliveryInputConstructorParams,
    EscrowKemAndDeliveryInputParts, EscrowKemAndDeliveryInputReturn,
};

impl EscrowKemAndDeliveryInput {
    /// Validates and constructs a move-only [`EscrowKemAndDeliveryInput`] (`FF-04`, `FF-06`, `FF-07`, `CR-05`).
    pub fn try_new(
        params: EscrowKemAndDeliveryInputConstructorParams,
    ) -> EscrowKemAndDeliveryInputReturn {
        let parameter_set_form = params.parameter_set.form_descriptor();
        let actual_scope = parameter_set_form.identity_scope();
        if actual_scope != IdentityScope::Asset {
            return Err(
                FirstFinderStagePortValidationError::NonAssetEscrowParameterSet { actual_scope },
            );
        }

        let expected_form = parameter_set_form.credential_form();
        for actual_form in [
            params.issuance_secret.form_descriptor().credential_form(),
            params
                .self_grant_credential
                .form_descriptor()
                .credential_form(),
            params
                .mint_reissue_witness
                .form_descriptor()
                .credential_form(),
            params
                .self_grant_statement
                .form_descriptor()
                .credential_form(),
        ] {
            if actual_form != expected_form {
                return Err(
                    FirstFinderStagePortValidationError::EscrowCredentialFormDisagreement {
                        expected_form,
                        actual_form,
                    },
                );
            }
        }

        let actual_origin = params
            .mint_reissue_witness
            .form_descriptor()
            .witness_origin();
        if actual_origin != WitnessOrigin::MintIssuance {
            return Err(FirstFinderStagePortValidationError::NonMintReissueWitness {
                actual_origin,
            });
        }

        let encapsulated_keys = NonEmptyRecoveredEncapsulatedKeys::try_new(
            NonEmptyRecoveredEncapsulatedKeysConstructorParams {
                encapsulated_keys: params.encapsulated_keys,
            },
        )
        .map_err(|err| FirstFinderStagePortValidationError::ErrorValidation(Box::new(err)))?;

        for actual_count in [
            params.capsules.len(),
            params.wrapped_piece_group_keys.len(),
            params.sidecar_entries.len(),
        ] {
            if actual_count == 0 || actual_count > MAX_BOOTSTRAP_SIDECAR_ENTRIES {
                return Err(
                    FirstFinderStagePortValidationError::SidecarCollectionOutOfBounds {
                        actual_count,
                        max_count: MAX_BOOTSTRAP_SIDECAR_ENTRIES,
                    },
                );
            }
        }
        let capsule_count = params.capsules.len();
        let encapsulated_key_count = encapsulated_keys.len();
        let wrapped_key_count = params.wrapped_piece_group_keys.len();
        let sidecar_entry_count = params.sidecar_entries.len();
        if capsule_count != encapsulated_key_count
            || wrapped_key_count != encapsulated_key_count
            || sidecar_entry_count != encapsulated_key_count
        {
            return Err(
                FirstFinderStagePortValidationError::SidecarCollectionArityDisagreement {
                    capsule_count,
                    encapsulated_key_count,
                    wrapped_key_count,
                    sidecar_entry_count,
                },
            );
        }

        for capsule in &params.capsules {
            let actual_form = capsule.form_descriptor().credential_form();
            if actual_form != expected_form {
                return Err(
                    FirstFinderStagePortValidationError::EscrowCredentialFormDisagreement {
                        expected_form,
                        actual_form,
                    },
                );
            }
        }
        for enc_key in encapsulated_keys.as_slice() {
            let actual_form = enc_key.form_descriptor().credential_form();
            if actual_form != expected_form {
                return Err(
                    FirstFinderStagePortValidationError::EscrowCredentialFormDisagreement {
                        expected_form,
                        actual_form,
                    },
                );
            }
        }
        for sidecar_entry in &params.sidecar_entries {
            let actual_form = sidecar_entry.form_descriptor().credential_form();
            if actual_form != expected_form {
                return Err(
                    FirstFinderStagePortValidationError::EscrowCredentialFormDisagreement {
                        expected_form,
                        actual_form,
                    },
                );
            }
        }

        let (
            Some(first_capsule),
            Some(first_enc_key),
            Some(first_wrapped_key),
            Some(first_sidecar_entry),
        ) = (
            params.capsules.first(),
            encapsulated_keys.as_slice().first(),
            params.wrapped_piece_group_keys.first(),
            params.sidecar_entries.first(),
        )
        else {
            return Err(
                FirstFinderStagePortValidationError::SidecarCollectionOutOfBounds {
                    actual_count: 0,
                    max_count: MAX_BOOTSTRAP_SIDECAR_ENTRIES,
                },
            );
        };

        let expected_suite = first_wrapped_key.form_descriptor().wrap_suite();
        let expected_layout = first_wrapped_key.form_descriptor().counter_layout();
        for wrapped_key in &params.wrapped_piece_group_keys {
            let actual_suite = wrapped_key.form_descriptor().wrap_suite();
            if actual_suite != expected_suite {
                return Err(
                    FirstFinderStagePortValidationError::SidecarWrapSuiteDisagreement {
                        expected_suite,
                        actual_suite,
                    },
                );
            }
            let actual_layout = wrapped_key.form_descriptor().counter_layout();
            if actual_layout != expected_layout {
                return Err(
                    FirstFinderStagePortValidationError::WrappedPieceGroupKeyCounterLayoutDisagreement {
                        expected_layout,
                        actual_layout,
                    },
                );
            }
        }
        for sidecar_entry in &params.sidecar_entries {
            let actual_suite = sidecar_entry.form_descriptor().wrap_suite();
            if actual_suite != expected_suite {
                return Err(
                    FirstFinderStagePortValidationError::SidecarWrapSuiteDisagreement {
                        expected_suite,
                        actual_suite,
                    },
                );
            }
        }
        if !expected_suite.admits_credential_form(expected_form) {
            return Err(
                FirstFinderStagePortValidationError::IncompatibleSidecarWrapSuite {
                    credential_form: expected_form,
                    wrap_suite: expected_suite,
                },
            );
        }

        let statement_form = params.self_grant_statement.form_descriptor();
        let pk_form = params.finder_envelope_public_key.form_descriptor();
        let envelope_form = params.self_grant_envelope.form_descriptor();
        let wrap_coins_form = params.self_grant_wrap_coins.form_descriptor();
        if pk_form != statement_form.recipient_public_key_form()
            || envelope_form != statement_form.envelope_form()
            || wrap_coins_form != WrapCoinsFormDescriptor::from_envelope_form(envelope_form)
        {
            return Err(FirstFinderStagePortValidationError::IncompatibleSelfGrantEnvelopeOrCoins);
        }
        if !statement_form.admits_purpose(DeliveryPurpose::Mint) {
            return Err(
                FirstFinderStagePortValidationError::SelfGrantStatementRefusesMint {
                    statement_form,
                },
            );
        }
        let expected_proof_form = statement_form.expected_proof_form();
        let actual_proof_form = params.self_grant_proof.form_descriptor();
        if actual_proof_form != expected_proof_form {
            return Err(
                FirstFinderStagePortValidationError::IncompatibleSelfGrantDelivery {
                    expected_proof_form,
                    actual_proof_form,
                },
            );
        }

        let interval_form = params.self_grant_interval.form_descriptor();
        if interval_form != IntervalIndexFormDescriptor::GenesisZero {
            return Err(
                FirstFinderStagePortValidationError::NonGenesisSelfGrantInterval {
                    actual_form: interval_form,
                },
            );
        }

        let issuance_secret_form = params.issuance_secret.form_descriptor();
        let issuance_secret_bytes = match issuance_secret_form {
            IssuanceSecretFormDescriptor::C12MpCat5Asset
            | IssuanceSecretFormDescriptor::C12MpCat3Asset => {
                MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES
            }
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
            | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
            | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
            | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
                BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES
            }
            IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
                MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES
            }
        };
        let issuance_secret_custody_form = issuance_secret_form
            .identity_scope()
            .to_single_use_form_descriptor(SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: issuance_secret_bytes,
            });

        let form_descriptor = EscrowKemAndDeliveryInputForm::try_new(
            EscrowKemAndDeliveryInputFormConstructorParams {
                parameter_set_form,
                issuance_secret_form,
                issuance_secret_custody_form,
                credential_product_form: params.self_grant_credential.form_descriptor(),
                reissue_witness_form: params.mint_reissue_witness.form_descriptor(),
                capsule_form: first_capsule.form_descriptor(),
                encapsulated_key_form: first_enc_key.form_descriptor(),
                wrapped_piece_group_key_form: first_wrapped_key.form_descriptor(),
                sidecar_entry_form: first_sidecar_entry.form_descriptor(),
                finder_envelope_public_key_form: pk_form,
                self_grant_envelope_form: envelope_form,
                self_grant_wrap_coins_form: wrap_coins_form,
                self_grant_statement_form: statement_form,
                self_grant_proof_form: actual_proof_form,
                self_grant_interval_form: interval_form,
            },
        )
        .map_err(|err| FirstFinderStagePortValidationError::Declaration(Box::new(err)))?;

        Ok(Self {
            parameter_set: params.parameter_set,
            issuance_secret: params.issuance_secret,
            self_grant_credential: params.self_grant_credential,
            mint_reissue_witness: params.mint_reissue_witness,
            capsules: params.capsules,
            encapsulated_keys,
            wrapped_piece_group_keys: params.wrapped_piece_group_keys,
            sidecar_entries: params.sidecar_entries,
            finder_envelope_public_key: params.finder_envelope_public_key,
            self_grant_envelope: params.self_grant_envelope,
            self_grant_wrap_coins: params.self_grant_wrap_coins,
            self_grant_statement: params.self_grant_statement,
            self_grant_proof: params.self_grant_proof,
            self_grant_interval: params.self_grant_interval,
            form_descriptor,
        })
    }

    /// Borrows the asset-scoped escrow parameter set.
    #[must_use]
    pub const fn parameter_set(&self) -> &ParameterSetProduct {
        &self.parameter_set
    }

    /// Borrows the move-only escrow issuance secret.
    #[must_use]
    pub const fn issuance_secret(&self) -> &IssuanceSecretProduct {
        &self.issuance_secret
    }

    /// Borrows the finder self-grant credential.
    #[must_use]
    pub const fn self_grant_credential(&self) -> &CredentialProduct {
        &self.self_grant_credential
    }

    /// Borrows the move-only mint reissue witness.
    #[must_use]
    pub const fn mint_reissue_witness(&self) -> &ReissueWitnessProduct {
        &self.mint_reissue_witness
    }

    /// Borrows the per-group KEM capsules.
    #[must_use]
    pub fn capsules(&self) -> &[CapsuleProduct] {
        self.capsules.as_slice()
    }

    /// Borrows the validated non-empty move-only encapsulated keys.
    #[must_use]
    pub const fn encapsulated_keys(&self) -> &NonEmptyRecoveredEncapsulatedKeys {
        &self.encapsulated_keys
    }

    /// Borrows the per-group wrapped piece-group keys.
    #[must_use]
    pub fn wrapped_piece_group_keys(&self) -> &[WrappedPieceGroupKeyProduct] {
        self.wrapped_piece_group_keys.as_slice()
    }

    /// Borrows the per-group sidecar entries.
    #[must_use]
    pub fn sidecar_entries(&self) -> &[SidecarEntryProduct] {
        self.sidecar_entries.as_slice()
    }

    /// Borrows the finder recipient envelope public key.
    #[must_use]
    pub const fn finder_envelope_public_key(&self) -> &EnvelopePublicKeyProduct {
        &self.finder_envelope_public_key
    }

    /// Borrows the self-grant credential envelope.
    #[must_use]
    pub const fn self_grant_envelope(&self) -> &EnvelopeProduct {
        &self.self_grant_envelope
    }

    /// Borrows the move-only self-grant wrap coins.
    #[must_use]
    pub const fn self_grant_wrap_coins(&self) -> &WrapCoinsProduct {
        &self.self_grant_wrap_coins
    }

    /// Borrows the self-grant delivery statement.
    #[must_use]
    pub const fn self_grant_statement(&self) -> &DeliveryStatementProduct {
        &self.self_grant_statement
    }

    /// Borrows the self-grant delivery proof.
    #[must_use]
    pub const fn self_grant_proof(&self) -> &DeliveryProofProduct {
        &self.self_grant_proof
    }

    /// Borrows the self-grant genesis interval.
    #[must_use]
    pub const fn self_grant_interval(&self) -> &IntervalIndex {
        &self.self_grant_interval
    }

    /// Returns the validated [`EscrowKemAndDeliveryInputForm`] descriptor.
    #[must_use]
    pub const fn form_descriptor(&self) -> EscrowKemAndDeliveryInputForm {
        self.form_descriptor
    }

    /// Consumes `self` by move and projects all validated fields into [`EscrowKemAndDeliveryInputParts`].
    #[must_use]
    pub fn into_parts(self) -> EscrowKemAndDeliveryInputParts {
        EscrowKemAndDeliveryInputParts {
            parameter_set: self.parameter_set,
            issuance_secret: self.issuance_secret,
            self_grant_credential: self.self_grant_credential,
            mint_reissue_witness: self.mint_reissue_witness,
            capsules: self.capsules,
            encapsulated_keys: self.encapsulated_keys,
            wrapped_piece_group_keys: self.wrapped_piece_group_keys,
            sidecar_entries: self.sidecar_entries,
            finder_envelope_public_key: self.finder_envelope_public_key,
            self_grant_envelope: self.self_grant_envelope,
            self_grant_wrap_coins: self.self_grant_wrap_coins,
            self_grant_statement: self.self_grant_statement,
            self_grant_proof: self.self_grant_proof,
            self_grant_interval: self.self_grant_interval,
        }
    }
}
