//! Implementations for [`SyncedEnvelopeSecretSlotKey`], [`PairingTranscriptContext`], and [`PairingStagePlanParams`] in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, SecretInputFingerprintParams,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    CommitRevealWrapBootstrapForms, IssuedChallengeOutputForms, MIN_PAIRING_SESSION_NONCE,
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PAIRING_TRANSCRIPT_FINGERPRINT_CUSTOMIZATION, PairingCommitRevealFormDescriptor,
    PairingInputSlot, PairingKemSuite, PairingOutputFormInheritance, PairingOutputSlot,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
    PairingStageDeclarationError, PairingStageInputForms, PairingStageOutputForms,
    PairingStagePlanParams, PairingStagePlanParamsConstructorParams, PairingStagePlanParamsReturn,
    PairingTranscriptContext, PairingTranscriptContextConstructorParams,
    PairingTranscriptContextReturn, PairingTranscriptFingerprintParams,
    PairingTranscriptFingerprintReturn, PreparedBootstrapOutputForms, Qr512WrapBootstrapForms,
    ReaderBootstrapInputForms, ReaderUnwrapSecretsInputForms, RecipientDeliverySecretForm,
    RootChallengeInputForms, RootWrapBootstrapInputForms, RootWrapSecretsInputForms,
    SyncedEnvelopeSecretSlotKey, SyncedEnvelopeSecretSlotKeyConstructorParams,
    SyncedEnvelopeSecretSlotKeyReturn, SyncedReaderSecretsOutputForms,
    VerifiedAdmissionSettlementTier, WrappedSecretsOutputForms,
};

const ROOT_STATIC_HEDGE_SALT_FORM: SecretFormDescriptor =
    SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };

const EPHEMERAL_PAIRING_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

fn push_length_prefixed_str(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&len_u64.to_be_bytes());
    out.extend_from_slice(bytes);
}

impl SyncedEnvelopeSecretSlotKey {
    /// Validates and constructs a deterministic synced recipient-secret slot key, refusing all-zero digest bytes.
    pub fn try_new(
        params: SyncedEnvelopeSecretSlotKeyConstructorParams,
    ) -> SyncedEnvelopeSecretSlotKeyReturn {
        if params.parameter_set_digest_bytes == [0_u8; PAIRING_COMMITMENT_BYTES] {
            return Err(PairingStageDeclarationError::ZeroParameterSetDigest);
        }
        Ok(Self {
            secret_form: params.secret_form,
            parameter_set_digest_bytes: params.parameter_set_digest_bytes,
        })
    }

    /// Returns the narrowed `CustodyProtected` [`RecipientDeliverySecretForm`].
    #[must_use]
    pub const fn secret_form(&self) -> RecipientDeliverySecretForm {
        self.secret_form
    }

    /// Returns the non-zero `64`-byte parameter-set digest bytes.
    #[must_use]
    pub const fn parameter_set_digest_bytes(&self) -> &[u8; PAIRING_COMMITMENT_BYTES] {
        &self.parameter_set_digest_bytes
    }
}

impl PairingTranscriptContext {
    /// Validates and constructs a run-correlated pairing transcript context, refusing all-zero admission digests and zero session nonces (`X33`).
    pub fn try_new(
        params: PairingTranscriptContextConstructorParams,
    ) -> PairingTranscriptContextReturn {
        if params.admission_tx_digest == [0_u8; PAIRING_COMMITMENT_BYTES] {
            return Err(PairingStageDeclarationError::ZeroAdmissionTransactionDigest);
        }
        if params.explicit_session_nonce < MIN_PAIRING_SESSION_NONCE {
            return Err(PairingStageDeclarationError::ZeroExplicitSessionNonce);
        }
        Ok(Self {
            execution_key: params.execution_key,
            chain_forms: params.chain_forms,
            admission_tx_digest: params.admission_tx_digest,
            observed_admission_tier: params.observed_admission_tier,
            explicit_session_nonce: params.explicit_session_nonce,
        })
    }

    /// Returns the narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`].
    #[must_use]
    pub const fn execution_key(&self) -> ExecutionStageIdempotencyKey {
        self.execution_key
    }

    /// Returns the target [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Projects [`PrincipalIdFormDescriptor`] from `self.chain_forms`.
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.chain_forms.principal_form()
    }

    /// Returns the non-zero `64`-byte device-admission transaction digest.
    #[must_use]
    pub const fn admission_tx_digest(&self) -> &[u8; PAIRING_COMMITMENT_BYTES] {
        &self.admission_tx_digest
    }

    /// Returns the observed confirmed [`VerifiedAdmissionSettlementTier`].
    #[must_use]
    pub const fn observed_admission_tier(&self) -> VerifiedAdmissionSettlementTier {
        self.observed_admission_tier
    }

    /// Returns the explicit nonzero pairing session nonce (`>= MIN_PAIRING_SESSION_NONCE`).
    #[must_use]
    pub const fn explicit_session_nonce(&self) -> u64 {
        self.explicit_session_nonce
    }

    /// Serializes the canonical public transcript and delegates to [`InputFingerprint::from_secret_wrapper`] without copying raw secret bytes.
    pub fn transcript_fingerprint(
        &self,
        params: PairingTranscriptFingerprintParams<'_>,
    ) -> PairingTranscriptFingerprintReturn {
        let mut transcript = Vec::with_capacity(256);
        transcript.push(self.execution_key.scope_kind().tag());
        transcript.extend_from_slice(self.execution_key.correlation_id());
        transcript.extend_from_slice(self.execution_key.stage_identity_digest());
        transcript.extend_from_slice(&self.execution_key.issued_at_unix_millis().to_be_bytes());
        push_length_prefixed_str(&mut transcript, self.chain_forms.name());
        transcript.extend_from_slice(&self.admission_tx_digest);
        push_length_prefixed_str(&mut transcript, self.observed_admission_tier.name());
        transcript.extend_from_slice(&self.explicit_session_nonce.to_be_bytes());

        InputFingerprint::from_secret_wrapper(SecretInputFingerprintParams {
            secret: params.secret,
            digest_key: params.digest_key,
            customization: PAIRING_TRANSCRIPT_FINGERPRINT_CUSTOMIZATION,
            public_context: &transcript,
        })
        .map_err(PairingStageDeclarationError::IdempotencyPrimitives)
    }
}

impl PairingStagePlanParams {
    /// Validates cross-form compatibility, non-empty recipient secret forms, and chain compatibility to construct [`PairingStagePlanParams`].
    pub fn try_new(
        params: PairingStagePlanParamsConstructorParams,
    ) -> PairingStagePlanParamsReturn {
        if !params
            .session_form
            .admits_commit_reveal_form(params.commit_reveal_form)
        {
            return Err(
                PairingStageDeclarationError::IncompatibleSessionAndCommitRevealForms {
                    session_form: params.session_form,
                    commit_reveal_form: params.commit_reveal_form,
                },
            );
        }
        if !params
            .sas_confirmation_form
            .admits_commit_reveal_form(params.commit_reveal_form)
        {
            return Err(
                PairingStageDeclarationError::IncompatibleSasAndCommitRevealForms {
                    sas_confirmation_form: params.sas_confirmation_form,
                    commit_reveal_form: params.commit_reveal_form,
                },
            );
        }
        if params.synced_recipient_secret_forms.is_empty() {
            return Err(PairingStageDeclarationError::EmptySyncedRecipientSecretForms);
        }
        for &secret_form in &params.synced_recipient_secret_forms {
            if !params
                .chain_forms
                .admits_capability_choice(secret_form.capability_choice())
            {
                return Err(
                    PairingStageDeclarationError::RecipientSecretFormDisallowedOnChain {
                        chain_forms: params.chain_forms,
                        secret_form,
                    },
                );
            }
        }
        Ok(Self {
            kem_suite: params.kem_suite,
            commit_reveal_form: params.commit_reveal_form,
            sas_confirmation_form: params.sas_confirmation_form,
            session_form: params.session_form,
            chain_forms: params.chain_forms,
            pq_anchor_form: params.pq_anchor_form,
            minimum_admission_tier: params.minimum_admission_tier,
            synced_recipient_secret_forms: params.synced_recipient_secret_forms,
        })
    }

    /// Returns the selected [`PairingKemSuite`].
    #[must_use]
    pub const fn kem_suite(&self) -> PairingKemSuite {
        self.kem_suite
    }

    /// Returns the selected [`PairingCommitRevealFormDescriptor`].
    #[must_use]
    pub const fn commit_reveal_form(&self) -> PairingCommitRevealFormDescriptor {
        self.commit_reveal_form
    }

    /// Returns the selected [`PairingSasConfirmationFormDescriptor`].
    #[must_use]
    pub const fn sas_confirmation_form(&self) -> PairingSasConfirmationFormDescriptor {
        self.sas_confirmation_form
    }

    /// Returns the selected [`PairingSessionFormDescriptor`].
    #[must_use]
    pub const fn session_form(&self) -> PairingSessionFormDescriptor {
        self.session_form
    }

    /// Returns the target [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the required [`PqKeyCommitmentFormDescriptor`].
    #[must_use]
    pub const fn pq_anchor_form(&self) -> PqKeyCommitmentFormDescriptor {
        self.pq_anchor_form
    }

    /// Returns the minimum required [`VerifiedAdmissionSettlementTier`].
    #[must_use]
    pub const fn minimum_admission_tier(&self) -> VerifiedAdmissionSettlementTier {
        self.minimum_admission_tier
    }

    /// Borrows the validated non-empty set of synced [`RecipientDeliverySecretForm`] values.
    #[must_use]
    pub fn synced_recipient_secret_forms(&self) -> &BTreeSet<RecipientDeliverySecretForm> {
        &self.synced_recipient_secret_forms
    }

    fn widened_recipient_secret_key_forms(&self) -> BTreeSet<EnvelopeSecretKeyFormDescriptor> {
        self.synced_recipient_secret_forms
            .iter()
            .copied()
            .map(RecipientDeliverySecretForm::into_envelope_secret_key_form)
            .collect()
    }

    /// Deterministically computes the exact expected input slot form bundle from plan parameters alone.
    #[must_use]
    pub fn expected_input_forms(&self) -> PairingStageInputForms {
        let principal_form = self.chain_forms.principal_form();
        let device_commitment_form =
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake;
        match self.session_form {
            PairingSessionFormDescriptor::ReaderBootstrapPrepare => {
                PairingStageInputForms::BootstrapPrepare(ReaderBootstrapInputForms {
                    kem_suite: self.kem_suite,
                    commit_reveal_form: self.commit_reveal_form,
                    principal_form,
                    pq_anchor_form: self.pq_anchor_form,
                    reader_device_commitment_form: device_commitment_form,
                })
            }
            PairingSessionFormDescriptor::RootChallengeEncapsulate => {
                PairingStageInputForms::ChallengeEncapsulate(RootChallengeInputForms {
                    kem_suite: self.kem_suite,
                    principal_form,
                    pq_anchor_form: self.pq_anchor_form,
                    reader_device_commitment_form: device_commitment_form,
                    root_device_commitment_form: device_commitment_form,
                    reader_ephemeral_public_key_form: self.kem_suite.ephemeral_public_key_form(),
                    device_binding_pop_form: self.kem_suite.device_binding_pop_form(),
                    root_static_hedge_salt_form: ROOT_STATIC_HEDGE_SALT_FORM,
                    hedged_wrap_coins_form: self.kem_suite.hedged_wrap_coins_form(),
                })
            }
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets => {
                let bootstrap = match self.commit_reveal_form {
                    PairingCommitRevealFormDescriptor::ScannedQr512Commitment => {
                        RootWrapBootstrapInputForms::Qr512Direct(Qr512WrapBootstrapForms {
                            reader_ephemeral_public_key_form: self
                                .kem_suite
                                .ephemeral_public_key_form(),
                            device_binding_pop_form: self.kem_suite.device_binding_pop_form(),
                            root_static_hedge_salt_form: ROOT_STATIC_HEDGE_SALT_FORM,
                            hedged_wrap_coins_form: self.kem_suite.hedged_wrap_coins_form(),
                        })
                    }
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal => {
                        RootWrapBootstrapInputForms::CommitRevealSession(
                            CommitRevealWrapBootstrapForms {
                                pre_established_session_key_form: EPHEMERAL_PAIRING_SINGLE_USE_FORM,
                                commit_reveal_token_form: EPHEMERAL_PAIRING_SINGLE_USE_FORM,
                            },
                        )
                    }
                };
                PairingStageInputForms::ConfirmAndWrap(RootWrapSecretsInputForms {
                    kem_suite: self.kem_suite,
                    sas_confirmation_form: self.sas_confirmation_form,
                    principal_form,
                    pq_anchor_form: self.pq_anchor_form,
                    reader_device_commitment_form: device_commitment_form,
                    root_device_commitment_form: device_commitment_form,
                    bootstrap,
                    local_presence_nonce_form: self
                        .sas_confirmation_form
                        .presence_nonce_form_descriptor(),
                    recipient_secret_key_forms: self.widened_recipient_secret_key_forms(),
                })
            }
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets => {
                PairingStageInputForms::VerifyAndUnwrap(ReaderUnwrapSecretsInputForms {
                    kem_suite: self.kem_suite,
                    commit_reveal_form: self.commit_reveal_form,
                    sas_confirmation_form: self.sas_confirmation_form,
                    principal_form,
                    pq_anchor_form: self.pq_anchor_form,
                    reader_device_commitment_form: device_commitment_form,
                    root_device_commitment_form: device_commitment_form,
                    ephemeral_decapsulation_key_form: self.kem_suite.ephemeral_secret_key_form(),
                    decapsulation_session_guard_form: EPHEMERAL_PAIRING_SINGLE_USE_FORM,
                    local_presence_nonce_form: self
                        .sas_confirmation_form
                        .presence_nonce_form_descriptor(),
                    pairwise_sync_envelope_form: self.kem_suite.pairwise_sync_envelope_form(),
                })
            }
        }
    }

    /// Deterministically computes the exact output slot form bundle and input-slot inheritance edges from plan parameters alone.
    #[must_use]
    pub fn computed_output_forms(&self) -> PairingStageOutputForms {
        match self.session_form {
            PairingSessionFormDescriptor::ReaderBootstrapPrepare => {
                let inheritance = build_inheritance_set(
                    PairingOutputSlot::PreparedReaderBootstrap,
                    &[
                        PairingInputSlot::PrincipalIdentity,
                        PairingInputSlot::IdentityPqAnchor,
                        PairingInputSlot::ReaderDeviceCommitment,
                    ],
                );
                PairingStageOutputForms::PreparedBootstrap(PreparedBootstrapOutputForms {
                    kem_suite: self.kem_suite,
                    commit_reveal_form: self.commit_reveal_form,
                    ephemeral_public_key_form: self.kem_suite.ephemeral_public_key_form(),
                    ephemeral_secret_key_form: self.kem_suite.ephemeral_secret_key_form(),
                    decapsulation_session_guard_form: EPHEMERAL_PAIRING_SINGLE_USE_FORM,
                    device_binding_pop_form: self.kem_suite.device_binding_pop_form(),
                    inheritance,
                })
            }
            PairingSessionFormDescriptor::RootChallengeEncapsulate => {
                let inheritance = build_inheritance_set(
                    PairingOutputSlot::IssuedRootChallenge,
                    &[
                        PairingInputSlot::PrincipalIdentity,
                        PairingInputSlot::IdentityPqAnchor,
                        PairingInputSlot::ReaderDeviceCommitment,
                        PairingInputSlot::RootDeviceCommitment,
                        PairingInputSlot::ReaderEphemeralPublicKey,
                        PairingInputSlot::DeviceBindingPop,
                        PairingInputSlot::RootStaticHedgeSalt,
                        PairingInputSlot::HedgedWrapCoins,
                    ],
                );
                PairingStageOutputForms::IssuedChallenge(IssuedChallengeOutputForms {
                    kem_suite: self.kem_suite,
                    pre_established_session_key_form: EPHEMERAL_PAIRING_SINGLE_USE_FORM,
                    device_binding_pop_form: self.kem_suite.device_binding_pop_form(),
                    inheritance,
                })
            }
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets => {
                let mut inheritance = build_inheritance_set(
                    PairingOutputSlot::WrappedSecretSyncEnvelope,
                    &[
                        PairingInputSlot::PrincipalIdentity,
                        PairingInputSlot::IdentityPqAnchor,
                        PairingInputSlot::ReaderDeviceCommitment,
                        PairingInputSlot::RootDeviceCommitment,
                        PairingInputSlot::LocalPresenceNonce,
                        PairingInputSlot::RecipientSecretsBundle,
                    ],
                );
                let bootstrap_slots: &[PairingInputSlot] = match self.commit_reveal_form {
                    PairingCommitRevealFormDescriptor::ScannedQr512Commitment => &[
                        PairingInputSlot::ReaderEphemeralPublicKey,
                        PairingInputSlot::DeviceBindingPop,
                        PairingInputSlot::RootStaticHedgeSalt,
                        PairingInputSlot::HedgedWrapCoins,
                    ],
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal => &[
                        PairingInputSlot::PreEstablishedSessionKey,
                        PairingInputSlot::CommitRevealToken,
                    ],
                };
                for &slot in bootstrap_slots {
                    inheritance.insert(PairingOutputFormInheritance {
                        output_slot: PairingOutputSlot::WrappedSecretSyncEnvelope,
                        inherited_from_input_slot: slot,
                    });
                }
                PairingStageOutputForms::WrappedSecrets(WrappedSecretsOutputForms {
                    kem_suite: self.kem_suite,
                    commit_reveal_form: self.commit_reveal_form,
                    sas_confirmation_form: self.sas_confirmation_form,
                    pairwise_sync_envelope_form: self.kem_suite.pairwise_sync_envelope_form(),
                    wrapped_recipient_secret_key_forms: self.widened_recipient_secret_key_forms(),
                    inheritance,
                })
            }
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets => {
                let inheritance = build_inheritance_set(
                    PairingOutputSlot::SyncedReaderSecrets,
                    &[
                        PairingInputSlot::PrincipalIdentity,
                        PairingInputSlot::IdentityPqAnchor,
                        PairingInputSlot::ReaderDeviceCommitment,
                        PairingInputSlot::RootDeviceCommitment,
                        PairingInputSlot::EphemeralDecapsulationKey,
                        PairingInputSlot::LocalPresenceNonce,
                        PairingInputSlot::PairwiseSyncEnvelope,
                    ],
                );
                PairingStageOutputForms::SyncedSecrets(SyncedReaderSecretsOutputForms {
                    kem_suite: self.kem_suite,
                    sas_confirmation_form: self.sas_confirmation_form,
                    synced_recipient_secret_key_forms: self.widened_recipient_secret_key_forms(),
                    inheritance,
                })
            }
        }
    }
}

fn build_inheritance_set(
    output_slot: PairingOutputSlot,
    input_slots: &[PairingInputSlot],
) -> BTreeSet<PairingOutputFormInheritance> {
    input_slots
        .iter()
        .copied()
        .map(|inherited_from_input_slot| PairingOutputFormInheritance {
            output_slot,
            inherited_from_input_slot,
        })
        .collect()
}
