//! Move-only single-use decrypt carrier implementations, Option C1 plaintext output projections, zeroization output action mapping, and form-descriptor-only `Debug`/`Display` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES, BN254_ENCAPSULATED_KEY_ENCODED_BYTES,
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, EncapsulatedKeyFormDescriptor,
    PIECE_GROUP_KEY_ENCODED_BYTES,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleVerifiedSliceProduct, PlaintextRootDisclosureMode,
};

use super::forms::is_memory_only_decrypt_single_use_form;
use super::interface::{
    ConsumptionDeclarationError, ConsumptionDecryptSingleUseInputs, ConsumptionStageInput,
    ConsumptionStageOutput, ConsumptionStagePayload, DecryptedPlaintextOutput,
    EvaluateIntervalZeroizationInput, IntervalZeroizationAction, IntervalZeroizationOutput,
    MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretError,
    MemoryOnlySingleUseDecryptSecretParams, MemoryOnlySingleUseDecryptSecretReturn,
    UnwrapAndDecryptGroupInput,
};

fn format_single_use_forms(
    inputs: &[ConsumptionDecryptSingleUseInputs],
    f: &mut Formatter<'_>,
) -> fmt::Result {
    f.write_str("[")?;
    for (idx, item) in inputs.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{}", item.form_descriptor())?;
    }
    f.write_str("]")
}

impl Debug for MemoryOnlySingleUseDecryptSecretParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryOnlySingleUseDecryptSecretParams")
            .field("wrapper_form", &self.wrapper.form_descriptor())
            .finish()
    }
}

impl Display for MemoryOnlySingleUseDecryptSecretParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MemoryOnlySingleUseDecryptSecretParams(wrapper_form={})",
            self.wrapper.form_descriptor()
        )
    }
}

impl MemoryOnlySingleUseDecryptSecret {
    /// Admits a strictly `MemoryOnly` `PieceGroupKey` or `DerivedKeyMaterial` [`SingleUseWrapper`], returning refused wrappers intact by move (`CR-07`, `EC-08`).
    pub fn try_new(
        params: MemoryOnlySingleUseDecryptSecretParams,
    ) -> MemoryOnlySingleUseDecryptSecretReturn {
        let actual_form = params.wrapper.form_descriptor();
        if !is_memory_only_decrypt_single_use_form(actual_form) {
            return Err(MemoryOnlySingleUseDecryptSecretError {
                reason: ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
                    actual_form,
                },
                unconsumed: params.wrapper,
            });
        }
        Ok(Self {
            wrapper: params.wrapper,
        })
    }

    /// Returns the validated [`SingleUseFormDescriptor`] without touching secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Consumes `self` by value and moves out the inner [`SingleUseWrapper`].
    #[must_use]
    pub fn into_inner(self) -> SingleUseWrapper {
        self.wrapper
    }
}

impl Debug for MemoryOnlySingleUseDecryptSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryOnlySingleUseDecryptSecret")
            .field("form_descriptor", &self.wrapper.form_descriptor())
            .finish()
    }
}

impl Display for MemoryOnlySingleUseDecryptSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MemoryOnlySingleUseDecryptSecret(form_descriptor={})",
            self.wrapper.form_descriptor()
        )
    }
}

impl MemoryOnlySingleUseDecryptSecretError {
    /// Borrows the secret-free validation refusal reason without touching `unconsumed`.
    #[must_use]
    pub const fn reason(&self) -> &ConsumptionDeclarationError {
        &self.reason
    }

    /// Consumes the error by value and moves out the intact unconsumed [`SingleUseWrapper`] (`CR-07`).
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseWrapper {
        self.unconsumed
    }
}

impl Debug for MemoryOnlySingleUseDecryptSecretError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryOnlySingleUseDecryptSecretError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for MemoryOnlySingleUseDecryptSecretError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "memory-only single-use decrypt admission failed ({}): unconsumed={}",
            self.reason, self.unconsumed
        )
    }
}

impl Error for MemoryOnlySingleUseDecryptSecretError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl ConsumptionDecryptSingleUseInputs {
    /// Projects the closed [`SingleUseFormDescriptor`] without touching or copying raw secret bytes (`CR-07`, `EC-08`).
    #[must_use]
    pub const fn form_descriptor(&self) -> SingleUseFormDescriptor {
        match self {
            Self::EncapsulatedKey(product) => {
                let enc_form = product.form_descriptor();
                let declared_byte_length = match enc_form {
                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                    | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement
                    | EncapsulatedKeyFormDescriptor::C12MpCat3Asset => {
                        BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES
                    }
                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
                    | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement => {
                        BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES
                    }
                    EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
                    | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement => {
                        BN254_ENCAPSULATED_KEY_ENCODED_BYTES
                    }
                };
                enc_form.identity_scope().to_single_use_form_descriptor(
                    SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length,
                    },
                )
            }
            Self::PieceGroupKey(_product) => SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
                },
            },
            Self::RawMemoryOnlySecret(secret) => secret.form_descriptor(),
        }
    }
}

impl Debug for ConsumptionDecryptSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncapsulatedKey(product) => f
                .debug_tuple("EncapsulatedKey")
                .field(&product.form_descriptor())
                .field(&self.form_descriptor())
                .finish(),
            Self::PieceGroupKey(product) => f
                .debug_tuple("PieceGroupKey")
                .field(&product.form_descriptor())
                .field(&self.form_descriptor())
                .finish(),
            Self::RawMemoryOnlySecret(secret) => {
                f.debug_tuple("RawMemoryOnlySecret").field(secret).finish()
            }
        }
    }
}

impl Display for ConsumptionDecryptSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncapsulatedKey(product) => write!(
                f,
                "EncapsulatedKey({:?}, {})",
                product.form_descriptor(),
                self.form_descriptor()
            ),
            Self::PieceGroupKey(product) => write!(
                f,
                "PieceGroupKey({:?}, {})",
                product.form_descriptor(),
                self.form_descriptor()
            ),
            Self::RawMemoryOnlySecret(secret) => write!(f, "RawMemoryOnlySecret({secret})"),
        }
    }
}

impl Debug for UnwrapAndDecryptGroupInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let single_use_forms: Vec<SingleUseFormDescriptor> = self
            .single_use_decrypt_inputs
            .iter()
            .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
            .collect();
        f.debug_struct("UnwrapAndDecryptGroupInput")
            .field(
                "attempt_context_forms",
                &self.attempt_context.form_summary(),
            )
            .field("hash_card_form", &self.hash_card.form_descriptor())
            .field(
                "compatibility_statement_form",
                &self.compatibility_statement.form_descriptor(),
            )
            .field(
                "release_compatibility_set_form",
                &self.release_compatibility_set.form_descriptor(),
            )
            .field("piece_geometry_form", &self.piece_geometry.form())
            .field("group_index_form", &self.group_index.form())
            .field("ciphertext_slice_form", &self.ciphertext_slice.form())
            .field("sidecar_slice_form", &self.sidecar_slice.form())
            .field("plaintext_root_form", &self.plaintext_root.form())
            .field(
                "plaintext_outboard_form",
                &self.plaintext_outboard.as_ref().map(|p| p.form()),
            )
            .field(
                "verification_secret_form",
                &self.verification_secret.as_ref().map(|p| p.form()),
            )
            .field("ciphertext_locator_form", &self.ciphertext_locator.form())
            .field("sidecar_locator_form", &self.sidecar_locator.form())
            .field("parameter_set_form", &self.parameter_set.form_descriptor())
            .field("envelope_form", &self.envelope.form_descriptor())
            .field(
                "envelope_secret_key_form",
                &self.envelope_secret_key.form_descriptor(),
            )
            .field("sidecar_entry_form", &self.sidecar_entry.form_descriptor())
            .field("single_use_decrypt_forms", &single_use_forms)
            .field("piece_range_count", &self.piece_range_count)
            .finish()
    }
}

impl Display for UnwrapAndDecryptGroupInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UnwrapAndDecryptGroupInput(envelope={:?}, envelope_secret_key={:?}, sidecar_entry={:?}, piece_range_count={}, single_use_forms=",
            self.envelope.form_descriptor(),
            self.envelope_secret_key.form_descriptor(),
            self.sidecar_entry.form_descriptor(),
            self.piece_range_count
        )?;
        format_single_use_forms(&self.single_use_decrypt_inputs, f)?;
        f.write_str(")")
    }
}

impl Debug for EvaluateIntervalZeroizationInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let single_use_forms: Vec<SingleUseFormDescriptor> = self
            .live_single_use_inputs
            .iter()
            .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
            .collect();
        f.debug_struct("EvaluateIntervalZeroizationInput")
            .field(
                "attempt_context_forms",
                &self.attempt_context.form_summary(),
            )
            .field(
                "observed_transfer_out_tier",
                &self.observed_transfer_out_tier,
            )
            .field("device_status", &self.device_status)
            .field("live_single_use_forms", &single_use_forms)
            .finish()
    }
}

impl Display for EvaluateIntervalZeroizationInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EvaluateIntervalZeroizationInput(observed_transfer_out_tier={:?}, device_status={}, live_single_use_forms=",
            self.observed_transfer_out_tier,
            self.device_status.name()
        )?;
        format_single_use_forms(&self.live_single_use_inputs, f)?;
        f.write_str(")")
    }
}

impl Debug for ConsumptionStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthorizeAttempt(input) => f
                .debug_struct("AuthorizeAttempt")
                .field("context_count", &input.attempt_contexts.len())
                .field("page_offset", &input.page_offset)
                .field("page_limit", &input.page_limit)
                .finish(),
            Self::UnwrapCredentialAndDecryptGroup(input) => f
                .debug_tuple("UnwrapCredentialAndDecryptGroup")
                .field(input)
                .finish(),
            Self::EvaluateIntervalZeroization(input) => f
                .debug_tuple("EvaluateIntervalZeroization")
                .field(input)
                .finish(),
        }
    }
}

impl Display for ConsumptionStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthorizeAttempt(input) => write!(
                f,
                "AuthorizeAttempt(context_count={}, page_offset={}, page_limit={})",
                input.attempt_contexts.len(),
                input.page_offset,
                input.page_limit
            ),
            Self::UnwrapCredentialAndDecryptGroup(input) => {
                write!(f, "UnwrapCredentialAndDecryptGroup({input})")
            }
            Self::EvaluateIntervalZeroization(input) => {
                write!(f, "EvaluateIntervalZeroization({input})")
            }
        }
    }
}

impl Debug for ConsumptionStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStagePayload")
            .field("execution_context", &self.execution_context)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for ConsumptionStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ConsumptionStagePayload(execution_context={:?}, input={})",
            self.execution_context, self.input
        )
    }
}

impl DecryptedPlaintextOutput {
    /// Returns the Option C1 plaintext-root disclosure mode (`EC-07`).
    #[must_use]
    pub const fn disclosure_mode(&self) -> PlaintextRootDisclosureMode {
        match self {
            Self::VerifiedPublic { .. } => PlaintextRootDisclosureMode::Public,
            Self::VerifiedKeyed { .. } => PlaintextRootDisclosureMode::Keyed,
            Self::UnverifiedAbsent { .. } => PlaintextRootDisclosureMode::Absent,
        }
    }

    /// Returns `true` when decrypted plaintext verified against a Merkle root (`Public` or `Keyed`).
    #[must_use]
    pub const fn is_merkle_verified(&self) -> bool {
        match self {
            Self::VerifiedPublic { .. } | Self::VerifiedKeyed { .. } => true,
            Self::UnverifiedAbsent { .. } => false,
        }
    }

    /// Returns `true` solely when decrypted plaintext is eligible for unkeyed public CAS commit (`VerifiedPublic`).
    #[must_use]
    pub const fn is_cas_committable(&self) -> bool {
        match self {
            Self::VerifiedPublic { .. } => true,
            Self::VerifiedKeyed { .. } | Self::UnverifiedAbsent { .. } => false,
        }
    }

    /// Returns the verified plaintext [`MerkleRoot`], or `None` on `UnverifiedAbsent`.
    #[must_use]
    pub const fn plaintext_root(&self) -> Option<MerkleRoot> {
        match self {
            Self::VerifiedPublic { plaintext_root, .. } => Some(plaintext_root.into_merkle_root()),
            Self::VerifiedKeyed { plaintext_root, .. } => Some(*plaintext_root),
            Self::UnverifiedAbsent { .. } => None,
        }
    }

    /// Borrows the verified [`MerkleVerifiedSliceProduct`], or returns `None` on `UnverifiedAbsent`.
    #[must_use]
    pub const fn verified_slice(&self) -> Option<&MerkleVerifiedSliceProduct> {
        match self {
            Self::VerifiedPublic {
                plaintext_slice, ..
            }
            | Self::VerifiedKeyed {
                plaintext_slice, ..
            } => Some(plaintext_slice),
            Self::UnverifiedAbsent { .. } => None,
        }
    }
}

impl IntervalZeroizationOutput {
    /// Maps each [`IntervalZeroizationOutput`] arm exhaustively to its [`IntervalZeroizationAction`] (`EC-04`, `EC-08`).
    #[must_use]
    pub const fn action(&self) -> IntervalZeroizationAction {
        match self {
            Self::Continued { .. } => IntervalZeroizationAction::ContinueAttempts,
            Self::StoppedNewAttempts { .. } => {
                IntervalZeroizationAction::StopNewAttemptsRetainDecryptState
            }
            Self::DestroyedAtHardTier => {
                IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody
            }
            Self::PurgedForRevokedDevice => {
                IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice
            }
        }
    }
}

impl Debug for IntervalZeroizationOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continued {
                retained_single_use_inputs,
            } => {
                let forms: Vec<SingleUseFormDescriptor> = retained_single_use_inputs
                    .iter()
                    .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
                    .collect();
                f.debug_struct("Continued")
                    .field("retained_single_use_forms", &forms)
                    .finish()
            }
            Self::StoppedNewAttempts {
                retained_single_use_inputs,
            } => {
                let forms: Vec<SingleUseFormDescriptor> = retained_single_use_inputs
                    .iter()
                    .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
                    .collect();
                f.debug_struct("StoppedNewAttempts")
                    .field("retained_single_use_forms", &forms)
                    .finish()
            }
            Self::DestroyedAtHardTier => f.write_str("DestroyedAtHardTier"),
            Self::PurgedForRevokedDevice => f.write_str("PurgedForRevokedDevice"),
        }
    }
}

impl Display for IntervalZeroizationOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continued {
                retained_single_use_inputs,
            } => {
                f.write_str("Continued(retained_single_use_forms=")?;
                format_single_use_forms(retained_single_use_inputs, f)?;
                f.write_str(")")
            }
            Self::StoppedNewAttempts {
                retained_single_use_inputs,
            } => {
                f.write_str("StoppedNewAttempts(retained_single_use_forms=")?;
                format_single_use_forms(retained_single_use_inputs, f)?;
                f.write_str(")")
            }
            Self::DestroyedAtHardTier => f.write_str("DestroyedAtHardTier"),
            Self::PurgedForRevokedDevice => f.write_str("PurgedForRevokedDevice"),
        }
    }
}

impl Debug for ConsumptionStageOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AttemptAuthorization(output) => f
                .debug_struct("AttemptAuthorization")
                .field("result_count", &output.results.len())
                .field("page_offset", &output.page_offset)
                .field("has_more", &output.has_more)
                .finish(),
            Self::DecryptedPieceGroup(output) => f
                .debug_struct("DecryptedPieceGroup")
                .field(
                    "deployment_id_form",
                    &output.deployment_id.form_descriptor(),
                )
                .field("group_index", &output.group_index)
                .field("disclosure_mode", &output.plaintext.disclosure_mode())
                .field(
                    "decrypted_piece_range_count",
                    &output.decrypted_piece_range_count,
                )
                .finish(),
            Self::IntervalZeroization(output) => {
                f.debug_tuple("IntervalZeroization").field(output).finish()
            }
        }
    }
}

impl Display for ConsumptionStageOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AttemptAuthorization(output) => write!(
                f,
                "AttemptAuthorization(result_count={}, page_offset={}, has_more={})",
                output.results.len(),
                output.page_offset,
                output.has_more
            ),
            Self::DecryptedPieceGroup(output) => write!(
                f,
                "DecryptedPieceGroup(disclosure_mode={}, decrypted_piece_range_count={})",
                output.plaintext.disclosure_mode().name(),
                output.decrypted_piece_range_count
            ),
            Self::IntervalZeroization(output) => write!(f, "IntervalZeroization({output})"),
        }
    }
}
