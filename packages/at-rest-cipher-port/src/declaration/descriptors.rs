//! Closed bounded form-descriptor implementations for [`super::AtRestContextFormDescriptor`], [`super::AtRestCiphertextFormDescriptor`], and [`super::AtRestErasureReceiptFormDescriptor`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    AtRestCipherDeclarationError, AtRestCipherDomain, AtRestCipherSuiteIdentifier,
    AtRestCiphertextFormDescriptor, AtRestCiphertextFormKind, AtRestCiphertextFormResolveReturn,
    AtRestContextFormDescriptor, AtRestContextFormDescriptorAdmissionReturn, AtRestCustodyPurpose,
    AtRestErasureReceiptFormDescriptor, AtRestErasureReceiptFormKind,
    AtRestErasureReceiptFormResolveReturn, AtRestKeyBindingMode, AtRestPlaintextByteBoundsReturn,
    AtRestPlaintextFormDescriptor, CIPHERTEXT_FORM_WIRE_BYTES, DeviceCustodyRole,
    ERASURE_RECEIPT_FORM_WIRE_BYTES, InternalAdmissionReturn, InternalFixedBytesReturn,
    MAX_AT_REST_CONTEXT_ENCODED_BYTES, MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    MIN_AT_REST_CONTEXT_ENCODED_BYTES, MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    PlaintextByteBounds,
};

impl AtRestContextFormDescriptor {
    /// Complete ordered array of all fourteen closed [`AtRestContextFormDescriptor`] variants (`1_u8..=14_u8`).
    pub const ALL: [Self; 14] = [
        Self::HolderKeyringRootEvm,
        Self::HolderKeyringRootPq,
        Self::HolderKeyringReaderEvm,
        Self::HolderKeyringReaderPq,
        Self::InFlightLeaseEvm,
        Self::InFlightLeasePq,
        Self::SettledOutcomeMultiUseEvm,
        Self::SettledOutcomeMultiUsePq,
        Self::SettledOutcomeSingleUseEvm,
        Self::SettledOutcomeSingleUsePq,
        Self::PairwiseMlKem1024ReaderEvm,
        Self::PairwiseMlKem1024ReaderPq,
        Self::PairwiseMlKem1024P384ReaderEvm,
        Self::PairwiseMlKem1024P384ReaderPq,
    ];

    /// Total canonical lowercase snake-case spelling for this context form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderKeyringRootEvm => "holder_keyring_root_evm",
            Self::HolderKeyringRootPq => "holder_keyring_root_pq",
            Self::HolderKeyringReaderEvm => "holder_keyring_reader_evm",
            Self::HolderKeyringReaderPq => "holder_keyring_reader_pq",
            Self::InFlightLeaseEvm => "in_flight_lease_evm",
            Self::InFlightLeasePq => "in_flight_lease_pq",
            Self::SettledOutcomeMultiUseEvm => "settled_outcome_multi_use_evm",
            Self::SettledOutcomeMultiUsePq => "settled_outcome_multi_use_pq",
            Self::SettledOutcomeSingleUseEvm => "settled_outcome_single_use_evm",
            Self::SettledOutcomeSingleUsePq => "settled_outcome_single_use_pq",
            Self::PairwiseMlKem1024ReaderEvm => "pairwise_ml_kem_1024_reader_evm",
            Self::PairwiseMlKem1024ReaderPq => "pairwise_ml_kem_1024_reader_pq",
            Self::PairwiseMlKem1024P384ReaderEvm => "pairwise_ml_kem_1024_p384_reader_evm",
            Self::PairwiseMlKem1024P384ReaderPq => "pairwise_ml_kem_1024_p384_reader_pq",
        }
    }

    /// Admits boundary text into its owning [`AtRestContextFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> AtRestContextFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            AtRestCipherDomain::ContextForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HolderKeyringRootEvm => 1_u8,
            Self::HolderKeyringRootPq => 2_u8,
            Self::HolderKeyringReaderEvm => 3_u8,
            Self::HolderKeyringReaderPq => 4_u8,
            Self::InFlightLeaseEvm => 5_u8,
            Self::InFlightLeasePq => 6_u8,
            Self::SettledOutcomeMultiUseEvm => 7_u8,
            Self::SettledOutcomeMultiUsePq => 8_u8,
            Self::SettledOutcomeSingleUseEvm => 9_u8,
            Self::SettledOutcomeSingleUsePq => 10_u8,
            Self::PairwiseMlKem1024ReaderEvm => 11_u8,
            Self::PairwiseMlKem1024ReaderPq => 12_u8,
            Self::PairwiseMlKem1024P384ReaderEvm => 13_u8,
            Self::PairwiseMlKem1024P384ReaderPq => 14_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`AtRestContextFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> AtRestContextFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            AtRestCipherDomain::ContextForm,
            wire_code,
        )
    }

    /// Projects the [`AtRestCustodyPurpose`] fixed by this context form.
    #[must_use]
    pub const fn purpose(self) -> AtRestCustodyPurpose {
        match self {
            Self::HolderKeyringRootEvm
            | Self::HolderKeyringRootPq
            | Self::HolderKeyringReaderEvm
            | Self::HolderKeyringReaderPq => AtRestCustodyPurpose::HolderKeyring,
            Self::InFlightLeaseEvm | Self::InFlightLeasePq => AtRestCustodyPurpose::InFlightLease,
            Self::SettledOutcomeMultiUseEvm
            | Self::SettledOutcomeMultiUsePq
            | Self::SettledOutcomeSingleUseEvm
            | Self::SettledOutcomeSingleUsePq => AtRestCustodyPurpose::SettledOutcomeSlot,
            Self::PairwiseMlKem1024ReaderEvm
            | Self::PairwiseMlKem1024ReaderPq
            | Self::PairwiseMlKem1024P384ReaderEvm
            | Self::PairwiseMlKem1024P384ReaderPq => AtRestCustodyPurpose::PairwiseReaderSync,
        }
    }

    /// Projects the [`PrincipalIdFormDescriptor`] (`EvmBytes20` vs `ProtocolBytes64`) fixed by this context form.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::HolderKeyringRootEvm
            | Self::HolderKeyringReaderEvm
            | Self::InFlightLeaseEvm
            | Self::SettledOutcomeMultiUseEvm
            | Self::SettledOutcomeSingleUseEvm
            | Self::PairwiseMlKem1024ReaderEvm
            | Self::PairwiseMlKem1024P384ReaderEvm => PrincipalIdFormDescriptor::EvmBytes20,
            Self::HolderKeyringRootPq
            | Self::HolderKeyringReaderPq
            | Self::InFlightLeasePq
            | Self::SettledOutcomeMultiUsePq
            | Self::SettledOutcomeSingleUsePq
            | Self::PairwiseMlKem1024ReaderPq
            | Self::PairwiseMlKem1024P384ReaderPq => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the [`AtRestKeyBindingMode`] fixed by this context form.
    #[must_use]
    pub const fn key_binding_mode(self) -> AtRestKeyBindingMode {
        self.purpose().key_binding_mode()
    }

    /// Projects the required [`DeviceCustodyRole`], or `None` on saga store lease/outcome contexts.
    #[must_use]
    pub const fn device_role(self) -> Option<DeviceCustodyRole> {
        match self {
            Self::HolderKeyringRootEvm | Self::HolderKeyringRootPq => Some(DeviceCustodyRole::Root),
            Self::HolderKeyringReaderEvm
            | Self::HolderKeyringReaderPq
            | Self::PairwiseMlKem1024ReaderEvm
            | Self::PairwiseMlKem1024ReaderPq
            | Self::PairwiseMlKem1024P384ReaderEvm
            | Self::PairwiseMlKem1024P384ReaderPq => Some(DeviceCustodyRole::Reader),
            Self::InFlightLeaseEvm
            | Self::InFlightLeasePq
            | Self::SettledOutcomeMultiUseEvm
            | Self::SettledOutcomeMultiUsePq
            | Self::SettledOutcomeSingleUseEvm
            | Self::SettledOutcomeSingleUsePq => None,
        }
    }

    /// Projects the [`OutputSlotCustodyMode`] on settled-outcome contexts, or `None` otherwise.
    #[must_use]
    pub const fn outcome_custody_mode(self) -> Option<OutputSlotCustodyMode> {
        match self {
            Self::SettledOutcomeMultiUseEvm | Self::SettledOutcomeMultiUsePq => {
                Some(OutputSlotCustodyMode::EncryptedMultiUse)
            }
            Self::SettledOutcomeSingleUseEvm | Self::SettledOutcomeSingleUsePq => {
                Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce)
            }
            Self::HolderKeyringRootEvm
            | Self::HolderKeyringRootPq
            | Self::HolderKeyringReaderEvm
            | Self::HolderKeyringReaderPq
            | Self::InFlightLeaseEvm
            | Self::InFlightLeasePq
            | Self::PairwiseMlKem1024ReaderEvm
            | Self::PairwiseMlKem1024ReaderPq
            | Self::PairwiseMlKem1024P384ReaderEvm
            | Self::PairwiseMlKem1024P384ReaderPq => None,
        }
    }

    /// Projects the `Q17g` pairwise [`EnvelopeAlgebraIdentifier`] on pairwise sync contexts, or `None` otherwise.
    #[must_use]
    pub const fn pairwise_algebra(self) -> Option<EnvelopeAlgebraIdentifier> {
        match self {
            Self::PairwiseMlKem1024ReaderEvm | Self::PairwiseMlKem1024ReaderPq => {
                Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise)
            }
            Self::PairwiseMlKem1024P384ReaderEvm | Self::PairwiseMlKem1024P384ReaderPq => {
                Some(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise)
            }
            Self::HolderKeyringRootEvm
            | Self::HolderKeyringRootPq
            | Self::HolderKeyringReaderEvm
            | Self::HolderKeyringReaderPq
            | Self::InFlightLeaseEvm
            | Self::InFlightLeasePq
            | Self::SettledOutcomeMultiUseEvm
            | Self::SettledOutcomeMultiUsePq
            | Self::SettledOutcomeSingleUseEvm
            | Self::SettledOutcomeSingleUsePq => None,
        }
    }

    /// Exact `[min_bytes, max_bytes]` `V1` canonical frame bounds (`139..=7_620`).
    #[must_use]
    pub const fn encoded_byte_bounds(self) -> PlaintextByteBounds {
        match self {
            Self::HolderKeyringRootEvm | Self::HolderKeyringReaderEvm => PlaintextByteBounds {
                min_bytes: 225,
                max_bytes: 7_516,
            },
            Self::HolderKeyringRootPq | Self::HolderKeyringReaderPq => PlaintextByteBounds {
                min_bytes: 269,
                max_bytes: 7_560,
            },
            Self::InFlightLeaseEvm => PlaintextByteBounds {
                min_bytes: 201,
                max_bytes: 201,
            },
            Self::InFlightLeasePq => PlaintextByteBounds {
                min_bytes: 245,
                max_bytes: 245,
            },
            Self::SettledOutcomeMultiUseEvm | Self::SettledOutcomeSingleUseEvm => {
                PlaintextByteBounds {
                    min_bytes: MIN_AT_REST_CONTEXT_ENCODED_BYTES,
                    max_bytes: MIN_AT_REST_CONTEXT_ENCODED_BYTES,
                }
            }
            Self::SettledOutcomeMultiUsePq | Self::SettledOutcomeSingleUsePq => {
                PlaintextByteBounds {
                    min_bytes: 183,
                    max_bytes: 183,
                }
            }
            Self::PairwiseMlKem1024ReaderEvm | Self::PairwiseMlKem1024P384ReaderEvm => {
                PlaintextByteBounds {
                    min_bytes: 285,
                    max_bytes: 7_576,
                }
            }
            Self::PairwiseMlKem1024ReaderPq | Self::PairwiseMlKem1024P384ReaderPq => {
                PlaintextByteBounds {
                    min_bytes: 329,
                    max_bytes: MAX_AT_REST_CONTEXT_ENCODED_BYTES,
                }
            }
        }
    }
}

impl TryFrom<&str> for AtRestContextFormDescriptor {
    type Error = AtRestCipherDeclarationError;

    fn try_from(value: &str) -> AtRestContextFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AtRestContextFormDescriptor {
    type Error = AtRestCipherDeclarationError;

    fn try_from(value: u8) -> AtRestContextFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AtRestCiphertextFormDescriptor {
    /// Projects the closed outer [`AtRestCiphertextFormKind`].
    #[must_use]
    pub const fn form_kind(self) -> AtRestCiphertextFormKind {
        match self {
            Self::HolderKeyringBlob { .. } => AtRestCiphertextFormKind::HolderKeyringBlob,
            Self::InFlightLeaseRecord { .. } => AtRestCiphertextFormKind::InFlightLeaseRecord,
            Self::SettledOutcomeRecordSlot { .. } => {
                AtRestCiphertextFormKind::SettledOutcomeRecordSlot
            }
            Self::PairwiseEnvelopeSyncPayload { .. } => {
                AtRestCiphertextFormKind::PairwiseEnvelopeSyncPayload
            }
        }
    }

    /// Projects the authenticated [`AtRestCipherSuiteIdentifier`].
    #[must_use]
    pub const fn suite(self) -> AtRestCipherSuiteIdentifier {
        match self {
            Self::HolderKeyringBlob { suite, .. }
            | Self::InFlightLeaseRecord { suite, .. }
            | Self::SettledOutcomeRecordSlot { suite, .. }
            | Self::PairwiseEnvelopeSyncPayload { suite, .. } => suite,
        }
    }

    /// Projects the [`AtRestCustodyPurpose`] required by this outer variant.
    #[must_use]
    pub const fn purpose(self) -> AtRestCustodyPurpose {
        match self {
            Self::HolderKeyringBlob { .. } => AtRestCustodyPurpose::HolderKeyring,
            Self::InFlightLeaseRecord { .. } => AtRestCustodyPurpose::InFlightLease,
            Self::SettledOutcomeRecordSlot { .. } => AtRestCustodyPurpose::SettledOutcomeSlot,
            Self::PairwiseEnvelopeSyncPayload { .. } => AtRestCustodyPurpose::PairwiseReaderSync,
        }
    }

    /// Projects the inherited [`AtRestContextFormDescriptor`].
    #[must_use]
    pub const fn context_form(self) -> AtRestContextFormDescriptor {
        match self {
            Self::HolderKeyringBlob { context_form, .. }
            | Self::InFlightLeaseRecord { context_form, .. }
            | Self::SettledOutcomeRecordSlot { context_form, .. }
            | Self::PairwiseEnvelopeSyncPayload { context_form, .. } => context_form,
        }
    }

    /// Projects the inherited [`AtRestPlaintextFormDescriptor`].
    #[must_use]
    pub const fn plaintext_form(self) -> AtRestPlaintextFormDescriptor {
        match self {
            Self::HolderKeyringBlob { plaintext_form, .. }
            | Self::InFlightLeaseRecord { plaintext_form, .. }
            | Self::SettledOutcomeRecordSlot { plaintext_form, .. }
            | Self::PairwiseEnvelopeSyncPayload { plaintext_form, .. } => plaintext_form,
        }
    }

    /// Resolves and validates the purpose-aligned [`AtRestCiphertextFormDescriptor`] from `Seal` stage slots.
    pub fn resolve(
        suite: AtRestCipherSuiteIdentifier,
        context_form: AtRestContextFormDescriptor,
        plaintext_form: AtRestPlaintextFormDescriptor,
    ) -> AtRestCiphertextFormResolveReturn {
        let _ = plaintext_form.validate_for_context_form(context_form)?;
        Ok(match context_form.purpose() {
            AtRestCustodyPurpose::HolderKeyring => Self::HolderKeyringBlob {
                suite,
                context_form,
                plaintext_form,
            },
            AtRestCustodyPurpose::InFlightLease => Self::InFlightLeaseRecord {
                suite,
                context_form,
                plaintext_form,
            },
            AtRestCustodyPurpose::SettledOutcomeSlot => Self::SettledOutcomeRecordSlot {
                suite,
                context_form,
                plaintext_form,
            },
            AtRestCustodyPurpose::PairwiseReaderSync => Self::PairwiseEnvelopeSyncPayload {
                suite,
                context_form,
                plaintext_form,
            },
        })
    }

    /// Confirms that outer variant, `context_form.purpose()`, and `plaintext_form` are mutually consistent.
    pub fn validate(self) -> AtRestCiphertextFormResolveReturn {
        let expected_purpose = self.purpose();
        let actual_purpose = self.context_form().purpose();
        if expected_purpose != actual_purpose {
            return Err(
                AtRestCipherDeclarationError::InvalidContextPurposeForVariant {
                    expected_purpose,
                    actual_purpose,
                },
            );
        }
        let _ = self
            .plaintext_form()
            .validate_for_context_form(self.context_form())?;
        Ok(self)
    }

    /// Computes `[min_bytes, max_bytes]` `ciphertext || tag` AEAD bounds, narrowing `PairwiseEnvelopeSyncPayload` within `32..=262_144`.
    pub fn ciphertext_and_tag_byte_bounds(self) -> AtRestPlaintextByteBoundsReturn {
        let validated = self.validate()?;
        let raw = validated
            .plaintext_form()
            .declared_ciphertext_and_tag_byte_bounds()?;
        match validated {
            Self::PairwiseEnvelopeSyncPayload { .. } => Ok(PlaintextByteBounds {
                min_bytes: raw
                    .min_bytes
                    .max(MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES),
                max_bytes: raw
                    .max_bytes
                    .min(MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES),
            }),
            Self::HolderKeyringBlob { .. }
            | Self::InFlightLeaseRecord { .. }
            | Self::SettledOutcomeRecordSlot { .. } => Ok(raw),
        }
    }

    pub(super) fn encode_wire_bytes(self) -> InternalFixedBytesReturn<CIPHERTEXT_FORM_WIRE_BYTES> {
        let validated = self.validate()?;
        let pt_wire = validated.plaintext_form().encode_wire_bytes()?;
        let mut out = [0_u8; CIPHERTEXT_FORM_WIRE_BYTES];
        out[0] = validated.form_kind().wire_code();
        out[1] = validated.suite().wire_code();
        out[2] = validated.context_form().wire_code();
        out[3..CIPHERTEXT_FORM_WIRE_BYTES].copy_from_slice(&pt_wire);
        Ok(out)
    }

    pub(super) fn decode_wire_bytes(
        wire: [u8; CIPHERTEXT_FORM_WIRE_BYTES],
    ) -> InternalAdmissionReturn<Self> {
        let kind = AtRestCiphertextFormKind::try_from_wire_code(wire[0])?;
        let suite = AtRestCipherSuiteIdentifier::try_from_wire_code(wire[1])?;
        let context_form = AtRestContextFormDescriptor::try_from_wire_code(wire[2])?;
        let mut pt_wire = [0_u8; 10];
        pt_wire.copy_from_slice(&wire[3..CIPHERTEXT_FORM_WIRE_BYTES]);
        let plaintext_form = AtRestPlaintextFormDescriptor::decode_wire_bytes(pt_wire)?;
        let candidate = match kind {
            AtRestCiphertextFormKind::HolderKeyringBlob => Self::HolderKeyringBlob {
                suite,
                context_form,
                plaintext_form,
            },
            AtRestCiphertextFormKind::InFlightLeaseRecord => Self::InFlightLeaseRecord {
                suite,
                context_form,
                plaintext_form,
            },
            AtRestCiphertextFormKind::SettledOutcomeRecordSlot => Self::SettledOutcomeRecordSlot {
                suite,
                context_form,
                plaintext_form,
            },
            AtRestCiphertextFormKind::PairwiseEnvelopeSyncPayload => {
                Self::PairwiseEnvelopeSyncPayload {
                    suite,
                    context_form,
                    plaintext_form,
                }
            }
        };
        candidate.validate()
    }
}

impl AtRestErasureReceiptFormDescriptor {
    /// Projects the closed outer [`AtRestErasureReceiptFormKind`].
    #[must_use]
    pub const fn form_kind(self) -> AtRestErasureReceiptFormKind {
        match self {
            Self::HolderKeyring { .. } => AtRestErasureReceiptFormKind::HolderKeyring,
            Self::InFlightLease { .. } => AtRestErasureReceiptFormKind::InFlightLease,
            Self::SettledOutcomeSlot { .. } => AtRestErasureReceiptFormKind::SettledOutcomeSlot,
            Self::PairwiseReaderSync { .. } => AtRestErasureReceiptFormKind::PairwiseReaderSync,
        }
    }

    /// Projects the authenticated [`AtRestCipherSuiteIdentifier`].
    #[must_use]
    pub const fn suite(self) -> AtRestCipherSuiteIdentifier {
        match self {
            Self::HolderKeyring { suite, .. }
            | Self::InFlightLease { suite, .. }
            | Self::SettledOutcomeSlot { suite, .. }
            | Self::PairwiseReaderSync { suite, .. } => suite,
        }
    }

    /// Projects the [`AtRestCustodyPurpose`] required by this outer variant.
    #[must_use]
    pub const fn purpose(self) -> AtRestCustodyPurpose {
        match self {
            Self::HolderKeyring { .. } => AtRestCustodyPurpose::HolderKeyring,
            Self::InFlightLease { .. } => AtRestCustodyPurpose::InFlightLease,
            Self::SettledOutcomeSlot { .. } => AtRestCustodyPurpose::SettledOutcomeSlot,
            Self::PairwiseReaderSync { .. } => AtRestCustodyPurpose::PairwiseReaderSync,
        }
    }

    /// Projects the inherited [`AtRestContextFormDescriptor`].
    #[must_use]
    pub const fn context_form(self) -> AtRestContextFormDescriptor {
        match self {
            Self::HolderKeyring { context_form, .. }
            | Self::InFlightLease { context_form, .. }
            | Self::SettledOutcomeSlot { context_form, .. }
            | Self::PairwiseReaderSync { context_form, .. } => context_form,
        }
    }

    /// Resolves the purpose-aligned [`AtRestErasureReceiptFormDescriptor`] from `Erase` stage slots.
    #[must_use]
    pub const fn resolve(
        suite: AtRestCipherSuiteIdentifier,
        context_form: AtRestContextFormDescriptor,
    ) -> Self {
        match context_form.purpose() {
            AtRestCustodyPurpose::HolderKeyring => Self::HolderKeyring {
                suite,
                context_form,
            },
            AtRestCustodyPurpose::InFlightLease => Self::InFlightLease {
                suite,
                context_form,
            },
            AtRestCustodyPurpose::SettledOutcomeSlot => Self::SettledOutcomeSlot {
                suite,
                context_form,
            },
            AtRestCustodyPurpose::PairwiseReaderSync => Self::PairwiseReaderSync {
                suite,
                context_form,
            },
        }
    }

    /// Confirms that outer variant agrees with `context_form.purpose()`.
    pub fn validate(self) -> AtRestErasureReceiptFormResolveReturn {
        let expected_purpose = self.purpose();
        let actual_purpose = self.context_form().purpose();
        if expected_purpose != actual_purpose {
            return Err(
                AtRestCipherDeclarationError::InvalidContextPurposeForVariant {
                    expected_purpose,
                    actual_purpose,
                },
            );
        }
        Ok(self)
    }

    pub(super) fn encode_wire_bytes(
        self,
    ) -> InternalFixedBytesReturn<ERASURE_RECEIPT_FORM_WIRE_BYTES> {
        let validated = self.validate()?;
        Ok([
            validated.form_kind().wire_code(),
            validated.suite().wire_code(),
            validated.context_form().wire_code(),
        ])
    }

    pub(super) fn decode_wire_bytes(
        wire: [u8; ERASURE_RECEIPT_FORM_WIRE_BYTES],
    ) -> InternalAdmissionReturn<Self> {
        let kind = AtRestErasureReceiptFormKind::try_from_wire_code(wire[0])?;
        let suite = AtRestCipherSuiteIdentifier::try_from_wire_code(wire[1])?;
        let context_form = AtRestContextFormDescriptor::try_from_wire_code(wire[2])?;
        let candidate = match kind {
            AtRestErasureReceiptFormKind::HolderKeyring => Self::HolderKeyring {
                suite,
                context_form,
            },
            AtRestErasureReceiptFormKind::InFlightLease => Self::InFlightLease {
                suite,
                context_form,
            },
            AtRestErasureReceiptFormKind::SettledOutcomeSlot => Self::SettledOutcomeSlot {
                suite,
                context_form,
            },
            AtRestErasureReceiptFormKind::PairwiseReaderSync => Self::PairwiseReaderSync {
                suite,
                context_form,
            },
        };
        candidate.validate()
    }
}
