//! Closed error-domain, disposition, pre-effect disposition, input-slot, and single-use-input-kind identifier spellings, wire codes, boundary admissions, and disposition recovery projections for [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    ChainFormsDisposition, ChainFormsDispositionAdmissionReturn, ChainFormsErrorDomain,
    ChainFormsErrorDomainAdmissionReturn, ChainFormsErrorIdentifierError, ChainFormsInputSlot,
    ChainFormsInputSlotAdmissionReturn, ChainFormsPreEffectDisposition,
    ChainFormsPreEffectDispositionAdmissionReturn, ChainFormsSingleUseInputKind,
    ChainFormsSingleUseInputKindAdmissionReturn, InternalIdentifierAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ChainFormsErrorDomain,
    name: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(ChainFormsErrorIdentifierError::UnrecognizedIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: ChainFormsErrorDomain,
    wire_code: u8,
) -> InternalIdentifierAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(ChainFormsErrorIdentifierError::InvalidWireCode { domain, wire_code })
}

impl ChainFormsErrorDomain {
    /// Complete ordered array of all `5` closed [`ChainFormsErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::ErrorDomain,
        Self::Disposition,
        Self::PreEffectDisposition,
        Self::InputSlot,
        Self::SingleUseInputKind,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ErrorDomain => "error_domain",
            Self::Disposition => "chain_forms_disposition",
            Self::PreEffectDisposition => "chain_forms_pre_effect_disposition",
            Self::InputSlot => "chain_forms_input_slot",
            Self::SingleUseInputKind => "chain_forms_single_use_input_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ErrorDomain => 1,
            Self::Disposition => 2,
            Self::PreEffectDisposition => 3,
            Self::InputSlot => 4,
            Self::SingleUseInputKind => 5,
        }
    }

    /// Admits boundary text into [`ChainFormsErrorDomain`].
    pub fn try_from_name(name: &str) -> ChainFormsErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::ErrorDomain, name)
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsErrorDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsErrorDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::ErrorDomain, wire_code)
    }
}

impl Display for ChainFormsErrorDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for ChainFormsErrorDomain {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: &str) -> ChainFormsErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsErrorDomain {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: u8) -> ChainFormsErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsDisposition {
    /// Complete ordered array of all `4` closed [`ChainFormsDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1,
            Self::PreEffectFailure => 2,
            Self::SettledPostEffectFailure => 3,
            Self::AmbiguousInFlightFailure => 4,
        }
    }

    /// Admits boundary text into [`ChainFormsDisposition`].
    pub fn try_from_name(name: &str) -> ChainFormsDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsErrorDomain::Disposition,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsDisposition`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsDispositionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsErrorDomain::Disposition,
            wire_code,
        )
    }

    /// Returns `true` when unconsumed move-only single-use inputs may be returned to the caller (`ValueRefusal | PreEffectFailure`).
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Projects pre-effect dispositions into [`ChainFormsPreEffectDisposition`], returning `None` on post-custody dispositions.
    #[must_use]
    pub const fn as_pre_effect(self) -> Option<ChainFormsPreEffectDisposition> {
        match self {
            Self::ValueRefusal => Some(ChainFormsPreEffectDisposition::ValueRefusal),
            Self::PreEffectFailure => Some(ChainFormsPreEffectDisposition::PreEffectFailure),
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => None,
        }
    }
}

impl Display for ChainFormsDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for ChainFormsDisposition {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: &str) -> ChainFormsDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsDisposition {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: u8) -> ChainFormsDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsPreEffectDisposition {
    /// Complete ordered array of both closed [`ChainFormsPreEffectDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling (`"value_refusal"` or `"pre_effect_failure"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1,
            Self::PreEffectFailure => 2,
        }
    }

    /// Admits boundary text into [`ChainFormsPreEffectDisposition`].
    pub fn try_from_name(name: &str) -> ChainFormsPreEffectDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsErrorDomain::PreEffectDisposition,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsPreEffectDisposition`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsPreEffectDispositionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsErrorDomain::PreEffectDisposition,
            wire_code,
        )
    }

    /// Embeds this pre-effect disposition into [`ChainFormsDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ChainFormsDisposition {
        match self {
            Self::ValueRefusal => ChainFormsDisposition::ValueRefusal,
            Self::PreEffectFailure => ChainFormsDisposition::PreEffectFailure,
        }
    }
}

impl Display for ChainFormsPreEffectDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for ChainFormsPreEffectDisposition {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: &str) -> ChainFormsPreEffectDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsPreEffectDisposition {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: u8) -> ChainFormsPreEffectDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsInputSlot {
    /// Complete ordered array of all `21` closed [`ChainFormsInputSlot`] variants.
    pub const ALL: [Self; 21] = [
        Self::HandshakeKeyCommitment,
        Self::PqKeyCommitment,
        Self::DidDocumentAnchor,
        Self::DeliveryStatement,
        Self::PopStatement,
        Self::DeploymentHashCard,
        Self::ContentTerms,
        Self::PaymentAssetId,
        Self::DeploymentAllocation,
        Self::TargetContract,
        Self::ActingIdentity,
        Self::Caip2ChainId,
        Self::IntentNonce,
        Self::IntentCallPayload,
        Self::UnsignedIntentTranscript,
        Self::SignerKeyCommitment,
        Self::IntentSignature,
        Self::SignedIntent,
        Self::ClaimVoucher,
        Self::StatementTranscript,
        Self::CompatibilitySuite,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeKeyCommitment => "handshake_key_commitment",
            Self::PqKeyCommitment => "pq_key_commitment",
            Self::DidDocumentAnchor => "did_document_anchor",
            Self::DeliveryStatement => "delivery_statement",
            Self::PopStatement => "pop_statement",
            Self::DeploymentHashCard => "deployment_hash_card",
            Self::ContentTerms => "content_terms",
            Self::PaymentAssetId => "payment_asset_id",
            Self::DeploymentAllocation => "deployment_allocation",
            Self::TargetContract => "target_contract",
            Self::ActingIdentity => "acting_identity",
            Self::Caip2ChainId => "caip2_chain_id",
            Self::IntentNonce => "intent_nonce",
            Self::IntentCallPayload => "intent_call_payload",
            Self::UnsignedIntentTranscript => "unsigned_intent_transcript",
            Self::SignerKeyCommitment => "signer_key_commitment",
            Self::IntentSignature => "intent_signature",
            Self::SignedIntent => "signed_intent",
            Self::ClaimVoucher => "claim_voucher",
            Self::StatementTranscript => "statement_transcript",
            Self::CompatibilitySuite => "compatibility_suite",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=21_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HandshakeKeyCommitment => 1,
            Self::PqKeyCommitment => 2,
            Self::DidDocumentAnchor => 3,
            Self::DeliveryStatement => 4,
            Self::PopStatement => 5,
            Self::DeploymentHashCard => 6,
            Self::ContentTerms => 7,
            Self::PaymentAssetId => 8,
            Self::DeploymentAllocation => 9,
            Self::TargetContract => 10,
            Self::ActingIdentity => 11,
            Self::Caip2ChainId => 12,
            Self::IntentNonce => 13,
            Self::IntentCallPayload => 14,
            Self::UnsignedIntentTranscript => 15,
            Self::SignerKeyCommitment => 16,
            Self::IntentSignature => 17,
            Self::SignedIntent => 18,
            Self::ClaimVoucher => 19,
            Self::StatementTranscript => 20,
            Self::CompatibilitySuite => 21,
        }
    }

    /// Admits boundary text into [`ChainFormsInputSlot`].
    pub fn try_from_name(name: &str) -> ChainFormsInputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsErrorDomain::InputSlot,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsInputSlot`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsInputSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsErrorDomain::InputSlot,
            wire_code,
        )
    }
}

impl Display for ChainFormsInputSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for ChainFormsInputSlot {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: &str) -> ChainFormsInputSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsInputSlot {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: u8) -> ChainFormsInputSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsSingleUseInputKind {
    /// Complete ordered array of all `3` closed [`ChainFormsSingleUseInputKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::BoundaryWrapper,
        Self::SignedIntent,
        Self::ClaimVoucher,
    ];

    /// Total canonical lowercase snake-case spelling for this single-use input kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BoundaryWrapper => "boundary_single_use_wrapper",
            Self::SignedIntent => "signed_intent_product",
            Self::ClaimVoucher => "claim_voucher_product",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BoundaryWrapper => 1,
            Self::SignedIntent => 2,
            Self::ClaimVoucher => 3,
        }
    }

    /// Admits boundary text into [`ChainFormsSingleUseInputKind`].
    pub fn try_from_name(name: &str) -> ChainFormsSingleUseInputKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsErrorDomain::SingleUseInputKind,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsSingleUseInputKind`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsSingleUseInputKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsErrorDomain::SingleUseInputKind,
            wire_code,
        )
    }
}

impl Display for ChainFormsSingleUseInputKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for ChainFormsSingleUseInputKind {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: &str) -> ChainFormsSingleUseInputKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsSingleUseInputKind {
    type Error = ChainFormsErrorIdentifierError;

    fn try_from(value: u8) -> ChainFormsSingleUseInputKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
