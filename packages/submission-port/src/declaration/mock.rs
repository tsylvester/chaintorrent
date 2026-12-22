//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] inheritance bindings, fingerprint params, deduplication keys, and sponsorship envelopes.

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonce, IntentNonceConstructorParamsOverrides, MAX_SECP256K1_SIGNATURE_BYTES,
    build_caip2_chain_id, build_intent_nonce,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeReceiptParams, SponsorshipEnvelopeView, SubmissionDeduplicationKey,
    SubmissionDeduplicationKeyConstructorParams, SubmissionFingerprintParams,
    SubmissionInheritanceSource, SubmissionOutputFieldInheritance, SubmissionOutputProperty,
};

pub use super::mock_conformance::run_submission_declaration_form_conformance;
pub use super::mock_plan_and_conformance::*;
pub use super::mock_proptest::*;
pub use super::mock_proptest_malformed::*;
pub use super::mock_quota_and_receipt::*;

pub(super) const DEFAULT_BASE_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_PQ_CHAIN_ID: u64 = 512_001;
pub(super) const DEFAULT_EXPIRES_AT_UNIX_SECONDS: u64 = 1_900_000_600;
pub(super) const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
pub(super) const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] =
    b"chaintorrent-submission-test-fingerprint-key";

pub(super) fn default_evm_principal(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        })),
    })
}

pub(super) fn default_pq_principal(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [fill; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    })
}

/// Optional field overrides for [`build_submission_output_field_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionOutputFieldInheritanceOverrides {
    /// Optional replacement [`SubmissionOutputProperty`].
    pub output_property: Option<SubmissionOutputProperty>,
    /// Optional replacement [`SubmissionInheritanceSource`].
    pub source: Option<SubmissionInheritanceSource>,
}

/// Builds a valid [`SubmissionOutputFieldInheritance`] defaulting to `(ChainId, SignedIntentSlot)`.
#[must_use]
pub fn build_submission_output_field_inheritance(
    overrides: SubmissionOutputFieldInheritanceOverrides,
) -> SubmissionOutputFieldInheritance {
    SubmissionOutputFieldInheritance {
        output_property: overrides
            .output_property
            .unwrap_or(SubmissionOutputProperty::ChainId),
        source: overrides
            .source
            .unwrap_or(SubmissionInheritanceSource::SignedIntentSlot),
    }
}

/// Optional field overrides for [`build_submission_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionFingerprintParamsOverrides<'a> {
    /// Optional replacement `KMAC256` keying slice.
    pub digest_key: Option<&'a [u8]>,
}

/// Builds valid [`SubmissionFingerprintParams`].
#[must_use]
pub fn build_submission_fingerprint_params<'a>(
    overrides: SubmissionFingerprintParamsOverrides<'a>,
) -> SubmissionFingerprintParams<'a> {
    SubmissionFingerprintParams {
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_FINGERPRINT_DIGEST_KEY),
    }
}

/// Optional field overrides for [`build_submission_deduplication_key_constructor_params`] and [`build_submission_deduplication_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionDeduplicationKeyConstructorParamsOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement acting identity principal.
    pub acting_identity: Option<PrincipalId>,
    /// Optional replacement target contract principal.
    pub target_contract: Option<PrincipalId>,
    /// Optional replacement signed-intent action kind.
    pub action_kind: Option<IntentActionKind>,
    /// Optional replacement explicit monotonic `IntentNonce`.
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement expiration timestamp in Unix seconds.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement `64`-byte unsigned intent commitment.
    pub unsigned_intent_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds valid [`SubmissionDeduplicationKeyConstructorParams`] aligning unspecified principals to `chain_id.namespace()`.
#[must_use]
pub fn build_submission_deduplication_key_constructor_params(
    overrides: SubmissionDeduplicationKeyConstructorParamsOverrides,
) -> SubmissionDeduplicationKeyConstructorParams {
    let chain_id = overrides.chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_BASE_CHAIN_ID),
        })
    });
    let (default_acting, default_target) = match chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => (default_evm_principal(0x22), default_evm_principal(0x11)),
        Caip2ChainNamespace::ChainPq => (default_pq_principal(0x22), default_pq_principal(0x11)),
    };
    SubmissionDeduplicationKeyConstructorParams {
        chain_id,
        acting_identity: overrides.acting_identity.unwrap_or(default_acting),
        target_contract: overrides.target_contract.unwrap_or(default_target),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Grant),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        unsigned_intent_commitment: overrides
            .unsigned_intent_commitment
            .unwrap_or([0x33_u8; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Builds a valid real [`SubmissionDeduplicationKey`] via [`SubmissionDeduplicationKey::try_new`].
#[must_use]
pub fn build_submission_deduplication_key(
    overrides: SubmissionDeduplicationKeyConstructorParamsOverrides,
) -> SubmissionDeduplicationKey {
    SubmissionDeduplicationKey::try_new(build_submission_deduplication_key_constructor_params(
        overrides,
    ))
    .expect("built SubmissionDeduplicationKeyConstructorParams satisfy all invariants")
}

/// Optional field overrides for [`build_sponsorship_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SponsorshipEnvelopeViewOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement sponsor principal.
    pub sponsor_principal: Option<PrincipalId>,
    /// Optional replacement beneficiary principal.
    pub beneficiary_principal: Option<PrincipalId>,
    /// Optional replacement `IntentNonce`.
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement `64`-byte unsigned intent digest.
    pub unsigned_intent_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement sponsorship units ceiling.
    pub max_sponsor_units: Option<u64>,
    /// Optional replacement validity timestamp in Unix seconds.
    pub valid_until_unix_seconds: Option<u64>,
    /// Optional replacement sponsor signature scheme.
    pub sponsor_scheme: Option<SignatureSchemeId>,
    /// Optional replacement sponsor public-key commitment.
    pub sponsor_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement sponsor signature bytes.
    pub sponsor_signature: Option<Vec<u8>>,
}

/// Builds a valid [`SponsorshipEnvelopeView`] aligned with `chain_id.namespace()`.
#[must_use]
pub fn build_sponsorship_envelope_view(
    overrides: SponsorshipEnvelopeViewOverrides,
) -> SponsorshipEnvelopeView {
    let chain_id = overrides.chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_BASE_CHAIN_ID),
        })
    });
    let (def_sponsor, def_beneficiary, def_scheme, def_sig) = match chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => (
            default_evm_principal(0xA1),
            default_evm_principal(0xB2),
            SignatureSchemeId::Secp256k1,
            vec![0x77_u8; MAX_SECP256K1_SIGNATURE_BYTES],
        ),
        Caip2ChainNamespace::ChainPq => (
            default_pq_principal(0xA1),
            default_pq_principal(0xB2),
            SignatureSchemeId::MlDsa87,
            vec![0x88_u8; ML_DSA_87_SIGNATURE_BYTES],
        ),
    };
    SponsorshipEnvelopeView {
        chain_id,
        sponsor_principal: overrides.sponsor_principal.unwrap_or(def_sponsor),
        beneficiary_principal: overrides.beneficiary_principal.unwrap_or(def_beneficiary),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        unsigned_intent_digest: overrides
            .unsigned_intent_digest
            .unwrap_or([0x44_u8; BYTES64_IDENTIFIER_BYTES]),
        max_sponsor_units: overrides.max_sponsor_units.unwrap_or(50_000),
        valid_until_unix_seconds: overrides
            .valid_until_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        sponsor_scheme: overrides.sponsor_scheme.unwrap_or(def_scheme),
        sponsor_key_commitment: overrides
            .sponsor_key_commitment
            .unwrap_or([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
        sponsor_signature: overrides.sponsor_signature.unwrap_or(def_sig),
    }
}

/// Optional field overrides for [`build_sponsorship_envelope_constructor_params`] and [`build_sponsorship_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SponsorshipEnvelopeConstructorParamsOverrides {
    /// Optional replacement [`SponsorshipEnvelopeFormDescriptor`].
    pub form_descriptor: Option<SponsorshipEnvelopeFormDescriptor>,
    /// Optional replacement [`SponsorshipEnvelopeView`].
    pub view: Option<SponsorshipEnvelopeView>,
}

/// Builds valid [`SponsorshipEnvelopeConstructorParams`], aligning unspecified `view` to `form_descriptor`.
#[must_use]
pub fn build_sponsorship_envelope_constructor_params(
    overrides: SponsorshipEnvelopeConstructorParamsOverrides,
) -> SponsorshipEnvelopeConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster);
    let view = overrides.view.unwrap_or_else(|| {
        let chain_id = match form_descriptor {
            SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster => {
                build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::Eip155),
                    chain_id: Some(DEFAULT_BASE_CHAIN_ID),
                })
            }
            SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87 => {
                build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(DEFAULT_PQ_CHAIN_ID),
                })
            }
        };
        build_sponsorship_envelope_view(SponsorshipEnvelopeViewOverrides {
            chain_id: Some(chain_id),
            ..Default::default()
        })
    });
    SponsorshipEnvelopeConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid real [`SponsorshipEnvelope`] via [`SponsorshipEnvelope::try_new`].
#[must_use]
pub fn build_sponsorship_envelope(
    overrides: SponsorshipEnvelopeConstructorParamsOverrides,
) -> SponsorshipEnvelope {
    SponsorshipEnvelope::try_new(build_sponsorship_envelope_constructor_params(overrides))
        .expect("built SponsorshipEnvelopeConstructorParams satisfy all invariants")
}

/// Optional field overrides for [`build_sponsorship_envelope_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SponsorshipEnvelopeReceiptParamsOverrides {
    /// Optional replacement accepted [`SponsorshipEnvelopeFormDescriptor`].
    pub accepted_form: Option<SponsorshipEnvelopeFormDescriptor>,
}

/// Builds valid [`SponsorshipEnvelopeReceiptParams`].
#[must_use]
pub fn build_sponsorship_envelope_receipt_params(
    overrides: SponsorshipEnvelopeReceiptParamsOverrides,
) -> SponsorshipEnvelopeReceiptParams {
    SponsorshipEnvelopeReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
    }
}
