//! Form encoder (`try_new`), form-descriptor reader (`form_descriptor`), receipt-decoder conformance check (`decode_receipt`), and `KMAC256` fingerprinter (`keyed_digest`) for [`TlsProfileDescriptor`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};

use super::interface::{
    InternalUnitReturn, SignatureSchemeId, TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier,
    TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};
use super::interface_error::KeyCommitmentError;
use super::interface_products::{
    KeyCommitmentKeyedDigestReturn, PinnedTlsProfileView, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorDecodeReceiptReturn,
    TlsProfileDescriptorReceiptParams, TlsProfileDescriptorTryNewReturn, TlsProfileDescriptorView,
    WebPkiTlsProfileView,
};
use super::products_commitments::{
    PRODUCT_TAG_TLS_PROFILE_DESCRIPTOR, compute_product_keyed_digest, decode_versioned_evm_frame,
    encode_versioned_evm_frame,
};

struct TlsCommonHygieneInput {
    expected_mode: TlsPeerAuthenticationMode,
    actual_mode: TlsPeerAuthenticationMode,
    primary_group: TlsKeyExchangeGroupIdentifier,
    classical_only_ecdhe_enabled: bool,
    kyber_draft_enabled: bool,
    fips203_ek_validation_required: bool,
    hedged_encapsulation_rng_required: bool,
    zero_rtt_early_data_enabled: bool,
}

fn validate_tls_common_hygiene(input: TlsCommonHygieneInput) -> InternalUnitReturn {
    if input.actual_mode != input.expected_mode {
        return Err(KeyCommitmentError::TlsPeerAuthenticationModeMismatch {
            expected_mode: input.expected_mode,
            actual_mode: input.actual_mode,
        });
    }
    if !input.primary_group.is_category5_primary_capable() {
        return Err(KeyCommitmentError::NonCategory5PrimaryTlsGroup {
            actual_group: input.primary_group,
        });
    }
    if input.classical_only_ecdhe_enabled {
        return Err(KeyCommitmentError::ClassicalOnlyEcdheEnabled);
    }
    if input.kyber_draft_enabled {
        return Err(KeyCommitmentError::KyberDraftEnabled);
    }
    if !input.fips203_ek_validation_required {
        return Err(KeyCommitmentError::Fips203EkValidationDisabled);
    }
    if !input.hedged_encapsulation_rng_required {
        return Err(KeyCommitmentError::HedgedEncapsulationRngDisabled);
    }
    if input.zero_rtt_early_data_enabled {
        return Err(KeyCommitmentError::ZeroRttEarlyDataEnabled);
    }
    Ok(())
}

impl TlsProfileDescriptor {
    /// Validates and canonically ABI-encodes an `XA-11@v2` [`TlsProfileDescriptorView`].
    pub fn try_new(
        params: TlsProfileDescriptorConstructorParams,
    ) -> TlsProfileDescriptorTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(KeyCommitmentError::TlsProfileDescriptorFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let expected_mode = params.form_descriptor.peer_authentication_mode();
        let schema = params.form_descriptor.schema()?;
        let encoding = match params.view {
            TlsProfileDescriptorView::PinnedMlDsa87Channel(pinned) => {
                validate_tls_common_hygiene(TlsCommonHygieneInput {
                    expected_mode,
                    actual_mode: pinned.peer_authentication_mode,
                    primary_group: pinned.primary_group,
                    classical_only_ecdhe_enabled: pinned.classical_only_ecdhe_enabled,
                    kyber_draft_enabled: pinned.kyber_draft_enabled,
                    fips203_ek_validation_required: pinned.fips203_ek_validation_required,
                    hedged_encapsulation_rng_required: pinned.hedged_encapsulation_rng_required,
                    zero_rtt_early_data_enabled: pinned.zero_rtt_early_data_enabled,
                })?;
                if !pinned
                    .pinned_peer_scheme
                    .has_pq_rotation_and_migration_authority()
                {
                    return Err(KeyCommitmentError::NonMlDsa87PinnedTlsPeerScheme {
                        actual_scheme: pinned.pinned_peer_scheme,
                    });
                }
                if pinned.pinned_mldsa87_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment);
                }
                encode_versioned_evm_frame(
                    schema,
                    vec![
                        FieldValue::Uint16(pinned.primary_group.wire_code()),
                        FieldValue::Uint16(pinned.fallback_floor_group.wire_code()),
                        FieldValue::Uint16(pinned.cipher_suite.wire_code()),
                        FieldValue::Uint8(pinned.peer_authentication_mode.wire_code()),
                        FieldValue::Bool(pinned.classical_only_ecdhe_enabled),
                        FieldValue::Bool(pinned.kyber_draft_enabled),
                        FieldValue::Bool(pinned.fips203_ek_validation_required),
                        FieldValue::Bool(pinned.hedged_encapsulation_rng_required),
                        FieldValue::Bool(pinned.zero_rtt_early_data_enabled),
                        FieldValue::Uint16(pinned.pinned_peer_scheme.wire_code()),
                        FieldValue::Bytes64(pinned.pinned_mldsa87_key_commitment),
                    ],
                )?
            }
            TlsProfileDescriptorView::WebPkiBrowserEndpoint(webpki) => {
                validate_tls_common_hygiene(TlsCommonHygieneInput {
                    expected_mode,
                    actual_mode: webpki.peer_authentication_mode,
                    primary_group: webpki.primary_group,
                    classical_only_ecdhe_enabled: webpki.classical_only_ecdhe_enabled,
                    kyber_draft_enabled: webpki.kyber_draft_enabled,
                    fips203_ek_validation_required: webpki.fips203_ek_validation_required,
                    hedged_encapsulation_rng_required: webpki.hedged_encapsulation_rng_required,
                    zero_rtt_early_data_enabled: webpki.zero_rtt_early_data_enabled,
                })?;
                encode_versioned_evm_frame(
                    schema,
                    vec![
                        FieldValue::Uint16(webpki.primary_group.wire_code()),
                        FieldValue::Uint16(webpki.fallback_floor_group.wire_code()),
                        FieldValue::Uint16(webpki.cipher_suite.wire_code()),
                        FieldValue::Uint8(webpki.peer_authentication_mode.wire_code()),
                        FieldValue::Bool(webpki.classical_only_ecdhe_enabled),
                        FieldValue::Bool(webpki.kyber_draft_enabled),
                        FieldValue::Bool(webpki.fips203_ek_validation_required),
                        FieldValue::Bool(webpki.hedged_encapsulation_rng_required),
                        FieldValue::Bool(webpki.zero_rtt_early_data_enabled),
                    ],
                )?
            }
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`TlsProfileDescriptorFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> TlsProfileDescriptorFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`TlsProfileDescriptorView`].
    pub fn decode_receipt(
        &self,
        params: TlsProfileDescriptorReceiptParams,
    ) -> TlsProfileDescriptorDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(KeyCommitmentError::TlsProfileDescriptorFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_mode = params.accepted_form.peer_authentication_mode();
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        match params.accepted_form {
            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
                let [
                    FieldValue::Uint16(primary_code),
                    FieldValue::Uint16(fallback_code),
                    FieldValue::Uint16(cipher_code),
                    FieldValue::Uint8(auth_code),
                    FieldValue::Bool(classical_only_ecdhe_enabled),
                    FieldValue::Bool(kyber_draft_enabled),
                    FieldValue::Bool(fips203_ek_validation_required),
                    FieldValue::Bool(hedged_encapsulation_rng_required),
                    FieldValue::Bool(zero_rtt_early_data_enabled),
                    FieldValue::Uint16(peer_scheme_code),
                    FieldValue::Bytes64(pinned_mldsa87_key_commitment),
                ] = frame.fields()
                else {
                    return Err(KeyCommitmentError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 11,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let primary_group =
                    TlsKeyExchangeGroupIdentifier::try_from_wire_code(*primary_code)?;
                let fallback_floor_group =
                    TlsKeyExchangeGroupIdentifier::try_from_wire_code(*fallback_code)?;
                let cipher_suite = TlsCipherSuiteIdentifier::try_from_wire_code(*cipher_code)?;
                let peer_authentication_mode =
                    TlsPeerAuthenticationMode::try_from_wire_code(*auth_code)?;
                let pinned_peer_scheme = SignatureSchemeId::try_from_wire_code(*peer_scheme_code)?;
                validate_tls_common_hygiene(TlsCommonHygieneInput {
                    expected_mode,
                    actual_mode: peer_authentication_mode,
                    primary_group,
                    classical_only_ecdhe_enabled: *classical_only_ecdhe_enabled,
                    kyber_draft_enabled: *kyber_draft_enabled,
                    fips203_ek_validation_required: *fips203_ek_validation_required,
                    hedged_encapsulation_rng_required: *hedged_encapsulation_rng_required,
                    zero_rtt_early_data_enabled: *zero_rtt_early_data_enabled,
                })?;
                if !pinned_peer_scheme.has_pq_rotation_and_migration_authority() {
                    return Err(KeyCommitmentError::NonMlDsa87PinnedTlsPeerScheme {
                        actual_scheme: pinned_peer_scheme,
                    });
                }
                if *pinned_mldsa87_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment);
                }
                Ok(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                    PinnedTlsProfileView {
                        primary_group,
                        fallback_floor_group,
                        cipher_suite,
                        peer_authentication_mode,
                        classical_only_ecdhe_enabled: *classical_only_ecdhe_enabled,
                        kyber_draft_enabled: *kyber_draft_enabled,
                        fips203_ek_validation_required: *fips203_ek_validation_required,
                        hedged_encapsulation_rng_required: *hedged_encapsulation_rng_required,
                        zero_rtt_early_data_enabled: *zero_rtt_early_data_enabled,
                        pinned_peer_scheme,
                        pinned_mldsa87_key_commitment: *pinned_mldsa87_key_commitment,
                    },
                ))
            }
            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
                let [
                    FieldValue::Uint16(primary_code),
                    FieldValue::Uint16(fallback_code),
                    FieldValue::Uint16(cipher_code),
                    FieldValue::Uint8(auth_code),
                    FieldValue::Bool(classical_only_ecdhe_enabled),
                    FieldValue::Bool(kyber_draft_enabled),
                    FieldValue::Bool(fips203_ek_validation_required),
                    FieldValue::Bool(hedged_encapsulation_rng_required),
                    FieldValue::Bool(zero_rtt_early_data_enabled),
                ] = frame.fields()
                else {
                    return Err(KeyCommitmentError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 9,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let primary_group =
                    TlsKeyExchangeGroupIdentifier::try_from_wire_code(*primary_code)?;
                let fallback_floor_group =
                    TlsKeyExchangeGroupIdentifier::try_from_wire_code(*fallback_code)?;
                let cipher_suite = TlsCipherSuiteIdentifier::try_from_wire_code(*cipher_code)?;
                let peer_authentication_mode =
                    TlsPeerAuthenticationMode::try_from_wire_code(*auth_code)?;
                validate_tls_common_hygiene(TlsCommonHygieneInput {
                    expected_mode,
                    actual_mode: peer_authentication_mode,
                    primary_group,
                    classical_only_ecdhe_enabled: *classical_only_ecdhe_enabled,
                    kyber_draft_enabled: *kyber_draft_enabled,
                    fips203_ek_validation_required: *fips203_ek_validation_required,
                    hedged_encapsulation_rng_required: *hedged_encapsulation_rng_required,
                    zero_rtt_early_data_enabled: *zero_rtt_early_data_enabled,
                })?;
                Ok(TlsProfileDescriptorView::WebPkiBrowserEndpoint(
                    WebPkiTlsProfileView {
                        primary_group,
                        fallback_floor_group,
                        cipher_suite,
                        peer_authentication_mode,
                        classical_only_ecdhe_enabled: *classical_only_ecdhe_enabled,
                        kyber_draft_enabled: *kyber_draft_enabled,
                        fips203_ek_validation_required: *fips203_ek_validation_required,
                        hedged_encapsulation_rng_required: *hedged_encapsulation_rng_required,
                        zero_rtt_early_data_enabled: *zero_rtt_early_data_enabled,
                    },
                ))
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret or private encoding bytes.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> KeyCommitmentKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_TLS_PROFILE_DESCRIPTOR,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
