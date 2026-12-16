//! Closed identifier methods, principal projections, `ElGamalPopContext` construction/accessors, and `ElGamalEnvelopeSuiteDeclaration` methods for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES,
    TargetGroupEncodingIdentifier, WIDE_SCALAR_REDUCTION_BYTES,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    BYTES64_DIGEST_LENGTH, EVM_PRINCIPAL_BYTE_LENGTH, EVM_PRINCIPAL_BYTE_LENGTH_U16,
    EVM_PRINCIPAL_FRAME_TAG, ElGamalEnvelopeIdentifierDomain,
    ElGamalEnvelopeIdentifierDomainAdmissionReturn, ElGamalEnvelopeSuiteDeclaration,
    ElGamalPopContext, ElGamalPopContextConstructorParams, ElGamalPopContextField,
    ElGamalPopContextFieldAdmissionReturn, ElGamalPopContextTryNewReturn, ElGamalPopPrincipalBytes,
    ElGamalSecretSlot, ElGamalSecretSlotAdmissionReturn, PROTOCOL_PRINCIPAL_BYTE_LENGTH,
    PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16, PROTOCOL_PRINCIPAL_FRAME_TAG,
};
use super::interface_error::ElGamalEnvelopeError;

impl ElGamalEnvelopeIdentifierDomain {
    /// Complete ordered array of all four closed [`ElGamalEnvelopeIdentifierDomain`] variants.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::SecretSlot,
        Self::PopContextField,
        Self::ConformanceCheck,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SecretSlot => "secret_slot",
            Self::PopContextField => "pop_context_field",
            Self::ConformanceCheck => "conformance_check",
        }
    }

    /// Admits boundary text into [`ElGamalEnvelopeIdentifierDomain`].
    pub fn try_from_name(name: &str) -> ElGamalEnvelopeIdentifierDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for ElGamalEnvelopeIdentifierDomain {
    type Error = ElGamalEnvelopeError;

    fn try_from(value: &str) -> ElGamalEnvelopeIdentifierDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl ElGamalSecretSlot {
    /// Complete ordered array of all six closed [`ElGamalSecretSlot`] variants.
    pub const ALL: [Self; 6] = [
        Self::RecipientScalarX,
        Self::RecipientScalarY,
        Self::PopNonceK1,
        Self::PopNonceK2,
        Self::WrapCoinRho,
        Self::WrapCoinSigma,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this secret slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecipientScalarX => "recipient_scalar_x",
            Self::RecipientScalarY => "recipient_scalar_y",
            Self::PopNonceK1 => "pop_nonce_k1",
            Self::PopNonceK2 => "pop_nonce_k2",
            Self::WrapCoinRho => "wrap_coin_rho",
            Self::WrapCoinSigma => "wrap_coin_sigma",
        }
    }

    /// Admits boundary text into [`ElGamalSecretSlot`].
    pub fn try_from_name(name: &str) -> ElGamalSecretSlotAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::SecretSlot,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Projects the canonical `32`-byte [`SecretFormDescriptor`] governing this secret slot.
    #[must_use]
    pub const fn canonical_secret_form(self) -> SecretFormDescriptor {
        match self {
            Self::RecipientScalarX | Self::RecipientScalarY => {
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: SCALAR_CANONICAL_BYTES,
                }
            }
            Self::PopNonceK1 | Self::PopNonceK2 => SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
            Self::WrapCoinRho | Self::WrapCoinSigma => SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        }
    }

    /// Projects the [`SecretMaterialKind`] of [`Self::canonical_secret_form`].
    #[must_use]
    pub fn canonical_material_kind(self) -> SecretMaterialKind {
        self.canonical_secret_form().material_kind()
    }

    /// Projects the expected seed [`SecretFormDescriptor`] (`64`-byte `EntropyDraw` when `is_wide`, or `32`-byte canonical form).
    #[must_use]
    pub const fn expected_seed_secret_form(self, is_wide: bool) -> SecretFormDescriptor {
        if is_wide {
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
            }
        } else {
            self.canonical_secret_form()
        }
    }

    /// Checks whether `actual_form` satisfies width (`64` vs `32` B) and material-kind (`canonical_material_kind` or `EntropyDraw`) admission for `(self, is_wide)`.
    #[must_use]
    pub fn admits_seed_secret_form(self, is_wide: bool, actual_form: SecretFormDescriptor) -> bool {
        let expected_width = if is_wide {
            WIDE_SCALAR_REDUCTION_BYTES
        } else {
            SCALAR_CANONICAL_BYTES
        };
        let actual_kind = actual_form.material_kind();
        actual_form.declared_byte_length() == expected_width
            && (actual_kind == self.canonical_material_kind()
                || actual_kind == SecretMaterialKind::EntropyDraw)
    }
}

impl TryFrom<&str> for ElGamalSecretSlot {
    type Error = ElGamalEnvelopeError;

    fn try_from(value: &str) -> ElGamalSecretSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl ElGamalPopContextField {
    /// Complete ordered array of all four closed [`ElGamalPopContextField`] variants.
    pub const ALL: [Self; 4] = [
        Self::SuiteId,
        Self::RecipientPrincipal,
        Self::SignerKeyCommitment,
        Self::PublicKeyDigest,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this PoP context field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SuiteId => "suite_id",
            Self::RecipientPrincipal => "recipient_principal",
            Self::SignerKeyCommitment => "signer_key_commitment",
            Self::PublicKeyDigest => "public_key_digest",
        }
    }

    /// Admits boundary text into [`ElGamalPopContextField`].
    pub fn try_from_name(name: &str) -> ElGamalPopContextFieldAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::PopContextField,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for ElGamalPopContextField {
    type Error = ElGamalEnvelopeError;

    fn try_from(value: &str) -> ElGamalPopContextFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl ElGamalPopPrincipalBytes {
    /// Projects the nonzero transcript framing tag (`1_u8` for `Evm20`, `2_u8` for `Protocol64`).
    #[must_use]
    pub const fn frame_tag(self) -> u8 {
        match self {
            Self::Evm20(_) => EVM_PRINCIPAL_FRAME_TAG,
            Self::Protocol64(_) => PROTOCOL_PRINCIPAL_FRAME_TAG,
        }
    }

    /// Projects the exact `u16` principal byte width (`20_u16` or `64_u16`).
    #[must_use]
    pub const fn byte_length_u16(self) -> u16 {
        match self {
            Self::Evm20(_) => EVM_PRINCIPAL_BYTE_LENGTH_U16,
            Self::Protocol64(_) => PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16,
        }
    }

    /// Borrows the `20`-byte or `64`-byte principal identifier slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Evm20(bytes) => bytes.as_slice(),
            Self::Protocol64(bytes) => bytes.as_slice(),
        }
    }

    /// Reports whether every byte of this principal identifier is zero.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        match self {
            Self::Evm20(bytes) => *bytes == [0_u8; EVM_PRINCIPAL_BYTE_LENGTH],
            Self::Protocol64(bytes) => *bytes == [0_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
        }
    }
}

impl ElGamalPopContext {
    /// Constructs a validated [`ElGamalPopContext`] enforcing pairing algebra membership, non-zero `signer_scheme_id`, and non-zero registration-commitment fields.
    pub fn try_new(params: ElGamalPopContextConstructorParams) -> ElGamalPopContextTryNewReturn {
        if !params.envelope_algebra.uses_pairing_algebra() {
            return Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
                envelope_algebra: params.envelope_algebra,
            });
        }
        if params.signer_scheme_id == 0 {
            return Err(ElGamalEnvelopeError::ZeroPopSignerSchemeId);
        }
        if params.suite_id_bytes == [0_u8; BYTES64_DIGEST_LENGTH] {
            return Err(ElGamalEnvelopeError::ZeroPopContextComponent {
                field: ElGamalPopContextField::SuiteId,
            });
        }
        if params.recipient_principal.is_all_zero() {
            return Err(ElGamalEnvelopeError::ZeroPopContextComponent {
                field: ElGamalPopContextField::RecipientPrincipal,
            });
        }
        if params.signer_key_commitment_bytes == [0_u8; BYTES64_DIGEST_LENGTH] {
            return Err(ElGamalEnvelopeError::ZeroPopContextComponent {
                field: ElGamalPopContextField::SignerKeyCommitment,
            });
        }
        if params.public_key_digest == [0_u8; BYTES64_DIGEST_LENGTH] {
            return Err(ElGamalEnvelopeError::ZeroPopContextComponent {
                field: ElGamalPopContextField::PublicKeyDigest,
            });
        }
        Ok(Self {
            envelope_algebra: params.envelope_algebra,
            suite_id_bytes: params.suite_id_bytes,
            recipient_principal: params.recipient_principal,
            signer_scheme_id: params.signer_scheme_id,
            signer_key_commitment_bytes: params.signer_key_commitment_bytes,
            public_key_digest: params.public_key_digest,
        })
    }

    /// Returns the validated pairing [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }

    /// Returns the validated non-zero `64`-byte suite identifier digest.
    #[must_use]
    pub const fn suite_id_bytes(&self) -> [u8; BYTES64_DIGEST_LENGTH] {
        self.suite_id_bytes
    }

    /// Returns the validated non-zero [`ElGamalPopPrincipalBytes`].
    #[must_use]
    pub const fn recipient_principal(&self) -> ElGamalPopPrincipalBytes {
        self.recipient_principal
    }

    /// Returns the validated non-zero `u16` authorizing signer-scheme wire code.
    #[must_use]
    pub const fn signer_scheme_id(&self) -> u16 {
        self.signer_scheme_id
    }

    /// Returns the validated non-zero `64`-byte signer key commitment digest.
    #[must_use]
    pub const fn signer_key_commitment_bytes(&self) -> [u8; BYTES64_DIGEST_LENGTH] {
        self.signer_key_commitment_bytes
    }

    /// Returns the validated non-zero `64`-byte recipient public-key digest.
    #[must_use]
    pub const fn public_key_digest(&self) -> [u8; BYTES64_DIGEST_LENGTH] {
        self.public_key_digest
    }
}

impl ElGamalEnvelopeSuiteDeclaration {
    /// Returns the validated [`PairingCurveIdentifier`].
    #[must_use]
    pub const fn curve(&self) -> PairingCurveIdentifier {
        self.curve
    }

    /// Returns the validated [`PairingVerifierFormIdentifier`].
    #[must_use]
    pub const fn verifier_form(&self) -> PairingVerifierFormIdentifier {
        self.verifier_form
    }

    /// Returns the validated [`TargetGroupEncodingIdentifier`].
    #[must_use]
    pub const fn target_group_encoding(&self) -> TargetGroupEncodingIdentifier {
        self.target_group_encoding
    }

    /// Returns the validated [`ScalarFieldModulusId`].
    #[must_use]
    pub const fn scalar_modulus_id(&self) -> ScalarFieldModulusId {
        self.scalar_modulus_id
    }

    /// Returns the validated [`HashToScalarAlgorithmId`].
    #[must_use]
    pub const fn scalar_hash_algorithm(&self) -> HashToScalarAlgorithmId {
        self.scalar_hash_algorithm
    }

    /// Reports whether `envelope_algebra` is a pairing recipient algebra compatible with `self.curve()`.
    #[must_use]
    pub const fn admits_envelope_algebra(
        &self,
        envelope_algebra: EnvelopeAlgebraIdentifier,
    ) -> bool {
        match (self.curve, envelope_algebra) {
            (
                PairingCurveIdentifier::Bls12_381,
                EnvelopeAlgebraIdentifier::ElGamalBls12_381
                | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            )
            | (PairingCurveIdentifier::Bn254, EnvelopeAlgebraIdentifier::ElGamalBn254) => true,
            (
                PairingCurveIdentifier::Bls12_381 | PairingCurveIdentifier::Bn254,
                EnvelopeAlgebraIdentifier::ModuleLweCat5
                | EnvelopeAlgebraIdentifier::ModuleLweCat3
                | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            )
            | (PairingCurveIdentifier::Bls12_381, EnvelopeAlgebraIdentifier::ElGamalBn254)
            | (
                PairingCurveIdentifier::Bn254,
                EnvelopeAlgebraIdentifier::ElGamalBls12_381
                | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            ) => false,
        }
    }

    /// Reports whether `(envelope_algebra, credential_form)` is admitted by this pairing suite.
    #[must_use]
    pub const fn admits_credential_form(
        &self,
        envelope_algebra: EnvelopeAlgebraIdentifier,
        credential_form: CredentialForm,
    ) -> bool {
        self.admits_envelope_algebra(envelope_algebra)
            && credential_form.capability_choice().uses_pairing_algebra()
            && envelope_algebra.admits_credential_form(credential_form)
    }
}
