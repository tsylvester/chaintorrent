//! Validated `0x0042`/`0x0051` KEM challenge ciphertext and `Q17g` bootstrap commitment artifact implementations for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::envelope_and_pop_forms::{
    FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, SEC1_UNCOMPRESSED_POINT_TAG,
};
use protocol_products::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES;

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor,
    PairingKemSuite,
};

use super::interface::{
    CommitRevealBootstrapArtifact, CommitRevealBootstrapArtifactConstructorParams,
    CommitRevealBootstrapArtifactParts, CommitRevealBootstrapArtifactReturn,
    MlKem1024ChallengeCiphertext, MlKem1024ChallengeCiphertextConstructorParams,
    MlKem1024ChallengeCiphertextReturn, MlKem1024P384ChallengeCiphertext,
    MlKem1024P384ChallengeCiphertextConstructorParams, MlKem1024P384ChallengeCiphertextReturn,
    PairingBootstrapCommitmentArtifact, PairingPortValidationError, PairwiseKemChallengeCiphertext,
    ScannedQr512BootstrapArtifact, ScannedQr512BootstrapArtifactConstructorParams,
    ScannedQr512BootstrapArtifactReturn,
};

const P384_COORDINATE_BYTES: usize = 48;
const ZERO_P384_COORDINATE: [u8; P384_COORDINATE_BYTES] = [0_u8; P384_COORDINATE_BYTES];

const EXPECTED_COMMIT_REVEAL_TOKEN_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

impl MlKem1024ChallengeCiphertext {
    /// Validates and constructs a pure post-quantum `ML-KEM-1024` (`0x0042`) challenge ciphertext, refusing all-zero bytes.
    pub fn try_new(
        params: MlKem1024ChallengeCiphertextConstructorParams,
    ) -> MlKem1024ChallengeCiphertextReturn {
        if params.mlkem_ciphertext_ct == [0_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES] {
            return Err(PairingPortValidationError::ZeroMlKemChallengeCiphertext);
        }
        Ok(Self {
            mlkem_ciphertext_ct: params.mlkem_ciphertext_ct,
        })
    }

    /// Borrows the validated non-zero `1_568`-byte `ML-KEM-1024` challenge ciphertext.
    #[must_use]
    pub const fn mlkem_ciphertext_ct(&self) -> &[u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES] {
        &self.mlkem_ciphertext_ct
    }
}

impl MlKem1024P384ChallengeCiphertext {
    /// Validates and constructs a hybrid `MLKEM1024-P384` (`0x0051`) challenge ciphertext, refusing all-zero `ML-KEM` bytes, non-`0x04` SEC1 point tags, and zero `P-384` coordinates.
    pub fn try_new(
        params: MlKem1024P384ChallengeCiphertextConstructorParams,
    ) -> MlKem1024P384ChallengeCiphertextReturn {
        if params.mlkem_ciphertext_ct == [0_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES] {
            return Err(PairingPortValidationError::ZeroMlKemChallengeCiphertext);
        }
        let actual_tag = params.p384_ephemeral_public_key_sec1[0];
        if actual_tag != SEC1_UNCOMPRESSED_POINT_TAG {
            return Err(
                PairingPortValidationError::InvalidHybridP384EphemeralPointTag { actual_tag },
            );
        }
        let x_is_zero = params.p384_ephemeral_public_key_sec1.get(1..49)
            == Some(ZERO_P384_COORDINATE.as_slice());
        let y_is_zero = params
            .p384_ephemeral_public_key_sec1
            .get(49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES)
            == Some(ZERO_P384_COORDINATE.as_slice());
        if x_is_zero || y_is_zero {
            return Err(PairingPortValidationError::ZeroHybridP384EphemeralCoordinate);
        }
        Ok(Self {
            mlkem_ciphertext_ct: params.mlkem_ciphertext_ct,
            p384_ephemeral_public_key_sec1: params.p384_ephemeral_public_key_sec1,
        })
    }

    /// Borrows the validated non-zero `1_568`-byte `ML-KEM-1024` component ciphertext.
    #[must_use]
    pub const fn mlkem_ciphertext_ct(&self) -> &[u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES] {
        &self.mlkem_ciphertext_ct
    }

    /// Borrows the validated `97`-byte uncompressed SEC1 ephemeral `P-384` public key.
    #[must_use]
    pub const fn p384_ephemeral_public_key_sec1(
        &self,
    ) -> &[u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES] {
        &self.p384_ephemeral_public_key_sec1
    }
}

impl PairwiseKemChallengeCiphertext {
    /// Projects the governing [`PairingKemSuite`] (`PureMlKem1024` vs `HybridMlKem1024P384`).
    #[must_use]
    pub const fn kem_suite(&self) -> PairingKemSuite {
        match self {
            Self::PureMlKem1024(_) => PairingKemSuite::PureMlKem1024,
            Self::HybridMlKem1024P384(_) => PairingKemSuite::HybridMlKem1024P384,
        }
    }

    /// Borrows the `1_568`-byte `ML-KEM-1024` component ciphertext carried by either arm.
    #[must_use]
    pub const fn mlkem_ciphertext_ct(&self) -> &[u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES] {
        match self {
            Self::PureMlKem1024(pure) => pure.mlkem_ciphertext_ct(),
            Self::HybridMlKem1024P384(hybrid) => hybrid.mlkem_ciphertext_ct(),
        }
    }

    /// Borrows the optional `97`-byte uncompressed SEC1 ephemeral `P-384` public key (`Some` on `0x0051` hybrid, `None` on `0x0042` pure PQ).
    #[must_use]
    pub const fn p384_ephemeral_public_key_sec1(
        &self,
    ) -> Option<&[u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES]> {
        match self {
            Self::PureMlKem1024(_) => None,
            Self::HybridMlKem1024P384(hybrid) => Some(hybrid.p384_ephemeral_public_key_sec1()),
        }
    }
}

impl ScannedQr512BootstrapArtifact {
    /// Validates and constructs a non-zero `512`-bit out-of-band QR bootstrap commitment artifact.
    pub fn try_new(
        params: ScannedQr512BootstrapArtifactConstructorParams,
    ) -> ScannedQr512BootstrapArtifactReturn {
        if params.qr_commitment == [0_u8; PAIRING_COMMITMENT_BYTES] {
            return Err(PairingPortValidationError::ZeroBootstrapCommitmentBytes);
        }
        Ok(Self {
            qr_commitment: params.qr_commitment,
        })
    }

    /// Borrows the validated non-zero `64`-byte QR bootstrap commitment.
    #[must_use]
    pub const fn qr_commitment(&self) -> &[u8; PAIRING_COMMITMENT_BYTES] {
        &self.qr_commitment
    }
}

impl CommitRevealBootstrapArtifact {
    /// Validates non-zero `cmt_R` and `32`-byte `Unscoped` `EphemeralPairingSecret` `r_R`, dropping any rejected token wrapper so its secret buffer zeroizes immediately.
    pub fn try_new(
        params: CommitRevealBootstrapArtifactConstructorParams,
    ) -> CommitRevealBootstrapArtifactReturn {
        if params.pre_commitment_cmt_r == [0_u8; PAIRING_COMMITMENT_BYTES] {
            return Err(PairingPortValidationError::ZeroBootstrapCommitmentBytes);
        }
        let actual_form = params.commit_reveal_token_r_r.form_descriptor();
        if actual_form != EXPECTED_COMMIT_REVEAL_TOKEN_FORM {
            return Err(PairingPortValidationError::InvalidCommitRevealTokenForm {
                expected_form: EXPECTED_COMMIT_REVEAL_TOKEN_FORM,
                actual_form,
            });
        }
        Ok(Self {
            pre_commitment_cmt_r: params.pre_commitment_cmt_r,
            commit_reveal_token_r_r: params.commit_reveal_token_r_r,
        })
    }

    /// Borrows the validated non-zero `64`-byte `cmt_R` pre-encapsulation commitment.
    #[must_use]
    pub const fn pre_commitment_cmt_r(&self) -> &[u8; PAIRING_COMMITMENT_BYTES] {
        &self.pre_commitment_cmt_r
    }

    /// Borrows the move-only single-use `r_R` reveal token wrapper without consuming `self`.
    #[must_use]
    pub const fn commit_reveal_token_r_r(&self) -> &SingleUseWrapper {
        &self.commit_reveal_token_r_r
    }

    /// Consumes `self` and moves both fields out intact into [`CommitRevealBootstrapArtifactParts`].
    #[must_use]
    pub fn into_parts(self) -> CommitRevealBootstrapArtifactParts {
        CommitRevealBootstrapArtifactParts {
            pre_commitment_cmt_r: self.pre_commitment_cmt_r,
            commit_reveal_token_r_r: self.commit_reveal_token_r_r,
        }
    }
}

impl PairingBootstrapCommitmentArtifact {
    /// Projects the governing [`PairingCommitRevealFormDescriptor`] without consuming `self`.
    #[must_use]
    pub const fn commit_reveal_form(&self) -> PairingCommitRevealFormDescriptor {
        match self {
            Self::ScannedQr512(_) => PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            Self::PreEncapsulationCommitReveal(_) => {
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
            }
        }
    }

    /// Borrows the validated `64`-byte commitment digest (`qr_commitment` or `cmt_R`) without consuming `self`.
    #[must_use]
    pub const fn commitment_bytes(&self) -> &[u8; PAIRING_COMMITMENT_BYTES] {
        match self {
            Self::ScannedQr512(qr) => qr.qr_commitment(),
            Self::PreEncapsulationCommitReveal(cr) => cr.pre_commitment_cmt_r(),
        }
    }
}
