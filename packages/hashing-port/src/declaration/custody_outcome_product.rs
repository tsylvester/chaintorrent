//! Canonical `V1` encoder (`try_new`) and receipt decoder (`decode_receipt`) for
//! [`HashingCustodyAuditOutcomeProduct`].

use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, LeafGeometryParams, MERKLE_ROOT_BYTE_LENGTH,
    MerkleRoot, MerkleRootConstructorParams,
};

use super::interface::{
    DecodeHashingCustodyAuditOutcomeParams, DecodeHashingCustodyAuditOutcomeReturn,
    DecodeHashingCustodyAuditOutcomeSuccessReturn, HashingCustodyAuditOutcomeForm,
    HashingCustodyAuditOutcomeProduct, HashingCustodyAuditOutcomeProductConstructorParams,
    HashingCustodyAuditOutcomeProductTryNewReturn, HashingCustodyAuditOutcomeView,
    HashingDeclarationError, HashingEncodingVersion, MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES,
};
use super::public_products::{read_u32_le_at, read_u64_le_at};

const CUSTODY_OUTCOME_V1_FRAME_BYTES: usize = 118;

fn validate_custody_outcome_domain(
    scheme_id: CommitmentSchemeId,
    view: &HashingCustodyAuditOutcomeView,
) -> Option<HashingDeclarationError> {
    if view.scheme_id != scheme_id || view.target_root.scheme_id() != scheme_id {
        return Some(HashingDeclarationError::ViewDoesNotMatchForm);
    }
    if view.challenge_nonce == [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES] {
        return Some(HashingDeclarationError::AllZeroCustodyChallengeNonce);
    }
    let total_leaf_count = scheme_id.total_leaf_count(view.total_byte_length);
    if view.challenged_leaf_index >= total_leaf_count {
        return Some(HashingDeclarationError::CustodyChallengeLeafOutOfBounds {
            total_leaf_count,
            challenged_leaf_index: view.challenged_leaf_index,
        });
    }
    let Some(expected_leaf_bytes) = scheme_id.expected_leaf_byte_length(LeafGeometryParams {
        total_byte_length: view.total_byte_length,
        leaf_index: view.challenged_leaf_index,
    }) else {
        return Some(HashingDeclarationError::CustodyChallengeLeafOutOfBounds {
            total_leaf_count,
            challenged_leaf_index: view.challenged_leaf_index,
        });
    };
    if view.verified_leaf_byte_length != expected_leaf_bytes {
        return Some(
            HashingDeclarationError::CustodyChallengeLeafLengthMismatch {
                expected_leaf_bytes,
                actual_leaf_bytes: view.verified_leaf_byte_length,
            },
        );
    }
    None
}

impl HashingCustodyAuditOutcomeProduct {
    /// Enforces scheme agreement, non-zero `32`-byte replay-prevention `challenge_nonce`, in-bounds
    /// `challenged_leaf_index`, and exact leaf byte length, encoding the `118`-byte `V1` custody-outcome frame.
    pub fn try_new(
        params: HashingCustodyAuditOutcomeProductConstructorParams,
    ) -> HashingCustodyAuditOutcomeProductTryNewReturn {
        if let Some(err) = validate_custody_outcome_domain(params.form.scheme_id, &params.view) {
            return Err(err);
        }

        let mut canonical_bytes = Vec::with_capacity(CUSTODY_OUTCOME_V1_FRAME_BYTES);
        canonical_bytes.push(HashingEncodingVersion::V1.wire_tag());
        canonical_bytes.push(params.form.scheme_id.wire_code());
        canonical_bytes.extend_from_slice(&params.view.challenge_nonce);
        canonical_bytes.extend_from_slice(&params.view.target_root.to_bytes());
        canonical_bytes.extend_from_slice(&params.view.total_byte_length.to_le_bytes());
        canonical_bytes.extend_from_slice(&params.view.challenged_leaf_index.to_le_bytes());
        canonical_bytes.extend_from_slice(&params.view.verified_leaf_byte_length.to_le_bytes());

        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns this product's closed [`HashingCustodyAuditOutcomeForm`] without touching encoded bytes.
    #[must_use]
    pub const fn form(&self) -> HashingCustodyAuditOutcomeForm {
        self.form
    }

    /// Verifies `self.form == params.accepted_form` and decodes the `118`-byte `V1` custody-outcome frame.
    pub fn decode_receipt(
        &self,
        params: DecodeHashingCustodyAuditOutcomeParams,
    ) -> DecodeHashingCustodyAuditOutcomeReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let version_tag = self
            .canonical_bytes
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        let actual_len = self.canonical_bytes.len();
        if actual_len > MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < CUSTODY_OUTCOME_V1_FRAME_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                if actual_len != CUSTODY_OUTCOME_V1_FRAME_BYTES {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let scheme_wire_code = self.canonical_bytes.get(1).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let decoded_scheme = CommitmentSchemeId::try_from_wire_code(scheme_wire_code)
                    .map_err(HashingDeclarationError::MerkleCommitment)?;
                if decoded_scheme != params.accepted_form.scheme_id {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let nonce_slice = self.canonical_bytes.get(2..34).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES] =
                    nonce_slice.try_into().map_err(|_| {
                        HashingDeclarationError::TruncatedCanonicalFrame {
                            minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                            actual_bytes: actual_len,
                        }
                    })?;
                let root_slice = self.canonical_bytes.get(34..98).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH] =
                    root_slice.try_into().map_err(|_| {
                        HashingDeclarationError::TruncatedCanonicalFrame {
                            minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                            actual_bytes: actual_len,
                        }
                    })?;
                let target_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: decoded_scheme,
                    bytes: root_bytes,
                })
                .map_err(HashingDeclarationError::MerkleCommitment)?;
                let total_byte_length = read_u64_le_at(&self.canonical_bytes, 98).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let challenged_leaf_index = read_u64_le_at(&self.canonical_bytes, 106).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let verified_leaf_byte_length = read_u32_le_at(&self.canonical_bytes, 114).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: CUSTODY_OUTCOME_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;

                let view = HashingCustodyAuditOutcomeView {
                    scheme_id: decoded_scheme,
                    challenge_nonce,
                    target_root,
                    total_byte_length,
                    challenged_leaf_index,
                    verified_leaf_byte_length,
                };
                if let Some(err) = validate_custody_outcome_domain(decoded_scheme, &view) {
                    return Err(err);
                }

                Ok(DecodeHashingCustodyAuditOutcomeSuccessReturn { view })
            }
        }
    }
}
