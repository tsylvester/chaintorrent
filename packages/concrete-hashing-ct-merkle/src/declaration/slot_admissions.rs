//! Tree-compression mode resolution and boundary-wrapper secret and single-use slot-form admissions for
//! [`super::CtMerkleDeclaration`].

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::MIN_SINGLE_USE_BYTE_LENGTH;
use hashing_port::declaration::HashingOperationKind;
use protocol_products::merkle_commitment::{MerkleObjectRole, PlaintextRootDisclosureMode};

use super::interface::{
    AdmitCtMerkleSecretInputFormParams, AdmitCtMerkleSecretOutputFormParams,
    AdmitCtMerkleSingleUseInputFormParams, AdmitCtMerkleVerificationSecretFormParams,
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_SECURITY_TIER, CT_MERKLE_VERIFICATION_SECRET_BYTES,
    CtMerkleAdmittedSingleUseForm, CtMerkleDeclaration, CtMerkleDeclarationError,
    CtMerkleSecretInputFormReturn, CtMerkleSecretOutputFormReturn,
    CtMerkleSingleUseInputFormReturn, CtMerkleTreeCompressionMode, CtMerkleTreeCompressionReturn,
    CtMerkleVerificationSecretFormReturn, ResolveCtMerkleTreeCompressionParams,
};

impl CtMerkleDeclaration {
    /// Resolves the [`CtMerkleTreeCompressionMode`] for `params.object_role` and `params.disclosure_mode` without
    /// hidden defaults.
    pub fn resolve_tree_compression_mode(
        &self,
        params: ResolveCtMerkleTreeCompressionParams,
    ) -> CtMerkleTreeCompressionReturn {
        match (params.object_role, params.disclosure_mode) {
            (MerkleObjectRole::Plaintext, Some(PlaintextRootDisclosureMode::Public)) => {
                Ok(CtMerkleTreeCompressionMode::UnkeyedCshake256_512)
            }
            (MerkleObjectRole::Plaintext, Some(PlaintextRootDisclosureMode::Keyed)) => {
                Ok(CtMerkleTreeCompressionMode::KeyedKmac256_512)
            }
            (MerkleObjectRole::Plaintext, Some(PlaintextRootDisclosureMode::Absent)) => {
                Ok(CtMerkleTreeCompressionMode::AbsentSentinel)
            }
            (MerkleObjectRole::Plaintext, None) => {
                Err(CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode)
            }
            (
                MerkleObjectRole::Ciphertext
                | MerkleObjectRole::Sidecar
                | MerkleObjectRole::ClaimSet,
                None,
            ) => Ok(CtMerkleTreeCompressionMode::UnkeyedCshake256_512),
            (
                object_role @ (MerkleObjectRole::Ciphertext
                | MerkleObjectRole::Sidecar
                | MerkleObjectRole::ClaimSet),
                Some(unexpected_disclosure_mode),
            ) => Err(
                CtMerkleDeclarationError::NonPlaintextRoleCarriesDisclosureMode {
                    object_role,
                    unexpected_disclosure_mode,
                },
            ),
        }
    }

    /// Verifies that `params.secret_form` matches the `32`-byte `MemoryOnly`
    /// [`boundary_wrappers::secret_wrapper::SecretFormDescriptor::VerificationSecret`] descriptor.
    pub fn admit_verification_secret_form(
        &self,
        params: AdmitCtMerkleVerificationSecretFormParams,
    ) -> CtMerkleVerificationSecretFormReturn {
        if params.secret_form.material_kind() == SecretMaterialKind::VerificationSecret
            && params.secret_form.custody_class() == SecretCustodyClass::MemoryOnly
            && params.secret_form.declared_byte_length() == CT_MERKLE_VERIFICATION_SECRET_BYTES
            && params.secret_form == self.verification_secret_form
        {
            Ok(params.secret_form)
        } else {
            Err(CtMerkleDeclarationError::InvalidVerificationSecretForm {
                expected: self.verification_secret_form,
                actual: params.secret_form,
            })
        }
    }

    /// Admits a [`boundary_wrappers::secret_wrapper::SecretWrapper`] input form descriptor within
    /// `MIN_SECRET_BYTE_LENGTH..=self.member_declaration.max_secret_input_bytes()`.
    pub fn admit_secret_input_form(
        &self,
        params: AdmitCtMerkleSecretInputFormParams,
    ) -> CtMerkleSecretInputFormReturn {
        let actual_bytes = params.input_form.secret_form.declared_byte_length();
        let max_bytes = self.member_declaration.max_secret_input_bytes();
        if (MIN_SECRET_BYTE_LENGTH..=max_bytes).contains(&actual_bytes) {
            Ok(params.input_form.secret_form)
        } else {
            Err(CtMerkleDeclarationError::SecretInputBytesOutOfRange {
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes,
                actual_bytes,
            })
        }
    }

    /// Admits a [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] input form descriptor within
    /// `MIN_SINGLE_USE_BYTE_LENGTH..=self.member_declaration.max_single_use_input_bytes()` and projects its scope and
    /// payload kind.
    pub fn admit_single_use_input_form(
        &self,
        params: AdmitCtMerkleSingleUseInputFormParams,
    ) -> CtMerkleSingleUseInputFormReturn {
        let single_use_form = params.input_form.single_use_form;
        let actual_bytes = single_use_form.declared_byte_length();
        let max_bytes = self.member_declaration.max_single_use_input_bytes();
        if (MIN_SINGLE_USE_BYTE_LENGTH..=max_bytes).contains(&actual_bytes) {
            Ok(CtMerkleAdmittedSingleUseForm {
                single_use_form,
                scope: single_use_form.scope(),
                payload_kind: single_use_form.payload_kind(),
            })
        } else {
            Err(CtMerkleDeclarationError::SingleUseInputBytesOutOfRange {
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes,
                actual_bytes,
            })
        }
    }

    /// Admits a secret digest or XOF output form descriptor enforcing [`CT_MERKLE_SECURITY_TIER`], exact `64`-byte
    /// width on [`HashingOperationKind::DigestBytes64`], and `1..=262_144`-byte width on
    /// [`HashingOperationKind::ExpandXof`].
    pub fn admit_secret_output_form(
        &self,
        params: AdmitCtMerkleSecretOutputFormParams,
    ) -> CtMerkleSecretOutputFormReturn {
        if params.output_form.security_tier != CT_MERKLE_SECURITY_TIER {
            return Err(CtMerkleDeclarationError::SecurityTierMismatch {
                expected: CT_MERKLE_SECURITY_TIER,
                actual: params.output_form.security_tier,
            });
        }

        match params.operation_kind {
            HashingOperationKind::CommitMerkle
            | HashingOperationKind::ExtractVerifiedSlice
            | HashingOperationKind::VerifySliceProof
            | HashingOperationKind::AnswerCustodyChallenge
            | HashingOperationKind::AuditCustodyResponse => {
                Err(CtMerkleDeclarationError::UnsupportedSecretOutputOperation {
                    operation_kind: params.operation_kind,
                })
            }
            HashingOperationKind::DigestBytes64 => {
                let actual_bytes = params.output_form.output_secret_form.declared_byte_length();
                if actual_bytes == CT_MERKLE_CHAINING_VALUE_BYTES {
                    Ok(params.output_form.output_secret_form)
                } else {
                    Err(CtMerkleDeclarationError::SecretOutputBytesOutOfRange {
                        operation_kind: params.operation_kind,
                        min_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                        max_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                        actual_bytes,
                    })
                }
            }
            HashingOperationKind::ExpandXof => {
                let actual_bytes = params.output_form.output_secret_form.declared_byte_length();
                let max_bytes = self.member_declaration.max_secret_xof_output_bytes();
                if (MIN_SECRET_BYTE_LENGTH..=max_bytes).contains(&actual_bytes) {
                    Ok(params.output_form.output_secret_form)
                } else {
                    Err(CtMerkleDeclarationError::SecretOutputBytesOutOfRange {
                        operation_kind: params.operation_kind,
                        min_bytes: MIN_SECRET_BYTE_LENGTH,
                        max_bytes,
                        actual_bytes,
                    })
                }
            }
        }
    }
}
