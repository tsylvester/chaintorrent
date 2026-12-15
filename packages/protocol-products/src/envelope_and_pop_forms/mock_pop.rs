//! Reusable `test-support` `Overrides` and `build_*` builders for [`PopStatementProduct`] and its five typed views.

#![allow(clippy::expect_used)]

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_compatibility_suite_id,
    build_principal_id,
};
use crate::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment, build_handshake_key_commitment,
};

use super::interface::{MIN_MLWE_T1_POP_PROOF_BYTES, PopStatementFormDescriptor};
use super::interface_keys_and_pop::{
    AlternativeDDualPopStatementView, MlweT1PopStatementView, PairwiseDeviceBindingPopView,
    PopStatementProduct, PopStatementProductConstructorParams, PopStatementProductReceiptParams,
    PopStatementView, SchnorrBls12_381PopStatementView, SchnorrBn254PopStatementView,
};
use super::mock::{
    DEFAULT_READER_PQ_COMMITMENT_BYTE, canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes,
    default_initial_pq_anchor,
};

pub(super) const DEFAULT_PUBLIC_KEY_DIGEST_BYTE: u8 = 0x29;
pub(super) const DEFAULT_T1_POP_PROOF_BYTE: u8 = 0x3A;
pub(super) const DEFAULT_SCHNORR_R1_BYTE: u8 = 0x4B;
pub(super) const DEFAULT_SCHNORR_S1_BYTE: u8 = 0x5C;
pub(super) const DEFAULT_SCHNORR_R2_BYTE: u8 = 0x6D;
pub(super) const DEFAULT_SCHNORR_S2_BYTE: u8 = 0x7E;
pub(super) const DEFAULT_EPHEMERAL_PK_DIGEST_BYTE: u8 = 0x8F;
pub(super) const DEFAULT_SESSION_DIGEST_BYTE: u8 = 0x91;
pub(super) const DEFAULT_PAIRWISE_SIG_BYTE: u8 = 0xA2;

/// Optional field overrides for [`build_mlwe_t1_pop_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlweT1PopStatementViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement authorizing [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `64`-byte public-key digest.
    pub public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `T1` short-key PoP proof slice.
    pub t1_pop_proof_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`MlweT1PopStatementView`].
pub fn build_mlwe_t1_pop_statement_view(
    overrides: MlweT1PopStatementViewOverrides,
) -> MlweT1PopStatementView {
    MlweT1PopStatementView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        recipient_principal: overrides.recipient_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        t1_pop_proof_bytes: overrides
            .t1_pop_proof_bytes
            .unwrap_or_else(|| vec![DEFAULT_T1_POP_PROOF_BYTE; MIN_MLWE_T1_POP_PROOF_BYTES]),
    }
}

/// Optional field overrides for [`build_schnorr_bls12_381_pop_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrBls12_381PopStatementViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement authorizing [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `64`-byte public-key digest.
    pub public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` commitment `R_1`.
    pub commitment_r1_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `32`-byte scalar response `s_1`.
    pub response_s1: Option<[u8; PAIRING_SCALAR_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` commitment `R_2`.
    pub commitment_r2_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    /// Optional replacement `32`-byte scalar response `s_2`.
    pub response_s2: Option<[u8; PAIRING_SCALAR_BYTES]>,
}

/// Builds a valid [`SchnorrBls12_381PopStatementView`].
pub fn build_schnorr_bls12_381_pop_statement_view(
    overrides: SchnorrBls12_381PopStatementViewOverrides,
) -> SchnorrBls12_381PopStatementView {
    SchnorrBls12_381PopStatementView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        recipient_principal: overrides.recipient_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        commitment_r1_g1: overrides
            .commitment_r1_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_SCHNORR_R1_BYTE)),
        response_s1: overrides
            .response_s1
            .unwrap_or([DEFAULT_SCHNORR_S1_BYTE; PAIRING_SCALAR_BYTES]),
        commitment_r2_g2: overrides
            .commitment_r2_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_SCHNORR_R2_BYTE)),
        response_s2: overrides
            .response_s2
            .unwrap_or([DEFAULT_SCHNORR_S2_BYTE; PAIRING_SCALAR_BYTES]),
    }
}

/// Optional field overrides for [`build_schnorr_bn254_pop_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrBn254PopStatementViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement authorizing [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `64`-byte public-key digest.
    pub public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `BN254` `G1` commitment `R_1`.
    pub commitment_r1_g1: Option<[u8; BN254_EIP196_G1_BYTES]>,
    /// Optional replacement `32`-byte scalar response `s_1`.
    pub response_s1: Option<[u8; PAIRING_SCALAR_BYTES]>,
    /// Optional replacement `128`-byte `BN254` `G2` commitment `R_2`.
    pub commitment_r2_g2: Option<[u8; BN254_EIP197_G2_BYTES]>,
    /// Optional replacement `32`-byte scalar response `s_2`.
    pub response_s2: Option<[u8; PAIRING_SCALAR_BYTES]>,
}

/// Builds a valid [`SchnorrBn254PopStatementView`].
pub fn build_schnorr_bn254_pop_statement_view(
    overrides: SchnorrBn254PopStatementViewOverrides,
) -> SchnorrBn254PopStatementView {
    SchnorrBn254PopStatementView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        recipient_principal: overrides.recipient_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        commitment_r1_g1: overrides
            .commitment_r1_g1
            .unwrap_or([DEFAULT_SCHNORR_R1_BYTE; BN254_EIP196_G1_BYTES]),
        response_s1: overrides
            .response_s1
            .unwrap_or([DEFAULT_SCHNORR_S1_BYTE; PAIRING_SCALAR_BYTES]),
        commitment_r2_g2: overrides
            .commitment_r2_g2
            .unwrap_or([DEFAULT_SCHNORR_R2_BYTE; BN254_EIP197_G2_BYTES]),
        response_s2: overrides
            .response_s2
            .unwrap_or([DEFAULT_SCHNORR_S2_BYTE; PAIRING_SCALAR_BYTES]),
    }
}

/// Optional field overrides for [`build_alternative_d_dual_pop_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDDualPopStatementViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement authorizing [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `64`-byte public-key digest.
    pub public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `T1` short-key PoP proof slice.
    pub t1_pop_proof_bytes: Option<Vec<u8>>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` commitment `R_1`.
    pub commitment_r1_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `32`-byte scalar response `s_1`.
    pub response_s1: Option<[u8; PAIRING_SCALAR_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` commitment `R_2`.
    pub commitment_r2_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    /// Optional replacement `32`-byte scalar response `s_2`.
    pub response_s2: Option<[u8; PAIRING_SCALAR_BYTES]>,
}

/// Builds a valid [`AlternativeDDualPopStatementView`].
pub fn build_alternative_d_dual_pop_statement_view(
    overrides: AlternativeDDualPopStatementViewOverrides,
) -> AlternativeDDualPopStatementView {
    AlternativeDDualPopStatementView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        recipient_principal: overrides.recipient_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        t1_pop_proof_bytes: overrides
            .t1_pop_proof_bytes
            .unwrap_or_else(|| vec![DEFAULT_T1_POP_PROOF_BYTE; MIN_MLWE_T1_POP_PROOF_BYTES]),
        commitment_r1_g1: overrides
            .commitment_r1_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_SCHNORR_R1_BYTE)),
        response_s1: overrides
            .response_s1
            .unwrap_or([DEFAULT_SCHNORR_S1_BYTE; PAIRING_SCALAR_BYTES]),
        commitment_r2_g2: overrides
            .commitment_r2_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_SCHNORR_R2_BYTE)),
        response_s2: overrides
            .response_s2
            .unwrap_or([DEFAULT_SCHNORR_S2_BYTE; PAIRING_SCALAR_BYTES]),
    }
}

/// Optional field overrides for [`build_pairwise_device_binding_pop_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseDeviceBindingPopViewOverrides {
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `64`-byte ephemeral public-key digest.
    pub ephemeral_public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte session commitment digest.
    pub session_commitment_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `4,627`-byte `ML-DSA-87` signature slice.
    pub reader_mldsa87_signature: Option<Vec<u8>>,
}

/// Builds a valid [`PairwiseDeviceBindingPopView`].
pub fn build_pairwise_device_binding_pop_view(
    overrides: PairwiseDeviceBindingPopViewOverrides,
) -> PairwiseDeviceBindingPopView {
    PairwiseDeviceBindingPopView {
        reader_pq_key_commitment: overrides
            .reader_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        ephemeral_public_key_digest: overrides
            .ephemeral_public_key_digest
            .unwrap_or([DEFAULT_EPHEMERAL_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        session_commitment_digest: overrides
            .session_commitment_digest
            .unwrap_or([DEFAULT_SESSION_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        reader_mldsa87_signature: overrides
            .reader_mldsa87_signature
            .unwrap_or_else(|| vec![DEFAULT_PAIRWISE_SIG_BYTE; ML_DSA_87_SIGNATURE_BYTES]),
    }
}

pub(super) fn default_pop_view_for_form(form: PopStatementFormDescriptor) -> PopStatementView {
    match form {
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop => {
            PopStatementView::MlweCat5T1ShortKeyPop(build_mlwe_t1_pop_statement_view(
                MlweT1PopStatementViewOverrides::default(),
            ))
        }
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => {
            PopStatementView::MlweCat3T1ShortKeyPop(build_mlwe_t1_pop_statement_view(
                MlweT1PopStatementViewOverrides::default(),
            ))
        }
        PopStatementFormDescriptor::SchnorrBls12_381Pop => {
            PopStatementView::SchnorrBls12_381Pop(build_schnorr_bls12_381_pop_statement_view(
                SchnorrBls12_381PopStatementViewOverrides::default(),
            ))
        }
        PopStatementFormDescriptor::SchnorrBn254Pop => PopStatementView::SchnorrBn254Pop(
            build_schnorr_bn254_pop_statement_view(SchnorrBn254PopStatementViewOverrides::default()),
        ),
        PopStatementFormDescriptor::AlternativeDDualPop => {
            PopStatementView::AlternativeDDualPop(build_alternative_d_dual_pop_statement_view(
                AlternativeDDualPopStatementViewOverrides::default(),
            ))
        }
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding => {
            PopStatementView::MlKem1024PairwiseDeviceBinding(
                build_pairwise_device_binding_pop_view(
                    PairwiseDeviceBindingPopViewOverrides::default(),
                ),
            )
        }
        PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {
            PopStatementView::MlKem1024P384PairwiseDeviceBinding(
                build_pairwise_device_binding_pop_view(
                    PairwiseDeviceBindingPopViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_pop_statement_product_constructor_params`] and [`build_pop_statement_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PopStatementProductConstructorParamsOverrides {
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub form_descriptor: Option<PopStatementFormDescriptor>,
    /// Optional replacement [`PopStatementView`].
    pub view: Option<PopStatementView>,
}

/// Builds valid [`PopStatementProductConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_pop_statement_product_constructor_params(
    overrides: PopStatementProductConstructorParamsOverrides,
) -> PopStatementProductConstructorParams {
    match overrides.view {
        Some(explicit_view) => PopStatementProductConstructorParams {
            form_descriptor: overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor()),
            view: explicit_view,
        },
        None => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or(PopStatementFormDescriptor::SchnorrBls12_381Pop);
            PopStatementProductConstructorParams {
                form_descriptor,
                view: default_pop_view_for_form(form_descriptor),
            }
        }
    }
}

/// Builds a real [`PopStatementProduct`] via [`PopStatementProduct::try_new`].
pub fn build_pop_statement_product(
    overrides: PopStatementProductConstructorParamsOverrides,
) -> PopStatementProduct {
    PopStatementProduct::try_new(build_pop_statement_product_constructor_params(overrides))
        .expect("built PopStatementProductConstructorParams satisfy PoP invariants")
}

/// Optional field overrides for [`build_pop_statement_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PopStatementProductReceiptParamsOverrides {
    /// Optional replacement accepted [`PopStatementFormDescriptor`].
    pub accepted_form: Option<PopStatementFormDescriptor>,
}

/// Builds [`PopStatementProductReceiptParams`].
pub fn build_pop_statement_product_receipt_params(
    overrides: PopStatementProductReceiptParamsOverrides,
) -> PopStatementProductReceiptParams {
    PopStatementProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(PopStatementFormDescriptor::SchnorrBls12_381Pop),
    }
}
