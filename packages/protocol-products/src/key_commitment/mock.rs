//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`HandshakeKeyCommitment`] and [`PqKeyCommitment`].

#![allow(clippy::expect_used)]

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    HandshakeKeyCommitmentFormDescriptor, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};
use super::interface_products::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentReceiptParams, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView,
};

pub(super) const DEFAULT_HANDSHAKE_COMMITMENT_BYTE: u8 = 0x21;
pub(super) const DEFAULT_PQ_INITIAL_COMMITMENT_BYTE: u8 = 0x32;
pub(super) const DEFAULT_PQ_PREVIOUS_COMMITMENT_BYTE: u8 = 0x43;
pub(super) const DEFAULT_PQ_NEW_COMMITMENT_BYTE: u8 = 0x54;
pub(super) const DEFAULT_MLDSA87_PUBLIC_KEY_BYTE: u8 = 0x65;
pub(super) const DEFAULT_MLDSA87_SIGNATURE_BYTE: u8 = 0x76;
pub(super) const DEFAULT_DID_ANCHOR_DIGEST_BYTE: u8 = 0x87;
pub(super) const DEFAULT_AKP_THUMBPRINT_BYTE: u8 = 0x98;
pub(super) const DEFAULT_PINNED_TLS_COMMITMENT_BYTE: u8 = 0xA9;

/// Optional field overrides for [`build_handshake_key_commitment_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HandshakeKeyCommitmentViewOverrides {
    /// Optional replacement [`SignatureSchemeId`] (`MlDsa87` by default).
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte key commitment.
    pub commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`HandshakeKeyCommitmentView`] with `MlDsa87` and non-zero `64`-byte defaults.
pub fn build_handshake_key_commitment_view(
    overrides: HandshakeKeyCommitmentViewOverrides,
) -> HandshakeKeyCommitmentView {
    HandshakeKeyCommitmentView {
        scheme_id: overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87),
        commitment: overrides
            .commitment
            .unwrap_or([DEFAULT_HANDSHAKE_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_handshake_key_commitment_constructor_params`] and [`build_handshake_key_commitment`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HandshakeKeyCommitmentConstructorParamsOverrides {
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub form_descriptor: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement [`HandshakeKeyCommitmentView`].
    pub view: Option<HandshakeKeyCommitmentView>,
}

/// Builds valid [`HandshakeKeyCommitmentConstructorParams`], aligning unspecified `form_descriptor` when `view` carries a classical scheme.
pub fn build_handshake_key_commitment_constructor_params(
    overrides: HandshakeKeyCommitmentConstructorParamsOverrides,
) -> HandshakeKeyCommitmentConstructorParams {
    let view = overrides.view.unwrap_or_else(|| {
        build_handshake_key_commitment_view(HandshakeKeyCommitmentViewOverrides::default())
    });
    let form_descriptor = match overrides.form_descriptor {
        Some(explicit_form) => explicit_form,
        None => {
            if view.scheme_id.is_post_quantum_or_hybrid() {
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            } else if view.scheme_id.is_admitted_for_handshake_binding() {
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            } else {
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner
            }
        }
    };
    HandshakeKeyCommitmentConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`HandshakeKeyCommitment`] via [`HandshakeKeyCommitment::try_new`].
pub fn build_handshake_key_commitment(
    overrides: HandshakeKeyCommitmentConstructorParamsOverrides,
) -> HandshakeKeyCommitment {
    HandshakeKeyCommitment::try_new(build_handshake_key_commitment_constructor_params(overrides))
        .expect("built HandshakeKeyCommitmentConstructorParams satisfy HandshakeKeyCommitment invariants")
}

/// Optional field overrides for [`build_handshake_key_commitment_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HandshakeKeyCommitmentReceiptParamsOverrides {
    /// Optional replacement accepted [`HandshakeKeyCommitmentFormDescriptor`].
    pub accepted_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Builds [`HandshakeKeyCommitmentReceiptParams`].
pub fn build_handshake_key_commitment_receipt_params(
    overrides: HandshakeKeyCommitmentReceiptParamsOverrides,
) -> HandshakeKeyCommitmentReceiptParams {
    HandshakeKeyCommitmentReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Optional field overrides for [`build_initial_pq_key_commitment_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InitialPqKeyCommitmentViewOverrides {
    /// Optional replacement [`SignatureSchemeId`] (`MlDsa87` by default).
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte post-quantum anchor key commitment.
    pub commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`InitialPqKeyCommitmentView`].
pub fn build_initial_pq_key_commitment_view(
    overrides: InitialPqKeyCommitmentViewOverrides,
) -> InitialPqKeyCommitmentView {
    InitialPqKeyCommitmentView {
        scheme_id: overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87),
        commitment: overrides
            .commitment
            .unwrap_or([DEFAULT_PQ_INITIAL_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_rotation_guarded_pq_key_commitment_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RotationGuardedPqKeyCommitmentViewOverrides {
    /// Optional replacement [`SignatureSchemeId`] (`MlDsa87` by default).
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte prior `pq_key_commitment`.
    pub previous_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte new `pq_key_commitment`.
    pub new_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement explicit signed rotation nonce (`1` by default).
    pub explicit_rotation_nonce: Option<u64>,
    /// Optional replacement `2,592`-byte `ML-DSA-87` authorizing public key vector.
    pub authorizing_mldsa87_public_key: Option<Vec<u8>>,
    /// Optional replacement `4,627`-byte `ML-DSA-87` self-signature vector.
    pub mldsa87_self_signature: Option<Vec<u8>>,
}

/// Builds a valid [`RotationGuardedPqKeyCommitmentView`].
pub fn build_rotation_guarded_pq_key_commitment_view(
    overrides: RotationGuardedPqKeyCommitmentViewOverrides,
) -> RotationGuardedPqKeyCommitmentView {
    RotationGuardedPqKeyCommitmentView {
        scheme_id: overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87),
        previous_commitment: overrides
            .previous_commitment
            .unwrap_or([DEFAULT_PQ_PREVIOUS_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        new_commitment: overrides
            .new_commitment
            .unwrap_or([DEFAULT_PQ_NEW_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        explicit_rotation_nonce: overrides.explicit_rotation_nonce.unwrap_or(1),
        authorizing_mldsa87_public_key: overrides
            .authorizing_mldsa87_public_key
            .unwrap_or_else(|| vec![DEFAULT_MLDSA87_PUBLIC_KEY_BYTE; ML_DSA_87_PUBLIC_KEY_BYTES]),
        mldsa87_self_signature: overrides
            .mldsa87_self_signature
            .unwrap_or_else(|| vec![DEFAULT_MLDSA87_SIGNATURE_BYTE; ML_DSA_87_SIGNATURE_BYTES]),
    }
}

/// Optional field overrides for [`build_pq_key_commitment_constructor_params`] and [`build_pq_key_commitment`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PqKeyCommitmentConstructorParamsOverrides {
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub form_descriptor: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentView`].
    pub view: Option<PqKeyCommitmentView>,
}

/// Builds valid [`PqKeyCommitmentConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_pq_key_commitment_constructor_params(
    overrides: PqKeyCommitmentConstructorParamsOverrides,
) -> PqKeyCommitmentConstructorParams {
    match overrides.view {
        Some(explicit_view) => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor());
            PqKeyCommitmentConstructorParams {
                form_descriptor,
                view: explicit_view,
            }
        }
        None => match overrides.form_descriptor {
            Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87) => {
                PqKeyCommitmentConstructorParams {
                    form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    view: PqKeyCommitmentView::RotationGuarded(
                        build_rotation_guarded_pq_key_commitment_view(
                            RotationGuardedPqKeyCommitmentViewOverrides::default(),
                        ),
                    ),
                }
            }
            Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor) | None => {
                PqKeyCommitmentConstructorParams {
                    form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    view: PqKeyCommitmentView::InitialAnchor(build_initial_pq_key_commitment_view(
                        InitialPqKeyCommitmentViewOverrides::default(),
                    )),
                }
            }
        },
    }
}

/// Builds a real [`PqKeyCommitment`] via [`PqKeyCommitment::try_new`].
pub fn build_pq_key_commitment(
    overrides: PqKeyCommitmentConstructorParamsOverrides,
) -> PqKeyCommitment {
    PqKeyCommitment::try_new(build_pq_key_commitment_constructor_params(overrides))
        .expect("built PqKeyCommitmentConstructorParams satisfy PqKeyCommitment invariants")
}

/// Optional field overrides for [`build_pq_key_commitment_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PqKeyCommitmentReceiptParamsOverrides {
    /// Optional replacement accepted [`PqKeyCommitmentFormDescriptor`].
    pub accepted_form: Option<PqKeyCommitmentFormDescriptor>,
}

/// Builds [`PqKeyCommitmentReceiptParams`].
pub fn build_pq_key_commitment_receipt_params(
    overrides: PqKeyCommitmentReceiptParamsOverrides,
) -> PqKeyCommitmentReceiptParams {
    PqKeyCommitmentReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
    }
}
