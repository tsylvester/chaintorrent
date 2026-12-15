//! Test-support owned-object `Overrides` and `build_*` builders for [`PayloadCipherIv`] and [`CompatibilityStatementProduct`].

#![allow(clippy::expect_used)]

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, IdentityScope};
use crate::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::CommitmentSchemeId;
use crate::piece_geometry::CounterLayout;

use super::interface::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, CompatibilityStatementFormDescriptor,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use super::interface_products::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams, CompatibilityStatementView,
    PairingCollaboratorBindingView, PairingCompatibilityStatementView, PayloadCipherIv,
    PayloadCipherIvConstructorParams, PurePostQuantumCompatibilityStatementView,
};

pub(super) const DEFAULT_IV_FILL_BYTE: u8 = 0x5C;
pub(super) const DEFAULT_PURE_PQ_SUITE_FILL_BYTE: u8 = 0x31;
pub(super) const DEFAULT_HYBRID_SUITE_FILL_BYTE: u8 = 0x22;
pub(super) const DEFAULT_CLASSICAL_SUITE_FILL_BYTE: u8 = 0x13;
pub(super) const DEFAULT_RELEASE_DIGEST_FILL_BYTE: u8 = 0xA7;

pub(super) fn make_suite_id_with_fill(fill: u8) -> CompatibilitySuiteId {
    build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: Some(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([fill.max(1); BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    })
}

pub(super) fn suite_id_raw_bytes(
    suite_id: &CompatibilitySuiteId,
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .expect("built CompatibilitySuiteId decodes cleanly")
        .bytes
}

/// Optional field overrides for [`build_payload_cipher_iv_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PayloadCipherIvConstructorParamsOverrides {
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
}

/// Builds [`PayloadCipherIvConstructorParams`] taking borrowed `bytes` ahead of `overrides`.
pub fn build_payload_cipher_iv_constructor_params(
    bytes: &[u8],
    overrides: PayloadCipherIvConstructorParamsOverrides,
) -> PayloadCipherIvConstructorParams<'_> {
    let default_layout = if bytes.len() == AES_CTR_96_IV_BYTES {
        CounterLayout::NinetySixIvThirtyTwo
    } else {
        CounterLayout::SixtyFourIvSixtyFour
    };
    PayloadCipherIvConstructorParams {
        counter_layout: overrides.counter_layout.unwrap_or(default_layout),
        bytes,
    }
}

/// Optional field overrides for [`build_payload_cipher_iv`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PayloadCipherIvOverrides {
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement raw IV byte vector.
    pub bytes: Option<Vec<u8>>,
}

/// Builds a validated real [`PayloadCipherIv`] instance via [`PayloadCipherIv::try_new`].
pub fn build_payload_cipher_iv(overrides: PayloadCipherIvOverrides) -> PayloadCipherIv {
    let layout = overrides.counter_layout.unwrap_or_else(|| {
        if overrides
            .bytes
            .as_ref()
            .is_some_and(|b| b.len() == AES_CTR_96_IV_BYTES)
        {
            CounterLayout::NinetySixIvThirtyTwo
        } else {
            CounterLayout::SixtyFourIvSixtyFour
        }
    });
    let width = match layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    let raw = overrides
        .bytes
        .unwrap_or_else(|| vec![DEFAULT_IV_FILL_BYTE; width]);
    PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout: layout,
        bytes: &raw,
    })
    .expect("built PayloadCipherIv parameters satisfy PayloadCipherIv::try_new invariants")
}

/// Optional field overrides for [`build_compatibility_statement_common_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilityStatementCommonContextOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement [`SuiteKemConstructionIdentifier`].
    pub kem_construction: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement [`AlgebraicCapabilityChoice`].
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement [`SuiteEnvelopeConstructionIdentifier`].
    pub envelope_construction: Option<SuiteEnvelopeConstructionIdentifier>,
    /// Optional replacement [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement [`SuiteProofConstructionIdentifier`].
    pub proof_construction: Option<SuiteProofConstructionIdentifier>,
    /// Optional replacement [`DeliveryStatementVersion`].
    pub statement_version: Option<DeliveryStatementVersion>,
    /// Optional replacement [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`SuitePayloadCipherIdentifier`].
    pub payload_cipher: Option<SuitePayloadCipherIdentifier>,
    /// Optional replacement [`SuiteKdfIdentifier`].
    pub kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement [`SuiteCanonicalCodecIdentifier`].
    pub canonical_codec: Option<SuiteCanonicalCodecIdentifier>,
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
}

/// Builds a valid [`CompatibilityStatementCommonContext`], defaulting to a pure post-quantum `C12MpCat5Asset` `ChainPq` context aligned with any supplied `credential_form`.
pub fn build_compatibility_statement_common_context(
    overrides: CompatibilityStatementCommonContextOverrides,
) -> CompatibilityStatementCommonContext {
    let credential_form = overrides
        .credential_form
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let default_kem = match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            SuiteKemConstructionIdentifier::C12Mp
        }
        CredentialForm::AlternativeDDualEntitlement => {
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => SuiteKemConstructionIdentifier::Bb1DepthOne,
    };
    let default_env_alg = EnvelopeAlgebraIdentifier::for_credential_form(credential_form);
    let default_env = match default_env_alg {
        EnvelopeAlgebraIdentifier::ModuleLweCat5 | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
            SuiteEnvelopeConstructionIdentifier::MlweEnvelope
        }
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal
        }
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
        | EnvelopeAlgebraIdentifier::ElGamalBn254
        | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            SuiteEnvelopeConstructionIdentifier::PairingElGamal
        }
    };
    let default_verifier = match credential_form {
        CredentialForm::C12MpCat5Asset => VerifierForm::Lnp22VeCat5RegimeB,
        CredentialForm::C12MpCat3Asset => VerifierForm::Lnp22VeCat3RegimeB,
        CredentialForm::AlternativeDDualEntitlement => VerifierForm::AlternativeDConjunctiveRegimeB,
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement => VerifierForm::SchnorrG2Direct,
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            VerifierForm::SchnorrBn254G2FirstMessage
        }
    };
    let verifier_form = overrides.verifier_form.unwrap_or(default_verifier);
    let default_proof = match verifier_form {
        VerifierForm::Lnp22VeCat5RegimeB
        | VerifierForm::Lnp22VeCat5RegimeA
        | VerifierForm::Lnp22VeCat3RegimeB
        | VerifierForm::Lnp22VeCat3RegimeA => SuiteProofConstructionIdentifier::Lnp22Ve,
        VerifierForm::SchnorrG2Direct | VerifierForm::SchnorrBn254G2FirstMessage => {
            SuiteProofConstructionIdentifier::SchnorrFs
        }
        VerifierForm::AlternativeDConjunctiveRegimeB
        | VerifierForm::AlternativeDConjunctiveRegimeA => {
            SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr
        }
    };
    let capability_choice = overrides
        .capability_choice
        .unwrap_or_else(|| credential_form.capability_choice());
    let default_chain = if capability_choice.uses_lattice_algebra() {
        SuiteChainFormsIdentifier::ChainPq
    } else {
        SuiteChainFormsIdentifier::Evm
    };
    let default_fill =
        match CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice) {
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
                DEFAULT_PURE_PQ_SUITE_FILL_BYTE
            }
            CompatibilityStatementFormDescriptor::HybridDualCombiner => {
                DEFAULT_HYBRID_SUITE_FILL_BYTE
            }
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
                DEFAULT_CLASSICAL_SUITE_FILL_BYTE
            }
        };

    CompatibilityStatementCommonContext {
        suite_id: overrides
            .suite_id
            .unwrap_or_else(|| make_suite_id_with_fill(default_fill)),
        kem_construction: overrides.kem_construction.unwrap_or(default_kem),
        credential_form,
        identity_scope: overrides
            .identity_scope
            .unwrap_or_else(|| credential_form.identity_scope()),
        capability_choice,
        envelope_construction: overrides.envelope_construction.unwrap_or(default_env),
        envelope_algebra: overrides.envelope_algebra.unwrap_or(default_env_alg),
        proof_construction: overrides.proof_construction.unwrap_or(default_proof),
        statement_version: overrides
            .statement_version
            .unwrap_or_else(|| verifier_form.statement_version()),
        verifier_form,
        payload_cipher: overrides
            .payload_cipher
            .unwrap_or(SuitePayloadCipherIdentifier::Aes256Ctr),
        kdf: overrides.kdf.unwrap_or(SuiteKdfIdentifier::Kmac256),
        commitment_scheme: overrides
            .commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        canonical_codec: overrides
            .canonical_codec
            .unwrap_or(SuiteCanonicalCodecIdentifier::EvmAbi),
        chain_forms: overrides.chain_forms.unwrap_or(default_chain),
    }
}

/// Optional field overrides for [`build_pairing_collaborator_binding_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingCollaboratorBindingViewOverrides {
    /// Optional replacement [`SuiteHashToScalarIdentifier`].
    pub hash_to_scalar: Option<SuiteHashToScalarIdentifier>,
    /// Optional replacement [`SuiteTargetGroupEncodingIdentifier`].
    pub target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>,
}

/// Builds a valid [`PairingCollaboratorBindingView`].
pub fn build_pairing_collaborator_binding_view(
    overrides: PairingCollaboratorBindingViewOverrides,
) -> PairingCollaboratorBindingView {
    PairingCollaboratorBindingView {
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or(SuiteHashToScalarIdentifier::Keccak256),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537),
    }
}

/// Optional field overrides for [`build_pure_post_quantum_compatibility_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PurePostQuantumCompatibilityStatementViewOverrides {
    /// Optional replacement [`CompatibilityStatementCommonContext`].
    pub common: Option<CompatibilityStatementCommonContext>,
}

/// Builds a valid [`PurePostQuantumCompatibilityStatementView`].
pub fn build_pure_post_quantum_compatibility_statement_view(
    overrides: PurePostQuantumCompatibilityStatementViewOverrides,
) -> PurePostQuantumCompatibilityStatementView {
    PurePostQuantumCompatibilityStatementView {
        common: overrides.common.unwrap_or_else(|| {
            build_compatibility_statement_common_context(
                CompatibilityStatementCommonContextOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_pairing_compatibility_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingCompatibilityStatementViewOverrides {
    /// Optional replacement [`CompatibilityStatementCommonContext`].
    pub common: Option<CompatibilityStatementCommonContext>,
    /// Optional replacement [`PairingCollaboratorBindingView`].
    pub pairing_collaborators: Option<PairingCollaboratorBindingView>,
}

/// Builds a valid [`PairingCompatibilityStatementView`] (defaulting to classical `BLS12-381` `Evm` pairing suite).
pub fn build_pairing_compatibility_statement_view(
    overrides: PairingCompatibilityStatementViewOverrides,
) -> PairingCompatibilityStatementView {
    let common = overrides.common.unwrap_or_else(|| {
        build_compatibility_statement_common_context(CompatibilityStatementCommonContextOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            ..CompatibilityStatementCommonContextOverrides::default()
        })
    });
    let default_h2s =
        if common.capability_choice == AlgebraicCapabilityChoice::DualModuleLweBls12_381 {
            SuiteHashToScalarIdentifier::CShake256Wide
        } else {
            SuiteHashToScalarIdentifier::Keccak256
        };
    let default_tg = if common.capability_choice == AlgebraicCapabilityChoice::Bn254 {
        SuiteTargetGroupEncodingIdentifier::Bn254Eip197
    } else {
        SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537
    };
    PairingCompatibilityStatementView {
        common,
        pairing_collaborators: overrides.pairing_collaborators.unwrap_or_else(|| {
            build_pairing_collaborator_binding_view(PairingCollaboratorBindingViewOverrides {
                hash_to_scalar: Some(default_h2s),
                target_group_encoding: Some(default_tg),
            })
        }),
    }
}

pub(super) fn default_statement_view_for_form_and_chain(
    form: CompatibilityStatementFormDescriptor,
    chain_override: Option<SuiteChainFormsIdentifier>,
    suite_fill: Option<u8>,
) -> CompatibilityStatementView {
    match form {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            CompatibilityStatementView::PurePostQuantumLattice(
                PurePostQuantumCompatibilityStatementView {
                    common: build_compatibility_statement_common_context(
                        CompatibilityStatementCommonContextOverrides {
                            suite_id: suite_fill.map(make_suite_id_with_fill),
                            credential_form: Some(CredentialForm::C12MpCat5Asset),
                            chain_forms: chain_override,
                            ..CompatibilityStatementCommonContextOverrides::default()
                        },
                    ),
                },
            )
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner => {
            CompatibilityStatementView::HybridDualCombiner(PairingCompatibilityStatementView {
                common: build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        suite_id: suite_fill.map(make_suite_id_with_fill),
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                        chain_forms: chain_override,
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                ),
                pairing_collaborators: build_pairing_collaborator_binding_view(
                    PairingCollaboratorBindingViewOverrides {
                        hash_to_scalar: Some(SuiteHashToScalarIdentifier::CShake256Wide),
                        target_group_encoding: Some(
                            SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                        ),
                    },
                ),
            })
        }
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            CompatibilityStatementView::ClassicalPairingLaunch(PairingCompatibilityStatementView {
                common: build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        suite_id: suite_fill.map(make_suite_id_with_fill),
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                        chain_forms: Some(chain_override.unwrap_or(SuiteChainFormsIdentifier::Evm)),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                ),
                pairing_collaborators: build_pairing_collaborator_binding_view(
                    PairingCollaboratorBindingViewOverrides {
                        hash_to_scalar: Some(SuiteHashToScalarIdentifier::Keccak256),
                        target_group_encoding: Some(
                            SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                        ),
                    },
                ),
            })
        }
    }
}

/// Optional field overrides for [`build_compatibility_statement_constructor_params`] and [`build_compatibility_statement_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilityStatementConstructorParamsOverrides {
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub form_descriptor: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement [`CompatibilityStatementView`].
    pub view: Option<CompatibilityStatementView>,
}

/// Builds valid [`CompatibilityStatementConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_compatibility_statement_constructor_params(
    overrides: CompatibilityStatementConstructorParamsOverrides,
) -> CompatibilityStatementConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => CompatibilityStatementConstructorParams {
            form_descriptor,
            view,
        },
        (Some(form_descriptor), None) => CompatibilityStatementConstructorParams {
            form_descriptor,
            view: default_statement_view_for_form_and_chain(form_descriptor, None, None),
        },
        (None, Some(view)) => CompatibilityStatementConstructorParams {
            form_descriptor: view.form_descriptor(),
            view,
        },
        (None, None) => {
            let form_descriptor = CompatibilityStatementFormDescriptor::PurePostQuantumLattice;
            CompatibilityStatementConstructorParams {
                form_descriptor,
                view: default_statement_view_for_form_and_chain(form_descriptor, None, None),
            }
        }
    }
}

/// Builds a real [`CompatibilityStatementProduct`] via [`CompatibilityStatementProduct::try_new`].
pub fn build_compatibility_statement_product(
    overrides: CompatibilityStatementConstructorParamsOverrides,
) -> CompatibilityStatementProduct {
    CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
        overrides,
    ))
    .expect("built CompatibilityStatementConstructorParams satisfy try_new invariants")
}

/// Optional field overrides for [`build_compatibility_statement_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilityStatementReceiptParamsOverrides {
    /// Optional replacement accepted [`CompatibilityStatementFormDescriptor`].
    pub accepted_form: Option<CompatibilityStatementFormDescriptor>,
}

/// Builds [`CompatibilityStatementReceiptParams`].
pub fn build_compatibility_statement_receipt_params(
    overrides: CompatibilityStatementReceiptParamsOverrides,
) -> CompatibilityStatementReceiptParams {
    CompatibilityStatementReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
    }
}
