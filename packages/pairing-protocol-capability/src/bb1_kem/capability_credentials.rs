//! Credential decoding helpers, Boneh–Boyen credential equation check, and mint issuance implementations for [`super::Bb1KemCapability`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    DecodePointParams, EncodePointParams, EncodeSecretScalarParams, EncodedPointPayload,
    GroupBinaryParams, GroupBinaryPayload, GroupInspectParams, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, IdentityPointPolicy, PairingGroupIdentifier, PairingProductParams,
    PairingProductPayload, PairingTerm, SCALAR_CANONICAL_BYTES, ScalarInspectPayload,
    SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    BonehBoyenBls12_381CredentialMaterialView, BonehBoyenBn254CredentialMaterialView,
    BonehBoyenMintWitnessMaterialView, CredentialForm, CredentialProductFormDescriptor,
    CredentialProductReceiptParams, CredentialView, IssuanceSecretFormDescriptor,
    IssuanceSecretProductReceiptParams, IssuanceSecretView, ParameterSetView,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct, ReissueWitnessProductConstructorParams,
    ReissueWitnessView, SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams,
    SingleUseCredentialProductReceiptParams, WitnessOrigin,
};

use super::capability_setup_and_identity::wrap_decrypted_credential_point;
use super::interface::{
    Bb1CoinRole, Bb1IssueError, Bb1KemCapability, Bb1KemError, DecodedCredentialPoints,
    DecodedParameterSetWithView, InternalCredentialPointsReturn, InternalKemReturn,
    InternalPreparedCredentialReturn, PreparedCredentialAndWitness,
};
use super::interface_capability::{
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload, Bb1IssueMaterialParams,
    Bb1IssueMaterialPayload, Bb1IssueMaterialReturn, Bb1IssueParams, Bb1IssuePayload,
    Bb1IssueReturn,
};
use super::interface_types::{
    Bb1CredentialRef, Bb1DecodedParameterSet, Bb1IssueSuccessReturn, Bb1IssuedMaterial,
};

pub(super) struct BorrowedCredentialWrappers<'a> {
    pub(super) point_a_g1: &'a SecretWrapper,
    pub(super) point_b_g2: &'a SecretWrapper,
}

fn extract_credential_wrappers(
    view: &CredentialView,
    credential_form: CredentialForm,
) -> InternalKemReturn<BorrowedCredentialWrappers<'_>> {
    match view {
        CredentialView::BonehBoyenBls12_381Asset(m)
        | CredentialView::BonehBoyenBls12_381Entitlement(m) => Ok(BorrowedCredentialWrappers {
            point_a_g1: &m.point_a_g1,
            point_b_g2: &m.point_b_g2,
        }),
        CredentialView::BonehBoyenBn254Asset(m) | CredentialView::BonehBoyenBn254Entitlement(m) => {
            Ok(BorrowedCredentialWrappers {
                point_a_g1: &m.point_a_g1,
                point_b_g2: &m.point_b_g2,
            })
        }
        CredentialView::AlternativeDDualEntitlement(m) => Ok(BorrowedCredentialWrappers {
            point_a_g1: &m.point_a_g1,
            point_b_g2: &m.point_b_g2,
        }),
        CredentialView::C12MpCat5Asset(_) | CredentialView::C12MpCat3Asset(_) => {
            Err(Bb1KemError::UnsupportedCredentialForm { credential_form })
        }
    }
}

pub(super) fn validate_credential_view_wrappers<'a, G1, G2>(
    decoded_with_view: &DecodedParameterSetWithView<G1, G2>,
    view: &'a CredentialView,
) -> InternalKemReturn<BorrowedCredentialWrappers<'a>> {
    if view.parameter_set_digest() != decoded_with_view.view.parameter_set_digest() {
        return Err(Bb1KemError::ParameterSetDigestMismatch);
    }
    extract_credential_wrappers(view, decoded_with_view.decoded.credential_form)
}

pub(super) fn build_standalone_single_use_credential(
    credential_form: CredentialForm,
    param_view: &ParameterSetView,
    point_a_g1: SecretWrapper,
    point_b_g2: SecretWrapper,
) -> InternalKemReturn<SingleUseCredentialProduct> {
    let parameter_set_digest = param_view.parameter_set_digest().clone();
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            CredentialView::BonehBoyenBls12_381Asset(BonehBoyenBls12_381CredentialMaterialView {
                parameter_set_digest,
                point_a_g1,
                point_b_g2,
            })
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            CredentialView::BonehBoyenBls12_381Entitlement(
                BonehBoyenBls12_381CredentialMaterialView {
                    parameter_set_digest,
                    point_a_g1,
                    point_b_g2,
                },
            )
        }
        CredentialForm::BonehBoyenBn254Asset => {
            CredentialView::BonehBoyenBn254Asset(BonehBoyenBn254CredentialMaterialView {
                parameter_set_digest,
                point_a_g1,
                point_b_g2,
            })
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            CredentialView::BonehBoyenBn254Entitlement(BonehBoyenBn254CredentialMaterialView {
                parameter_set_digest,
                point_a_g1,
                point_b_g2,
            })
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => {
            return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
        }
    };
    SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
        form_descriptor: CredentialProductFormDescriptor::from_credential_form(credential_form),
        view,
    })
    .map_err(Bb1KemError::CredentialForms)
}

fn build_standalone_mint_witness(
    credential_form: CredentialForm,
    param_view: &ParameterSetView,
    master_scalar_alpha: SecretWrapper,
    issuance_scalar_r: SecretWrapper,
) -> InternalKemReturn<ReissueWitnessProduct> {
    let material = BonehBoyenMintWitnessMaterialView {
        parameter_set_digest: param_view.parameter_set_digest().clone(),
        master_scalar_alpha,
        issuance_scalar_r,
    };
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(material)
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(material)
        }
        CredentialForm::BonehBoyenBn254Asset => {
            ReissueWitnessView::BonehBoyenBn254AssetMint(material)
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            ReissueWitnessView::BonehBoyenBn254EntitlementMint(material)
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => {
            return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
        }
    };
    ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
        form_descriptor: ReissueWitnessFormDescriptor::resolve(
            credential_form,
            WitnessOrigin::MintIssuance,
        ),
        view,
    })
    .map_err(Bb1KemError::CredentialForms)
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> Bb1KemCapability<P, H> {
    pub(super) fn verify_credential_pairing_equation(
        &self,
        decoded: &Bb1DecodedParameterSet<P::G1Element, P::G2Element>,
        target_point_f_i: &P::G1Element,
        point_a: &P::G1Element,
        point_b: &P::G2Element,
    ) -> InternalKemReturn<bool> {
        let neg_g1 = self.pairing.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &decoded.g1,
            },
        );
        let neg_f_i = self.pairing.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: target_point_f_i,
            },
        );
        let terms = [
            PairingTerm {
                g1: point_a.clone(),
                g2: decoded.g2.clone(),
            },
            PairingTerm {
                g1: neg_g1,
                g2: decoded.hpub.clone(),
            },
            PairingTerm {
                g1: neg_f_i,
                g2: point_b.clone(),
            },
        ];
        self.pairing
            .pairing_product_is_one(
                PairingProductParams,
                PairingProductPayload { terms: &terms },
            )
            .map_err(Bb1KemError::PairingCapability)
    }

    pub(super) fn decode_raw_credential_wrappers(
        &self,
        decoded: &Bb1DecodedParameterSet<P::G1Element, P::G2Element>,
        point_a_g1: &SecretWrapper,
        point_b_g2: &SecretWrapper,
    ) -> InternalCredentialPointsReturn<P::G1Element, P::G2Element> {
        let expected_a_form = SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: decoded
                .curve
                .g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile),
        };
        let actual_a_form = point_a_g1.form_descriptor();
        if actual_a_form != expected_a_form {
            return Err(Bb1KemError::SecretFormMismatch {
                expected_form: expected_a_form,
                actual_form: actual_a_form,
            });
        }
        let expected_b_form = SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: decoded
                .curve
                .g2_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile),
        };
        let actual_b_form = point_b_g2.form_descriptor();
        if actual_b_form != expected_b_form {
            return Err(Bb1KemError::SecretFormMismatch {
                expected_form: expected_b_form,
                actual_form: actual_b_form,
            });
        }
        let decode_params = DecodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
            identity_policy: IdentityPointPolicy::Reject,
        };
        let point_a = self
            .pairing
            .decode_g1(
                decode_params,
                EncodedPointPayload {
                    bytes: point_a_g1.expose_secret_bytes(),
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        let point_b = self
            .pairing
            .decode_g2(
                decode_params,
                EncodedPointPayload {
                    bytes: point_b_g2.expose_secret_bytes(),
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        Ok(DecodedCredentialPoints { point_a, point_b })
    }

    pub(super) fn decode_credential_ref(
        &self,
        decoded_with_view: &DecodedParameterSetWithView<P::G1Element, P::G2Element>,
        credential: Bb1CredentialRef<'_>,
    ) -> InternalCredentialPointsReturn<P::G1Element, P::G2Element> {
        let accepted_form = CredentialProductFormDescriptor::from_credential_form(
            decoded_with_view.decoded.credential_form,
        );
        let view = match credential {
            Bb1CredentialRef::MultiUse(product) => product
                .decode_receipt(CredentialProductReceiptParams { accepted_form })
                .map_err(Bb1KemError::CredentialForms)?,
            Bb1CredentialRef::SingleUse(product) => product
                .decode_receipt(SingleUseCredentialProductReceiptParams { accepted_form })
                .map_err(Bb1KemError::CredentialForms)?,
            Bb1CredentialRef::RawPoints {
                point_a_g1,
                point_b_g2,
            } => {
                return self.decode_raw_credential_wrappers(
                    &decoded_with_view.decoded,
                    point_a_g1,
                    point_b_g2,
                );
            }
        };
        let wrappers = validate_credential_view_wrappers(decoded_with_view, &view)?;
        self.decode_raw_credential_wrappers(
            &decoded_with_view.decoded,
            wrappers.point_a_g1,
            wrappers.point_b_g2,
        )
    }

    pub(super) fn issue_material_impl(
        &self,
        params: Bb1IssueMaterialParams,
        payload: Bb1IssueMaterialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1IssueMaterialReturn {
        let decoded = self
            .decode_parameter_set_with_view(
                Bb1DecodeParameterSetParams {
                    accepted_form: params.parameter_set_form,
                },
                Bb1DecodeParameterSetPayload {
                    parameter_set: payload.parameter_set,
                },
            )?
            .decoded;
        self.validate_bound_identity(&decoded, payload.bound_identity)?;
        let alpha =
            self.decode_master_scalar_alpha_nonzero(payload.master_scalar_alpha, &decoded)?;
        let r =
            self.decode_secret_coin_nonzero(payload.issuance_coin_r, Bb1CoinRole::IssuanceScalarR)?;

        let g1_to_alpha = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.g1,
                scalar: &alpha,
            },
        );
        let f_i_to_r = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &payload.bound_identity.target_point_f_i,
                scalar: &r,
            },
        );
        let point_a = self.pairing.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &g1_to_alpha,
                rhs: &f_i_to_r,
            },
        );
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &point_a },
        ) {
            return Err(Bb1KemError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G1,
            });
        }
        let point_b = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.g2,
                scalar: &r,
            },
        );
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &point_b },
        ) {
            return Err(Bb1KemError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G2,
            });
        }
        let equation_ok = self.verify_credential_pairing_equation(
            &decoded,
            &payload.bound_identity.target_point_f_i,
            &point_a,
            &point_b,
        )?;
        if !equation_ok {
            return Err(Bb1KemError::InvalidCredentialPairingEquation);
        }

        let encode_evm = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let point_a_g1 = wrap_decrypted_credential_point(
            self.pairing
                .encode_g1(encode_evm, GroupInspectPayload { element: &point_a })
                .bytes,
        )?;
        let point_b_g2 = wrap_decrypted_credential_point(
            self.pairing
                .encode_g2(encode_evm, GroupInspectPayload { element: &point_b })
                .bytes,
        )?;
        let witness_form = SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        };
        let master_scalar_alpha_witness = self
            .pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: witness_form,
                },
                ScalarInspectPayload { scalar: &alpha },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        let issuance_scalar_r_witness = self
            .pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: witness_form,
                },
                ScalarInspectPayload { scalar: &r },
            )
            .map_err(Bb1KemError::PairingCapability)?;

        Ok(Bb1IssuedMaterial {
            point_a_g1,
            point_b_g2,
            master_scalar_alpha_witness,
            issuance_scalar_r_witness,
        })
    }

    fn prepare_issued_products(
        &self,
        params: Bb1IssueParams,
        parameter_set: &protocol_products::credential_forms::ParameterSetProduct,
        bound_identity: &super::interface_types::Bb1BoundIdentity<P::Scalar, P::G1Element>,
        issuance_secret: &protocol_products::credential_forms::IssuanceSecretProduct,
        issuance_coin_r: &SecretWrapper,
    ) -> InternalPreparedCredentialReturn {
        Self::enforce_standalone_boneh_boyen_form(params.parameter_set_form)?;
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload { parameter_set },
        )?;
        let credential_form = decoded_with_view.decoded.credential_form;
        let issuance_view = issuance_secret
            .decode_receipt(IssuanceSecretProductReceiptParams {
                accepted_form: IssuanceSecretFormDescriptor::from_credential_form(credential_form),
            })
            .map_err(Bb1KemError::CredentialForms)?;
        if issuance_view.parameter_set_digest() != decoded_with_view.view.parameter_set_digest() {
            return Err(Bb1KemError::ParameterSetDigestMismatch);
        }
        let master_scalar_alpha = match &issuance_view {
            IssuanceSecretView::BonehBoyenBls12_381Asset(m)
            | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
            | IssuanceSecretView::BonehBoyenBn254Asset(m)
            | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => &m.master_scalar_alpha,
            IssuanceSecretView::C12MpCat5Asset(_)
            | IssuanceSecretView::C12MpCat3Asset(_)
            | IssuanceSecretView::AlternativeDDualEntitlement(_) => {
                return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
            }
        };
        let issued = self.issue_material_impl(
            Bb1IssueMaterialParams {
                parameter_set_form: params.parameter_set_form,
            },
            Bb1IssueMaterialPayload {
                parameter_set,
                bound_identity,
                master_scalar_alpha,
                issuance_coin_r,
            },
        )?;
        let credential = build_standalone_single_use_credential(
            credential_form,
            &decoded_with_view.view,
            issued.point_a_g1,
            issued.point_b_g2,
        )?;
        let reissue_witness = build_standalone_mint_witness(
            credential_form,
            &decoded_with_view.view,
            issued.master_scalar_alpha_witness,
            issued.issuance_scalar_r_witness,
        )?;
        Ok(PreparedCredentialAndWitness {
            credential,
            reissue_witness,
        })
    }

    pub(super) fn issue_impl(
        &self,
        params: Bb1IssueParams,
        payload: Bb1IssuePayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1IssueReturn {
        let prepared = match self.prepare_issued_products(
            params,
            payload.parameter_set,
            payload.bound_identity,
            &payload.issuance_secret,
            payload.issuance_coin_r,
        ) {
            Ok(products) => products,
            Err(reason) => {
                return Err(Bb1IssueError {
                    reason,
                    unconsumed_issuance_secret: Box::new(payload.issuance_secret),
                });
            }
        };
        match payload.issuance_secret.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(commit_receipt) => Ok(Bb1IssueSuccessReturn {
                credential: prepared.credential,
                reissue_witness: prepared.reissue_witness,
                commit_receipt,
            }),
            Err(commit_err) => {
                let reason = Bb1KemError::CredentialForms(commit_err.reason().clone());
                let unconsumed = commit_err.into_unconsumed();
                Err(Bb1IssueError {
                    reason,
                    unconsumed_issuance_secret: Box::new(unconsumed),
                })
            }
        }
    }
}
