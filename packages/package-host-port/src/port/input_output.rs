//! Metadata, form-bundle projection, secret-safe fingerprinting, verified receipt decoding, and Option C1 asset-binding projection for [`PackageHostInput`], [`PackageHostOutput`], and [`VerifiedPackageHostOutputView`].

use std::collections::BTreeMap;

use crate::declaration::{
    AliasResolutionRecordView, ClientEvidenceAliasFormDescriptor, ClientEvidenceAliasView,
    DecodeClientEvidenceAliasParams, DecodeLoopbackRegistryParams, DecodePortablePackumentParams,
    LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor, LoopbackRegistryView,
    PackageHostDeclarationError, PackageHostInputSlot, PackageHostOperationKind,
    PackageHostOutputSlot, PackageNamespaceIdentifier, PortablePackumentFormDescriptor,
    PortablePackumentView, ProductFingerprintParams,
};
use crate::error::{
    PackageHostError, PackageHostSlot, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};

use super::interface::{
    PackageHostInput, PackageHostInputFormProjectionReturn, PackageHostOutput,
    PackageHostPortFingerprintParams, PackageHostPortFingerprintReturn, PackageHostPortParams,
    VerifiedPackageHostAssetBinding, VerifiedPackageHostOutputReturn,
    VerifiedPackageHostOutputView,
};

fn receipt_form_refusal(expected_slot: PackageHostSlot) -> PackageHostError {
    PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal { expected_slot },
        unconsumed_single_use_inputs: BTreeMap::new(),
    })
}

fn declaration_refusal(declaration_error: PackageHostDeclarationError) -> PackageHostError {
    PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::Declaration(declaration_error),
        unconsumed_single_use_inputs: BTreeMap::new(),
    })
}

fn map_output_decode_error(
    expected_slot: PackageHostOutputSlot,
    err: PackageHostDeclarationError,
) -> PackageHostError {
    match err {
        PackageHostDeclarationError::FormDescriptorMismatch
        | PackageHostDeclarationError::ViewDoesNotMatchForm => {
            receipt_form_refusal(PackageHostSlot::Output(expected_slot))
        }
        PackageHostDeclarationError::SecretWrapper(_)
        | PackageHostDeclarationError::IdempotencyPrimitive(_)
        | PackageHostDeclarationError::DeploymentIdentity(_)
        | PackageHostDeclarationError::MerkleCommitment(_)
        | PackageHostDeclarationError::EmptyProductEncoding
        | PackageHostDeclarationError::UnsupportedEncodingVersion { .. }
        | PackageHostDeclarationError::ProductEncodingExceedsMaximum { .. }
        | PackageHostDeclarationError::MalformedCanonicalFrame
        | PackageHostDeclarationError::NonCanonicalReencoding
        | PackageHostDeclarationError::UnknownIdentifierName { .. }
        | PackageHostDeclarationError::UnknownWireCode { .. }
        | PackageHostDeclarationError::FingerprintContextExceedsMaximum { .. }
        | PackageHostDeclarationError::FingerprintTranscriptOverflow
        | PackageHostDeclarationError::PreParseCeilingOutOfBounds { .. }
        | PackageHostDeclarationError::EmptyRawRequest
        | PackageHostDeclarationError::RawRequestExceedsPreParseCeiling { .. }
        | PackageHostDeclarationError::MalformedHttpRequestLine
        | PackageHostDeclarationError::InvalidPackageName { .. }
        | PackageHostDeclarationError::InvalidPackageVersion { .. }
        | PackageHostDeclarationError::InvalidPackageAliasSpecifier { .. }
        | PackageHostDeclarationError::InvalidDistTagName { .. }
        | PackageHostDeclarationError::AllZeroIntegrityDigest
        | PackageHostDeclarationError::InvalidSriIntegrity { .. }
        | PackageHostDeclarationError::InvalidCanonicalRegistryHost { .. }
        | PackageHostDeclarationError::InvalidCanonicalTarballUrl { .. }
        | PackageHostDeclarationError::InvalidLoopbackRegistryRoute { .. }
        | PackageHostDeclarationError::InvalidTarballPayloadLength { .. }
        | PackageHostDeclarationError::AllZeroSourceKeyId
        | PackageHostDeclarationError::InvalidAliasSignatureLength { .. }
        | PackageHostDeclarationError::EmptyCompetingRoots
        | PackageHostDeclarationError::TooManyAliasCandidates { .. }
        | PackageHostDeclarationError::TooManyTrustedSourceKeys { .. }
        | PackageHostDeclarationError::AliasStatementKeyMismatch { .. }
        | PackageHostDeclarationError::AliasEvidenceViolatesPolicy { .. }
        | PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots { .. }
        | PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 { .. }
        | PackageHostDeclarationError::EmptyPackumentVersions
        | PackageHostDeclarationError::TooManyPackumentVersions { .. }
        | PackageHostDeclarationError::TooManyPackumentDistTags { .. }
        | PackageHostDeclarationError::InvalidTarballPackageJson { .. }
        | PackageHostDeclarationError::TarballUrlMismatch
        | PackageHostDeclarationError::AliasStatementIntegrityMismatch
        | PackageHostDeclarationError::DistTagReferencesMissingVersion { .. }
        | PackageHostDeclarationError::InvertedDeclarationCeilingRange { .. }
        | PackageHostDeclarationError::LeastAuthorityForbidsSingleUseSlot { .. }
        | PackageHostDeclarationError::IncompleteMemberDeclaration => declaration_refusal(err),
    }
}

impl PackageHostInput {
    /// Returns the [`PackageHostOperationKind`] matching this boundary input variant.
    #[must_use]
    pub const fn operation_kind(&self) -> PackageHostOperationKind {
        match self {
            Self::ServeLoopbackRequest { .. } => PackageHostOperationKind::ServeLoopbackRequest,
            Self::ResolveClientEvidenceAlias { .. } => {
                PackageHostOperationKind::ResolveClientEvidenceAlias
            }
            Self::SynthesizePortablePackument { .. } => {
                PackageHostOperationKind::SynthesizePortablePackument
            }
        }
    }

    /// Returns the [`PackageHostInputSlot`] matching this boundary input variant.
    #[must_use]
    pub const fn input_slot(&self) -> PackageHostInputSlot {
        match self {
            Self::ServeLoopbackRequest { .. } => PackageHostInputSlot::LoopbackInboundRequest,
            Self::ResolveClientEvidenceAlias { .. } => PackageHostInputSlot::AliasLookupQuery,
            Self::SynthesizePortablePackument { .. } => {
                PackageHostInputSlot::PackumentSynthesisInput
            }
        }
    }

    /// Returns the [`PackageNamespaceIdentifier`] carried by this input product's form descriptor.
    #[must_use]
    pub fn namespace(&self) -> PackageNamespaceIdentifier {
        match self {
            Self::ServeLoopbackRequest { loopback_request } => {
                loopback_request.form_descriptor().namespace()
            }
            Self::ResolveClientEvidenceAlias { alias_lookup } => {
                alias_lookup.form_descriptor().namespace()
            }
            Self::SynthesizePortablePackument { packument_input } => {
                packument_input.form_descriptor().namespace()
            }
        }
    }

    /// Verifies active slot agreement and inbound descriptor polarity ahead of receipt decoding, overlaying the received product's inbound form descriptor onto `params.expected_input_forms()` (`XA-01`).
    pub fn project_input_form_bundle(
        &self,
        params: PackageHostPortParams,
    ) -> PackageHostInputFormProjectionReturn {
        let expected_slot = params.expected_input_slot();
        if self.input_slot() != expected_slot {
            return Err(receipt_form_refusal(PackageHostSlot::Input(expected_slot)));
        }

        let mut bundle = params.expected_input_forms();
        match self {
            Self::ServeLoopbackRequest { loopback_request } => {
                let descriptor = loopback_request.form_descriptor();
                match descriptor {
                    LoopbackRegistryFormDescriptor::InboundRequest { .. } => {
                        bundle.loopback_request = descriptor;
                        Ok(bundle)
                    }
                    LoopbackRegistryFormDescriptor::OutboundResponse { .. } => {
                        Err(receipt_form_refusal(PackageHostSlot::Input(expected_slot)))
                    }
                }
            }
            Self::ResolveClientEvidenceAlias { alias_lookup } => {
                let descriptor = alias_lookup.form_descriptor();
                match descriptor {
                    ClientEvidenceAliasFormDescriptor::LookupQuery { .. } => {
                        bundle.alias_lookup = descriptor;
                        Ok(bundle)
                    }
                    ClientEvidenceAliasFormDescriptor::ResolutionRecord { .. } => {
                        Err(receipt_form_refusal(PackageHostSlot::Input(expected_slot)))
                    }
                }
            }
            Self::SynthesizePortablePackument { packument_input } => {
                let descriptor = packument_input.form_descriptor();
                match descriptor {
                    PortablePackumentFormDescriptor::SynthesisInput { .. } => {
                        bundle.packument_input = descriptor;
                        Ok(bundle)
                    }
                    PortablePackumentFormDescriptor::AssembledPackument { .. } => {
                        Err(receipt_form_refusal(PackageHostSlot::Input(expected_slot)))
                    }
                }
            }
        }
    }

    /// Computes a secret-safe keyed [`boundary_wrappers::idempotency_primitives::InputFingerprint`] over the carried input product (`XA-02`).
    pub fn fingerprint(
        &self,
        params: PackageHostPortFingerprintParams<'_>,
    ) -> PackageHostPortFingerprintReturn {
        let product_params = ProductFingerprintParams {
            secret: params.secret,
            digest_key: params.digest_key,
            context: params.context,
        };
        let result = match self {
            Self::ServeLoopbackRequest { loopback_request } => {
                loopback_request.fingerprint(product_params)
            }
            Self::ResolveClientEvidenceAlias { alias_lookup } => {
                alias_lookup.fingerprint(product_params)
            }
            Self::SynthesizePortablePackument { packument_input } => {
                packument_input.fingerprint(product_params)
            }
        };
        result.map_err(declaration_refusal)
    }
}

impl PackageHostOutput {
    /// Returns the [`PackageHostOperationKind`] matching this boundary output variant.
    #[must_use]
    pub const fn operation_kind(&self) -> PackageHostOperationKind {
        match self {
            Self::LoopbackRequestServed { .. } => PackageHostOperationKind::ServeLoopbackRequest,
            Self::ClientEvidenceAliasResolved { .. } => {
                PackageHostOperationKind::ResolveClientEvidenceAlias
            }
            Self::PortablePackumentSynthesized { .. } => {
                PackageHostOperationKind::SynthesizePortablePackument
            }
        }
    }

    /// Returns the [`PackageHostOutputSlot`] matching this boundary output variant.
    #[must_use]
    pub const fn output_slot(&self) -> PackageHostOutputSlot {
        match self {
            Self::LoopbackRequestServed { .. } => PackageHostOutputSlot::LoopbackOutboundResponse,
            Self::ClientEvidenceAliasResolved { .. } => {
                PackageHostOutputSlot::AliasResolutionRecord
            }
            Self::PortablePackumentSynthesized { .. } => {
                PackageHostOutputSlot::AssembledPortablePackument
            }
        }
    }

    /// Returns the [`PackageNamespaceIdentifier`] carried by this output product's form descriptor.
    #[must_use]
    pub fn namespace(&self) -> PackageNamespaceIdentifier {
        match self {
            Self::LoopbackRequestServed { loopback_response } => {
                loopback_response.form_descriptor().namespace()
            }
            Self::ClientEvidenceAliasResolved { alias_resolution } => {
                alias_resolution.form_descriptor().namespace()
            }
            Self::PortablePackumentSynthesized {
                assembled_packument,
            } => assembled_packument.form_descriptor().namespace(),
        }
    }

    /// Computes a secret-safe keyed [`boundary_wrappers::idempotency_primitives::InputFingerprint`] over the carried output product (`XA-02`).
    pub fn fingerprint(
        &self,
        params: PackageHostPortFingerprintParams<'_>,
    ) -> PackageHostPortFingerprintReturn {
        let product_params = ProductFingerprintParams {
            secret: params.secret,
            digest_key: params.digest_key,
            context: params.context,
        };
        let result = match self {
            Self::LoopbackRequestServed { loopback_response } => {
                loopback_response.fingerprint(product_params)
            }
            Self::ClientEvidenceAliasResolved { alias_resolution } => {
                alias_resolution.fingerprint(product_params)
            }
            Self::PortablePackumentSynthesized {
                assembled_packument,
            } => assembled_packument.fingerprint(product_params),
        };
        result.map_err(declaration_refusal)
    }

    /// Enforces Option C1 posture and output-slot agreement, then decodes the carried output product through its owning receipt decoder into [`VerifiedPackageHostOutputView`] (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
    pub fn decode_verified_output(
        &self,
        params: PackageHostPortParams,
    ) -> VerifiedPackageHostOutputReturn {
        let _ = params.validate_commitment_and_deployment_posture()?;
        let expected_slot = params.expected_output_slot();
        if self.output_slot() != expected_slot {
            return Err(receipt_form_refusal(PackageHostSlot::Output(expected_slot)));
        }

        let expected_forms = params.expected_output_forms();
        match self {
            Self::LoopbackRequestServed { loopback_response } => {
                match loopback_response.decode_receipt(DecodeLoopbackRegistryParams {
                    accepted_form: expected_forms.loopback_response,
                }) {
                    Ok(LoopbackRegistryView::OutboundResponse(view)) => {
                        Ok(VerifiedPackageHostOutputView::LoopbackResponse(view))
                    }
                    Ok(LoopbackRegistryView::InboundRequest(_)) => {
                        Err(receipt_form_refusal(PackageHostSlot::Output(expected_slot)))
                    }
                    Err(err) => Err(map_output_decode_error(expected_slot, err)),
                }
            }
            Self::ClientEvidenceAliasResolved { alias_resolution } => {
                match alias_resolution.decode_receipt(DecodeClientEvidenceAliasParams {
                    accepted_form: expected_forms.alias_resolution,
                }) {
                    Ok(ClientEvidenceAliasView::ResolutionRecord(view)) => {
                        Ok(VerifiedPackageHostOutputView::AliasResolution(view))
                    }
                    Ok(ClientEvidenceAliasView::LookupQuery(_)) => {
                        Err(receipt_form_refusal(PackageHostSlot::Output(expected_slot)))
                    }
                    Err(err) => Err(map_output_decode_error(expected_slot, err)),
                }
            }
            Self::PortablePackumentSynthesized {
                assembled_packument,
            } => match assembled_packument.decode_receipt(DecodePortablePackumentParams {
                accepted_form: expected_forms.assembled_packument,
            }) {
                Ok(PortablePackumentView::AssembledPackument(view)) => {
                    Ok(VerifiedPackageHostOutputView::AssembledPackument(view))
                }
                Ok(PortablePackumentView::SynthesisInput(_)) => {
                    Err(receipt_form_refusal(PackageHostSlot::Output(expected_slot)))
                }
                Err(err) => Err(map_output_decode_error(expected_slot, err)),
            },
        }
    }
}

impl VerifiedPackageHostOutputView {
    /// Projects the verified Option C1 `(CtMerkle512Root, DeploymentId)` asset binding when this output uniquely identifies a single served or selected asset (`PR-01`, `PR-02`, `PR-09`).
    #[must_use]
    pub fn verified_asset_binding(&self) -> Option<VerifiedPackageHostAssetBinding> {
        match self {
            Self::LoopbackResponse(LoopbackOutboundResponseView::TarballServed {
                asset_root,
                deployment_id,
                ..
            })
            | Self::AliasResolution(AliasResolutionRecordView::SelectedByClientEvidence {
                asset_root,
                deployment_id,
                ..
            }) => Some(VerifiedPackageHostAssetBinding {
                asset_root: *asset_root,
                deployment_id: deployment_id.clone(),
            }),
            Self::LoopbackResponse(
                LoopbackOutboundResponseView::ReadinessAck { .. }
                | LoopbackOutboundResponseView::PackumentServed { .. },
            )
            | Self::AliasResolution(AliasResolutionRecordView::AbsentFromLedger { .. })
            | Self::AssembledPackument(_) => None,
        }
    }
}
