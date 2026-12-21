//! Form encoder, receipt decoder, descriptor accessor, and keyed-digest implementation for [`EscrowIdentityCommitmentProduct`].

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView, ProductKeyedDigestParams,
};

use super::codec::{
    PRODUCT_TAG_ESCROW_IDENTITY_COMMITMENT, compute_product_keyed_digest,
    decode_upstream_attestation_le, encode_upstream_attestation_le, ensure_exact_eof,
    push_len_prefixed_le, read_fixed_64, read_len_prefixed_le, read_u8,
    read_version_and_check_ceiling, validate_upstream_attestation,
};
use super::interface::{
    EscrowIdentityCommitmentFormDescriptor, IdentityDeclarationDomain, IdentityEncodingVersion,
    InternalUnitReturn, MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES, MAX_SOURCE_PROVENANCE_BYTES,
    MIN_SOURCE_PROVENANCE_BYTES,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::{
    EscrowIdentityCommitmentConstructorParams, EscrowIdentityCommitmentDecodeReceiptReturn,
    EscrowIdentityCommitmentProduct, EscrowIdentityCommitmentReceiptParams,
    EscrowIdentityCommitmentTryNewReturn, EscrowIdentityCommitmentView,
    IdentityDeclarationKeyedDigestReturn,
};

const DEAD_ROOT_ABSENT: u8 = 0_u8;
const DEAD_ROOT_PRESENT: u8 = 1_u8;

fn validate_source_provenance(provenance: &str) -> InternalUnitReturn {
    let byte_len = provenance.len();
    if byte_len < MIN_SOURCE_PROVENANCE_BYTES {
        return Err(IdentityDeclarationError::EmptySourceProvenance);
    }
    if byte_len > MAX_SOURCE_PROVENANCE_BYTES {
        return Err(IdentityDeclarationError::SourceProvenanceExceedsMaximum {
            actual_bytes: byte_len,
            max_bytes: MAX_SOURCE_PROVENANCE_BYTES,
        });
    }
    if provenance.trim() != provenance || provenance.chars().any(char::is_control) {
        return Err(IdentityDeclarationError::InvalidSourceProvenanceCharacter);
    }
    Ok(())
}

fn validate_escrow_view(
    form_descriptor: EscrowIdentityCommitmentFormDescriptor,
    view: &EscrowIdentityCommitmentView,
) -> InternalUnitReturn {
    if view.authority_posture != DeploymentAuthorityPosture::FirstFinderEscrow {
        return Err(IdentityDeclarationError::AuthorityPostureMismatch {
            expected_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            actual_posture: view.authority_posture,
        });
    }
    if view.asset_root == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IdentityDeclarationError::ZeroAssetRoot);
    }
    validate_source_provenance(&view.source_provenance)?;
    validate_upstream_attestation(&view.upstream_attestation)?;
    match (
        form_descriptor.requires_superseded_dead_root(),
        view.superseded_dead_root,
    ) {
        (true, None) => return Err(IdentityDeclarationError::MissingSupersededDeadRoot),
        (false, Some(_)) => return Err(IdentityDeclarationError::UnexpectedSupersededDeadRoot),
        (false, None) => {}
        (true, Some(dead_root)) => {
            if dead_root == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                return Err(IdentityDeclarationError::ZeroSupersededDeadRoot);
            }
            if dead_root == view.asset_root {
                return Err(IdentityDeclarationError::SupersededDeadRootMatchesAssetRoot);
            }
        }
    }
    Ok(())
}

impl EscrowIdentityCommitmentProduct {
    /// Form encoder validating all `PC-02` zero-maintainer escrow invariants and serializing a deterministic `V1` LE binary frame.
    pub fn try_new(
        params: EscrowIdentityCommitmentConstructorParams,
    ) -> EscrowIdentityCommitmentTryNewReturn {
        let form_descriptor = params.form_descriptor;
        let view = params.view;
        validate_escrow_view(form_descriptor, &view)?;

        let dep_view = view
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(IdentityDeclarationError::DeploymentIdentity)?;
        let param_view = view
            .escrow_parameter_set
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(IdentityDeclarationError::DeploymentIdentity)?;

        let mut encoding = vec![
            IdentityEncodingVersion::V1.wire_code(),
            form_descriptor.wire_code(),
            view.authority_posture.wire_code(),
            view.chain_forms.wire_code(),
        ];
        encoding.extend_from_slice(&dep_view.bytes);
        encoding.extend_from_slice(&view.asset_root);
        encoding.extend_from_slice(&param_view.bytes);
        push_len_prefixed_le(&mut encoding, view.source_provenance.as_bytes())?;
        encode_upstream_attestation_le(&mut encoding, &view.upstream_attestation)?;
        match view.superseded_dead_root {
            None => encoding.push(DEAD_ROOT_ABSENT),
            Some(dead_root) => {
                encoding.push(DEAD_ROOT_PRESENT);
                encoding.extend_from_slice(&dead_root);
            }
        }

        if encoding.len() > MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES {
            return Err(IdentityDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: encoding.len(),
                max_bytes: MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES,
            });
        }
        Ok(Self {
            form_descriptor,
            encoding,
        })
    }

    /// Reads the product's closed [`EscrowIdentityCommitmentFormDescriptor`] without decoding payload bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> EscrowIdentityCommitmentFormDescriptor {
        self.form_descriptor
    }

    /// Receipt decoder verifying form descriptor, version, byte ceiling, framing, upstream products, and all `PC-02` invariants fail-closed.
    pub fn decode_receipt(
        &self,
        params: EscrowIdentityCommitmentReceiptParams,
    ) -> EscrowIdentityCommitmentDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(
                IdentityDeclarationError::EscrowIdentityCommitmentFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        let cursor = read_version_and_check_ceiling(
            &self.encoding,
            MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES,
        )?;
        let form_f = read_u8(&self.encoding, cursor)?;
        let encoded_form =
            EscrowIdentityCommitmentFormDescriptor::try_from_wire_code(form_f.value)?;
        if encoded_form != self.form_descriptor {
            return Err(
                IdentityDeclarationError::EscrowIdentityCommitmentFormMismatch {
                    expected_form: self.form_descriptor,
                    actual_form: encoded_form,
                },
            );
        }
        let posture_f = read_u8(&self.encoding, form_f.next_cursor)?;
        let authority_posture = DeploymentAuthorityPosture::try_from_wire_code(posture_f.value)
            .map_err(IdentityDeclarationError::CompatibilitySuite)?;
        let chain_f = read_u8(&self.encoding, posture_f.next_cursor)?;
        let chain_forms = SuiteChainFormsIdentifier::try_from_wire_code(chain_f.value)
            .map_err(IdentityDeclarationError::CompatibilitySuite)?;
        let dep_f = read_fixed_64(&self.encoding, chain_f.next_cursor)?;
        let asset_f = read_fixed_64(&self.encoding, dep_f.next_cursor)?;
        let param_f = read_fixed_64(&self.encoding, asset_f.next_cursor)?;
        let prov_f = read_len_prefixed_le(&self.encoding, param_f.next_cursor)?;
        let source_provenance = std::str::from_utf8(prov_f.slice)
            .map(str::to_owned)
            .map_err(|_| IdentityDeclarationError::InvalidSourceProvenanceUtf8)?;
        let attest_f = decode_upstream_attestation_le(&self.encoding, prov_f.next_cursor)?;
        let dead_tag_f = read_u8(&self.encoding, attest_f.next_cursor)?;
        let (superseded_dead_root, end_cursor) = match dead_tag_f.value {
            DEAD_ROOT_ABSENT => (None, dead_tag_f.next_cursor),
            DEAD_ROOT_PRESENT => {
                let dead_f = read_fixed_64(&self.encoding, dead_tag_f.next_cursor)?;
                (Some(dead_f.bytes), dead_f.next_cursor)
            }
            wire_code => {
                return Err(IdentityDeclarationError::UnknownWireCode {
                    domain: IdentityDeclarationDomain::EscrowIdentityCommitmentForm,
                    wire_code,
                });
            }
        };
        ensure_exact_eof(&self.encoding, end_cursor)?;

        let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView { bytes: dep_f.bytes },
        })
        .map_err(IdentityDeclarationError::DeploymentIdentity)?;
        let escrow_parameter_set =
            ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                view: ParameterSetDigestView {
                    bytes: param_f.bytes,
                },
            })
            .map_err(IdentityDeclarationError::DeploymentIdentity)?;

        let view = EscrowIdentityCommitmentView {
            authority_posture,
            chain_forms,
            deployment_id,
            asset_root: asset_f.bytes,
            escrow_parameter_set,
            source_provenance,
            upstream_attestation: attest_f.value,
            superseded_dead_root,
        };
        validate_escrow_view(self.form_descriptor, &view)?;
        Ok(view)
    }

    /// Computes a domain-separated `NIST SP 800-185` `KMAC256` fingerprint over this product without exposing raw secrets or private encodings.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> IdentityDeclarationKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_ESCROW_IDENTITY_COMMITMENT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
