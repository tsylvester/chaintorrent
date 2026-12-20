//! Implementation of [`LoopbackRegistryProduct`] (`try_from_raw_request`, `try_new`, `form_descriptor`, `decode_receipt`, `fingerprint`).

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::codec::{FrameReader, FrameWriter};
use super::fingerprint::compute_product_fingerprint;
use super::interface::{
    DecodeLoopbackRegistryParams, DecodeLoopbackRegistryReturn, DecodePortablePackumentParams,
    DistTagsTrustClass, LoopbackHttpMethod, LoopbackInboundRequestView,
    LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryTryNewReturn,
    LoopbackRegistryView, MAX_LOOPBACK_REGISTRY_ENCODED_BYTES, MAX_TARBALL_RESPONSE_BYTES,
    MetadataStorePolicy, PackageHostAuthorityScope, PackageHostDeclarationError,
    PackageNamespaceIdentifier, PortablePackumentFormDescriptor, PortablePackumentProduct,
    PortablePackumentView, ProductFingerprintParams, ProductFingerprintReturn,
    RawLoopbackRequestParams, UpstreamRegistryAvailability,
};

const LOOPBACK_PRODUCT_KIND_TAG: u8 = 1_u8;

fn encode_loopback_view(
    form_descriptor: LoopbackRegistryFormDescriptor,
    view: &LoopbackRegistryView,
) -> Result<Vec<u8>, PackageHostDeclarationError> {
    let mut writer = FrameWriter::new_v1(MAX_LOOPBACK_REGISTRY_ENCODED_BYTES)?;
    match (form_descriptor, view) {
        (
            LoopbackRegistryFormDescriptor::InboundRequest {
                pre_parse_ceiling, ..
            },
            LoopbackRegistryView::InboundRequest(inbound),
        ) => {
            if inbound.raw_byte_length == 0 {
                return Err(PackageHostDeclarationError::EmptyRawRequest);
            }
            if inbound.raw_byte_length > pre_parse_ceiling.max_bytes() {
                let actual_bytes = usize::try_from(inbound.raw_byte_length).unwrap_or(usize::MAX);
                return Err(
                    PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                        actual_bytes,
                        ceiling_bytes: pre_parse_ceiling.max_bytes(),
                    },
                );
            }
            writer.push_u8(1_u8)?;
            writer.push_u8(inbound.method.wire_code())?;
            match &inbound.route {
                LoopbackRegistryRoute::ReadinessPing => {
                    writer.push_u8(1_u8)?;
                }
                LoopbackRegistryRoute::Packument { package_name } => {
                    writer.push_u8(2_u8)?;
                    writer.push_str(package_name.as_str())?;
                }
                LoopbackRegistryRoute::Tarball { alias_key } => {
                    writer.push_u8(3_u8)?;
                    writer.push_alias_key(alias_key)?;
                }
            }
            writer.push_u32(inbound.raw_byte_length)?;
        }
        (
            LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace,
                authority_scope,
            },
            LoopbackRegistryView::OutboundResponse(outbound),
        ) => {
            writer.push_u8(2_u8)?;
            match outbound {
                LoopbackOutboundResponseView::ReadinessAck {
                    namespace: ack_ns,
                    authority_scope: ack_scope,
                } => {
                    if *ack_ns != namespace || *ack_scope != authority_scope {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    }
                    writer.push_u8(1_u8)?;
                    writer.push_u8(ack_ns.wire_code())?;
                    writer.push_u8(ack_scope.wire_code())?;
                }
                LoopbackOutboundResponseView::PackumentServed {
                    package_name,
                    packument,
                } => {
                    let pack_form = packument.form_descriptor();
                    let PortablePackumentFormDescriptor::AssembledPackument {
                        namespace: pack_ns,
                        metadata_store_policy,
                        dist_tags_trust,
                        upstream_availability,
                        commitment_scheme,
                        deployment_id_form,
                    } = pack_form
                    else {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    };
                    if pack_ns != namespace || package_name.namespace() != namespace {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    }
                    let decoded_pack = packument.decode_receipt(DecodePortablePackumentParams {
                        accepted_form: pack_form,
                    })?;
                    let PortablePackumentView::AssembledPackument(assembled) = decoded_pack else {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    };
                    if assembled.package_name != *package_name {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    }
                    writer.push_u8(2_u8)?;
                    writer.push_str(package_name.as_str())?;
                    writer.push_u8(pack_ns.wire_code())?;
                    writer.push_u8(metadata_store_policy.wire_code())?;
                    writer.push_u8(dist_tags_trust.wire_code())?;
                    writer.push_u8(upstream_availability.wire_code())?;
                    writer.push_u8(commitment_scheme.wire_code())?;
                    writer.push_u8(deployment_id_form.wire_code())?;
                    writer.push_len_prefixed(&packument.canonical_bytes)?;
                }
                LoopbackOutboundResponseView::TarballServed {
                    alias_key,
                    asset_root,
                    deployment_id,
                    integrity,
                    tarball_bytes,
                } => {
                    if alias_key.namespace() != namespace {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    }
                    let tb_len = tarball_bytes.len();
                    if tb_len == 0 || tb_len > MAX_TARBALL_RESPONSE_BYTES {
                        return Err(PackageHostDeclarationError::InvalidTarballPayloadLength {
                            actual_bytes: tb_len,
                            max_bytes: MAX_TARBALL_RESPONSE_BYTES,
                        });
                    }
                    writer.push_u8(3_u8)?;
                    writer.push_alias_key(alias_key)?;
                    writer.push_ct_root(*asset_root)?;
                    writer.push_deployment_id(deployment_id)?;
                    writer.push_integrity(*integrity)?;
                    writer.push_len_prefixed(tarball_bytes)?;
                }
            }
        }
        (
            LoopbackRegistryFormDescriptor::InboundRequest { .. },
            LoopbackRegistryView::OutboundResponse(_),
        )
        | (
            LoopbackRegistryFormDescriptor::OutboundResponse { .. },
            LoopbackRegistryView::InboundRequest(_),
        ) => {
            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
        }
    }
    Ok(writer.finish())
}

fn parse_http_request_line(
    admitted: &[u8],
    raw_byte_length: u32,
) -> Result<LoopbackInboundRequestView, PackageHostDeclarationError> {
    let Ok(text) = std::str::from_utf8(admitted) else {
        return Err(PackageHostDeclarationError::MalformedHttpRequestLine);
    };
    let request_line = if let Some((line, _)) = text.split_once("\r\n") {
        line
    } else if let Some((line, _)) = text.split_once('\n') {
        line
    } else {
        text
    };
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err(PackageHostDeclarationError::MalformedHttpRequestLine);
    }
    let mut parts = request_line.split(' ');
    let (Some(method_raw), Some(target), Some(http_version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(PackageHostDeclarationError::MalformedHttpRequestLine);
    };
    if http_version != "HTTP/1.1"
        || method_raw.is_empty()
        || !method_raw.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(PackageHostDeclarationError::MalformedHttpRequestLine);
    }
    let method = LoopbackHttpMethod::try_from_name(&method_raw.to_ascii_lowercase())?;
    let route = LoopbackRegistryRoute::try_from_request_target(target)?;
    Ok(LoopbackInboundRequestView {
        method,
        route,
        raw_byte_length,
    })
}

impl LoopbackRegistryProduct {
    /// Admits raw inbound loopback HTTP request bytes through `pre_parse_ceiling` ahead of UTF-8 or HTTP parsing, then encodes an `InboundRequest` product.
    pub fn try_from_raw_request(
        params: RawLoopbackRequestParams<'_>,
    ) -> LoopbackRegistryTryNewReturn {
        let LoopbackRegistryFormDescriptor::InboundRequest {
            pre_parse_ceiling, ..
        } = params.form_descriptor
        else {
            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
        };
        let admitted = pre_parse_ceiling.admit_raw_bytes(params.raw_bytes)?;
        let raw_byte_length = u32::try_from(admitted.len()).map_err(|_| {
            PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                actual_bytes: admitted.len(),
                ceiling_bytes: pre_parse_ceiling.max_bytes(),
            }
        })?;
        let inbound = parse_http_request_line(admitted, raw_byte_length)?;
        Self::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: params.form_descriptor,
            view: LoopbackRegistryView::InboundRequest(inbound),
        })
    }

    /// Validates and encodes a [`LoopbackRegistryView`] into a `V1`-prefixed canonical [`LoopbackRegistryProduct`].
    pub fn try_new(
        params: LoopbackRegistryProductConstructorParams,
    ) -> LoopbackRegistryTryNewReturn {
        let canonical_bytes = encode_loopback_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            canonical_bytes,
        })
    }

    /// Returns the carried closed [`LoopbackRegistryFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> LoopbackRegistryFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check enforcing descriptor match, `V1` framing, domain invariants, and canonical re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: DecodeLoopbackRegistryParams,
    ) -> DecodeLoopbackRegistryReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(PackageHostDeclarationError::FormDescriptorMismatch);
        }
        let mut reader =
            FrameReader::new_v1(&self.canonical_bytes, MAX_LOOPBACK_REGISTRY_ENCODED_BYTES)?;
        let arm_tag = reader.read_u8()?;
        let view = match params.accepted_form {
            LoopbackRegistryFormDescriptor::InboundRequest {
                pre_parse_ceiling, ..
            } => {
                if arm_tag != 1_u8 {
                    return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                }
                let method = LoopbackHttpMethod::try_from_wire_code(reader.read_u8()?)?;
                let route = match reader.read_u8()? {
                    1_u8 => LoopbackRegistryRoute::ReadinessPing,
                    2_u8 => LoopbackRegistryRoute::Packument {
                        package_name: reader.read_package_name()?,
                    },
                    3_u8 => LoopbackRegistryRoute::Tarball {
                        alias_key: reader.read_alias_key()?,
                    },
                    _ => return Err(PackageHostDeclarationError::MalformedCanonicalFrame),
                };
                let raw_byte_length = reader.read_u32()?;
                if raw_byte_length == 0 {
                    return Err(PackageHostDeclarationError::EmptyRawRequest);
                }
                if raw_byte_length > pre_parse_ceiling.max_bytes() {
                    let actual_bytes = usize::try_from(raw_byte_length).unwrap_or(usize::MAX);
                    return Err(
                        PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                            actual_bytes,
                            ceiling_bytes: pre_parse_ceiling.max_bytes(),
                        },
                    );
                }
                LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
                    method,
                    route,
                    raw_byte_length,
                })
            }
            LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace,
                authority_scope,
            } => {
                if arm_tag != 2_u8 {
                    return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                }
                let outbound = match reader.read_u8()? {
                    1_u8 => {
                        let ack_ns =
                            PackageNamespaceIdentifier::try_from_wire_code(reader.read_u8()?)?;
                        let ack_scope =
                            PackageHostAuthorityScope::try_from_wire_code(reader.read_u8()?)?;
                        if ack_ns != namespace || ack_scope != authority_scope {
                            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                        }
                        LoopbackOutboundResponseView::ReadinessAck {
                            namespace: ack_ns,
                            authority_scope: ack_scope,
                        }
                    }
                    2_u8 => {
                        let package_name = reader.read_package_name()?;
                        let pack_ns =
                            PackageNamespaceIdentifier::try_from_wire_code(reader.read_u8()?)?;
                        let metadata_store_policy =
                            MetadataStorePolicy::try_from_wire_code(reader.read_u8()?)?;
                        let dist_tags_trust =
                            DistTagsTrustClass::try_from_wire_code(reader.read_u8()?)?;
                        let upstream_availability =
                            UpstreamRegistryAvailability::try_from_wire_code(reader.read_u8()?)?;
                        let commitment_scheme =
                            CommitmentSchemeId::try_from_wire_code(reader.read_u8()?)
                                .map_err(PackageHostDeclarationError::MerkleCommitment)?;
                        let deployment_id_form =
                            DeploymentIdFormDescriptor::try_from_wire_code(reader.read_u8()?)
                                .map_err(PackageHostDeclarationError::DeploymentIdentity)?;
                        let pack_bytes = reader.read_len_prefixed()?.to_vec();
                        let pack_form = PortablePackumentFormDescriptor::AssembledPackument {
                            namespace: pack_ns,
                            metadata_store_policy,
                            dist_tags_trust,
                            upstream_availability,
                            commitment_scheme,
                            deployment_id_form,
                        };
                        let packument = PortablePackumentProduct {
                            form_descriptor: pack_form,
                            canonical_bytes: pack_bytes,
                        };
                        if pack_ns != namespace || package_name.namespace() != namespace {
                            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                        }
                        let decoded_pack =
                            packument.decode_receipt(DecodePortablePackumentParams {
                                accepted_form: pack_form,
                            })?;
                        let PortablePackumentView::AssembledPackument(assembled) = decoded_pack
                        else {
                            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                        };
                        if assembled.package_name != package_name {
                            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                        }
                        LoopbackOutboundResponseView::PackumentServed {
                            package_name,
                            packument,
                        }
                    }
                    3_u8 => {
                        let alias_key = reader.read_alias_key()?;
                        let asset_root = reader.read_ct_root()?;
                        let deployment_id = reader.read_deployment_id()?;
                        let integrity = reader.read_integrity()?;
                        let tarball_bytes = reader.read_len_prefixed()?.to_vec();
                        if alias_key.namespace() != namespace {
                            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                        }
                        if tarball_bytes.is_empty()
                            || tarball_bytes.len() > MAX_TARBALL_RESPONSE_BYTES
                        {
                            return Err(PackageHostDeclarationError::InvalidTarballPayloadLength {
                                actual_bytes: tarball_bytes.len(),
                                max_bytes: MAX_TARBALL_RESPONSE_BYTES,
                            });
                        }
                        LoopbackOutboundResponseView::TarballServed {
                            alias_key,
                            asset_root,
                            deployment_id,
                            integrity,
                            tarball_bytes,
                        }
                    }
                    _ => return Err(PackageHostDeclarationError::MalformedCanonicalFrame),
                };
                LoopbackRegistryView::OutboundResponse(outbound)
            }
        };
        reader.finish_exact()?;
        let reencoded = encode_loopback_view(params.accepted_form, &view)?;
        if reencoded != self.canonical_bytes {
            return Err(PackageHostDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a secret-safe `InputFingerprint` binding product kind `1_u8`, form descriptor parameters, caller context, and canonical encoding.
    pub fn fingerprint(&self, params: ProductFingerprintParams<'_>) -> ProductFingerprintReturn {
        match self.form_descriptor {
            LoopbackRegistryFormDescriptor::InboundRequest {
                namespace,
                authority_scope,
                pre_parse_ceiling,
            } => {
                let c = pre_parse_ceiling.max_bytes().to_le_bytes();
                let desc_params = [
                    namespace.wire_code(),
                    authority_scope.wire_code(),
                    c[0],
                    c[1],
                    c[2],
                    c[3],
                ];
                compute_product_fingerprint(
                    LOOPBACK_PRODUCT_KIND_TAG,
                    self.form_descriptor.wire_code(),
                    &desc_params,
                    &self.canonical_bytes,
                    params,
                )
            }
            LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace,
                authority_scope,
            } => {
                let desc_params = [namespace.wire_code(), authority_scope.wire_code()];
                compute_product_fingerprint(
                    LOOPBACK_PRODUCT_KIND_TAG,
                    self.form_descriptor.wire_code(),
                    &desc_params,
                    &self.canonical_bytes,
                    params,
                )
            }
        }
    }
}
