//! Form encoders, receipt-decoder conformance checks, accessors, and `KMAC256` keyed-digest helpers for [`HostTargetProduct`] and [`StoreRootDirectoryProduct`].

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
    PrincipalPermissionScope, StoreRootFormDescriptor, StoreRootFormDescriptorParams,
    StoreRootKind, StoreRootPathByteLimit, StoreRootPathByteLimitConstructorParams,
    StoreRootPersistenceClass, StoreRootRelocationMode, StoreRootSlotSpec,
    ValidatedStoreRootSlotSpecParams,
};

use super::interface_port::PlatformPathsPortProductError;
use super::interface_products::{
    HOST_TARGET_V1_ENCODED_BYTES, HostTargetDecodeReceiptReturn, HostTargetProduct,
    HostTargetProductConstructorParams, HostTargetProductTryNewReturn, HostTargetReceiptParams,
    HostTargetView, MAX_PORT_DIGEST_CONTEXT_BYTES, MAX_STORE_ROOT_V1_ENCODED_BYTES,
    PLATFORM_PATHS_PORT_DIGEST_CUSTOMIZATION, PORT_DIGEST_HEADER_BYTES,
    PORT_DIGEST_LENGTH_PREFIX_BYTES, PlatformPathsKeyedDigestParams,
    PlatformPathsKeyedDigestReturn, PlatformPathsProductEncodingVersion,
    STORE_ROOT_V1_HEADER_BYTES, StoreRootDecodeReceiptReturn, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryProductTryNewReturn,
    StoreRootDirectoryView, StoreRootReceiptParams,
};
use super::path_validation::validate_store_root_path;

pub(super) const PRODUCT_TAG_HOST_TARGET: u8 = 1_u8;
pub(super) const PRODUCT_TAG_STORE_ROOT_DIRECTORY: u8 = 2_u8;
pub(super) const PRODUCT_TAG_DISCOVERED_PLATFORM_PATHS: u8 = 3_u8;

/// Computes an injective `KMAC256` keyed digest across `payload_slices` under [`PLATFORM_PATHS_PORT_DIGEST_CUSTOMIZATION`].
pub(super) fn compute_framed_port_keyed_digest(
    product_kind_tag: u8,
    descriptor_wire_code: u8,
    payload_slices: &[&[u8]],
    params: PlatformPathsKeyedDigestParams<'_>,
) -> PlatformPathsKeyedDigestReturn {
    if params.context.len() > MAX_PORT_DIGEST_CONTEXT_BYTES {
        return Err(PlatformPathsPortProductError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PORT_DIGEST_CONTEXT_BYTES,
        });
    }
    let mut combined_payload_bytes: usize = 0;
    for slice in payload_slices {
        combined_payload_bytes = combined_payload_bytes.checked_add(slice.len()).ok_or(
            PlatformPathsPortProductError::DigestTranscriptLengthOverflow {
                context_bytes: params.context.len(),
                payload_bytes: combined_payload_bytes,
            },
        )?;
    }
    let overflow = || PlatformPathsPortProductError::DigestTranscriptLengthOverflow {
        context_bytes: params.context.len(),
        payload_bytes: combined_payload_bytes,
    };
    let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| overflow())?;
    let mut capacity = PORT_DIGEST_HEADER_BYTES
        .checked_add(PORT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(params.context.len()))
        .ok_or_else(overflow)?;
    for slice in payload_slices {
        let _slice_len_u32 = u32::try_from(slice.len()).map_err(|_| overflow())?;
        capacity = capacity
            .checked_add(PORT_DIGEST_LENGTH_PREFIX_BYTES)
            .and_then(|n| n.checked_add(slice.len()))
            .ok_or_else(overflow)?;
    }

    let mut transcript = Vec::with_capacity(capacity);
    transcript.push(product_kind_tag);
    transcript.push(descriptor_wire_code);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    for slice in payload_slices {
        let slice_len_u32 = u32::try_from(slice.len()).map_err(|_| overflow())?;
        transcript.extend_from_slice(&slice_len_u32.to_le_bytes());
        transcript.extend_from_slice(slice);
    }
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: PLATFORM_PATHS_PORT_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(PlatformPathsPortProductError::SecretWrapper)
}

impl HostTargetView {
    /// Projects the inner [`HostTargetSpec`] pairing architecture and permission scope.
    #[must_use]
    pub const fn spec(self) -> HostTargetSpec {
        HostTargetSpec {
            architecture: self.architecture,
            permission_scope: self.permission_scope,
        }
    }

    /// Projects the closed [`HostTargetFormDescriptor`] matching `self.path_syntax` and `self.spec()`.
    #[must_use]
    pub const fn form_descriptor(self) -> HostTargetFormDescriptor {
        let spec = self.spec();
        match self.path_syntax {
            PathSyntaxKind::PosixAbsolute => HostTargetFormDescriptor::PosixAbsolute(spec),
            PathSyntaxKind::WindowsAbsolute => HostTargetFormDescriptor::WindowsAbsolute(spec),
        }
    }
}

impl HostTargetProduct {
    /// Validates `params.view` against `params.form_descriptor` and encodes the canonical `4`-byte `V1` host-target frame.
    pub fn try_new(params: HostTargetProductConstructorParams) -> HostTargetProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if actual_form != params.form_descriptor {
            return Err(PlatformPathsPortProductError::HostTargetFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let encoding = vec![
            PlatformPathsProductEncodingVersion::V1.wire_code(),
            params.view.path_syntax.wire_code(),
            params.view.architecture.wire_code(),
            params.view.permission_scope.wire_code(),
        ];
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the declared [`HostTargetFormDescriptor`] carried by this boundary product wrapper.
    #[must_use]
    pub const fn form_descriptor(&self) -> HostTargetFormDescriptor {
        self.form_descriptor
    }

    /// Performs receipt-decoder conformance validation against `params.accepted_form` and decodes [`HostTargetView`].
    pub fn decode_receipt(&self, params: HostTargetReceiptParams) -> HostTargetDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(PlatformPathsPortProductError::HostTargetFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let Some(&version_wire) = self.encoding.first() else {
            return Err(PlatformPathsPortProductError::EmptyProductEncoding);
        };
        let version = PlatformPathsProductEncodingVersion::try_from_wire_code(version_wire)
            .map_err(
                |_| PlatformPathsPortProductError::UnsupportedProductEncodingVersion {
                    wire_code: version_wire,
                },
            )?;
        match version {
            PlatformPathsProductEncodingVersion::V1 => {
                let Ok(frame): Result<&[u8; HOST_TARGET_V1_ENCODED_BYTES], _> =
                    self.encoding.as_slice().try_into()
                else {
                    return Err(
                        PlatformPathsPortProductError::InvalidHostTargetEncodingLength {
                            actual_bytes: self.encoding.len(),
                            expected_bytes: HOST_TARGET_V1_ENCODED_BYTES,
                        },
                    );
                };
                let [_, syntax_wire, arch_wire, scope_wire] = *frame;
                let path_syntax = PathSyntaxKind::try_from_wire_code(syntax_wire)
                    .map_err(PlatformPathsPortProductError::Declaration)?;
                let architecture = HostArchitectureIdentifier::try_from_wire_code(arch_wire)
                    .map_err(PlatformPathsPortProductError::Declaration)?;
                let permission_scope = PrincipalPermissionScope::try_from_wire_code(scope_wire)
                    .map_err(PlatformPathsPortProductError::Declaration)?;
                let view = HostTargetView {
                    path_syntax,
                    architecture,
                    permission_scope,
                };
                let decoded_form = view.form_descriptor();
                if decoded_form != params.accepted_form {
                    return Err(
                        PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch {
                            expected_form: params.accepted_form,
                            decoded_form,
                        },
                    );
                }
                Ok(view)
            }
        }
    }

    /// Computes the domain-separated `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] of this [`HostTargetProduct`] (product tag `1_u8`).
    pub fn keyed_digest(
        &self,
        params: PlatformPathsKeyedDigestParams<'_>,
    ) -> PlatformPathsKeyedDigestReturn {
        compute_framed_port_keyed_digest(
            PRODUCT_TAG_HOST_TARGET,
            self.form_descriptor.path_syntax().wire_code(),
            &[self.encoding.as_slice()],
            params,
        )
    }
}

impl StoreRootDirectoryView {
    /// Projects the validated [`StoreRootSlotSpec`] for this store-root view.
    #[must_use]
    pub const fn slot_spec(&self) -> StoreRootSlotSpec {
        StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
            path_syntax: self.path_syntax,
            permission_scope: self.permission_scope,
            path_byte_limit: self.path_byte_limit,
        })
    }

    /// Projects the closed [`StoreRootFormDescriptor`] for this store-root view.
    #[must_use]
    pub const fn form_descriptor(&self) -> StoreRootFormDescriptor {
        StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
            store_root_kind: self.store_root_kind,
            spec: self.slot_spec(),
        })
    }

    /// Returns the deterministic [`StoreRootPersistenceClass`] for `self.store_root_kind`.
    #[must_use]
    pub const fn persistence_class(&self) -> StoreRootPersistenceClass {
        self.store_root_kind.persistence_class()
    }

    /// Returns the deterministic [`StoreRootRelocationMode`] for `self.store_root_kind`.
    #[must_use]
    pub const fn relocation_mode(&self) -> StoreRootRelocationMode {
        self.store_root_kind.relocation_mode()
    }
}

impl StoreRootDirectoryProduct {
    /// Validates `params.view` against `params.form_descriptor`, byte bounds, and canonical path syntax, then encodes the private `V1` frame.
    pub fn try_new(
        params: StoreRootDirectoryProductConstructorParams,
    ) -> StoreRootDirectoryProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if actual_form != params.form_descriptor {
            return Err(PlatformPathsPortProductError::StoreRootFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        validate_store_root_path(
            params.view.store_root_kind,
            params.view.path_syntax,
            params.view.path_byte_limit,
            &params.view.directory_path,
        )?;
        let path_bytes = params.view.directory_path.as_bytes();
        let path_len_u16 = u16::try_from(path_bytes.len()).map_err(|_| {
            PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
                store_root_kind: params.view.store_root_kind,
                actual_bytes: path_bytes.len(),
                max_path_bytes: params.view.path_byte_limit.as_u16(),
            }
        })?;
        let total_capacity = STORE_ROOT_V1_HEADER_BYTES
            .checked_add(path_bytes.len())
            .ok_or(
                PlatformPathsPortProductError::ProductEncodingExceedsMaximum {
                    actual_bytes: path_bytes.len(),
                    max_bytes: MAX_STORE_ROOT_V1_ENCODED_BYTES,
                },
            )?;
        let mut encoding = Vec::with_capacity(total_capacity);
        encoding.push(PlatformPathsProductEncodingVersion::V1.wire_code());
        encoding.push(params.view.store_root_kind.wire_code());
        encoding.push(params.view.holder_principal_form.wire_code());
        encoding.push(params.view.path_syntax.wire_code());
        encoding.push(params.view.permission_scope.wire_code());
        encoding.extend_from_slice(&params.view.path_byte_limit.as_u16().to_be_bytes());
        encoding.extend_from_slice(&path_len_u16.to_be_bytes());
        encoding.extend_from_slice(path_bytes);
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the declared [`StoreRootFormDescriptor`] carried by this boundary product wrapper.
    #[must_use]
    pub const fn form_descriptor(&self) -> StoreRootFormDescriptor {
        self.form_descriptor
    }

    /// Returns the closed [`StoreRootKind`] projected from `self.form_descriptor`.
    #[must_use]
    pub const fn store_root_kind(&self) -> StoreRootKind {
        self.form_descriptor.store_root_kind()
    }

    /// Borrows the private canonical encoding slice for six-root bundle digest framing inside [`super`].
    pub(super) fn encoding_slice(&self) -> &[u8] {
        self.encoding.as_slice()
    }

    /// Performs receipt-decoder conformance validation against `params.accepted_form` and `params.expected_holder_principal_form`.
    pub fn decode_receipt(&self, params: StoreRootReceiptParams) -> StoreRootDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(PlatformPathsPortProductError::StoreRootFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let Some(&version_wire) = self.encoding.first() else {
            return Err(PlatformPathsPortProductError::EmptyProductEncoding);
        };
        if self.encoding.len() > MAX_STORE_ROOT_V1_ENCODED_BYTES {
            return Err(
                PlatformPathsPortProductError::ProductEncodingExceedsMaximum {
                    actual_bytes: self.encoding.len(),
                    max_bytes: MAX_STORE_ROOT_V1_ENCODED_BYTES,
                },
            );
        }
        let version = PlatformPathsProductEncodingVersion::try_from_wire_code(version_wire)
            .map_err(
                |_| PlatformPathsPortProductError::UnsupportedProductEncodingVersion {
                    wire_code: version_wire,
                },
            )?;
        match version {
            PlatformPathsProductEncodingVersion::V1 => {
                let Some((header_slice, payload)) =
                    self.encoding.split_at_checked(STORE_ROOT_V1_HEADER_BYTES)
                else {
                    return Err(PlatformPathsPortProductError::TruncatedStoreRootHeader {
                        actual_bytes: self.encoding.len(),
                        min_header_bytes: STORE_ROOT_V1_HEADER_BYTES,
                    });
                };
                let Ok(header): Result<&[u8; STORE_ROOT_V1_HEADER_BYTES], _> =
                    header_slice.try_into()
                else {
                    return Err(PlatformPathsPortProductError::TruncatedStoreRootHeader {
                        actual_bytes: self.encoding.len(),
                        min_header_bytes: STORE_ROOT_V1_HEADER_BYTES,
                    });
                };
                let [
                    _,
                    root_wire,
                    principal_wire,
                    syntax_wire,
                    scope_wire,
                    max_hi,
                    max_lo,
                    len_hi,
                    len_lo,
                ] = *header;
                let store_root_kind = StoreRootKind::try_from_wire_code(root_wire)
                    .map_err(PlatformPathsPortProductError::Declaration)?;
                let holder_principal_form =
                    PrincipalIdFormDescriptor::try_from_wire_code(principal_wire)
                        .map_err(PlatformPathsPortProductError::DeploymentIdentity)?;
                let path_syntax = PathSyntaxKind::try_from_wire_code(syntax_wire)
                    .map_err(PlatformPathsPortProductError::Declaration)?;
                let permission_scope = PrincipalPermissionScope::try_from_wire_code(scope_wire)
                    .map_err(PlatformPathsPortProductError::Declaration)?;
                let max_path_bytes = u16::from_be_bytes([max_hi, max_lo]);
                let path_byte_limit =
                    StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                        max_path_bytes,
                    })
                    .map_err(PlatformPathsPortProductError::Declaration)?;
                let declared_path_bytes = u16::from_be_bytes([len_hi, len_lo]);
                if payload.len() != usize::from(declared_path_bytes) {
                    return Err(
                        PlatformPathsPortProductError::StoreRootPayloadLengthMismatch {
                            declared_path_bytes,
                            actual_payload_bytes: payload.len(),
                        },
                    );
                }
                let directory_path_str = std::str::from_utf8(payload).map_err(|_| {
                    PlatformPathsPortProductError::InvalidStoreRootUtf8 { store_root_kind }
                })?;
                if holder_principal_form != params.expected_holder_principal_form {
                    return Err(
                        PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch {
                            store_root_kind,
                            expected_principal_form: params.expected_holder_principal_form,
                            decoded_principal_form: holder_principal_form,
                        },
                    );
                }
                let decoded_form =
                    StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
                        store_root_kind,
                        spec: StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
                            path_syntax,
                            permission_scope,
                            path_byte_limit,
                        }),
                    });
                if decoded_form != params.accepted_form {
                    return Err(
                        PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch {
                            expected_form: params.accepted_form,
                            decoded_form,
                        },
                    );
                }
                validate_store_root_path(
                    store_root_kind,
                    path_syntax,
                    path_byte_limit,
                    directory_path_str,
                )?;
                Ok(StoreRootDirectoryView {
                    store_root_kind,
                    holder_principal_form,
                    path_syntax,
                    permission_scope,
                    path_byte_limit,
                    directory_path: directory_path_str.to_owned(),
                })
            }
        }
    }

    /// Computes the domain-separated `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] of this [`StoreRootDirectoryProduct`] (product tag `2_u8`).
    pub fn keyed_digest(
        &self,
        params: PlatformPathsKeyedDigestParams<'_>,
    ) -> PlatformPathsKeyedDigestReturn {
        compute_framed_port_keyed_digest(
            PRODUCT_TAG_STORE_ROOT_DIRECTORY,
            self.form_descriptor.store_root_kind().wire_code(),
            &[self.encoding.as_slice()],
            params,
        )
    }
}
