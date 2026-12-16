//! Closed finite table-schema, transaction-request, and transaction-response form-descriptor `ALL` arrays,
//! canonical spellings, and wire codes.

use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::StorageSchemaVersion;
use super::interface_forms::{
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionResultForm,
};

macro_rules! with_all_17_table_schemas {
    ($mac:ident) => {
        $mac! {
            (
                StorageTableSchemaForm::CiphertextIndex {
                    schema_version: StorageSchemaVersion::V1,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                },
                1_u8, 18_u8, 35_u8, 18_u8, 19_u8,
                "ciphertext_index_v1_ct_merkle_512_4k_v1_bittorrent_v1"
            ),
            (
                StorageTableSchemaForm::CiphertextIndex {
                    schema_version: StorageSchemaVersion::V1,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    locator_kind: SwarmLocatorKind::MerkleStreamNative,
                },
                2_u8, 19_u8, 36_u8, 20_u8, 21_u8,
                "ciphertext_index_v1_ct_merkle_512_4k_v1_merkle_stream_native"
            ),
            (
                StorageTableSchemaForm::CiphertextIndex {
                    schema_version: StorageSchemaVersion::V1,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                },
                3_u8, 20_u8, 37_u8, 22_u8, 23_u8,
                "ciphertext_index_v1_blake3_bao_1k_bittorrent_v1"
            ),
            (
                StorageTableSchemaForm::CiphertextIndex {
                    schema_version: StorageSchemaVersion::V1,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    locator_kind: SwarmLocatorKind::MerkleStreamNative,
                },
                4_u8, 21_u8, 38_u8, 24_u8, 25_u8,
                "ciphertext_index_v1_blake3_bao_1k_merkle_stream_native"
            ),
            (
                StorageTableSchemaForm::CasIndex {
                    schema_version: StorageSchemaVersion::V1,
                },
                5_u8, 22_u8, 39_u8, 26_u8, 27_u8,
                "cas_index_v1"
            ),
            (
                StorageTableSchemaForm::Entitlements {
                    schema_version: StorageSchemaVersion::V1,
                    entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
                },
                6_u8, 23_u8, 40_u8, 28_u8, 29_u8,
                "entitlements_v1_evm_uint256"
            ),
            (
                StorageTableSchemaForm::Entitlements {
                    schema_version: StorageSchemaVersion::V1,
                    entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                },
                7_u8, 24_u8, 41_u8, 30_u8, 31_u8,
                "entitlements_v1_protocol_bytes64"
            ),
            (
                StorageTableSchemaForm::Settings {
                    schema_version: StorageSchemaVersion::V1,
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
                8_u8, 25_u8, 42_u8, 32_u8, 33_u8,
                "settings_v1_evm_bytes20"
            ),
            (
                StorageTableSchemaForm::Settings {
                    schema_version: StorageSchemaVersion::V1,
                    principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                },
                9_u8, 26_u8, 43_u8, 34_u8, 35_u8,
                "settings_v1_protocol_bytes64"
            ),
            (
                StorageTableSchemaForm::ConsentTrace {
                    schema_version: StorageSchemaVersion::V1,
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
                10_u8, 27_u8, 44_u8, 36_u8, 37_u8,
                "consent_trace_v1_evm_bytes20"
            ),
            (
                StorageTableSchemaForm::ConsentTrace {
                    schema_version: StorageSchemaVersion::V1,
                    principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                },
                11_u8, 28_u8, 45_u8, 38_u8, 39_u8,
                "consent_trace_v1_protocol_bytes64"
            ),
            (
                StorageTableSchemaForm::Jobs {
                    schema_version: StorageSchemaVersion::V1,
                },
                12_u8, 29_u8, 46_u8, 40_u8, 41_u8,
                "jobs_v1"
            ),
            (
                StorageTableSchemaForm::Resolutions {
                    schema_version: StorageSchemaVersion::V1,
                },
                13_u8, 30_u8, 47_u8, 42_u8, 43_u8,
                "resolutions_v1"
            ),
            (
                StorageTableSchemaForm::Requests {
                    schema_version: StorageSchemaVersion::V1,
                },
                14_u8, 31_u8, 48_u8, 44_u8, 45_u8,
                "requests_v1"
            ),
            (
                StorageTableSchemaForm::Independence {
                    schema_version: StorageSchemaVersion::V1,
                },
                15_u8, 32_u8, 49_u8, 46_u8, 47_u8,
                "independence_v1"
            ),
            (
                StorageTableSchemaForm::StateViews {
                    schema_version: StorageSchemaVersion::V1,
                },
                16_u8, 33_u8, 50_u8, 48_u8, 49_u8,
                "state_views_v1"
            ),
            (
                StorageTableSchemaForm::Health {
                    schema_version: StorageSchemaVersion::V1,
                },
                17_u8, 34_u8, 51_u8, 50_u8, 51_u8,
                "health_v1"
            )
        }
    };
}

macro_rules! generate_table_and_tx_forms {
    ($(($schema:pat_param, $c1:expr, $c2:expr, $c3:expr, $r_unfenced:expr, $r_fenced:expr, $suffix:tt)),+ $(,)?) => {
        impl StorageTableSchemaForm {
            /// Complete ordered array of all `17` closed [`StorageTableSchemaForm`] variants (`1_u8..=17_u8`).
            pub const ALL: [Self; 17] = [
                $(with_all_17_table_schemas_expr!($suffix),)+
            ];

            /// Total canonical lowercase snake-case spelling for this table-schema form descriptor.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $($schema => $suffix,)+
                }
            }

            /// Distinct nonzero `u8` wire code (`1_u8..=17_u8`) for this table-schema form descriptor.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $($schema => $c1,)+
                }
            }
        }

        impl StorageTransactionForm {
            /// Complete ordered array of all `51` closed [`StorageTransactionForm`] variants (`1_u8..=51_u8`).
            pub const ALL: [Self; 51] = [
                $(Self::ReadSnapshot { table_schema: with_all_17_table_schemas_expr!($suffix) },)+
                $(Self::AtomicWrite { table_schema: with_all_17_table_schemas_expr!($suffix) },)+
                $(Self::LeaseFencedAtomicWrite { table_schema: with_all_17_table_schemas_expr!($suffix) },)+
            ];

            /// Total canonical lowercase snake-case spelling for this transaction-request form descriptor.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::ReadSnapshot { table_schema: $schema } => concat!("read_snapshot_", $suffix),)+
                    $(Self::AtomicWrite { table_schema: $schema } => concat!("atomic_write_", $suffix),)+
                    $(Self::LeaseFencedAtomicWrite { table_schema: $schema } => concat!("lease_fenced_atomic_write_", $suffix),)+
                }
            }

            /// Distinct nonzero `u8` wire code (`1_u8..=51_u8`) for this transaction-request form descriptor.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $(Self::ReadSnapshot { table_schema: $schema } => $c1,)+
                    $(Self::AtomicWrite { table_schema: $schema } => $c2,)+
                    $(Self::LeaseFencedAtomicWrite { table_schema: $schema } => $c3,)+
                }
            }
        }

        impl StorageTransactionResultForm {
            /// Complete ordered array of all `51` closed [`StorageTransactionResultForm`] variants (`1_u8..=51_u8`).
            pub const ALL: [Self; 51] = [
                $(Self::SnapshotRecords { table_schema: with_all_17_table_schemas_expr!($suffix) },)+
                $(
                    Self::CommittedWriteReceipt { table_schema: with_all_17_table_schemas_expr!($suffix), fenced: false },
                    Self::CommittedWriteReceipt { table_schema: with_all_17_table_schemas_expr!($suffix), fenced: true },
                )+
            ];

            /// Total canonical lowercase snake-case spelling for this transaction-response form descriptor.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::SnapshotRecords { table_schema: $schema } => concat!("snapshot_records_", $suffix),)+
                    $(
                        Self::CommittedWriteReceipt { table_schema: $schema, fenced: false } => concat!("committed_write_receipt_unfenced_", $suffix),
                        Self::CommittedWriteReceipt { table_schema: $schema, fenced: true } => concat!("committed_write_receipt_fenced_", $suffix),
                    )+
                }
            }

            /// Distinct nonzero `u8` wire code (`1_u8..=51_u8`) for this transaction-response form descriptor.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $(Self::SnapshotRecords { table_schema: $schema } => $c1,)+
                    $(
                        Self::CommittedWriteReceipt { table_schema: $schema, fenced: false } => $r_unfenced,
                        Self::CommittedWriteReceipt { table_schema: $schema, fenced: true } => $r_fenced,
                    )+
                }
            }
        }
    };
}

macro_rules! with_all_17_table_schemas_expr {
    ("ciphertext_index_v1_ct_merkle_512_4k_v1_bittorrent_v1") => {
        StorageTableSchemaForm::CiphertextIndex {
            schema_version: StorageSchemaVersion::V1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
        }
    };
    ("ciphertext_index_v1_ct_merkle_512_4k_v1_merkle_stream_native") => {
        StorageTableSchemaForm::CiphertextIndex {
            schema_version: StorageSchemaVersion::V1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
        }
    };
    ("ciphertext_index_v1_blake3_bao_1k_bittorrent_v1") => {
        StorageTableSchemaForm::CiphertextIndex {
            schema_version: StorageSchemaVersion::V1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
        }
    };
    ("ciphertext_index_v1_blake3_bao_1k_merkle_stream_native") => {
        StorageTableSchemaForm::CiphertextIndex {
            schema_version: StorageSchemaVersion::V1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
        }
    };
    ("cas_index_v1") => {
        StorageTableSchemaForm::CasIndex {
            schema_version: StorageSchemaVersion::V1,
        }
    };
    ("entitlements_v1_evm_uint256") => {
        StorageTableSchemaForm::Entitlements {
            schema_version: StorageSchemaVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
        }
    };
    ("entitlements_v1_protocol_bytes64") => {
        StorageTableSchemaForm::Entitlements {
            schema_version: StorageSchemaVersion::V1,
            entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        }
    };
    ("settings_v1_evm_bytes20") => {
        StorageTableSchemaForm::Settings {
            schema_version: StorageSchemaVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }
    };
    ("settings_v1_protocol_bytes64") => {
        StorageTableSchemaForm::Settings {
            schema_version: StorageSchemaVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    };
    ("consent_trace_v1_evm_bytes20") => {
        StorageTableSchemaForm::ConsentTrace {
            schema_version: StorageSchemaVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }
    };
    ("consent_trace_v1_protocol_bytes64") => {
        StorageTableSchemaForm::ConsentTrace {
            schema_version: StorageSchemaVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    };
    ("jobs_v1") => {
        StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        }
    };
    ("resolutions_v1") => {
        StorageTableSchemaForm::Resolutions {
            schema_version: StorageSchemaVersion::V1,
        }
    };
    ("requests_v1") => {
        StorageTableSchemaForm::Requests {
            schema_version: StorageSchemaVersion::V1,
        }
    };
    ("independence_v1") => {
        StorageTableSchemaForm::Independence {
            schema_version: StorageSchemaVersion::V1,
        }
    };
    ("state_views_v1") => {
        StorageTableSchemaForm::StateViews {
            schema_version: StorageSchemaVersion::V1,
        }
    };
    ("health_v1") => {
        StorageTableSchemaForm::Health {
            schema_version: StorageSchemaVersion::V1,
        }
    };
}

with_all_17_table_schemas!(generate_table_and_tx_forms);
