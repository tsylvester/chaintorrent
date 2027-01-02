//! `L0` `chain-foundation` canonical framing primitives (`#![forbid(unsafe_code)]`,
//! `wasm32-unknown-unknown --no-default-features` clean, zero `alloy-*` dependencies, `0 KB`
//! lookup tables, zero floating-point operations) providing `BS33` canonical headers
//! (`4`-byte magic + `1`-byte `@v1` + `u16be` `FIELD_COUNT`), `<= 2 MiB` pre-parse byte ceilings,
//! `OptionSlot<T>` (`0x00`/`0x01`), `ClosedEnumTagU8`, strict ascending duplicate-free byte sets,
//! zero trailing-byte completeness checks, deterministic `FieldFrame` validation and codecs,
//! `512`-bit `Canonical512WordCodec`, and `512`-bit big-endian versus little-endian boundary checks
//! with lowest-index refusal reporting. Excluded from `plan-engine` and `host-settings`.

#![forbid(unsafe_code)]

pub mod field_frame;
