# Dependency Subgroup: Swarm Transport, Discovery, Embedded Storage & Seed Host Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** The four swarm and local-persistence adapter families kept atomic in one subgroup (`Rule A`): `adapters/transport`, `adapters/discovery` (including the later `discovery/seeder_map` concrete increment over `chain/factory`), `adapters/storage`, and `adapters/seed-host`. All initial modules (31 **source-units**) are mapped at **source-unit** resolution, running in parallel with the validation harness and contract suites because moving and streaming-Merkle-verifying encrypted bytes requires zero chain contracts; `discovery/seeder_map` is mapped at **module-cluster** resolution beneath `discovery/factory`.

---

## Inbound Peer Connections

### Import: workspace/cargo
- **Upstream source:** [foundation-and-core-primitives.md — Export: workspace/cargo](./foundation-and-core-primitives.md#export-workspacecargo)
- **Consumed by:** `discovery/admit_peers`

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `transport/rqbit/settings`, `transport/rqbit`, `seed-host/owned/settings`, `seed-host/owned`, `seed-host/rqbit`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `transport/rqbit/settings`, `transport/rqbit`, `storage/redb`, `seed-host/owned/settings`, `seed-host/owned`

### Import: chain/factory
- **Upstream source:** [chain-client-family.md — Export: chain/factory](./chain-client-family.md#export-chainfactory)
- **Consumed by:** `discovery/seeder_map` (further concrete increment beneath `discovery/factory`)

---

## Components

| Source unit / Cluster | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `transport/rqbit/settings` | See [transport/rqbit/settings ownership](#transportrqbitsettings-ownership) below | [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | Transport concrete settings admitted within declared bounds |
| `transport/rqbit` | See [transport/rqbit ownership](#transportrqbit-ownership) below | `transport/rqbit/settings`, [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | SW-01, SW-06, EC-02 streaming Merkle piece verification (`CT-MERKLE-512-4K-V1` / declared `commitment_scheme_id`) |
| `transport/lookup_transport_declaration` | Transport declaration lookup returning a member's declaration without construction | `transport/rqbit` | Declaration read with no concrete constructed |
| `transport/admit_transport_selection` | Transport selection admission narrowing the settings document via `rqbit/settings` guard and returning the settings-carrying selection | `transport/rqbit/settings`, `transport/lookup_transport_declaration` | Admitted settings-carrying transport selection; refusals carried intact |
| `transport/factory` | Transport factory constructing the admitted concrete, public crate surface (including engine capability; `MerkleStreamNative` reserved for V2), and family integration test | `transport/rqbit`, `transport/admit_transport_selection` | Surface consumed by seed-host, resolution, and library-backed discovery |
| `discovery/admit_peers` | Family-owned peer address admission (fallible peer constructor, invalid dropped, deduplicated in first-arrival order tagged with discovery-source id); authors `IPeerDiscoveryAdapter`, key/peer types, member/source identifiers, declaration type, and mock; creates `adapters/discovery` | [workspace/cargo](#import-workspacecargo), `transport/factory` | SW-02 contract; unavailable and malicious peer addresses handled safely |
| `discovery/local/settings` | Local discovery settings admission (backoff ceiling), optional-field document guard, and concrete declaration constant | `discovery/admit_peers` | Local source settings admitted within declared bounds |
| `discovery/local` | Local-network peer discovery source admitting heard addresses through `discovery/admit_peers` | `discovery/local/settings`, `discovery/admit_peers` | SW-02 local discovery |
| `discovery/locator_of` | Family-owned conversion from discovery key to the info-hash object locator queried on `transport`'s engine capability | `discovery/admit_peers`, `transport/factory` | SW-02 locator translation |
| `discovery/dht/settings` | DHT source settings admission (backoff ceiling), guard, and declaration constant (requiring transport locator form and engine capability) | `discovery/admit_peers`, `transport/factory` | DHT settings admitted within declared bounds |
| `discovery/dht` | DHT discovery source over `transport/factory`'s generic engine capability | `discovery/dht/settings`, `discovery/admit_peers`, `discovery/locator_of`, `transport/factory` | SW-02 DHT discovery |
| `discovery/pex/settings` | Peer-exchange settings admission (backoff ceiling), guard, and declaration constant (requiring locator form and engine capability) | `discovery/admit_peers`, `transport/factory` | PEX settings admitted within declared bounds |
| `discovery/pex` | Peer-exchange source over `transport/factory`'s generic engine capability | `discovery/pex/settings`, `discovery/admit_peers`, `discovery/locator_of`, `transport/factory` | SW-02 PEX discovery |
| `discovery/tracker/settings` | Tracker settings admission (tracker URLs and backoff ceiling), guard, and declaration constant (requiring locator form and engine capability) | `discovery/admit_peers`, `transport/factory` | Tracker settings admitted within declared bounds |
| `discovery/tracker` | Tracker discovery source over `transport/factory`'s generic engine capability | `discovery/tracker/settings`, `discovery/admit_peers`, `discovery/locator_of`, `transport/factory` | SW-02 tracker discovery |
| `discovery/aggregate` | Family-owned concurrent union and deduplication across discovery sources, none authoritative | `discovery/admit_peers` | SW-02 aggregation under overlapping, conflicting, unavailable, and malicious results |
| `discovery/lookup_discovery_declaration` | Discovery declaration lookup across `local`, `dht`, `pex`, and `tracker` without construction | `discovery/local`, `discovery/dht`, `discovery/pex`, `discovery/tracker` | Declaration read with no concrete constructed |
| `discovery/admit_discovery_selection` | Discovery selection admission narrowing the selected source's settings table and returning its settings-carrying selection | `discovery/{local,dht,pex,tracker}/settings`, `discovery/lookup_discovery_declaration` | Each declared source's selection returned with admitted settings |
| `discovery/admit_discovery_composition` | Discovery composition admission comparing required locator-form and engine-capability identifiers against `transport/lookup_transport_declaration` before construction or peer feed effects | `discovery/lookup_discovery_declaration`, `discovery/admit_discovery_selection`, `discovery/aggregate`, `transport/lookup_transport_declaration` | Incompatible transport refused as `Incompatible` before peer feed effects |
| `discovery/factory` | Discovery factory calling composition admission before constructing `local`, `dht`, `pex`, and `tracker` behind `aggregate`; public surface and family integration test | `discovery/{local,dht,pex,tracker}`, `discovery/aggregate`, `discovery/admit_discovery_composition` | SW-02 discovery surface |
| `discovery/seeder_map` (module cluster) | On-chain seeder-map discovery concrete over `chain/factory` (preceded by settings admission if settable), plus increments to discovery lookup, selection admission, composition admission, and `discovery/factory` | `discovery/factory`, [chain/factory](#import-chainfactory) | SW-02 on-chain seeder-map discovery source |
| `storage/redb` | `redb` 4.3.0 key-value store concrete (tables, transactions, checkpoints); authors store interface, fallible types, member identifier, declaration, and mock; creates `adapters/storage`; pins `redb` | [encoding/factory](#import-encodingfactory) | XA-03, SW-05 transactional store and interruption checkpoints |
| `storage/lookup_storage_declaration` | Storage declaration lookup returning a member's declaration without construction | `storage/redb` | Declaration read with no concrete constructed |
| `storage/admit_storage_selection` | Storage selection admission refusing supplied settings (no settable values) and returning the member selection | `storage/redb`, `storage/lookup_storage_declaration` | Each declared member's selection returned; supplied settings refused |
| `storage/factory` | Storage factory constructing the admitted member, public crate surface, and family integration test | `storage/redb`, `storage/admit_storage_selection` | Surface consumed by ciphertext index, CAS index, job engine, config registry, and local metrics |
| `seed-host/owned/settings` | See [seed-host/owned/settings ownership](#seed-hostownedsettings-ownership) below | [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory), `transport/factory`, `storage/factory` | Owned seed-host settings admitted within declared bounds |
| `seed-host/owned` | Owned `bytes64`-root-keyed ciphertext store concrete: session-independent seeding, holding-reason (`obligated`/`voluntary`), `3.125%` `CT-MERKLE-512-4K-V1` / declared `commitment_scheme_id` outboards, quota/eviction, `storage`-backed index, archive enumeration; authors `ISeedHostAdapter` and mock | `seed-host/owned/settings`, [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory), `transport/factory`, `storage/factory` | SW-03, SW-05, SW-07, ST-06; PR-05 plaintext/ciphertext store separation |
| `seed-host/rqbit/settings` | Delegated `rqbit` HTTP API concrete settings admission (endpoint and backoff ceiling), guard, and declaration constant | `seed-host/owned/settings` | Delegated seed-host settings admitted within declared bounds |
| `seed-host/rqbit` | Delegated seed-host concrete driving external `rqbit` HTTP API with `bytes64` root-to-identifier translation and random verified-streaming Merkle custody challenges (`CT-MERKLE-512-4K-V1` / `commitment_scheme_id`) via `hashing/factory` | `seed-host/rqbit/settings`, `seed-host/owned`, [hashing/factory](#import-hashingfactory) | SW-04 delegated custody verification |
| `seed-host/lookup_seed_host_declaration` | Seed-host declaration lookup across `owned` and `rqbit` without construction | `seed-host/owned`, `seed-host/rqbit` | Declaration read with no concrete constructed |
| `seed-host/admit_seed_host_selection` | Seed-host selection admission narrowing the selected concrete's settings table and returning its settings-carrying selection | `seed-host/owned/settings`, `seed-host/rqbit/settings`, `seed-host/lookup_seed_host_declaration` | Settings-carrying seed-host selection; refusals carried intact |
| `seed-host/factory` | Seed-host factory constructing `owned` or `rqbit`, public crate surface, and owned/delegated family integration test | `seed-host/owned`, `seed-host/rqbit`, `seed-host/admit_seed_host_selection` | Surface consumed by resolution, First Finder, and project seed host |

#### transport/rqbit/settings ownership

- First source unit of `adapters/transport`: settings admission and optional-field document guard for listening port/interface, port mapping, peer limits, compatibility-peer encryption requirement, and backoff ceiling; authors member id, `TransportDeclaration`, locator-form, integrity-structure, and engine-capability value identifiers in `transport/factory`, plus `rqbit` declaration constant.

#### transport/rqbit ownership

- `librqbit` 9.0.1 concrete over workspace overlay branch `chaintorrent-overlay` (`https://github.com/tsylvester/rqbit`, Apache-2.0 soft fork with piece-completion hook, peer-injection call, and storage-backend trait): `bytes64` root-to-infohash translation, per-object torrent creation (ciphertext and each sidecar separate), post-SHA-1 streaming Merkle piece verification (`CT-MERKLE-512-4K-V1` / declared `commitment_scheme_id`) via `hashing/factory`, seeder-map peer injection, and generic engine capability; authors `ISwarmTransportAdapter`, locator types, and mock; pins `librqbit`.

#### seed-host/owned/settings ownership

- First source unit of `adapters/seed-host`: settings admission and guard for ciphertext store root/capacity, upload/download bandwidth limits, idle CPU limit, schedule windows, and battery/metered pause flags; authors member id, `SeedHostDeclaration`, holding-reason and eviction identifiers in `seed-host/factory`, and `owned` declaration constant.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ws["workspace/cargo"]
        u_hash["hashing/factory"]
        u_enc["encoding/factory"]
        u_chain["chain/factory"]
    end

    subgraph tr_fam["adapters/transport"]
        direction TB
        tr_set["transport/rqbit/settings"]
        tr_rq["transport/rqbit"]
        tr_look["transport/lookup_transport_declaration"]
        tr_sel["transport/admit_transport_selection"]
        tr_fac["transport/factory"]
        tr_set --> tr_rq --> tr_look --> tr_sel --> tr_fac
    end

    subgraph disc_fam["adapters/discovery"]
        direction TB
        disc_adm["discovery/admit_peers"]
        disc_loc["discovery/locator_of"]
        disc_srcs["discovery/{local,dht,pex,tracker} (+ settings)"]
        disc_agg["discovery/aggregate"]
        disc_look["discovery/lookup_discovery_declaration"]
        disc_sel["discovery/admit_discovery_selection"]
        disc_comp["discovery/admit_discovery_composition"]
        disc_fac["discovery/factory"]
        disc_smap["Cluster: discovery/seeder_map (+ family increments)"]

        disc_adm --> disc_loc --> disc_srcs
        disc_adm --> disc_agg
        disc_srcs --> disc_look --> disc_sel --> disc_comp --> disc_fac --> disc_smap
        disc_agg --> disc_comp
    end

    subgraph st_fam["adapters/storage"]
        direction TB
        st_redb["storage/redb"]
        st_look["storage/lookup_storage_declaration"]
        st_sel["storage/admit_storage_selection"]
        st_fac["storage/factory"]
        st_redb --> st_look --> st_sel --> st_fac
    end

    subgraph sh_fam["adapters/seed-host"]
        direction TB
        sh_own_set["seed-host/owned/settings"]
        sh_own["seed-host/owned"]
        sh_rq_set["seed-host/rqbit/settings"]
        sh_rq["seed-host/rqbit"]
        sh_look["seed-host/lookup_seed_host_declaration"]
        sh_sel["seed-host/admit_seed_host_selection"]
        sh_fac["seed-host/factory"]

        sh_own_set --> sh_own --> sh_rq --> sh_look --> sh_sel --> sh_fac
        sh_own_set --> sh_rq_set --> sh_rq
    end

    u_hash --> tr_set
    u_enc --> tr_set
    u_ws --> disc_adm
    tr_fac --> disc_adm
    tr_look --> disc_comp
    u_chain --> disc_smap
    u_enc --> st_redb
    tr_fac --> sh_own_set
    st_fac --> sh_own_set
    u_hash --> sh_own_set

    subgraph downstream["Downstream Peer Consumers"]
        d_host["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    st_fac --> d_host
    tr_fac --> d_wf
    disc_fac --> d_wf
    disc_smap --> d_wf
    st_fac --> d_wf
    sh_fac --> d_wf
    sh_fac --> d_shells
```

---

## Outbound Peer Connections

### Export: transport/factory
- **Producer:** `transport/factory`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: transport/factory](./workflows-and-composition.md#import-transportfactory)

### Export: discovery/factory
- **Producer:** `discovery/factory` (with `discovery/seeder_map` increment)
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: discovery/factory](./workflows-and-composition.md#import-discoveryfactory)

### Export: storage/factory
- **Producer:** `storage/factory`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: storage/factory](./host-custody-and-submission-adapters.md#import-storagefactory)
  - [workflows-and-composition.md — Import: storage/factory](./workflows-and-composition.md#import-storagefactory)

### Export: seed-host/factory
- **Producer:** `seed-host/factory`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: seed-host/factory](./workflows-and-composition.md#import-seed-hostfactory)
  - [shells-services-and-release.md — Import: seed-host/factory](./shells-services-and-release.md#import-seed-hostfactory)
