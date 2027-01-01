# Primary-Source Evidence Capture: Spatial Indexing, Geodetic Coordinates, and Fixed-Point Determinism

- **Evidence ID:** `E-HC-XYZT-01`
- **Research Area / Question:** `hash-card` / `Q-XYZT-GEO-AND-CALENDAR-INTENT` (Step 4)
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (Uber H3 v4 `H3Index` bit specification, `isValidCell` C validation invariants, and WGS84 authalic resolution table; IETF `RFC 7946` GeoJSON; IETF `RFC 5870` `geo:` URI; IETF `RFC 8785` JCS + Erratum 7920 & `RFC 8949` CBOR IEEE-754 float determinism limits; and OpenStreetMap PBF `100`-nanodegree `i32` fixed-point coordinate model examined via `search_web`)

---

## 1. Uber H3 Hexagonal Hierarchical Spatial Index (`H3Index` v4 Specification)

### 1.1 Source Identity and Examined Artifacts
- **Official Specification:** Uber Technologies / OpenJS Foundation, *H3: Hexagonal Hierarchical Spatial Index* (v4.x documentation: `https://h3geo.org/docs/library/index/cell`, `https://h3geo.org/docs/core-library/restable`, and `https://h3geo.org/docs/core-library/h3Indexing`).
- **Reference C Implementation:** `uber/h3` (`https://github.com/uber/h3`, `src/h3lib/include/h3Index.h` and `src/h3lib/lib/h3Index.c`: `H3Index` bit macros, `baseCellData`, `_isBaseCellPentagon`, `K_AXES_DIGIT`, and `isValidCell`).

### 1.2 64-Bit `H3Index` Cell Mode (`mode = 1`) Bit Layout
Every H3 cell identifier is packed canonically into a single 64-bit unsigned integer (`uint64_t` / `u64`). From most-significant bit (bit `63`) to least-significant bit (bit `0`):

| Bit Range (MSB to LSB) | Width | Field | Valid Values in Cell Mode (`H3_CELL_MODE = 1`) |
| --- | --- | --- | --- |
| Bit `63` | `1` bit | High / Reserved bit | Must equal `0` |
| Bits `62..=59` | `4` bits | Index Mode (`mode`) | Must equal `1` (`0b0001` = H3 Cell; `0` = Null/Invalid, `2` = Directed Edge, `3` = Undirected Edge, `4` = Vertex) |
| Bits `58..=56` | `3` bits | Mode-Dependent / Reserved | Must equal `0` (`0b000`) for cells |
| Bits `55..=52` | `4` bits | Resolution (`res`) | `0..=15` (`16` hierarchical aperture-7 resolution levels) |
| Bits `51..=45` | `7` bits | Base Cell (`baseCell`) | `0..=121` (`122` resolution-0 cells: `110` hexagons + `12` icosahedral-vertex pentagons; values `122..=127` are invalid) |
| Bits `44..=0` | `45` bits | Resolution Digits (`d_1 .. d_15`) | Fifteen `3`-bit slots (`Digit r` occupies bits `(45 - 3*r)..=(47 - 3*r)` for `r in 1..=15`): for `1 <= r <= res`, digit must be in `0..=6`; for `res < r <= 15`, unused trailing digits must be padded with `7` (`0b111` = `H3_PER_DIGIT_OFFSET` invalid/unused sentinel) |

### 1.3 Complete Integer-Only `isValidCell(h)` Invariants (Including Pentagon Deleted Subsequence)
Examining `uber/h3` `src/h3lib/lib/h3Index.c` (`isValidCell`) establishes that cell validity depends **exclusively on bitwise integer properties** with zero floating-point operations and zero trigonometric tables:
1. **Header & Base-Cell Bounds:**
   - `(h >> 63) & 0x1 == 0` (high bit zero);
   - `(h >> 59) & 0xF == 1` (`H3_CELL_MODE`);
   - `(h >> 56) & 0x7 == 0` (reserved cell bits zero);
   - `res = (h >> 52) & 0xF` (automatically in `0..=15`);
   - `base_cell = (h >> 45) & 0x7F` must satisfy `base_cell < 122` (`0..=121`).
2. **12 Icosahedral Pentagon Base Cells & Deleted `$k$-Axes` Subsequence (`E_DELETED_DIGIT`):**
   - Because a sphere cannot be tiled solely by hexagons (Euler characteristic), H3 has **exactly 12 pentagons at every resolution `0..=15`**, rooted at the **12 pentagonal base cells**:
     `PENTAGON_BASE_CELLS = [4, 14, 24, 38, 49, 58, 63, 72, 83, 97, 107, 117]`.
   - At a pentagon cell, one of the 7 aperture-7 child directions—specifically digit `1` (`K_AXES_DIGIT = 1`)—is topologically deleted.
   - In `isValidCell(h)`, if `base_cell` is one of the 12 pentagon base cells, `h3Index.c` scans digits `r = 1..=res` tracking `foundFirstNonZeroDigit`: **the first non-zero digit encountered in `1..=res` MUST NOT equal `1` (`K_AXES_DIGIT`)**. (Once a non-zero digit in `{2, 3, 4, 5, 6}` occurs at some resolution, the child cell is an ordinary hexagon, so digit `1` is legal at deeper resolutions; while all leading digits remain `0`, the cell remains the center pentagon at each finer resolution, where digit `1` remains deleted.)
3. **Active & Trailing 3-Bit Digits:**
   - Every active digit `r in 1..=res` (`d_r = (h >> ((15 - r) * 3)) & 0x7`) must satisfy `0 <= d_r <= 6`;
   - Every unused digit `r in (res + 1)..=15` must satisfy `d_r == 7` (`0b111`).
4. **Bitwise Parent Truncation (`cellToParent`):**
   - Given any valid cell `h_fine` at resolution `r_fine` and target resolution `r_coarse <= r_fine`, its exact ancestor cell `cellToParent(h_fine, r_coarse)` is computed purely by replacing `res` bits `55..=52` with `r_coarse` and setting all lower `3 * (15 - r_coarse)` bits to `1` (filling digits `(r_coarse + 1)..=15` with `0b111 = 7`).

### 1.4 Official H3 Resolution Table (`0..=15`, WGS84 Authalic Sphere Metrics)
From `h3geo.org/docs/core-library/restable`:

| Res | Total Cells | Avg Hexagon Area (`km^2`) | Avg Hexagon Edge Length (`km` / `m`) | Representative Spatial Granularity |
| --- | --- | --- | --- | --- |
| `0` | `122` | `4,357,449.416` | `1,281.256 km` | Continental / sub-continental block |
| `1` | `842` | `609,788.442` | `483.057 km` | Large country / multi-state region |
| `2` | `5,882` | `86,801.780` | `182.513 km` | State / province |
| `3` | `41,162` | `12,393.435` | `68.979 km` | Large metropolitan catchment |
| `4` | `288,122` | `1,770.348` | `26.072 km` | Metro area / county (`BS18` coarse band) |
| `5` | `2,016,842` | `252.904` | `9.854 km` | City / urban district (`BS18` coarse band) |
| `6` | `14,117,882` | `36.129` | `3.725 km` | Borough / large neighborhood (`BS18` coarse ceiling) |
| `7` | `98,825,162` | `5.161` | `1.406 km` (`1,406.5 m`) | Neighborhood / university or stadium district |
| `8` | `691,776,122` | `0.737` | `0.531 km` (`531.4 m`) | Urban multi-block zone / park |
| `9` | `4,842,432,842` | `0.105` | `0.201 km` (`200.8 m`) | Campus / large venue block |
| `10` | `33,897,029,882` | `0.0150` (`15,047.5 m^2`) | `75.864 m` | Large building / plaza / amphitheatre |
| `11` | `237,279,209,162` | `0.00215` (`2,149.6 m^2`) | `28.664 m` | Individual building footprint |
| `12` | `1,660,954,464,122` | `0.000307` (`307.1 m^2`) | `10.830 m` | Storefront / lecture hall |
| `13` | `11,626,681,248,842` | `0.0000439` (`43.87 m^2`) | `4.092 m` | Room / building entrance |
| `14` | `81,386,768,741,882` | `0.00000627` (`6.27 m^2`) | `1.546 m` | Booth / kiosk / trail marker |
| `15` | `569,707,381,193,162` | `0.000000895` (`0.895 m^2`) | `0.584 m` (`58.4 cm`) | Sub-meter doorway / spot anchor |

---

## 2. Geodetic Coordinate Standards (`RFC 7946` GeoJSON, `RFC 5870` `geo:` URI) and Float vs. Fixed-Point Determinism

### 2.1 IETF `RFC 7946` (*The GeoJSON Format*, Aug 2016)
- **Source Identity & Version:** IETF Proposed Standard `RFC 7946` (*The GeoJSON Format*, Butler, Daly, Doyle, Gillies, Hagen, & Schaub, Aug 2016, `https://www.rfc-editor.org/rfc/rfc7946`).
- **Examined Passages (§3.1.1 *Positions* and §4 *Coordinate Reference System*):**
  - **Position Tuple (§3.1.1):** A position is an array of JSON numbers `[longitude, latitude]` or `[longitude, latitude, altitude]`, ordering easting (`longitude`, `[-180.0, +180.0]`) before northing (`latitude`, `[-90.0, +90.0]`), with an OPTIONAL third element representing height/elevation.
  - **Mandatory WGS 84 Datum (§4):** The coordinate reference system for all GeoJSON coordinates is fixed to the **World Geodetic System 1984 (`WGS 84`)** geographic CRS (`urn:ogc:def:crs:OGC::CRS84`), with horizontal units in decimal degrees and the third element (altitude/elevation) expressed in **meters above or below the WGS 84 reference ellipsoid** (omitted elevation is interpreted as local ground or sea level). `RFC 7946` removed the legacy 2008 `crs` member to prevent non-interoperable coordinate reference systems.

### 2.2 IETF `RFC 5870` (*A Uniform Resource Identifier for Geographic Locations ('geo' URI)*, Jun 2010)
- **Source Identity & Version:** IETF Proposed Standard `RFC 5870` (Mayrhofer & Spanring, Jun 2010, `https://www.rfc-editor.org/rfc/rfc5870`).
- **Examined Syntax & Parameters (§3.3):**
  - `geo:latitude,longitude[,altitude][;crs=crslabel][;u=uncertainty]`
  - Default `crs` is `wgs84` (`WGS-84`, decimal degrees `latitude` in `[-90, 90]`, `longitude` in `[-180, 180]`, optional `altitude` in meters above/below the WGS-84 ellipsoid).
  - Optional `;u=<meters>` specifies horizontal circular uncertainty radius in meters around the coordinate point.

### 2.3 IEEE 754-2019 Floating-Point Consensus Hazards (`RFC 8785` JCS + Erratum 7920, `RFC 8949` CBOR)
- **Source Identity & Version:** IETF `RFC 8785` (*JSON Canonicalization Scheme (JCS)*, Rundgren, Jordan, & Erdtman, Jun 2020, `https://www.rfc-editor.org/rfc/rfc8785` + Erratum 7920) and IETF STD 94 / `RFC 8949` (*Concise Binary Object Representation (CBOR)*, Bormann & Hoffman, Dec 2020, §4.2 *Deterministically Encoded CBOR*, `https://www.rfc-editor.org/rfc/rfc8949`).
- **Examined Non-Uniqueness & Cross-Platform Determinism Failures:**
  - **Signed Zero Ambiguity (`+0.0` vs `-0.0`):** IEEE 754 encodes `+0.0` (`0x0000_0000_0000_0000`) and `-0.0` (`0x8000_0000_0000_0000`) with distinct sign bits even though `+0.0 == -0.0` evaluates `true` in IEEE arithmetic (`RFC 8785` Erratum 7920 specifically highlights canonicalization divergence on `-0.0`).
  - **Non-Unique `NaN` & `Infinity` Bit Patterns:** IEEE 754 `binary64` admits `2^53 - 2` (`9,007,199,254,740,990`) distinct `qNaN`/`sNaN` bit patterns plus `±Infinity`, with CPU-architecture-dependent quiet/signaling bit behavior (`x86_64` vs `aarch64` vs `wasm32` canonical NaN rules) and non-reflexive equality (`NaN != NaN`); `RFC 8785` §3.2.2.3 terminates with an error on `NaN`/`Infinity`, while `RFC 8949` §4.2.1 requires collapsing all NaNs to half-precision `0xf97e00` plus multi-width (`f16`/`f32`/`f64`) downcast reduction checks.
  - **Single-Precision (`f32`) Longitude Precision Collapse & Decimal-to-Binary Rounding:** Standard `f32` (`24`-bit significand) loses sub-meter precision when `|longitude| >= 128°` (`1 ULP = 2^-16 deg ≈ 1.69 m` at the equator), while decimal text coordinates (`"37.786971"`) have no exact finite binary representation (`0.1` is repeating in base 2).

### 2.4 OpenStreetMap Fixed-Point `100`-Nanodegree (`1e-7` Degree `i32`) & Integer Millimeter Elevation Precedent
- **Source Identity & Version:** OpenStreetMap Core Node Schema & OSM PBF Binary Format Specification (`https://wiki.openstreetmap.org/wiki/Node#Structure` and `https://wiki.openstreetmap.org/wiki/PBF_Format`, `PrimitiveBlock.granularity = 100` nanodegrees).
- **Examined Representation & Bounds:**
  - **Horizontal Coordinates (`1e-7` degrees = `100` nanodegrees in signed 32-bit integer `i32`):**
    - `lat_e7 = round(lat_deg * 10^7)` in `[-900_000_000 ..= +900_000_000]`;
    - `lon_e7 = round(lon_deg * 10^7)` in `[-1_800_000_000 ..= +1_800_000_000]`.
    - Both fit strictly inside signed 32-bit `i32` (`max = 2,147,483,647`), using `8` bytes total (`50%` smaller than two `f64`s), with zero `-0.0` or `NaN` states, exact uniform decimal correspondence (7 decimal places), and **`~1.113 cm` equatorial resolution** (`40,075,017 m / 3.6e9 = 0.011132 m`).
  - **Vertical Elevation in Integer Millimeters (`i32` mm relative to WGS 84 Ellipsoid):**
    - Scaling `RFC 7946` / `RFC 5870` WGS-84 ellipsoidal elevation to signed 32-bit integer millimeters (`1 mm = 10^-3 m`) yields a full `i32` dynamic range of `±2,147,483.647 m` (`±2,147 km`); clamping domain validity to `[-12_000_000 ..= +100_000_000]` mm (`-12.0 km` below Mariana Trench floor up to `+100.0 km` Kármán line) gives `1 mm` vertical precision in `4` bytes with zero floating-point ambiguity.
