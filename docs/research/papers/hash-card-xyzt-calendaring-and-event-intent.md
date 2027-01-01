# Primary-Source Evidence Capture: Calendaring, Timezone, and Event RSVP / Intent Standards

- **Evidence ID:** `E-HC-XYZT-03`
- **Research Area / Question:** `hash-card` / `Q-XYZT-GEO-AND-CALENDAR-INTENT` (Step 4)
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (IETF `RFC 5545` iCalendar, `RFC 5546` iTIP, `RFC 7986`, `RFC 8984` JSCalendar, and `RFC 9557` IXDTF; IANA Time Zone Database `Theory.html` & Rust `.wasm` `tzdb` table measurements; W3C ActivityStreams 2.0 `Event`/`Place`/`Invite`/`Accept`; Nostr `NIP-52` Calendar Events; and Schema.org `Event` vocabulary examined via `search_web`)

---

## 1. IETF iCalendar (`RFC 5545`, `RFC 5546` iTIP, `RFC 7986`), IANA `tzdb`, and `RFC 9557` Timezone Grammar

### 1.1 IETF `RFC 5545` (*Internet Calendaring and Scheduling Core Object Specification — iCalendar*, Sep 2009) & `RFC 7986`
- **Source Identity & Version:** IETF Proposed Standard `RFC 5545` (Desruisseaux, Ed., Sep 2009, `https://www.rfc-editor.org/rfc/rfc5545`) and `RFC 7986` (*New Properties for iCalendar*, Daboo, Oct 2016, `https://www.rfc-editor.org/rfc/rfc7986`).
- **Examined `VEVENT` Component Properties (§3.6.1 & §3.8):**
  - **`DTSTART` (§3.8.2.4):** Start of the event, typed either as **`DATE-TIME`** (UTC instant ending in `Z`, e.g., `20271015T160000Z`, or local wall time paired with `TZID=<zone>`) or **`VALUE=DATE`** (`YYYYMMDD`, e.g., `20270704` — a floating calendar date without a time-of-day or timezone offset, used for whole-day holidays, anniversaries, and multi-day festivals so the calendar date never shifts by `±1` day across viewer timezones).
  - **`DTEND` (§3.8.2.2) vs. `DURATION` (§3.8.2.5):** Mutually exclusive in a single `VEVENT` (at most one may appear). `DTEND` specifies the **non-inclusive (exclusive) end** of the event and **MUST** be strictly greater than `DTSTART` (`DTEND > DTSTART`); if `DTSTART` has `VALUE=DATE`, `DTEND` MUST also have `VALUE=DATE` (defaulting to `DTSTART + 1 day` when omitted).
  - **`TZID` (§3.2.19) & `VTIMEZONE` (§3.6.5):** `TZID` names a time zone definition (`VTIMEZONE` block or IANA zone identifier) mapping local wall clock rules and DST transitions (`STANDARD` / `DAYLIGHT`) to UTC offsets.
  - **`STATUS` (§3.8.1.11):** Overall organizer confirmation state for `VEVENT`: `TENTATIVE` | `CONFIRMED` | `CANCELLED`, paired with integer `SEQUENCE` (§3.8.7.4, incremented whenever the organizer significantly reschedules `DTSTART`/`DTEND` or modifies venue semantics).
  - **`TRANSP` (§3.8.2.7):** Time transparency for free/busy calculation: `OPAQUE` (blocks busy time) | `TRANSPARENT` (does not block time).
  - **`RRULE` (§3.3.10 & §3.8.5.3), `RDATE`, & `EXDATE`:** Structured recurrence grammar (`FREQ`, `UNTIL`/`COUNT`, `INTERVAL`, `BYSECOND`, `BYMINUTE`, `BYHOUR`, `BYDAY`, `BYMONTHDAY`, `BYYEARDAY`, `BYWEEKNO`, `BYMONTH`, `BYSETPOS`, `WKST`). Expanding `RRULE` occurrences into concrete UTC instants requires full local `TZID` DST-transition tables to handle twice-yearly UTC offset shifts, spring-forward nonexistent wall times, and fall-back ambiguous wall times.
  - **`GEO` (§3.8.1.6), `LOCATION` (§3.8.1.7), & `RFC 7986` `CONFERENCE` / `IMAGE`:** `GEO` stores two semicolon-separated decimal float degrees (`lat;lon`); `LOCATION` holds free-form venue text; `RFC 7986` adds `CONFERENCE` (URI + features for online audio/video join links) and `IMAGE` (poster/banner URI).

### 1.2 IETF `RFC 5546` (*iCalendar Transport-Independent Interoperability Protocol — iTIP*, Dec 2009)
- **Source Identity & Version:** IETF Proposed Standard `RFC 5546` (Daboo, Ed., Dec 2009, `https://www.rfc-editor.org/rfc/rfc5546`).
- **Examined Scheduling Methods & Participation Status (`PARTSTAT`, `RFC 5545` §3.2.12 / `RFC 5546` §3.2):**
  - **Top-Level `METHOD` Workflows:** `PUBLISH` (unsolicited public event announcement), `REQUEST` (invitation or rescheduled update from `ORGANIZER`), `REPLY` (attendee RSVP response back to organizer), `ADD`, `CANCEL` (event/instance cancellation), `REFRESH`, `COUNTER` (proposed alternate time), `DECLINECOUNTER`.
  - **`ATTENDEE` `PARTSTAT` Enumeration for `VEVENT`:**
    1. `NEEDS-ACTION` (default initial invitation state before user response, or reset state after an organizer `SEQUENCE`-incrementing reschedule);
    2. `ACCEPTED` (attendee commits to participate);
    3. `DECLINED` (attendee declines or withdraws prior attendance);
    4. `TENTATIVE` (attendee tentatively accepts / expresses conditional interest);
    5. `DELEGATED` (attendee delegates attendance to another `CAL-ADDRESS` via `DELEGATED-TO`).

### 1.3 IANA Time Zone Database (`tzdb`) Volatility, `.wasm` Table Size, and `RFC 9557` Timezone Name Syntax
- **Source Identity & Version:** IANA Time Zone Database (*Theory and pragmatics of the tz code and data*, `https://data.iana.org/time-zones/theory.html`, `tzdata` releases `https://www.iana.org/time-zones`), IETF Proposed Standard `RFC 9557` (*Date and Time on the Internet: Timestamps with Additional Information — IXDTF*, Sharma, Apr 2024, §4.1, `https://www.rfc-editor.org/rfc/rfc9557`), and Rust WebAssembly `jiff-tzdb` / `chrono-tz` binary footprint measurements.
- **Examined Naming Syntax (`IANA Theory.html` & `RFC 9557` §4.1 ABNF):**
  - Standard IANA zone names follow `Area/Location[/Sublocation]` using ASCII characters, where traditional `tzdb` guidelines limit each `/`-delimited component to `<= 14` characters (exemplified by `America/Argentina/ComodRivadavia`, `32` ASCII bytes total, final segment `ComodRivadavia` = `14` bytes).
  - `RFC 9557` §4.1 formalizes the wire syntax for IANA timezone identifiers:
    ```abnf
    time-zone-initial = ALPHA / "." / "_"
    time-zone-char    = time-zone-initial / DIGIT / "-" / "+"
    time-zone-part    = time-zone-initial *time-zone-char ; MUST NOT be "." or ".."
    time-zone-name    = time-zone-part *("/" time-zone-part)
    ```
- **Political Volatility & `.wasm` Table Footprint:**
  - **Frequent Legislative Churn:** IANA publishes **`3` to `6+` `tzdata` releases per year** (e.g., `a`..`f` annual releases) as governments enact, abolish, or shift Daylight Saving Time or alter zone boundaries—sometimes with only days or weeks of notice. Consequently, mapping a future `(LocalDateTime, TzId)` pair to a UTC timestamp is **not invariant across library versions** and would cause consensus/hash divergence if evaluated inside `L0` wire validation.
  - **Wasm Binary Cost:** Embedding compiled IANA `tzdb` transition tables in Rust `wasm32-unknown-unknown` adds **`~400–465 KB` uncompressed (`~140–150 KB` gzipped)** in slim deduplicated `jiff-tzdb` and **`~500 KB` to `> 1 MB`** in `chrono-tz` (which is also deprecated/unmaintained). In contrast, table-free `RFC 9557` §4.1 ASCII syntax validation of an IANA `TzId` string (`1..=64` bytes) requires **`0 KB` of lookup tables** and **`0` external crates**.

---

## 2. Modern JSON, Decentralized Social, and Web Event Standards (`RFC 8984`, ActivityStreams 2.0, Nostr `NIP-52`, Schema.org)

### 2.1 IETF `RFC 8984` (*JSCalendar: A JSON Representation of Calendar Data*, Jul 2021)
- **Source Identity & Version:** IETF Proposed Standard `RFC 8984` (Jenkins & Stepanek, Jul 2021, `https://www.rfc-editor.org/rfc/rfc8984`).
- **Examined `Event` (§5.1) and Shared Properties (§4):**
  - **Temporal Fields (§4.1 & §5.1):** `start` (`LocalDateTime`, ISO 8601 `YYYY-MM-DDTHH:MM:SS` without offset), `timeZone` (`TimeZoneId|null`, IANA zone name; `null` = floating time), `duration` (`Duration`, ISO 8601, default `PT0S`), and `showWithoutTime` (`Boolean`, default `false`, marking all-day / multi-day calendar date events whose exact time-of-day is not displayed).
  - **Physical vs. Virtual Venues (§4.2.5 & §4.2.6):**
    - `locations`: `Id[Location]` map where each `Location` carries `name`, `description`, `locationTypes`, `relativeTo`, `timeZone`, and `coordinates` (an **`RFC 5870` `"geo:"` URI**);
    - `virtualLocations`: `Id[VirtualLocation]` map where each `VirtualLocation` carries `name`, `description`, `uri` (online stream/conference join URI), and `features` (`audio`, `chat`, `feed`, `moderator`, `phone`, `screen`, `video`).
  - **Status, Free/Busy, Recurrence, & Participants (§4.3–§4.4):**
    - `status` (§5.1.3): `"confirmed"` | `"cancelled"` | `"tentative"`;
    - `freeBusyStatus` (§4.4.3): `"free"` | `"busy"`;
    - `recurrenceRules` / `excludedRecurrenceRules` / `recurrenceOverrides` (§4.3);
    - `participants` (§4.4.6): `Id[Participant]` map where each `Participant` records `name`, `sendTo`, `kind`, `roles` (`owner`, `attendee`, `optional`, `informational`, `chair`, `contact`), `locationId`, **`participationStatus`** (`"needs-action"` | `"accepted"` | `"declined"` | `"tentative"` | `"delegated"`), `expectReply`, and `delegatedTo`.

### 2.2 W3C ActivityStreams 2.0 / Activity Vocabulary (`Event`, `Place`, `Invite`, `Accept`, `TentativeAccept`, `Reject`)
- **Source Identity & Version:** W3C Recommendation *Activity Vocabulary* (Snell & Prodromou, 23 May 2017, `https://www.w3.org/TR/activitystreams-vocabulary/`) and *ActivityPub* (23 Jan 2018, `https://www.w3.org/TR/activitypub/`).
- **Examined Object & Activity Classes:**
  - **`Event` (§3.3):** Core `Object` subtype carrying `name`, `summary`, `content`, `startTime` (`xsd:dateTime`), `endTime` (`xsd:dateTime`), `duration` (`xsd:duration`), `location` (`Place` or URI), `attachment`, and `attributedTo`.
  - **`Place` (§3.3 & §4):** Spatial object carrying `name`, `latitude` (`xsd:float`), `longitude` (`xsd:float`), `altitude` (`xsd:float`), `accuracy` (`xsd:float`), `radius` (`xsd:float`), and `units` (`"cm"` | `"feet"` | `"inches"` | `"km"` | `"m"` | `"miles"` | URI).
  - **Invitation & RSVP Activity Verbs (§3.2):**
    - `Invite` (subtype of `Offer` inviting `target`/`to` actors to an `object: Event`);
    - `Accept` (actor commits attendance to the `Event` or `Invite` — Fediverse `"Going"`);
    - `TentativeAccept` (subtype of `Accept` indicating tentative attendance/interest — Fediverse `"Interested / Maybe"`);
    - `Reject` (actor declines or revokes attendance to the `Event` or `Invite` — Fediverse `"Not Going"`).

### 2.3 Nostr `NIP-52` (*Calendar Events*, `nostr-protocol/nips` `52.md`)
- **Source Identity & Version:** Nostr Implementation Possibilities `NIP-52` (*Calendar Events*, `https://github.com/nostr-protocol/nips/blob/master/52.md`).
- **Examined Addressable Event Kinds (`30000..39999` range keyed by `(pubkey, kind, d-tag)`):**
  - **`kind: 31922` — Date-Based Calendar Event:** For all-day or multi-day timezone-independent events (holidays, anniversaries, multi-day conferences). Tags: required `["d", "<UUID>"]`, `["title", "<name>"]`, `["start", "YYYY-MM-DD"]`; optional **exclusive** `["end", "YYYY-MM-DD"]` (`end > start`; omitted `end` = single-day event on `start`), `["location", "<address/URI>"]`, `["g", "<geohash>"]`, `["p", "<pubkey>", "<relay>", "<role>"]`, `["t", "<hashtag>"]`, `["r", "<url>"]`, `["image", "<url>"]`, `["summary", "<text>"]`.
  - **`kind: 31923` — Time-Based Calendar Event:** For instant-bounded events. Tags: required `["d", "<UUID>"]`, `["title", "<name>"]`, `["start", "<unix-timestamp-seconds>"]`; optional **exclusive** `["end", "<unix-timestamp-seconds>"]` (`end > start`), **`["start_tzid", "<IANA-TimeZone-ID>"]`** and **`["end_tzid", "<IANA-TimeZone-ID>"]`** (explicit display timezone hints alongside authoritative UTC Unix timestamps!), `["D", "<day-granularity-unix-days>"]`, `["location", ...]`, `["g", "<geohash>"]`, `["p", ...]`, `["t", ...]`, `["r", ...]`.
  - **`kind: 31924` — Calendar Collection:** Groups events via `["a", "31922|31923:<pubkey>:<d-id>"]` tags.
  - **`kind: 31925` — Calendar Event RSVP:** User-published backward-referencing addressable RSVP record (`["a", "<31922|31923>:<author_pk>:<event_d>"]`, optional `["e", "<specific_event_revision_id>"]` pinning the exact event snapshot responded to, `["d", "<rsvp_id>"]`, `["p", "<event_author_pk>"]`):
    - Required `["status", "accepted" | "tentative" | "declined"]`;
    - Optional `["fb", "free" | "busy"]` (free/busy calendar indicator, ignored when `status == "declined"`);
    - Optional short plain-text note in `content`. Because `kind: 31925` is addressable by `(rsvp_author_pubkey, 31925, d)`, a newer `created_at` RSVP from the same user supersedes their earlier RSVP cleanly without mutating the organizer's calendar event.

### 2.4 Schema.org `Event` Vocabulary (`EventAttendanceModeEnumeration` & `EventStatusType`)
- **Source Identity & Version:** Schema.org Vocabulary (`https://schema.org/Event`, `https://schema.org/EventAttendanceModeEnumeration`, `https://schema.org/EventStatusType`, v28.x).
- **Examined Properties & Closed Web Enumerations:**
  - **Temporal & Venue Fields:** `startDate` (ISO 8601 date or date-time), `endDate`, `doorTime`, `duration`, `previousStartDate` (retained when rescheduled), `location` (`Place` with `PostalAddress`/`GeoCoordinates`, or `VirtualLocation` with `url`, or array of both for hybrid events), `subEvent` / `superEvent` (multi-track conference schedules), and `offers` (decoupled ticket pricing/availability).
  - **`eventAttendanceMode` (`EventAttendanceModeEnumeration` — 3 exhaustive modes):**
    1. `OfflineEventAttendanceMode` (in-person physical venue only);
    2. `OnlineEventAttendanceMode` (100% virtual/online stream or conference);
    3. `MixedEventAttendanceMode` (hybrid physical + online participation).
  - **`eventStatus` (`EventStatusType` — 5 lifecycle states):**
    1. `EventScheduled` (default planned schedule);
    2. `EventCancelled` (cancelled permanently; event record stays discoverable so attendees learn of cancellation);
    3. `EventPostponed` (delayed with new date not yet fixed);
    4. `EventRescheduled` (moved to a new known start window, pairing updated `startDate` with `previousStartDate`);
    5. `EventMovedOnline` (shifted from physical `Offline`/`Mixed` attendance to `Online`).
