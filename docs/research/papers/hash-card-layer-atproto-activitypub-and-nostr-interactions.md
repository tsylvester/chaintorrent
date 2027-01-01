# Primary-Source Evidence Capture: ATProto Relays/Labelers, ActivityPub/FEP Reactions, and Nostr NIP-25/30/32/52/57

- **Evidence ID:** `E-HC-LAY-02`
- **Research Area / Question:** `hash-card` / `Q-LAYER-PARTITION-AND-SOCIAL-INTERACTIONS` (Step 5)
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (official ATProto specs/Lexicons, W3C ActivityPub/ActivityStreams Recommendations, Codeberg Fediverse Enhancement Proposals, and `nostr-protocol/nips` specifications examined via `search_web`)

---

## 1. AT Protocol (`atproto`) Relays, Jetstream, AppViews, Interactions, & Ozone Labelers

- **Source Identity & Version:**
  - AT Protocol Specifications & Lexicons (`atproto.com/specs/sync`, `atproto.com/specs/label`, `atproto.com/guides/applications`, and `bluesky-social/atproto` Lexicons `com.atproto.label.defs`, `com.atproto.label.subscribeLabels`, `com.atproto.sync.subscribeRepos`, `app.bsky.feed.like`, `app.bsky.feed.repost`, `app.bsky.labeler.service`, and `bluesky-social/jetstream`).
  - Canonical URLs:
    - `https://atproto.com/specs/label`
    - `https://atproto.com/specs/sync`
    - `https://atproto.com/guides/applications`
    - `https://github.com/bluesky-social/atproto/tree/main/lexicons`
    - `https://github.com/bluesky-social/jetstream`
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Schemas (Primary-Source Claims):**
  1. **Personal Repository (`PDS`) -> `Relay` / `Jetstream` -> `AppView` Three-Tier Indexing Split:**
     - **Personal Data Server (`PDS`):** Hosts each user's signed Merkle Search Tree (`MST`) repository keyed by `DID` and collection `NSID` (`at://<did>/<collection>/<rkey>`). User interactions (`app.bsky.feed.like` and `app.bsky.feed.repost`) are standalone immutable records inside the *acting user's* repository referencing the target post via `subject: com.atproto.repo.strongRef { uri, cid }` (`createdAt` timestamp); unliking or unreposting deletes that record (`#commit` `delete` op) in the actor's own MST without mutating the target author's repository.
     - **Relay (`com.atproto.sync.subscribeRepos`):** Crawls independent PDS instances, verifies repository commit signatures and MST proofs, and outputs a unified, schema-agnostic binary CBOR/CAR firehose (`#commit`, `#identity`, `#account`) without interpreting application semantics or computing social counts.
     - **Jetstream:** Lightweight consumer-facing streaming translator that ingests `subscribeRepos` CBOR/CAR commits and fans out filtered JSON WebSocket streams by `wantedCollections` (`NSID` prefixes) and `wantedDids` for lightweight indexers and feed generators.
     - **AppView:** Downstream indexer that ingests Relay/Jetstream streams and Labeler streams to materialize threaded conversations, like/repost counts, profile views, custom feeds, and user-configured moderation views. Multiple competing `AppView`s can index the same repositories under distinct ranking and moderation rules.
  2. **Cryptographically Signed Detached Moderation & Curation Labels (`com.atproto.label.defs` & Ozone):**
     - ATProto separates **author self-labels** (`com.atproto.label.defs#selfLabels`, embedded inline inside a record by its author) from **detached third-party labels** (`com.atproto.label.defs#label`) emitted by independent `Labeler` services (declared via `app.bsky.labeler.service/self` in the labeler's DID repo and operated with toolkits such as Bluesky **Ozone**) over WebSocket XRPC `com.atproto.label.subscribeLabels`.
     - Canonical `com.atproto.label.defs#label` fields:
       - `ver` (`integer`, optional): label schema version (`1`);
       - `src` (`string`, `did`): DID of the actor/Labeler service issuing the label;
       - `uri` (`string`, `uri`): target `at://` record URI or account `did:` subject;
       - `cid` (`string`, `cid`, optional): pins the exact immutable content version (`CID`) of `uri` (if omitted, applies to the account/URI across versions);
       - `val` (`string`, `maxLength: 128`): short machine-readable label value token (e.g., `porn`, `sexual`, `graphic-media`, `nudity`, `!hide`, `!warn`, or custom labeler taxonomy strings declared in `labelValueDefinitions`);
       - `neg` (`boolean`, optional): **negation / retraction flag** — when `neg: true`, retracts/negates a prior label matching `(src, uri, val)` without mutating historical streams;
       - `cts` (`string`, `datetime`): creation timestamp;
       - `exp` (`string`, `datetime`, optional): automatic time-bounded label expiry timestamp;
       - `sig` (`bytes`): raw digital signature over the canonical DAG-CBOR encoding of the unsigned label object using the signing key published in `src`'s DID document.
     - **Client-Subscribed Stacking Moderation:** Clients configure which `Labeler` DIDs (`atproto-accept-labelers` HTTP header, up to ~20 concurrent labelers in reference Bluesky clients) they subscribe to and map each labeler's `val` definitions independently to `Hide | Warn | Ignore` UI dispositions.

---

## 2. W3C ActivityPub / Activity Vocabulary and Fediverse Emoji Reactions (`FEP-c0e0`, `FEP-c7d3` / `FEP-fe34`)

- **Source Identity & Version:**
  - W3C Recommendation: *ActivityPub* (`23 January 2018`, `https://www.w3.org/TR/activitypub/`) and *Activity Vocabulary* (`23 May 2017`, `https://www.w3.org/TR/activitystreams-vocabulary/`).
  - Fediverse Enhancement Proposals (`https://codeberg.org/fediverse/fep`):
    - **`FEP-c0e0`: *Emoji reactions*** (`EmojiReact` activity specification formalizing Misskey / Pleroma / LitePub `http://litepub.social/ns#EmojiReact` federation);
    - **`FEP-c7d3`: *Ownership*** (withdrawn draft security/ownership proposal, superseded by **`FEP-fe34`: *Origin-based security model*** — recorded explicitly here so the exact FEP number referenced in the prompt is disambiguated from `FEP-c0e0`).
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Limitations (Primary-Source Claims):**
  1. **Standard W3C ActivityPub Interaction Activities (`Like`, `Dislike`, `Announce`, `Undo`):**
     - **`Like` (§7.10) & `Dislike` (Activity Vocabulary §3.2):** An actor emits `{ "type": "Like", "actor": "<actor_uri>", "object": "<target_object_uri>" }` (or `Dislike`, implemented notably by PeerTube and Lemmy for downvotes). Receiving origin servers append valid `Like` activities to the target object's `likes` `OrderedCollection` (and the actor's `liked` collection).
     - **`Announce` (§7.9 — Pure Repost / Boost):** `{ "type": "Announce", "actor": "<actor_uri>", "object": "<target_object_uri>" }` reshares an existing object into followers' inboxes without modifying the original object; origin servers optionally record it in the target object's `shares` `OrderedCollection`.
     - **`Undo` (§7.6 — Stateful Reversal):** To retract a prior `Like`, `Dislike`, `Announce`, or `Follow`, the *same* `actor` emits `{ "type": "Undo", "actor": "<actor_uri>", "object": "<original_activity_uri_or_inline_object>" }`.
  2. **Emoji Reactions (`EmojiReact` / `FEP-c0e0`):**
     - Because some early Mastodon/Misskey bridges overloaded `Like` with a `content: "👍"` field—causing Mastodon servers that ignore `Like.content` to render negative reactions (`👎`, `😡`) as positive heart likes—LitePub, Pleroma, Misskey, Friendica, and **`FEP-c0e0`** define a distinct `EmojiReact` activity (`type: "EmojiReact"`):
       - `actor`: reacting actor URI;
       - `object`: target object URI;
       - `content`: either a standard Unicode emoji sequence or `:shortcode:` custom emoji token;
       - `tag`: optional `Emoji` tag (`{ "type": "Emoji", "name": ":shortcode:", "icon": { "type": "Image", "url": "..." } }`) for custom server emojis;
       - Retraction uses `Undo` wrapping the `EmojiReact` activity.
  3. **Known Decentralization & Ordering Weaknesses in ActivityPub Interactions:**
     - **Origin-Centric Collection Asymmetry:** Only the origin server hosting `<target_object_uri>` sees all federated `Like`/`Announce` activities addressed to it; remote federated instances observe **partial subsets** (only interactions from actors followed by local users or relayed via shared inboxes), causing divergent interaction counts across instances.
     - **Out-of-Order `Undo` Race Hazard:** Because `Undo` operates as a non-commutative state machine mutation rather than a sequence-ordered `LWW-Element-Set` tombstone, if an `Undo(Like)` arrives before the delayed `Like` over HTTP retry queues, naive implementations drop the unknown `Undo` and subsequently apply the late `Like`, leaving an un-retracted phantom like.
     - **Mutable Origin URI Fragility (`FEP-c7d3` / `FEP-fe34`):** Object identity rests on DNS/HTTPS origin URIs (`https://server.example/notes/123`) rather than self-verifying cryptographic content hashes, meaning domain expiration or server defederation breaks backward pointers and custom-emoji `icon.url` assets.

---

## 3. Nostr Interactions: `NIP-25` Reactions, `NIP-30` Custom Emoji, `NIP-32` Labeling, `NIP-52` RSVPs, and `NIP-57` Lightning Zaps

- **Source Identity & Version:**
  - Nostr Implementation Possibilities (`nostr-protocol/nips` official specification repository):
    - `NIP-25` (*Reactions*, `25.md`: `kind: 7` & `kind: 17`);
    - `NIP-30` (*Custom Emoji*, `30.md`: `:shortcode:` & `["emoji", shortcode, image_url]`);
    - `NIP-32` (*Labeling*, `32.md`: `kind: 1985`, `L` namespace & `l` label tags);
    - `NIP-52` (*Calendar Events*, `52.md`: `kind: 31925` Calendar Event RSVP);
    - `NIP-57` (*Lightning Zaps*, `57.md`: `kind: 9734` Zap Request, `kind: 9735` Zap Receipt, LNURL-pay callback, and Appendix D/F client validation rules).
  - Canonical URLs:
    - `https://github.com/nostr-protocol/nips/blob/master/25.md`
    - `https://github.com/nostr-protocol/nips/blob/master/30.md`
    - `https://github.com/nostr-protocol/nips/blob/master/32.md`
    - `https://github.com/nostr-protocol/nips/blob/master/52.md`
    - `https://github.com/nostr-protocol/nips/blob/master/57.md`
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Security Properties (Primary-Source Claims):**
  1. **`NIP-25` Reactions (`kind: 7` & `kind: 17`) and `NIP-30` Custom Emoji:**
     - `kind: 7` attaches a backward reaction to a target Nostr event via `["e", <event_id>, <relay_hint>, <pubkey_hint>]` and `["p", <author_pubkey>]` (plus optional `["k", "<target_kind>"]`, or `kind: 17` with `NIP-73` `["i", ...]`/`["k", ...]` for external non-Nostr resources).
     - `content` semantics: `"+"` (or `""`) = upvote / like; `"-"` = downvote / dislike (must not be counted as a like); a single Unicode emoji (e.g., `"🔥"`, `"❤️"`); or `:shortcode:` accompanied by a `NIP-30` tag `["emoji", "<shortcode>", "<https_image_url>", "<optional_30030_set>"]` where `<shortcode>` matches `[A-Za-z0-9_-]+`.
     - *Retraction / Multiple-Vote Weakness:* Because `kind: 7` is a regular non-replaceable event (not a parameterized replaceable `30000`–`39999` event), retracting a reaction relies on `NIP-09` (`kind: 5` deletion request, which relays are not required to honor and cannot force remote caches to purge), and nothing at the event-kind layer prevents an author from publishing conflicting `"+"` and `"-"` events unless clients deduplicate per `(pubkey, target_event_id)`.
  2. **`NIP-32` Detached Labeling (`kind: 1985`):**
     - Attaches arbitrary classifications, moderation warnings, quality ratings, or topic tags to events (`e`), profiles (`p`), addressable records (`a`), relays (`r`), or hashtags (`t`).
     - Separates **label namespace** `["L", "<namespace>"]` (reverse-DNS such as `com.example.ontology`, ISO standard `ISO-3166-2`, or `"ugc"` for end-user viewer tags) from **label value** `["l", "<value>", "<namespace>", "<optional_json_mark_or_quality>"]`, enabling viewer-attached tags and third-party moderation services over the same envelope.
  3. **`NIP-52` Calendar Event RSVP (`kind: 31925`):**
     - Parameterized replaceable event (`30000 <= kind < 40000`, keyed per `(pubkey, kind: 31925, d_tag)`) referencing a calendar event via `["a", "<31922_or_31923_coord>"]` and optional `["e", "<specific_revision_id>"]`, carrying required `["status", "accepted" | "tentative" | "declined"]` and optional `["fb", "free" | "busy"]`. Because `kind: 31925` is parameterized replaceable, a user updating `"tentative"` to `"accepted"` automatically supersedes their older RSVP on relays.
  4. **`NIP-57` Lightning Zaps (`kind: 9734` -> `kind: 9735`) & Custodial LNURL Trust Weakness:**
     - **Step 1 — LNURL Discovery:** Recipient's Lightning Address (`/.well-known/lnurlp/<user>`) returns JSON containing `"allowsNostr": true` and `"nostrPubkey": "<32B_hex_bip340_pubkey>"` (the LNURL provider's receipt-signing key).
     - **Step 2 — Signed Zap Request (`kind: 9734`):** Sender signs a `kind: 9734` Nostr event (not published to relays) containing `["relays", ...]`, `["amount", "<millisats>"]`, `["lnurl", "..."]`, `["p", "<recipient_pubkey>"]`, and optional `["e", "<target_event_id>"]` / `["a", "..."]`, plus optional tip comment in `content`, and sends it via HTTP `GET` (`?amount=...&nostr=<urlencoded_9734_json>`) to the LNURL callback URL.
     - **Step 3 — Invoice Commitment (`BOLT-11` `description_hash`):** The LNURL server returns a `BOLT-11` Lightning invoice whose `description_hash` (`h` tag) equals `SHA256(utf8_bytes(kind_9734_json))`, cryptographically binding the invoice to the sender's signed zap request.
     - **Step 4 — Zap Receipt (`kind: 9735`):** Upon detecting payment, the LNURL server signs (with `nostrPubkey`) and publishes to Nostr relays a `kind: 9735` event carrying `["p", "<recipient_pubkey>"]`, optional `["P", "<sender_pubkey>"]` and `["e", "<target_event_id>"]`, `["bolt11", "<invoice>"]`, `["description", "<raw_kind_9734_json>"]`, and optional `["preimage", "<32B_hex_preimage>"]`.
     - **Appendix F Client Validation & Fundamental Custodial Oracle Weakness:**
       - Clients verify: (a) `kind: 9735` `pubkey == recipient_lnurl.nostrPubkey`, (b) valid sender signature on embedded `description` `kind: 9734`, (c) `bolt11` amount matches `9734` `amount`, (d) `BOLT-11` `description_hash == SHA256(description)`, and (e) if present, `SHA256(preimage) == bolt11.payment_hash`.
       - **Structural Weakness Explicitly Identified in `NIP-57`:** A `kind: 9735` zap receipt is **not a trustless cryptographic proof of payment**. Because the recipient's LNURL server generates both the `bolt11` invoice (`payment_hash = SHA256(chosen_preimage)`) and signs the `kind: 9735` receipt, a malicious custodial LNURL server—or any recipient running a self-hosted LNURL server colluding with a throwaway sender key—can mint valid-looking `kind: 9735` zap receipts (complete with matching `description_hash` and valid `preimage`!) for **arbitrary fabricated amounts (`10 BTC`) with zero on-chain or Lightning settlement**, spoofing tip leaderboards and economic popularity rankings. Furthermore, verifying `nostrPubkey` requires live HTTPS fetches to centralized DNS/LNURL web servers (`/.well-known/lnurlp/...`).
