# Primary-Source Evidence Capture: Age & Content-Descriptor Authorities and Media Rating Interchange Standards

- **Evidence ID:** `E-HC-RATE-01`
- **Research Area / Question:** `hash-card` / `Q-SENSITIVITY-AND-QUALITY-RATING-TAXONOMY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (official coalition, rating-board, MovieLabs, W3C Recommendation, and Schema.org specifications examined via `search_web`)

---

## 1. International Age Rating Coalition (IARC) Global Questionnaire & Certificate Architecture

- **Source Identity & Version:** International Age Rating Coalition (`https://www.globalratings.com/how-iarc-works.aspx`, `https://www.globalratings.com/ratings-guide.aspx`, established 2013; active storefront integrations across Google Play, Epic Games Store, Xbox / Microsoft Partner Center, Nintendo eShop, PlayStation Store, and Meta Quest).
- **Examined Mechanism & Fields:**
  - **Unified Multi-Axis Developer Questionnaire:** Developers complete a single structured content questionnaire covering discrete content axes (violence style and realism, blood/mutilation, sexual content and nudity, profanity/language intensity, controlled substances, gambling, fear/horror, and discrimination/hate) alongside orthogonal **Interactive Elements** (`Users Interact`, `In-App/Digital Purchases`, `Randomized Elements / Loot Boxes`, `Shares Location`, `Unrestricted Internet`).
  - **Jurisdiction-Specific Algorithmic Assignment & Certificate ID:** From one set of content-axis answers, IARC's per-authority rule engine deterministically computes localized age categories, content descriptors, and interactive disclosures across participating authorities and issues a portable **IARC Certificate ID** (Global Rating ID / `GRID`) reusable across storefronts when the underlying product content is unchanged.
  - **Participating Regional Authorities:**
    - `ESRB` (North America: US, Canada, Mexico);
    - `PEGI` (Europe);
    - `USK` (Germany: `0`, `6`, `12`, `16`, `18`);
    - `ClassInd` (Brazil: `L`, `10`, `12`, `14`, `16`, `18`);
    - `ACB` (Australia: `G`, `PG`, `M`, `MA 15+`, `R 18+`);
    - `GRAC` (South Korea: `ALL`, `12+`, `15+`, with `19+` mature classifications subject to local statutory review rules);
    - `TESRI` / `TCA` (Taiwan), `IGRS` (Indonesia), and `GAMR` / `Gmedia` (Saudi Arabia).
  - **IARC Generic Rating Profile (Rest-of-World Fallback):** For territories without a localized participating board, IARC emits a 5-tier generic age scale paired with content descriptors and interactive elements:
    1. **`3+`:** Suitable for all age groups; minimal comical/abstract fantasy elements, zero frightening imagery or bad language.
    2. **`7+`:** Ages 7 and older; mild scenes/sounds potentially frightening to young children or non-graphic fantasy violence.
    3. **`12+`:** Ages 12 and older; moderate fantasy violence or non-graphic violence toward human-like characters, mild language, non-graphic nudity, or simulated gambling; zero strong sexual expletives.
    4. **`16+`:** Ages 16 and older; realistic violence, stronger profanity, tobacco/drug references or use, and depictions of criminal activity.
    5. **`18+`:** Adults only; gross/graphic violence, motiveless killing, sexual violence, explicit sexual content, explicit discrimination, or glamorized illegal drug use.
  - **Post-Publication Audit & Override:** Participating statutory/industry boards retain authority to audit digital titles after publication and override or lock a territorial rating independently of the developer's original self-declaration.

---

## 2. Entertainment Software Rating Board (ESRB) Categories, Descriptors, & Interactive Elements

- **Source Identity & Version:** ESRB Ratings Guide (`https://www.esrb.org/ratings-guide/`, active 5-tier age category + graded content-descriptor + interactive-element taxonomy; legacy `EC` retired 2018).
- **Examined Age Categories:**
  - **`E` (`Everyone`):** Generally suitable for all ages; permits minimal cartoon, fantasy, or mild violence and/or infrequent use of mild language.
  - **`E10+` (`Everyone 10+`):** Suitable for ages 10 and up; permits more cartoon, fantasy, or mild violence, mild language, and/or minimal suggestive themes.
  - **`T` (`Teen`):** Suitable for ages 13 and up; permits violence, suggestive themes, crude humor, minimal blood, simulated gambling, and/or infrequent use of strong language.
  - **`M` (`Mature 17+`):** Suitable for ages 17 and up; permits intense violence, blood and gore, sexual content, and/or strong language.
  - **`AO` (`Adults Only 18+`):** Suitable strictly for adults ages 18 and up; includes prolonged scenes of intense violence, graphic sexual content, and/or gambling with real currency.
  - *(Marketing-only pre-release placeholders: `RP` [`Rating Pending`] and `RP Likely Mature 17+`, valid only prior to final rating issuance.)*
- **Examined Graded Content Descriptors (Orthogonal Harm Axes & Severity Tiers):**
  - **Violence & Blood/Gore Axis:**
    - Stylized / mild tier: `Cartoon Violence`, `Fantasy Violence`, `Mild Violence`, `Violent References`, `Animated Blood`, `Mild Blood`.
    - Moderate realistic tier: `Violence`, `Blood`.
    - Graphic / extreme tier: `Intense Violence` ("Graphic and realistic-looking depictions of physical conflict; may involve extreme and/or realistic blood, gore, weapons, and depictions of human injury and death"), `Blood and Gore` ("Depictions of blood or the mutilation of body parts").
  - **Sexuality & Nudity Axis:**
    - Mild / suggestive tier: `Mild Suggestive Themes`, `Suggestive Themes` ("Mild provocative references or materials").
    - Nudity tier: `Partial Nudity`, `Nudity`.
    - Strong / explicit tier: `Sexual Themes`, `Sexual Content`, `Strong Sexual Content` ("Explicit and/or frequent depictions of sexual behavior, possibly including nudity"), `Sexual Violence`.
  - **Language & Humor Axis:**
    - Mild tier: `Comic Mischief`, `Mild Lyrics`, `Mild Language`, `Crude Humor`.
    - Moderate / strong tier: `Mature Humor`, `Lyrics`, `Language`, `Strong Lyrics`, `Strong Language` ("Explicit and/or frequent use of profanity").
  - **Substances Axis:**
    - Reference tier: `Alcohol Reference`, `Tobacco Reference`, `Drug Reference`.
    - Active depiction / use tier: `Use of Alcohol`, `Use of Tobacco`, `Use of Drugs`.
  - **Gambling Axis:**
    - Simulated / thematic tier: `Gambling Themes`, `Simulated Gambling`.
    - Real-value tier: `Real Gambling` (triggers `AO` `18+`).
- **Examined Interactive Elements (Orthogonal to Age Rating Calculation):**
  - `Users Interact`, `In-Game Purchases`, `In-Game Purchases (Includes Random Items)`, `Shares Location`, and `Unrestricted Internet Access`. ESRB explicitly specifies that Interactive Elements notify consumers about online/commercial capabilities without by themselves determining the content age category.

---

## 3. Pan-European Game Information (PEGI) Age Labels & Content Descriptors

- **Source Identity & Version:** PEGI Code of Conduct and Public Rating Labels (`https://pegi.info/what-do-the-labels-mean`, active 5-tier European standard).
- **Examined Age Labels:**
  - **`PEGI 3`:** Suitable for all age groups; permits very mild comical/cartoon violence (e.g., *Tom & Jerry*), zero frightening sounds/imagery, and zero bad language.
  - **`PEGI 7`:** Ages 7 and over; permits scenes/sounds potentially frightening to young children and non-realistic violence toward fantasy or human-like characters.
  - **`PEGI 12`:** Ages 12 and over; permits slightly more graphic violence toward fantasy characters, non-realistic violence toward human-like characters, mild swearing, sexual innuendo/posturing, and horror elements.
  - **`PEGI 16`:** Ages 16 and over; applied when violence or sexual activity looks realistic, alongside stronger bad language, tobacco/alcohol/drug use, and intense horror/gore.
  - **`PEGI 18`:** Strict adult classification (`18+`); applied to gross/graphic violence, motiveless killing, violence against defenseless characters, explicit sexual activity with visible anatomy, glamorized illegal drug use, simulated/encouraged casino gambling, or **depictions of discrimination likely to encourage hatred**.
- **Examined Content Descriptors:**
  - `Violence`, `Bad Language`, `Fear` (on `PEGI 7`) / `Horror` (on `PEGI 12`/`16`), `Sex`, `Drugs`, `Gambling`, `Discrimination` (ethnic, religious, nationalistic, or other stereotypes encouraging hatred; strictly restricted to `PEGI 18`), plus `In-Game Purchases` (including random items).

---

## 4. Motion Picture Association (MPA) Film Ratings & US TV Parental Guidelines

- **Source Identity & Version:** Motion Picture Association Classification and Rating Rules (`https://www.filmratings.com/`) and TV Parental Guidelines Monitoring Board (`http://www.tvguidelines.org/`, established 1997).
- **Examined MPA Theatrical/Film Categories & Advisory Reasons:**
  - **`G` (`General Audiences`):** All ages admitted; minimal violence, zero strong language, zero nudity/sex, zero drug use.
  - **`PG` (`Parental Guidance Suggested`):** Some material may not be suitable for young children; permits mild violence, brief profanity, or brief non-sexual nudity, with zero drug abuse.
  - **`PG-13` (`Parents Strongly Cautioned`):** Some material may be inappropriate for children under 13; permits stronger action violence, thematic elements, moderate sexual references, or brief strong expletives short of `R`.
  - **`R` (`Restricted`):** Under 17 requires accompanying parent or adult guardian; contains adult material such as frequent strong language, intense/bloody violence, drug abuse, or strong sexual situations/nudity.
  - **`NC-17` (`Adults Only`):** No one 17 and under admitted; reserved for explicit sexual activity, extreme graphic violence, or persistent extreme adult content.
  - **Free-Text Rating Reason String:** MPA certificates pair the tier code (`PG`, `PG-13`, `R`, `NC-17`) with a concise human-readable advisory sentence explaining the triggering axes (e.g., `"Rated PG-13 for sequences of sci-fi action violence and brief strong language"`).
- **Examined TV Parental Guidelines Age Tiers & Orthogonal Letter Descriptors:**
  - **Age Tiers:** `TV-Y` (All Children ages 2–6), `TV-Y7` (Older Children 7+), `TV-G` (General Audience, all ages), `TV-PG` (Parental Guidance Suggested), `TV-14` (Parents Strongly Cautioned, under 14), and `TV-MA` (Mature Audience Only, unsuitable under 17).
  - **Orthogonal Content Descriptor Sub-Codes:**
    - `FV`: Fantasy Violence (attached exclusively to `TV-Y7` -> `TV-Y7-FV`);
    - `D`: Suggestive Dialogue (sexual innuendo, attached to `TV-PG` or `TV-14`);
    - `L`: Coarse or Crude Language (`TV-PG`, `TV-14`, `TV-MA`);
    - `S`: Sexual Situations (`TV-PG`, `TV-14`, `TV-MA`);
    - `V`: Violence (`TV-PG`, `TV-14`, `TV-MA`).

---

## 5. MovieLabs Common Ratings (`TR-META-RS` / `TR-META-CR`), W3C POWDER, & Schema.org `contentRating`

- **MovieLabs Common Metadata Ratings (`mdcr`):**
  - **Source Identity & Version:** MovieLabs *Common Metadata Ratings Schema Definition* (`TR-META-RS`) and *Common Metadata Content Ratings* (`TR-META-CR`, `https://www.movielabs.com/md/ratings/`).
  - **Examined XML Schema (`ContentRatingDetail-type` & `ContentRating-type`):**
    - `<Region>`: ISO 3166-1 alpha-2 country/territory code (`US`, `GB`, `DE`, `JP`, `KR`, `BR`, etc.);
    - `<System>` (`RatingSystem`): authority identifier within that jurisdiction (`MPAA`, `TV`, `ESRB`, `PEGI`, `BBFC`, `FSK`, `USK`, `CERO`, `GRAC`, `CHVRS`, etc. — tracking dozens of distinct regional boards);
    - `<Value>` (`RatingValue`): authority-assigned tier token (`PG-13`, `R`, `12A`, `18`, etc.);
    - `<Reason>`: optional advisory reason string or descriptor code(s);
    - `<NotRated>` (`xs:boolean`): explicit assertion that no formal rating has been issued by a board (distinct from a rated all-ages item);
    - `<AdultContent>` (`xs:boolean`): coarse supply-chain adult-blocking boolean fallback.
- **W3C PICS (1996) & W3C POWDER (2009 Recommendation):**
  - **Source Identity & Version:** W3C *Protocol for Web Description Resources (POWDER): Description Resources* (`https://www.w3.org/TR/2009/REC-powder-dr-20090901/`, W3C Recommendation, 1 September 2009, superseding W3C PICS 1996).
  - **Examined Architecture:** Separates content resources from digitally signed third-party *Description Resources* (`<dr>`) binding an `<attribution>` (`<issuedby>`, `<issued>`, `<validuntil>`) and an IRI resource selector (`<iriset>`) to structured `<descriptorset>` claims, establishing the architectural precedent that signed third-party labelers can issue expiring, attributable content assertions independently of the host server.
- **Schema.org `CreativeWork.contentRating`:**
  - **Source Identity & Version:** Schema.org `contentRating` property (`https://schema.org/contentRating`, domain `CreativeWork`, range `Text | Rating`).
  - **Examined Fields:** Encodes official or platform maturity classifications either as authority-prefixed strings (`"MPAA PG-13"`, `"ESRB M"`) or structured `Rating` objects (`author`, `ratingValue`, `ratingExplanation`), keeping audience maturity (`contentRating`) strictly separate from quality evaluation (`aggregateRating` / `reviewRating`).


