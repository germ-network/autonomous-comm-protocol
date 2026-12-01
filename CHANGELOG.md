# @germ-network/autonomous-comm-protocol

## 1.15.0

### Minor Changes

- [#65](https://github.com/germ-network/autonomous-comm-protocol/pull/65) [`a3bcb92`](https://github.com/germ-network/autonomous-comm-protocol/commit/a3bcb9257db1e148cf49459309024d9932f1e730) Thanks [@germ-mark-llm](https://github.com/germ-mark-llm)! - Raise the minimum platforms to iOS 18 / macOS 15, the floor AtprotoTypes 0.13.0 and GermConvenience 0.16.0 require. With the old iOS 17 / macOS 13 floor, a fresh resolve onto those releases failed to build.

## 1.14.0

### Minor Changes

- [#63](https://github.com/germ-network/autonomous-comm-protocol/pull/63) [`1f7de00`](https://github.com/germ-network/autonomous-comm-protocol/commit/1f7de001ec8812a2c2d4474e5003f27213a80326) Thanks [@germ-mark](https://github.com/germ-mark)! - `MailboxGrant` carries an optional `"v"` put-scheme version (absent = legacy, 2 = Germ PMR) and derives its address and put tag per scheme. `AgentUpdateV2` skips a grant it can't read instead of failing, and its signature still verifies.

## 1.13.1

### Patch Changes

- [#61](https://github.com/germ-network/autonomous-comm-protocol/pull/61) [`ff75d24`](https://github.com/germ-network/autonomous-comm-protocol/commit/ff75d2442a078ed0fd6efa36fa6b113b6a977d46) Thanks [@germ-mark](https://github.com/germ-mark)! - Remove the unused `AtprotoTypesMocks` dependency from the `CommProtocol` target.

  No source in `CommProtocol` imports it — only `CommProtocolTests` does, so the
  dependency moves to the test target. `CommProtocol` previously pulled
  `AtprotoTypesMocks` (and its `Mockable` dependency) into every consumer's link
  closure, including the CoreAppLogic Android release `.so`.

## 1.13.0

### Minor Changes

- [#59](https://github.com/germ-network/autonomous-comm-protocol/pull/59) [`d647004`](https://github.com/germ-network/autonomous-comm-protocol/commit/d647004ed104bc8838aef9f4475c4625cb1033fe) Thanks [@germ-mark](https://github.com/germ-mark)! - Widen the `swift-crypto` dependency to `from: "5.0.0"` as part of the org-wide
  swift-crypto 5 migration.

  `GermConvenience` moves to its released 0.10.0 (the swift-crypto-5 release).
  `AtprotoTypes` is revision-pinned to its swift-crypto-5 commit
  (germ-network/AtprotoTypes#69) until it cuts a release, because its released
  line still caps swift-crypto at `..<5.0.0`.

  No source changes were required.

  **Secret-bytes audit (no adoption).** The package holds key material — the
  identity signing key (`IdentityPrivateKey`, a `CryptoKit`/swift-crypto private
  key type) and `TypedKeyMaterial.keyData`, which is either a symmetric key or an
  HPKE-encapsulated (non-secret) byte string disambiguated by `algorithm`. Moving
  `keyData` into `SecretBytes` would change a wire/format-level type shared across
  the codec, and the private keys already live in swift-crypto's own key types
  rather than a plaintext field, so swift-secret-bytes is deliberately not
  adopted here.

## 1.12.3

### Patch Changes

- [#56](https://github.com/germ-network/autonomous-comm-protocol/pull/56) [`c72d48c`](https://github.com/germ-network/autonomous-comm-protocol/commit/c72d48c5ba78ad2653f01abe772b67aa93006262) Thanks [@germ-mark](https://github.com/germ-mark)! - Depend on swift-crypto and import Crypto instead of CryptoKit, so the package
  builds on Linux and Android. On Apple platforms swift-crypto delegates to
  CryptoKit, so behavior is unchanged. Raises the AtprotoTypes floor to 0.5.0,
  the first release that builds on those platforms.

- [#55](https://github.com/germ-network/autonomous-comm-protocol/pull/55) [`06c3fa9`](https://github.com/germ-network/autonomous-comm-protocol/commit/06c3fa9e2f55ffdcf26392a6ca11ad6ecfaef2e1) Thanks [@germ-mark](https://github.com/germ-mark)! - Require swift-bases 0.3.0 in the manifest. `MailboxGrant` is written against 0.3.0's throwing `Data(base64URLEncoded:)`, but `Package.swift` still permitted 0.2.x — and consumers resolve from the manifest, not this package's `Package.resolved`, so the previous change expressed the adoption only locally.

- [#53](https://github.com/germ-network/autonomous-comm-protocol/pull/53) [`e5de983`](https://github.com/germ-network/autonomous-comm-protocol/commit/e5de9834caf36d58b54e8aed48bd7f1a37eb570c) Thanks [@germ-mark](https://github.com/germ-mark)! - Adopt swift-bases 0.3.0's throwing `Data(base64URLEncoded:)` in `MailboxGrant.mailboxGrant`. No behavior change — a decode failure still yields `nil` from that computed property — but this was a source break for anyone whose resolved dependency graph floats past swift-bases 0.2.1.

## 1.12.2

### Patch Changes

- [#50](https://github.com/germ-network/autonomous-comm-protocol/pull/50) [`19dfab0`](https://github.com/germ-network/autonomous-comm-protocol/commit/19dfab0156bce879b74e1ac50d77bde145647fae) Thanks [@germ-mark](https://github.com/germ-mark)! - Re-base `DefinedWidthBinary.init(wireFormat:)` so it stores its payload as a
  zero-based `Data` rather than a `suffix(from:)` view. `Data` is its own
  SubSequence, so the old form handed conformers a `checkedData` whose valid range
  began at the caller's `startIndex + 1` — safe for `.first`/`.count`/`for`-in, a
  wrong-window read or a trap for `[0]` or `[0..<n]`. `parse(wireFormat:)` has
  always re-based, so the two construction paths disagreed while nothing in the
  type signalled which one produced a value; every `DataIdentifier`,
  `TypedKeyMaterial`, and `TypedDigest` built via `init(wireFormat:)` carried a
  non-zero `startIndex`. The framing layer's other two slice factories are
  re-based the same way: `DeclaredWidthData.parse` and the `Data` field in
  `OptionalData.parse`, which backs `Data: LinearEncodable`. Every `Data` the
  framing layer hands out is now zero-based, so consumers that index absolutely —
  including ones outside this package — cannot be handed a view they have no way
  to detect. Wire format is unchanged; this only affects the indices of the
  decoded value in memory.

## 1.12.1

### Patch Changes

- [#48](https://github.com/germ-network/autonomous-comm-protocol/pull/48) [`dc5da94`](https://github.com/germ-network/autonomous-comm-protocol/commit/dc5da9413a547cb5526af7b62ff2527d318c7642) Thanks [@germ-mark](https://github.com/germ-mark)! - Pin `swift-cbor` to `from: "0.1.0"` instead of a revision. The revision pin
  predates swift-cbor's 0.1.0 release; confirmed the pinned commit
  (`8d9b9c2`, the `deterministicCbor` option) is an ancestor of 0.1.0's tagged
  commit, so this is a no-op for the code actually built. It matters because a
  stable-tagged package (this one, as of `v1.12.0`) cannot depend on a
  revision-pinned package — SwiftPM refuses to resolve it for any downstream
  consumer pinning this package by version, which blocked `germ-service-client`
  picking up `v1.12.0`.

## 1.12.0

### Minor Changes

- [#47](https://github.com/germ-network/autonomous-comm-protocol/pull/47) [`95c4250`](https://github.com/germ-network/autonomous-comm-protocol/commit/95c4250ff2710a6d8d0bf0125fd135389db0064b) Thanks [@germ-mark](https://github.com/germ-mark)! - `ValidatedForAnchor` gains an `.agentUpdateV2` case (`CommProposal`'s tag 6 was
  previously unhandled on the anchor path — `default: throw .unsupported`), mirroring
  the existing card-side validation. `mailboxGrantVersion` moves `2.4.0` → `3.1.0`:
  the original threshold assumed nothing had ever stamped a version at or above it
  (the property that made `pqCapableVersion` = 2.3.0 sound), but
  `pqDomainSeparationVersion` = 3.0.0 is already stamped by every PQ connection, so a
  2.4.0 gate would have let an old PQ build believe it could parse tag 6 and then drop
  the message. 3.1.0 clears every currently-stamped tier.

  `AgentUpdateV2.formatForSigning` now leads with a case discriminator
  (`"CommProposal.agentUpdateV2"`): a proposal's tag byte is not covered by its
  payload's signature, and while tags 1–5 shipped with frozen preimages (kept apart
  by structural parse incompatibility alone), tag 6 has never shipped — so it gets
  cryptographic case binding from birth, free. Wire bytes are unchanged; only the
  signed preimage moves.

- [#45](https://github.com/germ-network/autonomous-comm-protocol/pull/45) [`9d58f1c`](https://github.com/germ-network/autonomous-comm-protocol/commit/9d58f1c91d713713be3bf548e6a3c55d803c9a2c) Thanks [@germ-mark](https://github.com/germ-mark)! - Add mailbox-v2 wire types (GER-1965/1966/1967): `swift-cbor` pinned at the same
  revision as CoreAppLogic, a `DeterministicCbor` seam, and `MailboxGrant`
  (`{authKey, serviceHost, expiration}`) with `address`/`putTag` HMAC-SHA256
  derivation, cross-validated against germ-service's test vectors. A
  `ProtocolAddress <-> MailboxGrant` bridge lets a grant ride the existing
  `identifier` field on the wire-frozen PQ establishment surfaces (an authKey's
  32 decoded bytes never collide with a legacy `crypto.randomUUID()` address's 27) with zero arity change. `AgentUpdateV2` (grants only) rides a new
  `CommProposal` tag, emitted only to peers observed >= `mailboxGrantVersion`
  (2.4.0) — existing proposal tags and the classical `AgentUpdate`/
  `ProtocolAddress` wire format are unchanged (fixture-pinned).

## 1.11.0

### Minor Changes

- [#42](https://github.com/germ-network/autonomous-comm-protocol/pull/42) [`28b7337`](https://github.com/germ-network/autonomous-comm-protocol/commit/28b733762b12d598d80f2d4df6631d818e4892a3) Thanks [@germ-mark](https://github.com/germ-mark)! - Add read capability for a `jpeg = 2` case on `ImageType`, plus `ImageType.detect(from:)` magic-byte classification (JXL codestream, JXL container, JPEG). No writer emits `.jpeg` yet: senders without a JPEG XL encoder (the App Clip) keep labeling JPEG bytes `.jpegXL` so that deployed clients — which fail the whole signed `CoreIdentity` parse on an unknown discriminant — are unaffected. Consumers should classify by bytes via `detect(from:)`, not the wire label.

## 1.10.0

### Minor Changes

- [#40](https://github.com/germ-network/autonomous-comm-protocol/pull/40) [`375788f`](https://github.com/germ-network/autonomous-comm-protocol/commit/375788f23f4a2f413a416a1564a234ddc7a390e8) Thanks [@germ-mark](https://github.com/germ-mark)! - Add opaque-digest handoff bodies (v2), with corrected discriminators.

  `createNewAgentHandoff` and `PublicAnchorAgent.verify(anchorHandoff:…)` gain
  overloads taking `groupContext`/`mlsUpdateDigest` as `Data` instead of
  `TypedDigest`. The new v2 signature bodies commit to those bytes as length-framed
  values and never interpret them.

  The motivation is ownership. A digest's algorithm is a facet of the MLS backend's
  cipher suite, so requiring a `TypedDigest` meant the backend could not adopt a new
  suite until this package shipped a matching `DigestTypes` case — a release
  dependency in the wrong direction. Committing to opaque bytes removes it: the
  caller's own self-describing encoding travels inside the value, so cross-era
  signatures stay unambiguous without this package knowing the eras.

  This is safe because a verifier never parses a digest out of a handoff — it
  rebuilds the signature body from its own locally derived reference digest and
  checks the signature against that. Agreement on the algorithm is enforced where
  the session is established, not here.

  **Nothing existing changes.** The typed overloads, the v1 bodies, and their
  discriminators are untouched, so every already-issued handoff keeps verifying.
  v1 and v2 are mutually unverifiable by construction (distinct discriminators),
  which is pinned by tests in both directions.

  **Discriminator note.** v1's `ActiveAgentBody` and `RetiredAgentBody` carry each
  other's names. That is a labeling bug, not a security one — domain separation
  needs the committed strings to be distinct, not correctly named, and they are —
  but it is now frozen and commented as such, because renaming in place would
  silently fail verification for every live relationship. The v2 bodies carry the
  corrected names, `.v2`-suffixed: the plain corrected strings are unavailable
  precisely because v1 has them live on the opposite structs. A test asserts all six
  are pairwise distinct.

## 1.9.0

### Minor Changes

- [#38](https://github.com/germ-network/autonomous-comm-protocol/pull/38) [`f00afe3`](https://github.com/germ-network/autonomous-comm-protocol/commit/f00afe37ad635f365a74ced3f268297243566b85) Thanks [@germ-mark](https://github.com/germ-mark)! - Add a `CommProposal.pqCardUpgrade(SignedObject<PQCardUpgrade>)` case (`ProposalType = 5`), the in-band carrier for upgrading an existing classical card relationship to a post-quantum (TwoMLSPQ) session over the relationship's own established session — see the app's `pq-card-in-session-negotiation.md`.

  `PQCardUpgrade` pairs the displaced `.sameAgent` round's `AgentUpdate` (so that frame still delivers its version and addresses) with a `Payload` of `.keyPackage(Data)` (offer), `.welcome(Data)` (reply), or `.decline(UInt8)` (terminal). It is signed by the established agent over the same `updateMessage + context` binding as `.sameAgent` (`proposePQCardUpgrade` / `AgentPublicKey.validate(signedUpgrade:for:context:)`), so the offer/welcome is bound to the MLS proposal that carries it. `ValidatedForCard` gains a `.pqCardUpgrade(PQCardUpgrade)` case; the anchor validation surface keeps rejecting it via its existing `default`.

  Strictly additive on the wire. Because the new `ProposalType` tag drops the whole message on a pre-1.9.0 (`LinearEnum`-strict) peer, the case must only ever be emitted to a peer already confirmed PQ-capable (`AgentUpdate.isPQCapable`, observed inbound) — the capability gate lives in the app. No changes to existing cases; the full suite plus new `PQCardUpgradeTests` pass.

## 1.8.0

### Minor Changes

- [#36](https://github.com/germ-network/autonomous-comm-protocol/pull/36) [`129d6f7`](https://github.com/germ-network/autonomous-comm-protocol/commit/129d6f79cb6cb2841ea100c8e0bf02f8a880a4e6) Thanks [@germ-mark](https://github.com/germ-mark)! - Drop the shared `groupId` from the PQ card establishment reply. `PQAppWelcome.Content` no longer carries a `DataIdentifier groupId` (Quintuple → Quad), and the introduction's signature context switches from `.reply`/`.welcome(groupId:)` to a new seedless `AgentTypes.pqCardEstablishment(remoteAgentId:)` that binds only the answered peer agent (the cross-invitation anti-splice), not a per-session seed.

  Rationale: a PQ card session's identity is the crate's LOCAL send-group id (each endpoint keys its own), not a shared, initiator-chosen id transmitted on the wire and used as a shared at-rest record key. The session↔welcome↔identity weld is already the born-dedicated establishment handoff over `sha256(welcome)`, so the seed==groupId cross-check the introduction used to carry is redundant (the agent-signed `Content` plus the handoff pin the establishment).

  Wire-breaking for the PQ card reply only; classical `AppWelcome` is unchanged. Adopters must regenerate PQ card invitations/establishments (pre-ship). No new errors. Verified: the full CommProtocol suite passes, including the recipient-binding anti-splice test (`testWrongRecipientAgentFailsValidation`), which confirms the peer-agent binding survives the seed removal.

## 1.7.0

### Minor Changes

- [#34](https://github.com/germ-network/autonomous-comm-protocol/pull/34) [`4df47c9`](https://github.com/germ-network/autonomous-comm-protocol/commit/4df47c92cc9886508ed8943a7bb70b2f4dfaafe7) Thanks [@germ-mark](https://github.com/germ-mark)! - Add the born-dedicated establishment delegation (TwoMLSPQ contract 26): `PQCardEstablishmentHandoff` and `PQAnchorEstablishmentHandoff` carry the identity-signed handoff artifact on the establishment staple, next to the unmodified spec-conformant return welcome, with every to-be-signed slot derived from the welcome bytes (`PQEstablishmentBinding`) so the delegation binds the exact group being joined and cannot cross-validate as a steady-state rotation handoff. Create via `AgentPrivateKey.completePQCardEstablishment` / `PrivateActiveAnchor.createPQAnchorEstablishmentHandoff`.

## 1.6.1

### Patch Changes

- [#32](https://github.com/germ-network/autonomous-comm-protocol/pull/32) [`870dab4`](https://github.com/germ-network/autonomous-comm-protocol/commit/870dab4502e80298defaebe39aaa642a5b2def67) Thanks [@germ-mark](https://github.com/germ-mark)! - Fix a cross-route parsing confusion in the PQ establishment welcomes
  (`PQAppWelcome` / `PQAnchorWelcome`, shipped in 1.6.0). Their domain separation
  from the classical `AppWelcome` / `AnchorWelcome` rested on the signed content's
  fifth element diverging in layout, which in turn depended on the signing-key and
  digest prefix enums keeping disjoint raw values. A crafted 128-byte classical
  key package round-tripped byte-identically through the PQ parse, so a classical
  welcome's own agent signature also validated it as a PQ welcome.

  `PQEstablishmentKeyMaterial` now leads with a checked reserved `0x00` byte — the
  one length prefix a classical key-package `Data` field can never carry — so both
  cross-parse directions reject deterministically at decode, independent of any
  enum raw values. This changes the PQ welcome wire format (the classical welcomes
  are byte-for-byte unchanged); regenerate any PQ welcomes serialized under 1.6.0.

## 1.6.0

### Minor Changes

- [#30](https://github.com/germ-network/autonomous-comm-protocol/pull/30) [`baeb158`](https://github.com/germ-network/autonomous-comm-protocol/commit/baeb158c7e24765889e106cb47d65892a3753e1d) Thanks [@germ-mark](https://github.com/germ-mark)! - Make wire-bound Dates round-trip to exact equality. The wire format stores
  `timeIntervalSince1970.bitPattern`, but `Date` equates on
  `timeIntervalSinceReferenceDate`, and the epoch conversion in Double rounds
  away the low mantissa bit for ~half of current-era clock values — so
  `parse(wireFormat) == original` was a coin flip for any Date stamped `.now`,
  and whole-struct equality across a wire round trip flaked per-run (bit
  PQAppWelcomeTests on PR [#29](https://github.com/germ-network/autonomous-comm-protocol/issues/29)).

  Adds `WireDate` — a Date pre-rounded to the wire grid at construction
  (moving the instant by at most 2⁻²³ s ≈ 120 ns) — as the field type of
  every Date-carrying wire struct (`sentTime`, succession proof dates,
  `NewAgentData.expiration`), and removes `Date`'s own LinearEncodable
  conformance, so a raw-Date wire field no longer compiles. Wire bytes are
  unchanged and round trips are exact by construction; only in-memory sub-µs
  noise is removed. Source-breaking for field readers: take `.date` off a
  `WireDate` (Date-taking convenience inits are unchanged, e.g.
  `NewAgentData`'s). `Date.wireNormalized` exposes the same rounding for
  comparing a caller-held Date against a round-tripped `.date`.

- [#29](https://github.com/germ-network/autonomous-comm-protocol/pull/29) [`19f73c3`](https://github.com/germ-network/autonomous-comm-protocol/commit/19f73c3bafe4c40f53cb6e4acf5042858ce136f8) Thanks [@germ-mark](https://github.com/germ-mark)! - Add `PQAnchorWelcome` / `PQAppWelcome`: parallel establishment-reply structs for
  the PQ (TwoMLSPQ v20) path. The classical `AnchorWelcome` / `AppWelcome` stay
  live unchanged — routing discriminates (the PQ reply only ever answers a PQ
  hello), so there is no version field.

  Both carry the new `PQEstablishmentKeyMaterial` pair inside the signed body:
  the replier's CLASSICAL return key package plus a `TypedDigest` commitment
  (SHA-256) to the A.4 bootstrap PQ key package, binding the deferred PQ key
  material to the sender's identity root. New signature discriminators
  ("PQAnchorReply.\*") domain-separate the anchor arm from the classical welcome;
  the card arm's content layout diverges structurally at the fifth element.

  New API: `PrivateActiveAnchor.createPQAnchorWelcome`,
  `AnchorPublicKey.verify(pqReply:recipient:)`,
  `AgentPrivateKey.createPQAppWelcome`, `PQAppWelcome.validated(myAgent:)`,
  plus `PQAppWelcome.mock` / `PQEstablishmentKeyMaterial.mock` in
  CommProtocolMocks.

## 1.5.0

### Minor Changes

- [#27](https://github.com/germ-network/autonomous-comm-protocol/pull/27) [`482a619`](https://github.com/germ-network/autonomous-comm-protocol/commit/482a619ee821a660938b57436ede328471070364) Thanks [@germ-mark](https://github.com/germ-mark)! - Add `IdentityPrivateKey.createAgentDelegate(for:context:)` — delegate this
  identity to an agent key the caller already holds, rather than minting one. The
  delegate binds only the agent's public key, so the caller keeps the private half.

  Needed when the agent key must be chosen before the delegation context is known:
  a post-quantum card session's receiver picks its new agent key up front (the
  session's `newClientId`), then learns the session proposal context only after the
  establishment handshake — the same-identity mirror of how an anchor's
  `createNewAgentHandoff` already accepts a pre-minted agent. The existing
  `createAgentDelegate(context:)` now routes through the new variant; behavior
  unchanged.

## 1.4.0

### Minor Changes

- [#24](https://github.com/germ-network/autonomous-comm-protocol/pull/24) [`d65f4ad`](https://github.com/germ-network/autonomous-comm-protocol/commit/d65f4ad7530183b565b92081ceeb3553f5d7035d) Thanks [@germ-mark](https://github.com/germ-mark)! - Carry a post-quantum (TwoMLSPQ) key package in the card offer as a legacy shim. `MLSIntroduction.postQuantumShim(kemPublicKeyData:encodedKeyPackage:)` builds an entry that is wire-indistinguishable from a classical one — the suite and kem key stay classical and the self-contained PQ key package rides in `encodedKeyPackage` — so already-deployed parsers accept a card that offers both classical and PQ. PQ-capable consumers detect the PQ entry by parsing its key package; publishers keep the classical entry at index 0. The card wire format is unchanged (byte-identical, golden-pinned); an honest, suite-typed card format is left for a future replacement.

- [#25](https://github.com/germ-network/autonomous-comm-protocol/pull/25) [`4db3b73`](https://github.com/germ-network/autonomous-comm-protocol/commit/4db3b739b0bd608e50266af096e2de42434f2e30) Thanks [@germ-mark](https://github.com/germ-mark)! - Domain-separate the `AgentHandoff` new-agent signing body, gated on
  `AgentUpdate.version`. Agents at/above `AgentUpdate.pqDomainSeparationVersion`
  prepend a discriminator; classical (sub-threshold) agents keep the pre-separation
  body byte-for-byte. Both signer and verifier derive the choice from the version
  inside the signed body, so it is deterministic and needs no separate rollout — it
  shadows the PQ capability version bump. Inert until an app declares a
  ≥-threshold agent version.

  Also add `AgentUpdate.pqCapableVersion` (2.3.0), the PQ parse-capability tier that
  sits below `pqDomainSeparationVersion`: an agent at this version advertises PQ
  capability while its handoff bodies stay undiscriminated, so the classical wire
  format is unchanged. It is `public` so the app imports the same constant.

- [#23](https://github.com/germ-network/autonomous-comm-protocol/pull/23) [`c3280ed`](https://github.com/germ-network/autonomous-comm-protocol/commit/c3280ed68d9ab36e2a92f2dda8487699a2095fe2) Thanks [@germ-mark](https://github.com/germ-mark)! - Hardening from the security/functional review:

  - Move mock factories out of the production library into a new `CommProtocolMocks`
    product; consumers import it explicitly.
  - Throw (rather than silently drop entries) when anchor archive/proof-history
    decoding fails.
  - Parse fixed-width integers with `loadUnaligned` instead of the alignment-sensitive
    `load(as:)`.
  - Add `IdentityMutableData.supersedes(_:)` / `validateSupersedes(_:)` (and a
    `ProtocolError.staleUpdate` case) so callers can reject replayed or rolled-back
    mutable data by counter.

### Patch Changes

- [#22](https://github.com/germ-network/autonomous-comm-protocol/pull/22) [`4eafc78`](https://github.com/germ-network/autonomous-comm-protocol/commit/4eafc782dbc2b5d2e810e8da444ecaeb4259f4ab) Thanks [@germ-mark](https://github.com/germ-mark)! - Fix anchor-key rotation continuity. `verify(successionFrom:)` verified succession
  proofs under the successor key instead of the predecessor key that signed them, so
  any Hello carrying a proof (i.e. from a rotated anchor) failed with
  `.authenticationError`. Also fix `PrivateActiveAnchor.handOff()` truncating proof
  history to a single hop, which dropped continuity back to the original key across
  repeated rotations.

## 1.3.0

### Minor Changes

- [#19](https://github.com/germ-network/autonomous-comm-protocol/pull/19) [`d0fe312`](https://github.com/germ-network/autonomous-comm-protocol/commit/d0fe312e1456d3edccc5e848fdfb37488b2d4cee) Thanks [@germ-mark](https://github.com/germ-mark)! - fix key type error

## 1.2.2

### Patch Changes

- [#17](https://github.com/germ-network/autonomous-comm-protocol/pull/17) [`a18f62d`](https://github.com/germ-network/autonomous-comm-protocol/commit/a18f62d9778427550c9b5be42daea5a810d044b7) Thanks [@germ-mark](https://github.com/germ-mark)! - use independent base64 dependency

## 1.2.1

### Patch Changes

- [#15](https://github.com/germ-network/autonomous-comm-protocol/pull/15) [`bf3eec4`](https://github.com/germ-network/autonomous-comm-protocol/commit/bf3eec442a01b1a1707374ad2bbeaf8db22c62b5) Thanks [@germ-mark](https://github.com/germ-mark)! - adopt changes in atprotoTypes, and moving convenience methods such as utf8Data into GermConvenience

## 1.2.0

### Minor Changes

- [#12](https://github.com/germ-network/autonomous-comm-protocol/pull/12) [`9f10b3f`](https://github.com/germ-network/autonomous-comm-protocol/commit/9f10b3fb2075ed208b2ab9bf5fd21ac002bc0c9a) Thanks [@germ-mark](https://github.com/germ-mark)! - Remove AtprotoDID and instead use the type defined in https://github.com/germ-network/AtprotoTypes
