# Authorization repairs in the SAGA reference implementation

This research branch implements three changes in the existing SAGA package. This is an independent research patch with no claim of upstream endorsement. The implementation under test is `835920fd8c9fccfcbb80108b78a11008b52a91a4`. [Provenance](PROVENANCE.json) records the protocol reference, original code, paper freeze, tested file hashes, and later commits that package the models, tests and evidence.

## Policy selection

[The protocol, Section IV-D](https://www.ndss-symposium.org/wp-content/uploads/2026-s869-paper.pdf#page=7) gives precedence to the most specific matching rule. In [match](../../saga/common/contact_policy.py#L137), each strict score improvement now retains both the pattern and its budget. Scoring, the underlying platform's `fnmatch` semantics, and the strict comparison are unchanged. The first rule wins on equal maxima. This is a compatibility choice for ties. The article's empty-match value is −1. This branch preserves the reference function's 0 for no match and −2 for an AID rejected by its syntax check. Both endpoints now require a strictly positive local policy budget. The Provider's remaining issuance credit and the receiver's ACT balance are separate quantities.

## Who can consume an issued key?

The [original communication protocol](https://www.ndss-symposium.org/wp-content/uploads/2026-s869-paper.pdf#page=8) relies on registration, authenticated channels, one-time keys and recipient-bound ACTs. This patch adds a signed allocation to carry the Provider's authenticated decision to the receiver. It uses the existing Provider Ed25519 trust anchor. No extra network round trip is required.

1. The [Provider](../../saga/provider/provider.py#L413) looks up the registered requester using the mTLS client certificate and AID. It checks policy and atomically takes a key and charges the pair's credit with the existing MongoDB update. Only a successful allocation reaches [signing](../../saga/provider/provider.py#L575). Registration rejects duplicate keys in a batch, invalid key lengths and unequal key/signature counts.
2. The response and initial token request carry `otk_grant = {body, signature}`. The body fields are listed below. The [encoder](../../saga/common/otk_grant.py) serializes sorted, compact, ASCII-escaped JSON with no nonfinite numbers. The signed bytes begin with ASCII `SAGA/OTK-grant/v1` and a single zero byte followed by that JSON. The signature uses standard Base64.
3. The [initiator](../../saga/agent.py#L804) retains the owner's OTK signature check, verifies the grant against the retrieved material, and relays it. The receiver enforces positive contact policy. It obtains the sender identity and PAC through the existing authenticated card and certificate checks. It independently reconstructs the expected body with local receiver data, validates the canonical encoding and verifies the signature with `PK_Prov` before taking a key. AID and PAC inputs for this decision are independent of claims inside the grant.
4. Under `otks_lock` the [receiver](../../saga/agent.py#L292) checks the unused-key map, exclusively creates a spent marker in `spent-otks/<public-key-hex>`, then removes the local secret from the map. Initialization checks key pairs and excludes marked keys. Storage failure prevents use. The existing X25519 exchange, HKDF parameters, AES-GCM token encoding and recipient PAC check remain in place.

| Signed field | Representation |
| --- | --- |
| `purpose`, `version` | `SAGA/OTK-grant` and integer 1 |
| `issuance_id` | 16 cryptographically random bytes encoded in lowercase hex |
| `requester_aid`, `receiver_aid` | Exact registered AIDs |
| `requester_pac`, `receiver_pac` | Lowercase hex of each 32-byte public PAC |
| `otk_sha256` | Lowercase hex SHA-256 of the raw 32-byte OTK public key |

The issuance ID distinguishes allocations with probabilistic uniqueness. One-time use is enforced by key state. There is no separate grant expiry or online revocation check. A valid allocation may remain pending while the relevant identities, keys and positive policy remain valid. Issuance spends Provider credit even if delivery subsequently fails. There is no distributed transaction or refund. A failure after a successful local claim can strand a key. Original application material may still contain private key bytes. Markers protect ordinary restarts using the same trustworthy working directory. This design assumes atomic exclusive file creation, a stable filesystem, no rollback or independent copies, and distinct registered key pairs. It does not establish key erasure or power-loss durability.

**Upgrade boundary.** All three participants must implement v1 on first contact. A legacy request without a grant fails closed. A legacy receiver cannot enforce the new check. The experiment uses coordinated upgrades with fresh keys. Prior allocations and old ACTs have no retroactive binding. Migrate with fresh OTK material and invalidate pre-upgrade sessions before relying on the new property. A deployment with mixed versions is outside acceptance. The new grant adds no TLS, key agreement or ACT encryption algorithm. The signed message and authentication claim have changed. Original ProVerif registration/communication queries cannot certify grant context consistency, cross-protocol signing-key use, downgrade resistance, replay across resets or composition with ACT secrecy. Those questions require an extended analysis before a general protocol claim.

## ACT admission

[Connection validation](../../saga/agent.py#L357) reads state without reserving credit. Each parsed application frame must use the connection's ACT. The shared [admission path](../../saga/agent.py#L359) holds `active_tokens_lock` during lookup, positive integer quota validation, PAC comparison, expiration checks and the single successful debit. Invalid timestamps, expiry at or before the current instant and nonpositive balances fail closed. The lock is released before backend execution and network I/O. Repeated completion cleanup is idempotent. Admission remains chargeable even if a subsequent operation fails.

The sender checks its own balance before sending and accounts after local send return. Its separate critical sections can permit overlapping send decisions. Its accounting is advisory for receiver admission. Neither this change nor the evidence establishes cross-endpoint exactly-once processing, refunds or agreement after interrupted delivery. This branch leaves the sender ledger unchanged.

See the [formal results](FORMAL_VERIFICATION_REPORT.md), [implementation results](REGRESSION_REPORT.md) and [traceability matrix](TRACEABILITY.md).
