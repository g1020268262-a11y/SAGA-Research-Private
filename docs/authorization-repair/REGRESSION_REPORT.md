# Local regression evidence

The suite imported production modules from the private repair checkout. The [unittest transcript](../../proofs/authorization_repair/evidence/native/unittest.txt) records 19 tests run, 19 passes, zero skips, failures or errors. The [machine-readable record](../../proofs/authorization_repair/evidence/native/summary.json) contains tool versions, mTLS observations, method-level results and elapsed time (6.25 s for the suite). These observations are distinct from the original implementation experiments.

| Coverage | Checks |
| --- | --- |
| [Policy, 8 tests](../../tests/authorization_repair/test_acp.py) | Specific allow and deny, both orders, UID and name wildcards, equal scores, unmatched and invalid identities, zero budget. |
| [Grant, 5 tests](../../tests/authorization_repair/test_grant.py) | Schema, digest and fresh ID, signed peer and key context, issuer and signature verification, unsupported or missing fields, malformed inputs. |
| [Production paths, 6 tests](../../tests/authorization_repair/test_native.py) | Registration, login, agent registration, normal communication, Provider rejection, local grant and policy enforcement, ACT boundary conditions. |

## Observed execution

Five disposable users and agents registered. All five user logins succeeded. Provider routes ran with client certificate verification and an isolated MongoDB 8.0.17 instance. Each legitimate sender B and C completed an agent-to-agent TLS 1.3 exchange through the production initiator and receiver handlers. Peer certificates matched. Each first request invoked the counting backend once and returned `ack`. Sender and receiver token metadata agreed except for independently timed balances. The first receiver balance was 49. Both local token caches dropped the completed task's ACT.

C's next Provider request returned 404 after the positive allocation was spent. The zero and negative policies returned 403. Provider counters, public key inventory, receiver key state and active token records were unchanged by the rejections. The three receivers then each had a B allocation checked locally against invalid contexts, including C as the authenticated subject with the complete grant, C without the grant, a mismatched receiver, PAC or OTK, and a bad signature. Rejections did not consume the key or charge another credit. Two competing legitimate claims produced exactly one successful claim. A repeated claim failed and the spent key remained absent after reloading the same directory. A separate pre-authentication policy test reached the zero and negative receiver rejection paths.

The negative grant checks call the production consumption method directly. No transferred credential was exercised through a live client session. Positive end-to-end tests use actual loopback mTLS. The test authority issues short-lived Ed25519 certificates in UTC and replaces CA download with in-process provisioning. The user client runs its actual registration logic with an in-memory post-registration sink because Windows disallows the upstream colon-containing directory name. The test listener wraps a socket with mandatory client authentication and invokes the production handler. These tests exclude remote deployment, the CA download service, the CLI filesystem layout, mixed-version peers and external LLMs. The first lab setup attempt failed to decode local MongoDB serverStatus BSON. The fixture now verifies the unique temporary dbPath and running process before using the local server. No test result from that interrupted setup is counted.

## E4 receiver concurrency

[All trials](../../proofs/authorization_repair/evidence/e4/summary.json) use the production receiver, real local signatures and ACT cryptography, an in-memory transport, and the historical counting backend. These trials do not use TLS or a live Provider. Each trial starts with an independently issued test ACT, matches its decrypted contents to receiver state and completes 49 requests before competing for the last credit.

| Connections | Parallel totals | Serial totals | Final balance in all trials |
| ---: | --- | --- | ---: |
| 2 | 50, 50, 50 | 50, 50, 50 | 0 |
| 4 | 50, 50, 50 | 50, 50, 50 | 0 |
| 8 | 50, 50, 50 | 50, 50, 50 | 0 |

The [adapter](../../tests/authorization_repair/run_e4.py) imports the original E4 loader, redactor, hash and JSON helpers and uses the original identity fixtures, in-memory connection, counting backend, issuance and session helpers. It supplies an allocation signed by an ephemeral fixture Provider. The original `bind_inputs` requires unmodified upstream files and `trial` locates the removed split debit. Running that entry point verbatim would not test this patch. The adapter checks the frozen fixtures and pairs upstream and repair inputs using Git objects and SHA-256. It observes the repaired production entry before lock acquisition. Every parallel worker arrived there before the first return. The serial controls use the same work without the barrier. A production lock is never held across a test barrier.

All 18 trials completed in one batch. There were 84 final-phase worker completions and zero live workers afterward. Each trial recorded one final admission, one response and 50 actual total backend calls. The audit independently compares per-thread events, returned responses and backend outputs. The original finite transport ends with an empty read after issuance, prefix completion and the successful final exchange. The receiver logs three caught end-of-input JSON diagnostics per trial. It also logs the expected failed admission or exhausted connection checks. No uncaught worker exceptions, tracebacks, hidden reruns or timeout exclusions occurred. The observed totals describe these schedules only. The test uses the actual counter and does not set observed totals to the expected bound.

## Reproduction

Use an isolated Python 3.12 environment. The versions are in the [native record](../../proofs/authorization_repair/evidence/native/summary.json). The original `proofs/consumer_validation/requirements.txt` lists the core packages. Retain the upstream, frozen and repaired Git objects locally for E4. From the checkout root, supply the path of a local `mongod` executable. Every test database is newly created on loopback. Do not provide a shared database.

```sh
python -B tests/authorization_repair/run_native.py --mongod "$MONGOD" fresh/native
python -B tests/authorization_repair/run_e4.py fresh/e4
```

Native application output can contain sensitive test material. The integration suite saves structured observations and a unittest transcript. E4 stores redacted stdout and stderr plus per-trial JSON and JSONL. No test keys, database logs or passwords are needed as inputs.
