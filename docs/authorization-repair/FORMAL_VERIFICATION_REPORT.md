# Verification of the repair models

The models are manual abstractions of the [repaired implementation](REPAIR_REPORT.md). All reported verdicts come from new runs. The [audit](../../proofs/authorization_repair/evidence/audit.json) reconciles parsed declarations, proof files, graphs, native results and command status. [Comparison data](../../proofs/authorization_repair/evidence/comparison.tsv) pair historical queries by configuration, name and type. A dash indicates no corresponding historical query.

## Tamarin

WSL TamarinVerify ran Tamarin 1.12.0 and Maude 3.5.1 with `--quit-on-warning`. Every final theory parsed, passed wellformedness checks and produced a proof file. Durations are elapsed wall time for each group, including parse, tool checks and parallel workers. Groups overlap.

| Group | Configurations | Queries | All-traces verified | Witnesses found | Existential queries with no trace | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [ACP](../../proofs/authorization_repair/evidence/acp/summary.json) | 8 | 128 | 72 | 25 | 31 | 420.70 s |
| [OTK](../../proofs/authorization_repair/evidence/otk-v2/summary.json) | 8 | 150 | 105 | 17 | 28 | 313.45 s |

No final universal property was falsified. The 59 falsified existential queries indicate absence of a trace under their respective assumptions. Some positive properties are vacuous in rejection controls. Positive and negative witnesses must be interpreted together.

### ACP

The original generator is `proofs/acp_tamarin/run_model.py`, specifically `generate` and `@SCAN_RULES@`. The [repair generator](../../proofs/authorization_repair/acp/generate.py) uses finite ordered matching pairs. Its independent evaluator supports the literals, UID-wide patterns and global wildcard used in the cases. The implementation scan now retains rank and budget together. The production matcher runs on the same inputs every time models are generated or verified. Observations and expected budgets appear only in queries. The initial budget is zero. The shared receiver and Provider predicates require a positive budget.

All 16 original lemma names and types remain per case. Observation constants track fresh observations, including the corrected D/A value. Of 64 historical queries, 10 outcomes changed, all for D/A. Agreement and three allow-before-event properties became true. Provider rejection became reachable. Receiver evaluation, release, ACT issue, chat acceptance and the denied-chat witness became unreachable. All eight evaluations are reachable. The allow-only and two specific-allow orders reach chat. D/A, reverse, deny-only, equal-score zero-first and unmatched cases reach Provider rejection. A receiver never reached after denial cannot by itself establish receiver correctness. The independent receiver tests supplement this model. Other wildcard forms are exercised only in Python. This single-sender model abstracts the legitimate grant path.

### OTK

The [repair theory](../../proofs/authorization_repair/otk/grants.spthy) extends the consolidated source-aligned model, which covers both the earlier `saga_otk_transfer.spthy` and implementation configurations. All 18 original consolidated lemma declarations and formulas are retained. Six new lemma declarations contribute 29 instantiated queries. All 121 historical names and types are paired. The earlier E1 and E2 inventories overlap. Their 69 and 79 rows map to the comparison table, with 6 and 7 changed outcomes respectively.

A fresh allocation identifier, two registered AIDs and PACs, a domain/version tag and the public key hash form a signed symbolic tuple. The sole receiver PAC is fixed. The Provider emits the OTK and signed tuple publicly. The transfer rule conveys both to C. The request rule permits C to submit them under C's own identity even though the patched honest client also checks the grant. The receiver matches the reconstructed context, verifies the signature under the initialized Provider key, then consumes a linear unused-key fact. The equality restriction interprets the signature verification result. It contains no issuance or acceptance correspondence. Setup uniqueness is inherited. Private endpoint facts represent authenticated TLS. Public visibility does not confer the ability to impersonate a registered TLS endpoint. Only the specified roles and transfer patterns are covered.

Seven of the original outcomes changed.

* In the positive case, the sender correspondence and distinct-key bound hold. The post-exhaustion transfer completion witness disappears. Both B and C complete with their own grants. A separate witness shows rejection followed by successful use by B.
* Under zero budget, sender correspondence and zero use hold. The previous first-use-without-issue witness disappears. Forwarding and local rejection remain reachable. Explicit dual denials reach policy rejection at both initial credit settings.
* In the zero-ACT-quota control, C also has zero contact budget and can no longer reach ACT issuance. The original C-specific witness is retained and falsified. The added B witness reaches ACT decryption and application rejection, and the backend exclusion still holds.

The OTK theory retains DH, a domain-separated symbolic KDF and ideal symmetric encryption. It covers the first ordinary request within the validity interval. Client decryption is a modeled client event. This theory does not prove TLS, concrete serialization, issuer compromise resistance, general adversarial client code, filesystem persistence, or full protocol secrecy.

## TLC

[Final TLC results](../../proofs/authorization_repair/evidence/tlc-final/summary.json) used TLC 2.19 from tla2tools 1.7.4, SANY 2.1 and Temurin 21.0.12.1. The 12 checks took 25.04 s. [SagaQuotaRepair](../../proofs/authorization_repair/act/SagaQuotaRepair.tla) merges ACheck and ADebit into AAdmit. The precondition and decrement occur in one transition. Sender check, send, debit, two balances, reply and fault transitions remain separate. Admission counts successful operations. Backend calls are separately counted. Exact receiver accounting strengthens the original clamped relationship.

| Result | Cases and interpretation |
| --- | --- |
| Completed state-space search | `concurrent_race` 279 distinct states, `mixed_structure` 2,260, `normal_single` 28, `response_abort` 52, `send_error` 32. All check both quota bounds and exact receiver accounting. |
| Supplementary counterexamples | `request_abort`, `request_abort_after_progress` and `request_abort_consumption` still violate endpoint accounting goals. The sender can debit after a send that the receiver never processes. |
| Four deliberate witness queries | The negated response-abort and send-error properties yield fault traces. The new `normal_witness` reaches two completed replies. `contended_witness` reaches one accepted request, one backend call and a competing rejection. |

The seven witness or counterexample runs stop at a reported invariant violation (exit 12). They do not establish exhaustive safety. Only the five completed searches support the stated bounded guarantees. The paper configuration uses two connections, one credit and at most one request per connection. No inference to arbitrary bounds, distributed stores, scheduler fairness or crash recovery is made. [Reviewed logs](../../proofs/authorization_repair/evidence/tlc-final/redactions.json) omit parser path prefixes only.

## Execution and diagnostics

From `proofs/authorization_repair` use fresh directories. Run Tamarin in Linux with Tamarin and Maude on PATH. The TLC commands use explicit Java and JAR paths. Use the pinned versions above.

```sh
python3 -B acp/generate.py
python3 -B run_tamarin.py fresh/acp --component acp
python3 -B run_tamarin.py fresh/otk --component otk
python3 -B run_tlc.py fresh/tlc-raw --java "$JAVA" --jar "$TLA_JAR"
python3 -B review_tlc.py fresh/tlc-raw fresh/tlc
python3 -B audit.py
```

The last command checks the packaged evidence against the archived source material. It does not overwrite evidence. Use the research repository with the original histories and summaries present. An initial development check hit the default derivation-check time limit. The final runs used 120 seconds for derivation checking and 420 seconds per process, without disabling checks. An intermediate OTK input put a preprocessor directive inside a rule. All eight parses failed before proof search. [Failed run](../../proofs/authorization_repair/evidence/otk/summary.json) retains the diagnostics and a hash-matched reconstruction of that input. The final file wraps entire rules. The earlier [TLC run](../../proofs/authorization_repair/evidence/tlc-reviewed/summary.json) is recorded separately and excluded from the final counts.
