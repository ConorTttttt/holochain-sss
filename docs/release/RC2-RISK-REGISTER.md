# RC2 release risk register — Sprint 1 / G5

**Status:** Working register / NOT an accepted-risk sign-off. **Baseline:** `b80e39f1edf67cf3f69d553cc922ed4b2397ba9d`. Compiled 2026-11-10 from `docs/SECURITY.md`, `docs/ROADMAP.md`, `docs/ADVISORIES.md`, `docs/RELEASE_CHECKLIST.md`, verified CI evidence and issue tracking.

**Accountable triage owner:** @ConorTttttt on issue records. **Risk acceptance approver:** *not yet recorded*. Assign separate independent security reviewer before approval. **Next review:** next release gate/RC review; no calendar date committed.

**Decision policy:** An *open* issue is not an accepted risk. Technical/production blockers remain open even if excluded from the narrowly scoped experimental release. Public release remains **NO-GO** under the current checklist because of R01; production use remains **NO-GO** due to missing audit, storage key provisioning and other blockers.

| ID | Issue | Risk | Severity | Release disposition | Existing safeguard / status | Required next evidence |
|---|---|---|---|---|---|---|
| R01 | [#25](https://github.com/ConorTttttt/holochain-sss/issues/25) | Unexplained heap-corruption abort | P0 | Public experimental release blocked | Investigation open; cannot claim fix | No public release while checklist forbids it; require evidence + independent release decision |
| R02 | [#26](https://github.com/ConorTttttt/holochain-sss/issues/26) | Intermittent shutdown/dht worker failure | P1 | Verification/availability risk | Lifecycle barriers fail instead of concealing; keep failed test directories | Conductor repetition and failure diagnostics required |
| R03 | [#27](https://github.com/ConorTttttt/holochain-sss/issues/27) | Lost Holochain transport requests | P1 | Recovery liveness can be delayed | Durable outbox retry; offline scenarios tested historically | Trace and quantify; no unconditional liveness claim |
| R04 | [#28](https://github.com/ConorTttttt/holochain-sss/issues/28) | Holochain 0.7.1 transitively pinned advisories | P1 | Runtime network DoS/unsafe dependency exposure | 31 advisories reviewed; targeted Linux exposure analysis | No new unreviewed finding; reevaluate for deployment |
| R05 | [#29](https://github.com/ConorTttttt/holochain-sss/issues/29) | No protected production master key provider | P1 | Key theft if dev source used | No built-in fallback; feature flags and warnings | Experimental only; no production secrets |
| R06 | [#30](https://github.com/ConorTttttt/holochain-sss/issues/30) | Store backup rollback undetected | P1 | Stale shares/epochs or replay re-enabled | Documented limitation | Production deployment blocked until anti-rollback |
| R07 | [#31](https://github.com/ConorTttttt/holochain-sss/issues/31) | No forward secrecy for retained share ciphertext | P1 | Historical key compromise reveals old shares | Static keys with protocol binding; retained packets | Document threat; prevent production use |
| R08 | [#32](https://github.com/ConorTttttt/holochain-sss/issues/32) | Approval UX/out-of-band authorization missing | P1 | Social engineering & release of shares | Engine requires explicit approval; demos auto-approve | Production deployment blocked; user-facing verification needed |
| R09 | [#33](https://github.com/ConorTttttt/holochain-sss/issues/33) | Untrusted inbox/quarantine DoS | P1 | Legitimate delivery denied by quotas/spam | Per-sender and total quotas; bounded quarantine | Transport-layer admission needed |
| R10 | [#34](https://github.com/ConorTttttt/holochain-sss/issues/34) | Undefined deployment trust model | P1 | Conductor/sidecar privilege confusion | Native secrets separated from zomes | Document trusted IPC and deployment threat model |
| R11 | [#35](https://github.com/ConorTttttt/holochain-sss/issues/35) | Unzeroized vsss polynomial coefficients | P1 | Secret coefficient remnants in freed memory | Key zeroization elsewhere; no proof of upstream wipe | Upstream change and audit needed |
| R12 | [#36](https://github.com/ConorTttttt/holochain-sss/issues/36) | No independent security audit | P1 | Unknown protocol/crypto weaknesses | Experimental-only warnings | No production-security claim |
| R13 | [#6](https://github.com/ConorTttttt/holochain-sss/issues/6) | Conductors dispatch not on main | P1 | Verification cannot be run through Actions UI | SHA-pinned workflow proposed in review branch | Merge after review, or prove controlled manual run |
| R14 | [#1](https://github.com/ConorTttttt/holochain-sss/issues/1) | Independent change review still outstanding | P1 | Unreviewed security-sensitive changes could ship | Complete 27-row inventory | Require independent review signoff |
| R15 | [#4](https://github.com/ConorTttttt/holochain-sss/issues/4) | Full SHA-pinned verification evidence incomplete | P1 | Undetected conductor regression, missing bundle checksums | Fast CI run passed exact SHA | Collect conductor, whole-workspace Clippy, demos, hashes |
| R16 | [#3](https://github.com/ConorTttttt/holochain-sss/issues/3) | Candidate branch is mutable | P2 | Later unreviewed commit may be mistaken for frozen candidate | Procedural freeze to immutable full SHA | Recheck branch head and gate all changes |

| R17 | [#38](https://github.com/ConorTttttt/holochain-sss/issues/38) | Non-atomic share epoch rotation | P1 | Recovery loss if owner crashes mid-rotation | Old share deleted before new epoch fully activated | Two-phase activation and crash regression tests |
| R18 | [#39](https://github.com/ConorTttttt/holochain-sss/issues/39) | Changed-roster and threshold transition untested | P1 | Security/recoverability behavior unknown on key lifecycle transitions | Same-roster path tested; variants not tested separately | Test roster and threshold updates end to end |
| R19 | [#40](https://github.com/ConorTttttt/holochain-sss/issues/40) | No multi-host or long-duration validation | P2 | Unproven reliability outside a single machine | Scope documented | Cross-host soak and partition tests |
| R20 | [#41](https://github.com/ConorTttttt/holochain-sss/issues/41) | No formal private vulnerability disclosure channel | P1 | Slow/misdirected vulnerability response | README/SECURITY warn of experimental status | Implement private vulnerability reporting |
| R21 | [#42](https://github.com/ConorTttttt/holochain-sss/issues/42) | Repository visibility and prerelease policy undecided | P2 | Accidental public release against checklist | Private repo; explicit no-public-release note | Owner release scope decision before publishing |

## Explicitly unresolved questions and acceptance register

| Risk | Likelihood assessment | Impact | Risk-owner proposal | Accepted by | Acceptance date | Decision |
|---|---|---|---|---|---|---|
| R01 | Unknown / do not extrapolate from limited test counts | Unexplained heap-corruption abort | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R02 | Unknown / do not extrapolate from limited test counts | Intermittent shutdown/dht worker failure | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R03 | Unknown / do not extrapolate from limited test counts | Lost Holochain transport requests | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R04 | Unknown / do not extrapolate from limited test counts | Holochain 0.7.1 transitively pinned advisories | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R05 | Unknown / do not extrapolate from limited test counts | No protected production master key provider | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R06 | Unknown / do not extrapolate from limited test counts | Store backup rollback undetected | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R07 | Unknown / do not extrapolate from limited test counts | No forward secrecy for retained share ciphertext | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R08 | Unknown / do not extrapolate from limited test counts | Approval UX/out-of-band authorization missing | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R09 | Unknown / do not extrapolate from limited test counts | Untrusted inbox/quarantine DoS | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R10 | Unknown / do not extrapolate from limited test counts | Undefined deployment trust model | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R11 | Unknown / do not extrapolate from limited test counts | Unzeroized vsss polynomial coefficients | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R12 | Unknown / do not extrapolate from limited test counts | No independent security audit | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R13 | Unknown / do not extrapolate from limited test counts | Conductors dispatch not on main | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R14 | Unknown / do not extrapolate from limited test counts | Independent change review still outstanding | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R15 | Unknown / do not extrapolate from limited test counts | Full SHA-pinned verification evidence incomplete | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R16 | Unknown / do not extrapolate from limited test counts | Candidate branch is mutable | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |

| R17 | Unknown / do not infer from limited tests | Non-atomic share epoch rotation | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R18 | Unknown / do not infer from limited tests | Changed-roster and threshold transition untested | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R19 | Unknown / do not infer from limited tests | No multi-host or long-duration validation | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R20 | Unknown / do not infer from limited tests | No formal private vulnerability disclosure channel | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |
| R21 | Unknown / do not infer from limited tests | Repository visibility and prerelease policy undecided | @ConorTttttt | **Unassigned** | — | **Open — no acceptance** |

### Evidence boundaries

1. `docs/ADVISORIES.md` already labels some dependencies as accepted for **controlled private experimentation** (e.g. RUSTSEC-2026-0429). This register **does not re-approve** that decision or extend it to public or production use.
2. The 2026-11-02 `CI` run verifies the exact SHA's **fast** checks. It does not verify the heavy conductor suite or repeatability, nor does it prove a lack of security vulnerabilities.
3. A previous one-off crash was not reproduced after fixes; nonrecurrence is **not** identification or remediation.
4. Open questions in `docs/ROADMAP.md`: conductor workers after shutdown and unknown transport packet loss remain distinct issues.
5. This project explicitly prohibits protecting valuable keys, credentials, funds, or private data while experimental.
6. Before changing any experimental-release blocker disposition, record issuer, proposed mitigation, justification, reviewer approval, and updated security documentation. No implicit acceptance from issue assignment.

### Completeness checklist

- [x] All ten named production blockers in the current security document represented (some in issue #28; heap abort in #25).
- [x] Known release-process/verification blockers cross-linked.
- [ ] Independent owner and security review / formal accepted-risk decisions signed.
- [ ] Source-code review may uncover further risks; reconcile this list after G1 independent review.
- [ ] Confirm public visibility and publishing policy with release owner.
