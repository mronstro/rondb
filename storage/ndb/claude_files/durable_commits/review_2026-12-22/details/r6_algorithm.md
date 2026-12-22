# r6: the transaction algorithm of RONDB-1150, refereed as a protocol

Read only. No build, no test and no TLC run was done; every "CONFIRMED" below
means confirmed by reading the code path end to end, not by running it.
Paths are relative to the repository root.
`K/` = `storage/ndb/src/kernel/blocks/`, `D/` = `storage/ndb/claude_files/durable_commits/`.
Line numbers are those of the working tree today.

## 0. Verdict

| Guarantee | Verdict | Under which assumptions |
|---|---|---|
| G1 acked commits survive | Proved for ordinary writes, **if** every node that starts and is not stale was live in TC's view when T committed ("the staleness lemma", §3.2). The lemma is **false** in finding F1 (president dies between its own and the others' COMMIT_FAILREQ), and G1 also fails for an ordinary T that updates a row a dirty write inserted (F2) | truthful persistence; phase 2 runs (F4) |
| G2 whole and closed | Same lemma. Atomicity ("all or none") is proved for any set of starting nodes, by the count rule; the closure under dependencies holds except on dirty writes | as G1 |
| G3 replicas identical | Proved under the lemma and truthful media. Nothing checks it at restart: a lost or corrupt line in one log part gives diverging replicas with no message (F3) | no silent media loss |
| G4 cost | Correct in kind; the text still says two persists per replica (one since revision 15) | |

The core (C, lazy K, L, A, step A, step B hit, count rule) is sound; I found no
hole in it. The weak part is the **evidence about nodes that are absent**: the
node-failure file and the restart's choice of nodes. The TLA+ model makes that
part atomic and global, so it cannot see F1.

---

## 1. Findings, most severe first

### F1. The record of a failure that was confirmed to a president is merged into, or taken back with, the next failure round. CONFIRMED (by reading). Severity: data loss of acknowledged commits; with 3 or more node groups also a half-applied transaction

**Location.** `K/qmgr/QmgrMain.cpp` `recordNodeFailures()` 8182-8216,
`retractNodeFailures()` 10239-10274 (called from `stateArbitCrash()`),
`execPRES_TOCONF()` 8633-8658, `sendCommitFailReq()` 8303-8342,
`execCOMMIT_FAILREQ()` 8436-8439; `K/qmgr/NodeFailFile.hpp:426` `outlived()`.

Decisive lines:
```cpp
// recordNodeFailures(): every node of the new round, also one that an
// earlier, unresolved round recorded, gets the new seq in the same slot
const Uint64 seq = ++c_nodeFailSeq;
if (c_nodeFailPendingSeq == 0) c_nodeFailPendingSeq = seq;
... if (latest(...) && r.seq >= c_nodeFailPendingSeq) slot = 1 - slot;
r.seq = seq;
// outlived(): X is stale only if a peer's latest failure is later
if (!latest(base, peer, &p, &slot) || p.gciHi <= v.restorableGci ||
    p.seq > r.seq) return true;
```
`c_nodeFailPendingSeq` is cleared only by this node's own COMMIT_FAILREQ (8438).

**Scenario.** Two node groups, two replicas: NG0 = {1, 2}, NG1 = {3, 4};
president and DIH master is node 2; durable commits on, restorable GCI R.
1. Node 1 fails. President 2 sends PREP_FAILREQ({1}). Nodes 2, 3, 4 record
   "1 failed", seq s, and send PREP_FAILCONF. NG1 is whole, so
   `handleArbitCheck()` gives Win and `sendCommitFailReq()` runs on node 2.
2. Node 2 handles its own COMMIT_FAILREQ; those to 3 and 4 do not arrive
   (node 2 loses power, or its links to 3 and 4 are cut while its link to the
   API is not). On node 2 UNBLOCK_COMMIT_ORD (8425) releases the queued
   DIVERIFYREQs and NODE_FAILREP(1) lets TC finish the transactions that
   waited for node 1. A T with rows only in NG0, TC on node 2, now commits on
   node 2 alone, completes and is acknowledged.
3. Nodes 3 and 4 declare 2 failed. The new president, 3, has
   `ccommitFailedNodes` = {1}, asks with PRES_TOREQ, finds that no live node
   has the commit (`ctoFailureNr > ccommitFailureNr` is false), and starts a new
   round for {1, 2}. `recordNodeFailures({1,2})` rewrites the record of 1 with
   **the same seq as that of 2**: the order "1 before 2" is lost.
4. NG0 is gone: LoseGroups -> ARBIT_CRASH -> `stateArbitCrash()` ->
   `retractNodeFailures()` zeroes both records on 3. Node 4 becomes president
   and does the same.
5. Node 2's machine does not come back. Nodes 1, 3, 4 start. NG1 is whole, so
   X6.9's rule is met (`check_startup()` 2578, `trySystemRestart()`). No record
   of 1: not stale, and its last completed GCI is R. Phase 2 runs, node 1 counts
   0 for T, T has no COMMIT on any starting node. **T is lost, silently.**

If 3 and 4 lose power in step 4 before the zeroing, the merged records give the
same result, as `p.seq > r.seq` is false: fixing the retraction alone is not
enough. If step 3 does not happen (3 and 4 die with seq s only), the
restart is safe: node 2 has no record, so node 1 is stale.

With three or more node groups the effect can be a half-applied T: node 5
(NG2 = {5, 6}) got the COMMIT_FAILREQ too, T has rows in NG0 (node 2) and NG2
(5 and 6). Then 2 and 5 die and stay away. Node 6 has T's COMMIT and COMPLETE
though it never got COMMIT_FAILREQ itself. The restart with 1, 3, 4, 6 applies T
on NG2 and not on NG0.

**Window.** The transactions that waited for node 1 are acknowledged within
microseconds of NODE_FAILREP on node 2, so the window is not empty even when
node 2 dies at once. If node 2 lives on, cut off from 3 and 4, it commits until
its next GCP_PREPARE blocks it (`cgckptflag`; a master cannot finish a GCP
without 3 and 4), or until it declares them failed. The length of that window is
inferred, not measured.

**Why no guard stops it.**
- X6.9's argument (plan §5.5, `check_startup()` comment) is "a node of the whole
  node group ran at every node failure after which the cluster committed, and
  recorded it". True, but the record is afterwards rewritten or removed.
- The comment at `retractNodeFailures()` says the node "committed nothing
  without those nodes". True for this node, not for the president that had its
  PREP_FAILCONF.
- If node 2 takes part in the restart its own file has the committed record: safe.
- If any **live** node got COMMIT_FAILREQ, the new president commits the old
  round separately (`execPRES_TOCONF()` 8633-8645, or 8923-8941 when it is the
  president itself): safe.
- `ndb_redo_pmem_durable_retract` / error insert 994 covers several rounds of one
  president, not a president that dies.

**Fix (small).** When the president fails while records are pending, those
records are evidence from then on: never rewritten, never taken back.
```cpp
// Qmgr.hpp, beside c_nodeFailPendingNodes
NdbNodeBitmask c_nodeFailKeepNodes;  // confirmed to a president that failed

// failReport(), where failedNodePtr.i == cpresident is found (8863)
if (president_failed) {
  /* It had our PREP_FAILCONF and may have committed the failure alone */
  c_nodeFailKeepNodes.bitOR(c_nodeFailPendingNodes);
  c_nodeFailPendingNodes.clear();
  c_nodeFailPendingSeq = 0;
}
// recordNodeFailures(), first in the loop
if (c_nodeFailKeepNodes.get(nodeId)) continue;  // keeps its earlier seq
// and only the nodes recorded now become pending
// execCOMMIT_FAILREQ(), beside 8438
c_nodeFailKeepNodes.bitANDC(ccommitFailedNodes);
```
(`c_nodeFailPendingNodes.bitOR(nodes)` at 8214 must then leave the kept nodes
out.) A split where each side has its own president still retracts, as the
losing side's president did not fail in its own view of the pending round.
A restart of every node stays possible: 1 is stale, 2 is not. The cost is that a
restart without node 2 waits, which is right, as nobody else can know.

**Test (new).** Give the disabled stub in `sendCommitFailReq()` (8322,
`false && ERROR_INSERTED(935)`) a number of its own: the president sends
COMMIT_FAILREQ to itself only and stops 200 ms later. Four nodes; write NG0-only
rows with TC on the president in between; then restart the other three. Expect:
the restart waits for the fourth node; today: it starts and the rows are gone.
Also the model extension M1 in §5, which should show it in seconds.

### F2. An acknowledged ordinary transaction is lost when it updates a row that a dirty write inserted in the tail. CONFIRMED (by reading). Severity: data loss (needs dirty writes)

**Location.** `K/dblqh/DblqhMain.cpp:42454` `logLqhkeyrefLab()`; phase 2 skips
the dirty write at 41312-41355 (a COMMIT without `CF_DURABLE`).

**Scenario.** After the last GCP save, dirty write D inserts row k (Rondis `INCR`
with `DirtyINCRDECR=true`, `storage/ndb/src/rondis/src/db_operations.cc:2558`, or
an NDB API `OO_DIRTY_FLAG` / `dirtyWrite()`). D commits at prepare time. T2, an
ordinary durable transaction, writes k; as the row exists, LQH logs it as
ZUPDATE. T2 is acknowledged. All nodes crash. Phase 2 skips D and commits T2:
the UPDATE of a missing row gives 626, and
```cpp
case ZUPDATE: case ZDELETE:
  if (unlikely(errorCode != ZNO_TUPLE_FOUND)) goto error;
  break;              // no message, no counter
```
**T2 is counted as committed and k does not exist.** If D updated an existing row
instead and T2 updated other columns, T2 is applied to the old base (closure).

**Why no guard.** Plan §5.6 and DI-1 say a dirty write may be lost ("best
effort"); neither they nor §1 say that later *ordinary* transactions on the row
can be. The model checks G1 for t1, t2 but its td writes b and only t1 depends
on it; the model has no notion of a replay that fails. The tolerance exists for
phase 1, where an LCP can be newer than the log. In phase 2 the fragments are
exactly at R, so 626 (UPDATE, DELETE) and 630/899 (INSERT) can only mean
that closure is broken.

**Fix.** In order of preference:
1. Phase 2 must not be silent: in `logLqhkeyrefLab()`, when the part is in its tail
   phase (`m_tail_phase`), count the refusal and log table, fragment, transid and
   error (first 100). This is also a free run-time check of G2 for every other
   bug. Stop instead of warn if the tail held no COMMIT without `CF_DURABLE`.
2. DI-1's other variant: TC turns a dirty write into a normal one while durable
   commits are on. It removes the class.
3. At least the text: §1 G1/G2 and the documentation of `DirtyINCRDECR`.

**Test (new).** NDB API: freeze GCP save, dirtyWrite insert of k, normal write of k,
crash all nodes, expect k. Fails today.

### F3. A lost or corrupt line in the tail of one log part is taken for the end of the log; the other replicas commit what this node lacks, unnoticed. CONFIRMED that no check exists (by reading); it needs a media fault or a device that loses acknowledged writes without raising its dirty-shutdown count. Severity: replicas diverge (G3), or acknowledged commits aborted on every replica

**Location.** `K/dblqh/PmemRedoScan.cpp:176` `findEnd()` (E = first invalid record);
`K/dblqh/PmemRedoTail.cpp:347`:
```cpp
return e.hit || fallbackCommits(e, srNodes, noSrNodes, nodeGroup);
```
A hit commits T with no look at the counts, though `redoTailNextVerdict()` has them
and prints them (first 100 per LDM).

**Scenario.** Node X (NG0) has a bad line at position p of one part, after R. X's
part ends at p. Y holds everything.
- T's COMMIT after p on X, COMPLETE on Y: Y applies T in step A and never reports
  it; X knows nothing of T. The node is not stale. X and Y differ, no message.
- T's COMPLETE not yet on any starting log: X counts 0, Y counts 1, so T is
  aborted **on Y too**. One bad line on one replica takes acknowledged commits
  from the healthy one.

`last.validAfterDrop` (`DblqhPmemRedo.cpp:1326`) sees only a whole later mbyte. A
valid record after E inside the mbyte is legal after a crash (E11), so the
scan alone cannot tell. E11's "the REDO is always recoverable ... everything
before E is a valid log" is right, but its conclusion "nothing after the first bad
record was acknowledged" is an assumption on the device.

**Fix (small, also a permanent check of the lemma).** Every node of a node group
must execute the same set of COMMITs in phase 2. Let each worker sum a 64-bit
hash of (transid, GCI64, tableId, fragId, key hash) over the COMMITs it executes
in steps A and C, and a count; send both in START_RECCONF, which already
carries G'; let `execSTART_RECCONF()` (`K/dbdih/DbdihMain.cpp`) compare them
within each node group and stop with the node ids and counts when they
differ. Leave the operation type out of the hash (a TTL ZWRITE differs between
primary and backup). The operator then starts the node with the lower count with
`--initial`. **Test:** an error insert that ends one part's tail early.

### F4. When phase 2 cannot run, the restart goes to R with one warning in the log. CONFIRMED code, reachability PLAUSIBLE. Severity: silent loss of acknowledged commits

**Location.** `K/dbdih/DbdihMain.cpp:590` `srDurableParams()`, message at 22187-22203
("durable commits after it are lost, as phase 2 does not run").
Three of the reasons mean acknowledged commits are thrown away although the logs
hold them: a node "runs a version without durable commits" or "has
RedoLogMode=file"; a starting node is below R; a replica needs another node's REDO
(`m_sr_tail_own_log`). I believe the last two cannot happen now (every SR node is
at R, and a replica's own last log interval covers its LCP), which is a reason to
make them stops: a silent fallback hides the bug that made them happen.
`impl_next_steps.md` 1893-1905 admits the first and says it cannot happen in practice for RedoLogMode
(a change needs an initial node restart, which is refused); a downgraded node is left.
It contradicts plan §2.2 ("The SR itself still runs phase 2 on the durable
tail, because the mode recorded in the sysfile governs the tail").
**Fix.** `progError(NDBD_EXIT_SR_RESTARTCONFLICT)` with the reason for these
three when `g != 0 && R + 1 >= g`; keep the warning for "below g - 1".
What would settle reachability: a restart of a cluster after one node was
downgraded, and a run with 7072 counting how often `m_sr_tail_own_log` clears.

### F5. The API node-id hold-back is per data node and is lost in that node's restart. PLAUSIBLE. Severity: cluster cannot start, or a wrong verdict; very unlikely
`nodeRec[].m_api_fail_gci` lives in memory (`QmgrInit.cpp:81`, set at
`QmgrMain.cpp:6093`, used at 6975). An API process P (node id a) dies in GCI X within
seconds of its own start; data node A was not connected to it or is just
finishing a node restart; the new process of node id a is accepted by A at
once, while B holds it back, and starts its transids at 0 with TC on A.
Both processes' transactions are in one tail with one transid. Phase 2 stops on
"two COMMITs of a transaction in the durable tail differ in GCI or opCount"
(`DblqhPmemRedo.cpp:1646`) or merges them when both agree.
It needs an API process that lives for less than the tail and a crash of all
nodes within the same seconds. Settle by checking which nodes an API connects to
before its first transaction. Cheap fix: a node that reaches `started` sets
`m_api_fail_gci` of every API id not connected to the current GCI.

---

## 2. The protocol in my own words

T has `opCount` logged, non-dirty writes; each op has one row, whose replicas are
all the nodes of one node group.

1. **Prepare.** Primary, then backups, take the row lock and write a PREPARE
   (unfenced). TC counts each logged write. Evidence of PREPARE: none.
2. **GCI.** With all ops prepared TC asks DIH for a GCI (DIVERIFY). It is refused
   between GCP_PREPARE and GCP_COMMIT and from PREP_FAILREQ to COMMIT_FAILREQ. If
   GCI >= g, T is durable and its ack is late.
3. **Commit.** COMMIT(transid, GCI64, opCount, durable) goes to every replica. Each
   writes a COMMIT record, **fences** (which covers all earlier records of that
   log part), then answers or passes on. Evidence of a persistent COMMIT record:
   TC decided commit; this replica can redo this op.
4. **Commit point.** The moment the last live replica of the last op has a
   persistent COMMIT. No message marks it; TC learns it later.
5. **Complete.** Only after every COMMITTED, TC sends COMPLETE. Each replica writes
   a COMPLETE record (**no fence**), then makes the row visible and releases
   the lock, then answers. Evidence of a COMPLETE record: every replica that was live
   in TC's view had a persistent COMMIT for every op of T.
6. **Ack** after the last COMPLETED. Evidence of an ack or a visible row: the
   commit point was passed, nothing about COMPLETE records.
7. **Participant failure.** Survivors record it persistently before the president may
   commit the failure; then TC finishes T on the replicas left. T is never aborted after
   its commit decision.
8. **TC failure.** A new TC collects the ops. All prepared: abort. Some committed: send
   COMMIT to the rest (with opCount from any reported op), complete, ack.
9. **Restart, who.** Nodes at R, minus the stale ones (recorded as failed after R and
   outlived by a peer, or unsafe shutdown). Needs a whole node group among the
   starters and one non-stale node per node group.
10. **Restart, phase 1.** Every part to R.
11. **Step A.** Per log part, in order: queue T's COMMITs, execute at T's first COMPLETE.
12. **Step B.** Nodes exchange the T left in some queue ("in doubt"), with
    per-node COMMIT counts; each rescans its parts and reports a T with a COMPLETE
    ("hit").
13. **Step C.** In-doubt T commits on a hit, or if in each node group all SR nodes have the
    same count and the counts of the groups add up to opCount. Else invalidate.
14. **Phase 3/4.** Write G' to the logs, then to the sysfiles; new GCIs start above G'.

### 2.1 Assumptions

Status: **code** (enforced, where), **model** (checked by TLC per README, not rerun),
**plan** (argued), **assumed** (only relied on).

| # | Assumption | Status |
|---|---|---|
| A1 | Fail-stop nodes; no byzantine state; a node declared dead stops | assumed; a node cut off keeps running for a while: F1. In the model `alive` is global |
| A2 | A fence makes every earlier record of the part persistent | code (`redoPersistOp()`, `redoCheckPersisted()` before `localCommitLab()`); the device's part is assumed, the dirty-shutdown count is the only witness |
| A3 | Truthful unsafe-shutdown report | assumed; plan §9 risk 9 says verify per device |
| A4 | Signals FIFO per pair of block instances, lost only when a node dies | assumed (NDB); used for DONE after hits, COMPLETE after COMMIT |
| A5 | One fragment, one log part, the same on every path of the op | code (`m_log_part_ptr_p`) |
| A6 | All replicas of an op are in one node group; each node of it holds every fragment of it | assumed (NDB distribution); the count rule fails without it |
| A7 | TC sends COMPLETE only after every COMMITTED of every live replica | code (`complete010Lab`), model |
| A8 | C: COMMIT fenced before anything is sent | code (`DblqhMain.cpp:16143-16166`, `redoCheckPersisted()`), model |
| A9 | K: COMPLETE written before visibility | code (15813-15817, 15954-15963), model |
| A10 | L: primary commits locally at COMPLETE; read locks too | code (`redoLocalCommitAtComplete()`, 16169, 15833, 15975); model for writes only |
| A11 | A: ack after the last COMPLETED | code (`DbtcMain.cpp:8569-8577` sets TF_LATE_COMMIT; takeover ack in `check_finished_complete_handling`), model |
| A12 | opCount identical and right in each COMMIT | code (`DbtcMain.cpp:7868`, 15186-15198 checks it at takeover); `TAIL_MISMATCH` stops a restart with two values. Model: always right by construction |
| A13 | No abort after the commit decision | code (rule F gone), model |
| A14 | Transid unique in the tail | code (DI-2 rescan rule `DblqhPmemRedo.cpp:2033-2047`; hold-back `QmgrMain.cpp:6093`, 6975), gap F5. DBUTIL restarts its transids at 0 at a data-node start (`DbUtil.cpp:388`), harmless as a node restart spans several GCP saves |
| A15 | Failure recorded before anyone commits without the node | code (`QmgrMain.cpp:7983` before PREP_FAILCONF; commits blocked at 7779), model (atomic) |
| A16 | **The records survive until a restart needs them** | assumed; **false**: F1 |
| A17 | A whole node group among the starters includes a witness of every failure after R | plan §5.5; depends on A16 |
| A18 | A non-stale SR node was live in TC's view for every T past its commit point | plan (implicit, never stated); = A3 + A15 + A16 + A17 + A19 |
| A19 | A node that joined by node restart logs every op of GCI > R once it counts as an SR node | code: GCP_SAVEREF until its first LCP is done (`DblqhMain.cpp:35423`, 35487), and an activation waits for ops not logged (`scanTcConnectLab()` 33092, `startGci = cnewestGci + 1`). Not in the model |
| A20 | Phase 2 only with R >= g - 1, records with GCI >= g | code (`DbdihMain.cpp:612`, `DblqhPmemRedo.cpp:1638`); not in the model |
| A21 | GCI(T2) >= GCI(T1) when T2 depends on T1 | plan §6.1, stock NDB; not in the model |
| A22 | No dirty writes on rows that ordinary transactions use | **not stated**: F2 |
| A23 | Schema of the tail replayable | code (schema-version check, dropped tables skipped alike on all nodes) |
| A24 | The restart's node set and node groups are the same on every node | code (START_RECREQ); G' cross-checked in `execSTART_RECCONF()` |
| A25 | Invalidation flags persistent before G' | code (fence at the end of round 0); model for the same node set |

---

## 3. The proofs, step by step

### 3.1 The count rule, forward

Let k_g be the number of T's ops in node group g, so sum of k_g = opCount. Let c(n)
be T's durable tail COMMITs on SR node n.
- (i) c(n) <= k_g: each op writes at most one durable COMMIT per node.
- (ii) equal counts: c(n) = c_g for all SR nodes n of g.
- (iii) sum of c_g = opCount = sum of k_g; with (i) every c_g = k_g.
- So each SR node has a COMMIT for every op of its node group, and by C and A5 its
  PREPARE. **Every SR replica can redo all of T. Proved.**

Exact preconditions: A5, A6, A8, A12, A14; at most one durable COMMIT per op
and node (holds: a takeover sends COMMITREQ only to Prepared ops); the node
group map of the time of T (an online-added group has its own fragments;
each reorg copy op and each fully replicated copy is an op of its own, inside
one node group, counted at LQHKEYCONF); every group with k_g > 0 has an SR node
(D4), else the sum falls short and T aborts, which would be a loss but never a
half T. Nodes without a node group count 0 and add 0.

- **1 replica:** (ii) is empty, (iii) suffices. X6.9 then needs one node group whole
  and one node of each, so every node.
- **3, 4 replicas:** same proof; nothing in it uses 2.
- **Partial restart:** same proof over the starting nodes.
- **T executed in step A in some part:** its COMMITs there are not counted (the queue
  is gone), so the rule may fail; but that part has a COMPLETE after a tail COMMIT of T,
  so the rescan always gives a hit. The code even stops if a part has both
  (2053-2059). Verdicts from different rules cannot differ: all inputs are global.

### 3.2 The count rule, reverse, and the missing lemma

Claim: T visible or acknowledged implies that T is applied by every allowed restart.
- Visible or acked => TC sent COMPLETE => every replica **live in TC's view** has a
  persistent COMMIT (A7, A8).
- Need: every SR node that holds a replica of T was live in TC's view.
  This is A18. Plan §5.6 writes "every live replica" and then "a COMMIT on every
  starting replica that is not stale" and never proves the step between.
- **Lemma (to add to the plan).** Let n be an SR node, not stale, with
  lastCompletedGCI = R, and T with GCI > R past its commit point. Then n was live
  in the view of T's TC. Proof attempt: else some TC had handled NODE_FAILREP(n) for
  a failure after R (A19 excludes that n was still starting). So a
  president committed it, so every node live then recorded it (A15). By WholeGroup some
  starter w is in a group with all its nodes starting; the last of them to run was live
  then, so it holds the record, **if it was neither rewritten nor removed (A16)**. It says
  "outlived" if a peer of n ran on after n, which is so since T committed on n's
  fragments without n. So n is stale. Contradiction.
- F1 breaks A16. F1's fix restores it. After the fix I see no other hole:
  - *One survivor learned of the failure and another did not:* if a live node has the
    commit, the new president completes it (`execPRES_TOCONF()`). If only dead
    nodes had it, kept records make n stale.
  - *A node group lost one node at a time:* seq order gives the last one; right.
  - *Joint failure:* same seq, none outlives another; right, as nothing ran on that
    group in between.
  - *Loser of an arbitration:* the president of the losing side retracts; other losers keep
    their records, which can only cause refusals (impl_next_steps, X6.3, last
    lines, admits it).

### 3.3 §6 with a lazy COMPLETE

- **Step 1 (fact 2)** survives revision 15: T2's COMMIT(r) is fenced after T1's
  COMPLETE(r) was written to the same part, and the end of log is a prefix, so
  "T2's COMMIT is there" implies "T1's COMPLETE is there".
- **Step 2** holds: T1 runs at its first COMPLETE, at or before COMPLETE(r), which is
  before COMMIT(r) of T2.
- **Step 3** holds and gives `NoSharedRowInDoubt`.
- **Closure for overwrites** holds per part; T1 is then a hit everywhere.
- Fact 2 on the other paths: parallel COMPLETEREQ, takeover COMPLETEREQ, several
  ops on one row (one COMPLETE per op, local commit after it), `AC_NR_COPY` (commits
  at COMMIT, but on a node that is not an SR node by A19): all write
  COMPLETE before the lock goes. An op on a no-logging table has no records at all; such
  tables are emptied, so data read from them is outside G2.

### 3.4 Closure for reads

- Every read mode sees T only after a local commit, so after a COMPLETE, so after the commit
  point: committed reads on the primary (L) and on a backup, locking reads,
  the lock-free base read of a unique index (gets an error in the window).
- A reader that only acked its client and wrote nothing is covered, as the
  writer survives by itself (`VisibleStays`); the reader needs no record.
- A reader whose own writes are in another log part: the same argument; no order between
  parts is needed.
- Anti-dependency (T2 overwrites what T1 read): T1's read lock is held to COMPLETE;
  if T2 survives and T1 does not, T1 was not acked and nobody saw it. Serial order is kept.
- Exception: dirty writes (F2).

### 3.5 Row-id reuse across keys

A row id freed by T1's DELETE is free only after T1's local commit, so after
its COMPLETE in that part; T2's INSERT into it is prepared after that. Fact 2 then
covers it exactly as for one key. Two ops in step C share no row id either.

### 3.6 "The same answer every time"

- Same node set: holds (flags only on COMMITs of T that already failed).
- **Different node set in the rerun: false as written.** T with a COMMIT on every
  node but n1 aborts with n1 in the restart and commits in a rerun without n1.
  Harmless: such a T was never past its commit point, so nobody saw it, and the
  first restart ended before anybody could. If some flags were stored the counts
  differ and T aborts again. The text and `Repeatable` should say "same node set, or T
  unseen".
- A crash in the middle of COPY_GCIREQ(RESTART_DURABLE) is safe: every log part has
  COMPLETED_GCI(G') first, and `NdbcntrMain.cpp` 2570-2581 raises a node's last GCI to what the
  master's sysfile says of it. If only nodes with R start, phase 2 runs again.

---

## 4. Model fidelity

What the 26 configurations check is what README says (I read each `.cfg`: the invariants
listed are switched on, `NoLqhCrash` is left out where README says so). The
controls (`MC_lazy_nofallback`, `MC_lazy_joint_fail_old`, `MC_no_di2`) show that the main
invariants are not vacuous, per README's reports.

### 4.1 Action by action

| Action | Code | Difference that could hide an error |
|---|---|---|
| `Prepare`, `PrepareAbort` | LQHKEYREQ chain | abort is one atomic step on all nodes; no reads, no read locks |
| `StartCommit` | DIVERIFYCONF, `commit020Lab` | no GCI; no commit blocking during a failure round |
| `DeliverCommit` | `execCOMMIT`, `commitReqLab` | faithful. A replica passes on along `alive` |
| `CommitPhaseDone`, `CompletePhaseDone` | TC counts signals | TC sees the replicas' states and `alive` at once: no late COMMITTED from a dead node |
| `DeliverComplete` | `execCOMPLETE` | faithful; the comment (288) is stale for `LazyComplete` |
| `FailReaction` | `toCommitHandlingLab` etc. | faithful enough |
| `NodeFail` | FAIL_REP, PREP_FAILREQ, PREP_FAILCONF, arbitration, COMMIT_FAILREQ, NODE_FAILREP | **one atomic step**: all survivors record, and every TC changes view, at once; no president, no retraction, no node that runs on cut off. Hides F1 |
| `NodeFailLast` | Lose -> ARBIT_CRASH | records and stops; the code also **retracts** (president) |
| `NodeFailJoint` | one round for several nodes | leaves a live node in every group, so no group lost at once |
| `TakeoverScan/Decide`, `TO*` | X4.9 | the takeover TC never fails |
| `DirtyWrite` | `doWritePrepareLog` | writes a `CPF_SELF` COMPLETE that the code no longer writes |
| `Phase2` | X5.3-X5.5 | pure function; replay never fails (hides F2); invalidated COMMITs count for DI-2, not in the code (harmless) |
| `CrashLogs` | E11 | cuts never below the last fence (hides F3, by design) |

### 4.2 Gaps by risk

1. **The failure round** (president, subset of COMMIT_FAILREQ, retraction, merge). F1. README's
   "Not in the model" does not name it.
2. **The code's real rule set is never checked together.** `GroupLoss` and
   `FullRestartAllowed` run with `WholeGroup = FALSE`; `JointFail` and `WholeGroup` run
   without `GroupLoss` and without `FullRestartAllowed`. If `SRStarts` is empty
   in a state, every restart invariant is true there; only `FullRestartAllowed`
   would tell.
3. **One op per node group per transaction**, so all counts are 0 or 1: "equal counts, sum =
   opCount" is never told apart from "every node has a COMMIT".
4. **One log part per node**: "executed by step A in one part, in doubt in
   another of the same node", per-node sums over parts, and hits from the own node
   are never reached.
5. **Rerun with another node set** (§3.6).
6. **Node restart**: no node ever comes back, so A19 and "fails, returns, fails again"
   (records of an earlier life, two slots) are unchecked.
7. **Two replicas, two node groups.**
8. GCIs, g, R, G': the activation rule and `gciHi <= R` obsolescence of records.
9. Reads and read locks (argued, §3.4).
10. Unsafe shutdown and media loss: stated as an assumption.
11. `CompleteExcludesAbort` is vacuous with `RuleF = FALSE` (17 of the 20 files that list it);
    `Repeatable` runs only with one failure and a full restart.

---

## 5. Proposed model extensions, smallest first

Not run by me. Run from `D/tla`:
```
cd storage/ndb/claude_files/durable_commits/tla
./run_tlc.sh MC_lazy_president.cfg MC_lazy_president_keep.cfg MC_lazy_all.cfg \
             MC_lazy_three_rows.cfg MC_lazy_rerun_other.cfg
```
New switches are **definitions** in `DurableCommits.tla`, overridden with `<-` in the new
`.cfg` files only, so the 26 existing files stay as they are.
In `MC.tla`: `MCTrue == TRUE`.

### M1. A president that commits a failure alone (gap 1, F1)
```tla
\* Definitions, not CONSTANTS: overridden in a cfg by  PresidentDies <- MCTrue
PresidentDies == FALSE  \* the president may commit a failure alone, then die
KeepUncertain == FALSE  \* the fix: records confirmed to it are kept as they are

VARIABLES ..., split    \* "no", or the president that alone has committed the
                        \* latest failure and is cut off from the others
failVars == <<alive, failCount, nfRec, split>>
\* Init: /\ split = "no"      TypeOK: /\ split \in Nodes \cup {"no"}

\* While split = y only what runs on y alone goes on
Runs(t) ==
    \/ split = "no"
    \/ /\ TC[t] = split
       /\ \A r \in TxnRows[t] : RowNodes(r) \cap alive \subseteq {split}

\* x fails; all survivors record it and confirm to y; only y commits it
NodeFailSplit(x, y) ==
    /\ PresidentDies
    /\ split = "no"
    /\ failCount + 2 <= MaxFailures
    /\ y \in alive \ {x}
    /\ NodeFail(x)
    /\ split' = y

\* y dies too. No node left has the commit, so the new president prepares x and
\* y in one round: x's record is written again with y's number, and when y
\* was the last of its node group both records are taken back and all stop.
PresidentFail ==
    /\ split # "no"
    /\ LET y == split
           k == failCount
           left == alive \ {y}
           lost == ~\E z \in left : NG[z] = NG[y]
           old(n) == {p \in nfRec[n] : p[2] # k}
           cur(n) == {p \in nfRec[n] : p[2] = k}
           new(n) == CASE KeepUncertain /\ lost  -> nfRec[n]
                       [] KeepUncertain /\ ~lost -> nfRec[n] \cup {<<y, k + 1>>}
                       [] ~KeepUncertain /\ lost -> old(n)
                       [] OTHER -> old(n) \cup {<<p[1], k + 1>> : p \in cur(n)}
                                          \cup {<<y, k + 1>>}
       IN /\ nfRec' = [n \in Nodes |-> IF n \in left THEN new(n) ELSE nfRec[n]]
          /\ alive' = IF lost THEN {} ELSE left
          /\ failCount' = k + 1
          /\ msgs' = IF lost THEN {} ELSE {m \in msgs : m.to # y}
          /\ tcState' = [t \in Txns |->
                           IF TC[t] = y /\ tcState[t] \in Active
                           THEN (IF t \in Dirty THEN "lost" ELSE "takeover")
                           ELSE tcState[t]]
    /\ split' = "no"
    /\ UNCHANGED <<path, seenFail, rep, lock, hist, abortRel, learnedBy, vis,
                   api, logVars, toVars, lqhCrash>>
```
In `Next`: put `Runs(t) /\` before the actions on t and `Runs(m.txn) /\` before those on m;
the failure lines become
```tla
    \/ /\ split = "no"
       /\ UNCHANGED split
       /\ \/ \E x \in Nodes : NodeFail(x) \/ NodeFailLast(x)
          \/ \E X \in SUBSET Nodes : NodeFailJoint(X)
    \/ \E x, y \in Nodes : NodeFailSplit(x, y)
    \/ PresidentFail
```
`MC_lazy_president.cfg` = `MC_lazy_joint_fail.cfg` with `JointFail = FALSE`, plus
`PresidentDies <- MCTrue`, INVARIANTS `TypeOK G1`. **Expected: G1 violated.** Trace: n1
fails, n2 alone commits it, t2 (row a, TC n2) prepares, commits, completes and is
acked on n2, n2 fails, records gone, restart of {n1, n3, n4}.
`MC_lazy_president_keep.cfg`: also `KeepUncertain <- MCTrue`, all invariants of
`MC_lazy_joint_fail.cfg` and `FullRestartAllowed`. **Expected: no error.**

### M2. The code's rule set in one run (gap 2)
`MC_lazy_all.cfg` = `MC_lazy_joint_fail.cfg` with `GroupLoss = TRUE`, `JointFail = TRUE`,
`WholeGroup = TRUE`, `RefinedStale = TRUE`, and `FullRestartAllowed` added.
**Expected: no error.** README reports 5 min 38 s and 7 min 53 s for the two it
combines. Then add `FullRestartAllowed` to every configuration without rule F.

### M3. Counts above 1 (gap 3)
```tla
\* MC.tla: t1 writes two rows of node group 2, whose primaries differ
MCRows3 == {"a", "b", "c"}
MCChain3 == [r \in MCRows3 |-> CASE r = "a" -> <<"n1", "n2">>
                                 [] r = "b" -> <<"n3", "n4">>
                                 [] OTHER  -> <<"n4", "n3">>]
MCTxnRows3 == [t \in MCAllTxns |-> CASE t = "t1" -> {"a", "b", "c"}
                                     [] t = "t2" -> {"a", "c"}
                                     [] OTHER -> {"b"}]
```
`MC_lazy_three_rows.cfg` = `MC_lazy_twofail_partial.cfg` with `Rows <- MCRows3`,
`Chain <- MCChain3`, `TxnRows <- MCTxnRows3`; start with `MaxFailures = 1`.
**Expected: no error.** (t1 and t2 can now deadlock on a and c;
`PrepareAbort` resolves it.) Control: replace the equal-count conjunct of
`CountRule` by TRUE; expected `G2Whole` violated.

### M4. The rerun with other nodes (gap 5)
```tla
\* A restart from S stops in step C with some flags stored; one from S2 follows
RerunOther ==
    \A L \in CrashLogs : \A S \in SRStarts :
        LET P == SRNodes(S)
            res == Phase2(L, P, NoFlags)
        IN \A F \in SUBSET FlagPairs(P, res) : \A S2 \in SRStarts :
            LET fl == [n \in Nodes |-> {p[2] : p \in {q \in F : q[1] = n}}]
                res2 == Phase2(L, SRNodes(S2), fl)
            IN /\ \A t \in Txns \ Dirty :
                     (api[t] = "committed" \/ vis[t]) => t \in SRTxns(res2)
               /\ \A t \in SRTxns(res2) : \A r \in TxnRows[t] :
                     \A n \in SRNodes(S2) \cap RowNodes(r) :
                         t \in Range(RowSeq(res2, n, r))
```
`MC_lazy_rerun_other.cfg` = `MC_lazy_joint_fail.cfg`, `MaxFailures = 1`, `JointFail = FALSE`,
this invariant only. **Expected: no error.**

### M5. Two log parts per node (gap 4), larger
`LP == Nodes \X {1, 2}`; `PartOf[r]` a constant; `log`, `pers`, `OldLog` indexed by
`<<n, PartOf[r]>>`; `CutFns` over `LP`; in `Phase2` A and B are functions of the parts of P,
`Cnt(n, x) == Len(A[<<n,1>>].q[x]) + Len(A[<<n,2>>].q[x])`, `final` per part. With M3's rows b
and c in different parts. **Expected: no error**, and a reachability probe
`~\E n : t1 applied in part 1 and queued in part 2` that TLC must violate.

### M6. Three replicas (gap 7), constants only
`Chain a = <<"n1","n2","n5">>`, `Chain b = <<"n3">>`, NG as fits, 2 failures. **Expected: no error.**

### M7. Media loss (F3), to document the assumption
`BadCut == {[L EXCEPT ![x] = SubSeq(@, 1, k)] : L \in CrashLogs, x \in Nodes, k \in 0..2}`;
`G3Same` over `BadCut`. **Expected: violated**: evidence for the check proposed in F3.

---

## 6. Against known protocols

| Protocol | Shared | Different |
|---|---|---|
| 2PC, presumed abort | no record means abort | no coordinator log: the decision is rebuilt from participants. It works since a persistent COMMIT is written only after all prepared |
| 2PC, presumed commit | the COMPLETE needs no force | here it is only a hint; losing it costs a vote, never a wrong verdict |
| Silo, early lock release | dependencies must not outrun durability | the opposite choice: locks and visibility wait for durability, so no dependency tracking and no epoch wait for readers; price: a longer lock hold |
| FaRM | closest relative: no coordinator log, per-replica records in persistent memory, vote at recovery, "durable everywhere before visible anywhere" | FaRM commits when **one** replica of each region has the record and then repairs the others. RonDB needs the record on **every** starting replica, as phase 2 cannot copy a missing op. So RonDB's safety rests on knowing which nodes are out of date (A18), which FaRM gets from leases and configuration numbers agreed by a majority. The node-failure file is RonDB's substitute, and F1 is a hole in it |
| MySQL Cluster GCP | R is the base; below it nothing changes | above R survivors are whole transactions but not whole epochs: binlog and global replication must treat (R, G'] as incomplete epochs |

`D/research_literature.md` §4.5 and §6.3 describe the FaRM rule well; the plan
should quote the difference above, since it explains why §5.4 exists.

---

## 7. Weaknesses beyond correctness

| Weakness | Admitted? |
|---|---|
| **No way out when a node group has only stale nodes, or a machine is gone for good.** 2 replicas, one node group: lose one machine during a full outage and the other never starts. LCP and REDO up to R are intact. Recommend a documented, explicit forced start to R (stock behaviour), with the number of COMMITs dropped logged | Partly: plan §5.5, D4, Q3 "not decided". The operator's view (what to do then) is nowhere |
| **A common power loss that raises every device's dirty-shutdown count makes every node stale**: the restart stops (`NdbcntrMain.cpp:2914-2937`) although R is restorable. Worse than stock | One clause only: `impl_next_steps.md:1902` "or stops when every node is stale"; not in the plan, nor that an ordinary site power loss can cause it on some devices |
| **A restart needs a whole node group**: with many groups and one failed machine in each the cluster waits; stock with an arbitrator could start | Yes, §5.5 X6.9 |
| **Hot rows**: primary lock hold goes from t_p + R·t_c to t_p + 2R·t_c (linear); throughput of one hot row falls accordingly, waiters reach `TransactionDeadlockDetectionTimeout` sooner | Yes, §3.2, risk 3 |
| **Read locks held to COMPLETE** lengthen read-write conflicts too | Only in DI-9/Q-B2, not in §3.2 |
| **During a node failure** commits wait for the failure round, as in stock; in-doubt locks are held one round longer | Follows from §3.2 |
| **Trust in the device**: G1 and G3 rest on the dirty-shutdown count being raised | Yes, risk 9; not that G3 then breaks silently (F3) |
| **One bad log part** aborts acknowledged commits also on the healthy replica, or lets replicas diverge (F3) | No |
| **One replica per node group (NoOfReplicas=1)**: every node must start; a lost device loses its data as in stock | Not mentioned |
| **Partial epochs above R** for replication | Yes, §6.2 "Binlog" |
| **Restart time** grows with two scans of the tail and an exchange; bounded by about one GCP interval of log | Yes, §5.2 |

---

## 8. Hypotheses refuted

| Hypothesis | Guard |
|---|---|
| A node just out of its node restart lacks COMMITs of ops prepared before its fragment logged, so counts differ | GCP_SAVEREF until the first LCP is done (`DblqhMain.cpp:35423-35436`, 35487-35507), `scanTcConnectLab()` 33092-33152: such ops have GCI < startGci <= R |
| COMMIT_FAILREQ reached only some **live** nodes | `execPRES_TOCONF()` 8633-8645; the new president resends its own, `failReport()` 8923-8941 |
| Part 1 applies T in step A, part 2 aborts it | the rescan covers all parts of all SR nodes with every hit before DONE (`redoTailRescan()` 2002-2110, `execSR_TAIL_DONE_REP()` 2148) |
| Lazy COMPLETE breaks fact 2 | T2's COMMIT fence covers T1's COMPLETE in the part (§3.3) |
| Takeover aborts T while a dead node has T's COMMIT, and a restart revives it | the dead node is stale; or it is in the restart with a peer that counts 0 |
| Takeover commits with a wrong opCount | from LQH_TRANSCONF, checked equal over all reports (`DbtcMain.cpp:15193-15198`) |
| Crash in the middle of writing G' to the sysfiles | `NdbcntrMain.cpp:2570-2581`; COMPLETED_GCI(G') is in every part first |
| Reused transid gives a false hit | DI-2 rule, `DblqhPmemRedo.cpp:2033-2049` |
| An op with GCI below g is taken into phase 2 | `redoTailCommit()` 1638 stops |
| DBUTIL's transids restart at 0 | a node restart spans several GCP saves; after a system restart the tail is below G' |
| A TTL REDO replay drops ops in phase 2 | `ttl_ignore = 1`, `initReqinfoExecSr()` 44836-44845 |
| Losers of a split, not president, keep records and cause loss | they only add stale nodes: refusal, not loss |

---

## 9. Documentation

All in `D/`. "->" gives the replacement text.

**durable_commits_plan.md**
1. 178-191, G1/G2: add "Dirty writes are outside G1 and G2, **and so is a transaction that
   updates a row a dirty write wrote after R_gcp**" (or fix F2).
2. 190 "plus two persists per replica on the commit path" -> "plus one persist per replica, that
   of the COMMIT record".
3. 270-273 (§2.2) "The SR itself still runs phase 2 on the durable tail" -> add "unless a
   starting node cannot run it (an older version, `RedoLogMode=file`): then the restart is to R_gcp
   and the commits after it are lost" (or fix F4).
4. 317-318 "At COMPLETE, on every replica, after that replica's COMPLETE record is persistent" ->
   "... is **written** (K); it needs no fence, as T has passed its commit point". Also say that read
   locks are held to COMPLETE.
5. 436-438 "A violation is a crash (corrupt log)" -> delete the sentence, or say what the code does: step A
   does not check it; the rescan stops when a part that holds T in doubt has a COMPLETE of T after a tail
   COMMIT of T (`DblqhPmemRedo.cpp:2053-2059`, the DI-2 rule).
6. 489-493 and 672-673 "The same answer every time" -> "The same verdict from the same starting
   nodes. A rerun with other nodes may decide otherwise only for a T that nobody saw (§3.1), as the first
   restart let nobody in".
7. 534 "It is a ring of records" -> "It holds two slots per node id, the latest record and the one
   before (DI-12)".
8. 646-650 (X6.9's argument): add "The record must outlive the round: one confirmed to a president
   that then fails is neither rewritten nor taken back, as that president may have committed the
   failure alone". True only after F1's fix.
9. 666-733 (§5.6): state the lemma of §3.2 above by name and prove it; today the step from "every live
   replica" to "every starting replica that is not stale" is made without a word. Table row 3
   "a COMPLETE written and not persisted" is right.
10. 728-733 "if it held ABORTs the starting nodes lack ... only after every live replica persisted its
    ABORT" -> delete; left over from rule F. "An ABORT exists only for a T without a commit decision."
11. 845 "partial-SR fallback" and 895-897 "It matters only for the partial-SR fallback" -> "It decides
    every T whose COMPLETE records were not persisted, in full restarts too (revision 15)".
12. 861-862 "from 10 to 46 words ... and two FILLERs" -> "from 10 to 32 words ... and one FILLER"
    (revision 15 says 32 at line 120).
13. 961 (P6) "C/K/L/A/F" -> "C/K/L/A".
14. Terms used before they are defined or in two senses: "live" (alive, or in TC's view), "stale", "tail",
    "in doubt", "hit" / "T complete", "commit point", "SR node" / "starting node", "fallback" / "count
    rule" (one thing, two names; "count rule" is better, it is not a fallback any more). A ten-line glossary after §0
    would do; §2 of this report can serve as "the protocol on one page".

**impl_next_steps.md**
15. 194 "Twenty-two configurations" -> 26.
16. 268-269 "invariants C, K, L, A and F" -> "C, K, L and A".
17. 274-275 "before its COMPLETE record is persistent" -> "before its COMPLETE record is written".
18. 287-288 (table) "abort if no COMPLETE was sent", "abort after commit" -> "commit and complete on the
    replicas left (rule F dropped)"; 466-467 the same.
19. 1448-1449 "and committed nothing without those nodes" -> "this node committed nothing ...; the president
    it confirmed them to may have (F1)".

**tla/**
20. `DurableCommits.tla:5` "C, K, L, A and F" -> "C, K, L and A, and rule F as a switch".
21. `DurableCommits.tla:288` "K and L: the COMPLETE record is persistent before the local commit" -> "is
    written before the local commit; persistent then only without LazyComplete".
22. `README.md:66` `DirtyWrite`: add "the code writes no COMPLETE for it since revision 15; with
    `SkipDirty` phase 2 ignores it".
23. `README.md:273` "Not in the model": add the steps of a failure round (president, retraction, a
    COMMIT_FAILREQ that reaches some nodes), more than one operation per node group, more than one log part,
    a rerun with other nodes, replay errors, media loss.

**Code comments**
24. `K/qmgr/QmgrMain.cpp` 2566-2576 and the comment above `retractNodeFailures()` (10228): same correction as
    8 and 19.

---

## 10. Not covered

- Nothing was run: no TLC, no test, no build. F1 and F2 are code readings; both have a test above.
- F1's window when node 2 lives on cut off from its peers: DIH master behaviour inferred.
- Online activation while a node fails (X7) and the change of node groups in the tail were only
  checked against the count rule, not followed through DIH and DICT.
- Disk-data undo, blobs and unique indexes in phase 2: only the ordering argument, not the code.
- The parallel COMPLETEREQ path on a backup against reuse of its row id: argued, not traced in DBTUP.
- The performance statements repeat the plan's formulas; not measured.
