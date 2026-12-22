# RONDB-1150 review, 2026-12-22

Branch `RONDB-1150-durable-commits-v2` with its four uncommitted edits, compared
with the base 44022e34fc8.

**How it was done.** Eight parallel reviews by reading. Nothing was built, run,
tested or model-checked, and no code was changed. "Checked twice" means that a
reviewer followed the path in the code and it was then read again separately.
Nothing here has been reproduced. Line numbers are of the working tree of this date.

**Decisions.** The three open questions were decided on 2026-12-22. Section 8 has the
decisions, what they need in the code, and the order of work. None of it is built.

**Files here**

| File | Content |
|---|---|
| `review.md` | this list, with proposed fixes |
| `overview_draft.md` | basic architecture; proposed as `README.md` of the parent directory |
| `glossary_draft.md` | terms; proposed as `glossary.md` |
| `details/r1..r8` | the eight reports, as written before the decisions of section 8 (only paths and commit names changed since): full scenarios, hypotheses refuted, tests, all text corrections. Where they differ from this file, this file is right (section 7) |

Paths below are relative to `storage/ndb/src/kernel/blocks/` unless they say otherwise.

---

## 1. Conclusion

- **The commit algorithm is sound at its core.** No hole was found in the rules C, K,
  L and A, in steps A, B and C of the restart, in the count rule, or in opCount on
  any path, TC takeover included.
- **The weak part is the evidence about nodes that are absent.** The proof needs a
  statement that the plan never makes (section 3.2), and finding 2 is a case where
  it is false.
- **One bug does not need durable commits at all.** Finding 1 stops data nodes in the
  default `RedoLogMode=file` when there are more LDMs than log parts.
- **Three of the findings (1, 3, 9) need LDMs that share log parts, or an LDM without
  one.** The default test cluster has 4 LDMs and 4 parts, so it cannot see them. One
  more cluster configuration in the tests would cover all three.

## 2. Findings, in the order I would fix them

| # | Finding | Result | Needs | Fix |
|---|---|---|---|---|
| 1 | Hold at the end of a REDO file reads the wrong LDM's files | nodes stop | **default mode**, LDMs sharing log parts | 5 places, mechanical |
| 2 | A failure record is overwritten or erased after the president fails | acknowledged commits lost | two failures close together, then a restart without the president | ~10 lines |
| 3 | Too low GCI in the REDO mbyte header | commits not replayed | LDMs sharing log parts; also in the base | small, own commit |
| 4 | `nodefail.dat` is looked for only under the first REDO path | stale node not seen | the path list reordered, or the file gone | small |
| 5 | An ordinary commit on top of a dirty write is lost | acknowledged commit lost | dirty writes in use | accepted: documentation only (8.1) |
| 6 | A restart that skips phase 2 drops the tail with one warning | acknowledged commits lost | e.g. one node with an older version | decided: the restart stops (8.2) |
| 7 | Old page 0 accepted after a file switch | commits lost, or no start | power loss during a file switch | small |
| 8 | Inactive or long-dead nodes count in the whole-node-group rule | cluster never restarts | e.g. 3 replicas with one inactive | small to medium |
| 9 | An LDM without a log part never learns G' | first restart fails | more LDMs than log parts | ~6 lines |
| 10 | A node failure during the activation stops the master | master stops | a node fails after it answered Prepare | one word |
| 11 | A node of an older version can join with durable commits on | node stops, commits not durable | rolling upgrade plus a cluster restart | small |
| 12 | API node id is reused too early | two transactions with one transid | long lock wait, API restart, total crash | small |
| 13 | Restarts with different nodes can disagree | half-applied transaction | three crashes, one within milliseconds | medium |

1 to 11 and 13 were checked twice. For 12 the missing check was read twice, the whole
sequence once.

### 1. The hold at the end of a REDO file reads the wrong LDM's file records

`dblqh/DblqhMain.cpp:14345, 14351, 14374, 14377, 14426`, from the commit "Hold the REDO
log at the end of a file until the next file can be used".

`redoHeadMayNotLeaveFile()`, `redoUpdateFileChangeProblem()` and
`redoMustWaitForFileChange()` index `logFileRecord` and `clogFileFileSize` of the LDM
that runs. The log part may belong to another LDM. The code around them uses
`logPartPtrP->my_block->...`.

- An LDM that owns no log part has `clogFileFileSize == 0`. `writeNextLog()` calls the
  check at every mbyte change (46437), `ptrCheckGuard` fails, and the node stops with
  error 2306. The other replicas write the same fragments, so they stop as well.
- An LDM that owns other parts (3 LDMs, 4 parts) reads another file's state: a hold that
  never clears, or one that is missed.

It applies with 3 LDMs, or more than 4, and the default `NoOfFragmentLogParts=4`. The
only early return is for the PMEM format, and the guard is active in release builds.

```diff
-  ptrCheckGuard(headPtr, clogFileFileSize, logFileRecord);
+  ptrCheckGuard(headPtr, logPartPtrP->my_block->clogFileFileSize,
+                logPartPtrP->my_block->logFileRecord);
```

The same for `nextPtr`, in all five places. After this fix, look at B-F2 in
`details/r7`: prepares already booked by other LDMs may still pass the end of a held
file (plausible, rare).

**Test:** file mode, 6 LDMs and then 3, 4 log parts, small `FragmentLogFileSize`, more
than two files written per part, then a system restart.

### 2. A failure record is overwritten or erased after the president fails

`qmgr/QmgrMain.cpp`: `recordNodeFailures()` 8182, `retractNodeFailures()` 10239,
`failReport()` 8764, `execPRES_TOCONF()` 8611.

Two node groups are enough: {1,2} and {3,4}, node 2 is president.

1. Node 1 fails. Nodes 2, 3 and 4 record it and confirm to node 2.
2. Node 2 handles its own COMMIT_FAILREQ. Those to 3 and 4 do not arrive. Node 2 now
   commits and acknowledges transactions on {1,2} alone.
3. Node 2 is lost. Node 3 becomes president, finds no node with the commit, and starts a
   new round for {1,2}. The record of node 1 gets **the same seq as that of node 2**, so
   the order of the two failures is gone.
4. Node group {1,2} has no node left: the round loses, and the records are erased.
5. Nodes 1, 3 and 4 restart. {3,4} is whole, so it is allowed. Nothing marks node 1 as
   stale. The commits of step 2 are gone, without a message.

With three or more node groups a transaction can also be applied by half. The comment at
`retractNodeFailures()`, "it committed nothing without those nodes", is true of this node
and not of the president it had confirmed to.

**Fix.** Records confirmed to a president that then fails are evidence from there on.

```cpp
// Qmgr.hpp
NdbNodeBitmask c_nodeFailKeepNodes;   // confirmed to a president that failed

// failReport(), where failedNodePtr.i == cpresident, on every survivor
c_nodeFailKeepNodes.bitOR(c_nodeFailPendingNodes);
c_nodeFailPendingNodes.clear();
c_nodeFailPendingSeq = 0;

// recordNodeFailures(), first in the loop
if (c_nodeFailKeepNodes.get(nodeId)) continue;      // keeps its earlier seq
// ... and at its end
c_nodeFailPendingNodes.bitOR(nodes);
c_nodeFailPendingNodes.bitANDC(c_nodeFailKeepNodes);

// execCOMMIT_FAILREQ(), beside c_nodeFailPendingSeq = 0
c_nodeFailKeepNodes.bitANDC(ccommitFailedNodes);
```

In the example node 1 is then stale and the restart waits for node 2, the only node that
can know. A larger variant (president id and a "committed" flag in the record) would also
close the arbitration window in section 4; see `details/r4`, F1.

**Test:** an error insert that makes the president send COMMIT_FAILREQ only to itself and
stop 200 ms later; restart the other three; they must wait. **Model:** M1 in
`details/r6`, section 5.

### 3. Too low GCI in the REDO mbyte header when LDMs share a log part

`dblqh/DblqhMain.cpp:37461, 37971`, read by `srLogLimits()` 40780 and `setLogTail()` 35145.

The header takes `my_block->cnewestGci`, the value of the LDM that owns the part. A COMMIT
raises `cnewestGci` only in the LDM that writes it (16197-16211). The header can therefore
be lower than the GCIs before it, the search for the start of the log stops too late in
the log, and COMMITs before that point are not read. It needs LCPs of every fragment of the
part shortly before the crash, so mostly a small database. How often the timing occurs was
not measured. **The base has the same error.**

**Fix:** a `logPartNewestGci` in `LogPartRecord`, raised under the part's lock where a
COMMIT is written, and used in both headers and at 37672 as
`max(my_block->cnewestGci, logPartNewestGci)`. Its own commit, as it is not about durable
commits.

### 4. `nodefail.dat` is looked for only under the first REDO path

`ndbfs/Ndbfs.cpp:517`; `qmgr/QmgrMain.cpp:953, 983`.

If `FileSystemPathRedoLog` is reordered, the REDO files are found in any path, the
node-failure file is not. A missing file means "no failures, safe shutdown", so a stale
node takes part. `NodeFailFile.hpp:311-313` and "Start 4" in `node_fail_file.html` say that
reordering is safe. The parameter is marked as needing an initial restart; nothing
enforces it.

**Fix:** look under every REDO path and `FileSystemPath`, and take the valid file with the
highest seq. In addition, when the node's sysfile has durable commits on, take a missing
file as an unsafe shutdown (diff in `details/r5`, P4).

### 5. An ordinary, acknowledged commit on top of a dirty write is lost

`dblqh/DblqhMain.cpp:41312-41355` skips the dirty COMMIT, `logLqhkeyrefLab()` 42454 accepts
the error that follows.

A dirty write (Rondis `DirtyINCRDECR=true`, default false, or `dirtyWrite()` of the NDB API)
inserts row k. An ordinary transaction then updates k and is acknowledged. All nodes crash.
Phase 2 skips the dirty insert, the update gets 626 (no such row), and 626 is accepted without
a message. `DisallowDirtyWrites` exists, is off by default, and is not tied to
`DurableCommits`.

**Decided (8.1):** dirty writers are on their own. `DisallowDirtyWrites` stays off by default
and is not tied to `DurableCommits`; who wants the protection sets it. Still proposed, as it
refuses nothing: count and log every 626, 630 and 899 accepted in the tail. There they always
mean that something is missing, so this is also a cheap check for other bugs.

### 6. A restart that skips phase 2 drops the tail with one warning

`dbdih/DbdihMain.cpp:590` (`srDurableParams`), warning at 22187-22203.

Phase 2 does not run if a starting node has an older version or `RedoLogMode=file`, can be
restored only below R, or needs another node's REDO log. The restart then succeeds at R, and
every COMMIT after R is flagged as invalid, so correcting the configuration and starting again
does not bring them back. Only the node log says so. Plan §2.2 says that phase 2 still runs.

**Decided (8.2, 8.3):** the restart stops with the reason, and an explicit start option accepts
the loss.

### 7. An old page 0 is accepted after a file switch

`dblqh/DblqhPmemRedo.cpp:1791` (`redoTailHeadAtEnd`), 1497 (`redoPmemZero` keeps page 0).

After a restart has moved the head back over a file boundary, page 0 of the later file keeps
a valid header of the same lap. If the power fails during the next switch to that file, the
restart accepts the old page. Its GCIs are too low, and a later restart can begin replay too
late in the log. `step1_phases.md` (decision 10) found this and says that the page is zeroed.
The kernel does not do it, and the unit test's restart model does, so the test passes.

**Fix:** the `newFileEmpty` condition in `details/r5`, P1, about 10 lines. It also closes P2
there. Add a unit test of the model without its zeroing step, which must fail.

### 8. Inactive and long-dead nodes count in the whole-node-group rule

`dbdih/DbdihMain.cpp:27518` (`count == ngPtr.p->nodeCount`); `qmgr/QmgrMain.cpp`
`check_startup()` 2557; `ndbcntr/NdbcntrMain.cpp` `trySystemRestart()` 2887.

With durable commits a restart needs every node of some node group. `makeNodeGroups()` puts
a node with `NodeActive=0` in its group. With `NoOfReplicas=3` and one inactive node per
group no group is ever whole, so the cluster **never restarts, not even after a clean
shutdown**. The same holds if every group has a node that died days ago.

**Fix:** a group is whole when every node of it with `lastCompletedGCI >= R` is here. This
argument was made on paper only; add it to the TLA+ model first. The minimum is to leave out
inactive nodes. **Workaround:** start the missing node, or a replacement with `--initial`.

### 9. An LDM without a log part never learns G'

`dblqh/DblqhMain.cpp:40406`; the only call that tells Backup is in `readSrFourthPhaseLab()`
42771, which runs per log part.

With 8 LDMs and 4 log parts, LDMs 5 to 8 keep R. If phase 2 executed a commit in one of them,
the restart's LCP waits for a GCI that only comes after the LCP, and the LCP watchdog stops
the node. The next attempt passes, as R is then G'.

```diff
     if (clogPartFileSize == 0) {
       jam();
+      if (c_sr_durable_tail) {
+        c_backup->setRestorableGci(c_srTail.m_gciPrime);
+        cnewestGci = std::max(cnewestGci, c_srTail.m_gciPrime);
+        cnewestCompletedGci = std::max(cnewestCompletedGci, c_srTail.m_gciPrime);
+      }
```

### 10. A node failure during the activation stops the master

`dbdih/DbdihMain.cpp:19444-19449`. `clearWaitingFor(nodeId)` is called for every failed node
and stops the master if that node has already answered.

```diff
-      c_DURABLE_ACTIVATE_REQ_Counter.clearWaitingFor(nodeId);
+      c_DURABLE_ACTIVATE_REQ_Counter.forceClearWaitingFor(nodeId);
```

**Test:** 4 nodes, one slow in Prepare, stop one that has answered; the SET must fail and the
master must stay up. No test fails a node other than the master during the activation.

### 11. A data node of an older version can join with durable commits on

`dbdih/DbdihMain.cpp:3687` (`execSTART_PERMREQ`) checks no version. QMGR checks it only once
the president has started (`qmgr/QmgrMain.cpp:1704`). A node that was down at the activation
can register while the whole cluster starts, and then join by a node restart. It stops on
the durable COMMIT signal, or acknowledges commits that are not durable.

A system restart that includes an older node does not work either: it is sent COPY_GCIREQ with
the reason `RESTART_DURABLE`, which the base answers with `ndbrequire(ok)`. Error insert 7265
only fakes the version, so the test does not see it.

**Fix:** refuse such a node in `execSTART_PERMREQ` when durable commits are on. For the system
restart, send older nodes a reason they know, or stop claiming that it works.

### 12. An API node id is reused too early

`qmgr/QmgrMain.cpp:6085-6095` (GCI of the failure, per data node), 6975-6998 (hold-back),
10889-10926 (`execALLOC_NODEID_REQ` does not look at it).

Phase 2 needs each transid once in the tail. Every data node holds an API node id back by its
own GCI of the failure, on the assumption that these GCIs differ by at most one. They do not:
a TC with a commit that waits for a row lock finishes the failure many GCIs later. Another
node lets the new process in, whose transids start at 0 again.

**Fix:** in `execALLOC_NODEID_REQ`, answer `NodeFailureHandlingNotCompleted` while this node
still holds the id back. Every node is asked already, and the management server already
retries. **No test covers the hold-back at all.**

### 13. Restarts with different nodes can disagree

`dbdih/DbdihMain.cpp:22346`, `ndbcntr/NdbcntrMain.cpp:2826`.

A restart of {1,3,4} commits T and crashes when only node 1 has the new sysfile. A restart of
{2,3,4} aborts T. A third restart of all takes node 1's sysfile, so T is applied in one node
group and not in the other. **Fix:** a restart generation in the sysfile, compared before the
GCI in the election. Full sequence in `details/r3`, F2; it closes F4 there as well.

### Smaller, or not settled

| Where | Finding | State |
|---|---|---|
| r7 A-F3 | A repeated SET can return "armed" before the sysfile is on disk | code read twice |
| r7 A-F4 | `ALL SET DurableCommits 1` reports success when no data node took it (`mgmsrv/MgmtSrvr.cpp:1714`) | code read twice |
| r7 A-F5 | A node that was down at the activation has g = 0, so the whole-group rule is off for it | plausible |
| r7 B-F2 | Booked prepares can pass the end of a held file | plausible |
| r4 F5 | A clean SHUTDOWN can leave failure records and make a node stale | path read once; see section 6 |
| r4 F7, r5 P5 | A dirty-shutdown count that cannot be read once erases the recorded one | read once |
| r2 1.2 | Replicas log a dirty write with different GCIs, so they can differ after a restart | code read twice; the base does the same; stays (8.1) |
| r1 F2 | A held-back API can disconnect and start its wait again for ever | plausible, GCP interval near 32 s |
| r1 F3 | The API gets 4010 "aborted, temporary" for a commit that succeeded. The fix planned as API-1 covers `sendTC_COMMIT` only; the usual case is `sendTC_OP` | read twice in part |
| r3 F5 | `ndbrequire` on the local sysfile can stop a node at every restart | plausible |
| r3 F6 | The second scan starts at the LCP's start and runs even with nothing in doubt | restart time only |
| r5 P6, P7 | A path that is not probed; head meeting tail in PMEM mode | plausible |
| r7 B-F3 | Two commits left over from the rebase, one in the wrong place in the series | history only |
| r1, end | Not from this branch: `dbtc/DbtcMain.cpp:6654` has `\|` where `&` seems meant for the replica-applier flag | effect not followed |

## 3. Is the transaction algorithm correct?

### 3.1 What holds

| Guarantee | Verdict |
|---|---|
| An acknowledged commit survives | Holds for ordinary writes, given 3.2, a device that keeps what it confirmed, and a restart in which phase 2 runs |
| A transaction is whole or absent | Proved by the count rule for any set of starting nodes, for 1 to 4 replicas, within one restart |
| Dependencies are kept | Holds; the exception is dirty writes (finding 5) |
| Replicas are identical | Holds, given 3.2 and no media fault. **Nothing checks it at a restart** |

The central argument: TC sends COMPLETE only after every live replica has a fenced COMMIT.
A visible row or an acknowledgement comes after a COMPLETE record. So whatever anybody saw
has its COMMIT on every replica that was live, and the count rule finds it even when every
COMPLETE is lost.

### 3.2 The missing step

The proof goes from "every live replica has the COMMIT" to "every starting replica has it".
Plan §5.6 makes that step without saying so. It needs this lemma, which should be stated and
proved there:

> A node that takes part in the restart and is not stale was live, in the view of T's TC, at
> the commit point of T.

It rests on the failure records reaching the restart unchanged. Finding 2 breaks exactly that,
and findings 4 and 13 are other ways to break it. FaRM, the closest published protocol, gets this
from configurations agreed by a majority; the node-failure file is RonDB's substitute. That
is why it deserves the most suspicion and the most tests.

### 3.3 opCount

Since revision 15 a COMPLETE has no fence. After a power loss the last ones are normally gone, and
the count rule decides **ordinary full restarts**. Two documents still say that a wrong opCount
matters only for a partial restart. An opCount that is one too high silently aborts an
acknowledged transaction. It was found right on every path read, but no test uses anything but
plain primary-key writes: no unique index, blob, foreign key, IgnoreError or fully replicated
table.

### 3.4 What the TLA+ model does not see

- A node failure is one atomic step: no president, no COMMIT_FAILREQ that reaches only some
  nodes, no retraction. So it cannot show finding 2.
- The code's full set of rules is never checked in one run.
- One operation per node group and one log part per node, so counts are only 0 or 1.
- No second restart with other nodes (finding 13), no node restart, no replay that fails
  (finding 5).

Seven small extensions with expected results are in `details/r6`, section 5. They were neither
parsed nor run. M1 (the president) and M2 (all rules together) are worth most.

## 4. Weaknesses that are not bugs

| Weakness | Documented today |
|---|---|
| **No way out for the operator.** If a node group has only stale nodes, or a machine is gone for good, the cluster does not start, although R is intact. **Decided:** a start option that accepts the loss (8.3) | only that it is not offered |
| **A power loss that raises every device's dirty-shutdown count makes every node stale**, so the restart stops. Without durable commits it would start | half a sentence in `impl_next_steps.md` |
| **Failures recorded while waiting for the arbitrator** (up to 7.5 s). If both halves crash in that time, each marks the other as stale | as if the window were tiny |
| **A media fault in one log part is taken for the end of the log.** The healthy replica then aborts acknowledged commits, or the replicas differ, without a message. Proposal: compare a count and a hash of the executed COMMITs per node group in START_RECCONF | no |
| **Rows stay locked for one more message round** on the primary, read locks too. This limits hot rows most | yes, not for read locks |
| **GCIs between R and G' are not complete epochs**; binlog and replication must know | yes |

## 5. Documentation

The documents describe what was planned at different times; several contradict the code. All
corrections, with file, line and replacement text, are in `details/r8`, sections 3 and 8.
The other reports add a few each. Do these first:

1. **Add an entry page and a glossary**: `overview_draft.md` and `glossary_draft.md`. Today a
   reader has over 20 files and no first one.
2. **Correct what the operator is promised.** `storage/ndb/src/common/mgmcommon/ConfigInfo.cpp:1115`
   says that COMPLETE records are persistent at the acknowledgement; they are not.
   `storage/ndb/src/mgmclient/CommandInterpreter.cpp:580` says "every write transaction survives".
   Proposed for the first:
   > "Durable commits: a write transaction is acknowledged only after the COMMIT record of each of
   > its writes is persistent in the REDO log of every live replica and the complete phase is done.
   > It then survives a crash of all data nodes, once durable commits are armed
   > (ndbinfo.durable_commits). Not covered: dirty writes and tables without logging. ..."
3. **opCount** (`durable_commits_plan.md:895`, `impl_next_steps.md:339`): "It decides every
   transaction whose COMPLETE records were lost, in full restarts too."
4. **COMPLETE is written, not persistent** (`durable_commits_plan.md:317`,
   `pmem_redo_design.md:198`, `impl_next_steps.md:274`, `storage/ndb/CLAUDE.md:17`).
5. **Rule F is gone** but still described in `impl_next_steps.md:267-296`, plan 729-732 and 755.
6. **State the lemma of 3.2** in plan §5.6, and correct "committed nothing without those nodes"
   in `QmgrMain.cpp`, `impl_next_steps.md:1448` and `node_fail_file.html:441`.
7. **Say when phase 2 cannot run**, that the restart then stops, and how to accept the loss (8.2,
   8.3), in plan §2.2 and in the user documentation.
8. **`durable_commits_plan.html` shows revision 13**, a protocol that was not built. Regenerate it
   or mark it as history.

**Terms to settle**

| Today | Proposal |
|---|---|
| "commit point" for two moments | **commit decision** (TC has the GCI) and **commit point** (every COMMIT persistent) |
| "fallback", "count rule", "partial-SR fallback" | **count rule**; it is the normal case after a power loss |
| restart phases 1-3 against DBLQH's own phases 1, 3, 4 | **restore to R, tail recovery, GCI raise** |
| "tail" for two things | **durable tail** and **REDO log tail** |
| barrier, drain, fence, sync, flush | **persist** for the goal, **fence** for the instruction |

`rondb-docs` has nothing on durable commits. An outline of a new chapter and the ten existing
chapters it touches are in `details/r8`, section 7.2.

## 6. Tests to add, and what to run

By value:

1. **A cluster with shared log parts**: 6 LDMs, 4 parts, in file mode, PMEM mode and durable mode, with
   crashes and restarts. Covers 1, 3 and 9.
2. **opCount** with a unique index, blob, foreign key with cascade, IgnoreError and a fully
   replicated table, with error insert 5185 (count rule for every transaction).
3. **A TC takeover followed by a crash of every node.** `runLedgerWriter`
   (`storage/ndb/test/ndbapi/testRestartGci.cpp:2095`) counts commits acknowledged by a takeover as
   "may be there or not", so losing one passes today.
4. **A president that fails between its own and the others' COMMIT_FAILREQ** (finding 2).
5. **Failures during the activation** (finding 10), **three replicas**, and **inactive nodes**
   (finding 8).
6. **Replica contents**: `ledgerReplicasAgree()` compares only element counts, so a missing update
   passes.

Quick checks that need no new code:

- **Finding 1:** run a file-mode test on a cluster with `ThreadConfig ... ldm={count=6}` and
  `NoOfFragmentLogParts=4`, for example with that setting in
  `mysql-test/suite/ndb/t/ndb_redo_file_change_hold.cnf`, and write some MB to a table with many
  partitions. Expected today: data nodes stop with error 2306.
- **r4 F5:** after `ndb_mgm -e shutdown` of a cluster with durable commits, search the data node logs for
  `node-failure file: node` near the end and for `is stale` at the next start.
- **The model**, after adding the snippets, from `tla/`:
  `./run_tlc.sh MC_lazy_president.cfg MC_lazy_president_keep.cfg MC_lazy_all.cfg`.

## 7. Notes

**Your uncommitted edits.**
- The new comment inside the loop of `retractNodeFailures()` is right that at most one slot is
  zeroed and that no fence is needed between the slots. The function header above it is what
  finding 2 contradicts.
- The new `default:` branch of `execDURABLE_ACTIVATE_REQ` answers without releasing sections. A later
  version that sends a request with a section would still stop this node. Release them first
  (`details/r7`, A-F6).
- No other fault was found in them.

**Where the detail reports are wrong or superseded.**
- `details/r4`, F1 says that two node groups are safe. They are not: it did not consider the case where
  the president is the failed node's own peer.
- `details/r8`, section 7.1 says to keep `node_fail_file.html` as it is. Its "Start 4" cannot work
  (finding 4).
- `details/r8`, sections 5 and 6 are the first versions of the glossary and the overview. The two draft
  files here are the corrected ones.

**Decisions.** The three questions of the first version are decided; see section 8.

**Not covered.** The research documents and `step1_phases.md` were only sampled. Disk data and
the UNDO log in phase 2, node-group changes within the tail, and real mixed-version clusters were
not followed. Each detail report ends with its own list.

## 8. Decisions of 2026-12-22, and what they need

| # | Question | Decision |
|---|---|---|
| 8.1 | Dirty writes with durable commits | On their own. `DisallowDirtyWrites` stays off by default and can be set |
| 8.2 | A restart that cannot recover the commits after R | It stops |
| 8.3 | A way to start all the same | An explicit flag that accepts lost transactions |

Nothing here is built. The names and the open points are proposals.

### 8.1 Dirty writes

**No code is needed.** `DisallowDirtyWrites` exists (`ConfigInfo.cpp:1354`, default false) and is set
in `config.ini`. TC then refuses a dirty write with error 2208. Each data node checks the writes it
coordinates, so it must be set for all of them. Rondis with `DirtyINCRDECR=true` gets the error too.

What is accepted, and must be in the documentation:
- A dirty write after R is lost in a crash of all data nodes, as without durable commits.
- **An ordinary transaction that builds on such a row can lose its change to that row, although it
  was acknowledged.** The protection is `DisallowDirtyWrites=1`.
- The replicas of such a row can differ after the restart (`details/r2`, 1.2). The base has this too.
  Plan §5.6 says that they never differ; that is to be corrected.

To do: the help texts of `DurableCommits` and `DisallowDirtyWrites`; the count of 626, 630 and 899 in
the tail (finding 5); a test, as none sets `DisallowDirtyWrites` today.

### 8.2 The restart stops

This replaces part 5a of X7 in `impl_next_steps.md` (2026-11-27), where such a restart went on
to R and ended durable commits.

**Where:** `Dbdih::completeRestartLab()` (`dbdih/DbdihMain.cpp:22187`), where `srDurableParams()` gives
a reason, before START_RECREQ is sent. All reasons are known there, and DBLQH executes and
invalidates log records only after START_RECREQ (`dblqh/DblqhMain.cpp:39354`). **So the tail is
still there**: correct the cause, start again, and the commits are recovered.

```diff
       } else {
-        g_eventLogger->warning("DIH: system restart to GCI %u; durable commits after it are "
-                               "lost, as phase 2 does not run: %s (g %u)", ...);
+        // buf: "Transactions committed after GCI %u cannot be recovered: %s. Nothing is lost
+        // yet: correct this and start again, or start every data node with
+        // --accept-lost-transactions to give them up"
+        if (!c_accept_lost_transactions) {
+          progError(__LINE__, NDBD_EXIT_SR_RESTARTCONFLICT, buf);
+          return;
+        }
+        // the warning as today, and infoEvent() to the cluster log
```

- It stops for every reason of `srDurableParams()`: an older version, `RedoLogMode=file`, a node that
  can be restored only below R, a replica restored from another node's log.
- It never stops a cluster without durable commits. g is in the sysfile only once g - 1 is
  restorable (`durableArmCheck()`), so a crash before that has g = 0.
- It also stops after a clean shutdown, as the master does not know that the tail is empty. The
  way to a version or a configuration without durable commits is therefore: `ALL SET
  DurableCommits 0`, one system restart with every node as it is, and then the change. This must be
  in the upgrade documentation.
- With `StopOnError=0` the nodes start and stop again until the operator acts, as in D4 today.

**Tests that change:** `ndb_redo_pmem_durable_toggle`, step 6 (error insert 7265), expects the restart
to succeed. It must stop, and succeed with the flag. The text of 7265 in `ERROR_codes.txt` changes too.

### 8.3 The flag

Proposed: a start option of the data node, `--accept-lost-transactions`, off by default. Not a
configuration parameter: that would stay set and accept the next loss unseen.

1. **It accepts a loss, it does not cause one.** If the commits can be recovered, they are, and the
   option does nothing.
2. **It allows** a restart to R without tail recovery (8.2), a restart without a whole node group
   (X6.9), and one where a node group has only stale nodes (D4). The waits are then those of the base:
   `StartPartialTimeout`, `StartPartitionedTimeout` and `--nowait-nodes`.
3. **It does not allow** a restart where a node group has no node that can be restored to R. No
   option can make that consistent.
4. **It holds for one start.** The angel gives the original arguments to every process it starts
   (`src/kernel/angel.cpp:736`), so it must append `--accept-lost-transactions=0` after the first, as
   it resets `--initial` "to prevent data loss on restart" (950).
5. **Every starting node must have it**, so that one forgotten service file cannot give up commits. It
   can travel as a bit beside `NF_F_UNSAFE_SHUTDOWN` in CNTR_START_REQ. The master names the nodes
   that lack it.
6. **It is reported** in the cluster log: R, the reason, and that later transactions are lost.
7. **Failure records above R are removed** once the new sysfile is on disk. The GCIs after R are used
   again, so an old record would make a node stale at the next crash.

**Open points**
- **Finding 13 comes first.** After such a start, an absent node can have a higher GCI from the history
  that was given up. If it takes part in the next system restart, its sysfile can win. The restart
  generation prevents that. The base has the same weakness with `StartPartitionedTimeout`.
- **Stale nodes give up their log during the election** (`Qmgr::nodeFailStale()`), before it is known
  that nobody better will come. So build it in two parts: first 8.2 and X6.9, then D4.
- **An unsafe shutdown of the device** (X6.7) can also have lost records up to R. The restart must
  check that every log part reaches its COMPLETED_GCI record of R, and stop if not.
- **The loss can be more than the tail.** If the absent nodes ran on alone and saved more GCIs, R of
  the starting nodes is older than the last saved GCI. The message must give R, not "the last GCP save".

Findings 8 and r4 F5 still need their own fixes: after a clean shutdown nobody should have to
accept a loss.

**Tests:** each reason of 8.2 without the flag (stops, and a corrected start has every commit) and
with it (starts at R, replicas equal); the flag where recovery is possible (nothing lost); the flag on
one node only (does not start); a crash and an automatic restart after a start with the flag (the
flag is off); D4 and X6.9 with it, then the absent node joins, and once more with a crash before it
joins (finding 13).

### 8.4 Order of work

1. Findings 1, 2, 3 and 4, each in its own commit.
2. Finding 13, the restart generation.
3. 8.2 together with the first part of 8.3. A stop without a way out would be worse than today.
4. Findings 7 to 12.
5. The second part of 8.3 (stale node groups).
6. The documentation of section 5 and of 8.1. The help texts can go at any time.
