# R3: the cluster restart above R_gcp

Scope: phase 2 of the system restart (steps A, B, C), G', the raise of the restorable GCI, and a second restart after a crash in between.
Method: reading only, in the working tree. Nothing was built or run. "CONFIRMED" means that I followed the whole path in the code and looked for a guard. It does not mean reproduced.
Paths are relative to `storage/ndb/src/kernel/blocks/` unless they start with `storage/` or `mysql-test/`.

Terms: R = restorable GCI the restart begins from. Tail = REDO records with GCI > R. G' = restorable GCI after phase 2. g = GCI of the activation of durable commits. U = union of the in-doubt sets. ng = node group.

## Verdict

- **Within one restart: yes.** Every worker decides from the same U, the same hits and the same node set. A transaction is executed whole or aborted whole, and all nodes compute the same G'.
- **Over repeated restarts with the same nodes: yes.** Flags on COMMIT records only lower counts, and nothing is visible before G' is in the sysfile.
- **Over repeated restarts with different nodes: not in every case.** F2 is a sequence of three crashes that ends in a half-applied transaction. It needs a crash inside the COPY_GCIREQ of the raise.
- **Two problems lie outside the algorithm.** F1 makes a restart hang when a node has more LDMs than log parts. F3 is a stock error in the search for the log's start; durable commits turn it into lost acknowledged commits.

---

## 1. Findings

### F1. An LDM without a log part never learns G'; the restart's LCP does not end
CONFIRMED by reading. Severity: **cluster cannot start** (this attempt; the next one passes).

Location: `dblqh/DblqhMain.cpp:40406` (`if (clogPartFileSize == 0)` in `continue_execSrCompletedLab`), `dblqh/DblqhMain.cpp:42771-42783`, `backup/Backup.cpp:16762-16767`, `16966`, `17665-17670`.

The only place that gives Backup the new GCI is `readSrFourthPhaseLab`, which runs per log part:

```
if (c_sr_durable_tail) {
  ...
  gci = c_srTail.m_gciPrime;
  c_backup->setRestorableGci(gci);
  sendRESTORABLE_GCI_REP(signal, gci + 1);
}
```

A worker with no log part skips phase 4. Its Backup instance keeps R from START_RECREQ (`DblqhMain.cpp:39624`).

Scenario:
1. A node has more LDMs than log parts, for example 8 LDMs and the default `NoOfFragmentLogParts=4` (`storage/ndb/include/kernel/ndb_limits.h:387`). LDMs 5 to 8 own no log part.
2. The cluster crashes with a durable tail that holds a committed write to a fragment of LDM 5.
3. The restart executes it. `tupcommit_conf` sets the fragment's `newestGci` to the GCI of the record, G > R (`DblqhMain.cpp:16488`).
4. The restart's LCP (NDB start phase 5) writes the fragment. `m_wait_gci_to_delete = MAX(maxCompletedGci, newestGci) = G`. `ready_for_delete = (G <= m_newestRestorableGci)` is false in LDM 5, so the record stays in the delete list.
5. `finish_end_lcp` sees a non-empty list, sets `m_wait_end_lcp` and sends no END_LCPCONF. The LCP does not complete.
6. The master starts the first GCP only in NDB start phase 6 (`dbdih/DbdihMain.cpp:2970`), after that LCP (`cwaitLcpSr`, 2918). The LCP waits for a GCI that only a GCP can report.
7. The LCP watchdog stops the node after `2 * c_gcp_stop_timer` (`DblqhMain.cpp:48969`), or never if that limit is 0. A node failure in a system restart stops the others.

The next restart starts from R = G', which is already in the sysfile, so it passes.

Guards checked, none applies:
- NDBCNTR sends R, not G', to all Backup instances, and before phase 2 (`ndbcntr/NdbcntrMain.cpp:2384`). `execRESTORABLE_GCI_REP` (8062) stores the value and does not forward it.
- The local-sysfile path (`NdbcntrMain.cpp:7597`) and GCP_SAVEREQ need a running GCP.
- DBDIH's report (`DbdihMain.cpp:20246`) is under GLOBAL_CHECKPOINT, not RESTART_DURABLE.
- The idle-LCP path needs `m_our_node_started` (`Backup.cpp:16103`), which is false here.

Fix: tell Backup in the branch that skips phase 4, and set the two GCIs as `readSrFourthPhaseLab` does:

```
     if (clogPartFileSize == 0) {
       jam();
+      if (c_sr_durable_tail) {
+        /* No phase 4 here: Backup and the newest GCIs go to G' as well */
+        jam();
+        c_backup->setRestorableGci(c_srTail.m_gciPrime);
+        cnewestGci = std::max(cnewestGci, c_srTail.m_gciPrime);
+        cnewestCompletedGci = std::max(cnewestCompletedGci,
+                                       c_srTail.m_gciPrime);
+      }
```

Alternative: send RESTORABLE_GCI_REP to BACKUP_REF in DBDIH's RESTART_DURABLE case, as the GLOBAL_CHECKPOINT case does. That covers every instance in one place.

Test: none covers it. The default test cluster has 4 LDMs (`mysql-test/include/default_ndbd.cnf`, `ldm={count=4}`) and 4 log parts, and none of the durable `.cnf` files changes that. So every LDM owns one part, which also hides F3. `ndb_redo_pmem_shared_parts.cnf` has 3 LDMs, 4 parts and no `DurableCommits`. Add a durable ledger crash test with `NoOfFragmentLogParts=4` and 8 LDMs in `ThreadConfig`, with writes to tables that have a partition in every LDM.

### F2. Two restarts with different nodes can give different verdicts, and a third applies the transaction by half
CONFIRMED by reading; three crashes, one in a window of milliseconds. Severity: **half-applied transaction**. A variant loses acknowledged commits.

Location: `dbdih/DbdihMain.cpp:22346` (`srDurableCopy`), `ndbcntr/NdbcntrMain.cpp:2826` (`update_withLog`), `2571-2582`, `dblqh/DblqhPmemRedo.cpp:2277` (`redoPmemInvalidateCommit`).

Scenario: ng0 = {1,2}, ng1 = {3,4}. T writes one row in each group, opCount 2, and is the only transaction of GCI R+2. Node 2 has no COMMIT of T, so T was never acknowledged. All nodes lose power.
1. **Restart 1, nodes {1,3,4}.** Node 2 is late. ng1 is complete, so X6.9 allows it. Counts are ng0: 1, ng1: 1/1, sum 2 = opCount, so T commits. G' = R+2 and every log gets COMPLETED_GCI(R+2). Power is lost during COPY_GCIREQ(RESTART_DURABLE), after node 1 wrote its sysfile and before 3 and 4 did.
2. **Restart 2, nodes {2,3,4}.** Node 1 is late. All three sysfiles say R. Node 2 reports 0, so T aborts, and nodes 3 and 4 set RF_INVALIDATED on their COMMITs. Power is lost before a GCP save passes R+2.
3. **Restart 3, all nodes.** Node 1 has the highest GCI, so it is president, and its sysfile says that 1, 3 and 4 are restorable to R+2. Node 2 is not. T's GCI is now ≤ R', so node 1 executes it. Nodes 3 and 4 skip their flagged records. **T is applied in ng0 and not in ng1.**

Variant: restart 2 comes up, users commit, and power is lost while the saved GCI is still at or below R+2. Restart 3 takes node 1's data for ng0 and leaves out node 2, which alone holds the new commits of ng0.

Why no guard stops it:
- The node-failure file records failures of nodes that were in the cluster (`qmgr/QmgrMain.cpp:8180`). Node 1 was never in restart 2, so nobody recorded it.
- `ndbStartReqLab` zeroes `lastCompletedGCI` of an absent node only if the master's sysfile shows a higher GCI for it (`DbdihMain.cpp:3114`). Restart 2's sysfile shows R for node 1.
- `m_restart_seq` is raised at each start (`DbdihMain.cpp:10251`) but no election compares it. SR_HEAD holds g where the plan has a restart sequence (`DblqhPmemRedo.cpp:1834`), and no restart reads SR_HEAD.

Fix: a restart generation in the sysfile.
- Add an extension word beside `EXT_DURABLE_GCI`. The master raises it in COPY_GCIREQ(RESTART), which is on disk before REDO execution. START_MECONF gives it to a node that joins by node restart. `m_restart_seq` cannot be used, as such a node keeps its own value (`DbdihMain.cpp:3533`, `3550`).
- Send it in CM_REGREQ and CNTR_START_REQ. With durable commits the election orders by (generation, GCI), and `update_withLog` puts a node of a lower generation in `m_withLogNotRestorable`.
- With that, restart 3 takes {2,3,4} and node 1 joins by node restart. The same fix closes F4.

Test: error insert 7262 stops a node in RESTART_DURABLE before its sysfile is written. Set it on nodes 3 and 4 in restart 1, start {2,3,4} and crash after step C (5189), then start all and compare the replicas and both node groups. The TLA+ model should get a restart with a node set chosen anew each time and a crash between the sysfile writes.

### F3. The start of the log can be placed after COMMITs that must be executed, when LDMs share log parts
CONFIRMED by reading for the header value; I did not measure how often the timing occurs. Present in the base commit as well. Severity: **data loss, or a half-applied transaction**.

Location: `dblqh/DblqhMain.cpp:37461`, `37971` (`logPartPtrP->my_block->cnewestGci`), `40780` (`srLogLimits`), `35145` (`setLogTail`), `16197-16211`.

`srLogLimits` walks back to the first mbyte with `logMaxGciStarted[mb] < logStartGci` and begins at its `lastPrepRef`. This is right only if no COMMIT with GCI ≥ logStartGci lies before that mbyte. The header value is the owner LDM's `cnewestGci`. A COMMIT raises `cnewestGci` only in the LDM that executes it (`this`), which need not be the owner of the log part.

Scenario (more LDMs than parts, or an uneven split, so that the mutex is on):
1. LDM 5 writes to log part 0, owned by LDM 1. LDM 1 has no commits of its own in GCI X+1.
2. All fragments of the part have an LCP that began after GCI X completed, so `logStartGci` = X+1.
3. LDM 5 logs COMMITs of GCI X+1 in mbyte m. Mbyte m+1 begins, and its header gets LDM 1's value, X.
4. Crash. The walk back stops at m+1, since X < X+1. COMMITs of X+1 in mbyte m are not read.

- In the durable tail (R = X) these are acknowledged commits. Step A never sees them. If the transaction has records in other parts, those parts find its COMPLETE and apply it: half applied. If not, it is lost.
- In stock the same happens for a saved GCI (R ≥ X+1).
- LDM 1 learns X+1 at its own first commit of X+1 or at GCP_SAVEREQ(X+1). So the window is short with an even load and up to a GCP interval with a skewed one.
- It also needs an LCP of every fragment of the part within the last GCP or two before the crash, so a small database.

`setLogTail` uses the same value, so the tail can be cut too early as well.

Guard looked for: a raise of the owner's `cnewestGci` by the writer. There is none; every assignment is to the block's own member.

Fix: keep the value in the log part, under its lock.

```
 // LogPartRecord
+  UintR logPartNewestGci;   // highest GCI of a COMMIT written in the part
 // writeCommitLog() and writeCommitLogPmem(), before the record is appended
+  logPartPtrP->logPartNewestGci =
+      std::max(logPartPtrP->logPartNewestGci, regTcPtr->gci_hi);
 // initLogpage(), writeFileDescriptor()
-      logPartPtrP->my_block->cnewestGci;
+      std::max(logPartPtrP->my_block->cnewestGci,
+               logPartPtrP->logPartNewestGci);
```

`DblqhMain.cpp:37672` needs the same. Initialise the member in `readSrFourthPhaseLab` with `cnewestGci`. This may deserve its own commit, as it is not specific to durable commits.

Test: 6 LDMs, 4 parts, one table with a single partition in LDM 5 or 6, `TimeBetweenGlobalCheckpoints` high, small mbyte traffic elsewhere. A debug check in `redoTailRescan` is cheaper: a COMPLETE with no durable COMMIT before it in the part, while the part's scan began above R's first record, should be logged.

### F4. A node absent from a restart is not known to be stale until the first GCP save
PLAUSIBLE. Severity: **replicas differ**, or an acknowledged commit aborted.

Location: `dbdih/DbdihMain.cpp:22301` (`srDurableCopy` is skipped when G' = R and g is unchanged), `ndbcntr/NdbcntrMain.cpp:2834`.

Scenario: the tail is empty, so G' = R. Nodes {2,3,4} start without node 1. Users commit on node 2 for ng0. All nodes lose power before the first COPY_GCIREQ(GLOBAL_CHECKPOINT) is on disk. The sysfiles still show node 1 as restorable to R, and no node-failure record names it. The next restart of all four nodes treats it as current. Node 2 applies the commits, node 1 does not.

What limits it: LQH holds start phase 9 until a GCP_SAVEREQ arrives (`c_start_phase_9_waiting`, `DblqhMain.cpp:2112`, `35558`). It goes on when the local sysfile is written, before the GCP is saved. So the order "first GCP save on disk, then API traffic" holds by timing, not by a rule. When G' > R the case is closed: node 1's R is below G'.

What would settle it: a check that no API transaction can start before the first GCP save completes, or a test that delays COPY_GCIREQ after phase 9.

Fix: the restart generation of F2. Or let the master wait for the first GCP save before it lets the nodes reach SL_STARTED when a node of the sysfile is absent.

### F5. `ndbrequire` on the local sysfile can stop a node at every restart after the raise
PLAUSIBLE, needs two crashes. Severity: **node cannot start**.

Location: `dblqh/DblqhMain.cpp:38970-38985`, `ndbrequire(c_local_sysfile.m_max_restorable_gci >= crestartNewestGci)`.

Scenario:
1. During a system restart node B has written its local sysfile with GCI X (WLS_GCP_COMPLETE_LATE, flag restorable) and is still before the end of phase 9. Another node is already started and users commit durably in GCI X+1. Crash.
2. Restart: R = X, and phase 2 raises to G' = X+1. The sysfile has X+1. Crash before B writes its local sysfile again, which happens at the first GCP_SAVEREQ after the restart's LCP.
3. Restart: R = X+1, B's local value is X, and the `ndbrequire` fails. It fails again at every restart.

The repair at `NdbcntrMain.cpp:1910` covers only ST_SYSTEM_RESTART_NOT_RESTORABLE. After a complete restart the local value is 0 and the check is skipped, so a single crash cannot cause this.

What would settle it: whether a user commit can happen in step 1 while B is before the end of phase 9.

Fix: with durable commits let the distributed sysfile win, as NDBCNTR already does in the other case: use `restoreGcpId = max(local, crestartNewestGci)` and drop the two `ndbrequire`s.

### F6. Step B scans from the LCP's start, not from the tail, and also when nothing is in doubt
CONFIRMED. Severity: **minor** (restart time).

Location: `dblqh/DblqhPmemRedo.cpp:1976-1995`, `2002`.

`m_rescanPos = m_tail_start`, which is where round 0 began: the last LCP's start GCI and back to `lastPrepRef`. The rescan runs `checkRecord` with a full checksum on every record from there to E. With a long REDO log this reads most of it a second time. The plan promises work "linear in the tail". It runs even when U is empty, which is the normal case after a clean stop.

Fix:
- In `redoTailCommit`, keep the position of the part's first tail COMMIT and begin the rescan there. This is safe under DI-2, since a COMPLETE counts only after a tail COMMIT of the same transaction in the part. A part with no tail COMMIT needs no rescan.
- Skip the rescan when `c_srTail.m_union->size() == 0`. Still send DONE.

### F7. A phase-2 check that fails stops the cluster at every restart, with no way out
CONFIRMED as behaviour; a design weakness, not a wrong result. Severity: **cluster cannot start**.

Location: `dblqh/DblqhPmemRedo.cpp:1636-1660`, `2060`; `dblqh/DblqhProxy.cpp:4519`; `dbdih/DbdihMain.cpp:22273`.

These stop the node: a COMMIT with GCI < g, COMMITs that differ in GCI or opCount, a COMPLETE of a transaction the part holds in doubt, no memory for the step-A table, and different G'. The input does not change, so the next restart stops too. `DurableCommits=0` does not help, because the sysfile's g decides whether phase 2 runs (`srDurableParams`, `DbdihMain.cpp:590`).

R itself is still a consistent cut. The decision Q3 (no forced start to an older GCI) was made for missing nodes. It leaves an operator with a corrupt or inconsistent tail only `--initial` and a backup.

Proposal: an explicit start option that restores to R, skips phase 2, and logs loudly that durable commits after R are lost. At `DblqhProxy.cpp:4519` replace the bare `ndbrequire(res == TAIL_OK)` by a message with the transid, the two GCIs and the two opCounts.

The opposite case is too quiet. When a replica is restored from another node's log, or R + 1 < g, the restart goes to R and only logs a warning (`DbdihMain.cpp:22186`). Acknowledged commits are lost without a decision by the operator. I found no normal sequence that leads there with durable commits; it should stop the same way and use the same option.

### F8. Small items
- `DblqhMain.cpp:42454` (`logLqhkeyrefLab`): errors 626, 630 and 899 are tolerated in the tail too. For a tail transaction they mean that a replica differs from what was committed. Count them per part and log the count at the end of phase 2.
- `srTailSendNodeSet` in `DblqhProxy.cpp` sends the node's whole in-doubt set to all nodes in one signal execution, 1000 entries per signal. With very large sets it can fill the send buffer. A CONTINUEB between batches avoids it. PLAUSIBLE; the set holds only transactions between COMMIT and COMPLETE, so it is normally small.

---

## 2. Checked and found right

| Hypothesis | Why it is not a bug |
|---|---|
| The table loses entries when it grows, or overflows | `TailTable` grows and rehashes. Allocation failure stops the node with a message (`DblqhPmemRedo.cpp:1655`). Commits are linked by index, so a realloc of `m_commits` is safe |
| Several operations on one row replay in the wrong order | COMMIT records are written by TUP's loop over the row's operations, first to last (`dbtup/DbtupCommit.cpp:247-276`, called from `commitReqLab`), also in a takeover. FIFO replay keeps that order |
| COMPLETE with no entry | Ignored in step A (`takeComplete` returns TAIL_NIL). In step B it counts only after a tail COMMIT of the same transaction in the part (DI-2) |
| opCount differs between COMMITs of one transaction | TC counts at LQHKEYCONF, once per operation (`dbtc/DbtcMain.cpp:7864`). A takeover copies it from the committed operations (`15186`). TUP's loop passes the same value to every operation on the row |
| What TC counts is not what LQH logs | TC counts writes to stored tables (`DbtcMain.cpp:5102`). LQH logs every non-read when the fragment logs (`DblqhMain.cpp:13842ff`). `logFlag` is false only for a fragment being built or copied; its node is not restorable |
| Count rule with 1 to 4 replicas, tables not on every node group, reorg, fully replicated tables | Counts are per node over all its parts and per node group. A group without operations reports 0 on all nodes. No assumption on table layout is made (`PmemRedoTail.cpp`, `fallbackCommits`) |
| Workers see different inputs in step B | Totals checked at F_LAST and DONE; each proxy forwards in arrival order; DONE goes after all workers' DONE. START_RECREQ comes before any in-doubt set. A worker with no log part sends an empty set. Different numbers of log parts per node do not matter |
| A node fails during the exchange | Every node of the restart stops, as in stock |
| G' differs between nodes | Same U and same maxima; DBDIH also compares (`DbdihMain.cpp:22273`) |
| Verdict not durable before G' | Flags are drained at the start of phase 4 (`redoPmemSrFourth`). SR_HEAD and COMPLETED_GCI(G') follow, then START_RECCONF, then COPY_GCIREQ |
| A crash after some flags are set turns an abort into a commit | Flags only lower counts, and any flagged COMMIT on a starting node keeps the sum below opCount |
| G' when only aborted records have the highest GCI | G' is the highest GCI of an executed transaction, at least R. The flagged records stay flagged |
| `durableGci` kept when a sysfile without it arrives | `unpack_sysfile_format_v1` and `_v2` call `initSysFile()`, which clears the struct (`dbdih/Sysfile.hpp:211`) |
| A node outside the restart executes its own tail later | START_RECREQ of a node restart has no durable section, so every COMMIT above its own GCI is invalidated. Copy fragment sends rows with a higher GCI and deletes, as in stock. When G' > R it is not restorable in a later system restart |
| An LCP contains rows of a transaction that step C aborts | Rows reach TUP only after the commit point. Dirty writes are the exception, and Restore rejects and deletes an LCP with maxGciWritten or maxGciCompleted > R (`restore.cpp:1519-1567`), before phase 2, so a later restart at G' cannot use it either |
| The PREPARE of a tail COMMIT was cut off | The tail is at `lastPrepRef` of an mbyte with started GCI < keepGci, and `lastPrepRef` is the oldest live PREPARE of the part. Right apart from F3 |

---

## 3. Documents and comments to correct

Documents are in `storage/ndb/claude_files/durable_commits/`.

| Where | Problem | Replacement |
|---|---|---|
| `durable_commits_plan.md` §3.2, ~line 316 | "after that replica's COMPLETE record is persistent" is from before revision 15 | "At COMPLETE, on every replica, after that replica's COMPLETE record is written. The record is not fenced; the COMMITs already are." |
| `durable_commits_plan.md:487` | "Work is linear in the tail (two scans; the second reads only COMPLETE records)" | Until F6 is fixed: "The first scan is the normal REDO execution, extended to the end of the log. The second starts where the first did, checks every record, and acts on COMMIT and COMPLETE records." |
| `durable_commits_plan.md` §5.2 step B | Describes messages between log parts | Say that a worker sends the counts of all its parts to its proxy, the proxies exchange one set per node, and counts are therefore per node |
| `durable_commits_plan.md:437` | "A violation is a crash" reads as if step A checks it | "Step A does not check this. The rescan of step B does, for transactions in doubt." |
| `durable_commits_plan.md:507`, `:851` | SR_HEAD "(R_gcp, G', restart sequence)", "stop point for the next SR" | "(R_gcp, G', g). For diagnosis; no restart reads it. The next restart stops at COMPLETED_GCI." Restore the sequence if F2 is fixed that way |
| `durable_commits_plan.md` §5.6, line 708 | "numbered batches with totals" | "batches sent in order, with totals" |
| `durable_commits_plan.md:861` | "from 10 to 46 words … and two FILLERs" | 32 words, as line 122 says |
| `durable_commits_plan.md` §5.4, D4 | "Whether to also offer a forced start … is not decided" | The code says it is not offered (Q3, `NdbcntrMain.cpp:2924`). State the decision, or reopen it with F7 |
| `impl_next_steps.md:1183`, `:1203` | B1 lists 4 words, "16 bytes", "numbered" | 5 words with opCount (as line 2296 says), 20 bytes, not numbered |
| `impl_next_steps.md:1264` | "Sysfile v3 … srHeadR, srHeadG, srHeadSeq" | Not built. Format v2 has an optional extension with g only |
| `impl_next_steps.md:1268` | NDBCNTR and Backup get G' "locate in X5.7" | Add F1: workers without a log part must get it too |
| `pmem_redo_recovery.md:307` | "every record before this mbyte has a GCI < startGci, because `cnewestGci` is at least every GCI logged so far" is false when LDMs share a log part | "This holds only if the value covers COMMITs written by every LDM that uses the part. The header takes the owner LDM's `cnewestGci`, which can be lower." See F3 |
| `pmem_redo_recovery.md`, header | "No code has been changed", dated 2026-10-28 | Mark it as the design before the implementation and say where the code differs (step B's start, SR_HEAD) |
| `dbdih/DbdihMain.cpp:625` | "phase 2 is not yet on (X5.7)" | Remove the constant `SR_DURABLE_TAIL` (`Dbdih.hpp:2281`, always true) and the branch |
| `dblqh/DblqhPmemRedo.cpp`, `redoPmemCheckDirtyShutdown` | "Step 1 reports it …; X6 makes the node stale" | "Reported here. QMGR makes the node stale from the counts in the node-failure file (X6.7)." |

Terms to define in one place, with one example: in doubt, tail, G', stale, absent. "Absent" needs its own entry, because F2 and F4 come from treating an absent node like a node that never fell behind.

---

## 4. Not covered

- Nothing was executed: no build, MTR, unit test or TLC run.
- Disk data: the UNDO log on a second restart after G' was raised. I checked only the in-memory LCP bound.
- CREATE or DROP NODEGROUP and table reorganisation inside the tail, against the node groups in the sysfile.
- Copy fragment for a rejoining node was taken as stock behaviour, not re-read.
- `pmem_redo_tail-t.cpp` was only skimmed (table, union, count rule, DI-2) and `pmem_redo_scan-t.cpp` was not read. §6 of `impl_next_steps.md` was not read.
- `PmemRedoScan` on a poisoned line or a hole before E.
