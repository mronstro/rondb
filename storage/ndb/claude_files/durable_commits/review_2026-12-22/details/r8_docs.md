# R8: review of the documentation of RONDB-1150

Read only. Nothing in the repository was changed; no build, test or TLC run.
Working tree of branch `RONDB-1150-durable-commits-v2` (with its uncommitted
edits), base 44022e34fc8 (26.10-main).

Path short forms used below:

- `NDB/` = `storage/ndb/`
- `DC/` = `NDB/claude_files/durable_commits/`
- `BL/` = `NDB/src/kernel/blocks/`
- `L317` = line 317 of the file named

Contents:

1. Findings, most severe first
2. Checked and refuted
3. Stale text: file, line, wrong text, replacement
4. Terminology conflicts
5. Glossary (ready to paste)
6. `README.md` (ready to paste)
7. Structure of the documents, and the user chapter
8. Ten code comments
9. Not covered

---

# 1. Findings

CONFIRMED means: checked in the code at the place named.

## R8-1. The operator is promised more than the code gives. CONFIRMED, high

- `NDB/src/mgmclient/CommandInterpreter.cpp:580`: "every write transaction
  survives a crash of every data node."
- `NDB/src/common/mgmcommon/ConfigInfo.cpp:1115-1118`: "its acknowledgement
  waits until its COMMIT and COMPLETE records are persistent in the REDO log,
  so it survives a crash of every data node."

Two errors.

1. COMPLETE records are not persistent at the acknowledgement. They are
   written without a fence (`Dblqh::redoCompleteDurable`,
   `BL/dblqh/DblqhPmemRedo.cpp:296-326`).
2. "Every" has exceptions that no text for the operator names: a restart in
   which phase 2 does not run (R8-2), dirty writes, tables without logging,
   and the time between "on" and "armed".

Fix, `ConfigInfo.cpp`:

> "Durable commits: a write transaction is acknowledged only after the COMMIT
> record of each of its writes is persistent in the REDO log of every live
> replica and the complete phase is done. It then survives a crash of all data
> nodes, once durable commits are armed (ndbinfo.durable_commits). Not covered:
> dirty writes and tables without logging. Needs RedoLogMode=pmem; the same for
> all data nodes. ALL SET DurableCommits 1 turns them on online, 0 ends them at
> the next system restart"

Fix, mgm client help:

> "Durable commits (RedoLogMode=pmem): an acknowledged write transaction
> survives a crash of all data nodes, from the time durable commits are armed.
> Not dirty writes, nor tables without logging. ..."

## R8-2. A restart that skips phase 2 loses acknowledged commits, for good, and no document lists the cases. CONFIRMED, high

`Dbdih::srDurableParams` (`BL/dbdih/DbdihMain.cpp:590-641`) runs phase 2 only
if all of this holds:

- every starting node has a version with durable commits and
  `RedoLogMode=pmem`;
- R + 1 >= g (durable commits were armed);
- every starting node is restorable to R;
- every replica is restored from the REDO log of its own node, in one round.

Otherwise the restart goes to R and logs one warning: "durable commits after
it are lost, as phase 2 does not run: ..." (`DbdihMain.cpp:22196-22200`).

The loss is final. Without phase 2 `redoTailGci()` is false, so the scan flags
every COMMIT after R as invalidated in the REDO log (`execSr`,
`BL/dblqh/DblqhMain.cpp`, the branch `gci_hi > crestartNewestGci`). Correcting
the configuration and restarting again does not bring the commits back.

Scenario: all nodes crash; the operator starts the cluster with one node on an
older binary; the restart succeeds; acknowledged commits of the last GCI are
gone. The loss is told only in the node logs (a warning from DIH, "phase 2 does
not run" from DBLQH) and by `phase2` = 0 in ndbinfo `durable_restart`. The
cluster log says that durable commits ended, not that commits were lost.

Plan §2.2 (`DC/durable_commits_plan.md:267-273`) names only R >= g - 1 and says
"the SR itself still runs phase 2 on the durable tail".

Fix: the list above in the README (section 6, "What is not guaranteed") and in
the user chapter. Plan L269-272, replacement in section 3. Suggestion for the
architect, not a document change: send the warning also to the cluster log, as
its positive counterparts are (`infoEvent` in `srDurableCopy`), and consider a
stop instead of a silent loss.

## R8-3. The documents say opCount matters only for a partial restart. It decides ordinary full restarts. CONFIRMED, high

- `DC/durable_commits_plan.md:895-897` (risk 4): "It matters only for the
  partial-SR fallback."
- `DC/impl_next_steps.md:339-340`: "A wrong opCount only matters for the
  partial-SR fallback (risk 4)."
- Plan L584 (title "Partial SR"), L597 ("Fallback rule"), L845.
- `BL/dblqh/PmemRedoTail.hpp:180-187`: "else by the fallback".

Since revision 15 a COMPLETE has no fence. After a power loss the last
COMPLETEs of each log part are normally missing. Then the count rule decides:
`TailUnion::commits` = a COMPLETE found, or `fallbackCommits()`
(`PmemRedoTail.cpp:325-350`). It is used in every restart that runs phase 2.

Scenario: a developer adds a new path that writes rows (a trigger, a foreign
key action), reads risk 4, and accepts an opCount that is one too high. After a
power loss of all nodes the sum of the counts is not opCount, and an
acknowledged transaction is aborted.

Fix: replacement text in section 3; code comments 4 and 10 in section 8.

## R8-4. Three documents still say the COMPLETE record is persistent before locks are released or signals sent. CONFIRMED, high

- `DC/durable_commits_plan.md:317-318` (§3.2): "At COMPLETE, on every replica,
  after that replica's COMPLETE record is persistent". Contradicts §3.3 at
  L350 of the same file.
- `DC/pmem_redo_design.md:198-204` (E8): "the COMMIT or COMPLETE record is
  persisted ... before the next COMMIT, COMMITTED, COMPLETE or COMPLETED signal
  is sent. This holds always". Contradicts its own table at L212.
- `DC/durable_commits_plan.html:551-579` and the text around L444: the K
  barrier in the swimlane, "Each replica persists twice".
- `DC/impl_next_steps.md:274-275`, `:2277`, `DC/implementation_plan.md:67`
  (milestone M3), `NDB/CLAUDE.md` index row "locks held until the COMPLETE
  record is persistent".

Scenario: a reviewer checks the code against E8, finds no fence in
`redoCompleteDurable`, and reports a durability bug, or adds a fence that
doubles the persist cost. Or the reviewer believes "a visible row has a
persistent COMPLETE" and builds an argument on it. The true statement is: a
visible row means that every live replica has a persistent COMMIT.

## R8-5. "Commit point" names two different moments. CONFIRMED, medium

- `BL/dbtc/DbtcMain.cpp:8558`, in `execDIVERIFYCONF`: "THIS IS THE COMMIT
  POINT". `durable_commits_plan.html:527`: "commit point, GCI assigned".
- `DC/durable_commits_plan.md` (invariants, §3.1, §5.6) and
  `DblqhPmemRedo.cpp:300-303`: the commit point is when the COMMIT record of
  every write is persistent on every live replica.

The first is when TC may no longer abort. The second is when a restart will
commit the transaction. Between them a crash of all nodes may abort it. The
correctness argument rests on the difference.

Fix: use "commit decision" for the first and "commit point" for the second,
everywhere. Add to the old comment in `execDIVERIFYCONF`: comment 1 in
section 8.

## R8-6. "Phase 1, 2, 3" of the restart collide with the phases that DBLQH and its log lines use. CONFIRMED, medium

The plan: phase 1 = restore to R, phase 2 = the durable tail, phase 3 = raise R
to G'. DBLQH already had restart phases, and prints them: "Completed LDM
restart phase 1", "completed LDM restart phase 3", "Starting REDO log execution
phase %u". The plan's phase 2 runs inside round 0 of DBLQH's phase 3. The
plan's phase 3 runs after DBLQH's phase 4.

Scenario: an operator reads "phase 3 completed" and later "phase 2 of the
restart: every SR node is done", and thinks that the restart went backwards.

Fix: name them "tail recovery" (phase 2) and "GCI raise" (phase 3) in the
documents, and keep "phase 2" in log lines only as "phase 2 (durable tail)".
Mapping table in the glossary; code comment 9 in section 8.

## R8-7. There is no entry document. CONFIRMED, medium

`NDB/CLAUDE.md:17` sends the reader to `durable_commits_plan.md`: 1004 lines,
which begin with a revision history that uses terms defined 380 lines later.
20 439 lines in total, and nearly every status line says "plan" or "No code has
been changed" (`impl_next_steps.md:3`, `implementation_plan.md:3`,
`pmem_redo_design.md:4`, `pmem_redo_write_path.md:3`), although X1-X7 are
implemented. A reader cannot tell built from planned.

Fix: the README in section 6, status lines in section 3, structure in section 7.

## R8-8. The illustrated plan shows a protocol that was not built. CONFIRMED, medium

`DC/durable_commits_plan.html` says "revision 13" (L402). It still shows the
barrier for COMPLETE, rule F, a verdict for rule F (L1058), dirty writes that
become normal writes (L1150) and "Steps X1, X3-X8 planned" (L410). A banner at
L405 tells of rule F only. It is the document a reviewer opens first, as it has
the pictures.

Fix: regenerate it for revision 16, or put this at the top: "History. This page
shows revision 13. Since then: rule F is dropped; a COMPLETE record is written
without a fence; dirty writes are best effort. Read README.md."

## R8-9. An unknown result is reported as "aborted", and only a planning note says so. CONFIRMED, medium

`Ndb::abortTransactionsAfterNodeFailure` (`NDB/src/ndbapi/Ndbif.cpp:325-367`)
gives a transaction in state `sendTC_COMMIT` the error 4010, "Node failure
caused abort of transaction", and commit status Aborted. 4010 is a temporary
error. The comment there says: "Since the transaction was not found in the phase
after the node failure it cannot have been committed". That holds when another
data node took over. It does not hold when all data nodes failed: nobody looked.
With durable commits the restart may commit that transaction. An application
that retries on the temporary error writes twice.

The known note is `DC/impl_next_steps.md:1111-1119` (API-1, "to decide"). It
belongs in the README and in the user chapter: after 4010 on a commit, read
before you write again. Proposed text for the comment in the code:

> "... it cannot have been committed, if a data node was left to take over. When
> every data node failed, the result is unknown: with durable commits (RONDB-1150)
> the system restart may commit the transaction (API-1)."

## R8-10. The description of step B lacks two rules that correctness needs. CONFIRMED, medium

Plan L446-460 describes the exchange per log part, with entries of transid and
count. The code (`NDB/include/kernel/signaldata/SrTail.hpp`,
`BL/dblqh/DblqhProxy.cpp`, `BL/dblqh/DblqhPmemRedo.cpp`):

- entries have transid (2 words), count, gci_hi and opCount, summed per node
  by the DBLQH proxy;
- the rescan counts a COMPLETE only after a durable COMMIT of the same
  transaction in the tail of the same log part (DI-2). Without it an old record
  of a reused transid could commit a transaction;
- G' covers also the GCI of each in-doubt transaction that commits, not only
  the highest GCI that step A executed.

The second rule is in §5.6 but not where the step is described.

## R8-11. Numbers that a developer copies are wrong. CONFIRMED, medium

- `BL/ERROR_codes.txt:260`: "durable commits 5180-5199: next 5184". 5185-5190
  are in use (L464-485).
- `BL/ERROR_codes.txt:25` "Next QMGR 965" and `:262` "Next DBDIH 7251" do not
  name the ranges of the branch (990-995 and 7260-7265 are used). The line for
  DBTC (L264) does.
- `DC/implementation_plan.md:257` "CFG ids 711-716 are free": 713-720 are used.
- `DC/durable_commits_plan.md:861`, `impl_step1_lqh_write.md:436`, `:780`,
  `:888`: the reservation is 32 words, not 46 (`PmemRedoFormat.hpp`, `RESERVE`).
- `NDB/include/kernel/signaldata/DumpStateOrd.hpp:210-214`: DUMP 2372 has the
  commands 0-6; 5 and 6 are missing.

## R8-12. A comment promises that every restart commits. CONFIRMED, medium

`BL/dblqh/DblqhPmemRedo.cpp:301-302`: "its commit point, after which every
restart commits it". Only a restart that runs phase 2 (R8-2).
Replacement: "after which every restart that runs phase 2 commits it
(Dbdih::srDurableParams() says when it runs)".

## R8-13. Names in the documents that do not exist in the code. CONFIRMED, low

Searched in `NDB/src`, `include`, `plugin`, `test` and `tools`, zero hits each:
`__DurableCommits`, `RedoPersistScheme` as a public parameter (the code has the
hidden `__RedoLogPmemPersistScheme`), `durable_commit_stats`, `D_NF`,
`OP_COMPLETE_LOGGED`, `takeOverCompleteSent`, `CPF_SELF`, `AF_AFTER_COMMIT`,
`GCP_ACTIVATE_DURABLE`, `srHeadSeq`. Also not built: error inserts 5184, 5205,
8343, 8344, 1040 and 1041; sysfile "v3" (it is an extension of format v2, with
g only); the SR_HEAD field "restart sequence" (the third word is g).

## R8-14. The plan says "nothing in the REDO changes before every part is done". CONFIRMED, low

Plan L490 and L740. The scan of step A already flags the COMMITs of dirty
writes in the tail (`execSr`, the branch after the test of `CF_DURABLE`). The
documents place this in step C (plan L111-113, L753; `impl_next_steps.md:1161`;
`tla/README.md:14-16`, `:84-87`).

Harmless: such a COMMIT is never queued and never counted, so a repeated
restart gets the same verdicts. The text should say so, because "repeatable" is
one of the three guarantees.

---

# 2. Checked and refuted

- **"The count rule can differ between nodes."** No. Every worker gets the same
  union and the same node groups (START_RECREQ section 1), and DBDIH checks
  that all START_RECCONFs report the same G' (`execSTART_RECCONF`).
- **"A row can be visible before its COMPLETE record is written."** No.
  `execCOMPLETE` and `execCOMPLETEREQ` both call `redoCompleteDurable` before
  the local commit.
- **"The API can be told of a commit at the end of the commit phase."** No.
  `execDIVERIFYCONF` sets `TF_LATE_COMMIT` with `TF_DURABLE`, and
  `sendApiCommitAndCopy` asserts it (debug builds).
- **"A repeated restart may decide differently after dirty COMMITs were
  flagged."** No, see R8-14.
- **"node_fail_file.html is stale, as the other html file is."** No stale
  statement found against `NodeFailFile.hpp`, `QmgrMain.cpp` and
  `NdbcntrMain.cpp`: recorded before PREP_FAILCONF, one seq per failure round,
  retraction after a lost arbitration, order of the start state, the wait of
  X6.9.
- **"Error 5205 or 5184 is missing from ERROR_codes.txt."** They are free, not
  missing.
- **"rondb-docs already has something on durable commits."** No: no hit for
  DurableCommits, RedoLogMode or nodefail in the 173 files of
  `latex/` of the rondb-docs repository.

---

# 3. Stale text

## 3.1 `DC/durable_commits_plan.md`

| Line | Wrong text | Replacement |
|---|---|---|
| 3 | "Revision 15, 2026-11-24" | "Revision 16, 2026-11-26. X1-X7, X8.1, X8.2 and X8.4 are implemented." (L125 already says revision 16) |
| 9-10 | "base RONDB-1124-exec-fixes, commit e74c3fc82d5" | "base 26.10-main, commit 44022e34fc8 since 2026-11-30" |
| 13-28 | table of documents | add `README.md`, `step1_phases.md`, `node_fail_file.html`, `tla/`, `qemu_cxl_test.md`, `ndb_suite_nvdimm.md`; or replace it by a link to the README |
| 111-113, 753 | "step C invalidates their COMMITs" | "the scan of step A invalidates their COMMITs" |
| 156-162 | "commits if any part has seen a COMPLETE, aborted otherwise" | "commits if any part has a COMPLETE for it, or if the count rule of §5.5 finds the COMMIT of each of its operations on every starting replica; aborted otherwise" |
| 190-191 | "two persists per replica on the commit path (0.4-4 µs per replica...)" | "one persist per replica on the commit path, that of the COMMIT (0.2-2 µs per replica...)" |
| 193 | "Every logged table." | "Every logged table. Dirty writes are best effort: durable from their GCP save, as today." |
| 203, 254 | "names to be decided" | "`RedoLogMode`", "`DurableCommits`" |
| 258 | "(a flag in GCP_PREPARE/GCP_COMMIT)" | "(g itself, the fourth word of every GCP_PREPARE and GCP_COMMIT while it is not 0; the save of g - 1 writes it into the sysfile)" |
| 269-272 | "Deactivation only by a cluster restart ... still runs phase 2" | add: "Exception: with a starting node of an older version or with RedoLogMode=file, phase 2 does not run. The restart goes to R_gcp, commits after it are lost, their COMMIT records are invalidated, and durable commits end." |
| 284-287, 409, 537-539, 577 | line numbers of old commits | function names: `execCOMMIT`, `execCOMMITREQ`, `execCOMPLETE`, `execCOMPLETEREQ`, `commitReqLab`, `localCommitLab`, `execSr`, `execCLOSE_COMCONF` |
| 317-318 | "after that replica's COMPLETE record is persistent" | "after that replica's COMPLETE record is written. It has no fence; the next fence in the log part persists it (§3.3)" |
| 371-372 | dirty writes "need a COMPLETE record written along with their COMMIT" | "dirty writes, which commit at prepare time: their COMMIT has no `CF_DURABLE`, they write no COMPLETE and are best effort (DI-1)" |
| 407-411 | "Not done any more: the rewrite of commit records above R_gcp" | add: "except the COMMIT of a dirty write, which the scan flags; and all of them when phase 2 does not run" |
| 436-438 | "A violation is a crash (corrupt log)" | "Step A does not check it. The rescan counts a COMPLETE only after a durable COMMIT of T in the same part (DI-2)" |
| 446-460 | step B per part, entry = transid and count | "Each worker sends its in-doubt set to its DBLQH proxy. The proxy sums the counts of its workers and sends the set of the node to the proxies of all SR nodes. An entry is transid, count, gci_hi, opCount. Each worker then scans its tail again for COMPLETEs of the union. A COMPLETE counts only after a durable COMMIT of the same transaction in the same part. Hits go to every worker of every SR node. G' = the highest of R_gcp, the GCIs step A executed, and the GCIs of the in-doubt transactions that commit" |
| 490, 740 | "Nothing in the REDO changes before every part is done" | "Before every part is done only COMMITs of dirty writes are flagged. They are never queued or counted, so a repeated restart reaches the same verdicts" |
| 506-508, 851 | SR_HEAD "(R_gcp, G', restart sequence), so that a repeated SR finds the same state" | "SR_HEAD (R_gcp, G', g). Only the tools read it. A repeated restart stops at COMPLETED_GCI(G') or reads the same tail again" |
| 533-535 | "ring of records", "appends" | "two slots for each node id, written in turn" |
| 579-580 | "or a new signal" | "in section 0 of CNTR_START_REQ; QMGR also uses the records in the election" |
| 584, 597 | "Partial SR", "Fallback rule" | "The count rule", and as first sentence: "It decides in every restart each transaction whose COMPLETE records did not survive. After a power loss that is the normal case for the last transactions." |
| 729-732 | "if it held ABORTs ... persisted its ABORT" | delete (rule F) |
| 755 | takeover misjudges whether COMPLETE was sent | delete (rule F) |
| 845 | "partial-SR fallback" | "count rule" |
| 861-864 | "from 10 to 46 words ... two FILLERs ... 192 bytes" | "from 10 to 32 words: COMMIT 12, FILLER at most 14, COMPLETE 4, NEXT_MBYTE 2. A small update is PREPARE 20 + COMMIT 12 + COMPLETE 4 = 36 words = 144 bytes, plus 0-14 words of FILLER for the barrier of the COMMIT" |
| 895-897 | "It matters only for the partial-SR fallback" | "It decides every transaction whose COMPLETE did not survive, in every restart. Too high: an acknowledged transaction is aborted. Too low: the same, as the sum must be equal" |
| 898-906 | "until the GCI in which that node failed has been saved" | "until the GCI after the one in which it failed is restorable (`execAPI_REGREQ`). Implemented" |
| 912-916 | "8-80 % ... is the expected second iteration" | "with one persist per operation, 4-40 %. The adaptive scheme is implemented as the hidden setting `__RedoLogPmemPersistScheme`" |
| 936-942 | deliverables `commit_path_design.md`, `verification_plan.md` ... | these were never written; point to `impl_next_steps.md` |
| 961 | "C/K/L/A/F" | "C/K/L/A" |
| 970-979 | table X1-X8 without a state | add a column: X1-X7 done, X8.1, X8.2, X8.4 done, the rest open |

## 3.2 `DC/impl_next_steps.md`

| Line | Wrong text | Replacement |
|---|---|---|
| 3-9 | "plan, 2026-10-28. No code changed ... (rev 9) ... Line numbers are for commit 7128c75dca4" | "Work packages X1 and X3-X8. X1-X7, X8.1, X8.2 and X8.4 are implemented; each section says what was built. Text marked [V] with line numbers is the plan of 2026-10-28 and is history." |
| 176-181, 267-268 | "C/K/L/A/F" | "C, K, L and A" |
| 194 | "Twenty-two configurations" | "Twenty-six" (L1363; 26 `.cfg` files) |
| 274-275 | "before its COMPLETE record is persistent" | "before its COMPLETE record is written" |
| 283-296 | column F; "abort if no COMPLETE was sent"; "abort after commit" | delete column F; both rows: "commits on the replicas left" |
| 339-340 | "only matters for the partial-SR fallback" | "decides every transaction without a COMPLETE in the starting logs, in every restart" |
| 391-394 | `OP_COMPLETE_LOGGED` | "`m_committed_log_space == RESERVED_TAIL` is the guard" |
| 613, 669, 810, 862, 1071, 1678, 2251 | `__DurableCommits` | `DurableCommits` |
| 946, 1278-1283 | partial SR is refused until X6 | "not built; X6 allows it" |
| 1161-1162, 2391 | "invalidated in step C" | "invalidated by the scan of step A" |
| 1240-1241 | SR_HEAD with `m_restart_seq` | "SR_HEAD (R, G', g)" |
| 1264-1265, 2325 | "Sysfile v3", srHeadR/G/Seq | "extension `EXT_DURABLE_GCI` of format v2, holding g; written only when g is not 0" |
| 1573-1591 | `D_NF/`, NDBFS, 18 KB, read by NDBCNTR | "`nodefail.dat` in REDO path 0, 20 480 bytes, mapped by QMGR, read with pread at the start. See `node_fail_file.html`" |
| 1948-1949 | "warn on mismatch" | "a different value on one node is a configuration error" |
| 1964-1990 | activation: all nodes ask, flag `GCP_ACTIVATE_DURABLE`, flag in GCP_SAVEREQ | "superseded; see `DurableActivate.hpp`: Set, Request, Prepare, MapFile" |
| 2099, 2205, 2343 | `RedoPersistScheme` | `__RedoLogPmemPersistScheme` (hidden) |
| 2277 | M3 "after COMPLETE is persistent ... F aborts on node failure" | "rows visible only after the commit point, acknowledgement after the last COMPLETED" |
| 2299-2301, 2322-2324 | signal contents, "flags word" | "see `DurableActivate.hpp` and `SrTail.hpp`"; "fourth word = g" |
| 2349 | "Next lines are stale" | delete, after the fix of R8-11 |
| 2354-2358 | table of error inserts | drop 8343, 8344, 1040, 1041; add 992-995, 7264, 7265, 5185-5190 |
| 2380 | `durable_commit_stats` | "not built; `durable_restart` exists (X5)" |
| 2411-2425 | "proposed" for Q3, Q6, Q7, Q10, Q11 | "taken" |

## 3.3 `DC/implementation_plan.md`

| Line | Wrong text | Replacement |
|---|---|---|
| 3 | "plan, 2026-10-28. No code has been changed." | "History: the plan of 2026-10-28. What was built is in README.md." |
| 18 | "(revision 11)" | "(revision 16)" |
| 67 | "rows visible only after COMPLETE is persistent" | "rows visible only after the commit point" |
| 87 | `if (c_redo_pmem)` | `if (c_redo_pmem_format)` |
| 213 | "C/K/L/A/F" | "C/K/L/A" |
| 226 | "(transid, count, gci_hi)" | "(transid, count, gci_hi, opCount)" |
| 231-234 | "They change only once durable commits are active" | "Most change only once durable commits are active. LQH_TRANSCONF has 19 words always." (I checked LQH_TRANSCONF, GCP_PREPARE, GCP_COMMIT and the packed COMMIT, not all fourteen) |
| 241, 292 | `CPF_SELF`; "step C invalidates" | "best effort: no `CF_DURABLE`, no COMPLETE, flagged by the scan of step A" |
| 257 | "CFG ids 711-716 are free" | "713-720 are used" |
| 262 | `durable_commit_stats` | "`durable_restart`" |
| 263 | "NDBCNTR 1040-1049" | delete |
| 264 | "2372-2374" | "2372-2375" |
| 296-301 | proposals Q-B5, Q-B6, Q-B10 | "built as proposed"; for Q-B10: "in REDO path 0" |

## 3.4 The step-1 documents

| File:line | Wrong text | Replacement |
|---|---|---|
| `pmem_redo_design.md:3-4` | "No code has been changed" | "Implemented (step 1, phases 1-11)" |
| `:198-204`, `:543` | "the COMMIT or COMPLETE record is persisted ... This holds always" | "The COMMIT record is persisted as part of handling the COMMIT signal, before the next COMMIT or COMMITTED signal and before a local commit. This holds always. The COMPLETE record is written before the local commit and before the next COMPLETE or COMPLETED signal, without a fence (plan revision 15)" |
| `:313` | SR_HEAD "restart sequence" | "g" |
| `:411-412` | "(names to be decided)" | delete |
| `:442-448` | "COMMIT and COMPLETE each persisted at once", 192 B, 576 B | "only the COMMIT is persisted at once"; recompute the table |
| `:466-477` | "persists twice per replica ... 0.4-4 µs ... 2R ... 0.8-8 µs ... 8-80 %" | "persists once per replica ... 0.2-2 µs ... R ... 0.4-4 µs ... 4-40 %" |
| `:526-532` | "(COMMIT, COMMITTED, COMPLETE, COMPLETED)" | "(COMMIT, COMMITTED)" |
| `pmem_redo_write_path.md:3` | "design, first iteration. No code has been changed." | "History: the first design. COMPLETE has no barrier and rule F is dropped; see `pmem_redo_design.md`." The §3 title at L384, L268, L401 and L404 then need no edit |
| `pmem_redo_recovery.md:271` | "a COMMIT or COMPLETE must be persistent" | "a COMMIT must be persistent" |
| `pmem_redo_format.md:429` | "restart sequence" | "g" |
| `impl_step1_lqh_write.md:104, 436, 780, 888` | 46 words, 26 + 20 | 32 words, 26 + 6 |
| `:176, 197, 352, 369, 451-454, 778, 859` | `AF_AFTER_COMMIT`, rule-F ABORT | delete, or one banner: "rule F was dropped" |
| `impl_step1_platform.md:55, 373-374, 777` | CFG ids 711-715 | 713-717 |
| `impl_step1_recovery_test.md:596, 1101` | `AF_AFTER_COMMIT` | delete |
| `:644-645` | "Next DBLQH 5155" | "see `ERROR_codes.txt`" |
| `ndb_suite_nvdimm.md:132` | "(712)" | "(714)" |
| `tla/README.md:3-4` | "phase 2 as X5 plans it" | "phase 2 as X5 built it" |
| `tla/README.md:14-16, 84-87` | "step C invalidates its COMMIT" | "the restart invalidates its COMMIT (in the code, the scan of step A)" |
| `tla/README.md:19` | "To check (2026-11-24)" | "Checked (2026-11-24), passes" |

One banner line per step-1 implementation document is enough. They need no
line-by-line repair if they become history (section 7).

## 3.5 `durable_commits_plan.html`

See R8-8. Places that contradict the code: L402, L405-410, L444, L551-561,
L575-579, L686, L699, L754, L761, L803-806, L812, L889, L911-964, L1023, L1037,
L1045, L1058, L1106, L1150, L1187-1206. That is too many for a patch.

## 3.6 `NDB/CLAUDE.md`

| Where | Wrong text | Replacement |
|---|---|---|
| L17, index row | "RONDB-1150 plan to make ... locks held until the COMPLETE record is persistent ... start at `durable_commits_plan.md`" | "RONDB-1150: acknowledged commits survive a crash of all data nodes. REDO log on persistent memory, COMMIT records persisted before COMMITTED, late acknowledgement, a second restart phase for the tail of the REDO log, a node-failure file, online activation. Start at `README.md`" |
| §durable_commits | one paragraph of several hundred words for `step1_phases.md` | one line for each file, as in section 7 |
| same | "the reservation of 46 words" | "the reservation" |

## 3.7 Code, configuration and error lists

| File:line | Wrong text | Replacement |
|---|---|---|
| `ConfigInfo.cpp:1115`, `CommandInterpreter.cpp:580` | see R8-1 | see R8-1 |
| `NDB/include/mgmapi/mgmapi_config_parameters.h:362` | "a barrier per COMMIT (default)" | "a barrier per log part and PACKED_SIGNAL (default)" |
| `DumpStateOrd.hpp:210-214` | commands 0-4 | add "5 / 6 = a barrier for every COMMIT / one shared by the COMMITs of a log part (default)" |
| `BL/dblqh/DblqhMain.cpp:46723-46726` | "... with `__RedoLogPmemPersistScheme`=adaptive (the default)" | "5: every COMMIT has its own barrier. 6 (the default): the COMMITs of a log part share one, at the end of the PACKED_SIGNAL, or of the scheduler round with the adaptive scheme" |
| `ERROR_codes.txt:260` | "next 5184" | "next 5191; 5184 is free" |
| `ERROR_codes.txt:25`, `:262` | no word of the ranges of the branch | add "Next QMGR 996 (RONDB-1150, 990-998)" and "Next DBDIH 7266 (RONDB-1150, 7260-7279)" |
| `ERROR_codes.txt:464-466` (5185) | "(the fallback)" | "(the count rule)" |
| `NdbinfoTables.cpp:1460` and the log text "by the fallback" | `committed_by_fallback` | `committed_by_count`, while no release has the table |

---

# 4. Terminology conflicts

## 4.1 One term, two or more meanings

| Term | Meanings today | Proposal |
|---|---|---|
| commit point | (a) GCI assigned in `execDIVERIFYCONF`; (b) the COMMIT of every write persistent on every live replica | (a) "commit decision", (b) "commit point" |
| phase | restart phases 1-3 of the plan; DBLQH's REDO phases 1, 3, 4 and the rounds inside 3; start phases (STTOR); prepare, commit and complete phase; implementation phases 1-11 of step 1 | always with its noun: "restart phase 2 (tail recovery)", "DBLQH REDO phase 3", "start phase 3", "commit phase". Drop implementation phases from code comments |
| step | step 1 (= X2); S1-S7; steps A, B, C of tail recovery | keep only A, B, C |
| tail | the durable tail (records after R); the tail of the REDO log (its oldest part, as in "tail problem", error 410); `RESERVED_TAIL` (the part of a reservation kept until COMPLETE) | "durable tail" and "REDO log tail" in full; rename `RESERVED_TAIL` to `RESERVED_COMPLETE` if the code is touched anyway |
| head | the head of the REDO log; SR_HEAD (a record) | keep; the glossary separates them |
| takeover | a new TC finishes the transactions of a failed one; a new DIH master takes over the GCP protocol; a new president in QMGR; a starting node takes over a fragment | "TC takeover", "GCP master takeover", "new president", "fragment takeover" |
| COMPLETE / completed | the COMPLETE signal; the COMPLETE record; the COMPLETED signal; the complete phase; the COMPLETED_GCI record; `lastCompletedGCI` | always with "signal", "record", "phase" or "GCI" |
| R | the restart GCI (R_gcp); the number of replicas (plan §3.2, "R·t_c") | R is the GCI; write "number of replicas" |
| W | the write unit, 64 bytes; write rules W1-W7 | keep W for the unit |
| E | the end of the log; decisions E1-E20 | keep E for the end; write "decision E8" |
| C | invariant C; step C; "a C place" | "invariant C", "step C" |
| S | S1-S7 steps; the suffix of the checksum | write out |
| M1, M3 | milestones; parts of the crash test method | write out |
| X | X1-X8 work packages; the failed node X in examples; an X lock | node names in examples: 1, 2, 3, 4 |
| barrier | a persist barrier; a wait of all LDMs or nodes in a restart ("restart barrier") | "fence" for the first, "synchronisation" for the second |
| stale | a node whose REDO may lack commits; also used in the documents for old text | keep for the node |

## 4.2 One meaning, several terms

| Meaning | Terms in use | Use this |
|---|---|---|
| make a record safe against power loss | persist, sync, flush, force, fence, barrier, drain | "persist" for the goal; "fence" for the instruction that ends it; "flush" only for the write-back of a cache line; "sync" only for files (fsync) |
| commit by equal counts | count rule, fallback, node-group rule, partial-SR fallback | count rule |
| the GCI that a restart restores | R, R_gcp, restart GCI, newest restorable GCI, `crestartNewestGci` | restart GCI (R) in a restart; newest restorable GCI in a running cluster |
| first GCI with durable commits | g, durable GCI, activation GCI | durable GCI (g) |
| a restart of all nodes | system restart, SR, cluster restart | system restart |
| nodes in the restart | SR nodes, starting nodes, `m_sr_nodes` | SR nodes |
| a node that must not use its own log | stale, not restorable, `m_withLogNotRestorable` | stale; "unsafe shutdown" is one reason for it |
| a thread that owns fragments | LDM, worker, DBLQH instance | LDM |
| the acknowledgement at the end | late ack, late commit, invariant A | late acknowledgement |

## 4.3 Numbering

The documents use more than a dozen number series: C/K/L/A(/F), G1-G3, D0-D8, DI-1..,
E1-E20, P0-P6, Q1-Q13, Q-A, Q-B, R1-R18, S1-S7, V1-V5, W1-W7, X1-X8. Q1 means
one thing in `pmem_redo_design.md` and another in `impl_next_steps.md`. R5 in a
code comment (`PmemRedoFormat.hpp:135`) is a decision of the implementation
plan, next to R, the GCI.

Code comments refer to them (E8, E9, S5.7, X5.4, DI-1, R5, R6, D4, Q-B11). After
the merge few readers will have the plan open. Proposal:

- Keep as permanent names: invariants C, K, L, A; guarantees G1-G3; steps A, B,
  C; validity rules V1-V5.
- In code comments say the rule first, and the number after it if at all.
- The others are history. The README lists what each series was:

| Series | Is | File |
|---|---|---|
| D0-D8, conclusions 1-9 | decisions of the reviews | `durable_commits_plan.md` |
| E1-E20, S1-S7 | decisions and parts of the REDO log on persistent memory | `pmem_redo_design.md`, `impl_step1_*.md` |
| R1-R18, Q-A, Q-B | points settled between the plans, questions to the architect | `implementation_plan.md` |
| X1-X8, DI- | work packages, design issues | `impl_next_steps.md` |
| P0-P6 | first division of the work, replaced by X1-X8 | `durable_commits_plan.md` |

---

# 5. Glossary (ready to paste as `DC/glossary.md`)

Each definition was checked in the code. "Not" = not to be confused with.

## Transactions

**Commit decision.** The moment TC gets a GCI for the transaction and may no
longer abort it. Code: `Dbtc::execDIVERIFYCONF`. Not: the commit point.

**Commit point.** The moment the COMMIT record of every write is persistent on
every live replica. From here on tail recovery commits the transaction. TC knows
it when the last COMMITTED arrives. Code: `Dbtc::execCOMMITTED`,
`execCOMMITCONF`. Not: the old comment "THIS IS THE COMMIT POINT" in
`execDIVERIFYCONF`, which marks the commit decision.

**Prepare, commit and complete phase.** The three message rounds of a write
transaction. Prepare locks the rows and writes PREPARE records. Commit writes
COMMIT records. Complete makes the rows visible and releases the locks. Not: the
phases of a restart.

**Durable transaction.** A transaction with a GCI of g or later that has at least
one counted write. Code: `TF_DURABLE`, `OP_DURABLE`; in the log `CF_DURABLE`.

**opCount.** The number of writes on logged tables in the transaction, with the
writes of triggers, without dirty writes. Every durable COMMIT record carries it.
The count rule compares against it. Code: `m_durable_op_count` (DBTC),
`m_op_count` (DBLQH), `COMMIT_OP_COUNT`. Not: the count a node reports in step B,
which is the number of COMMIT records it holds.

**Late acknowledgement (invariant A).** The API is told of the commit after the
last COMPLETED signal, not after the last COMMITTED. Code: `TF_LATE_COMMIT`,
`sendApiLateCommitSignal`; after a TC takeover TCKEY_FAILCONF.

**COMPLETE signal.** TC's order to each replica to finish. TC sends it only after
the commit point. Code: `GSN_COMPLETE` (packed), `GSN_COMPLETEREQ`. Not: the
COMPLETED signal, which is the answer.

**Dirty write.** A write that commits during the prepare phase, without the later
rounds. It is not covered: its COMMIT record has no `CF_DURABLE`, and a restart
skips it after R. Code: `dirtyOp`, `doWritePrepareLog`.

**TC takeover.** Another node's TC finishes the transactions of a failed TC. It
asks every DBLQH what it holds. Code: `execLQH_TRANSCONF`, `DURABLE_FLAG`. Not:
GCP master takeover (DBDIH), election of a new president (QMGR).

## Invariants

**C.** A replica persists its COMMIT record before it sends COMMITTED or passes
COMMIT on. Code: `commitReqLab`, `redoPersistOp`, `redoResumeParked`.

**K.** A replica writes its COMPLETE record before it makes the row visible and
before it sends COMPLETED or passes COMPLETE on. There is no fence. Code:
`redoCompleteDurable`.

**L.** A changed row becomes visible, and its lock is released, only at COMPLETE,
on the primary replica too. Code: `redoLocalCommitAtComplete`.

**A.** See late acknowledgement.

## Global checkpoints

**GCI.** Global checkpoint identity. A number that grows about every two seconds.
A transaction belongs to one GCI. In code often `gci_hi`. Not: epoch.

**Epoch, micro GCP.** A finer number, gci_hi and gci_lo, that grows every 100 ms
or so. COMMIT records hold both. Durable commits use only gci_hi to decide.
Code: `m_micro_gcp`.

**GCP save.** The round in which every node makes its REDO log durable up to a
GCI. After it the GCI is restorable. Code: `GCP_SAVEREQ`, `COPY_GCIREQ`.

**Newest restorable GCI.** The highest GCI to which a system restart can restore
the cluster, from the sysfile. Code: `Sysfile::newestRestorableGCI`.

**Restart GCI (R, R_gcp).** The newest restorable GCI that a system restart starts
from. Code: `crestartNewestGci` in DBLQH.

**G'.** The GCI that tail recovery raised R to: the highest of R and the GCIs of
all transactions it committed. Code: `gciPrime`, `m_gciPrime`, `c_sr_gci_prime`;
ndbinfo `gci_prime`.

**Durable GCI (g).** The first GCI in which transactions commit durably; 0 = off.
Code: `Sysfile::durableGci`, `m_durable_gci`.

**Sysfile.** A small file on each data node with the restorable GCI and the state
of every node. g is in an extension of it. Code: `Sysfile.hpp`,
`EXT_DURABLE_GCI`.

## The REDO log

**Log part.** One of the sequences of REDO files of a node. Records of one log
part have an order; records of two have none. An LDM writes to one log part; with
more LDMs than log parts, several LDMs share one. Code: `LogPartRecord`. Not:
partition or fragment, which are pieces of a table.

**Fragment, replica.** A fragment is one partition of a table. A replica is a copy
of it on one node. The primary replica is the last to commit in the chain.

**PREPARE, COMMIT, COMPLETE, ABORT record.** The records of one operation in one
log part. Code: `PmemRedoFormat.hpp`, `TYPE_*`. PREPARE holds the change; COMMIT
points back to it.

**COMPLETED_GCI record.** Says that the log part is durable up to a GCI. Not: the
COMPLETE record.

**SR_HEAD record.** Written at the new head after tail recovery: R, G', g. Only
the tools read it. Not: the head of the log.

**FILLER record.** Fills a write unit, so that a persisted unit is not written
again. At most 14 words.

**Write unit (W).** 64 bytes. Code: `PmemRedo::W_BYTES`.

**Head and tail of the REDO log.** The head is where the next record goes. The tail
is the oldest record still needed. Error 410 means that the head came too near
the tail. Not: the durable tail.

**End of the log (E).** The place after the last valid record, found by the
checksums at a restart. Code: `m_pmem_end`, `PmemRedoScan`.

**Reservation.** The 32 words that an operation reserves at PREPARE for its later
records. A durable operation gives back 26 at COMMIT and the last 6 at COMPLETE.
Code: `RESERVE`, `RESERVED_FULL`, `RESERVED_TAIL`.

**Invalidated COMMIT.** A COMMIT record with the flag `RF_INVALIDATED`. Every later
restart skips it.

## Persistent memory

**Persist.** Make bytes safe against a power loss: copy them to the mapping, write
back the cache lines, then fence. Code: `redoPersist`, `redoPersistCommit`.

**Flush.** Write one cache line back. Not enough alone. Code: `ndb_pmem_flush`.

**Fence.** The instruction that waits until the earlier copies and flushes of this
thread are done (`sfence` on x86). The code calls it drain; the documents often
barrier. Code: `ndb_pmem_drain`, `redoPmemFence`; ndbinfo `barriers`.

**Persist scheme.** How many COMMITs share a fence. Immediate (default): those of
a log part in one PACKED_SIGNAL. Adaptive: those of one scheduler round. Code:
`c_redo_parked`, `__RedoLogPmemPersistScheme`.

**Parked operation.** An operation whose COMMIT record is written and which waits
for the shared fence before it answers. State `WAIT_REDO_PERSIST`.

**Test mode.** `__RedoLogPmemTestMode` = emulated or nodax: PMEM mode without
persistent memory. It survives a process crash, not a power loss.

**Unsafe shutdown.** The device reports that it may have lost writes at a power
loss. The node is then stale. Code: `TF_UNSAFE`, `NF_F_UNSAFE_SHUTDOWN`.

## Restart

**System restart (SR).** All data nodes start from their files. Not: a node restart,
where a node copies from a running cluster.

**SR nodes.** The nodes that take part in the system restart. Code: `m_sr_nodes`.

**Durable tail.** The records in a log part after R. Code: `redoTailGci()`. Not: the
tail of the REDO log.

**Tail recovery (phase 2).** The part of a system restart that decides the
transactions of the durable tail, in steps A, B and C. Code: `redoTail*`,
`StartRecReq::DF_TAIL`. It runs inside round 0 of DBLQH's REDO phase 3.

**Step A.** Each log part is read to its end. A transaction whose COMPLETE is
found in the same part is executed at once.

**Step B.** The nodes exchange what is left, and look for COMPLETEs of it.

**Step C.** Each log part decides each transaction that is left, and executes or
invalidates its COMMITs.

**GCI raise (phase 3).** DBDIH sets the restorable GCI to G' on every node. Code:
`srDurableCopy`, `CopyGCIReq::RESTART_DURABLE`.

**DBLQH REDO phases.** DBLQH's own numbers, in its log lines. 1: find the end of
the log. 3: execute the log, in rounds (`csrPhasesCompleted`). 4: clear the log
after the head. They map as follows:

| Plan | DBLQH |
|---|---|
| phase 1, restore to R | restore of the LCP, REDO phase 1, REDO phase 3 |
| phase 2, tail recovery | REDO phase 3, round 0, after the records up to R |
| phase 3, GCI raise | after REDO phase 4 and START_RECCONF, in DBDIH |

**In doubt.** A transaction with a COMMIT but no COMPLETE in the durable tail of
some log part after step A. Code: `TailTable`; the union over all nodes is
`TailUnion`, `m_union`.

**Hit.** A COMPLETE, found in step B, of a transaction that is in doubt somewhere.
Code: `SR_TAIL_HIT_REP`, `Entry::hit`.

**Count rule.** Commit if in each node group all SR nodes hold the same number of
the transaction's COMMIT records, and the numbers of the node groups add up to
opCount. Code: `TailUnion::fallbackCommits`; ndbinfo `committed_by_fallback`. The
name "fallback" is misleading: it is the normal case after a power loss.

**Partial system restart.** A system restart without all nodes. With durable
commits it needs all nodes of some node group and one node that is not stale in
every node group. `StartPartitionedTimeout` and `StartPartialTimeout` do not
change that.

## Node failures

**Node-failure file.** `nodefail.dat`. Each node records there which node failed
and in which GCI, before it acknowledges the failure to the president. Code:
`NodeFailFile.hpp`, QMGR.

**Outlived.** A node outlived a failure if it kept running after it. Code:
`outlived()`, `NFR_OUTLIVED`.

**Stale node.** A node that failed after R while a node of its node group outlived
it, or one with an unsafe shutdown. The cluster may have committed without it. It
does not take part in the system restart; it joins later by a node restart. Code:
`Qmgr::nodeFailStale`, `m_withLogNotRestorable`.

**Failure round.** One run of PREP_FAILREQ to COMMIT_FAILREQ. Nodes that fail in
one round get the same sequence number and do not outlive each other.

**President, master.** The president leads QMGR (membership). The master leads
DBDIH (GCP, LCP, restart). Usually the same node, but two roles.

## Activation

**Activating, on, armed, ending.** Activating: requested, no g yet. On: commits of
GCI g and later follow the durable protocol. Armed: g - 1 is restorable, so the
guarantee holds. Ending: turned off, but on until the next system restart. Code:
`Dbdih::durableState`; ndbinfo `durable_commits.state`.

---

# 6. `README.md` (ready to paste as `DC/README.md`)

````markdown
# Durable commits (RONDB-1150)

This page explains what durable commits do and how they work. It describes the
code as built. Terms are defined in `glossary.md`.

## 1. The problem

RonDB acknowledges a commit when every live replica has it in memory. The REDO
log goes to disk later, with the next global checkpoint (GCP save), about every
two seconds. If one node fails, its peers have the data. If **all** nodes fail at
once, for example by a power loss, the cluster restarts to the last saved GCI.
Commits after it are lost, although the application was told that they succeeded.

Durable commits close that gap. The REDO log is placed on persistent memory. A
commit is acknowledged only when the log of every live replica holds it safely.
A system restart then also recovers the transactions after the last saved GCI.

Two settings control this:

- `RedoLogMode=pmem`: the REDO log is a set of memory-mapped files on persistent
  memory. It can be used without durable commits.
- `DurableCommits=1`: the protocol on this page. It needs `RedoLogMode=pmem` on
  every data node.

## 2. The parts

A **node group** is a set of nodes that hold the same data. Each table is split
into **fragments**; each fragment has one **replica** on every node of its node
group. One of them is the primary. A node has several **log parts**, the
independent sequences of its REDO log. Records in one log part have an order.
Records in two log parts have none.

| Block | Its part in durable commits |
|---|---|
| DBTC | Runs the transaction. Counts its writes (opCount). Acknowledges the commit |
| DBLQH | Locks rows, writes the REDO log, executes it at a restart |
| DBLQH proxy | One per node. At a restart it exchanges sets between nodes |
| DBTUP, DBACC | Hold the rows and the locks. A local commit makes a row visible and unlocks it |
| DBDIH | Global checkpoints, the sysfile, online activation, control of the restart |
| QMGR | Node failures. Writes the node-failure file |
| NDBCNTR | Decides which nodes take part in a system restart |
| NDBFS | Opens and maps the REDO files. It is not used for each write |

## 3. The life of a transaction

One write, two replicas. P is the primary replica, B the backup.

```
API          DBTC              DBLQH on P             DBLQH on B
 |--write---->|                     |                      |
 |            |--LQHKEYREQ--------->| lock, PREPARE        |
 |            |                     |--LQHKEYREQ---------->| lock, PREPARE
 |            |<---------------------------LQHKEYCONF------|
 |--commit--->|                     |                      |
 |            | get GCI       <-- COMMIT DECISION: TC may no longer abort
 |            |--COMMIT(opCount)-------------------------->| COMMIT, fence
 |            |                     |<--COMMIT-------------|
 |            |                     | COMMIT, fence        |
 |            |<--COMMITTED---------|                      |
 |            |               <-- COMMIT POINT: a restart will commit it
 |            |--COMPLETE--------------------------------->| COMPLETE, no fence
 |            |                     |                      | row visible, unlock
 |            |                     |<--COMPLETE-----------|
 |            |                     | COMPLETE, no fence   |
 |            |                     | row visible, unlock  |
 |            |<--COMPLETED---------|                      |
 |<--commit OK|                     |                      |
```

Words in capitals on the right are REDO records. A **fence** waits until the
bytes are safe in persistent memory. The fence of the COMMIT also makes the
PREPARE safe, as both are in the same log part.

Without durable commits the primary makes the row visible at COMMIT, and TC
acknowledges after the last COMMITTED, or after the last COMPLETED for some
tables (READ_BACKUP).

Four rules hold for every durable transaction:

- **C**: a replica persists its COMMIT record before it sends COMMITTED or passes
  COMMIT on.
- **K**: a replica writes its COMPLETE record before the row becomes visible and
  before it sends COMPLETED or passes COMPLETE on. There is no fence.
- **L**: a row becomes visible, and its lock is released, only at COMPLETE. This
  is new for the primary.
- **A**: the API is told of the commit only after the last COMPLETED.

TC sends COMPLETE only after every COMMITTED. So these follow:

- If anybody saw the change, or was told of the commit, then every live replica
  has a persistent COMMIT record for every write.
- If any COMPLETE record exists, the same is true.

**Cost.** Row locks on the primary are held for one more message round. Each
replica waits for one fence per write, or shares it with other operations. For a
table without READ_BACKUP the acknowledgement comes one round later.

## 4. What each REDO record proves

| Record | Safe when | Proves |
|---|---|---|
| PREPARE | with the COMMIT of its operation | Nothing alone. It holds the change |
| COMMIT | before COMMITTED is sent (fence) | TC decided to commit, and this replica can apply this write. It holds transid, GCI and opCount, and points to its PREPARE |
| COMPLETE | with the next fence in the log part | Every live replica had a persistent COMMIT for every write |
| ABORT | with the next fence | The operation was aborted before the commit decision |
| COMPLETED_GCI | at a GCP save | The log part is durable up to that GCI |

**opCount** is the number of writes of the transaction on logged tables, with the
writes of its triggers. It must be exact. The restart depends on it.

## 5. The restart after a crash of all nodes

R is the last saved GCI. G' is the GCI that the restart reaches in the end.

1. **Restore to R**, as without durable commits.
2. **Tail recovery** ("phase 2" in the code). It decides each transaction after R:
   - **Step A.** Each log part reads its records after R in log order. It keeps
     COMMITs by transaction id. When it finds the COMPLETE of a transaction, it
     executes that transaction's COMMITs. What is left is **in doubt**.
   - **Step B.** The nodes exchange their in-doubt sets, with the number of COMMITs
     that each node holds. Each log part looks for COMPLETEs of the transactions
     that others hold in doubt, and reports them.
   - **Step C.** Each log part decides what is left. All decide the same, as all
     have the same data.
3. **GCI raise.** DBDIH sets the restorable GCI to G' on every node.

The decision in step C:

- **Commit** if some log part has a COMPLETE for the transaction.
- **Commit** if the **count rule** holds: in each node group all restarting nodes
  hold the same number of its COMMITs, and the numbers of the node groups add up to
  opCount.
- **Abort** otherwise. Its COMMIT records are flagged, so that no later restart
  uses them.

The count rule is not a special case. COMPLETE records have no fence, so a power
loss normally takes the last ones.

**Example.** Node group 0 has nodes 1 and 2. Node group 1 has nodes 3 and 4. Each
transaction writes one row in each node group, so opCount is 2. All nodes lose
power. The logs hold:

| | node 1 | node 2 | node 3 | node 4 | Verdict |
|---|---|---|---|---|---|
| T1 | COMMIT | COMMIT | COMMIT | COMMIT | commit |
| T2 | - | COMMIT | COMMIT | COMMIT | abort |
| T3 | COMMIT | COMMIT | COMMIT | COMMIT, COMPLETE | commit |

- **T1 was acknowledged, and all its COMPLETEs were lost.** The counts are 1, 1 in
  node group 0 and 1, 1 in node group 1. They are equal in each group, and
  1 + 1 = 2 = opCount. T1 commits.
- **T2 was in its commit phase.** Node 1 had not yet written its COMMIT. The counts
  in node group 0 are 0 and 1. They differ, so T2 is aborted everywhere. That is
  safe: TC had not got every COMMITTED, so it sent no COMPLETE. Nobody saw T2,
  and nobody was told that it committed.
- **T3 has one COMPLETE, on node 4.** Node 4 executes it in step A. In step B
  node 4 reports the COMPLETE, and nodes 1, 2 and 3 commit T3 too.

A transaction like T2 whose COMMITs had all been written would commit, although
the API got no answer. That is correct: the result was unknown to the API.

## 6. Node failures

The count rule needs every restarting node to know all commits on its fragments.
A node that failed earlier does not. RonDB must find it and keep it out.

**Example.** R is 100. Same four nodes.

1. Node 1 fails in GCI 101.
2. Nodes 2, 3 and 4 each write "node 1 failed in GCI 101" into their
   **node-failure file** (`nodefail.dat`, on persistent memory). Only then do they
   acknowledge the failure to the president of the cluster. So no transaction
   commits without node 1 before the failure is recorded.
3. T commits on node 2 alone in node group 0, and is acknowledged.
4. All nodes lose power before GCI 101 is saved.
5. At the restart, node 1 looks healthy: its own files say R = 100. But node 2
   recorded its failure in GCI 101 > R, and node 2 ran on after it. Node 1 is
   **stale**.
6. Nodes 2, 3 and 4 do the system restart and recover T. Node 1 then joins by a
   node restart and copies the rows.

A node is stale only if a node of its own node group outlived its failure. If a
whole node group fails one node after the other, the last one is not stale. Nodes
that fail in one round do not outlive each other.

A node is also stale if its device reports that it may have lost writes at the
power loss (an unsafe shutdown).

A system restart needs, with durable commits:

- in every node group, one node that is not stale;
- all nodes of at least one node group.

The second rule makes sure that a node is there which ran to the end and knows
every failure. Until both hold, the restart waits. `StartPartialTimeout` and
`StartPartitionedTimeout` do not shorten this wait. If every node is there and a
node group still has no usable node, the start stops with an error.

If TC's node fails during a commit, another TC takes over. It asks every replica
what it holds, and finishes the transaction by the same rules. A transaction after
the commit decision is never aborted because of a node failure.

## 7. Turning it on

- **From the start:** `DurableCommits=1` in the configuration, the same on all data
  nodes.
- **Online:** `ALL SET DurableCommits 1` in the management client. The master DBDIH
  asks every node to map its node-failure file. At the next GCI switch it picks
  **g**, the first durable GCI, and sends g with the GCP signals. When g - 1 is
  saved, g goes into the sysfile, and the command returns. Durable commits are then
  **armed**. Before that, commits already follow the new protocol, but a crash of
  all nodes may still lose them, as they can depend on transactions before g.
- **Off:** `ALL SET DurableCommits 0`. It takes effect at the next system restart.
  That restart still recovers the tail first.

See ndbinfo `durable_commits` for the state, `durable_restart` for what the last
restart did, `node_failure_records` for the node-failure file, and
`redo_log_pmem` for the log.

## 8. What is not guaranteed

- **Restarts without tail recovery.** It does not run if a starting node has an
  older version or `RedoLogMode=file`, if durable commits were not yet armed, if a
  starting node can be restored only to a GCI below R, or if a replica must be
  restored from the REDO log of another node. The restart then goes to R. Commits
  after R are lost **for good**, as their records are flagged. The node log has a
  warning. Check the configuration before you restart a crashed cluster.
- **Dirty writes** are durable from their GCP save, as before.
- **Tables without logging** are empty after a system restart, as before.
- **Unknown results.** If all nodes fail while a commit is under way, the API gets
  error 4010, a temporary error. The transaction may still be committed by the
  restart. Read before you write again.
- **Devices that lie.** A device that loses writes and does not count dirty
  shutdowns cannot be detected.
- **Test modes.** `__RedoLogPmemTestMode` survives a crash of the processes, not a
  power loss.
- **Lost data.** If all copies of a node group are lost or stale, the restart waits
  or stops. There is no forced start to R.

Limits: no encrypted file system and no `Diskless` with `RedoLogMode=pmem`; a
change of `RedoLogMode` needs an initial node restart; no node of an older version
may join while durable commits are on; no node may start during the activation; an
API node that failed is let in again only when the GCI after its failure is
restorable.

## 9. Code map

Under `storage/ndb/src/kernel/blocks/`:

| What | Where |
|---|---|
| Durable flag and opCount | `dbtc/DbtcMain.cpp`: `execLQHKEYCONF`, `execDIVERIFYCONF`, `sendCommitLqh` |
| Commit point, acknowledgement | `execCOMMITTED`, `sendApiCommitAndCopy`, `sendApiLateCommitSignal` |
| TC takeover | `execLQH_TRANSCONF` |
| COMMIT, COMPLETE at a replica | `dblqh/DblqhMain.cpp`: `execCOMMIT`, `commitReqLab`, `execCOMPLETE`, `localCommitLab` |
| Record writers, persist | `dblqh/DblqhPmemRedo.cpp`: `writeCommitLogPmem`, `redoCompleteDurable`, `redoPersistOp`, `redoResumeParked` |
| Format, checksum, end of the log | `dblqh/PmemRedoFormat.hpp`, `PmemRedoScan.hpp` |
| Tail recovery | `dblqh/DblqhMain.cpp`: `execSr`; `DblqhPmemRedo.cpp`: `redoTail*`; `PmemRedoTail.hpp`; `DblqhProxy.cpp`; signals in `SrTail.hpp` |
| When tail recovery runs; GCI raise | `dbdih/DbdihMain.cpp`: `srDurableParams`, `srDurableCopy` |
| Activation | `DbdihMain.cpp`: `durableArmCheck`, `durableArmed`, `durableState`; `DurableActivate.hpp` |
| Node-failure file | `qmgr/NodeFailFile.hpp`; `qmgr/QmgrMain.cpp`: `recordNodeFailures`, `retractNodeFailures`, `readNodeFailFile` |
| Who may restart | `ndbcntr/NdbcntrMain.cpp`: `trySystemRestart`, `update_withLog`; `QmgrMain.cpp`: `check_startup` |
| Persistent memory primitives | `storage/ndb/include/portlib/ndb_pmem.h` |

Tests: MTR `ndb_redo_pmem_*`, of which `ndb_redo_pmem_durable_*` for this page;
`ndb_gci_ledger`; autotest `pmem-durable-tests.txt`; unit tests `pmem_redo_*-t`.

## 10. What to read next

1. `glossary.md`.
2. `durable_commits_plan.md` §3 (commit), §5 (restart), §5.6 (why all or nothing).
3. `node_fail_file.html` for node failures.
4. `tla/README.md` for the model that checks the protocol.
5. `pmem_redo_design.md` and `pmem_redo_format.md` for the log on persistent memory.
6. `step1_phases.md` and `impl_next_steps.md` for how it was built, with the tests.
````

---

# 7. Structure of the documents, and the user chapter

## 7.1 Proposed order

| Group | Files | Action |
|---|---|---|
| Entry | `README.md`, `glossary.md` | new, sections 5 and 6 |
| Design, kept true to the code | `durable_commits_plan.md` | rename to `durable_commits_design.md`; move the revision history, §0, P0-P6 and the X table to the history; fix section 3.1 |
| | `pmem_redo_design.md`, `pmem_redo_format.md` | keep; fix E8 and the cost table |
| | `node_fail_file.html` | keep as it is |
| | `tla/` | keep; four small fixes |
| Tests | `qemu_cxl_test.md`, `qemu_cxl/`, `ndb_suite_nvdimm.md` | keep; move to `testing/` |
| History | `implementation_plan.md`, `impl_next_steps.md`, `step1_phases.md`, `impl_step1_*.md`, `pmem_redo_recovery.md`, `pmem_redo_write_path.md` | move to `history/`, one banner line each, no other repair |
| | `research_*.md` (6 files) | move to `history/research/` |
| Illustrated | `durable_commits_plan.html` | regenerate from the design, or move to `history/` with the banner of R8-8 |

Before the move: take the open points out of `impl_next_steps.md` (X8.3, X8.5,
API-1) into tickets or a short `open_points.md`. Otherwise they are lost in
the history. Links between the documents, and the comments in the code that name
`impl_next_steps.md` and `impl_step1_*.md`, must follow the move.

The least that helps the reviewer of the pull request now: add the README and the
glossary, fix R8-1, R8-3, R8-4 and R8-12, and put status lines on the plans.

`NDB/CLAUDE.md`: one line for each file above, and "start at `README.md`".

## 7.2 User documentation, the rondb-docs repository

New chapter `latex/rondb_durable_commits.tex`, in `mkdocs.yml` under "Concepts in
RonDB" after "Non-blocking Two-phase Commit". Outline:

1. What a commit guarantees today (network durability), and what durable commits add
2. Requirements: persistent memory, a DAX file system, `RedoLogMode=pmem`, one path
   for each NUMA node, versions; how to check the start-up verdict in the node log
3. Move a running cluster to `RedoLogMode=pmem` by rolling initial node restarts
4. Turn durable commits on and off; the states activating, on, armed, ending
5. How it works, in one page: the message diagram and the count example of the README
6. Cost: one more round of lock hold, one fence for each write and replica, late
   acknowledgement; what to measure
7. After a crash of all nodes: start all nodes; which nodes the restart waits for and
   why; messages in the log; ndbinfo `durable_restart`
8. What is not guaranteed (README section 8), with error 4010 for application
   developers
9. Reference: parameters, ndbinfo tables, log messages, management commands

Existing chapters to change (checked statements first):

| Chapter | Change |
|---|---|
| `rondb_checkpoints_global_redo.tex:9-17` | "Network Durability": add the durable mode, link |
| `rondb_nonblocking_2pc.tex:174-281, 387-410` | the protocol when durable; "weakens the ACID property D" is no longer always so |
| `rondb_resiliency_model.tex:252-259` | cluster crash: which commits survive |
| `rondb_failure_protocols.tex:83-91` | the node-failure file is written before PREP_FAILCONF |
| `rondb_advanced_fs_config.tex:41`, `rondb_hardware_setup.tex` | REDO log on persistent memory, `FileSystemPathRedoLog` |
| `rondb_online_config.tex`, `rondb_mgm_client.tex` | `ALL SET DurableCommits` |
| `rondb_ndbinfo.tex` | four tables |
| `rondb_startup_phases.tex` | tail recovery; when the restart waits |
| `rondb_upgrade.tex` | all nodes on the new version first; no older node while on; a restart with an older node loses the tail |
| `rondb_troubleshoot.tex` | the warnings of R8-2, the waits |

---

# 8. Ten code comments

Ordered by how much the correctness of the feature depends on them.

**1. `BL/dbtc/DbtcMain.cpp:8558`, `execDIVERIFYCONF`.** Says "THIS IS THE COMMIT
POINT", which RONDB-1150 uses for something else. Add after the block:

```
   * RONDB-1150: the documents of durable commits call this the commit
   * decision. TC does not abort the transaction after it, whatever node
   * fails. It is not yet safe against a crash of every node: that is the
   * commit point, when the last COMMITTED has arrived (execCOMMITTED()).
```

**2. `BL/dbtc/DbtcMain.cpp:9092`, `execCOMMITTED`, before `sendApiCommitAndCopy`.**
Nothing says that the whole protocol turns here.

```
  /**
   * RONDB-1150: the commit point of a durable transaction. Every live
   * replica of every write has persisted its COMMIT record before its
   * COMMITTED (invariant C), so a system restart commits the transaction
   * from here on. Only now may COMPLETE be sent: it makes rows visible,
   * and a COMPLETE record found at a restart is taken as proof that every
   * COMMIT is there. Sending one COMPLETE earlier could commit half a
   * transaction. The API is told after the complete phase (invariant A).
   */
```

The same in one line at `execCOMMITCONF` (L16295): "The commit point after a
takeover or with parallel commit, see execCOMMITTED()."

**3. `BL/dblqh/DblqhMain.cpp:16130-16137`, `commitReqLab`.** "A C place of E8" says
nothing without the design document.

```
    /**
     * RONDB-1150, invariant C: the COMMIT record is persistent before this
     * replica passes COMMIT on or sends COMMITTED. TC takes COMMITTED as
     * proof that the record survives a power loss. A signal sent before the
     * fence could lead to an acknowledged transaction that the restart
     * aborts. The fence also covers the PREPARE, earlier in the same log
     * part. One fence serves all operations of a log part in this
     * PACKED_SIGNAL, or scheduler round with the adaptive scheme: the
     * operation is parked and goes on in redoResumeParked().
     */
```

**4. `BL/dblqh/PmemRedoTail.hpp:180-187`, `commits` and `fallbackCommits`.** "The
fallback" makes the main rule look like an exception.

```
  /**
   * Step C: commit e? Yes if a COMPLETE was found for it, else by the count
   * rule: in each node group every SR node holds the same number of e's
   * COMMITs, and the numbers of the node groups add up to opCount.
   *
   * The count rule decides in every restart, not only without some nodes:
   * a COMPLETE is not fenced, so a power loss takes the last ones. A
   * transaction past its commit point always passes: every live replica
   * persisted its COMMITs, no COMMIT is aborted after the commit decision,
   * and a node that missed some is stale and not an SR node. So opCount
   * must be exact, and srNodes must not hold a stale node.
   */
```

**5. `BL/dbdih/DbdihMain.cpp:582-589`, `srDurableParams`.** Does not say what is
lost.

```
 * When phase 2 does not run, the restart goes to R. Every COMMIT after R is
 * then invalidated in the REDO log (execSr()), so acknowledged durable
 * commits after R are lost for good, also for a later restart. The caller
 * logs a warning with *why. Every new condition here is a new way to lose
 * commits; add it to the list in durable_commits/README.md §8.
```

And the string "phase 2 is not yet on (X5.7)" (L627): "phase 2 is turned off in
this build (SR_DURABLE_TAIL)".

**6. `BL/dblqh/DblqhPmemRedo.cpp:296-309`, `redoCompleteDurable`.** Good, but one
clause is wrong (R8-12). Replace "after which every restart commits it" by "after
which every restart that runs phase 2 commits it (Dbdih::srDurableParams())".

**7. `BL/dblqh/DblqhMain.cpp:16273`, `localCommitLab`.** No comment, although every
path to a visible row passes here.

```
/**
 * The local commit: the row becomes visible and its lock is released.
 * RONDB-1150, invariant L: for a write of a durable transaction this may run
 * only at COMPLETE, after redoCompleteDurable(), on the primary too
 * (redoLocalCommitAtComplete()). At COMMIT it would show a row that a
 * restart may still abort. redoCheckPersisted() checks only that the
 * operation's COMMIT is persistent, and only in debug builds.
 */
```

**8. `BL/dblqh/DblqhPmemRedo.cpp:2186-2194`, `redoTailNextVerdict`.** "In-doubt
transactions of one part share no row (plan §6)" is the ordering proof, and gives
no reason.

```
 * Two in-doubt transactions of one part never write the same row, so their
 * order does not matter. The later one could lock the row only after the
 * earlier one's COMPLETE on this replica (L), whose record was written to
 * this same log part before (K). The later one's COMMIT comes after it in
 * the log. If that COMMIT is in the log, so is the COMPLETE, and step A has
 * executed the earlier one.
```

(The last sentence rests on the log ending at the first record that is not valid,
which `PmemRedoScan` ensures.)

**9. `BL/dblqh/DblqhMain.cpp:41027`, `execSr`, and `srPhase3Start`.** Two sets of
phase numbers meet here.

```
 * RONDB-1150: "phase 2" in comments and log lines about the durable tail is
 * not a phase of this block. It is the recovery of the records after R, and
 * runs here in round 0 (csrPhasesCompleted == 0) of the REDO execution, which
 * this block calls phase 3:
 *   records up to R   executed as always
 *   records after R   step A here; steps B and C in redoTailPartAtEnd() and
 *                     redoTailNextVerdict(), once the part is at its end E
 *   dirty writes      a COMMIT after R without CF_DURABLE is invalidated in
 *                     this scan, before the exchange. No step counts it, so
 *                     a repeated restart decides the same.
```

**10. `BL/dbtc/Dbtc.hpp:1286-1291`, `m_durable_op_count`.** Says what is counted,
not why it must be exact.

```
     * A system restart commits a transaction without a COMPLETE only if the
     * COMMIT records it finds add up to exactly this number (count rule,
     * PmemRedoTail.hpp). One too many or too few, and an acknowledged
     * transaction is aborted. A new way to write a logged row must be counted
     * here if and only if DBLQH writes a durable COMMIT for it.
```

Smaller ones, in the same files:

- `PmemRedoFormat.hpp:130-135`: "Step 1 releases them all at COMMIT (R5)" ->
  "A COMMIT that is not durable releases them all; a durable one keeps the 6 words
  of COMPLETE and NEXT_MBYTE until COMPLETE (RESERVED_TAIL)".
- `Dblqh.hpp:2353-2354`: "They stay 0 until the REDO log is written through the
  mapping (phase 8)" -> delete. `:2370`: "the copy-out of phase 8" ->
  "redoCopyOut()".
- `Dblqh.hpp:3513`: "its COMMIT, a durable one from X4" -> "its COMMIT, if the
  transaction is durable".
- `DblqhPmemRedo.cpp:64-65`, `:423`: "Phase 8 copies the page" ->
  "redoCopyOut() copies the page". Phase 8 was a step of the implementation; here
  it reads like a phase of the restart.

---

# 9. Not covered

- `research_*.md` (6 files, 4920 lines), `step1_phases.md` and the three
  `impl_step1_*.md`: sampled, not read line by line. I treated them as history.
  Expect more stale text there of the kinds in section 3.4.
- The script part of `durable_commits_plan.html` (after about L1217) and the
  scripts in `qemu_cxl/`: not checked.
- `tla/DurableCommits.tla` and the 26 configurations: only the README was compared
  with the code. No TLC run.
- Of the signals named in `implementation_plan.md:231-234` only four were checked.
- Replacement texts were not compiled or rendered. The line numbers are of the
  working tree on 2026-12-22.
- The cost figures 0.2-2 µs and 4-40 % are the documents' own numbers, halved for
  one persist in place of two. They are not measured.
