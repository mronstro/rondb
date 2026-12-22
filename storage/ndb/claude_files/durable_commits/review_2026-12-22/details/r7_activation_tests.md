# R7: online activation (X7), the stand-alone fixes, test coverage

Tree: RONDB-1150-durable-commits-v2 with the uncommitted edits. Everything here
comes from reading; nothing was built or run. `Dih` = storage/ndb/src/kernel/
blocks/dbdih/DbdihMain.cpp, `Lqh` = .../dblqh/DblqhMain.cpp.

## 1. Findings

### B-F1. File-mode REDO: the new hold at the end of a file reads the wrong LDM's file records
- **CONFIRMED by reading. Node crash, in practice cluster crash. Affects the default RedoLogMode=file, durable commits off.**
- Commit: "Hold the REDO log at the end of a file until the next file can be used".
- Location: Lqh:14345, 14351 (`redoHeadMayNotLeaveFile`), 14374, 14377 (`redoUpdateFileChangeProblem`), 14426 (`redoMustWaitForFileChange`):
  ```
  headPtr.i = logPartPtrP->currentLogfile;
  ptrCheckGuard(headPtr, clogFileFileSize, logFileRecord);   // this instance's array
  ```
  The code around it uses the owner's array, e.g. writeNextLog, Lqh:46260:
  `ptrCheckGuard(wnlNextLogFilePtr, logPartPtrP->my_block->clogFileFileSize, logPartPtrP->my_block->logFileRecord);`
- When a log part is written by an LDM that does not own it: `m_use_mutex_for_log_parts` (Lqh:13938-13950), i.e. the number of LDMs is not 1, 2, equal to, or a divisor of the number of log parts. NoOfFragmentLogParts defaults to 4 and ClassicFragmentation to false, so this is every node with 3 LDMs or with more than 4.
- Scenario (a), an LDM without a log part (LDM 5 of 6, 4 parts):
  1. DblqhInit.cpp:320-326: "some LDM will not own any log part", `clogFileFileSize == 0`.
  2. LDM 5 writes a prepare, commit or abort record that passes the end of an mbyte: changeMbyte -> writeNextLog.
  3. writeNextLog calls `redoUpdateFileChangeProblem(signal, logPartPtrP)` at every mbyte change (Lqh:46437).
  4. `ptrCheckGuard(headPtr, 0, ...)` fails -> progError(NDBD_EXIT_POINTER_NOTINRANGE). The node stops.
  5. The other replicas write the same fragments with the same LDM number, so they stop too, within a few MB of writes.
- Scenario (b), an LDM that owns other parts (3 LDMs, 4 parts): it reads its own part's file record with that index. Results: a hold that no later event clears (prepares refused with 1220, commits wait), a missed hold (then the progError "left file ... before the change to it was done", Lqh:46291ff), or openNextLogfile() on another part's file.
- Why no guard stops it: the only early return is `c_redo_pmem_format`. ptrCheckGuard is active in release builds (off only with NDB_OPT).
- Why the tests pass: MTR runs 4 LDMs / 4 parts (default_ndbd.cnf:62). ndb_redo_pmem_shared_parts (3/4) is PMEM mode. ndb_mt_backup_ldms (6/8 and others) is file mode, but each of its LDMs owns a part and it writes little. ndb_many_fragments has 8/8.
- Fix, the same change in the 5 places:
  ```
  -  ptrCheckGuard(headPtr, clogFileFileSize, logFileRecord);
  +  ptrCheckGuard(headPtr, logPartPtrP->my_block->clogFileFileSize,
  +                logPartPtrP->my_block->logFileRecord);
  ```
  (`nextPtr` likewise.) Test-only: `delayOpenFilePtrI` and `c_delay_open_until_cleared` are per instance too, so 5090 and 5218 do not act as intended with shared parts.
- Test to add: ndb_redo_shared_parts (file mode), ldm={count=6} and {count=3}, NoOfFragmentLogParts=4, FragmentLogFileSize=4M, write more than two files per part, then a system restart and a row check. Also run ndb_redo_late_file_open and ndb_redo_file_change_hold with 3 LDMs.

### A-F1. A node failure during the Prepare round of the activation stops the master
- **CONFIRMED by reading. Node crash of the master; cluster crash if the failed node was its only peer.**
- Location: `Dbdih::durableActivateNodeFailure()`, Dih:19444-19449:
  `c_DURABLE_ACTIVATE_REQ_Counter.clearWaitingFor(nodeId);` for every failed node.
- `SignalCounter::clearWaitingFor(Uint32)` (vm/SignalCounter.hpp:92-100) calls ErrorReporter::handleAssert when the node is not waited for.
- Scenario: (1) ALL SET DurableCommits 1; the master sends Prepare to nodes 1, 2, 3. (2) Node 2 answers, which clears its bit. (3) Node 3 is slow (it creates and maps its node-failure file). (4) Node 2 fails. (5) The master clears node 2 again -> handleAssert -> the master stops.
- With two data nodes the window is narrow: node 2 has answered, the master's own answer is still queued, and node 2 fails. With three or more, any slow node opens it.
- Why no guard: the other counters in DIH are tested with isWaitingFor() first; this loop is not.
- Fix: `c_DURABLE_ACTIVATE_REQ_Counter.forceClearWaitingFor(nodeId);` (SignalCounter.hpp:107).
- Test: 4 nodes, an error insert that delays one node's Prepare answer by 5 s, `restart -n -a` of a node that has answered. Expect the SET to fail with NodeFailure and the master to stay up.

### A-F2. A data node of an older version can enter a cluster with durable commits on
- **CONFIRMED by reading. Node crash, and commits acknowledged without being durable.**
- The only version gate for a joining node is QMGR's CM_REGREQ, and only when the president has started (QmgrMain.cpp:1704-1706, `startLevel >= NodeState::SL_STARTED && durableCommitsOnOrActivating() && !ndbd_support_durable_commits(...)`). `srDurableMissing()` (Dih:554) looks at m_sr_nodes only; `durableActivateCheck()` (Dih:19207) at alive and starting nodes only. `execSTART_PERMREQ` (Dih:3687) checks no version.
- Scenario: (1) rolling upgrade, node 4 is down with the old version; SET 1 succeeds, as node 4 is not alive. (2) The whole cluster restarts together with node 4, which registers while the president is still starting: accepted. (3) Node 4's GCI is below R, so it is not an SR node; srDurableMissing() does not see it and durable commits stay on. (4) After the system restart node 4 starts as a node restart; START_PERMREQ grants it. (5) Its LQH gets the packed ZCOMMIT_DURABLE (8) and stops (`default: ndbabort()`), or its TC runs transactions without the durable protocol and acknowledges them.
- Two more ways in: an old node downgraded and started with --initial in the cluster restart; one registered or queued in NDBCNTR just before the activation.
- Second part, the mixed-version system restart of X7 item 5a cannot work: srDurableCopy() (Dih:22346) sends COPY_GCIREQ with reason RESTART_DURABLE to every alive node; the base version's switch on the reason has no such case and ends in `ndbrequire(ok)`. Error insert 7265 only makes the new code believe a node is old, so ndb_redo_pmem_durable_toggle does not see it.
- Fix: in execSTART_PERMREQ, when `masterDurableGci() != 0 && !ndbd_support_durable_commits(getNodeInfo(nodeId).m_version)`, answer START_PERMREF with an error that stops the node, and log why. For the second part, send older nodes a reason they know, or remove the claim from the documents.
- Test: needs a base-version ndbmtd, so a manual or autotest upgrade case. The START_PERMREQ check can be tested with a per-node variant of 7265.

### B-F2. Booked prepare records can pass the end of a held file
- **PLAUSIBLE. Node crash, rare. File mode with shared log parts.**
- The same commit ("Hold the REDO log at the end of a file ..."). Prepares already booked for other LDMs (`send_handle_queued_log_write`, `m_booked_redo_log_space`) are written by ZCONTINUE_WRITE_LOG -> doWritePrepareLog without a hold check. The booking is bounded by free log pages, not by the rest of the file.
- Scenario: the head enters the last mbyte while the change to that file is not done, with more booked words than are left. The booked prepares are written -> checkNewMbyte -> writeNextLog -> progError "left file ... before the change to it was done" (Lqh:46291ff).
- Needs an I/O stall of nearly a whole file. The base had silent page-0 corruption there, so this is still better than before.
- Fix: in queued_log_write(), do not book a prepare when booked words plus its size would pass the end of the current file while its change is going on or the next file is not open.
- What settles it: error insert 5114 with shared parts and large rows. Fix B-F1 first, as it hides this.

### A-F5. The rule "every node of some node group" does not hold for a node with g = 0
- **PLAUSIBLE, a design gap. Data loss, only with a forced partial start.**
- Location: QmgrMain.cpp:2578 and NdbcntrMain.cpp:2965, `dih->durableCommitsOn()`, which is the g of the node's own sysfile.
- Scenario: node 2 is down when nodes 1 and 2's cluster activates durable commits, so its sysfile has g = 0. Node 1 commits durably, then fails. Node 2 starts alone with --nowait-nodes or StartPartitionedTimeout: its rule X6.9 is off, it starts, and the acknowledged commits are gone. Plan §5.5 says the no-wait settings cannot do that.
- Fix: apply the rule also when the node's configuration has DurableCommits=1 (`durableCommitsOn() || c_durable_commits_config`).
- Settles it: whether the user wants the rule to follow the configuration. The cost is that a cluster whose activation never finished waits as well.
- Test: stop node 2, ALL SET 1, write, stop node 1, start node 2 with --nowait-nodes=1. Expect it to wait.

### A-F3. "Armed" is reported before the sysfile with g is on disk
- **CONFIRMED by reading. Minor: the guarantee is reported early, a window of one COPY_GCI round.**
- Location: `durableArmCheck()` sets `SYSFILE->durableGci = g` in memory before COPY_GCIREQ goes out (Dih:19384ff). `execDURABLE_ACTIVATE_REQ`, Request (Dih:~19083) answers CONF on `g != 0 && SYSFILE->durableGci == g`. `durableState()` (Dih:19363) returns DS_ARMED on the same test.
- Scenario: the first SET failed with MasterFailure; the new master resumes with g. The user repeats the SET between durableArmCheck() and the last COPY_GCICONF -> "on". Every node fails before the sysfile is written -> the system restart has g = 0 and drops acknowledged commits above R.
- A normal first SET is right: durableArmed() answers after COPY_GCICONF.
- Fix: in Request, `if (g != 0 && SYSFILE->durableGci == g && !c_durable_activate.m_arming)`, else queue in m_requesters. A new master that takes over during the copy must count as arming as well. For ndbinfo, set the state from the completed sysfile write.
- Test: delay COPY_GCICONF in one node, repeat the SET; it must not return before the delay ends.

### A-F4. ALL SET DurableCommits 1 says "on in all data nodes" when no node took it
- **CONFIRMED by reading. Minor, a false success.**
- Location: MgmtSrvr.cpp:1714, `if (error_code == 0 && nodeId != 0 && confirmed == 0)`. For ALL (nodeId 0) the function returns 0 when no data node is connected, or when every asked node fails while it waits.
- CommandInterpreter.cpp:3503 then prints "DurableCommits set to 1: durable commits are on in all data nodes...".
- Fix: for CFG_DB_DURABLE_COMMITS, return an error for ALL when confirmed == 0, and when an asked node failed before it answered.
- Test: stop all data nodes, `ALL SET DurableCommits 1`; expect the warning, not the success text.

### A-F6. The new default branch keeps the sections of an unknown request (uncommitted edit)
- **CONFIRMED by reading. Minor; only a future version could trigger it.**
- Location: Dih, `default:` of execDURABLE_ACTIVATE_REQ. It answers without releasing sections. A later version's request type with a section, or a fragmented one, then stops this node in sendSignal() (SimulatedBlock.cpp ~1031), which is what the branch is there to avoid.
- Fix, before the answer:
  ```
  SectionHandle handle(this, signal);
  releaseSections(handle);
  ```
  and clear `signal->header.m_fragmentInfo`, as durableActivateNotLocal() does.
- The rest of the hardening is partial by design: `ndbrequire(conf.requestType == Request)` in CONF and REF, and `m_requesters.set(refToNode(req.senderRef))` still trust another data node. That fits §11.1 (data nodes trust each other); the comment should say so.

### B-F3. Leftovers of the rebase
- **CONFIRMED. Minor.**
- "Keep the version of an unused schema object id over system restarts" holds only the test ndb_dict_restart_version; the code is in the base as e67b25ffc26. Reword it as a test commit.
- "ndb_backup_nowait waits..." adds only mysql-test/suite/ndb/t/ndb_backup_nowait_wait_id.inc, which nothing uses; the base (3f50d8219c6) has its own ndb_backup_nowait_id.inc. Drop the commit.
- "RONDB-1096: Track every node recovery state..." stands alone but sits inside the RONDB-1150 series. Move it before the first RONDB-1150 commit.

## 1b. Test coverage

### Map: guarantees
| Guarantee | Tests | What is weak |
|---|---|---|
| G1 acknowledged commits survive | GciLedgerDurableSR, PowerLoss, CrashPoints; ndb_redo_pmem_durable_online (1 row) | T1, T2, T3 below |
| G2 whole transactions | ledger (rows of one transaction), GciLedgerDurablePartialSR for two node groups, pmem_redo_tail-t | T2, T4 |
| G2 closed under dependencies | none directly | T4 |
| G3 replicas identical | ledgerReplicasAgree(), element counts only | T5 |
| G4 cost | none here (benchmark) | - |
| C, COMMIT fenced before COMMITTED | 5180, PowerLoss (emulation), persist_check | - |
| K, L, A | 5181, 5182, 5183 (DurableDelayedComplete), TakeoverReadBackupRYW | run time only, no system restart after |
| Activation | GciLedgerDurableActivate, MasterCrash (7260, 7261), online, refused, toggle | T6; no test uses 7263 |

### Map: the threat table of plan §5.6
| Threat | Tests | Covered |
|---|---|---|
| Reused transid in the tail (X4.11) | pmem_redo_tail-t for DI-2 only | the node-id hold-back: **no** |
| Dirty write in the tail (DI-1) | none found with a dirty write in the ledger | **no** |
| Wrong opCount (X4.2, X4.9) | ndb_redo_pmem_durable_commit reads opCount of 1-3 plain operations; the unit test has a wrong count | triggers, unique indexes, blobs, FKs, IgnoreError, takeover: **no** |
| Takeover misjudges COMPLETE (DI-7) | 8341, 8342 at run time; TLA+ | not followed by a system restart |
| Durable T depends on a non-durable one around g | Activate crashes only after g is armed | **no** |
| Table dropped or changed in the tail | GciLedgerDurableSchema | yes |
| Crash in steps A-C and before G' | 5186-5189, 7262, 5185, 5190 | yes; big_test in MTR |

### What no test covers, by risk
- **T1. Shared log parts.** File mode: B-F1. Durable mode: no durable test has LDMs that share a log part, and ndb_redo_pmem_shared_parts has no system restart, so phase 2 is untested with shared parts. Test: GciLedgerDurableSR -l 2 and GciLedgerSR (file mode) with ldm={count=3} and {count=6}, 4 log parts.
- **T2. opCount of anything but plain primary-key writes.** A count that is one too high makes step C abort an acknowledged transaction, silently. Test: a ledger variant on a table with a unique index, a blob and an FK with cascade, plus AO_IgnoreError inserts of existing keys in the same transaction; and a fully replicated table (GciLedgerSRFullyReplicated has no durable variant). Abort restart, then the normal ledger check. 5185 forces the count rule for every transaction: use it in one loop.
- **T3. A takeover followed by the crash of every node.** Test: 8341 and 8342 as in DurableTcCrash*, then DUMP 2375 or abort of the nodes left as soon as the acknowledgement arrives, then a system restart; the rows must have the update.
- **T4. Dependent transactions of different clients.** Each ledger writer has its own rows and waits for each commit. Test: writers that increment one shared counter row with a locking read and insert (counter, writer) in a table with other partitions. After a crash of every node: counter == number of rows, no gap, and not below the highest acknowledged value.
- **T5. Replica contents.** ledgerReplicasAgree() (testRestartGci.cpp:767-837) compares row and element counts of ndbinfo frag_mem_use, so an update missing on one replica passes. Reads go to the primary. Test: a READ_BACKUP table read with committed reads from a TC on each node, compare update values and ROW$GCI per node.
- **T6. Failures during the activation.** (i) A node that is not the master fails in the Prepare round (A-F1). (ii) Every node fails right after SET returns; today the case sleeps LedgerSeconds first. (iii) Every node fails between GCP_COMMIT(g) and armed: nothing may be half applied. (iv) A node restarts while 7263 holds the activation. (v) The master stops before any GCP_PREPARE(g) is sent.
- **T7. The transid hold-back (X4.11).** Test: with GCP saves held (7243), kill an API process and start one that asks for the same node id; it must be refused until the GCI after the failure is saved.
- **T8. Three replicas.** No durable or PMEM test has NoOfReplicas=3; the middle replica of the commit chain and "one of three stale" exist only in the model. my_3rpl.cnf exists already. Run DurableCrash*, GciLedgerDurableSR and DurableNodeFailure on it.
- **T9. Two node groups in MTR.** The ledger runs with one node group, except GciLedgerDurablePartialSR, which is big_test. The sum over node groups is otherwise tested only by autotest (.4node_durable) and the unit test. Test: GciLedgerDurableSR -l 1 with four nodes, not big_test.
- **T10. Mixed versions** (A-F2), **no node connected at SET** (A-F4), **the X6.9 rule with g = 0** (A-F5), **a dirty write in the tail**.

### Tests that can pass without checking what they claim
- **runLedgerWriter** (testRestartGci.cpp:2095-2103): a commit acknowledged by a takeover has no GCI and becomes LEDGER_UNKNOWN, "may be there or not". With LedgerDurable it must be there. A lost one passes. Fix: a third state "acknowledged, GCI unknown", required present when durable commits keep everything.
- **GciLedgerDurableNoNodeFailRecord** (testRestartGci.cpp:2502-2525) passes when the ledger check fails for any reason, a read error included. Fix: have the check return what it found, and require a lost row or different replicas.
- **5185, 5190, 992**: no test checks that the insert acted. 995 is checked, but only by ndb_redo_pmem_durable_state_lost, through the log. Fix: count the log line, as that test does.
- **DurableDelayedComplete**: "too late to check" (>= 2000 ms) prints a line and passes, for the committed read and for the exclusive lock. Fix: retry, and fail after three attempts.
- **Crashes of every node** nearly always use DUMP 2375, which stops the nodes at the first failure report, so they stop almost together. Uncoordinated stops are only in some loops of the power-loss case.
- **Skips**: in MTR a skipped case is a failure (exit code 4; exec_print_on_error accepts only 0), so skips cannot hide there. In autotest they show as skipped: TakeoverReadBackupRYW with rowsOnVictim == 0, DurableTcCrashComplete without a matching row, GciLedgerDurablePartialSR on two nodes.
- **pmem-durable-tests.txt** lacks GciLedgerDurableCrashPoints, GciLedgerDurablePowerLoss, GciLedgerDurableActivate, GciLedgerDurableActivateMasterCrash and DurableActivateRefused. MTR has them all, CrashPoints and PartialSR only with --big-test. Say so in the file's header, or add them.

## 2. Checked and refuted
### Activation
- `getSendersBlockRef()` is trustworthy: EXECUTE_DIRECT sets it to reference() (SimulatedBlock.hpp:2799, 2857), local and delayed sends set it (SimulatedBlock.cpp:1918, 1955, 2006), remote signals get it from the transporter (Packer.cpp:287-289, 304-306). DURABLE_ACTIVATE is never forwarded.
- The ndbrequire in the default branch cannot be failed by another node: it fails only if the sender is this node.
- Sections are released exactly once in durableActivateNotLocal() and in the QMGR hunk. VT_SIGNAL_SCOPE_LOCAL is what handle_sender_error uses for a Local signal.
- Two values of g: impossible. `ndbrequire(SYSFILE->durableGci == 0)` in durableArmCheck(); MASTER_GCPCONF resumes with the g any node learned.
- Master failure: g seen by some nodes -> the new master resumes; seen by none -> the activation is lost and no node committed durably; copy partly sent -> the new master repeats it.
- A node start during the activation waits: execSTART_PERMREQ refuses until armed (Dih:~3720).
- Two SET commands: Busy on one node, m_requesters across nodes.
- A stuck GCP: g is not chosen or not armed, the SET waits, the GCP monitor acts as without durable commits.
- R >= g - 1 at restart: durableArmCheck() writes g only from the save of g - 1; srDurableParams() (Dih:~612) checks it again.
- Off, then on: phase 2 runs with the old g before 0 is written; the new g is R + 1, so old durable records are below it.
- Stale g from an older sysfile: unpack_sysfile_format_v2 starts with initSysFile(); an older reader accepts the extra words.
### Stand-alone fixes
- Takeover ack ("DBTC: the takeover TC acks a commit to the API after the complete phase"): one ack per outcome in CS_FAIL_COMMITTED, COMMITTING, COMPLETED and ABORTED; the marker stays until the ack; a second TC failure rebuilds from the LQH markers.
- NDBCNTR stop fix ("NDBCNTR: keep the stop's CONTINUEB chain when stop permission arrives in SL_STARTED"): m_stop_perm is reset at each STOP_REQ.
- "Complete a GCP save whose REDO position is already written": the second loop is safe; lastPageWritten and lastWordWritten are reset at each file change.
- Schema version (code in the base, e67b25ffc26): both call sites correct.
- NDB API and receiver fixes ("NdbApi: arm the startup hack again ...", "NDB API: retry the CLOSE_COMREQ ...", "NDB API: a TRANSID_AI for a released receiver ...", "ndb binlog: the injector stops queuing empty epochs ...", "RDRS: health probes read the cluster connection ...") and the other commits of the range: no fault found. Lock order connectionMutex -> probe mutex, a leaf.
- "Keep the REDO records written before the next REDO file is open": page 0 stays in logPageZero. No fault found.
- "Hold the REDO log..." with unshared parts: no lost wake-up; commit, abort and GCI writers all covered. Its faults are B-F1 and B-F2.

## 3. Documentation and comments
| Where | Problem | Text |
|---|---|---|
| ConfigInfo.cpp:1115-1120 | Old rule: COMPLETE is not persistent at the ack (revision 15) | "Durable commits: a write transaction is acknowledged only when its COMMIT records are persistent in the REDO log of every live replica, so it survives a crash of every data node. Needs RedoLogMode=pmem; ..." |
| durable_commits_plan.md:3 | "Status: Revision 15" while the list has 16 | "Revision 16" with its date |
| ndb_version.h.in:1725-1729 | "so an older node never receives them" is false (A-F2) | "Durable commits are activated only when every alive data node runs such a version; QMGR refuses an older node once the president has started." Extend when A-F2 is fixed |
| impl_next_steps.md:1890-1892 | "in a system restart it takes part": COPY_GCIREQ(RESTART_DURABLE) stops an older node | "The case is only simulated (7265); a node of the base version stops at COPY_GCIREQ(RESTART_DURABLE)." |
| impl_next_steps.md:1974, 2322-2325 | Design that was not built: flags word in GCP_PREPARE and GCP_COMMIT, flag in GCP_SAVEREQ, "sysfile v3" | "g itself is sent in GCP_PREPARE and GCP_COMMIT; the sysfile keeps format v2 with an extension that holds g (Sysfile.hpp:60, 186)" |
| impl_next_steps.md:2356 | 7261 "crash after GCP_COMMIT(g), before save of g - 1" | "7261 the master stops in durableArmCheck(), before g goes into the sysfile" |
| Dih:19360, durableState() | "Armed" is said to mean that the copy reached the node; the test is on the memory copy | Fix with A-F3, or "Armed from the moment the copy is received; it is on disk at COPY_GCICONF" |
| Dih:18991 | "the cluster has not completed its start" is also given while a new master takes over | "the cluster has not completed its start, or a new master is taking over" |
| CommandInterpreter.cpp:3491 | After a master failure it says durable commits are not on; the new master may finish the activation | Add: "After a master failure the activation may still complete: see ndbinfo.durable_commits." |
| Dih:600-630 | Phase 2 is skipped, so acknowledged commits after R are dropped, with only a log line on the node | Document the cases (GCI below R, log of another node, a node without durable commits) in the plan §5.5 and send an infoEvent |

Terms to define once, in a short list at the top of the plan: **g** (first durable GCI), **on** (a node knows g), **armed** (g is on disk in every sysfile; only now does the guarantee hold), **R** or R_gcp, **durable tail** (GCIs after R), **G'** (restorable GCI after phase 2), **stale**.

## 4. Not covered
- No build, test or model run. B-F1 and A-F1 can be shown quickly with the tests above.
- B-F2 is not closed: the size of the booking under a stall was not computed.
- "No test" in section 1b comes from grep and from reading the ledger, the durable cases of testNodeRestart.cpp and the ndb_redo_pmem_durable_* tests. The two run-test lists were read for their case names; pmem_redo_scan-t, _slot-t, _writer-t and _format-t only by outline; the rondb_* suites run under the rondb_pmem_durable alias were not read.
- Phase 2 itself, the REDO format and the QMGR node-failure protocol belong to the other reviewers.
