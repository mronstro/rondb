# RONDB-1150 — Implementation plan for the steps after step 1 (X1, X3–X8)

Status: **plan, 2026-10-28. No code changed.** Part of the implementation
plan for the master plan `durable_commits_plan.md` (rev 9). The other three
parts plan step 1 (X2, the REDO on PMEM): `impl_step1_platform.md`,
`impl_step1_lqh_write.md`, `impl_step1_recovery_test.md`.

All paths are relative to `storage/ndb/`. Line numbers are for commit
`7128c75dca4`. **[V]** = verified in the code at the cited line, **[I]** =
inferred. Sizes: S ≤ 4, M 5–12, L > 12 person-days (pd).

---

## 0. What this plan assumes from step 1 (X2)

| Step 1 deliverable | Used by |
|---|---|
| `redoPersist(part)`, `redoPersistOp(op)`, per-op `m_redo_end_lsn`, per-part `m_pmem_persisted` (`pmem_redo_design.md` E7) | X4.4, X4.5, X4.10, X5.6, X8.1 |
| COMMIT writer with transid, gci_lo, opCount (0 until X4) and flags `CF_DURABLE`, `RF_INVALIDATED`; ABORT writer; COMPLETE type 11 in the format (E13) | X4.3, X4.5, X4.10 |
| Atomic `RF_INVALIDATED` store + flush (E9) | X5.2, X5.5 |
| Exact end of log E from phase 1, zeroing `[E, end of mbyte)` (E11, E12) | X5.2–X5.6 |
| NDBFS `OM_MAP_SYNC` and the `ndb_pmem` helpers (E14, S1, S3) | X6.1 |
| Dirty-shutdown count recorded in the control area (E17) | X6.7 |
| Power-loss emulation and the S7 checker of acknowledged writes | X3 |
| Persist counters in ndbinfo (E19) | X8.3 |

If a step-1 plan names these differently, the names here follow it.

---

## 1. Overview

| Phase | Content | Size | Depends on | Demonstrable at the end |
|---|---|---|---|---|
| X1 | TCKEY_FAILCONF after COMPLETE in takeover | S (4 pd) | — | READ_BACKUP read-your-writes after a TC failure |
| X3 | Ledger, crash of all nodes, power-loss runs, TLA+ model | M (15 pd) | X2 (S7) | Losses only above R_gcp, measured |
| X4 | Commit path: flag, opCount, barriers, local commit at COMPLETE, late ack, API hold-back (rule F dropped) | L (50 pd) | X2, X3 | Durable protocol running; node failures tested |
| X5 | SR phases 1–3: one scan, exchange, verdicts, raise to G' | L (50 pd) | X4 | **Zero ledger losses after a full crash, all nodes starting** |
| X6 | Node-failure file, stale nodes, D4 check, partial SR fallback, a node group with all its nodes | M (17 pd) | X5 (X6.1 only X2) | Zero losses with a node failure in the tail GCI and with partial SR |
| X7 | Online activation at g, arming, deactivation by SR, ndbinfo, version gate | M (17 pd) | X4 (X7.1–7.2), X5 | Activation on a running cluster |
| X8 | Adaptive fencing, benchmarks, `redoLogReader`, documentation | L (32 pd) | X4 (X8.1–8.2), X5–X7 | Published numbers, rondb-docs chapters |

Total about 185 pd after step 1. Critical path in §9.

---

## 2. X1 — Takeover ack fix

**Goal.** After a TC takeover the API gets TCKEY_FAILCONF only after the
takeover TC has finished the COMPLETE phase. Today it is sent before
COMPLETEREQ, which also breaks READ_BACKUP read-your-writes after a TC
failure (`research_commit_protocol.md` §1 item 7).

**Exit criteria.** No TCKEY_FAILCONF before the last COMPLETECONF of that
transaction; new test passes; existing takeover tests in
`daily-basic-tests.txt` pass.

### X1.1 Move the ack (S, 1 pd)

| Place | Today | Change |
|---|---|---|
| `completeTransAtTakeOverDoOne`, case CS_FAIL_COMMITTED, `DbtcMain.cpp:14685-14707` | `sendTCKEY_FAILCONF` at `14694` [V], then `toCompleteHandlingLab` | Remove the send |
| `check_finished_commit_handling`, takeover branch, `DbtcMain.cpp:15502-15506` | `sendTCKEY_FAILCONF` at `15505` [V], then `toCompleteHandlingLab` | Remove the send (the non-takeover branch `sendApiCommitAndCopy` stays) |
| `check_finished_complete_handling`, takeover branch, `DbtcMain.cpp:15892-15900` | CONTINUEB, `handleGcp`, `releaseTakeOver` | Call `sendTCKEY_FAILCONF` first |
| CS_FAIL_COMPLETED, `DbtcMain.cpp:14769-14781` | ack at once | Unchanged (nothing left to complete) |

- `sendTCKEY_FAILCONF` clears `commitAckMarker` (`DbtcMain.cpp:14851`) [V],
  and `releaseApiConnectFail` asserts it is RNIL (`21946`) [V]. With the
  send before `releaseTakeOver` the assertion still holds. The COMPLETEREQ
  path does not touch the marker (`toCompleteHandlingLab`, `15917-16010`) [V].
- Apply it to every transaction, not only TF_LATE_COMMIT ones: the
  takeover record does not know the flag, and the path is rare.
- The API accepts TCKEY_FAILCONF while it is in `sendTC_OP` or
  `sendTC_COMMIT` (`ndbapi/Ndbif.cpp:1145-1195`) [V]; a later ack changes
  nothing there.

### X1.2 Tests (S, 3 pd)

- New error insert **8340**: the takeover TC delays its COMPLETEREQ round
  by 2 s. The test checks that the API has no commit ack during the delay.
- `test/ndbapi/testNodeRestart.cpp`: case `TakeoverReadBackupRYW`. Write a
  row of a READ_BACKUP table, kill the TC node after COMMITTED (existing EI
  8133, "leave a committed, not completed transaction behind",
  `ERROR_codes.txt:720`) [V], wait for the ack, read through a backup
  replica: the new value must be there. Register in
  `test/run-test/daily-basic-tests.txt`.

**Order:** X1.1, X1.2. **Risk:** low; the ack after takeover gets slower
by one COMPLETEREQ round.

**State (2026-11-21): implemented, to be tested,** in the commit "DBTC:
the takeover TC acks a commit to the API after the complete phase". It
needs nothing from RONDB-1150, so it sits before the first RONDB-1150
commit on the branch and can go to 26.10-main on its own.
- X1.1 as planned in `DbtcMain.cpp`: no TCKEY_FAILCONF in
  `completeTransAtTakeOverDoOne` (CS_FAIL_COMMITTED) or in the takeover
  branch of `check_finished_commit_handling`; it is sent first in the
  takeover branch of `check_finished_complete_handling`, before
  `releaseTakeOver`. CS_FAIL_COMPLETED unchanged.
- Error insert 8340 (`ERROR_codes.txt`, the RONDB-1150 range 8340-8359):
  at the start of `toCompleteHandlingLab` for a takeover, once, the
  COMPLETEREQs are sent 2 s late through `ZSEND_TO_COMPLETE_HANDLING`, as
  after a real-time break.
- `testNodeRestart -n TakeoverReadBackupRYW T1`: T1 re-created with
  READ_BACKUP; one transaction on a non-master TC updates the first 64
  rows; 8133 on that TC, 8340 on the others. After the takeover's ack a
  committed read of the rows must show the update. Only the rows whose
  primary replica was on the failed TC tell the fix apart (the replica
  left is a backup, which shows the update at COMPLETE), so the test
  counts them through `getFragmentNodes` and is skipped if there are
  none. Registered in `daily-devel--07-tests.txt` next to
  `TcTakeoverReopenOlderGciBehindNewerGci`, as `daily-basic-tests.txt` is
  split into numbered files, and run by MTR as
  `ndb.testNodeRestartTakeoverReadBackupRYW`.

---

## 3. X3 — Test harness

**Goal.** A repeatable way to crash every data node (process kill and
emulated power loss) under load and to check what survived, before the
commit path changes.

**Exit criteria.** The harness runs in ATRT and MTR on `memmap=` PMEM;
after step 1 it reports zero losses at GCI ≤ R_gcp and measures losses
above R_gcp (expected until X5). After X5 the same runs must report zero
losses.

### X3.1 Acknowledged-commit ledger (M, 6 pd)

New NdbApi program `test/ndbapi/testDurableCommits.cpp` (NDBT test with a
standalone `--verify` mode). It builds on the S7 checker of step 1; it adds
per-transaction acks, GCIs and multi-row checks.

| Workload | What it writes | What verification checks |
|---|---|---|
| W1 multi-row | Each worker owns k rows spread over every node group (keys picked by partition id); each transaction writes `(worker, seq)` into all k | **Durability:** seq ≥ the last acked seq. **Atomicity:** all k rows hold the same seq |
| W2 chain | Read counter c, write c+1, insert `log[c+1]` | **Closure (G2):** with c = n, rows `log[1..n]` all exist |
| W3 hot row | Many clients update one row | Durability; lock-hold effects for X8 |
| W4 mixed | READ_BACKUP and non-READ_BACKUP tables, unique index, BLOB, disk column, fully replicated table | As W1 |

- Ledger entry per transaction: worker, seq, transid
  (`NdbTransaction::getTransactionId`), GCI (`getGCI`), outcome (acked,
  error, unknown such as 4010 or a timeout). Written to a local file,
  flushed per batch; the client host does not crash.
- Unknown outcomes may go either way.
- **Replica check (G3):** read every row from every replica and compare;
  reuse the replica-consistency include of
  `claude_files/ttl_899_rowid/probe_tests.md`.
- Report: losses, the highest lost GCI, and R_gcp after the SR (NDBCNTR
  logs it: "System Restart: master node: %u, num starting: %u, gci: %u",
  `NdbcntrMain.cpp:2852`) [V].
- Tables: the MTR wrapper creates them through SQL (CLAUDE.md rule); the
  ATRT variant uses NDBT tables, as other ATRT tests do, since no mysqld is
  involved.

### X3.2 Crash orchestration (S, 3 pd)

- (a) Kill all `ndbmtd` at once: `NdbRestarter::insertErrorInAllNodes(9999)`
  ("crash system immediately", `ERROR_codes.txt:775`) [V].
- (b) Emulated power loss: the S1/S7 mode that keeps only fenced lines,
  triggered on all nodes with one `insertErrorInAllNodes(<S7 code>)`.
- (c) Crash at protocol points: the X4/X5 error inserts of §12.2.
- Loop: load → crash → SR → verify → repeat, N iterations, random
  timing.

### X3.3 MTR and ATRT wiring (S, 2 pd)

- `mysql-test/suite/ndb_durable/` with `include/have_ndb_pmem.inc`, which
  skips unless a PMEM path is configured (env `NDB_PMEM_PATH`), and a
  `my.cnf` with `RedoLogMode=pmem`.
- `test/run-test/conf-durable.cnf` and `durable-tests.txt` for autotest.

### X3.4 TLA+ model (M, 6 pd, recommended before X5)

Plan P6 asks for it. `claude_files/durable_commits/tla/DurableCommits.tla`:
replicas, linear and parallel commit, C/K/L/A/F, node and TC failure with
takeover, crash, phase 2 steps A–C with the fallback, stale nodes. Check
G1–G3. Small configurations (2 node groups × 2 replicas, 2–3
transactions). It is the cheapest way to check DI-1 and DI-2 (§13) before
coding X5.

**Order:** X3.1, X3.2, X3.3; X3.4 in parallel with X4.

**X3.4 state (2026-11-24): run twice, every finding confirmed; rule F
dropped, dirty writes best effort** (`tla/`, README.md there). `DurableCommits.tla` holds the commit path as X4 built it
(linear and parallel, C, K, L, A, rule F in TC and in the takeover with
`takeOverCompleteSent()`, X4.9's drop of a late COMPLETE, dirty writes with
`CPF_SELF`, the node-failure file) and phase 2 as X5 plans it (step A,
step B with the DI-2 rule, step C with the count rule, stale nodes, partial
restarts). Every invariant runs phase 2 on the logs of the state, as a
crash of every node would leave them, and checks G1, G2, G3, the row order
of plan §6, the next restart, a rerun after a crash in step C, and that
no ndbrequire of DBLQH fails. Twenty-two configurations of 2 node groups × 2
replicas and 2 transactions; `run_tlc.sh` runs them all.

The two runs (TLC, a second per configuration, a minute for the largest):
- rule F off (X4 as committed): no error, with one and two node failures
  and partial restarts. Within the model G1-G3 hold without rule F;
- rule F in the takeover aborts a transaction that was visible on the node
  that failed with its TC (the TC on the backup, which gets the linear
  COMPLETE first): confirmed, and it breaks "a COMPLETE excludes a rule-F
  ABORT" too. It hid the other rule-F checks, so the model now has the
  candidate fix as a switch: the takeover aborts by rule F only when an
  operation reports Prepared, and completes when all report Committed;
- with two node failures the takeover completes a transaction whose rule-F
  abort had begun, as an operation freed by an abort looks like one freed
  at COMPLETE: confirmed, with or without the candidate fix. The shortest
  case needs no ABORT record: the aborted operation was still Prepared, so
  the transaction is acknowledged and applied to half its rows while the
  cluster runs. The first run had stopped at an invariant that was too
  strict (a lock taken after a rule-F abort counted as learning the abort
  even when the taker could never commit; plan §5.6's "only once every
  live replica persisted its ABORT" holds for writers, not readers);
- a dirty write with `CPF_SELF` ends on the primary only after a crash
  between the replicas (DI-1, Q-B1's other variant avoids it): confirmed;
- a COMMIT that runs after LQH_TRANSREQ makes the takeover's plain abort
  hit an ndbrequire (as upstream): confirmed with one failure and a signal
  of the failed node run after LQH_TRANSREQ, and with two failures without
  one;
- without the DI-2 rule the model finds the violation it prevents:
  confirmed, and X4.9's drop of a late COMPLETE is needed while the
  takeover can abort by rule F when every operation reports Committed.
Decided (2026-11-24): rule F is dropped, which takes findings 1 and 2 with
it (the model keeps it as a switch, as the evidence); dirty writes are best
effort, skipped by phase 2 in the tail and invalidated in step C (finding
3, DI-1). Checked by the fourth run and adopted as plan revision 15:
without rule F the commit point is the last COMMIT persisted, so a
COMPLETE needs no fence and only lets step A decide T locally (`MC_lazy*`,
with every crash cut of the log parts; `MC_lazy_nofallback` the
control). Decided (2026-11-25): finding 4, upstream's race, gets a
ticket of its own, outside RONDB-1150. Without rule F there are no "T aborted" hits, so how step B
counts an invalidated COMMIT for the DI-2 rule no longer matters.

**State (2026-11-21): re-scoped after step 1, extended, to be tested.**
Step 1 built most of this harness, as the GCP-saved ledger of
`testRestartGci` (`step1_phases.md`, the side track and phase 11c), so
X3 extends it instead of a new `testDurableCommits.cpp`:
- Already there (X3.1, X3.2, X3.3): writers commit transactions of 1 to
  8 rows and keep each one's GCI, or that its result is unknown; after a
  restart every row is checked against its history, an unknown
  transaction in all of its rows or none, the losses above the restart's
  GCI counted, and with `allKept` (after a graceful restart) none
  allowed, the check X5 needs after a crash. Crashes: system restarts with
  abort (all data nodes at once), the crash inserts 5200-5217, power loss
  by DUMP 2374; MTR `ndb_gci_ledger`, `ndb_redo_pmem_ledger*`, the
  `rondb_pmem` aliases, `conf-pmem-*.cnf` and `pmem-redo-tests.txt`.
- Added: G3, `ledgerReplicasAgree()` after every check: the replicas of
  each fragment of the table and of its unique indexes have as many rows
  and fixed- and var-size elements in ndbinfo `frag_mem_use`. W4 by table:
  `GciLedgerSRReadBackup`, `GciLedgerSRFullyReplicated` (properties of the
  table hook), `GciLedgerSR` on D1 (disk columns) and I3 (a unique index)
  in `pmem-redo-tests.txt`, MTR `ndb_gci_ledger_tables` without D1. The
  report adds the restart's GCI and the highest lost GCI.
- Dropped: W2 (chain), as the history of each row catches a broken
  dependency, the commits on a row keeping their GCI order; W3 (hot row),
  for X8; the BLOB variant, as Hugo writes BLOBs but cannot check them
  read back.
- Left: X3.4 (TLA+), written, see above; the protocol-point crashes of
  X3.2 (c) and a durable-commits test list come with the inserts and the
  setting of X4 and X5.

---

## 4. X4 — Commit path

**Goal.** Every durable transaction (GCI ≥ g) follows invariants C, K, L, A
and F on every path of plan §3.4; COMMIT records carry transid, gci_lo,
opCount and `CF_DURABLE`; failed API node ids are held back.

**Exit criteria.**
- The persistence debug check of E7 never fires in the file-mode
  regression lists and the durable test set.
- A primary row is not visible to READ_COMMITTED or locking readers before
  its COMPLETE record is persistent (test with EI 5183).
- No commit ack before the last COMPLETED, on any path.
- Node failure in the COMMIT phase commits the transaction on the
  replicas left (rule F dropped 2026-11-24).
- Ledger: still losses above R_gcp (no phase 2 yet), none below.

### 4.1 Path table (plan §3.4)

| Path | C | K | L | A | F | Package |
|---|---|---|---|---|---|---|
| Linear COMMIT/COMPLETE | barrier #1 | `writeCompleteLog` in `execCOMPLETE`, no barrier (revision 15) | primary local commit at COMPLETE | forced late ack | — | X4.4–X4.7 |
| Parallel COMMITREQ/COMPLETEREQ (LowLatency, simple reads, failure fallback) | #1 via `commitReqLab` | `writeCompleteLog` in `execCOMPLETEREQ`, no barrier | seq-0 branch in `execCOMPLETEREQ` | late ack in `check_finished_complete_handling` | — | X4.4–X4.7 |
| Takeover COMMITREQ/COMPLETEREQ | as parallel | as parallel | as parallel | X1 | abort if no COMPLETE was sent | X4.9 |
| Participant failure in COMMIT phase | — | — | — | no ack | abort after commit | X4.8, X4.10 |
| Dirty writes | as step 1: not durable, phase 2 skips them in the tail (revisions 14, 15) | — | local commit after the COMMIT | n/a (TC drops them, `releaseDirtyWrite`, `DbtcMain.cpp:9546`) [V] | — | X4.13, DI-1 |
| `AC_NR_COPY` (commits at COMMIT) | #1 | no COMPLETE record needed (DI-10) | stays at COMMIT | — | — | X4.6 |
| Several ops on one row (`LOG_COMMIT_WRITTEN_WAIT_SIGNAL`) | one barrier after TUP's loop (`DbtupCommit.cpp:247-276`) [V] | one COMPLETE per op | as linear | — | sibling state handled | X4.3, X4.10 |
| Queued commit-log write (`DblqhMain.cpp:909-938`) | barrier before unlock | — | seq 0 → `commitReplyLab` | — | — | X4.4, X4.6 |
| Unique index, fully replicated, reorg triggers | ordinary TcConnect ops | same | same | same | same | counted in opCount (X4.2) |
| Replica applier (`TF_REPLICA_APPLIER`) | ordinary path | | | | | tests only |
| Disk-data columns (`ZTUP_WAIT_COMMIT`, `tupcommit_conf_callback`) | #1 | as linear | the disk-page wait moves to COMPLETE on the primary | | | X4.6 |
| Operation-level abort with IgnoreError | none (PREPARE without COMMIT, C5) | | | | unflagged ABORT, not counted | X4.2 |

### X4.1 Durable flag at the commit point; forced late ack (S, 3 pd)

- **DIH.** New `m_micro_gcp.m_durable_gci` (g; 0 = off), read under the
  same seqlock as the GCI in `execDIVERIFYREQ` (`DbdihMain.cpp:17879-17907`)
  [V] and in the queued path (`emptyverificbuffer`, DIVERIFYCONF sent at
  `25019` with length 4) [V]. Return `theData[4] = (gci_hi >= g && g != 0)`;
  DIVERIFYCONF length 5.
- **Interim activation** for X4 and X5: `DurableCommits=1` read at start,
  g = the first gci_hi the cluster uses after the start. g reaches the
  sysfile with X5.7 (written at the first GCP save); X4 runs no phase 2.
  X7 replaces this with online activation.
- **TC.** `execDIVERIFYCONF` (`DbtcMain.cpp:7710`) [V]: if the flag is set
  and `m_durable_op_count > 0`, set new `TF_DURABLE = 8192` (next free bit,
  `Dbtc.hpp:1115-1131`) [V] and `TF_LATE_COMMIT`.
- **Invariant A** then holds on the normal path without other changes: the
  flag is read in `sendApiCommitSignal` (`8303`) and `copyApi` (`8472`),
  both after DIVERIFYCONF [V]; the ack comes from
  `sendApiLateCommitSignal` (`9131`), called from `execCOMPLETED`
  (`9302-9307`) or `check_finished_complete_handling` (`15905-15912`) [V].
  An API failure during commit drops the flag (`8474-8478`) [V]: correct,
  nobody is acked.

### X4.2 opCount in TC (S, 3 pd)

- `ApiConnectRecord::m_durable_op_count`, cleared at transaction start and
  release. Incremented in `execLQHKEYCONF` (`DbtcMain.cpp:6756`) for a
  non-dirty write (`ZINSERT`, `ZUPDATE`, `ZDELETE`, `ZWRITE`, `ZREFRESH`)
  on a logged table (`get_storedTable`, `Dbtc.hpp:1752`; set from
  `tableLogged`, `DbtcMain.cpp:1091`) [V].
- Counting at LQHKEYCONF means every replica has prepared and logged the
  op. IgnoreError failures get LQHKEYREF, not LQHKEYCONF, so they are not
  counted [I]. Dirty writes are released at LQHKEYCONF and not counted.
- Trigger-generated ops (UK, FK, fully replicated, reorg) reach TC through
  the same `execLQHKEYCONF` and are counted [I].
- Deferred triggers fire before DIVERIFY (`diverify010Lab` FIRE_TRIG_REQ
  round, `7552-7571`) [V per research], so the count is final before the
  first COMMIT.
- Takeover: from LQH_TRANSCONF (X4.3), see X4.9.
- Check in X4.14: ~~a debug DUMP in LQH that counts COMMIT records per
  transid in a part~~. Dropped in part 6: `ndb_redo_pmem_durable_commit`
  reads every REDO file with the reader and checks each transaction's
  COMMITs against its opCount. A wrong opCount only matters for the
  partial-SR fallback (risk 4).

### X4.3 Signal formats: durable flag and opCount (M, 5 pd)

| Signal | Today | Change |
|---|---|---|
| Packed COMMIT (TC → last LQH, LQH → previous LQH) | code `ZCOMMIT` 0, 5 words `[ptr, gci_hi, transid1, transid2, gci_lo]` (`PackedSignal.hpp:34-42`, `DblqhMain.cpp:6362-6368`) [V] | New code `ZCOMMIT_DURABLE = 8` (codes 8–15 free), 6 words, + opCount. Durable is implied by the code |
| Unpacked `GSN_COMMIT` (`Commit`, `CommitReq.hpp:66-94`, length 5) [V] | | Length 6 when durable |
| `COMMITREQ` (`CommitReq.hpp:53`, length 8) [V] | | Length 10: opCount, flags (bit 0 durable) |
| `LQH_TRANSCONF` (`LqhTransConf.hpp:50`, length 18) [V] | | Length 19: `opCount | durable << 31`, valid for status Committed |
| `TUP_WRITELOG_REQ` → `LQH_WRITELOG_REQ` (direct calls) | theData[0..2] (`DbtupCommit.cpp:247-276`) [V] | theData[3] = opCount and flag, copied in TUP's loop, so a sibling op's COMMIT record gets them before its own COMMIT signal arrives |

- Senders: `Dbtc::sendCommitLqh` (`DbtcMain.cpp:8052`), `toCommitHandlingLab`
  (`15517`), `Dblqh::sendCommitLqh` (`DblqhMain.cpp:6901`; the container
  threshold `25 - len` adapts), `sendLqhTransconf` (`43406`) [V].
- Receivers: `Dblqh::execPACKED_SIGNAL` (`6329`), `execCOMMIT` (`14712`),
  `execCOMMITREQ` (`14827`), `execLQH_WRITELOG_REQ` (`15276`),
  `Dbtc::execLQH_TRANSCONF` (`14130`) [V].
- `LQH_RECEIVE_TYPES`, `PackedSignal::verify` and the printers in
  `src/common/debugger/signaldata/` learn code 8.
- LQH keeps `m_op_count` and new flag `OP_DURABLE = 0x800` in
  `TcConnectionrec::m_flags` (`Dblqh.hpp:3223-3242`, last used `0x200`) [V].
  `writeCommitLog` (`DblqhMain.cpp:43566`) fills them into the S4 record.
- New formats are sent only with TF_DURABLE, which needs every data node to
  support the feature (X7.6), so no mixed-version receiver sees them.

### X4.4 Barriers at the E8 points (S, 3 pd)

| # | Function | Position (today's lines) | Inv. |
|---|---|---|---|
| 1 | `commitReqLab` | after `c_tup->execTUP_WRITELOG_REQ` (`15219`), before the branch at `15267`: `redoPersistOp(op)` [V] | C |
| 2 | same, sibling in `LOG_COMMIT_WRITTEN_WAIT_SIGNAL` (`15257-15259`) | same call; normally a no-op | C |
| 3 | `handle_queued_log_write` | after `writeCommitLog` (`912`), before `unlock_log_part` (`914`): `redoPersist(part)` [V] | C |
| 4 | `doWritePrepareLog` (dirty write) | dropped in revision 15: a dirty write is not durable; step 1's benchmark switch only. Was: PREPARE, COMMIT (`13577`), COMPLETE; one `redoPersist` before the unlock (`13579`), so before `localCommitLab` (`13583`) [V] | C, K |
| 7 | `execCOMPLETE` | dropped in revision 15: the COMPLETE is written without a fence; the next barrier in the part persists it | K |
| 8 | `execCOMPLETEREQ` | dropped in revision 15, as 7 | K |
| 10 | rule-F abort (dropped 2026-11-24) | — | — |

- Only for `OP_DURABLE` ops. Non-durable ops keep the step-1 rules.
- **Debug check (E7):** assert `m_redo_end_lsn <= m_pmem_persisted` for
  durable ops in `commitReplyLab` (`15617`), `sendCommitLqh` (`6901`),
  `sendCompleteLqh` (`6955`), `sendCommittedTc` (`7004`),
  `sendCompletedTc` (`7049`), the COMMITCONF/COMPLETECONF sends, and at
  the start of `localCommitLab` (`15358`) [V function lines].

### X4.5 `writeCompleteLog` (S, 2 pd)

- New `Dblqh::writeCompleteLog`, next to `writeAbortLog` (`43542`) and
  `writeCommitLog` (`43566`) [V]: the 4-word COMPLETE record (transid)
  under `lock_log_part`, from the second half of the per-operation
  reservation (format §7.3).
- Called from `execCOMPLETE` and `execCOMPLETEREQ` in state COMMITTED for
  `OP_DURABLE` ops. New flag `OP_COMPLETE_LOGGED = 0x1000` so it is written
  once: `execCOMPLETEREQ` in `WAIT_TUP_COMMIT` (`15103-15114`) [V] finds it
  set.
- Not written for `AC_NR_COPY` and `AC_IGNORED` (DI-10); their reservation
  is released at COMPLETE.

### X4.6 Primary local commit moved to COMPLETE (M, 8 pd)

| Function | Today | Durable (`OP_DURABLE`) |
|---|---|---|
| `commitReqLab`, `DblqhMain.cpp:15267-15273` | seq 0 or `AC_NR_COPY` → `localCommitLab` [V] | seq 0 (not `AC_NR_COPY`) → `commitReplyLab`; `AC_NR_COPY` unchanged |
| `handle_queued_log_write`, `921-927` | same decision [V] | same change |
| `execCOMPLETE`, `15004-15017` | seq 0 → `completeTransLastLab` [V] | seq 0 → set `OP_LOCAL_COMMIT_AT_COMPLETE = 0x1000`, `localCommitLab` |
| `execCOMPLETEREQ`, `15120-15135` | seq 0 → `completeTransLastLab` [V] | same as `execCOMPLETE` |
| `tupcommit_conf`, `15552-15615` | at `15578`: seq 0 or `AC_NR_COPY` → `commitReplyLab`; the following `seqNoReplica == 0` test is unreachable [V] | test `OP_LOCAL_COMMIT_AT_COMPLETE` first → `completeTransLastLab` (COMPLETED, or COMPLETECONF through `completeUnusualLab` when the request came as COMPLETEREQ) |

- The flag is needed because `transactionState` is overwritten with
  `WAIT_TUP_COMMIT` (`15414`) [V].
- Backups already local-commit at COMPLETE, so the multi-op-row and
  disk-page paths are exercised today on backups [I].
- **Reads** in a durable transaction hold their locks until COMPLETE on
  the primary, like the writes (DI-9, Q-B2; part 6).
- Side effects to test: detached triggers (SUMA, binlog, backup log) fire
  one round later; the lock-free unique-index base read sees
  `ZTUPLE_NOT_YET_COMMITTED_ERROR` longer (existing EI 5160,
  `DblqhMain.cpp` in `execCOMMIT`) [V].

### X4.7 Late ack on every path (S, 1 pd)

X4.1 covers the normal path, X1 the takeover. Audit the other TCKEYCONF,
TC_COMMITCONF and TCKEY_FAILCONF senders; `ndbassert(!TF_DURABLE)` where
`sendApiCommitSignal` would send.

### X4.8 Rule F in TC, normal path (M, 6 pd) — dropped 2026-11-24

- **Trigger.** `timeOutFoundLab`, states CS_COMMITTING and CS_COMMIT_SENT
  (`DbtcMain.cpp:12033-12069`) [V], reached at once after a participant
  failure through `nodeFailCheckTransactions` (`13396`, which forces
  `ZNODEFAIL_BEFORE_COMMIT` for transactions with the failed node in
  `m_transaction_nodes`) [V]. Also the parallel state CS_WAIT_COMMIT_CONF.
- **Decision.** If `TF_DURABLE` and a node of `m_transaction_nodes` has
  failed: new setup type `ZABORT_AFTER_COMMIT_SETUP = 4`
  (`Dbtc.hpp:137-139`) [V] instead of `ZCOMMIT_SETUP`. Only a failure of a
  non-participant keeps the COMMITREQ path of today.
- **Was a COMPLETE sent?** TC knows from the ApiConnect state: CS_COMMITTING,
  CS_COMMIT_SENT, CS_WAIT_COMMIT_CONF → none; CS_COMPLETING,
  CS_COMPLETE_SENT, CS_WAIT_COMPLETE_CONF → yes (normal ZCOMPLETE_SETUP).
  With TF_LATE_COMMIT, `copyApi` parks the user record with timer 0 and
  cleared `m_transaction_nodes` (`8451-8503`) [V], so only the copy record,
  which carries the real state, is found.
- **Fail data.** `setupFailData` (`16420-16530`) [V] maps OS_PREPARED and
  OS_COMMITTING to Prepared and OS_COMMITTED to Committed, as for
  ZCOMMIT_SETUP.
- **Abort.** A variant of `toAbortHandlingLab` (`15126`) sends ABORTREQ
  with the after-commit flag (X4.10) to every live replica with status
  Prepared or Committed; ABORTCONF as today; the API gets TCROLLBACKREP
  with `ZNODEFAIL_BEFORE_COMMIT` (open question Q2).
- **GCP.** After DIVERIFYCONF the ApiConnect is linked to a GcpRecord
  (`commitGciHandling`, `7825`) [V]. No abort follows that point today, so
  the abort path never unlinks. The F path must call `handleGcp`
  (`9415`) [V] or GCP_TCFINISHED never comes (DI-6).
- Late COMMITTED/COMMITCONF after the switch are ignored by
  `setup_fail_data`, as today.

### X4.9 Rule F in takeover (M, 6 pd) — rule F dropped 2026-11-24

- `initApiConnectFail` (`16139`) and `updateApiStateFail` (`16540`) [V]
  record, per transaction, the durable flag and opCount from Committed
  reports (X4.3), and count distinct logged write ops reported.
- `completeTransAtTakeOverDoOne` (`14678`), durable transactions only:

| State | Today | Durable |
|---|---|---|
| CS_FAIL_PREPARED | abort | abort |
| CS_FAIL_COMMITTING (some Prepared) | COMMITREQ, then complete | **abort after commit** (no COMPLETE can have been sent: TC sends COMPLETE only after every COMMITTED; a sibling in `LOG_COMMIT_WRITTEN_WAIT_SIGNAL` reports Prepared but has not had its COMMIT signal) |
| CS_FAIL_COMMITTED | ack, complete | complete + ack after (X1) if a COMPLETE was sent; otherwise **abort after commit** |
| CS_FAIL_COMPLETED (markers only) | ack | ack |

- **COMPLETE sent** iff (a) the number of distinct logged write ops reported
  is less than opCount, or (b) a reported write op has no report from a
  replica on a live node (`failData` still InvalidStatus for a live
  `tcNodedata[i]`). Both mean an op record was freed, which happens only at
  COMPLETE (`cleanUp` in `completeTransNotLastLab`/`completeTransLastLab`,
  `15654-15688`) [V].
- Aborts answer the API with TCKEY_FAILREF (path exists, CS_FAIL_ABORTED,
  `14754-14768`) [V].
- A transaction re-opened into an old GCI by the takeover (`commitGciHandling`
  "Reopening GCI", `7846-7871`) and then aborted must be unlinked (DI-6).
- Race to verify: an in-flight COMPLETE from the failed TC executed after
  the LQH_TRANSREQ scan passed that op (DI-7).

### X4.10 Rule F in LQH: abort from the committed state (M, 5 pd) — dropped 2026-11-24

- `execABORTREQ` (`DblqhMain.cpp:16310`) [V]: length 7 with
  `flags & ABORT_AFTER_COMMIT` sets new `OP_ABORT_AFTER_COMMIT = 0x2000`.
- `abortStateHandlerLab` (`16714`) [V] with that flag:

| State | Today | With `OP_ABORT_AFTER_COMMIT` |
|---|---|---|
| PREPARED | `abortCommonLab` | same; no ABORT record needed beyond today's |
| `LOG_COMMIT_WRITTEN_WAIT_SIGNAL` | only `NEW_FROM_TC` allowed (`16738-16754`) [V] | the COMMIT record exists (sibling's loop, persisted by its barrier): write ABORT `AF_AFTER_COMMIT` + barrier, then `abortCommonLab` |
| COMMITTED | only `NEW_FROM_TC` (`16864-16874`) [V] | same as above |
| `WAIT_TUP_COMMIT`, `LOG_COMMIT_QUEUED` | dirty/simple only | `ndbrequire`: a durable op local-commits only at COMPLETE, and queued commit logs do not occur on PMEM |

- `writeAbortLog` (`43542`) gets the flag argument; barrier before
  `abortCommonLab` (`16903`), so before ACC_ABORTREQ releases the lock and
  before ABORTCONF.
- TUP state is still `TRANS_STARTED` after `TUP_WRITELOG_REQ` (asserted in
  the loop, `DbtupCommit.cpp:261`) [V], so TUP's normal abort applies; the
  row was never TUP-committed because of L.
- `abortCommonLab` calls `remove_commit_marker` (`16908`, `15832`) [V], so
  "marker alone ⇒ commit" still holds.
- LQH_TRANSREQ reporting (`NEW_FROM_TC`) is unchanged except the opCount
  word. Iteration 1 persists synchronously, so the "waiting for sync"
  state of `research_commit_protocol.md` §6.2 does not exist until X8.2.

### X4.11 Failed API node id held back (S, 3 pd)

- `Qmgr::execAPI_FAILCONF` (`QmgrMain.cpp:5768`, failure handling done at
  `5797`) [V]: record `m_api_fail_gci[node]` = current gci_hi, read from
  DIH directly (same thread; QMGR already calls DIH by `EXECUTE_DIRECT` for
  BLOCK_COMMIT_ORD, `7433`) [V].
- `execAPI_REGREQ` (`6623`) [V]: after the ZFAIL_CLOSING check (`6651`) [V],
  if durable is active and the newest restorable GCI < `m_api_fail_gci[node]
  + 1` (DI-5), ignore the request as the ZFAIL_CLOSING path does; the API
  retries. Log once per node.
- Cost: a restarted API process waits up to about two GCP intervals before
  it can use the same node id.

### X4.12 GCP and epochs (S, 1 pd)

No GCP change: LQH persists by itself, so no wait depends on a GCP of the
transaction's own GCI (`research_commit_protocol.md` §1 item 8). Test that
epochs and the GCP-stop monitor (`checkGcpStopLab`, `DbdihMain.cpp:24281`)
stay quiet under load: `DurableGcpUnderLoad` (part 6).

### X4.13 Dirty writes (S, 2 pd)

Built with `CPF_SELF` in part 5a, then undone in revision 15: a dirty
write is best effort, written as in step 1, and phase 2 skips it in the
tail (DI-1). The text below is the plan as it was. See DI-1. Implement the chosen variant: either TC turns dirty writes into
normal writes when durable is active, or LQH writes PREPARE, COMMIT
(`CF_DURABLE`, opCount 0) and COMPLETE with a new flag `CPF_SELF` and one
barrier (#4). LQH needs to know that durable is active for this (X7.2,
GCP_SAVEREQ flag; interim: the start-time config).

### X4.14 Tests (M, 10 pd)

- Unit-level: packed signal verify with code 8 (`packed_signal-t`, part
  6); COMMIT record fields (`pmem_redo_writer-t`, step 1 phase 7, with
  `CF_DURABLE` and the opCount since part 1).
- MTR/ATRT with error inserts (§12.2): crash after COMMIT persisted and
  before COMMITTED (5180); after COMPLETE persisted and before local commit
  (5181); delayed COMPLETE at the primary with concurrent READ_COMMITTED and
  locking readers (5183, checks L); node failure in COMMIT phase (commits
  on the replicas left); TC crash with half the COMMITs sent (8341) and
  after the first COMPLETE (8342).
- The ledger under node failures: every acked commit survives node
  failures (no full crash) — regression of today's guarantee.
- The `daily-basic` lists with `DurableCommits=1` in a test mode, run by
  the pusher before pushing commit-path changes.

**Order inside X4:** X4.1 → X4.2 → X4.3 → X4.5 → X4.4 → X4.6 → X4.7 →
X4.10 → X4.8 → X4.9 → X4.11 → X4.13; X4.12 and X4.14 alongside.

**State (2026-11-24): tested.** The X4 test run passed once the two
faults it found were fixed (the notes after part 6). The "to be tested"
of each part below is history.

**Rule F dropped (2026-11-24).** The TLA+ model (X3.4) showed that rule F
in a takeover can abort a transaction already visible on the failed node,
and that a TC failing during a rule-F abort leaves a takeover that
completes the transaction on the rows the abort had not reached:
acknowledged, and applied to half its rows. Without rule F the model holds
G1-G3 with one and two node failures and partial restarts. Removed in
"RONDB-1150: drop rule F, the abort after the commit decision":
- TC: the rule-F abort in the commit phase and in the takeover
  (`ZABORT_AFTER_COMMIT_SETUP`, `TF_ABORT_AFTER_COMMIT`,
  `durableParticipantFailed()`, `takeOverCompleteSent()`,
  `takeOverAbortAfterCommit()`, the takeover's count of logged writes and
  `fillTcConnectFailNodes()`, `handleGcp` at the end of the abort), `DUMP
  2561`, error 268.
- LQH: ABORTREQ's flags (`AbortReq`), `abortAfterCommitLab`,
  `redoAbortAfterCommit()`, `OP_ABORT_AFTER_COMMIT`, exit code 7201, error
  insert 5184, X4.9's drop of a late COMPLETE (DI-7), and LQH_TRANSCONF's
  `prevNodeId` (19 words now). The PMEM format's `AF_AFTER_COMMIT`.
- Tests: `DurableCrashCommitRuleF`, `DurableTcCrashCommitRuleF`,
  `DurableCrashAbortAfterCommit`.
Kept: the durable takeover commit (`durableOpCount`), and the primary's
local commit at COMPLETE for every write of a durable transaction, also
to a table without logging (part 4a), so that its writes become visible
together. The notes of parts 4a, 4b, 5b and 6 below describe rule F as it
was.

**Revision 15 (2026-11-24): the COMPLETE without a fence, dirty writes as
in step 1.** Without rule F the commit point is the last COMMIT persisted;
after it every restart commits the transaction by the count rule, so a
COMPLETE needs no fence (the TLA+ model, `MC_lazy*`). In "RONDB-1150: X4,
the COMPLETE without a fence and dirty writes as in step 1":
- `redoCompleteDurable()` writes the COMPLETE and no barrier (7 and 8 of
  X4.4 are gone); `m_redo_end_lsn` keeps the end of the COMMIT, so the
  persistence checks before COMPLETED and the local commit hold. The
  next barrier in the log part persists the COMPLETE.
- The reservation drops the COMPLETE's FILLER: `RESERVE` 46 → 32 words,
  the COMPLETE's part 20 → 6.
- 5181 crashes with the COMPLETE written, not fenced.
- Dirty writes: part 5a's durable path is undone (`redoCompleteDirty()`,
  `c_durable_commits`, `redoSetDurable(op, 0)` and barrier 4); a dirty
  write writes a non-durable COMMIT as in step 1, and phase 2 skips it in
  the tail. `CPF_SELF` is gone from the format and the reader.
The notes of parts 1-6 below describe the fenced COMPLETE and part 5a's
dirty writes as they were.

**State (2026-11-23).** X4 comes in six parts, each a commit tested
before the next: (1) X4.1-X4.3; (2) X4.5 and X4.4; (3) X4.6 and X4.7;
(4) X4.10, X4.8, X4.9; (5) X4.11, X4.13 and the tests of X4.14; (6) the
read locks of Q-B2, which part 3 had left at COMMIT, and the rest of
X4.12 and X4.14. Q-B1-B3, B8 answered, B4, B9, B12 taken
(`implementation_plan.md` §5).

Part 1 written, to be tested:
- `__DurableCommits` (CFG 718, hidden until X7 makes it the online
  `DurableCommits`), refused without `RedoLogMode=pmem` by the management
  server and by DIH. g is 1, not the first GCI after the start: the same
  on every node, also one that joins by a node restart; X5's condition
  R_gcp ≥ g − 1 always holds. Change it only by a system restart.
- DIH: `m_micro_gcp.m_durable_gci`, `durableCommitGci()`, DIVERIFYCONF
  `theData[4]` (length 5) on both the direct and the queued path.
- TC: `TF_DURABLE` (8192) with `TF_LATE_COMMIT` at DIVERIFYCONF when the
  opCount is above 0; `SOF_LOGGED_WRITE` (16384) at TCKEYREQ for a write
  on a logged table, counted in `m_durable_op_count` at LQHKEYCONF once
  the operation has no fired triggers left (so once, also for one with
  triggers); packed `ZCOMMIT_DURABLE` (8, 6 words), unpacked COMMIT of 6
  words, COMMITREQ of 10 words.
- LQH: `OP_DURABLE` (0x800) and `m_op_count` (last in the record) from
  the durable COMMIT, COMMITREQ and, for the operations that TUP's loop
  over a row reaches before their own COMMIT, `theData[3]` of
  TUP_WRITELOG_REQ/LQH_WRITELOG_REQ (`LQH_WRITELOG_DURABLE` | opCount);
  the durable COMMIT passed on to the previous replica. Printers and
  `PackedSignal::verify` know code 8.
- The LQH_TRANSCONF word moves to X4.9, its only reader.
- Test setting: `suite/ndb/pmem_redo_durable.cnf`, with
  `pmem_redo_durable.skip` (`pmem_redo.skip` and the two tests of
  `PmemRedoModeSwitch`, whose node in file mode DIH refuses) and the
  suite alias `rondb_pmem_durable`:
  `./mtr --suite=rondb_pmem_durable --force --parallel=auto`. ndbinfo
  `config_values` estimate 207 per node.

Part 2 written, to be tested (X4.5 and X4.4):
- An `OP_DURABLE` operation's COMMIT record has `CF_DURABLE` and the
  opCount, and keeps the COMPLETE's part of the reservation
  (`RESERVED_TAIL`).
- `redoCompleteDurable()` in `execCOMPLETE` (barrier 7) and
  `execCOMPLETEREQ` (barrier 8) for an operation in `RESERVED_TAIL`, before
  the branch to `localCommitLab` or the complete labs: the COMPLETE record
  and the barrier under one lock, so it is persistent before a backup's
  row becomes visible, before COMPLETE goes on and before COMPLETED or
  COMPLETECONF (K). `AC_NR_COPY` and `AC_IGNORED` only give the words
  back (DI-10).
- No `OP_COMPLETE_LOGGED` flag: the reservation state is the guard, as the
  record takes it from `RESERVED_TAIL` to `RESERVED_NONE`. File mode never
  has `RESERVED_TAIL` (2). `execCOMPLETEREQ` in `WAIT_TUP_COMMIT` comes only
  on a backup whose first COMPLETE started the local commit and wrote the
  record; the takeover sends COMPLETEREQ after COMMITCONF.
- Barriers 1-3 and the debug check of E7 needed no change: phase 9 keyed
  them on `m_redo_end_lsn != 0`, which a durable COMMIT sets. Barrier 4
  (dirty writes) is X4.13.
- The COMPLETE is written at once, not through the log queues: it comes in
  state COMMITTED, so its COMMIT and those of the transaction's other
  operations here are in the log; PMEM mode never holds the head at a
  file end; the staging budget keeps pages free (S5.5).
- A restart skips COMPLETEs; phase 3 still invalidates the COMMITs, durable
  or not, above the restart's GCI, until X5 adds phase 2.
- Test: MTR `ndb_redo_pmem_durable_commit`, transactions of 1, 3, 3 and 2
  writes, then the reader on every REDO file of both nodes: per
  transaction 2 durable COMMITs with its opCount and 2 COMPLETEs per
  write.
- Part 1 fixed: DIH read `__DurableCommits` in `execREAD_CONFIG_REQ`, and
  `initCommonData()` then cleared `m_micro_gcp` with a memset, so no
  transaction committed durably and the runs of part 1 with
  `pmem_redo_durable.cnf` tested nothing of it. The read is now in
  `initCommonData()` after the memset; the new test found it (opCount 0,
  no `durable`, no COMPLETE). Also: the hint check of error inserts
  8050/8072 in TC ignores `SOF_LOGGED_WRITE`, as before part 1.

Part 3 written, to be tested (X4.6 and X4.7):
- `redoLocalCommitAtComplete()` decides once the COMMIT record is
  written, for seqNoReplica 0, in `commitReqLab` and
  `handle_queued_log_write`: an operation in `RESERVED_TAIL` (durable, a
  COMPLETE record to follow) with `AC_NORMAL` gets
  `OP_LOCAL_COMMIT_AT_COMPLETE` (0x1000) and goes to `commitReplyLab`
  (COMMITTED or COMMITCONF) without the local commit.
- `execCOMPLETE` and `execCOMPLETEREQ`: seq 0 with the flag →
  `localCommitLab`, after the COMPLETE record and its barrier (part 2).
  `tupcommit_conf` tests the flag first → `completeTransLastLab`, which
  sends COMPLETED, or COMPLETECONF through `completeUnusualLab` for
  `REQ_FROM_TC_COMMIT`. The disk-page wait (`tupcommit_conf_callback`)
  takes the same way.
- Unlike the table above, the flag is set at COMMIT, not at COMPLETE: the
  COMPLETE record has taken the reservation to `RESERVED_NONE` before the
  branch, so `RESERVED_TAIL` can no longer tell there.
- Not deferred: reads (DI-9; part 6 defers them, Q-B2), writes without
  a REDO record (no COMPLETE record follows), `AC_NR_COPY`, dirty writes
  (X4.13).
- Checked: TC sends COMMITREQ in a takeover only to replicas reported
  Prepared; a primary in `WAIT_TUP_COMMIT` at COMPLETE reports Committed,
  as a backup does today, and a COMPLETEREQ for an operation already gone
  gets COMPLETECONF. The copy scan of a node restart (`CFR_TRANSACTIONAL`)
  takes shared locks, so it waits for the primary's commit. The
  transaction stays in TC's GCP list until the complete phase ends, so
  the detached triggers that the primary now fires at COMPLETE come
  before the GCP completes.
- X4.7: every commit ack before the complete phase goes through
  `sendApiCommitAndCopy`, which now asserts that a `TF_DURABLE`
  transaction has `TF_LATE_COMMIT`; the other senders (no operations
  left, only simple reads or dirty writes) answer transactions that
  never reach DIVERIFYCONF. `CS_FAIL_COMPLETED` and X1's TCKEY_FAILCONF
  come after the complete phase.
- The test of a primary row not visible before its COMPLETE is in part 5
  (EI 5183); the durable test run covers the path.

Part 4 split in two. Part 4a written, to be tested (X4.10 and X4.8),
**rule F off by default** (decided 2026-11-21):
- **Why off.** A rule-F abort leaves COMMIT records followed by ABORTs
  with `AF_AFTER_COMMIT`. Today's `execSr` executes every COMMIT up to
  the restart's GCI in log order and skips ABORTs, and the aborted
  transaction's GCI can still be saved after the abort, so a later system
  restart would apply a write that the API was told had failed (268).
  Without rule F such a transaction commits on the surviving replicas, as
  in parts 1-3. X5's phase 2 reads the flagged ABORTs (step A) and turns
  rule F on; until then `DUMP 2561 1` on every node turns it on for a
  test, `DUMP 2561 0` off (`Dbtc::c_durable_rule_f`, 0 at start).
- **LQH (X4.10).** ABORTREQ of length 7 with `AbortReq::FLAG_AFTER_COMMIT`
  (`Abort.hpp`) sets `OP_ABORT_AFTER_COMMIT` (0x1000).
  `abortStateHandlerLab` sends `COMMITTED` and
  `LOG_COMMIT_WRITTEN_WAIT_SIGNAL` with it to `abortAfterCommitLab`: an
  operation with a COMMIT record (`logWriteState` WRITTEN, `RESERVED_TAIL`)
  gets `redoAbortAfterCommit()`, the ABORT with `AF_AFTER_COMMIT` from the
  COMPLETE's part of the reservation and its barrier (barrier 10), before
  `abortCommonLab` releases the lock and ABORTCONF goes out;
  `logWriteState` becomes NOT_STARTED, as the COMMIT record already took
  the operation off the log part's list, so `continueAbortLab` writes no
  second ABORT. A queued COMMIT record (only with the queue's error
  inserts in PMEM mode) is an `ndbrequire`.
- **Committed locally at COMMIT.** Part 3's deferral now covers every
  write of a durable transaction on the primary, also one without a REDO
  record (a table without logging), so that an abort leaves no replica
  committed. A read on the primary has released its lock and changed
  nothing: it only gets ABORTCONF (until part 6, which holds a read's
  lock until COMPLETE). An `AC_NR_COPY` operation commits at
  COMMIT (DI-10) and cannot be undone: the starting node stops with the
  new exit code 7201 `NDBD_EXIT_ABORT_AFTER_COMMIT_DURING_NR` and copies
  again in its next restart; its data cannot be restored from before the
  restart is done (DI-10). Rare: rule F and a node restart's copy in the
  same transaction.
- **TC (X4.8).** `timeOutFoundLab` in CS_COMMITTING/CS_COMMIT_SENT: a
  `TF_DURABLE` transaction with a failed node of `m_transaction_nodes`
  (`ZNODEFAIL_BEFORE_COMMIT`, or `durableParticipantFailed()`) gets
  `ZABORT_AFTER_COMMIT_SETUP` (5; 4 is taken) instead of
  `ZCOMMIT_SETUP`; `setupFailData` maps OS_PREPARED and OS_COMMITTING to
  Prepared and OS_COMMITTED to Committed. CS_WAIT_COMMIT_CONF (the
  parallel path, or COMMITREQ after a failure of another node) switches
  to the same abort when a participant fails, outside a takeover. The
  abort sets `TF_ABORT_AFTER_COMMIT` (16384); `toAbortHandlingLab` and
  `checkFailData_abort` send ABORTREQ with the flag also to Committed
  replicas; `check_finished_abort_handling` calls `handleGcp` (DI-6);
  the API gets TCROLLBACKREP with the new temporary error 268 "Node
  failure after the commit decision caused abort of a durable
  transaction" (Q-B3). Late COMMITTED and COMMITCONF are ignored by the
  state checks, as today.
- **Part 4b (X4.9):** the takeover, below.

Part 4b written, to be tested (X4.9):
- **LQH_TRANSCONF** grows to 20 words (`SignalLength_DURABLE`): word 18
  `durableOpCount`, `DURABLE_FLAG` (bit 31) and the opCount of an
  `OP_DURABLE` operation, else 0; word 19 `prevNodeId`, the node of the
  previous replica (the LQH that LQHKEYREQ came from, `clientBlockref`),
  0 for the primary. `nextNodeId1-3` already named the next ones, so the
  reports of an operation name the nodes of all its replicas, also of a
  primary that does not report. The proxy and both LastTransConf senders
  clear the words; the printer shows them.
- **Durable takeover commit, also with rule F off.** A report with
  `DURABLE_FLAG` sets `TF_DURABLE` and `m_durable_op_count` on the
  takeover's transaction record (`initApiConnectFail` clears them), so its
  COMMITREQs carry the opCount as the failed TC's COMMITs did: until now
  a takeover wrote COMMITs without `CF_DURABLE`, and no COMPLETE for them.
- **Counting.** A new operation record of the takeover from a Prepared or
  Committed report of a non-dirty write on a logged table counts in
  `m_fail_logged_write_count`, as the failed TC counted it in the opCount.
  `fillTcConnectFailNodes()` keeps the nodes that a report names in
  `tcNodedata` of the replicas that have not reported (failData stays
  InvalidStatus; the other users read `tcNodedata` only for replicas that
  reported; `updateTcStateFail` accepts the node already filled in).
- **Rule F, with `DUMP 2561 1`.** `completeTransAtTakeOverDoOne`:
  CS_FAIL_COMMITTING aborts (a replica only prepared means no COMPLETE was
  sent); CS_FAIL_COMMITTED aborts unless `takeOverCompleteSent()`: fewer
  logged writes reported than the opCount, or a replica of a reported
  operation on a live node without a report (LQH frees an operation only
  at COMPLETE). A replica whose node no report named, or a transaction of
  more than 4096 operations, counts as completed: in doubt the takeover
  completes, as without rule F. `takeOverAbortAfterCommit()` sends the
  flagged ABORTREQs through `toAbortHandlingLab`; the API gets
  TCKEY_FAILREF. Nothing to unlink: `commitGciHandling` runs only on the
  commit paths of a takeover.
- **DI-7.** LQH drops a COMPLETE for a durable operation already reported
  to a takeover TC (`abortState` NEW_FROM_TC), and a COMPLETEREQ of the
  failed TC itself (`reqBlockref == old_blockref`) for it. Without that, a
  COMPLETE of the failed TC executed after the report would commit that
  replica locally, without passing COMPLETE on (`completeUnusualLab` with
  NEW_FROM_TC), while a rule-F takeover aborts the others. The takeover's
  COMPLETEREQ or ABORTREQ finishes the operation; with rule F off it is
  COMPLETEREQ, as today.

Part 5 split in two: 5a the code of X4.11 and X4.13, 5b the tests of
X4.14. Part 5a written, to be tested:
- **X4.13, dirty writes (Q-B1).** `CPF_SELF` (bit 9 of a COMPLETE's w0,
  in the checksum; `checkFraming` allows it, `completeRecord` and
  `writeCompleteLog` take the flags; the reader prints `self`). LQH reads
  `__DurableCommits` at start (`c_durable_commits`, until X7 tells it at
  GCP_SAVEREQ). In `doWritePrepareLog` a dirty write then gets
  `redoSetDurable(op, 0)`, so its COMMIT is durable with opCount 0 (TC
  counts no dirty write) and keeps the COMPLETE's part of the
  reservation; `redoCompleteDirty()` writes its COMPLETE with `CPF_SELF`
  (none for `AC_NR_COPY`/`AC_IGNORED`, DI-10), and the existing barrier
  4 persists both before the local commit and before the write goes on.
  The unit tests that took bit 9 of a COMPLETE as invalid use bit 10.
- **X4.11, API node ids (Q-B8, f+1).** QMGR records, at the end of an API
  node's failure handling with durable commits on, the current gci_hi
  (`NodeRec::m_api_fail_gci`, from DIH in the same thread:
  `durableCommitsOn()`, `currentGciHi()`, `newestRestorableGci()`).
  `execAPI_REGREQ` ignores the node, as in ZFAIL_CLOSING, until GCI
  f + 1 is restorable (`c_newest_restorable_gci`), with one log line; the
  API asks again. A data node that restarted since knows no f and lets
  the API in; X6's node-failure file may close that.
- Also: error insert 5160 (the 627 window of a unique index read) delays
  COMPLETE instead of COMMIT for a durable operation, which commits at
  COMPLETE; `ndb_uk_committed_read` and `_api` failed in durable mode.

Part 5b written, to be tested (X4.14):
- **Error inserts** (§12.2). DBLQH, through `redoPmemCrashPoint()`, at the
  first durable operation that reaches the point: 5180 in `commitReqLab`
  after the COMMIT's barrier (`RESERVED_TAIL`); 5181 in `execCOMPLETE`
  after `redoCompleteDurable()`; 5182 in `tupcommit_conf` for a local
  commit that came with COMPLETE (a backup, or the primary with
  `OP_LOCAL_COMMIT_AT_COMPLETE`); 5184 in `abortAfterCommitLab` after
  `redoAbortAfterCommit()`. 5183 delays COMPLETE 3 s at a primary with
  `OP_LOCAL_COMMIT_AT_COMPLETE`, once (the resend from itself passes).
  DBTC, as 8073: 8341 sends the COMMIT of the first operation of a
  `TF_DURABLE` transaction and stops 100 ms later, 8342 the COMPLETE;
  `nextTcOperation` stays RNIL so the replies do not resume the loop.
  Not "half the COMMITs": the first operation is enough for a takeover
  that finds one operation committed and the others prepared.
- **testNodeRestart** (`runDurableCrash`, NOSTART restart by DUMP 2602 1,
  rows checked by committed read after the outcome and after the
  restart): `DurableCrashCommit` (5180, commits), `...RuleF` (aborts,
  268), `DurableCrashComplete` (5181) and `DurableCrashLocalCommit`
  (5182), which commit also with rule F, on a replica that is not the TC;
  `DurableTcCrashCommit` (8341, commits), `...RuleF` (aborts, 4010:
  the API drops TCKEY_FAILREF in send state `sendTC_COMMIT`, which a
  commit by TC_COMMITREQ after `execute_NoCommit` is in, and reports
  4010 at TAKE_OVERTCCONF, which no node sends before the takeover is
  done; 4031 only comes for a commit sent with its operations),
  `DurableTcCrashComplete` (8342, completes with rule F: the first row's
  primary is on the TC, so the replicas left complete and free the
  first operation before the stop, and `takeOverCompleteSent()` sees it
  missing); `DurableCrashAbortAfterCommit` (two node groups: 5180 on the
  master's partner, 5184 on a node of the other group, 268);
  `DurableDelayedComplete` (5183, L and A: a committed read during the
  delay sees the rows as before, a locking read the update or 266, the
  commit ack not before 2.5 s). `runDurableNeedsDurable` skips without
  `__DurableCommits`.
- **MTR**: `ndb.testNodeRestartDurableCrash`, `...DurableTakeover`,
  `...DurableDelayedComplete`, each with a `.cnf` that turns durable
  commits on; the ledger under node failures is `ndb_gci_ledger`
  (`GciLedgerNR`) in the `rondb_pmem_durable` run.
- **Autotest**: `.2node_durable` and `.4node_durable` in
  `conf-pmem-nodax.cnf`, `pmem-durable-tests.txt` (the cases above,
  `TakeoverReadBackupRYW`, `GciLedgerNR`, `GciLedgerSRReadBackup`); the
  daily-basic lists run on the same clusters.
- Left for part 6: the unit test of the packed COMMIT with code 8; the
  DUMP that counts COMMIT records per transid (X4.2) is dropped, as
  `ndb_redo_pmem_durable_commit` checks the opCount of each transaction
  from the reader.

Part 6 written, to be tested (the rest of X4):
- **Read locks (DI-9, Q-B2).** Q-B2 was answered "at COMPLETE, like
  write locks" before part 1, but X4.6 still said COMMIT and part 3
  followed it. `redoLocalCommitAtComplete()` now takes every operation of
  a durable transaction that reaches the commit at seqNoReplica 0 with
  `AC_NORMAL`, reads included: a locking read goes to `commitReplyLab`
  at COMMIT with `OP_LOCAL_COMMIT_AT_COMPLETE` and releases its lock in
  `localCommitLab` at COMPLETE (`ACC_COMMITREQ`, then `tupcommit_conf` →
  `completeTransLastLab`). TC already sent the durable COMMIT and the
  COMPLETE to every operation in its list; simple and dirty reads get
  neither, and an unlock operation is gone at prepare. A rule-F abort
  releases a read's lock in `abortCommonLab` (`abortAfterCommitLab` finds
  it not committed); a takeover's COMPLETEREQ commits it at COMPLETE;
  `takeOverCompleteSent()` counts logged writes only. 5183 delays the
  COMPLETE of a read too; 5182 stays on writes.
- **Test.** `DurableDelayedComplete` gets a locker step: the writer also
  reads the next rows with `LM_Read`, and the locker asks for
  `LM_Exclusive` on them 500 ms into the 3 s delay. It must wait until
  the read's COMPLETE (granted no earlier than 2.5 s), or end at the
  deadlock timeout (266).
- **X4.14, unit level.** `packed_signal-t`
  (`src/common/debugger/signaldata`): containers of durable and plain
  COMMITs and COMPLETEs as `sendCommitLqh` fills them, up to 25 words,
  pass `PackedSignal::verify()` for DBLQH; a durable COMMIT to DBTC, one
  cut short, and a plain one with code 8 fail; the printers of
  PACKED_SIGNAL and COMMIT show the code and the opCount.
- **X4.12.** `testNodeRestart -n DurableGcpUnderLoad` (MTR
  `ndb.testNodeRestartDurableGcpLoad`, `pmem-durable-tests.txt`): four
  update threads for 30 s while a probe commits a write every 50 ms and
  takes its epoch, and the GCP saves come from the cluster log
  (GlobalCheckpointCompleted). It fails when an epoch took longer than
  20 TimeBetweenEpochs (at least 2 s) or a GCP save longer than 3
  TimeBetweenGlobalCheckpoints (at least 10 s); DIH warns at 10 s and
  60 s of lag.

Found in testing (2026-11-24, Linux): `DurableTcCrashComplete` timed out
waiting for node 2 to stop, and the transaction committed. The complete
phase runs on the copy record of `copyApi()` (from `execCOMMITTED` through
`sendApiCommitAndCopy`), which got `TF_LATE_COMMIT` but not `TF_DURABLE`,
so 8342's test in `complete010Lab` never held. `copyApi()` now copies
`TF_DURABLE` and `m_durable_op_count`, and `releaseApiConCopy()` clears
the flag. Nothing else reads `TF_DURABLE` in the complete phase: the rule-F
tests are in the commit-phase states and the takeover builds its own record.

Found in testing (2026-11-24, Linux): `DurableGcpUnderLoad` ran until
MTR's 900 s timeout. The watch step read the cluster log with a timeout of
0, which `ndb_logevent_get_next()` takes as "wait for the next event", so
it never got past its first drain and never stopped the update threads. It
now waits 50 ms for the first event (the pause between two probes) and
1 ms for each one after, and fails when the log handle reports an error.

**Risks:** the hottest commit code changes (`tupcommit_conf`, queued-log,
parallel and takeover paths); longer lock hold on hot rows (measured in
X8.3).

---

## 5. X5 — Restart phases 1–3

**Goal.** A cluster restart with every node starting restores every
acknowledged durable commit, as whole transactions, with identical
replicas, and raises the restorable GCI to G'.

**Exit criteria.**
- Ledger: zero losses after kill -9 and after emulated power loss, all
  nodes starting, 100+ iterations.
- A crash at each SR step (EIs 5186–5189, 7262) followed by a new SR gives
  the same verdicts.
- The next SR after a durable SR works with no new traffic (R = G') and
  with traffic.
- Partial SR in durable mode is refused until X6 (X5.8).
- No rule F (dropped 2026-11-24, X3.4): no ABORT follows a COMMIT, so
  step A ignores ABORTs, step B reports only COMPLETE hits and step C has
  no veto.

**State (2026-11-26): X5.1-X5.7 and X5.10 committed, the
`rondb_pmem_durable` run on Linux passes. X5.8 is not needed (below,
X6.5); the fix for E at the first record of an mbyte and the X5.9 test
are written, to be built and tested.**
- X5.8 is not done and not needed: X6 is in, and X6.5 allows the partial
  system restart that X5.8 was to refuse. The fallback already takes the
  SR node set and the node groups from START_RECREQ.
- E at the first record of an mbyte (the "not handled" case below): the
  end-of-log scan keeps the last NEXT_MBYTE it followed
  (`ScanResult::nextMbyte`, `m_pmem_end_next_mbyte`), and
  `redoTailHeadAtEnd()` puts the head there when E is the first record
  of an mbyte, as after a GCP save whose COMPLETED_GCI ended an mbyte:
  phase 4 zeroes after it, and SR_HEAD or COMPLETED_GCI(G') changes the
  mbyte, and the file, as at run time (`redoPmemStartMbyte()` writes page
  0 and the slot). Error insert 5204 (page 0 of a new file torn) reaches
  it, so `ndb_redo_pmem_ledger_crash` with `pmem_redo_durable.cnf` would
  have stopped on it. `pmem_redo_scan-t`: `fileSwitchHeadAtNextMbyte`.
- X5.9: `testRestartGci -n GciLedgerDurableSchema`, MTR
  `ndb_redo_pmem_durable_schema`: a table gets more partitions online;
  then, with GCP saves held back (error insert 7243), a second table is
  created and filled, gets a column online and every row updated, every
  row of the first table is updated in its new partitions, and a table
  filled before is dropped; then every node stops together. The tables
  must have the column, the partitions and every row of the last update,
  with identical replicas, and the dropped table must be gone.
  Read while writing it: DICT keeps no GCI filter at a restart, so a table
  created in the tail comes back from the schema file, and its tail
  COMMITs execute (`checkIfExecLog()` compares the major schema version);
  the COMMITs of a dropped table find no table and are skipped. DICT's
  commit waits only for the next epoch (`trans_commit_wait_gci()`), TRIX
  for the current GCI, so 7243 holds back no create, add column or drop.
  It does hold back add partitions (2026-11-27): DBLQH answers
  AlterTableSumaFilter when three more GCIs are completed
  (`wait_reorg_suma_filter_enabled()`), so with the saves stopped the
  change never ended and the GCP monitor stopped the cluster after
  278 s. A reorganisation cannot lie within one tail GCI; the test adds
  the partitions before the saves stop and has the first writes to the
  new fragments in the tail.

Earlier state (2026-11-25): X5.1-X5.3 committed; X5.4-X5.7 and the tests
of X5.10 written; phase 2 is on (`Dbdih::SR_DURABLE_TAIL` true). Until
X5.7, `Dbdih::SR_DURABLE_TAIL` was false, so DIH never
sets `DF_TAIL` and every restart restores to R as before; the code of
X5.2 and X5.3 runs only once X5.4-X5.7 are in and the switch goes. What
there is:
- X5.1: section 1 of START_RECREQ (`StartRecReq::DURABLE_*`): g, the
  flags (`DF_TAIL`), the node group of each SR node. DIH sends it in a
  system restart when g != 0 (`srDurableParams()`), the LQH proxy
  forwards it, DBLQH keeps it (`c_sr_durable_gci`, `c_sr_durable_tail`,
  `c_sr_node_group`). DIH logs at `completeRestartLab()` whether phase 2
  runs, and why not. g is the configured one until X5.7 puts it in the
  sysfile.
- Decided while coding: phase 2 runs only if every replica is restored
  from its own node's REDO alone, in one round (`m_sr_tail_own_log`,
  cleared in `sendStartFragreq()`). Step A executes the tail in round 0 on
  the replica of its own node, so a replica that takes REDO from another
  node or in a later round (error insert 7072 forces that) would get the
  tail too early. Otherwise the restart restores to R and DIH logs a
  warning; X6 revisits it with stale nodes.
- X5.2: in round 0 the part reads to E (`srLogLimits()` takes E's mbyte
  as the stop), the COMPLETED_GCI of R no longer ends it
  (`m_tail_found_last`), a durable COMMIT of the tail is kept and queued,
  one without `CF_DURABLE` is invalidated as before. In later rounds a
  durable tail COMMIT is left alone.
- X5.3: `PmemRedoTail.hpp/.cpp`, `TailTable` per part, queued COMMITs
  with their position and words; at a COMPLETE they are executed in log
  order before the scan reads on (`redoTailComplete()`,
  `redoTailExecNext()`, `execSrCommit()` split out of `execSr()`), on the
  replica of this node, with the record's gci_lo. `checkIfExecLog()` and
  `execLogRecord()` route tail COMMITs there.
- Decided while coding: no fragment writes REDO in round 0 of a restart
  with phase 2 (`redoTailSetLogFlags()`, `sendSTART_FRAGCONF()`), as a
  fragment with no REDO to run is active before the tail executes on it;
  they log again when round 0 is done on every node
  (`execSrCompletedLab()`).
- `TailUnion` for steps B and C is written (U, the DI-2 rescan rule, the
  fallback, G') and unit tested, not yet used.
- `pmem_redo_tail-t`: the step-A table, growth, U, the fallback with and
  without a missing COMMIT, the rescan rule, G'.
- The LQH proxy now imports the sections of START_RECREQ once, not once
  per worker; `sendSignalNoRelease()` copies them, so each worker's import
  but the last was never released.
- X5.4: GSN 988-990, `SrTail.hpp`, printers in `StartRec.cpp`, Remote
  scope. A part that reaches E waits there (`m_tail_phase` `TAIL_AT_END`);
  once all parts of a worker have, it sends their in-doubt entries to the
  proxy (B1, `redoTailSendIndoubt()`, 1000 per signal, the counts of a
  transaction in two parts summed by the proxy, `TailUnion::merge()`).
  The proxy sends the node's set to the SR nodes' proxies once all its
  workers have (B2), and passes what it gets to its workers (B3). A
  worker with every node's set rescans its parts from the mapping
  (`redoTailRescan()`, `PmemRedo::readRecord()`, B4) and sends hits and
  DONE the same way (B5, B6); the proxy sends the final DONE to its
  workers once every SR node is done. A worker with no log part sends an
  empty set and takes part as the others.
- Decided while coding: no batch numbers; signals between two block
  instances keep their order, and every last batch and DONE carries a
  total that the receiver checks. A worker keeps the hits apart and puts
  them into U at the final DONE, as a hit can arrive before the in-doubt
  set of its transaction's other nodes.
- X5.5: at the final DONE each worker computes G' (at least R) and sets
  its parts to `TAIL_VERDICTS`; each part, still at E, takes its in-doubt
  transactions one by one (`redoTailNextVerdict()`): a commit executes its
  COMMITs as step A does, an abort sets `RF_INVALIDATED` on each, fenced
  when the part ends round 0. G' is kept (`c_srTail.m_gciPrime`) for X5.6
  and X5.7.
- X5.6: at E the part's head is E, not the COMPLETED_GCI of R
  (`redoTailHeadAtEnd()`); phase 4 zeroes nothing after it, closes E's
  write unit, then writes SR_HEAD (R, G', g) and `COMPLETED_GCI(G')` and
  makes them persistent (`redoTailWriteSrHead()`). LQH's newest GCIs,
  Backup's restorable GCI and NDBCNTR's (`sendRESTORABLE_GCI_REP()`) are
  G'. START_RECCONF carries G' (length 3); the LQH proxy checks that its
  workers agree.
- X5.7: the DIH master checks that every SR node reports the same G'; if
  it is above R, `srDurableCopy()` sets the newest restorable GCI
  and the last completed GCI of each SR node to G' and sends COPY_GCIREQ
  with the new reason `RESTART_DURABLE` (6); each node writes the sysfile
  and sets `crestartGci`, `c_newest_restorable_gci` and the micro-GCP
  GCIs from G'; the restart goes on at COPY_GCICONF
  (`startRecConfAllLab()`, split out of `execSTART_RECCONF()`).
- Decided while coding: sysfile v3 with `durableGci` waits for X7.3; g is
  the configured one (`__DurableCommits` gives g = 1), and a change of the
  setting across a restart loses durable commits but keeps a consistent
  cut. SR_HEAD holds g in place of a restart sequence. Phase 2 also needs
  every SR node restorable to R (`lastCompletedGCI` = R), else a node would
  take GCIs up to R for its tail; such a node is stale (X6.3).
- Not handled then, fixed 2026-11-26 (above): E at the first record of a
  file (a NEXT_MBYTE ended the previous file and the crash came before
  page 0 of the next one was persistent, W3) stopped the restart with a
  message (`redoTailHeadAtEnd()`).
- X5.10: error inserts 5185-5190 (DBLQH) and 7262 (DBDIH),
  `ERROR_codes.txt`. `testRestartGci` cases `GciLedgerDurableSR` (each
  restart with abort, then one without writes from G'),
  `GciLedgerDurablePowerLoss` and `GciLedgerDurableCrashPoints` (5186-5189
  and 7262 must stop a node, then the next restart; 5185 and 5190 change
  phase 2 without a stop); with durable commits the ledger allows no
  acknowledged loss. MTR `ndb_redo_pmem_durable_ledger`, `_crash` (big
  test, StopOnError=0) and `_power_loss`; atrt `GciLedgerDurableSR` in
  `pmem-durable-tests.txt`.
- First runs (2026-11-25, macOS ARM64): `ndb_redo_pmem_durable_ledger`
  passes. `_power_loss` lost acknowledged transactions of the last GCI.
  The verdict lines of step C showed why: the crashes were not at once.
  With error insert 5216 each node loses the power at its own random
  drain; node 1 stopped 300 ms before node 2, which took over as master
  and TC and went on committing GCI 103 on its own replicas, and
  acknowledged it. At the restart node 1, still restorable at R in every
  sysfile, took part as a normal node: count 0 against node 2's, so the
  fallback aborted what node 2 alone had committed. That is D3 (plan
  §5.4), which X6.1-X6.4 fix: node 2 records node 1's failure, node 1 is
  stale and stays out, the fallback runs over node 2 alone. Until then a
  test of X5 must crash every node at once: DUMP 2375
  (`QmgrStopOnNodeFailure`, error-insert builds) makes a data node stop
  at the first report of a node failure, before it can commit without
  the failed node, a power loss with the emulation; the durable ledger
  sends it before each power loss (`ledgerStopTogether()`). The system
  restart with abort of `GciLedgerDurableSR` has the same window, small;
  X6.8's D3 test is the one that must cover it. Looked at in X6: one
  aborted transaction had 6 COMMITs on node 2 for opCount 7 after a TC
  takeover. Node 2 lost the power 300 ms after node 1, while it
  committed node 1's transactions as takeover TC, so one COMMIT never got
  written; the transaction was not acknowledged, and the abort is right.
- Found while writing the tests (finding API-1): when every data node
  fails after the API sent the commit, `Ndb::abortTransactionsAfterNodeFailure()`
  reports error 4010, "Node failure caused abort of transaction", a
  temporary error. With durable commits that transaction may have passed
  the commit point, and phase 2 commits it; an application that retries
  on the temporary error writes twice. The ledger counts such a 4010 as
  an unknown result. Proposed: an unknown-result error for a node failure
  after the commit was sent (sendTC_COMMIT), at least with durable
  commits; to decide.

### X5.1 Phase-2 parameters (S, 2 pd)

- `START_RECREQ` (`StartRec.hpp:48`, length 6 plus `sr_nodes`) [V], sent
  by `sendSTART_RECREQ` (`DbdihMain.cpp:468`) [V], gets: g (sysfile
  `durableGci`, X5.7), `durableTail =
  (g != 0 && R >= g - 1)` (plan §2.2), and a section with the node-group
  of every SR node (for the fallback, X5.5).
- `Dblqh::execSTART_RECREQ` (`DblqhMain.cpp:37619`) [V] stores them. The
  round-0 scan starts after this signal (UNDO, TSMAN, then `startExecSr`),
  so the values are known in time [V per research §5.2].

### X5.2 Phase 1 without invalidation of the durable tail (M, 5 pd)

In `execSr` (`DblqhMain.cpp:38962`) [V], when `durableTail`:

| Record | Today | Durable tail |
|---|---|---|
| COMMIT, `gci_hi > crestartNewestGci` (`39108-39132`) | rewritten to `ZINVALID_COMMIT_TYPE` [V] | `CF_DURABLE` set (assert gci_hi ≥ g): step A (X5.3). Not set: `RF_INVALIDATED` store (S6) |
| COMMIT already `RF_INVALIDATED` | — | skip; never queued or counted (repeatability) |
| `ZCOMPLETED_GCI_TYPE` = `logLastGci` (`39304-39345`) | new head, stop [V] | continue to E |
| `ZNEXT_MBYTE_TYPE` in the stop mbyte (`39253-39283`) | crash "end of log wo/ having found last GCI" [V] | no crash; the scan ends at E |

- `srGciLimits` (`38536`) and `srLogLimits` (`38671`) [V]: round 0 stops at
  the mbyte of E. The start mbyte stays as today (for `logStartGci =
  R + 1`); store the start position per part for step B.
- COMMITs with GCI ≤ R are executed as today.
- Phase 2 selects records by `CF_DURABLE`, with GCI ≥ g as a cross-check
  (DI-1).

### X5.3 Step A: the hash table (M, 6 pd)

- Per log part, a hash table keyed by transid; each entry holds a FIFO of
  COMMIT positions `(fileNo, pageNo, pageIndex)`, the opCount, the gci_hi,
  and a count. Entries from a pool allocated at SR (transaction memory is
  unused during SR [I]; Q11).
- COMMIT (durable, tail): append. COMPLETE with an entry: execute the
  queued COMMITs in FIFO order: copy the COMMIT from the mapping,
  `readCommitLog` (`42763`), `checkIfExecLog` (`40928-40955`), read the
  PREPARE through its reference, `execLogRecord` (`39478`) [V], with the
  record's gci_lo. Remove the entry. COMPLETE without entry: ignore. A
  tail COMMIT without `CF_DURABLE`, a dirty write's: never executed,
  invalidated in step C (best effort, DI-1, decided 2026-11-24).
  ABORT: ignore (written only before a commit decision; rule F is
  dropped).
- Keep per part `maxGciExecuted`.
- Drop the plan's "COMMIT after COMPLETE of T ⇒ crash" check: the preferred
  variant has no memory of executed transids, and with transid reuse it
  would fire falsely (DI-2).
- The scan executes one COMMIT at a time as today; on PMEM the PREPARE read
  is a copy from the mapping, so no FSREADREQ round trip.

### X5.4 Step B: the exchange (L, 10 pd)

**Participants and routing.** Every DBLQH worker of every SR node.
Messages are aggregated per node in `DblqhProxy`, the pattern of
EXEC_SRREQ/EXEC_SRCONF (`DblqhProxy.cpp:1990-2096`: collect from all
workers, send to `NodeReceiverGroup(DBLQH, sr_nodes)`, fan out to workers)
[V]. Counts are per node in the fallback anyway, so verdicts are the same
as with part-to-part messages (DI-3).

| Step | From → to | Signal | Content |
|---|---|---|---|
| B1 | worker → own proxy | `SR_TAIL_INDOUBT_REP` | the worker's in-doubt set: `(transid1, transid2, count, gci_hi)`, counts summed over its parts |
| B2 | proxy → proxies of all SR nodes (itself included) | `SR_TAIL_INDOUBT_REP` | the node's merged set, in batches, `last` flag and total |
| B3 | proxy → own workers | `SR_TAIL_INDOUBT_REP` | each received batch, unchanged |
| B4 | worker (after `last` from every SR node) | — | rescan own parts from the stored start to E for COMPLETE of T ∈ U, counting a record only after a durable tail COMMIT of T in the same part (DI-2) |
| B5 | worker → proxy → all proxies → all workers | `SR_TAIL_HIT_REP` | `(transid1, transid2)`: T complete |
| B6 | worker → proxy; proxy (all workers done) → all proxies; proxy (all nodes done) → workers | `SR_TAIL_DONE_REP` | node, `maxGciExecuted` of step A, hits and entries sent |

- **U** is the union over all nodes, with a count per node. Every worker
  ends with the same U and the same hit set.
- "A COMPLETE of T in the part's own in-doubt set ⇒ corrupt log": kept,
  with the DI-2 rule, so it fires only after a tail COMMIT of T in that
  part.
- **Ordering.** Signals between one pair of block instances at JBB keep
  their order [I]; across nodes, multi-socket transporters pick the socket
  by receiver instance "to avoid any risk of changed signal order"
  (`Multi_Transporter.hpp:47-58`) [V]. The proxy forwards in arrival order
  and sends DONE only after all its workers' DONEs, so at every worker all
  hits precede the final DONE.
- **Batches, not fragmented signals.** In-doubt sets can reach
  ~100k entries per node (16 bytes each). Send explicit batches of one
  section each, numbered, with totals checked at DONE. Fragmented signals
  are dropped silently when the fragment hash is full
  (`claude_files/data_node_security/fragmented_signal_security.md`), which
  would hang the SR.
- **Place in the SR.** Inside round 0, after the worker's scan has reached
  E in all its parts, before `execLogComp` (`40260`) and `srPhase3Comp`
  (`40409`) send EXEC_SRCONF [V]. The existing EXEC_SRCONF barrier and
  phase 4 follow unchanged. A node failure during the SR stops the SR as
  today (`NdbcntrMain.cpp:4187-4209` per research), so the exchange needs
  no failure handling.

### X5.5 Step C: verdicts (M, 5 pd)

For each T in the worker's own in-doubt sets:

| Condition | Verdict |
|---|---|
| a COMPLETE hit for T | commit |
| for every node group all SR nodes of it report the same count (absent = 0), and the counts of the node groups add up to opCount (from T's COMMIT records; assert they agree) | commit (fallback, D5) |
| otherwise | abort |

- Commit: execute the queued COMMITs FIFO. In-doubt transactions of one
  part never share a row (§6 of the plan: a later writer needs the
  earlier one's COMPLETE in that part), so their order does not matter
  [I, from the proof].
- Abort: `RF_INVALIDATED` on each COMMIT of T; flush per batch, one fence
  at the end.
- **G'** = max(all `maxGciExecuted` from DONE, gci_hi of every T in U with
  verdict commit). Every worker computes it from the same data (DI-4).
- Counters for ndbinfo: in-doubt, committed by COMPLETE, committed by
  fallback, aborted, time.

### X5.6 Phase 4 and the SR-head record (M, 4 pd)

`readSrFourthPhaseLab` (`40474`) [V], durable tail:

- no head move back and no `invalidateLogAfterLastGCI` (`39534`);
- at E (after phase 1's zeroing): FILLER to the W boundary (W7), then
  SR_HEAD (R, G', `m_restart_seq`) and `COMPLETED_GCI(G')`, `redoPersist`;
  the head follows them; the tail from keepGci as today;
- `cnewestGci = cnewestCompletedGci = G'` (instead of R, `40499-40515`) [V
  per research];
- `c_backup->setRestorableGci(G')` (today R at `37661`, per research), so
  Backup's `ndbrequire(MaxGciWritten <= m_newestRestorableGci)`
  (`Backup.cpp:15204`) holds for the SR LCP.

### X5.7 Phase 3: raise the restorable GCI to G' (L, 8 pd)

- `START_RECCONF` (`StartRec.hpp:75`, length 2) [V] → length 3 with G';
  the LQH proxy checks all workers agree.
- DIH master, `execSTART_RECCONF` (`DbdihMain.cpp:21267`) [V], when the
  last arrives: check all nodes agree on G'; then `COPY_GCIREQ` with new
  reason `RESTART_DURABLE = 6` (`CopyGCIReq.hpp:52-59`) [V]:
  `newestRestorableGCI = G'`, `lastCompletedGCI[n] = G'` for SR nodes, the
  SR-head fields. On every node (`execCOPY_GCIREQ`, `961`; the RESTART case
  at `1088-1120` is the model) [V]: `crestartGci`, `c_newest_restorable_gci`,
  `m_old_gci = G' << 32`, `m_current_gci = (G' + 1) << 32`. Then the master
  continues to NDB_STARTCONF.
- The SR LCP (phase 5) and the first GCP (phase 6) then come after the
  raise; the forced gci_hi switch makes the first user GCI G' + 2 (per
  research §9.1).
- **Sysfile v3** (`Sysfile.hpp`, packed format v2 today at `60-72`) [V]:
  `durableGci` (g), `srHeadR`, `srHeadG`, `srHeadSeq`;
  `pack/unpack_sysfile_format_v3`; read in `readGciFileLab` (`9937`) [V].
- **NDBCNTR:** `m_max_completed_gci` and the local sysfile
  `m_max_restorable_gci` = G' where they are written after an SR today [I,
  locate in X5.7].
- **DIH replica intervals.** The open interval created by `resetReplicaSr`
  with `createGci = R + 1` (`20465`, per research) stays right: every SR
  replica executed and keeps the REDO for (R, G'] [I]. Check in the next-SR
  test that `findLogNodes` and the LCP validity tests accept the SR LCP.
- **LCP-restore bound** stays R (`crestartNewestGci` at START_FRAGREQ).
- Known test to adapt: `test/ndbapi/testRestartGci.cpp:262` asserts no rows
  newer than the restart GCI (per research).

### X5.8 Guard until X6 (S, 1 pd)

With a durable tail, NDBCNTR refuses partial and partitioned SR (all
configured nodes must start), logging why. Even then, a node failure in
the tail GCI is not handled until X6; the X5 ledger runs have no node
failures before the full crash.

### X5.9 Schema changes in the tail (S, 2 pd)

Tests: create table + writes, drop table, add column, add partition, all
inside the tail GCI, then crash. Records of dropped or changed tables are
filtered by `checkIfExecLog`'s schema-version test [V per research]; check
that no transaction ends half applied.

### X5.10 Tests (M, 8 pd)

Ledger runs (X3) with kill -9 and power loss; SR crash points (5186–5189,
7262); forced fallback (5185 skips COMPLETE records, so all verdicts come
from counts); next SR at R = G'; `redoLogReader` on the result.

**Order inside X5:** X5.1 → X5.2 → X5.3 → X5.4 → X5.5 → X5.6 → X5.7 →
X5.8, X5.9 → X5.10.

**Risks:** UNDO log space during a longer REDO run (research §6); memory
of the step-A table under heavy in-flight load; signal volume of step B.

---

## 6. X6 — Node failures

**Goal.** A node failure in the tail GCI, an unsafe device shutdown, and a
partial SR give the guarantees G1–G3, or a refusal to start with a clear
reason.

**Exit criteria.** The D3, D4, D5 scenarios of plan §5.4–5.5 pass; partial
SR allowed again in durable mode; stale nodes rejoin by node restart with
identical replicas.

**State (2026-11-27): complete; X7 next.** Earlier (2026-11-26): X6.1-X6.4
committed, the `rondb_pmem_durable` run on Linux passes; X6.3 refined,
X6.5-X6.9 written, to be built and tested.
- X6.9 (decided 2026-11-26): a system restart with
  durable commits starts only when the starting nodes hold every node of
  some node group and a node of every node group
  (`CheckNodeGroups::Win`). The nodes not starting must not be able to
  have been the last to run, the same rule as after a node failure. Found
  by it: two nodes of different node groups that fail together, in one
  failure round, record nothing of each other; their peers commit alone,
  then crash; the two alone started (with `StartPartitionedTimeout` set,
  or the others as no-wait nodes), found no record, and lost those
  commits. With a whole node group starting, a node of it ran at every
  node failure after which the cluster committed: a failure round needs
  the PREP_FAILCONF of every live node, each records the failure before
  it, and the cluster stops when the last node of a node group fails. So
  the stale nodes are known. A node group lost before the crash, one
  node after the other, needs its last node in the restart: the others
  are stale and the restart waits (D4).
  - QMGR `check_startup()`: with durable commits a partitioned set of
    starting nodes waits, with start report 4 ("Waiting for non
    partitioned start") and one log line, also when the others are
    no-wait nodes or `StartPartitionedTimeout` has passed.
  - NDBCNTR `trySystemRestart()`, the master: when no node group of the
    starting nodes has all its nodes, it waits for more nodes to join,
    and logs it once for each set of nodes. QMGR stops this before, so it
    is the second check.
  - Decided: every starting node counts, also one started with `--initial`
    and one that reports an unsafe shutdown (X6.7), as stock NDB counts
    them. Waiting cannot bring back what such a node lost, and the
    operator who wiped a node chose that loss.
  - With one node group, a node alone no longer starts: plan §5.5
    accepted that it lost its peer's commits after its failure, and with
    stock NDB that happened only with `StartPartitionedTimeout` set or
    the peer a no-wait node.
  - TLA+: `NodeFailJoint(X)` (constant `JointFail`), the nodes of X failing
    in one round with one number, and `WholeGroup` in `SRAllowed`.
    `MC_lazy_joint_fail` (expected: no error) and its control
    `MC_lazy_joint_fail_old` (without `WholeGroup`; expected: G1
    violated). The other configurations keep `WholeGroup = FALSE`: they
    check more restarts than the code allows, and pass without the rule
    as their failures are one node at a time. Run 2026-11-26: both as
    expected. The run also found a fault of the model in X6.3's
    `MC_lazy_group_loss`, its first run: the takeover went on after
    `NodeFailLast` had stopped the cluster and acknowledged a transaction.
    The takeover steps now need a live node (tla/README.md, third run);
    run again, `MC_lazy_group_loss` passes and its control still fails.
    Every one of the twenty-six configurations gives its expected result.
  - Test: `ledgerPartitionedSRWaits()` in `GciLedgerDurablePartialSR`:
    nodes x and z of two node groups fail in the tail (error insert 991
    in z, so that it does not record x), their peers y and w commit and
    then stop together, x and z start alone and must still wait 10 s past
    StartPartialTimeout and StartPartitionedTimeout; then y and w start,
    x and z are stale and join by node restarts, and every acknowledged
    transaction stays. `ndb_redo_pmem_durable_partial.cnf` sets
    `StartPartitionedTimeout=2000`, so that without the rule QMGR would
    have started them.
- D4 in QMGR (found 2026-11-27, the first run of
  `ndb_redo_pmem_durable_partial`, macOS): the D4 scenario stopped the
  cluster with 2353 ("Unable to start missing node group") instead of
  waiting. Node 1 was stale and node 2, its peer, absent. In the
  election nodes 3 and 4 told node 1 it was stale (X6.3), so it started
  without a log. After StartPartialTimeout `check_startup()` found no
  node of node group 0 with a log and took stock NDB's way out, although
  node 2 could still restore the node group. NDBCNTR's D4 wait was never
  reached, as it comes after the election. Now with durable commits a
  set of starting nodes where a node group has no node with a log waits,
  past StartPartialTimeout and also for no-wait nodes, when a node not
  here can restore it. Start report 2 ("Waiting until nodes: ...
  connects") and one log line ("a node group has no starting node with a
  log"). When no node that is not here can restore it, the direct check
  still stops the restart with 2353 at once. Not caused by X6.9; the D4
  scenario had not been run before.
  - The test did not see it: its wait loops failed only when a node
    reached STARTED, so a node that stopped looked like a node that
    waited. `ledgerRestartWaits()` now also fails when a waiting node
    leaves STARTING, or is not STARTING at the end. Used by the D4 and
    X6.9 waits.
- Every node stale, and the election hung (found 2026-11-27,
  `ndb_restart2` with `pmem_redo_durable.cnf`, Linux): without a
  FileSystemPathRedoLog the node-failure file lies in FileSystemPath
  itself, which an initial start does not clear, so it survived with the
  records of the cluster before. In the first system restart every node
  found itself stale ("node 2 recorded the failure of this node in GCI
  958, after its GCI 6") and the restart hung until MTR's 900 s timeout.
  The file is now removed ("an initial start removes the node-failure
  file"), and the initial start stops if the unlink fails.
  - Why no candidate reached `check_startup()`: a stale node keeps
    itself as its candidate with GCI 0 (X6.3), and the candidate rules
    of X6.3 (`execCM_REGREQ()`, `execCM_REGREF()`) refused every
    candidate whose failure the node had recorded, also one with GCI 0.
    With every node stale each kept itself, no candidate had the
    agreement of all (`execCM_REGREF()` sets `m_regReqReqRecv = ~0` when
    the sender names another), and no node ran `check_startup()`, which
    would have stopped the restart. 26.10-main settles on the lowest
    node id among candidates with GCI 0. Now `nodeFailStale()` counts
    only a node with a GCI above ZUNDEFINED_GCI_LIMIT, as one with 0 or
    ZUNDEFINED claims no log: the election settles as in 26.10-main, and
    the president's direct check finds a node group with every node here
    and none with a log, and stops with 2353 at once ("no log to restart
    from, none or stale"). With nodes missing it waits as D4 does, with
    start report 2 and the log line, where each stale node used to wait
    as its own candidate without a report. Each stale node still marks
    itself on the other nodes' records, so no stale node runs with its
    log.
  - The node that stops leaves the others waiting for it (D4): they
    cannot tell that it is stale. With StopOnError=0 it starts again and
    stops again until the operator acts.
  - Test: `ledgerAllStaleStops()` in `GciLedgerDurableCrashPoints`
    (`ndb_redo_pmem_durable_ledger_crash`, StopOnError=0): error insert
    993 in NOSTART makes every node take every other's failure as
    recorded after any GCI; the restart must end with a node that stops
    within 60 s, then every node starts without it and every
    acknowledged transaction stays.
- X6.3 refined (found while writing X6.8): with the rule "a record after
  R makes the node stale", a cluster that loses a whole node group could
  not restart. Node group 0 of X and Y: X fails, Y fails later, the
  cluster stops; the others recorded both failures after R, so both were
  stale and X6.4 stopped every restart, although Y had all of the node
  group's data. Decided: a recorded failure makes its node stale only if
  a node of its node group outlived it, as the file and the sysfile of
  the recording node show (`NodeFailFile::outlived()`): the recording
  node itself; a node restorable to R with no failure recorded after R;
  or one whose latest failure came later. `recordNodeFailures()` gives
  the nodes of one failure one seq, so nodes that fail together do not
  outlive each other. The recording node decides it, as it alone knows
  the order of its records: each record in CNTR_START_REQ carries
  `NFR_OUTLIVED` (`NF_WORDS` 4), and the master counts only those. QMGR's
  election uses the same rule (`readStaleGcis()`). Dbdih gives the
  sysfile to QMGR and NDBCNTR (`sysfileRestorableGci()`,
  `sysfileNodeGroup()`, `sysfileLastCompletedGci()`), in the same thread.
- Also decided: a node that loses an arbitration stops before the
  COMMIT_FAILREQ of the failures it recorded since the last one, and
  committed nothing without those nodes; `retractNodeFailures()` zeroes
  the slots of those records first thing in `stateArbitCrash()`, before
  any of its crash inserts, so that in a split of two nodes the loser
  does not make the winner stale. A failure prepared in several rounds
  (the president sends a new PREP_FAILREQ after a PREP_FAILREF) is
  recorded in each: QMGR keeps the seq of the first record since the
  last COMMIT_FAILREQ (`c_nodeFailPendingSeq`) and the nodes, a later
  round writes over a node's pending record in its slot, so that the
  other slot keeps the record from before the failure, and the
  retraction zeroes every record from that seq on. Alternating slots
  there left the first round's record as the latest after the
  retraction, and overwrote the record from before. Error insert 994
  (a second prepare round on the president, then a lost arbitration and
  a restart) and MTR `ndb_redo_pmem_durable_retract` (4 nodes) test it:
  the president's latest record of the failed node is the one from
  before the failure. A crash before the
  zeroing, or a losing partition of several nodes whose non-president
  nodes keep their records, can still leave a node group with no node to
  restore it (X6.4 stops the restart with its message); that needs the
  whole cluster to stop before the next GCP save after the split.
- X6.5: nothing to change; X5.8 was never written, and the fallback uses
  the SR nodes and node groups of START_RECREQ.
- X6.6: nothing to change. A stale node restarts with its own
  `lastCompletedGCI` (R) as `crestartNewestGci`, so its COMMITs after R
  are invalidated as in any node restart, phase 4 zeroes the log after
  its head, and it copies the rows of the tail. The replica check of the
  ledger runs after its node restart.
- X6.7: the start state in the slots of node id 0 of the node-failure
  file (`NodeFailFile::StartState`, `TF_UNSAFE`), and after the slots of
  the node ids a path record for each REDO path (`NodeFailFile::PathCount`,
  nine: paths 0-7 of `FileSystemPathRedoLog` and FileSystemPath) with its
  dirty-shutdown count at the last start, from NDBFS's probe at every
  start (`GlobalData::theRedoPmemPath`), and the XXH3 of its directory as
  id. QMGR finds before the election whether this start follows an
  unsafe shutdown (`readNodeFailFile()`: a path whose count is higher
  than its record, found by id, `TF_UNSAFE` still set, a path record
  without a start state (`startStateLost()`: the state is persistent
  before any path record is written, so it was lost), or error insert
  992). Each path is compared on its own, so a rise on one path is not
  hidden by a lower count on another and a path added to the list is not
  taken as one, and the id keeps a reordered path list comparing each
  directory with itself (it replaced a count summed over the paths, which
  did neither). The counts are written after `TF_UNSAFE`, so a
  crash between cannot record the rise without the flag. QMGR sets
  `GlobalData::theNodeFailUnsafeShutdown`, and runs for president as a
  node not restorable on its own; it writes the state with `TF_UNSAFE` in
  start phase 3 and clears it at STTOR 101, so a crash before the start
  completes keeps the node stale. NDBCNTR sends `NF_F_UNSAFE_SHUTDOWN`
  with CNTR_START_REQ, and the master makes the node stale. The header is
  written only when the file is made, so a torn write of the state cannot
  lose the records. Not tested on a device that reports an unsafe
  shutdown (P6).
- X6.8: `testRestartGci` cases, and MTR tests that run them:
  - `GciLedgerDurableNodeFailure` (`ndb_redo_pmem_durable_node_failure`):
    each loop D3 (GCP saves held back by error insert 7243, node x
    restarts with abort into NOSTART, the writers commit on its peers,
    then the others stop together), the same with the others stopping as
    they record the failure (990), and an unsafe shutdown (992). Every
    acknowledged transaction stays, with identical replicas.
  - `GciLedgerDurableNoNodeFailRecord` (same MTR test): D3 with 991; the
    check must fail.
  - `GciLedgerDurableStartStateLost` (`ndb_redo_pmem_durable_state_lost`):
    every node stops together, and error insert 995, set in NOSTART,
    zeroes the start state in the node-failure file of one node before
    QMGR reads it. The path records are left, so the node takes its start
    as one after an unsafe shutdown (`startStateLost()`), is stale and
    joins by a node restart. The MTR test reads the node's log for the
    line of the insert, the line of the verdict and the line of the
    completed start.
  - `GciLedgerDurablePartialSR` (`ndb_redo_pmem_durable_partial`, 4 data
    nodes, big test): a system restart without one node after
    StartPartialTimeout (D5), and D4, where the restart must still wait 10
    s past StartPartialTimeout for the peer of the stale node.
  - atrt entries in `pmem-durable-tests.txt`.

X6.1-X6.4 as written (2026-11-25):
- X6.1: `qmgr/NodeFailFile.hpp`, a 20 KB file `nodefail.dat` beside REDO
  path 0 (`GlobalData::theNodeFailFileDir`, set by NDBFS), a header line
  and two 64-byte slots per node id with an XXH3 checksum, the slot after
  the latest written. QMGR maps it in start phase 3 when durable commits
  are on (`openNodeFailFile()`), after NDBCNTR cleared the file system of
  an initial start, so a new cluster starts with none; a node that cannot
  map it does not start (D8). Before PREP_FAILCONF, `recordNodeFailures()`
  stores "node X failed in GCI g" for each failed node, g the current or
  the pending gci_hi (`Dbdih::nodeFailGciHi()`), one fence. Error inserts
  990 (stop after it) and 991 (skip it).
- Decided while coding: QMGR maps the file itself, with `ndb_pmem_map()`
  and NDBFS's map flags, not through FSOPENREQ: its OM_INIT wants the
  pages built by the opening block, too much for one small file that only
  needs to exist and be mapped before the node commits anything.
- X6.2: NDBCNTR reads the latest records with `pread()` in a system
  restart (`readNodeFailRecords()`) and sends them as section 0 of
  CNTR_START_REQ (`CntrStartReq::NF_*`); the master keeps the highest GCI
  of each node's failure and the node that recorded it.
- X6.3: in `update_withLog()`, after the GCI rule, a node whose failure
  was recorded in a GCI after R is stale: it goes to
  `m_withLogNotRestorable` and joins by a node restart after the system
  restart, logged with its witness. Phase 2 and its fallback then run
  without it.
- First run (2026-11-25): the record was written ("node 1 failed in GCI
  59") and sent, but node 1, the stale node, was the president, elected
  by sysfile GCI with the tie to the lower node id, so the system restart
  had its master left out and DIH stopped on
  `ndbrequire(checkNodeAlive(cmasterNodeId))`. Decided: the election
  learns staleness. QMGR reads the GCIs of its records when DIH has read
  the sysfile (`NodeFailFile::readFailGcis()`, `c_nodeFailRecGci`); it
  never takes a node as president candidate whose failure it recorded
  after the GCI the node runs with (`nodeFailStale()`), in CM_REGREQ and in
  the candidate of a CM_REGREF; its ZELECTION refusal carries that GCI in
  word 7 (`CmRegRef::SignalLength_stale`, with the node bitmask in a
  section; older nodes ignore the word). The stale node then runs with an
  undefined GCI, as a node not restorable on its own, and drops itself as
  candidate; a node whose candidate comes back with a lower GCI stands
  again itself. The president is a node that restores, and NDBCNTR makes
  the stale node join by a node restart as before.
- X6.4: a node group with no node that can restore it, with every node
  present, stops the restart with a message naming the stale nodes, in
  place of `ndbrequire(!allNodes)` (DI-8). With one node group a stale
  node whose only witness does not start cannot be found (plan §5.5);
  X6.9 closes this: such a restart waits for the witness.
- Tests: `GciLedgerDurablePowerLoss` now crashes with DUMP 2375 in its
  even loops and lets the nodes stop one by one at random drains in its
  odd ones, D3.

### X6.1 The node-failure file (M, 5 pd)

- **Owner:** QMGR. **Location:** under the first `FileSystemPathRedoLog`
  path, beside the REDO, not in a log part, e.g. `D_NF/nodefail.dat` [I,
  Q10]. Mapped through NDBFS with `OM_MAP_SYNC` in QMGR's STTOR (`723`) [V],
  before the node can take part in a failure protocol.
- **Layout:** header (magic, version, own node id, checksum) and, per
  failed node id, two 64-byte slots `{seq64, failedNodeId, gci_hi, failNo,
  checksum}`, written alternately as in E10. Each checksum is the low 32
  bits of XXH3 over the other fields. Only the highest failure GCI per
  node matters (stale iff > R), so a slot per node replaces the plan's
  ring (DI-12). About 18 KB.
- **Write:** in `execCLOSE_COMCONF` (`7559`) just before PREP_FAILCONF
  (`7636`) [V], for each node in `cprepFailedNodes`: `gci_hi = max(current,
  new if a GCP_PREPARE is pending)` read from DIH; store the line, one
  `sfence`. Commits are already blocked by BLOCK_COMMIT_ORD (`7433`) [V].
- With durable active and no mapping: refuse to start (D8).
- Helper class `NodeFailFile` (`blocks/qmgr/`), read at start by NDBCNTR
  through the QMGR block object (same thread) [I].

### X6.2 Records with the start request (S, 2 pd)

`CNTR_START_REQ` (`CntrStart.hpp:47`, length 4) [V], sent at
`NdbcntrMain.cpp:2172-2178` [V]: a section with `(failedNodeId, gci_hi,
failNo)` records and a flags word (bit 0: unsafe shutdown, X6.7). The
master stores them per starting node.

### X6.3 Stale classification (S, 2 pd)

In `update_withLog` (`NdbcntrMain.cpp:2721-2745`) [V], after today's GCI
rule and only with a durable tail: X is stale if some starting node's
record has X with gci > R, or X reported an unsafe shutdown. Move X from
`m_withLog` to `m_withLogNotRestorable`: it takes no part in the SR and
joins by node restart afterwards (plan §5.4). Log each decision with its
evidence.

### X6.4 At least one non-stale node per node group (S, 2 pd)

- `trySystemRestart` runs `checkNodeGroups(m_withLog)` after
  `update_withLog` (`2770-2771`) [V]. Lose → wait for more nodes, as today.
- With all nodes present, Lose hits `ndbrequire(!allNodes)` (`2780`) [V]:
  replace by `progError` naming the node group and the stale nodes (DI-8).
  Forced start to R is not decided (Q3).
- A single node group cannot detect a stale node whose only witness is
  absent (plan §5.5); document it. Closed by X6.9: a restart needs every
  node of some node group, so the witness takes part.

### X6.5 Partial SR and the fallback (S, 2 pd)

Remove the X5.8 guard. The fallback (X5.5) already uses the SR node set
and the node-group map from START_RECREQ.

### X6.6 Stale node rejoins (S, 1 pd)

A stale X with `lastCompletedGCI = R` replays to R and gets rows with
GCI > R by copy (`DbdihMain.cpp:9351-9366`, per research); its REDO beyond
R is zeroed as in any NR (`pmem_redo_recovery.md` §5). Test with the
replica check.

### X6.7 Unsafe shutdown (S, 1 pd)

Step 1 records the dirty-shutdown count (E17). X6 turns "count changed
since last start" into the stale flag of X6.2. The device-specific meaning
is verified in P6 (E17).

### X6.8 Tests (M, 5 pd)

- D3: X fails, transactions run on Y, full crash before the next GCP save,
  all nodes start: X stale, rejoins, replicas identical, no loss.
- D4: two node groups, X fails, T writes both groups, crash, Y absent:
  the SR waits (or stops with the message when all others are present).
- D5: COMPLETE only on a node that does not start: fallback commits.
- Negative: EI 991 skips the record; the replica check must find the
  divergence (shows the test can see the bug).
- Crash between the record and PREP_FAILCONF (990).

### X6.9 A node group with all its nodes (S, 1 pd)

Decided 2026-11-26: in a cluster restart the same rule applies as after
a node failure. The restart may not start if
the nodes that are not starting could have been the last to run. So it
needs every node of some node group and a node of every node group
(`CheckNodeGroups::Win`); a node group lost before the crash still needs
a node in the restart, and the outlived rule (X6.3) says which. In QMGR's
`check_startup()` and NDBCNTR's `trySystemRestart()`, with durable
commits, whatever `StartPartitionedTimeout` and the no-wait nodes say.

**Order inside X6:** X6.1 (can start after step 1, in parallel with X4) →
X6.2 → X6.3 → X6.4 → X6.7 → X6.5 → X6.6 → X6.8 → X6.9.

---

## 7. X7 — Online activation

**Goal.** Durable commits are turned on online at a GCI g; the guarantee
starts after the GCP save of g − 1; turning them off takes a cluster
restart; the state is visible in ndbinfo; only clusters where every data
node supports it can activate.

**Exit criteria.** Activation under ledger load: losses allowed only for
transactions before arming, none after; master failure during activation
handled; a node restart after activation works; activation refused with a
file-mode node or an old version.

**State (2026-11-27): parts 1-4 committed; parts 5a and 5 written, to be built and tested.** Re-scoped against the code first: only the start-time
path existed. `__DurableCommits` (CFG 718) set
`m_micro_gcp.m_durable_gci = 1` in `Dbdih::initCommonData()`, and g lived
nowhere else: not in the sysfile, not in a signal. A system restart took
g from the config (`srDurableParams()`), and so did a node restart. TC
gets the durable flag per transaction from DIVERIFYCONF, LQH per
operation from its signals; neither needs a cluster-wide flag. There was
no version function, no DURABLE_ACTIVATE signal, no online case in CMVMI
and no ndbinfo table for it.

Changes to the plan below, found by the re-scope:
- g must be in the sysfile, so X7.3 comes before X7.2: with online
  activation g is not 1, a system restart must read it from the sysfile,
  and a starting node must learn it from the cluster.
- g in every GCP_PREPARE and GCP_COMMIT once active, not a flag in the
  activating one only. A node that starts between activation and arming
  gets a sysfile copy without g and would see no flag; with g in every
  GCP_COMMIT each node learns it at the first epoch it takes part in. A
  new master knows g from its own state; MASTER_GCPCONF carries a pending
  g, for an activation the old master prepared but did not commit.
- No GCP_SAVEREQ flag: LQH needs no cluster-wide flag (dirty writes are
  best effort, DI-1).
- g goes in the v2 sysfile format as an extension after the node groups,
  written only while g ≠ 0, not in a v3 format: the reader of the v2
  format checks only that the node groups fit, so an older version reads
  a file with g as one with durable commits off, where a new magic would
  send `readingGcpLab()` to the v1 reader and garbage. With g = 0 the
  file is the same bytes as before.
- A system restart with `DurableCommits=1` and g = 0 in its sysfile turns
  durable commits on at its end, with g = the restorable GCI + 1, in the
  copy that writes G' (no transaction runs during the restart, so the GCP
  protocol is not needed); part 3 is only for the online path.
- `check_enable_micro_gcp()` computes a minimum version it does not use;
  the activation check uses the alive nodes' versions (`getMinVersion()`,
  without callers today).

Parts, each a commit to be built and tested:
1. Config and version gate (X7.1 at start, X7.6): `__DurableCommits`
   becomes `DurableCommits` (CFG 718 kept), with a warning when data
   nodes differ; `ndbd_support_durable_commits()`; the stale "not yet
   complete" warning of `checkRedoLogPmem()` replaced, and the start line
   for the test modes (Q-A1); the `.cnf` files and tests renamed.
   Behaviour unchanged. **Written (2026-11-27), to be built and tested.**
   - Decided: the gate is the version of this branch and 26.10-main
     (`NDBD_SUPPORT_DURABLE_COMMITS`): 26.10.4, was 26.10.1 until the
     rebase of 2026-12-30, as 26.10.1 to 26.10.3 were released without
     durable commits. It has to move again if 26.10.4 is released before
     they are merged. It is used from part 3, by the activation and by a
     node joining an active cluster.
   - Data nodes that differ are an error, not a warning
     (`check_durable_commits()`, a config rule): until part 3 each node
     takes the value at its start, and later the master of a system
     restart decides from it whether the restart turns durable commits
     off. `MgmConfig-t` has the case.
   - The "not yet complete" warning is gone, as X5 and X6 completed it.
     The test modes already have their warnings, in the config check and
     at the start of NDBFS; DIH's start line adds what they mean for a
     durable commit.
   - The parameter is visible now (no `__`); no result file lists the
     parameters by name.
2. g in the sysfile (X7.3, X7.4): `Sysfile::durableGci`; an initial
   start with `DurableCommits=1` writes g = 1; a system restart takes g
   from the sysfile, a node restart from the master's copy;
   `RESTART_DURABLE` writes g = 0 when the master's config is 0
   (deactivation; that restart still runs phase 2 with the old g).
   **Written (2026-11-27), to be built and tested.**
   - The format: the words `EXT_DURABLE_GCI` ("DURG") and g after the node
     groups of the v2 format, only while g ≠ 0 (above);
     `ndb_print_sys_file` prints `durableGci` when it is there.
   - Where each node takes g (`m_micro_gcp.m_durable_gci`): the config
     (1 or 0) until a sysfile is read; an initial start writes it
     (`initRestartInfo()`); otherwise the node's own sysfile before the
     election (`closingGcpLab()`), so that QMGR's rules (X6.3, X6.7, X6.9)
     follow the mode its log was written in; the restart's at
     COPY_GCIREQ(RESTART); the master's at START_MECONF in a node
     restart. Phase 2 takes g from the restart's sysfile
     (`srDurableParams()`).
   - The end of a system restart (`srDurableGciAtEnd()`): config 0 gives
     0, config 1 keeps g, or turns them on with the restorable GCI + 1
     when g was 0. `srDurableCopy()` (was `srRaiseRestorableGci()`) runs
     the RESTART_DURABLE copy when G' > R or g changes. A crash in that
     copy restarts with the old g or the new one; the new one is 0 only
     after phase 2 ran with the old, and above 0 only for a GCI that no
     transaction has committed in.
   - QMGR maps the node-failure file when durable commits are on or
     configured (`Dbdih::nodeFailFileNeeded()`). A node restart into a
     cluster with g ≠ 0 stops if the node has `RedoLogMode=file`, or if
     it did not map the file (`DurableCommits=0` and g = 0 in its own
     sysfile, as an initial node restart during a change of the config
     from 1 to 0); the version check of a joining node stays in part 3.
   - Error insert 7264: the master takes `DurableCommits` as 0 at the end
     of the restart. Test `ndb_redo_pmem_durable_toggle`: off by a system
     restart with 7264, on again by the next, with g in every sysfile and
     the log lines; a row committed just before a stop of every node
     survives, with phase 2 under the new g; an initial node restart
     takes g from the master. Step 1 runs a system restart first, since
     a rerun of a failed test finds the file system as that run left it.
3. Online activation (X7.1 online, X7.2): GSNs 991-993
   `DURABLE_ACTIVATE_REQ/CONF/REF`; the CMVMI case and `SET
   DurableCommits` in the client; the master's checks (every alive node
   asked, versions, PMEM mode, no node restart running, Q-B7) and g at
   the next gci_hi switch; g in GCP_PREPARE, GCP_COMMIT and
   MASTER_GCPCONF; armed at the COPY_GCICONF of the save of g − 1, with
   an event; `SET DurableCommits=0` accepted as pending (Q-B6); error
   inserts 7260, 7261, 7263. **Written (2026-11-27), to be built and
   tested.**
   - The flow (`DurableActivate.hpp`, request types): CMVMI hands
     `ALL SET DurableCommits 1` to its DIH (Set), which asks the master
     (Request). The master checks that the cluster has started, that no
     node restart runs and that every alive node supports durable
     commits, then sends Prepare to every alive node: it checks its REDO
     log mode and has QMGR map its node-failure file (MapFile, by
     EXECUTE_DIRECT, as QMGR runs in DIH's thread). Any one request starts
     it, so it does not wait for one from every node; the others queue.
   - g is the gci_hi of the next switch, forced by invalidating the start
     time of the GCP save. GCP_PREPARE and GCP_COMMIT carry it as a
     fourth word whenever it is not 0 (`masterDurableGci()`); a node
     sets `m_durable_gci` at the GCP_COMMIT of a higher g, under the lock
     together with the GCI, and only after it checked its REDO log mode
     and mapped its file. GCP_PREPARE has it for a new master:
     MASTER_GCPCONF carries the highest g of a node (a 13th word to a
     master with durable commits), as an activation prepared but not
     committed must be resumed with it.
   - Armed: before the copy of a GCP save of g - 1 or later, also the one
     a new master resumes, the master writes g into the sysfile
     (`durableArmCheck()`); at its COPY_GCICONF every requester gets g
     and each DIH answers the management server, which waits that long
     (about two GCP save intervals). After a takeover nobody waits: the
     nodes that asked the failed master answered their SET with an error.
   - Q-B7 both ways: the activation is refused while a node restart runs,
     and no node gets START_PERMCONF from the Prepare round until armed
     (ZNODE_START_DISALLOWED_ERROR, the node asks again every 3 s). A
     node of an older version is refused at CM_REGREQ while durable
     commits are on or activated (ZINCOMPATIBLE_VERSION).
   - A node failure before g is chosen fails the activation (the failed
     node could start again without the Prepare round); after, it goes
     on. The REF reasons go to the cluster log, as the management server
     reports any REF as error 5070.
   - A node failure before the Prepare round needs no record in the
     node-failure files: the sysfile that arms durable commits has the
     failed node with its last completed GCI. The files record the
     failures from the Prepare round on.
   - A node that learns g != 0 later (START_MECONF, the restart copies,
     GCP_COMMIT) maps its node-failure file through QMGR if it has not
     (`durableGciLearned()`), instead of part 2's refusal; RedoLogMode=file
     stops it.
   - `SET DurableCommits 0` is accepted at once and logged; the saved
     config ends durable commits at the next system restart (part 2).
   - The client accepts only `ALL`, as the value is the same in every
     data node, and refuses 1 without saving anything when a data node
     has RedoLogMode other than pmem: the management server runs the
     config rules on a config file only, not on a configuration set by a
     client, and the nodes would not start again.
   - Error inserts: 7260 the master stops after GCP_PREPARE(g), 7261
     before the copy that arms, 7263 holds the activation before g.
   - A SET that finds durable commits on logs "were already on from GCI
     g", not the line of the SET that turned them on: the log handler
     holds back a line equal to the one before it until a different one
     comes (its repeat filter), and the test waited 30 s for it.
   - Test `ndb_redo_pmem_durable_online`: on with `ALL SET`, the log
     lines of the activation and of arming, a second SET at once, a row
     committed just before every node stops survives with phase 2 under
     g, `ALL SET DurableCommits 0` ends them at the next system restart.
     The results that list the SET parameters gain `DurableCommits`.
     `redo_pmem_durable_log.inc` takes `LOG_WAIT`, as a node writes
     ndbd.log through two log threads, a little after the SET returns.
4. ndbinfo (X7.5): `durable_commits` (DIH, a row per node),
   `durable_restart` (DBLQH, a row per LDM) and `node_failure_records`
   (QMGR), table ids 62-64. `durable_commit_stats` per LDM moves to X8,
   beside the persist counters it would report with.
   **Committed (2026-11-27).** The first run on macOS ARM64 had every
   ndbinfo value as expected; two results were fixed after it (the
   indentation of a statement, which a result keeps only with
   `--result_format 2`, and the list of exact row estimates in
   `ndbinfo_plans`, which leaves `durable_restart` out as it depends on
   the tests before it).
   - `durable_commits`: `config` (DurableCommits in the node's config
     now, which ALL SET changes; CMVMI and DIH run in the main thread),
     `state` (`Dbdih::durableState()`: off; activating from a SET that
     waits, the master's activation or a GCP_PREPARE with g until its
     GCP_COMMIT; on; armed when g is in the node's sysfile; ending when
     the config is 0 and g is not), `durable_gci` (g, NULL in the view
     when 0) and `restorable_gci` of the sysfile.
   - The plan's "armed at GCI" is left out: a node that started after
     arming cannot know the GCI of the save that armed g. The columns of
     the last system restart are in `durable_restart` instead, as phase
     2 runs in each LDM and DIH has only the master's G': g, R
     (`crestartNewestGci`), whether phase 2 ran, G', the sizes of U and
     of its hits (`in_doubt`, `with_complete`), the verdicts of step C on
     the LDM's own entries, and the milliseconds of round 0 (from
     `srPhase3Start()`). Rows only when the node's last start was a
     system restart with g (`c_sr_durable_gci`), so none after a node
     restart. Stale nodes are not a column: they are in the log, and in
     `node_failure_records` as records after R.
   - `node_failure_records`: the latest record of each failed node in
     the file (`NodeFailFile::latest()`), `gci_hi`, `failure_no`, `seq`
     and `pending` for the failure recorded last until its
     COMMIT_FAILREQ; no rows while the file is not mapped. The start
     state of X6.7 is not shown.
   - Test: `ndb_redo_pmem_durable_online` reads the three tables at
     every step, and gains a node restart after activation (step 4):
     node 1 records the failure of node 2, node 2 takes g from the
     master and has no `durable_restart` rows. `ndbinfo` and
     `ndbinfo_plans` count the new tables.
5a. Durable commits are a feature of the whole cluster (decided
   2026-11-27): a system restart recovers durably only when every node
   that takes part in it can; otherwise it is the traditional restart to
   the restorable GCI, not one that refuses the node. **Written
   (2026-11-27), to be built and tested.**
   **To be replaced (decided 2026-12-22):** the restart stops with the
   tail intact, unless every node was started with an explicit option that
   accepts lost transactions (`review_2026-12-22/review.md` §8.2, §8.3).
   - The master checks each SR node (`Dbdih::srDurableMissing()`): a
     version with durable commits, and RedoLogMode=pmem in the cluster
     config, which every node of the restart started with. The first
     node that fails makes the restart run without phase 2
     (`srDurableParams()`, logged as why phase 2 does not run) and end
     durable commits (`srDurableGciAtEnd()` gives 0 whatever
     DurableCommits says); the cluster log names the node.
   - A node of an older version gets no durable section in START_RECREQ,
     and QMGR refuses it at CM_REGREQ only when the president has
     started: in a system restart it takes part.
   - A node in RedoLogMode=file takes g from the RESTART copy without
     stopping (`durableGciLearned(..., systemRestart)`), and never maps a
     node-failure file (`nodeFailFileNeeded()` needs PMEM mode). Such a
     node can in practice not be in a restart with g, as RedoLogMode
     changes only with an initial node restart, which a cluster with
     durable commits on refuses; the check is for completeness.
   - A node restart into a cluster that runs durable commits is still
     refused for such a node: they end only at a system restart.
   - Not changed: stale nodes and an unsafe shutdown of PMEM (X6.3, X6.4,
     X6.7, X6.9) keep their rules: the restart waits for a node that has
     the commits, or stops when every node is stale.
   - Error insert 7265: the master takes every other node of the restart
     as one of an older version. `ndb_redo_pmem_durable_toggle` step 6:
     the restart with it runs without phase 2 and ends durable commits
     with DurableCommits=1; step 7: the next one turns them on again.
5. Tests (X7.7). **Written (2026-11-27), to be built and tested.**
   - `testRestartGci -n GciLedgerDurableActivate`: from DurableCommits=0
     the ledger writes, ALL SET DurableCommits 1 (saved in the config and
     set, as ndb_mgm does, `ledgerSetDurable()`) returns with every node
     armed and one g (ndbinfo `durable_commits` through NdbInfo,
     `ledgerWaitDurable()`); from then on every acknowledged transaction
     stays, those of a GCI below g too, as they are at most g - 1, the
     restorable GCI of the save that armed. A system restart with abort
     keeps g; one after ALL SET DurableCommits 0 keeps every transaction
     and ends them; the one after has the rules without durable commits.
   - `GciLedgerDurableActivateMasterCrash`: 7260 and 7261 in the master,
     which restarts into NOSTART. The SET fails (the nodes that asked the
     failed master answer with MasterFailure); the new master arms
     durable commits with g, the failed node takes g at its node restart,
     a SET returns at once, every transaction stays through the node
     restart and a system restart with abort. On Linux x86_64
     (2026-11-30) it failed with both nodes off: 7260 stopped the master
     with GCP_PREPARE(g) still in its thread's send buffer, so no node
     learned g. 7260 now holds the GCP_PREPARECONFs of g and stops the
     master 200 ms later through NDB_TAMPER 9999, as 7227 does (commit
     "RONDB-1150: X7, error insert 7260 stops the master when
     GCP_PREPARE(g) has left"). Not tested since: a master that stops
     before GCP_PREPARE(g) leaves (the SET fails, config 1 with durable
     commits off, a second SET should turn them on).
   - `DurableActivateRefused`: with a node in RedoLogMode=file a SET sent
     alone through the management API fails (NotPmem), and durable
     commits stay off; the node's config has the value of the SET, as
     CMVMI sets it before DIH answers, until SET DurableCommits 0.
   - MTR: `ndb_redo_pmem_durable_activate` runs the two ledger cases and
     reads ndbinfo after them; `ndb_redo_pmem_durable_refused` has node 2
     in file mode: ndb_mgm refuses the SET and saves nothing, then the
     case above, and the master logs why. Both are skipped in the
     DurableCommits=1 variant (`pmem_redo_durable.skip`).
   - A node restart after activation is in `ndb_redo_pmem_durable_online`
     (part 4). Not tested: a node restart while 7263 holds an activation
     (Q-B7 both ways), as the node's start makes the held activation fail
     (a node restart runs) or wait, depending on where the node is.

### X7.1 Config `DurableCommits` (S, 3 pd)

- `ConfigInfo.cpp` entry: bool, default false, data node; same value
  expected on all nodes (warn on mismatch). `CFG_DB_DURABLE_COMMITS` in
  `mgmapi_config_parameters.h`.
- Start check: `DurableCommits=1` needs `RedoLogMode=pmem` on DAX, else
  refuse to start (D8; step 1's E17 checks). A test mode (`emulated`,
  `nodax`) also allows it, on DRAM (Q-A1): the node logs that commits
  survive a crash of the data-node processes but not an OS crash or a
  power loss.
- Online: `Cmvmi::execSET_CONFIG_PARAM_REQ` case
  (`claude_files/set_config_param/howto_add_new_param.md`): value 1 →
  `DURABLE_ACTIVATE_REQ` to the local DIH; value 0 → accepted, logged as
  "takes effect after a cluster restart" (Q6); `CommandInterpreter.cpp`
  `executeSet`.
- Not through DUMP_STATE_ORD: it is External scope, so an API node could
  send it (`SignalScopes.hpp`) [V].

### X7.2 Activation through the GCP protocol (M, 7 pd)

- Each DIH forwards `DURABLE_ACTIVATE_REQ(node, redoMode, version)` to the
  master. The master waits until every alive data node has asked, checks
  `ndbd_support_durable_commits` for all (min version as in
  `check_enable_micro_gcp`, `DbdihMain.cpp:17978`) [V], PMEM mode on
  all, and no node or system restart in progress (Q7). Else REF.
- **Choosing g.** At the next gci_hi switch in `startGcpLab`
  (`18172-18199`) [V]; force one by invalidating
  `m_gcp_save.m_master.m_start_time`. g = the new gci_hi. GCP_PREPARE
  (`GCP.hpp:39`, length 3) [V] gets a flags word with `GCP_ACTIVATE_DURABLE`.
- **Participants.** `execGCP_PREPARE` (`18632`) stores the pending g;
  `execGCP_COMMIT` (`18724`) sets `m_durable_gci = g` under the write lock
  together with `m_current_gci` (`18808-18813`) [V]. From then every
  DIVERIFY with gci_hi ≥ g returns the durable flag on every node.
- **Arming.** The GCP save of g − 1 (`GCP_SAVEhandling`, `18578`) [V]
  writes `durableGci = g` into the sysfile in the same COPY_GCIREQ. On
  COPY_GCICONF (`19272`) [V] the state is ARMED (event, ndbinfo).
  `GCP_SAVEREQ(g − 1)` carries a flag so every LQH knows durable is active
  before arming.
- **Master takeover.** `MASTER_GCPREQ/CONF` (`11312`, `11493`) [V] carry
  the pending and active g; the new master resumes or restarts activation.
- **Node restart after activation.** The starting node gets g in the
  sysfile (COPY_GCIREQ RESTART_NR) and refuses to start if it is not on
  PMEM or too old.
- `DURABLE_ACTIVATE_CONF/REF` back to the requester and to CMVMI's
  SET_CONFIG_PARAM_CONF/REF.

### X7.3 Deactivation by cluster restart (S, 2 pd)

At SR the sysfile g governs the tail (X5). In the RESTART_DURABLE
COPY_GCIREQ (X5.7) the master writes `durableGci = 0` if its config is 0,
else keeps g. Config 1 with sysfile 0: g = the restorable GCI + 1 in the
same copy (part 2 above), not through X7.2.

### X7.4 The R ≥ g − 1 rule (S, 1 pd)

X5.1 computes `durableTail`. Records with R < GCI < g have no
`CF_DURABLE` and are invalidated as today. Test: crash between GCP_COMMIT(g)
and the save of g − 1 (EI 7261).

### X7.5 ndbinfo (S, 3 pd)

Tables in §12.3, defined in `src/common/debugger/NdbinfoTables.cpp` [V
file], served by `Dbdih::execDBINFO_SCANREQ` (`7843`) [V] and DBLQH; views
in the ndbinfo SQL generator.

### X7.6 Version gating (S, 1 pd)

`ndbd_support_durable_commits(version)` in `include/ndb_version.h.in`
(pattern of `ndbd_support_ttl_ring_buffer`, `1693`) [V]. All new signal
formats are sent only when durable is active, so a mixed-version cluster
never sees them; activation and node join check the version.

### X7.7 Tests (M, 5 pd)

Activation under load; activation with a file-mode node (REF); master
crash after GCP_PREPARE(activate) (7260); crash before arming (7261); NR
after activation; deactivation through SR; ndbinfo values.

**Order inside X7:** X7.6 → X7.1 → X7.2 (can start after X4.1) → X7.4 →
X7.3 (after X5.7) → X7.5 → X7.7.

---

## 8. X8 — Performance and documentation

**Goal.** Make the fence cost acceptable at high write rates, publish
numbers, extend the tools, document the feature.

**Exit criteria.** The adaptive scheme passes the full durable suite with
the E7 debug check; benchmark report; `redoLogReader` shows the durable
records; rondb-docs chapters merged.

**State (2026-11-28): X8.1, X8.2 and X8.4 committed; X8.2 and X8.4 tested
on Linux x86_64 (the suite alias `rondb_pmem_durable_adaptive`, 1645
tests, all passed; `rondb_pmem_durable` also passes all its tests);
X8.3 and X8.5 to do.**
Re-scoped against the code: a durable COMMIT has its barrier at three C
places, `commitReqLab()` after TUP's loop wrote the COMMITs (the hot
path, a COMMIT or durable COMMIT from TC, packed or not), the log queue
(`LOG_COMMIT_QUEUED`, when the log buffer was full) and the COMMIT of a
dirty write; every signal that depends on the COMMIT checks
`redoCheckPersisted()` first in debug builds (E7). X8.1 and X8.2 differ
in more than the batch: within one PACKED_SIGNAL no other signal can
reach an operation that waits, across a scheduler round one can (a
COMMIT sent again by TC, LQH_TRANSREQ of a takeover), so X8.2 needs
each such signal to resume the operation first. X8.1 is safe alone and
comes first.

### X8.1 One barrier per `execPACKED_SIGNAL` (M, 4 pd)

`Dblqh::execPACKED_SIGNAL` (`DblqhMain.cpp:6329`) [V] handles up to about
8 COMPLETEs or 5 COMMITs per signal (25 words). Park each durable op after
its record is appended, run one `redoPersist` per dirty part at the end,
then resume the parked ops (their sends and local commits). The Q1 rule
holds: the dependent signals wait for the fence.

**Written (2026-11-27), to be built and tested.**
- Only the hot C place parks: `commitReqLab()` keeps the operation in
  `c_redo_parked` (8 entries; a packed signal has at most 5 COMMITs, 4
  durable ones) while `c_redo_park_active`, and returns; the rest of it
  is `commitReqAfterPersist()`, with error insert 5180. When the array is
  full the operation has its barrier at once. The log queue and the dirty
  write keep theirs.
- `redoResumeParked()` at the end of the PACKED_SIGNAL: the barriers
  first, the first operation of a log part persisting all of it, then
  each operation in order. COMMITREQ of a takeover never comes packed.
- DUMP 2372 4 (skip a barrier) makes it go one operation at a time, so
  that the next barrier of the part does not make good the skipped one
  and the check still stops the node (`ndb_redo_pmem_persist_check`).
- On by default; DUMP 2372 5 gives every COMMIT its own barrier, 6 turns
  batching on again (for X8.3). DUMP 2372 2 prints the COMMITs that
  waited and the barriers they waited for, per LDM; ndbinfo
  `redo_log_pmem.barriers` counts every barrier.
- Parks only operations with a barrier at commit: durable ones, or all
  with the benchmark switch (DUMP 2372 1).

### X8.2 One fence per log part per scheduler round (L, 8 pd)

- The scheduler calls every registered block's SEND_PACKED after the job
  buffers each loop (`sendpacked`, `vm/mt.cpp:6677`; calls at `7888-7892`,
  `8266-8269`, `6703-6719`; registration `1745-1770`) [V].
- At the start of `Dblqh::execSEND_PACKED` (`DblqhMain.cpp:6511`) [V]: for
  each part in a per-LDM `m_redo_dirty_parts` mask, lock, `redoPersist`,
  unlock; resume parked ops (bounded, rest by CONTINUEB). Their COMMIT,
  COMMITTED, COMPLETE and COMPLETED go into DBLQH's own `lqh_pack` and
  `tc_pack` containers, flushed in the same call [V]. Non-temporal copies
  are issued at append time ("flush early, fence late").
- New state `WAIT_REDO_PERSIST`: `abortStateHandlerLab` reports it as
  Committed only after the fence (research §6.2);
  `DblqhState.hpp` and `DblqhStateDesc.cpp` for ndbinfo.
- Unpacked sends (COMMITCONF, COMPLETECONF, takeover answers) check
  `m_redo_end_lsn` and persist synchronously.
- Adaptive rule: persist at once when the round has one parked op.
- Config `RedoPersistScheme = immediate | adaptive`, default immediate
  until X8.3 shows the gain.

**Committed (2026-11-28), tested on Linux x86_64:** `./mtr
--suite=rondb_pmem_durable_adaptive`, 1645 tests, all passed (with
`ndb_redo_pmem_durable_adaptive`, `ndb_redo_pmem_config`,
`ndb_redo_pmem_reader` and `ndbinfo_plans`). The first start on macOS
found that ndbmtd runs `execSEND_PACKED` from the start of the LDM
thread, before READ_CONFIG, so the park members are set in the `Dblqh`
constructor (commit "RONDB-1150: X8.2, the park members set in the Dblqh
constructor"). Changes to the plan:
- The setting is the hidden test setting `__RedoLogPmemPersistScheme`
  (CFG 720, `immediate` default, `adaptive`), warned about by the
  management server, until X8.3 chooses a default; a visible
  `RedoPersistScheme` then. `immediate` is X8.1.
- No dirty-parts mask and no CONTINUEB: `c_redo_parked` (512 entries,
  each the operation and its state before the wait) as in X8.1; at the
  start of `execSEND_PACKED()` `redoResumeParked()` does the barriers,
  one per log part, then lets every operation go on, its signals going
  into the containers sent in the same call. When the array is full a
  COMMIT has its barrier at once. No COMMIT waits while they go on
  (`c_redo_park_resuming`).
- `WAIT_REDO_PERSIST` (36, "Committing" in ndbinfo) is the state while
  it waits; it replaces `LOG_COMMIT_WRITTEN(_WAIT_SIGNAL)`, so that a
  COMMIT sent again finds no operation to commit (it is ignored, as for
  one that went on) and none waits twice.
- A signal that finds an operation waiting lets it go on first
  (`redoResumeNow()`: its barrier, its state back, the rest of
  `commitReqLab()`), as it would have without the wait, and only then
  acts on it: COMMITREQ, COMPLETEREQ, ABORT, ABORTREQ, and the takeover
  scan of LQH_TRANSREQ before it sets `abortState`, so that the new TC
  hears of a committed operation as committed. Its entry becomes RNIL. A
  COMPLETE cannot come, as TC waits for COMMITTED; NODE_FAILREP and the
  timers do not touch operations in commit.
- The scheduler of ndbmtd calls SEND_PACKED after every round; ndbd's
  only once start phase 3 of CMVMI has activated it, so the adaptive
  scheme waits only where it runs (`redoParkForRound()`), else as
  immediate.
- The adaptive rule (persist at once when one operation waits) is not
  done: with one operation the round ends soon, and X8.3 shows whether
  the latency matters.
- DUMP 2372 5 gives every COMMIT its own barrier in both schemes, 6
  batches again; DUMP 2372 2 prints the COMMITs that waited, the
  barriers, and those that went on early.
- Tests: `ndb_redo_pmem_durable_adaptive` (the ledger with node restarts
  with abort, whose takeovers can find a COMMIT waiting, and system
  restarts with abort); the suite alias `rondb_pmem_durable_adaptive`
  (`pmem_redo_durable_adaptive.cnf`) runs every rondb suite so;
  `ndb_redo_pmem_config` and MgmConfig-t cover the setting.

### X8.3 Benchmarks (M, 8 pd)

| Benchmark | Measures |
|---|---|
| flexAsynch / ndb_bench key writes, 1–4 replicas | ops/s per LDM, fences per op (step-1 counters), LDM CPU in `sfence` |
| sysbench / DBT2 through mysqld | commit latency p50/p99; READ_BACKUP and not |
| W3 hot row (X3.1) | row throughput, lock hold, error 266 counts |
| SR with large tails | step A/B/C time vs in-doubt count; signal volume |
| Parallel vs linear commit for durable transactions | 2R vs 2 serial persists (Q12) |

Configurations: file REDO; PMEM without durable; durable immediate;
durable adaptive. Hardware: CXL 2.0 PMEM for numbers, QEMU CXL for the
path, `memmap=` for software cost only.

### X8.4 `redoLogReader` (S, 3 pd)

`src/kernel/blocks/dblqh/redoLogReader/{reader.cpp, records.cpp,
records.hpp}` [V]. Step 1 (S6) teaches it the format; X8 adds: COMPLETE
records, COMMIT `CF_DURABLE`/`RF_INVALIDATED`, transid,
gci_lo, opCount, SR_HEAD; `--transid` to follow
one transaction; `--simulate-sr R g` to list per part what step A would
execute and leave in doubt (support tool).

**Committed (2026-11-28), tested on Linux x86_64** (`ndb_redo_pmem_reader`
in the run of `rondb_pmem_durable_adaptive`). Step 1 (phase 10)
already prints COMPLETE, COMMIT with `durable`/`invalidated`, its transid,
gci_hi/gci_lo and opCount, and SR_HEAD, and has `--transid`. Added:
`--simulate-sr=R,g DIR` loads every file of the log part in DIR (the
loading of `--find-end`, now `loadPartFiles()`), reads the log in log
order (the files after the last file in the lap before, then file 0 to
the last file, each mbyte to its NEXT_MBYTE or the end of the valid
log) and runs step A with the restart's own table (`PmemRedo::TailTable`,
`PmemRedoTail.cpp` linked into the tool): a durable COMMIT that is not
invalidated and has a GCI after R waits for a COMPLETE of its
transaction, which executes the COMMITs queued until then. It prints the
COMMITs of the tail, the transactions and COMMITs that step A executes,
and those left in doubt, each with its GCI, opCount, COMMITs and the
place of the first; a durable COMMIT below g or two COMMITs of a
transaction that disagree are errors (exit 1). The restart starts its scan
later, where the REDO execution starts, which holds every record after R,
so the earlier records change nothing. `ndb_redo_pmem_reader` checks that
every durable COMMIT of the tail is executed or in doubt, and that a bad
argument is refused.

### X8.5 Documentation in rondb-docs (M, 6 pd)

Edit `latex/<slug>.tex`, regenerate with `./update-md <slug>`, commit both
(user rule). Chapters that need content:

| Chapter | Content |
|---|---|
| `rondb_checkpoints_global_redo` | REDO on PMEM, COMMIT/COMPLETE records, persist rule, SR phase 2 and 3 |
| `rondb_resiliency_model` | G1–G3, when they hold (armed, all or partial SR), stale nodes, D4 |
| `rondb_failure_protocols` | Node failures in the commit phase (commit on the replicas left), node-failure file, API node-id hold-back |
| `rondb_nonblocking_2pc`, `rondb_concurrency_control` | Local commit at COMPLETE, lock hold, ack timing |
| `rondb_advanced_fs_config`, `rondb_hardware_setup` | `FileSystemPathRedoLog`, CXL PMEM, `memmap=` for tests |
| `rondb_advanced_config`, `rondb_config` | `DurableCommits`, `RedoLogMode`, `RedoPersistScheme` |
| `rondb_online_config` | SET DurableCommits, arming, deactivation |
| `rondb_ndbinfo` | New tables (§12.3) |
| `rondb_startup_phases`, `rondb_monitoring_restarts` | SR log lines for phases 2 and 3, stale decisions |
| `rondb_upgrade` | Version gate |
| `rondb_tools` | `redoLogReader` options |
| Release notes of the shipping version | Feature summary |

A new chapter `durable_commits` may hold the overview the others link to.

**Order inside X8:** X8.1 → X8.2 → X8.3 (needs X8.2) ; X8.4 any time after
X5 ; X8.5 last.

---

## 9. Dependency graph and critical path

**Order after X5 (decided 2026-11-25).** The system restart is where the
risk is, so X5 ends at a gate before anything else builds on it:

1. **X5**, with phase 2 switched on in X5.7.
2. **Gate G-X5: a complete test run and a review.**
   - Tests, on Linux x86_64, Linux ARM64 and macOS ARM64: the ledger with
     kill -9 and with power loss, 100+ iterations, all nodes starting;
     the crash points of the restart (5186-5189, 7262), each followed by
     another restart that must reach the same verdicts; the forced
     fallback (5185); the next restart at R = G' with and without
     traffic; schema changes in the tail (X5.9); the regression suites
     in file and PMEM mode, as `execSr()` changed for every restart.
   - Review: of the X5 code, by someone not anchored on its reasoning,
     and of the code against plan §5.2 and §6 and against phase 2 of the
     TLA+ model (which also checks a rerun after a crash in step C). To
     examine: the state machine at E and the queue of step A; no logging
     in round 0; the order of hits before DONE through the proxies; the
     same G' in every worker; the choices made while coding (phase 2
     only when every replica is restored from its own REDO, hits applied
     at the final DONE, the record's gci_lo in tail replays).
   - `redoLogReader --simulate-sr` (X8.4) is pulled forward to here, to
     show per part what step A executes and leaves in doubt when a run
     fails.
3. **X6.1-X6.4** next: they are correctness, not flexibility. Without the
   node-failure file, a node that failed after the last GCP save joins
   the restart as a normal node, and phase 2 replays on its peer what it
   never saw (D3): the replicas differ. Until then durable commits are
   safe only without a node failure since the last GCP save.
4. **X6.5-X6.8** (partial restart, rejoin, unsafe shutdown, tests), then
   **X7** (online activation; `__DurableCommits` gives g = 1 until then)
   and **X8** (performance and documentation).

```
X1 ─────────────────────────────────────────────── (independent)

X2 ──► X3.1-3.3 ──► X4 ──────────► X5 ──────────► X6.2-6.8 ──► X7.3,7.7 ──► X8.3, X8.5
 │                   │  └► X3.4 (TLA+, before X5.4)   ▲
 │                   ├──► X7.1, X7.2 (DIH activation) ─┘ (joins at X7.3)
 │                   └──► X8.1, X8.2 (adaptive) ──────────────────► X8.3
 └──► X6.1 (node-failure file, needs S3 mapping)
```

- **Critical path:** X2 → X3.1–3.3 → X4 (X4.1–4.10) → X5 (X5.2–5.7) →
  X6.2–6.5 → X7.3 → X8.3/X8.5. About 5 months for one person after step 1
  (X3 3 weeks, X4 10, X5 10, X6 2, X7.3 and tests 2); about 3 months with
  two people taking the parallel streams (X6.1, X7.1–7.2, X8.1–8.2, X3.4,
  X1).
- X5.4 should wait for the TLA+ check of DI-1 and DI-2 (X3.4).

## 10. Milestones

| # | After | Demonstrable |
|---|---|---|
| M1 | X1 | READ_BACKUP read-your-writes after TC takeover |
| M2 | X2 + X3 | REDO on PMEM; crash of all nodes and power loss lose nothing ≤ R_gcp; loss above R_gcp measured |
| M3 | X4 | Durable protocol on: rows visible only after COMPLETE is persistent, ack after last COMPLETED, F aborts on node failure; commit latency measured |
| M4 | X5 + gate G-X5 | **Zero ledger losses after a full crash or power loss with all nodes starting**; repeatable SR; the X5 code reviewed |
| M5 | X6 | Zero losses with node failures in the tail GCI and partial SR; clear refusal for D4 |
| M6 | X7 | `SET DurableCommits=1` on a running cluster, armed state in ndbinfo |
| M7 | X8 | Adaptive fencing, benchmark report, docs |

---

## 11. New signals

### 11.1 New GSNs

GSN numbers from 988 (987 is `CTE_LOOKUP_BATCH_REQ` of 26.10-main);
coordinate with step 1. Each needs `SignalNames.cpp`, a printer, an
`X(GSN_..., Remote)` entry in `SignalScopes.hpp`, and handlers in the
proxy and worker.

| GSN | Sender → receiver | Content | Scope | Receiver checks |
|---|---|---|---|---|
| `SR_TAIL_INDOUBT_REP` (988) | DBLQH worker → DBLQH proxy (local); proxy → proxies of SR nodes; proxy → workers | node, flags (`F_LAST`), count, total; section `(transid1, transid2, count, gci_hi, opCount)`×n, n ≤ 1000 | Remote | sender block DBLQH; a worker of the own node, or the proxy of a node ∈ the SR nodes; state = phase-2 exchange; section length = 5n; total at `F_LAST` |
| `SR_TAIL_HIT_REP` (989) | same route | node, count; section `(transid1, transid2)`×n, each T complete | Remote | as above |
| `SR_TAIL_DONE_REP` (990) | same route | node (0 from the proxy to its workers), maxGciExecuted, hits sent, entries sent | Remote | as above; the hits that arrived match the totals |
| `DURABLE_ACTIVATE_REQ` (991) | CMVMI → DIH (local); DIH → master DIH | node, senderRef, redoMode, version, request (activate) | Remote | sender block CMVMI (local) or DBDIH; master only; sender an alive data node |
| `DURABLE_ACTIVATE_CONF` (992) | master DIH → DIH → CMVMI | g, state | Remote | sender is the master DIH |
| `DURABLE_ACTIVATE_REF` (993) | same | error (not all PMEM, version, restart running, already active) | Remote | same |

- **Scope:** all are sent only by data nodes. Remote scope makes the
  receiving node disconnect an API or MGM sender (`VT_SIGNAL_SCOPE_REMOTE`,
  Tier A, `tiered_response_policy.md` §7) [V]. The local hops pass, since
  `checkSignalSender` returns early for the own node (`vm/SimulatedBlock.hpp:2556-2568`) [V].
- **Content checks:** a malformed signal from a data node is a software
  bug; handle it with `ndbrequire`, like EXEC_SRREQ (`DblqhProxy.cpp:2042-2078`)
  [V]. No new ViolationType: Tier B from a data node is escalated to Tier A
  anyway, and during an SR a disconnect fails the SR, which is repeatable.
- DUMP_STATE_ORD is External; it must never trigger activation (X7.1).

### 11.2 Changed signals

| Signal | Change | Package |
|---|---|---|
| PACKED_SIGNAL | code `ZCOMMIT_DURABLE = 8`, 6 words | X4.3 |
| COMMIT (unpacked) | length 6 | X4.3 |
| COMMITREQ | length 10 (opCount, flags) | X4.3 |
| LQH_TRANSCONF | length 19 (opCount, durable) | X4.3 |
| DIVERIFYCONF (direct and queued) | `theData[4]` durable, length 5 | X4.1 |
| GCP_PREPARE, GCP_COMMIT | flags word (activate g) | X7.2 |
| MASTER_GCPCONF | pending/active g | X7.2 |
| GCP_SAVEREQ | flag "durable active" | X7.2 |
| COPY_GCIREQ | reason `RESTART_DURABLE`; sysfile v3 | X5.7 |
| START_RECREQ | g, durableTail, node-group section | X5.1 |
| START_RECCONF | G' | X5.7 |
| CNTR_START_REQ | node-failure section, flags (unsafe shutdown) | X6.2 |
| TCKEY_FAILCONF | unchanged (Q1) | X1 |

Existing scopes: GCP_PREPARE is Remote already (`SignalScopes.hpp`) [V];
the others keep their current entry or stay Unclassified.

---

## 12. Config, error inserts, ndbinfo

### 12.1 Config parameters

| Name | Type | Default | Restart | Phase |
|---|---|---|---|---|
| `DurableCommits` | bool | false | online on (activation at g); off at the next cluster restart | X4.1 (start-time), X7.1 (online) |
| `RedoPersistScheme` | enum immediate, adaptive | immediate | node restart | X8.2 |
| (step 1) `RedoLogMode`, `FileSystemPathRedoLog` | | | | X2 |

### 12.2 Error inserts (proposed ranges)

Ranges checked unused in `src` and `test` [V]; `ERROR_codes.txt` "Next"
lines are stale (`DBLQH 5155` but 5160 is used) [V]. Step 1 should take
LQH codes below 5180.

| Block | Range | Codes |
|---|---|---|
| DBLQH | 5180–5199 | 5180 crash after COMMIT persisted, before COMMITTED/forward; 5181 after COMPLETE written (not fenced, revision 15), before local commit; 5182 after local commit, before COMPLETE/COMPLETED; 5183 delay COMPLETE at primary 3 s; 5184 unused (was the crash after a rule-F ABORT); 5185 skip COMPLETE records (debug, forces fallback); 5186 SR crash after step A; 5187 during the step-B rescan; 5188 mid-invalidation in step C; 5189 after SR_HEAD, before START_RECCONF; 5190 step-B batch size 1 |
| DBTC | 8340–8359 | 8340 takeover delays COMPLETEREQ 2 s (X1); 8341 crash after the COMMIT of the first operation; 8342 after its COMPLETE; 8343 treat the next node failure as a participant failure; 8344 crash takeover TC during the F abort |
| DBDIH | 7260–7279 | 7260 crash master after GCP_PREPARE(activate); 7261 crash after GCP_COMMIT(g), before save of g − 1; 7262 crash during COPY_GCIREQ(RESTART_DURABLE); 7263 delay activation |
| QMGR | 990–998 | 990 crash after the node-failure record, before PREP_FAILCONF; 991 skip the record (negative test) |
| NDBCNTR | 1040–1049 | 1040 report unsafe shutdown; 1041 ignore received node-failure records (negative test) |

**Renumbered at the rebase onto 26.10-main (44022e34fc8, 2026-11-30).**
26.10-main had taken numbers of this branch, so the branch's moved:
DBLQH error inserts 5155-5159 and 5161-5173 by 45 (5200-5204 and
5206-5218, 5205 unused; 5180-5199 unchanged); DBTC 8320-8339 to
8340-8359; DUMP 2368-2371 (`LqhRedoPmem`, `LqhPmemRedoInfo`,
`LqhPmemPowerLoss`, `QmgrStopOnNodeFailure`) to 2372-2375; the CFG ids
711-718 by 2, to 713-720 (`CFG_DB_DURABLE_COMMITS` 718,
`CFG_DB_REDO_PMEM_PERSIST_SCHEME` 720). The commits from step 1 phase
11b on were renumbered as they were rebased; the commit "RONDB-1150:
the branch's numbers after the rebase onto 26.10-main" renumbers the
DUMP codes of the earlier ones in tests and messages, and the docs. The
plans keep what they verified at the time ("free", "Next DBLQH 5155"),
with the old numbers.

**Renumbered at the rebase onto 26.10-main (4cffdb21b99, 2026-12-30).**
26.10-main had taken these, in released versions, so the branch's moved,
each in the commit that introduced it: the signals 987-992 by 1, to
988-993 (`MAX_GSN` 993); CONTINUEB 63-65 of DBLQH (`ZPMEM_SR_ZERO`,
`ZSR_TAIL_SEND`, `ZSR_TAIL_RESCAN`) to 65-67; the operation flags
`OP_DURABLE` 0x400 to 0x800 and `OP_LOCAL_COMMIT_AT_COMPLETE` 0x800 to
0x1000, as 0x400 is `OP_TTL_INSERT_AS_INSERT`; the version gate 26.10.1
to 26.10.4. The error inserts, DUMP codes and CFG ids of the branch did
not move. 26.10-main is at DBLQH 5175, DBTC 8325, DUMP 2370 and CFG 712.

### 12.3 ndbinfo additions

| Table | Rows | Columns |
|---|---|---|
| `durable_commits` | one per data node (DIH) | config value, state (off, activating, on, armed, ending), g, restorable GCI (X7 part 4: armed at GCI dropped, the last SR moved to `durable_restart`) |
| `durable_restart` | one per LDM (DBLQH), after a system restart with g | g, R, phase 2 ran, G', in doubt, with a COMPLETE, committed by COMPLETE, by fallback, aborted, phase-2 ms |
| `durable_commit_stats` | one per LDM (DBLQH) | durable ops, COMPLETE records, aborts after commit, persist waits (X8.2), parked ops |
| `node_failure_records` | one per record (QMGR) | failed node, gci_hi, failure no, seq, pending |

Step 1 adds the persist counters per part (E19).

---

## 13. Design issues found

| # | Issue | Evidence | Proposal |
|---|---|---|---|
| DI-1 | **Dirty writes.** (a) A dirty write of T writes PREPARE + COMMIT + COMPLETE at prepare time. In step B its COMPLETE makes another part report "T complete", which commits T's in-doubt normal operations even when some replica lacks their COMMIT: T half applied. (b) Dirty writes are driven by LQH, not by TC's COMMIT flag, and take their GCI from LQH (`DblqhMain.cpp:10314`) [V], so "GCI ≥ g" and "durable" can disagree around activation | `doWritePrepareLog` `13566-13584` [V]; TC drops dirty writes at LQHKEYCONF (`9546`) [V] | Either TC turns dirty writes into normal writes when durable is active, or the COMPLETE of a dirty write gets flag `CPF_SELF`: step A executes only its own COMMIT, step B ignores it, opCount excludes it. Select phase-2 records by `CF_DURABLE`, with GCI ≥ g as a cross-check. LQH learns "durable active" from GCP_SAVEREQ (X7.2). Decided (2026-11-24): best effort; phase 2 skips a dirty write in the tail and step C invalidates its COMMIT, as applying it can leave a row's replicas different (TLA+ model, finding 3). X4.13's durable path for dirty writes is undone (revision 15) |
| DI-2 | **Step B can see COMPLETE and ABORT records from before the tail.** The rescan starts at the start mbyte, which reaches back into GCIs ≤ R through `logLastPrepRef`. A restarted API that reuses a transid after the hold-back can put an old COMPLETE in range: false "T complete" (half-applied T), or a false "corrupt log" crash when T is in the part's own in-doubt set. Step A's "COMMIT after COMPLETE ⇒ crash" cannot be checked in the preferred variant (no memory of executed transids) and would also fire falsely | `srLogLimits` `38671` [V]; transid = prefix + per-process counter (`Ndbif.cpp:262-284`, `ndb_cluster_connection.cpp:815`) [V] | In the rescan, count a COMPLETE or flagged ABORT of T only if a durable tail COMMIT of T came before it in the same part (a COMPLETE always follows that op's COMMIT in its part). Drop the step-A crash check |
| DI-3 | **Exchange volume.** Part-to-part messages are O(L²) for L parts cluster-wide (48 nodes × 32 parts: 2.4 M messages) | plan §5.2 step B | Aggregate per node in DblqhProxy (X5.4); counts are per node in the fallback anyway, so the verdicts do not change |
| DI-4 | **G' needs global data before phase 4.** Each part writes G' into SR_HEAD, but G' is the max over all parts | plan §5.3 | DONE carries each worker's step-A max; in-doubt entries carry gci_hi; every worker computes the same G' (X5.5) |
| DI-5 | **API hold-back is per data node.** A transaction of the dead process committed through another node's TC can get a GCI one above the local hold-back GCI (failure detection skew, in-flight TCKEYREQ) [I] | `execAPI_FAILCONF` `5768` [V] | Hold back until the GCP save of f + 1 |
| DI-6 | **Abort after `commitGciHandling`.** No abort follows the commit point today, so the abort path never unlinks the ApiConnect from its GcpRecord; GCP_TCFINISHED would never come | `commitGciHandling` `7825`, `handleGcp` `9415` [V] | Moot: rule F dropped (2026-11-24); no abort follows the commit point |
| DI-7 | **Takeover: was a COMPLETE sent?** LQH frees the op at COMPLETE. Detection by missing ops (opCount) and missing live replicas works if no COMPLETE from the failed TC is executed after the LQH_TRANSREQ scan passed that op. `checkNodeFailSequence` orders LQH_TRANSREQ after NODE_FAILREP only | `SimulatedBlock.cpp:5313-5340` [V] | Moot: rule F dropped (2026-11-24), and with it the takeover's question and X4.9's drop of a late COMPLETE. The TLA+ model showed the drop needed only while the takeover could abort by rule F |
| DI-8 | **D4 with all nodes present** crashes the master on `ndbrequire(!allNodes)` | `NdbcntrMain.cpp:2780` [V] | `progError` with node group and stale nodes (X6.4) |
| DI-9 | **Reads under L.** L speaks of "an operation", but reads have no COMPLETE record | plan §3.1 | **Decided (Q-B2):** read locks are released at COMPLETE, like write locks (X4 part 6) |
| DI-10 | **`AC_NR_COPY`/`AC_IGNORED` at COMPLETE** (write path Q10). The starting node cannot be in an SR whose tail holds that GCI: it refuses GCP saves until its restart is done, so `lastCompletedGCI` stays below R [I] | `execGCP_SAVEREQ` refusal (research §2.9) | No COMPLETE record for them; `AC_NR_COPY` keeps local commit at COMMIT |
| DI-11 | `tupcommit_conf` has an unreachable `seqNoReplica == 0` branch | `DblqhMain.cpp:15578-15586` [V] | Use the new flag there (X4.6) |
| DI-12 | The node-failure "ring" can be one slot pair per node id: only the highest failure GCI per node matters | plan §5.4 | X6.1 |

---

## 14. Open questions

These went to the user as Q-B1-B13 (`implementation_plan.md` §5), where
the answers are kept; the last column follows them.

| # | Question | State |
|---|---|---|
| Q1 | Should TCKEY_FAILCONF carry the GCI (API change)? | Q-B4, taken: no change |
| Q2 | Error code for rule-F aborts: reuse 4010 / `ZNODEFAIL_BEFORE_COMMIT`, or a new temporary error "aborted after commit due to node failure"? | Moot: rule F dropped (2026-11-24), error 268 removed |
| Q3 | A forced start to R for a node group with only stale nodes (D4)? | Q-B5, decided 2026-12-22: yes, with an explicit start option (`review_2026-12-22/review.md` §8.3) |
| Q4 | Dirty writes: `CPF_SELF` COMPLETE, or convert them to normal writes (DI-1)? | Q-B1, answered: `CPF_SELF` (X4 part 5a). Then (2026-11-24): best effort, phase 2 skips them in the tail |
| Q5 | Read locks in durable transactions: release at COMMIT (proposed) or at COMPLETE (DI-9)? | Q-B2, answered: at COMPLETE (X4 part 6) |
| Q6 | `SET DurableCommits=0` online: accept as pending until the next cluster restart (proposed) or refuse? | Q-B6, proposed: accepted as pending |
| Q7 | Block activation while a node restart runs (proposed), or allow it? | Q-B7, proposed: yes |
| Q8 | Hold-back until the save of f or f + 1 (DI-5)? | Q-B8, answered: f + 1 (X4 part 5a) |
| Q9 | Takeover detection by opCount and missing replicas (proposed) or by a marker bit (DI-7)? | Moot: rule F dropped (2026-11-24) |
| Q10 | Where the node-failure file lives when `FileSystemPathRedoLog` has one path per NUMA node (proposed: the first path)? | Q-B10, proposed: under the REDO path of NUMA node 0 |
| Q11 | Memory for the step-A hash table at SR, its limit, and what to do when it is exhausted | Q-B11, proposed: sized from the transaction records; out of memory stops the SR |
| Q12 | Force the parallel COMMITREQ/COMPLETEREQ path for durable transactions (2 serial persists instead of 2R)? Decide from X8.3 | Q-B12, taken: no; measure first |
| Q13 | There is no CI: which developer machines get `memmap=` PMEM, so the durable test set can run before pushes? | Q-B13, proposed: Linux ARM64 by pull request 2, `memmap=` by pull request 5 |
