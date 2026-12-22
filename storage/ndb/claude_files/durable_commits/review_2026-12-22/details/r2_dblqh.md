# R2: the replica side of commit (DBLQH, with DBTUP and DBACC)

Scope: `storage/ndb/src/kernel/blocks/dblqh/{DblqhMain.cpp,DblqhPmemRedo.cpp,Dblqh.hpp}`,
`dbtup/DbtupCommit.cpp`, and the DBTC/API code that decides what reaches them.
Line numbers are of the current working tree. Paths are relative to
`storage/ndb/src/kernel/blocks/` unless they start with `storage/ndb` or `claude_files`
(= `storage/ndb/claude_files/durable_commits`).

Method: reading only. No build, no test and no TLC run. "CONFIRMED" means the whole
path was followed in the code and no guard was found; nothing was reproduced.

**Verdict.** For non-dirty writes on started nodes, C, K and L hold on every path
followed, and each logged operation leaves exactly one COMMIT record per replica.
The weakness is at the edge: a dirty write is excluded from durability, but
transactions that build on one are not, and they are acknowledged as durable (1.1, 1.2).

---

## 1. Findings

### 1.1 An acknowledged durable write on top of a dirty write is silently lost or half applied

- **CONFIRMED (by reading). Severity: data loss of an acknowledged commit, half-applied transaction.**
  Needs dirty writes in use. That is not the default: Rondis `DirtyINCRDECR=true`
  (`storage/ndb/rest-server2/server/src/config_structs_def.hpp:298`, default false), or an
  NDB API program using `dirtyWrite()`, `dirtyUpdate()` or `OO_DIRTY_FLAG`.
- **Location:** `dblqh/DblqhMain.cpp:41312-41352` (step A skips the dirty COMMIT) with
  `:42463-42475` (replay accepts the failure that follows).

**Scenario.** R = last restorable GCI.
1. GCI R+1: Rondis `INCR k` with `DirtyINCRDECR=true` creates row k. LQH writes PREPARE(INSERT)
   and a COMMIT without `CF_DURABLE` (`doWritePrepareLog`, `DblqhMain.cpp:14060-14210`) and
   commits locally at once.
2. GCI R+1: T = `SET k v` (a normal `writeTuple`), perhaps with another row s. Row k exists,
   so ZWRITE is resolved to ZUPDATE (`DblqhMain.cpp:13337-13341`), and that is what is logged.
   T commits durably and is acknowledged.
3. All data nodes crash before GCI R+1 is saved.
4. Phase 2, step A: the COMMIT of step 1 has `gci_hi > crestartNewestGci` and no `CF_DURABLE`:
   it is flagged `RF_INVALIDATED` and not executed. T's COMMITs are queued and executed at
   T's COMPLETE.
5. T's UPDATE of k gets 626, which `logLqhkeyrefLab` accepts:
   `case ZUPDATE: case ZDELETE: if (unlikely(errorCode != ZNO_TUPLE_FOUND)) goto error; break;`

**Outcome.** k does not exist, s has T's value, no error and no log line. G1 and G2 are broken
for T. A later restart gives the same result.

**Variants.**
- Dirty *update* of column a, then T updates column b: after the restart the row is
  {old a, new b}, a state that never existed. T's own columns are kept.
- A dirty write *inside* a normal transaction. Rondis INCR/HINCRBY puts the dirty counter write in
  one transaction with a normal lock/claim write on `hset_keys`
  (`storage/ndb/src/rondis/src/db_operations.cc:2558-2627`; for a new hash field it adds 1 to
  `field_count`). The normal part is durable, the counter row is not: the hash can come back with a
  `field_count` that counts a field that is gone.
- Dirty DELETE, then INSERT (630 or 899 accepted, `:42469`): **not reachable**. TC refuses a dirty
  operation that is neither a read nor a simple ZWRITE (`dbtc/DbtcMain.cpp:4772-4778`), and the
  API has no dirty delete.

**Why nothing stops it.** `DisallowDirtyWrites` (error 2208) exists but defaults to false
(`storage/ndb/src/common/mgmcommon/ConfigInfo.cpp:1354`), and nothing ties it to
`DurableCommits`. The 626/630/899 tolerance is needed for GCI <= R, where the replay overlaps the
LCP. In the tail it also hides this. Without durable commits the case cannot arise in this
form: T and the dirty write are both after R and are both lost.

The decision "dirty writes are best effort" covers the dirty write. No document says that a
*normal, acknowledged* transaction loses its guarantee too, so I report it as new.

**Proposed fix**, in order of preference:
1. Refuse dirty writes when the cluster is configured for durable commits, `DbtcMain.cpp:1572-1574`:
   ```c++
   val = 0;
   ndb_mgm_get_int_parameter(p, CFG_DB_DISALLOW_DIRTY_WRITES, &val);
   Uint32 durable = 0;
   ndb_mgm_get_int_parameter(p, CFG_DB_DURABLE_COMMITS, &durable);
   m_disallow_dirty_writes = (val != 0) || (durable != 0);
   ```
   This reads the configuration at node start. `ALL SET DurableCommits 1` turns durable commits on
   online, so `m_disallow_dirty_writes` must also be set where they are activated. I did not work
   out that hook. RDRS should then ignore or refuse `DirtyINCRDECR`, else INCR fails with 2208.
   Turning a dirty write into a normal one inside TC is not a drop-in alternative: a transaction
   of dirty writes only may never send a commit.
2. If dirty writes must stay allowed: document it (section 3, D1), and count and log every
   626/630/899 accepted for a record with `redoTailGci(gci_hi)`, so the loss is at least visible.

**Test.** I found no existing test of a dirty write followed by a normal one across a cluster crash.
Add to the X5 ledger tests: dirty write inserts k; T updates k and s and is acknowledged; crash all
before the GCP save; system restart; expect k and s both present, or 2208 at the dirty write.

### 1.2 The replicas of a row can differ after a restart: each replica picks a dirty write's GCI itself

- **CONFIRMED (by reading). Severity: replicas differ (G3), dirty writes only. Old behaviour, but
  DI-1 and the plan state the opposite.**
- **Location:** `dblqh/DblqhMain.cpp:10731-10736`:
  `sig3 = cnewestGci; ... regTcPtr->gci_hi = gci_flag ? sig2 : sig3;`

A normal operation gets its GCI from TC's COMMIT (`:16056`, `:16202`). A dirty write never gets one,
so it is logged with the LQH instance's own `cnewestGci`. The GCI flag is set only by copy
fragment (`:33171`), REDO replay (`:44795`) and RESTORE; `packLqhkeyreqLab` only passes on a flag
that came in (`:14526`, mask at `:1975`). `cnewestGci` moves when that instance sees a COMMIT of a
newer GCI (`:16211`) or a GCP save (`:35480`), so two replicas can disagree just after a new GCI starts.

**Scenario.** The primary's instance has seen a COMMIT of R+1, the backup's has not. A dirty write is
logged with R+1 on the primary and R on the backup. R becomes restorable, then all nodes crash. The
backup executes the COMMIT (GCI <= R), the primary flags it invalid. The row differs between them.
If T of 1.1 then built on the row, its acknowledged UPDATE is applied on the backup and skipped
with 626 on the primary: an *acknowledged* row on one replica only.

**No guard:** step B/C work on durable COMMITs only, and nothing compares replicas after the restart.

**Fix:** fix 1 of 1.1 removes it when durable commits are on. Otherwise let the primary send its
GCI with a dirty write (set the GCI flag in `packLqhkeyreqLab` when `dirtyOp` is set). That changes
what is sent between nodes, so upgrade needs a check.
**Test:** hard to time; an error insert that holds `cnewestGci` back on one node would do it.

### 1.3 AC_NR_COPY commits at COMMIT; on a table without logging this can outlive the node restart

- **PLAUSIBLE. Severity: minor.**
- **Location:** `dblqh/Dblqh.hpp`, `redoLocalCommitAtComplete()` (AC_NORMAL only) and
  `dblqh/DblqhMain.cpp:32617-32625`, `activate_redo_log()`.

While a fragment is copied, operations on the starting node commit locally at COMMIT, before T's
commit point (DI-10). For logged tables the restart waits for operations without a REDO record
(`scanTcConnectLab`, `:33087-33150`), so none is left when the node counts as started. For a table
without logging, `activate_redo_log()` answers `COPY_ACTIVECONF` at once and does not wait. A
transaction prepared during the copy and committed after the node has started makes its row visible
there at COMMIT, not at COMPLETE: L is broken for a read on that replica.

The data is not durable anyway; what can be seen is a row of a transaction that a cluster crash could
still abort. A similar, narrower case for logged tables: an operation received during the copy that
waits (for example for a disk page) until logging is on is then logged as AC_NR_COPY, and the scan
does not wait for it. It would have to wait through the rest of the copy phase.

**To settle:** whether anything later in the restart waits for all transactions that were open during
the copy. I did not find such a wait and did not search NDBCNTR or DBDIH for one.
**Fix:** one sentence in DI-10, or let `scanTcConnectLab` run for these fragments and also wait for
`activeCreat != AC_NORMAL`.

### 1.4 The takeover would report "Committed" for a COMMIT that is not written, if a commit ever queued

- **Not reachable today. Severity: missing guard.**
- **Location:** `dblqh/DblqhMain.cpp:17830-17878`: `case WAIT_TUP_COMMIT: case LOG_COMMIT_QUEUED:`
  ends in `sendLqhTransconf(signal, LqhTransConf::Committed, tcConnectptr)`.

In `LOG_COMMIT_QUEUED` the COMMIT record is not written yet, so this answer breaks C. The state is
entered only at `:16224-16253`, when the complete queue is not empty, no log page is free, or the head
must wait for a file change. In the PMEM format none of these happens:
- `redoHeadMayNotLeaveFile` returns false (`:14336-14352`);
- at most 6 log pages of a part are in use (comment and assert at `:13986-13991`);
- bookings by other LDMs (`:851`) come only from the queue, which stops when fewer than
  `ZMIN_LOG_PAGES_OPERATION` = 10 pages are free after bookings (`:1117`), and one record takes a page or two.

**Fix:** state it in code, where the operation is queued (`:16244`):
```c++
/* RONDB-1150: a queued COMMIT is reported Committed to a takeover TC
   before it is written (abortStateHandlerLab): breaks C if durable */
ndbrequire(!c_redo_pmem_format);
```

---

## 2. Hypotheses checked and refuted

**C: the fence comes first**

| Hypothesis | Guard |
|---|---|
| A signal that reveals the COMMIT leaves while it is parked | COMMITTED, COMMIT to the next replica and COMMITCONF leave only through `commitReqAfterPersist` (`DblqhMain.cpp:16157`), after `redoPersistOp` or the resume. `redoCheckPersisted` checks it in debug builds |
| LQH_TRANSCONF reports a parked operation | `lqhTransNextLab` calls `redoResumeNow` first (`:18915-18922`) |
| A parked operation is lost, run twice, or run after its record is released | COMMITREQ (`:15645`), COMPLETEREQ (`:15921`), ABORT and ABORTREQ (`:17187`, `:17312`) resume it first and set its entry to RNIL. `redoResumeParked` requires a valid record in `WAIT_REDO_PERSIST` (`DblqhPmemRedo.cpp:880-917`). A COMPLETE cannot arrive: TC has no COMMITTED yet |
| More than 512 parked operations | The next one has its own barrier (`:16139-16148`) |
| Unbounded wait, busy or idle | Immediate: the end of the PACKED_SIGNAL (`:6706-6710`). Adaptive: `mt_job_thread_main` calls `sendpacked()` after every `run_job_buffers()`, also when no signal ran, and before any sleep (`vm/mt.cpp:8275-8281`). ndbd: only when `sendPackedActivated == 1` (`Dblqh.hpp:6045-6047`) |
| A GCP save completes with a parked COMMIT of that GCI | TC has not had COMMITTED, so T is still in TC's list for the GCI |
| Node failure or shutdown while parked | A takeover reaches the operation by LQH_TRANSREQ (above). At shutdown nobody was told of the COMMIT |
| Barrier taken by another thread than the copy | `redoCopyOut` copies and fences in one thread under the log-part lock; the unlock asserts `m_pmem_unfenced == 0` |
| A sibling operation whose COMMIT is written in op 1's TUP loop is not covered by op 1's barrier | It keeps its own `m_redo_end_lsn` and persists or parks at its own COMMIT. A takeover hears Prepared (`LOG_COMMIT_WRITTEN_WAIT_SIGNAL`, `:17751`) |

**K and L: COMPLETE record before visibility and lock release**

| Hypothesis | Guard |
|---|---|
| Primary or backup commits locally before its COMPLETE record | Record at `:15813-15817` (COMPLETE) and `:15955-15962` (COMPLETEREQ), both before `localCommitLab` |
| COMMIT released from a full-log queue commits locally at once | `handle_queued_log_write` persists before the unlock, then uses `redoLocalCommitAtComplete` (`:933-950`) |
| Op 1's COMPLETE shows the whole row before op 2's COMPLETE record | True but harmless. Op 1's COMPLETE has the same transid in the same log part, and step A executes all of T at the first COMPLETE. The ACC lock stays until op 2's own COMPLETE |
| Disk-page wait at COMPLETE sends the wrong answer | `tupcommit_conf` tests the late-commit flag first (`:16467-16550`), so COMPLETED/COMPLETECONF is sent; a takeover hears Committed, which is true |
| LCP or ACC scans, or query threads, see the row early | They read what `execute_real_commit` made visible, which now runs at COMPLETE |

**Duplicates**

| Hypothesis | Guard |
|---|---|
| COMMIT then COMMITREQ, COMMITREQ twice, or a resent COMMIT writes a second record | Written only from PREPARED (`commitReqLab`, `:16065`, else `warningReport`). COMMITREQ in COMMITTED only answers (`:15665-15690`) |
| COMPLETE then COMPLETEREQ writes a second COMPLETE | Written only in RESERVED_TAIL, which the record changes to RESERVED_NONE. After release: COMPLETECONF without a record |
| ABORT after COMMIT | Rule F is gone, no record is written |

**Order and count**

| Hypothesis | Guard |
|---|---|
| COMMIT order differs from apply order for several operations on one row | `execTUP_WRITELOG_REQ` walks from the first operation (`DbtupCommit.cpp:247-280`), in one signal. Step A replays FIFO |
| opCount and COMMIT records disagree | TC counts INSERT, UPDATE, DELETE, WRITE and REFRESH on stored tables, at LQHKEYCONF (`DbtcMain.cpp:5090-5102`, `:7868`). LQH logs every operation that is not ZREAD on a fragment with `logFlag` TRUE (`:13829-13895`), no-change updates included. Both flags come from the table's logged bit. On a started node only tables without logging have `logFlag` FALSE (`:3960`); `:30959` and `:38659` are restarts. A delete of a missing row gets LQHKEYREF and is not counted |

**Item 7: what the later local commit of the primary changes**

| Hypothesis | Result |
|---|---|
| Row ids are reused too early on the backup | No change. Row ids must be freed on backups before the primary (comment at `DblqhMain.cpp:12770`). They are freed when the operation record is released, at COMPLETE, in both modes, and COMPLETE runs from the last backup to the primary (`DbtcMain.cpp:9483`) |
| T2's INSERT with a reused row id is logged before T1's DELETE | The id is freed after T1's COMPLETE record, in the same log part |
| Reads go back in time | Order changes, guarantee does not. Stock: the primary shows T first. Durable: the backups do. A reader that is not T's client can see new, then old, on two replicas in either mode. T's client is acknowledged after the last COMPLETED |

---

## 3. Documents and comments to change

**D1. Dirty writes: say who else is affected.** `claude_files/durable_commits_plan.md:753`,
`claude_files/impl_next_steps.md:2391` (DI-1), `claude_files/tla/README.md:92`. Replace "so the replicas of its row
never differ" (wrong, 1.2) with:
> Phase 2 skips a dirty write in the tail. A normal transaction that wrote a row created or changed
> by such a dirty write is not covered by G1 and G2 either, although it was acknowledged: its
> UPDATE finds no row, or the old one. Each replica picks a dirty write's GCI itself, so around the
> restorable GCI one replica can keep it and another not. Do not use dirty writes with durable
> commits (`DisallowDirtyWrites=1`).

**D2. When dirty COMMITs are invalidated.** `durable_commits_plan.md:112`, `:490` ("Nothing in the REDO
changes before every part is done"), `:740` ("What it held before"), `:753`, and
`impl_next_steps.md:1161` say step C. The code does it during step A's scan
(`DblqhMain.cpp:41327-41352`). This is harmless, as such a COMMIT is never executed. Text for `:740`:
> What it held before, plus invalidation flags on some dirty writes' COMMITs, which no run executes.

The step A table in plan §5.2 should also get a row "COMMIT without `CF_DURABLE`: flagged invalid, not queued".

**D3. Plan §3.2, `durable_commits_plan.md:317`:** "after that replica's COMPLETE record is persistent".
Since revision 15 the record is written, not fenced:
> At COMPLETE, on every replica, after that replica's COMPLETE record is **written**. What makes this
> safe is earlier: TC sends COMPLETE only when every COMMIT of T is persistent.

**D4. Plan §3.4, `durable_commits_plan.md:371`:** dirty writes "need a COMPLETE record written along with
their COMMIT". They get none. Replace with "dirty writes, which commit at prepare time, are not durable
and write no COMPLETE (DI-1)".

**D5. `pmem_redo_design.md:198-204` (E8):** "the COMMIT or COMPLETE record is persisted ... before the next ...
signal" and "A local commit also comes after the barrier" contradict the table below it:
> The COMMIT record is persisted before the next COMMIT, COMMITTED or COMMITCONF. A COMPLETE record is
> only written before the local commit and the next COMPLETE or COMPLETED; the next barrier in its
> log part persists it.

**D6. `impl_next_steps.md:267`** lists invariant F, which was dropped. **`:274-275`** (exit criterion) says
"persistent" for the COMPLETE record; it should say "written". **`:392`** (`OP_COMPLETE_LOGGED`) is
superseded by the reservation state, as `:651` says; add a pointer there.

**D7. `ConfigInfo.cpp:1115-1119`,** the text users see: "its acknowledgement waits until its COMMIT and
COMPLETE records are persistent". Proposed:
> every write transaction, dirty writes excepted, commits durably: it is acknowledged only when its
> COMMIT records are persistent in the REDO log of every replica and all replicas have completed it

**D8. Invariant K, `durable_commits_plan.md:285`,** for several operations on one row. Add:
> With several operations on one row the first COMPLETE makes the whole row visible. That is enough:
> it names T in the log part that holds all of the row's COMMITs. Each operation's lock waits for
> its own COMPLETE record.

**D9. Terms worth defining once, at the top of the plan:**
- *written / persistent*: in the mapped log; behind a fence, so it survives a crash.
- *commit point*: the moment the last COMMIT record of T, on any replica, is persistent. After it T
  survives; before it nobody has seen T.
- *tail*: the REDO after the last restorable GCI R.
- *parked*: COMMIT record written, waiting for a shared fence, nobody told yet.
- *dirty write*: committed by each replica at prepare time, without TC. Not a dirty *read*.

---

## 4. Not covered

- Nothing was run. 1.1 and 1.2 should be reproduced before they are acted on.
- Steps B and C, G' and the count rule across nodes: only where needed for the points above.
- TC's side of commit, takeover and acknowledgement, except the signals LQH answers.
- Activation of durable commits (g), and what fix 1 of 1.1 needs when they are turned on online.
- Error insert 5160 (lock-free unique-index read), SUMA and backup triggers, deadlock timeouts and GCP
  commit time under the longer lock hold: only thought through, not followed in the code. I have no
  finding there, which is not a clean result.
- Whether NDBCNTR or DBDIH waits for open transactions late in a node restart (1.3).
