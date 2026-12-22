# R1: the transaction coordinator side (DBTC, its signals, the API hold-back in QMGR)

Working tree of `RONDB-1150-durable-commits-v2`, with its four uncommitted
edits. Everything below comes from reading; nothing was built or run.
Paths are relative to `storage/ndb/`; `dbtc`, `dblqh`, `dbdih`, `qmgr` mean
`src/kernel/blocks/<block>/`.

**Verdict.** No path was found where TC gives a wrong opCount, where a
replica gets two COMMIT records or none for a counted operation, where TC
acknowledges before the last COMPLETED, or where the durable flag disagrees
with g. The weak point is outside DBTC: the rule that keeps a transid unique
in the durable tail (API hold-back, X4.11/DI-5) has a gap (F1). The API can
also be told "aborted, temporary error" for a committed transaction (F3).

---

## 1. Findings

### F1. The API hold-back compares with the wrong node's failure GCI

- **CONFIRMED by reading, not reproduced. Severity: half-applied transaction or loss of
  an acknowledged one. Low probability (conditions below).**
- **Location:** `qmgr/QmgrMain.cpp:6085-6095` (f recorded),
  `6975-6998` (hold-back), `10889-10926` (`execALLOC_NODEID_REQ`,
  participant: no check of f); `dbtc/DbtcMain.cpp:2117-2130`.

Each data node records its own f = `currentGciHi()` when its own failure
handling of the API ends, and lets the node id in when its own f + 1 is
restorable. DI-5 assumes the f of two nodes differ by at most one GCI. They
do not: a node's failure handling waits for its TC's transactions, for as
long as those take.

`DbtcMain.cpp:2117`, at API failure:

    case CS_START_COMMITTING:
    case CS_PREPARE_TO_COMMIT:
    ...
      set_api_fail_state(TapiFailedNode, apiNodeFailed, apiConnectptr.p);

So a transaction whose commit was requested goes on. In CS_START_COMMITTING
it still waits for LQHKEYCONFs, for example for a row lock, and gets its GCI
only later, in `diverify010Lab`.

**Sequence.** Data nodes M and N, API process P1.
1. P1 sends execute(Commit) of T_old to TC on M. T_old waits for a row lock
   held by another API's transaction (CS_START_COMMITTING).
2. P1 dies. N has no transaction of P1, so N's failure handling ends at once:
   f_N = c. M's does not end while T_old waits.
3. GCI c + 1 becomes restorable. N would let the node id in.
4. The lock is released. T_old commits in GCI c + k, k ≥ 2. M ends its
   failure handling: f_M = c + k, failState NORMAL.
5. P2 asks for P1's node id. `execALLOC_NODEID_REQ` checks failState and
   phase, not f, so every node says yes. P2 connects. M ignores its
   API_REGREQ until c + k + 1 is restorable; N accepts it.
6. P2's transids start again at 0. With the same Ndb object index and serial,
   T_new on TC N gets T_old's transid and is acknowledged, in GCI ≥ c + k.
7. All data nodes crash before GCI c + k is restorable. T_old and T_new are
   both in the durable tail with one transid, thus one hash entry.

**Wrong outcome.** "T complete" from the finished one also commits the other
when that one has COMMITs on only some replicas (half applied). Or, with
COMPLETEs lost, the counts of the two add up to more than either opCount and
the acknowledged one is aborted.

**Conditions, so severity is not overstated.**
- An API may reconnect only 3 s or more after the disconnect
  (`checkStartInterface`, `QmgrMain.cpp:5760-5815`). With the default 2 s
  GCP interval the lock wait must last about 4 s or more. That needs
  `TransactionDeadlockDetectionTimeout` above its 1200 ms default, or several
  waits in a row (trigger operations).
- P1 must have used low serials (a short or crash-looping program).
- A total crash within about one GCP interval after step 6.

**Guards looked at.** failState != NORMAL holds the id only until M is done
(step 4). M's own hold-back works, but only for TC on M. No signal carries f
between nodes. Another free node id is harmless: the node id is in the
transid.

**Proposed fix.** Let the allocation of the node id wait for every node's own
f. All nodes of `c_clusterNodes` answer this request already, and the
management server already retries on this error (`mgmsrv/MgmtSrvr.cpp:4541-4617`):

    /* participant */, after the failState test in execALLOC_NODEID_REQ
    } else if (req.nodeType == NodeInfo::API &&
               apiHeldBack(nodePtr.p)) {
      /* RONDB-1150: this node's TC may have committed a transaction of
         the failed process in m_api_fail_gci. Every node checks its own */
      jam();
      error = AllocNodeIdRef::NodeFailureHandlingNotCompleted;

with `apiHeldBack()` = `m_api_fail_gci != 0 && durableCommitsOn() &&
newestRestorableGci() < m_api_fail_gci + 1`, shared with `execAPI_REGREQ`.
A process that only reconnects does not allocate again, but it keeps its
transid counters and so needs no check. Cost: a restarted API waits for the
slowest node's f, one more second at most per retry.
Remaining gap: a program that connects without asking a management server.
None is known in the tree; not searched for.

**Test.** None found that covers the hold-back at all (grep for its log line,
"X4.11" and "hold-back" in `mysql-test/suite/ndb` and `storage/ndb/test`). To add: long lock wait on node M with a raised deadlock timeout,
kill the API after execute(Commit), start it again with the same node id,
release the lock, and check that the allocation waits until f_M + 1 is
restorable.

### F2. The hold-back can start again for ever when a GCP save takes more than 60 s

- **PLAUSIBLE. Severity: availability (one API node cannot connect).**
- **Location:** `src/ndbapi/ClusterMgr.cpp:759-775`, `ClusterMgr.hpp:111-113`
  (60000 ms); `qmgr/QmgrMain.cpp:6093`.

A held-back API gets no API_REGCONF. After 60 s without the first one it
disconnects:

    (cm_node.hbMissed == maxIntervalsWithoutFirstApiRegConf &&
     cm_node.hbCheckInterval == 0)

The data node treats that as an API failure and sets
`m_api_fail_gci = currentGciHi()`, a newer f, so the wait starts from the
beginning. `api_failed()` also broadcasts API_FAILREQ (`6826-6832`), which
drops the API's working connections to the other nodes.

Needs f + 1 to take over 60 s: `TimeBetweenGlobalCheckpoints` near its
maximum of 32 s, or GCP saves that stall.

**Proposed fix.** Keep the old f when the API fails again while it was held
back and never registered: it cannot have started a transaction in this TC.

**To settle:** one run with `TimeBetweenGlobalCheckpoints=32000` and an API
restart, looking for repeated "API node %u failed in GCI" lines.

### F3. The API reports 4010, a temporary error, for a transaction that is committed

- **Severity: double execution by an application that retries. Not a loss.**
- **Location:** `src/ndbapi/Ndbif.cpp:320-365`,
  `src/ndbapi/NdbTransaction.cpp:1683, 1812`.

Three ways:

**(a) CONFIRMED; the case is known (API-1, `impl_next_steps.md:1111`), but its
proposed fix is too narrow.** It names only `sendTC_COMMIT`. That status is set
only when a commit is sent without operations (1812). The usual
execute(Commit) with operations sets `theSendStatus = sendTC_OP` (1683), and
`abortTransactionsAfterNodeFailure` treats both alike. The fix must also cover
`sendTC_OP` when the last operation carries the commit flag
(`theLastExecOpInList->theCommitIndicator == 1`, as `receiveTCKEYCONF` tests).

**(b) PLAUSIBLE, upstream behaviour.** After a takeover, TC on M sends
TCKEY_FAILCONF to the API, and then every node's QMGR sends TAKE_OVERTCCONF
(`QmgrMain.cpp:6234-6261`). The API aborts with 4010 on the first
TAKE_OVERTCCONF it gets. M → N → API and M → API are different connections,
so N's can arrive first. To settle: delay M's signals to the API in a
takeover and see which error the commit gets.

**(c) CONFIRMED by reading, upstream behaviour.** When M has no connection to
the API, `routeTCKEY_FAILREFCONF` (`DbtcMain.cpp:15749-15820`) sends through
a node of the failed node's node group. It does not check that this node is
connected to the API, and with no such node it drops the signal; the comment
there says "This code was 'unfinished' code for partially connected API's".

Durable commits make (b) and (c) more likely, not new: the acknowledgement
now comes after the complete phase (`TF_LATE_COMMIT`), so more committed
transactions are unacknowledged when a TC fails.

**Proposed fix for all three.** In `abortTransactionsAfterNodeFailure`, when
the commit had been sent, set an unknown-result error instead of 4010, at
least with durable commits. The comment there ("it cannot have been
committed") is then wrong and must change as well.

### F4. f is not recorded when the failure is handled just before g

- **CONFIRMED by reading. Severity: minor, one activation instant.**
- **Location:** `qmgr/QmgrMain.cpp:6085-6086`.

f is stored only `if (dih->durableCommitsOn())` on this node. A node that ends
the API's failure handling just before it sees the GCI switch to g stores
nothing, while another node's TC may already commit the old process's
transaction in g. **Fix:** record f always. `execAPI_REGREQ` tests
`durableCommitsOn()` itself.

### F5. The hold-back ends before the restorable GCI is on disk

- **PLAUSIBLE. Severity: minor, very narrow.**
- **Location:** `dbdih/DbdihMain.cpp:1314`.

`c_newest_restorable_gci` is set when COPY_GCIREQ arrives, before this node
has written its sysfile. If every node crashes before any sysfile write
finishes, the restart still uses R = f, and GCI f + 1 is in the tail. This
matters only when T_old committed in f + 1 through another node. F1's fix
removes that case, since each node then guards its own f.

### F6. `Ndb::hupp()` gives two transactions one transid

- **CONFIRMED as API behaviour; no in-tree writer found. Severity: latent.**
- **Location:** `include/ndbapi/Ndb.hpp:2003-2006`, `src/ndbapi/Ndb.cpp:1037-1072`
  (`pCon->setTransactionId(pBuddyTrans->getTransactionId())`).

`hupp()` is public. A program that writes in both the buddy and the hupp'ed
transaction and commits both has two durable transactions with one transid,
which the hold-back cannot prevent. The in-tree users found only read or scan
(`NdbScanOperation.cpp:167`, `NdbQueryOperation.cpp:4040`,
`test/src/UtilTransactions.cpp:767`). **Fix:** say in `Ndb.hpp` that only one
of the two may write with durable commits, and name it in plan §5.6.

### Upstream, not this branch: wrong operator for the replica applier flag

`dbtc/DbtcMain.cpp:6654-6657`, the same in the base (6648-6651):

    Uint32 replica_applier = regApiPtr->m_flags |
                             ApiConnectRecord::TF_REPLICA_APPLIER;
    LqhKeyReq::setReplicaApplierFlag(Tdata10,
      (replica_applier == ApiConnectRecord::TF_REPLICA_APPLIER));

`|` should be `&`, as at line 5029. Now the flag is set for a transaction with
no flags at all, and not set for a replica applier that has any other flag.
What `OP_REPLICA_APPLIER` then changes in LQH was not followed.

---

## 2. Hypotheses checked and refuted

### opCount against COMMIT records
- **Counted twice with triggers.** Counted once, on the step from
  OS_OPERATING to OS_PREPARED with no trigger fired (`DbtcMain.cpp:7601,
  7857-7869`); FIRE_TRIG_CONF does not count.
- **IgnoreError, ignored trigger failures.** They give LQHKEYREF, never
  LQHKEYCONF. An error on a backup aborts the whole transaction
  (`10540-10745`).
- **Dirty writes, unlocks, reads.** Not counted (`7815-7822`).
- **ZREFRESH, updates that change nothing.** They write PREPARE and COMMIT
  and are counted once.
- **Several operations on one row.** One count per LQHKEYCONF, one COMMIT per
  operation; TUP's loop passes the durable word to each
  (`dbtup/DbtupCommit.cpp:247-279`).
- **A count left from an earlier transaction.** Reset in
  `initApiConnectRec`, `releaseApiConCopy` and `initApiConnectFail`
  (`17091-17092`).
- **SOF_LOGGED_WRITE lost before the count.** Set at 5102-5104, after the
  reset at 4718; the change at 9633 comes after the count.
- **Unlogged or temporary tables mixed with logged ones.** TC and LQH decide
  from the same table property (`DbdihMain.cpp:15252-15257, 15517`); altering
  it, and an index that differs from its table, are refused
  (`NdbDictionaryImpl.cpp:4702`, `Dbdict.cpp:14435`). Diskless with PMEM is
  refused (`DblqhMain.cpp:2968-2970`).
- **Unique index, FK, fully replicated, reorganisation.** Each write is its
  own TC operation with one COMMIT per replica.
- **A replica on a starting node without logging yet.** COPY_ACTIVE waits for
  running transactions (`DblqhMain.cpp:32622`, `activate_redo_log`), and the
  node cannot take part in a restart with that tail (DI-10).

### Two COMMIT records for one operation
- **COMMIT, COMMITREQ, COMPLETE and COMPLETEREQ in any order or repeated.**
  `execCOMMITREQ` (`DblqhMain.cpp:15588-15707`), `commitReqLab`
  (`16050-16155`) and `execCOMPLETEREQ` (`15880-16005`) answer from the state
  without a second record.
- **`LOG_COMMIT_WRITTEN_WAIT_SIGNAL`.** Its COMMIT is written; the later
  signal writes none.

### Switch from the linear to the parallel path
- **Late COMMITTED/COMPLETED after the switch.** Ignored through
  `setup_fail_data` and OS_TAKE_OVER.
- **The copied record misses the failed node.** `m_transaction_nodes` is
  copied too (`9285`), so `nodeFailCheckTransactions` finds it.
- **Node failure between DIVERIFYREQ and its reply.** failureNr differs, so
  `DIVER_node_fail_handling` runs before any COMMIT (`8562`).

### Takeover
- **A written COMMIT reported as Prepared** (`DblqhMain.cpp:17751-17768`,
  `LOG_COMMIT_WRITTEN_WAIT_SIGNAL`). Safe: the sibling on the same tuple in
  the same replica reports Committed.
- **opCount lost with some reports.** Any durable operation carries it, reads
  and unlogged ones too.
- **Second node failure, or the takeover TC fails.** The new round starts from
  the LQH states again; a round with too many transactions keeps only those
  whose reports are all in.
- **Marker-only transactions.** No opCount is needed; as upstream.

### Invariant A
- **An acknowledgement before the last COMPLETED.** The sends for a durable
  transaction are `execCOMPLETED` (`10175`), `check_finished_complete_handling`
  (`16806`, `16818`) and `15666` (only markers left). The others (`7178`,
  `8412`, `10428`, `10895`) are for transactions that never reach DIVERIFY.
- **Abort told while a live, non-stale replica holds a COMMIT.** The takeover
  aborts only when every live report is Prepared or Aborted. Upstream's race
  (finding 4 in `tla/README.md`) is excepted; F3 is on the API side.

### Durable flag against g
- **GCI and flag from different moments.** Both come in one DIVERIFY reply,
  read under `m_micro_gcp.m_lock` (`DbdihMain.cpp:18171-18205,
  26065-26082`); g is set with the GCI switch under the write lock
  (`19717-19723`).
- **A new master forgets g.** It takes the highest g reported
  (`11780-11790`); a node start waits while activation is under way
  (`3553-3560`).

### Transid reuse
- **A data node that never saw the API failure.** `api_failed` broadcasts it
  to every QMGR in `c_clusterNodes` (`QmgrMain.cpp:6826-6832`).
- **A data node that restarts and forgets f.** Its restart needs an LCP, and
  an LCP starts only after a newer GCP save
  (`c_lcpState.lcpStopGcp >= c_newest_restorable_gci`, `checkTcCounterLab`).
  So f + 1 is restorable in practice. Argument, not proof.
- **DBUTIL transids start at 0 after a data-node restart**
  (`dbutil/DbUtil.cpp:386-390`). Same argument; after a system restart the old
  tail is already resolved. A clash with an API transid needs an API serial of
  at least 268 million and an equal counter.
- **Connection closed and opened again in one process.** The counters restart,
  but the disconnect counts as an API failure, so the hold-back applies (with
  the gap of F1).
- **The data node times out a held-back API.** It does not: the API timer is
  off (`hb_api_timer` delay 0, `6754`). Only the API side disconnects (F2).

---

## 3. Documents and comments to change

Files are in `claude_files/durable_commits/` unless said otherwise.

1. **`impl_next_steps.md:339`**, "A wrong opCount only matters for the
   partial-SR fallback (risk 4)." Stale since revision 15. Replace:
   "A wrong opCount loses or half-applies a transaction: the count rule
   decides every transaction whose COMPLETE records were lost in the crash,
   also when all nodes start."
2. **`durable_commits_plan.md:895-897`** (risk 4), "It matters only for the
   partial-SR fallback." Same replacement.
3. **`durable_commits_plan.md:317-318`** (§3.2), locks released "after that
   replica's COMPLETE record is persistent". Replace "persistent" by
   "written (not fenced, revision 15)". The same wording is in
   `storage/ndb/CLAUDE.md:17`.
4. **`impl_next_steps.md:267-275`.** The goal still lists invariant F, and an
   exit criterion says "before its COMPLETE record is persistent". Replace by
   "C, K, L and A" and "before TC's COMPLETE has arrived and its COMPLETE
   record is written".
5. **`impl_next_steps.md:285-288`** (§4.1). Column F and its entries "abort if
   no COMPLETE was sent" and "abort after commit" describe the dropped rule.
   Remove the column. Participant failure: "commits on the replicas left; the
   failed node is stale; late ack".
6. **`impl_next_steps.md:349`**, LQH_TRANSCONF word "valid for status
   Committed". The code sends it for any durable operation. Replace:
   "0 unless the operation's COMMIT was durable".
7. **`durable_commits_plan.md:755`**, threat "A takeover TC misjudges whether a
   COMPLETE was sent". Moot without rule F, as DI-7 says. Remove the row.
8. **`durable_commits_plan.md:752`** and **`898-905`** (risk 5). Row 752 says
   the GCI after the failure, risk 5 the GCI of the failure; the code uses
   f + 1. Neither says that f is per data node. Proposed text: "Each data node
   records f, the GCI at the end of its own failure handling of the API; no
   transaction of the old process commits through that node's TC after f. The
   node id may be used again when f + 1 is restorable, for the f of every data
   node." The last clause is true only with F1's fix. Name the other sources
   of transids as well: DBUTIL and `hupp()`. The reference
   `Ndbif.cpp:268-280` is old; the layout is now at 235-280.
9. **`impl_next_steps.md:2395`** (DI-5). "can get a GCI one above the local
   hold-back GCI": the distance has no such bound (F1).
10. **`impl_next_steps.md:824-825`**, "A data node that restarted since knows no
    f and lets the API in; X6's node-failure file may close that." Add why it
    is harmless in practice (section 2, transid reuse).
11. **`impl_next_steps.md:1111-1120`** (API-1). Add the `sendTC_OP` case (F3a).
12. **`qmgr/QmgrMain.cpp:6087-6091`**, "no transaction of the failed API process
    commits after this". True only for this node's TC; say so. **`6977-6983`**,
    "GCIs can differ by one between data nodes": same correction as 9.
13. **`dbtc/DbtcMain.cpp:8285`**, `5)); /* Commit signal length */` in
    `sendPackedSignal`. ZCOMMIT_DURABLE has 6 words. The code is right, as the
    argument concerns ZCOMMIT only; the comment could say that.

---

## 4. Not covered

- Nothing was run: no build, test, TLC or cluster. F1 and F3 are confirmed by
  reading only.
- DBLQH and PMEM internals, except where they decide the number of COMMIT
  records. Phase 2 of the restart, except how it uses transid and opCount.
- Activation (X7) beyond how TC gets g.
- CTE and pushdown aggregation were not followed line by line. The argument
  used: every write reaches TC through `execTCKEYREQ` and is counted at
  LQHKEYCONF.
- Upgrade with mixed versions of the changed signals.
