# Durable commits (RONDB-1150)

This page explains what durable commits do and how they work. It describes the
code as built. Terms are defined in `glossary.md`.

> Draft of 2026-12-22, proposed as `README.md` of this directory. Text marked
> **Open** describes a gap found in the review of that date (`review.md`, by
> number). Remove each mark when its gap is closed.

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
every failure. This holds only if a record, once confirmed to the president, is
kept. **Open (2):** today it can be written over or taken back when that president
fails next. **Open (8):** nodes that are inactive or long dead count as missing.

Until both hold, the restart waits. `StartPartialTimeout` and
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
  after R are lost **for good**, as their records are flagged. Only the node log has
  a warning. Check the configuration before you restart a crashed cluster.
  **Decided, not built (6):** the restart will stop instead, with the tail intact, and
  `--accept-lost-transactions` will let it go on to R (`review.md`, 8.2 and 8.3).
- **Dirty writes** are durable from their GCP save, as before. An
  ordinary, acknowledged transaction that changes a row written by a dirty write
  after R can be lost with it. This is accepted: dirty writers are on their own. Set
  `DisallowDirtyWrites=1` on every data node to refuse dirty writes.
- **Tables without logging** are empty after a system restart, as before.
- **Unknown results.** If all nodes fail while a commit is under way, the API gets
  error 4010, a temporary error. The transaction may still be committed by the
  restart. Read before you write again.
- **Devices that lie.** A device that loses writes and does not count dirty
  shutdowns cannot be detected.
- **Test modes.** `__RedoLogPmemTestMode` survives a crash of the processes, not a
  power loss.
- **A changed REDO path list.** The node-failure file is looked for only under the
  first directory of `FileSystemPathRedoLog`. That directory must stay first.
  **Open (4).**
- **Lost data.** If all copies of a node group are lost or stale, the restart waits
  or stops. There is no forced start to R yet; `--accept-lost-transactions` is decided.

Limits: no encrypted file system and no `Diskless` with `RedoLogMode=pmem`; a
change of `RedoLogMode` needs an initial node restart; no node of an older version
may join while durable commits are on (**Open (11):** not enforced when the whole
cluster starts together); no node may start during the activation; an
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
