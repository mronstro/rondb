# Glossary of durable commits (RONDB-1150)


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
skips it after R. An ordinary transaction that builds on it is at risk too
(`review.md`, 8.1). `DisallowDirtyWrites`, off by default, refuses them. Code: `dirtyOp`, `doWritePrepareLog`.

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

**Witness.** A node whose node-failure file holds the record of a failure. A
restart without any witness of a failure cannot know the stale node.

**Pending record.** A record of a failure whose COMMIT_FAILREQ this node has not
yet seen. Code: `c_nodeFailPendingNodes`, `c_nodeFailPendingSeq`.

**Retract.** To zero the pending records, done by a president that loses the
arbitration. Code: `retractNodeFailures`.

**Whole node group.** A node group of which every node takes part in the restart.
A system restart with durable commits needs at least one.

**Absent node.** A node that does not take part in a system restart. It was in the
cluster before, but no failure record names it. Not: a stale node, which is known
to have fallen behind.

**President, master.** The president leads QMGR (membership). The master leads
DBDIH (GCP, LCP, restart). Usually the same node, but two roles.

## Activation

**Activating, on, armed, ending.** Activating: requested, no g yet. On: commits of
GCI g and later follow the durable protocol. Armed: g - 1 is restorable, so the
guarantee holds. Ending: turned off, but on until the next system restart. Code:
`Dbdih::durableState`; ndbinfo `durable_commits.state`.


