# R4: node-failure file, stale nodes, restart eligibility (RONDB-1150)

Working tree reviewed (4 uncommitted edits included), base 44022e34fc8. Code reading only: no build, no test, no TLC run.
Paths are relative to the repository root; `qmgr/`, `ndbcntr/`, `dbdih/`, `ndbfs/` mean `storage/ndb/src/kernel/blocks/<x>/`.

## 0. Verdict

The scheme (persistent record before PREP_FAILCONF, `outlived()`, a whole node group in the restart) holds for:
- every sequence of failures in which one president carries each failure round to its end;
- 2 node groups, also when the president fails in the round (but for one ordering I believe cannot occur, see F1).

It does not hold in three places:
- a president that fails after committing a failure to only some survivors, with 3 or more node groups (F1, data loss);
- a changed or reordered FileSystemPathRedoLog (F3, the evidence is not found);
- it refuses starts it could make: inactive or long-dead nodes (F2), a crash during the arbitration wait (F4), after a clean SHUTDOWN (F5).

| Id | Title | Status | Severity |
|---|---|---|---|
| F1 | A failure another president may have committed is re-recorded with a new seq, or retracted | CONFIRMED (code), rare | data loss |
| F2 | The whole-group rule counts nodes that cannot have run (NodeActive=0, long dead) | CONFIRMED (code), a normal configuration | cluster cannot start |
| F3 | nodefail.dat is looked for only under REDO path 0 | CONFIRMED (code) | data loss after a configuration change; wrong doc |
| F4 | The retraction window is the whole arbitration wait | CONFIRMED (code) | cluster cannot start |
| F5 | A clean cluster SHUTDOWN records failures that nobody commits | CONFIRMED path, PLAUSIBLE timing | start refused without the last node to stop; needless node restart |
| F6 | No documented way out when every node of a group is stale | CONFIRMED | wrong doc / cannot start |
| F7 | A path whose count cannot be read once loses its recorded count | CONFIRMED (code), low | unsafe shutdown missed |

## 1. Findings

### F1. A failure that an earlier president may have committed is re-recorded or retracted
CONFIRMED by code reading, not reproduced. Data loss; a half-applied transaction in a narrower race.
Where: `qmgr/QmgrMain.cpp` recordNodeFailures 8182, retractNodeFailures 10239, execPRES_TOCONF 8611, failReport 8764, execCLOSE_COMCONF ~7978.

Decisive code. PRES_TOCONF, when no node that the new president can reach has committed:

    if (ctoFailureNr > ccommitFailureNr) { ... COMMIT_FAILREQ ...; return; }
    ctoStatus = Q_NOT_ACTIVE;
    cfailureNr = cfailureNr + 1;      // new PREP round with cfailedNodes: old AND new failures

and recordNodeFailures(), which gives every node of the round the new seq, in the pending slot:

    if (latest(...) && r.seq >= c_nodeFailPendingSeq) slot = 1 - slot;  // The slot of the pending record
    ... r.seq = seq;

Scenario, 3 node groups x 2 replicas: NG0={X,Y}, NG1={P,Q}, NG2={A,B}; P is president.
1. X fails. PREP round 1 {X}: Y,P,Q,A,B record X with seq s1 and send PREP_FAILCONF.
2. P commits the failure (NG1 and NG2 are whole, no arbitration needed). COMMIT_FAILREQ reaches P itself and Y; the network splits {P,Y} | {Q,A,B} before it reaches the others.
3. On P and Y the commits are unblocked. T writes only NG0, TC on P or Y; Y is its only live replica. T is acknowledged. This goes on until the next GCP_PREPARE blocks (about TimeBetweenEpochs, longer if DIH's master was X).
4. Q,A,B lose the heartbeats of P and Y. Q becomes president. ccommitFailedNodes={X} is not empty, so it sends PRES_TOREQ; nobody it reaches committed round 1. New round {X,P,Y}: X's record is written over with s2, the seq of Y.
5. {Q,A,B} has no node of NG0: Q loses and retracts X, P and Y. A, then B, become president and do the same. {P,Y} has no node of NG2 and stops too.
6. {X,Q,A,B} start (Y and P are not back). NG2 is whole and every group has a node: `Win`. X's record is gone; and where it was left, outlived() finds Y with the same seq: false. X restores NG0 without T. Y joins later by a node restart and loses T.

Why nothing stops it: the X6.9 argument is "a node of a whole group recorded every committed failure before PREP_FAILCONF". Q, A and B did, and then overwrote or erased the record.

Scope:
- 2 node groups: a whole group brings Y (own node outlives) or P (committed record). Safe, unless a node replicates T before it processes COMMIT_FAILREQ; both use the same transporter and COMMIT_FAILREQ is JBA, so I believe that cannot happen.
- 3 replicas: the same, safe with 2 groups, exposed with 3 or more.
- Half-applied: T also touches NG1, and P's signals to Q's LDM arrive while Q's QMGR never gets COMMIT_FAILREQ (several transporters between two nodes).
- Several rounds under one president (PREP_FAILREF) are right: that president has committed nothing.
- The TLA+ model cannot show it. NodeFail/NodeFailJoint (`tla/DurableCommits.tla` 408-451) make record and commit one atomic step, there are 2 node groups, and nothing is retracted.

Proposed fix, small. The uncertain nodes are exactly ccommitFailedNodes when the president fails:

    // failReport(), president_failed branch, on every survivor, not only on the new president
    if (president_failed && !ccommitFailedNodes.isclear()) {
      c_nodeFailKeep.bitOR(ccommitFailedNodes);
      c_nodeFailPendingNodes.bitANDC(ccommitFailedNodes);
    }
    // recordNodeFailures(): a node in c_nodeFailKeep keeps its record and seq
    if (c_nodeFailKeep.get(nodeId)) continue;
    // ... and at its end, after c_nodeFailPendingNodes.bitOR(nodes):
    c_nodeFailPendingNodes.bitANDC(c_nodeFailKeep);   // not taken back
    // execCOMMIT_FAILREQ(), where c_nodeFailPendingSeq = 0 is set
    c_nodeFailKeep.clear();

The kept X has s1 and Y gets s2 > s1 (or is taken back and has no record): outlived() is true for X in both cases, as it should be. Cost: a losing partition in this state keeps those records, so the documented "no node to restore" stop gets a little more frequent. That is the safe side.

Alternative that also fixes F4: use two of the free words 7-14 of a record for the president's node id and a COMMITTED flag, stored and drained at COMMIT_FAILREQ before NODE_FAILREP. An uncommitted record made under one's own presidency is no evidence; under another president P it is evidence unless P is among the starting nodes and its file shows no commit. This changes the file and CNTR_START_REQ, so it is the larger step.

Test: 6 data nodes, 3 groups; a new QMGR error insert on the president that sends COMMIT_FAILREQ only to itself and one named node, then DUMP/kill to split; restart without P and Y; the restart must wait or find X stale. No existing test covers it (`ndb_redo_pmem_durable_retract` has 4 nodes and one president). In TLA+: split NodeFail into Record and Commit(subset), 3 groups.

### F2. The whole-group rule counts nodes that cannot have run
CONFIRMED by code reading. Cluster cannot start; stock starts at once.
Where: `dbdih/DbdihMain.cpp:27518` `if (count == ngPtr.p->nodeCount) haveall++;`; `qmgr/QmgrMain.cpp` check_startup 2557, `tmp.equal(c_definedNodes)` ~2694-2735, durable_wait 2850; `ndbcntr/NdbcntrMain.cpp` trySystemRestart 2887, Partitioning case.

Scenario A (normal RonDB set-up): NoOfReplicas=3 with one NodeActive=0 node per group (as `mysql-test/suite/ndb/my_3rpl_2active.cnf`), durable commits on.
1. makeNodeGroups()/setNodeGroups() put the inactive node in its group: nodeCount = 3.
2. The cluster is stopped, also cleanly. All active nodes start.
3. No group has count == nodeCount: Partitioning. Stock goes on, as inactive nodes are no-wait nodes (`vm/Configuration.cpp` ~471-478).
4. With durable commits `if (durable && result != Win) goto durable_wait`, and the same wait in NDBCNTR: for ever. The log asks for a node that is configured not to run.

Scenario B: each group has one node that has been dead for days. After a cluster crash the only nodes that ran cannot start until a dead node, or a replacement with --initial, comes along.

Also: with inactive nodes "every node is here" (`c_definedNodes`, `allNodes = m_waiting.equal(c_allDefinedNodes)`) is never true, so the X6.4 stop with its message becomes a silent wait (NDBCNTR returns false in `Lose && !allNodes`).

Fix: for the durable check, a group is whole when every node of it that took part in the GCP save of R is here:

    // CheckNodeGroups for X6.9, sysfile of the president / NDBCNTR master
    needed = nodes of ng with lastCompletedGCI[n] >= newestRestorableGCI;   // ran at R
    whole  = count > 0 && mask contains needed;

Argument: a node down at the save of R can only have become the last to run after a completed node restart, which needs later GCP saves, against R being the newest. The same test is already in outlived() (`lastCompletedGci[peer] < restorableGci`). A missing node with a newer sysfile does not break it: the first node of the group to come back after R copied its rows from a node of `needed`, which then took part in the GCP saves of that restart; that node is here, so its sysfile, and R, would be newer. I have only argued this on paper; add it to the TLA+ model (WholeGroupIn over the nodes that ran at R, with a rejoin) before relying on it. The minimum is to leave NodeActive=0 nodes (g_not_active_nodes) out of nodeCount, out of "could restore it" and out of the "all nodes" tests; that fixes scenario A only.

Caution for the minimum fix: a node deactivated while it ran, just before the crash, could have been the last to run. Deactivation needs the node stopped, and its peers recorded that failure, so it is not last.

Workaround today: start the missing peer or a replacement with --initial, or activate and start the inactive node.
Test: a durable variant of ndb_basic_3rpl_2active with a cluster restart; and 4 nodes with one long-dead node per group. No durable test has inactive nodes, and the design documents do not mention NodeActive.

### F3. nodefail.dat is looked for only under REDO path 0
CONFIRMED by code reading. Data loss when a configuration change meets a crash; wrong doc.
Where: `ndbfs/Ndbfs.cpp:517` `globalData.theNodeFailFileDir = m_base_path[get_redo_base_path(0)].c_str();`

1. FileSystemPathRedoLog = A;B. Y records "X failed" in A/…/nodefail.dat, commits alone, and the cluster stops.
2. The operator changes the list to B;A, or puts a new directory first. The REDO files are found where they lie (open_redo_elsewhere, `ndbfs/AsyncFile.cpp`, made for this). The parameter is marked CI_RESTART_INITIAL, which nothing enforces.
3. readNodeFailFile() finds no file in B: no records, no TF_UNSAFE, no path counts, no message. mapNodeFailFile() then makes a new one.
4. If Y is the only witness, X takes part as a good node. An unsafe shutdown at the same time is not seen either.

With both X and Y in the restart, Y has a COMMIT record of T and X has none (plan 5.2-5.4): with a COMPLETE as evidence T is committed and is on Y only, so the replicas differ; without one the counts of the node group differ (0 and 1) and the acknowledged T is aborted. With X in the restart and Y late, T is lost, unless another starting node still finds its file.

The document gives this very step as handled: `node_fail_file.html` 725 (Start 4) and 658.

Fix: look for the file under every REDO path and FileSystemPath, take the valid header with the highest seq, and move to path 0 by writing the new file whole before removing the old. Minimum: when REDO files exist but nodefail.dat does not, and the sysfile says durable commits are on, treat the node as after an unsafe shutdown (stale) with a message, as startStateLost() does for a lost start state.
Test: restart a cluster with the two paths swapped after a node failure in the tail.

### F4. The retraction window is the whole arbitration wait
CONFIRMED by code reading. Cluster cannot start; nothing lost.
Where: execPREP_FAILCONF 8224 -> handleArbitCheck 9364 -> stateArbitChoose 10071 -> stateArbitCrash 10205. ArbitrationTimeout is 7500 ms by default (`storage/ndb/src/common/mgmcommon/ConfigInfo.cpp:1370`).

1. Two nodes X, Y. A switch fails and takes the link and the arbitrator with it. Each records the other with GCI > R.
2. Both wait up to 7.5 s in ARBIT_CHOOSE.
3. Both lose the power, or are killed, in that time. No retraction.
4. Restart: each file shows the other failed and its own node outlived it. Both are stale: stop with 2353 at every attempt, though neither committed anything after the split.

The HTML (limits) speaks of "a crash before a retraction" as if it were the moment of the zeroing. A rack or switch failure that is followed by a power loss is the correlated case this feature exists for.
Fix: the president id + COMMITTED flag of F1's alternative. Until then, document the window and the way out (F6).
Test: error insert that stops both nodes in ARBIT_CHOOSE.

### F5. A clean cluster SHUTDOWN records failures that nobody commits
The path is CONFIRMED by code reading; that the timing hits in practice is PLAUSIBLE (I found no log to check it against).
Where: `ndbcntr/NdbcntrMain.cpp` ~6043-6073; `qmgr/QmgrMain.cpp` failReportLab 7485, execCLOSE_COMCONF ~7978, execPREP_FAILCONF 8276-8286.

1. SHUTDOWN: all nodes wait for the same GCI (ShutdownSync), R is saved, and each node goes to SL_STOPPING_3 and stops 500 ms after its own WAIT_GCP_CONF. GCPs go on, so the current GCI is at least R+1.
2. X stops some ms before Y. Y sees the link close. check_multi_node_shutdown() is false, as NDBCNTR sends QMGR's STOP_REQ only for a stop of several nodes, not for SR_CLUSTER_SHUTDOWN.
3. PREP round {X}: the survivors record "X failed in R+1". The president then returns:

       if (s.startLevel == NodeState::SL_STOPPING_3 && s.stopping.systemShutdown) { jam(); /* ... don't let arbitrator shut us down */ return; }

   with neither a commit nor a retraction. The records stay. (The existing comment shows that this path is reached.)
4. At the next start X is stale: a node restart instead of the system restart. If Y does not start (host serviced after the clean stop), the cluster waits for it, although nothing was lost and stock would start.

Fix: do not record while the node itself is in a system shutdown, and record late if another president commits after all:

    // execCLOSE_COMCONF
    const NodeState &s = getNodeState();
    const bool sysStop = s.startLevel == NodeState::SL_STOPPING_3 && s.stopping.systemShutdown;
    if (!sysStop) recordNodeFailures(cprepFailedNodes, TfailureNr);
    // execCOMMIT_FAILREQ, first receipt, before SYNC_THREAD_VIA_REQ
    if (sysStop) recordNodeFailures(ccommitFailedNodes, TfailureNr);  // then clear the pending state

Check first in a cluster log: after `ndb_mgm -e shutdown` with durable commits on, look for "QMGR: node-failure file: node N failed in GCI" in the last lines, and for "NDBCNTR: node N is stale" at the next start.
Test: SHUTDOWN and start in `ndb_redo_pmem_durable_partial`, with `ndbinfo.node_failure_records` or the log checked for no stale node; an error insert that delays one node's STOP_ORD makes it certain.

### F6. No documented way out for the operator
CONFIRMED. Wrong/missing doc. Reached by F2, F4, the "losing partition of several nodes" limit, or an unsafe shutdown on every node.
"Until the operator acts" and "a forced start to an older GCI is not offered" are all the documents say. TF_UNSAFE is cleared only when a start completes, so if all nodes have it the refusal is permanent.
What works in the code: a node without nodefail.dat makes no node stale and has no TF_UNSAFE. The choice of node matters: removing the file on a node that did commit alone loses those commits. Text proposed in section 3. A supported switch (for example a start option that says "take back the records of the last failure") would be better than deleting a file.

### F7. A path whose count cannot be read once loses its recorded count
CONFIRMED by code reading, low. `qmgr/QmgrMain.cpp:924` redoPathCounts(): a count of ~0 gives id 0, and writeStartState (8138) then clears the path record. Start n: count 3 recorded. Start n+1, after an unsafe shutdown: the count is unreadable (ndctl/sysfs permission), accepted with a log line, record cleared. Start n+2: count 4, "no record", no verdict. A path whose directory is mounted elsewhere gets a new id with the same effect.
Fix: keep the old record when the id is known but the count is not (set counts[k].id = path.id and skip the write), and warn when a recorded path shows no count.

### Minor
- M1. If F1 happens and Y joins after X became master, X as master is found stale in NDBCNTR; DIH then fails `ndbrequire(checkNodeAlive(cmasterNodeId))`. A crash, no loss.
- M2. A record of several lines shares one drain. A power loss can leave X's line without Y's, and X then looks outlived by Y. Conservative only (waits for Y). The table in node_fail_file.html section 4 does not list it.

## 2. Checked and refuted

| Hypothesis | Guard |
|---|---|
| The two-slot retraction can erase the record from before the failure (uncommitted hunk) | First round takes the slot without the latest record, later rounds the same slot, c_nodeFailSeq starts at the file's highest: at most one slot is zeroed. The missing drain between slots is right. |
| Losing the last node of a group lets some TC go on | handleArbitCheck 9364: Lose, no COMMIT_FAILREQ. With Arbitration=Disabled checkEscalation (DbdihMain.cpp 10616) stops the node before NODE_FAILREP reaches TC. |
| A president fails after some reachable survivor committed | PRES_TOCONF 8611 makes all commit the old number first; seqs stay in order. |
| A second failure mixes with an ongoing commit under the same president | ctoStatus stays Q_ACTIVE until every COMMIT_FAILCONF; no new PREP before. |
| The recorded GCI is too low | nodeFailGciHi() takes max(current, pending). A record with g <= R implies X did not complete R, so the GCI rule excludes it. An aborted pending GCI only errs to the safe side. |
| An old record makes a rejoined node stale | A completed node restart needs GCP saves: R passes g. |
| Records of a NOT_RESTORABLE witness are not sent (sendCntrStartReq ~2179), so a stale node is missed | That state exists only during a node restart, before start phase 9. A node in that state stops at any node failure (failReportLab 7634), so it holds no record that matters; a node at the restart barrier (phase 110) is restorable again. |
| Witness and master see different R | Either result is correct or conservative. |
| A node whose own sysfile is one GCI behind is wrongly out | GET_LATEST_GCI_REQ in execCNTR_START_REQ; `gci + 1 == lastCompletedGCI` in execDIH_RESTARTREQ. |
| NoOfReplicas=1 or nodes without a group become stale | No peer in outlived(), NO_GROUP returns false. |
| --initial leaves an old file | clearFilesystem() (NdbcntrMain.cpp 6141) removes it before QMGR maps it in phase 3. |
| All nodes stale hangs the election | They stop with 2353 when every node is here (not with inactive nodes, F2). |
| 3 replicas split 1/2 | The single node loses by count at once and retracts. |
| StartPartitionedTimeout or --nowait-nodes shorten the wait | Both check_startup and trySystemRestart ignore them with durable commits. |

## 3. Documents and comments

1. `qmgr/QmgrMain.cpp` header of retractNodeFailures (~10228): "it committed nothing without those nodes, so its records of them are no evidence" is not true for a record confirmed to an earlier president. The same words in the header of recordNodeFailures (~8178), `impl_next_steps.md` 1449 and `node_fail_file.html` 441. The new comment inside the loop (the uncommitted hunk) is right; only "the other slot holds the record from before the failure" should be "holds the record from before the failure, if there was one". Replacement for the header, once F1 is fixed:
   > this node lost the arbitration of the failures it recorded since the last COMMIT_FAILREQ, and stops. No president committed them: this one did not, and those confirmed to an earlier president, which may have, are not taken back (c_nodeFailKeep).
2. `durable_commits_plan.md` 645-648, `impl_next_steps.md` 1328-1332, `node_fail_file.html` 840: "So its file shows the stale nodes" needs the condition that the record is not written over or taken back later (F1). Add that nodes with NodeActive=0 and dead nodes count as missing today (F2).
3. `node_fail_file.html` 658 and 725 (Start 4): the example cannot happen, the file lies in A and is not found with B first (F3). Until fixed: "The first directory of the list must stay first: the file lies there. The order of the others does not matter."
4. `node_fail_file.html` limits, "A crash before a retraction": add "The window is the whole wait for the arbitrator, up to ArbitrationTimeout (7.5 s by default), not only the zeroing."
5. New text for `node_fail_file.html` section 7 and plan 5.4, "When no node can restore a node group":
   > The restart stops with error 2353 and names the stale nodes. First start every node that ran before the crash. If all are here, find in the logs the node or side that lost the arbitration ("Arbitrator decided to shutdown this node") or was still waiting for it. It committed nothing after the split. Stop every node of that side, move `nodefail.dat` out of their `ndb_<id>_fs` directories under the first REDO path, and start again. If both sides were still waiting, do it on one side only. Never do this on the side that won: its commits after the split would be lost. If no log settles it, or every node reports an unsafe shutdown, commits may be missing on every node: restore a backup, or move the file away on all nodes and accept that acknowledged transactions of the last seconds can be lost or incomplete.

   To be confirmed by the author before it is published; I derived it from the code and have not tried it.
6. Terms to define once, in the plan's section 5.4: *witness* (a node whose file holds the record), *stale*, *outlived*, *whole node group*, *failure round*, *pending record* (written, COMMIT_FAILREQ not yet seen), *retract*.
7. `tla/README.md`, row `NodeFail`: add "record and commit are one step; a president that fails between them, an arbitration and a retraction are not modelled".

## 4. Not covered

- Whether ndb_pmem_get_region_info reads the dirty-shutdown count correctly per device.
- Online add node group during a failure, beyond nodes without a group.
- X7 activation racing with a node failure (when the file is first mapped online).
- Mixed-version clusters (a CM_REGREF without RECEIVER_STALE_GCI).
- A machine-checked proof of F2's proposed rule.
- Timing of F5 on a real cluster.
