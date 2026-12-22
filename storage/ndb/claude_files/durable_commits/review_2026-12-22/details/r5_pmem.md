# R5: the persistence layer of RONDB-1150

Read-only review of the working tree (branch `RONDB-1150-durable-commits-v2`, with the
four uncommitted edits). Everything here is from reading the code. **Nothing was built,
run or tested.** "CONFIRMED" means confirmed by following the code, not by a test.

Paths are relative to `storage/ndb/`. Short names: `DblqhMain.cpp`, `DblqhPmemRedo.cpp`,
`PmemRedoScan.cpp`, `PmemRedoFormat.hpp`, `Dblqh.hpp` are in `src/kernel/blocks/dblqh/`;
`QmgrMain.cpp`, `NodeFailFile.hpp` in `src/kernel/blocks/qmgr/`; `Ndbfs.cpp`,
`AsyncFile.cpp` in `src/kernel/blocks/ndbfs/`. "SR" is a system restart, "NR" a node
restart, "E" the end of log found in phase 1, "H" the head that writing resumes at.

## Verdict

- **Is "persisted" true when the code says so?** Yes, on x86-64 and ARM64. Every store to
  the mapping is fenced by the thread that made it, under the log-part lock, before the
  watermark moves. No path was found that sends a dependent signal ahead of its fence.
- **Can the end-of-log search lose fenced records or accept unfenced ones?** The record
  scan itself holds. One hole is left, at a file switch in a durable SR: phase 1 can accept
  page 0 of the next file from an abandoned stretch of the log (P1), or a valid page 0 whose
  slot was not written (P2). E is then right, but the per-mbyte GCI arrays are not, and a
  later restart or LCP uses them to pick the start mbyte and the tail.
- **The node-failure file** has three ways to lose its verdict in silence (P3-P5). P3 needs
  only a reordered path list.

---

## 1. Findings

### P1. A stale page 0 of the same lap is accepted after the head moved back over a file boundary

**CONFIRMED by reading. Severity: data loss (silent), or the node cannot start. Narrow
window: a power loss of the whole cluster within the file switch of one log part.**

Location: `DblqhPmemRedo.cpp:1791-1824` (`redoTailHeadAtEnd`), `2355-2432`
(`redoPmemSrZero`), `1497-1515` (`redoPmemZero` keeps page 0), `PmemRedoScan.cpp:176-199`
(`findEnd`).

The project found this in phase 6 and wrote down the remedy; the kernel does not have it.
`claude_files/durable_commits/step1_phases.md:1018-1028`, decision 10:

> The later file keeps page 0, with an FD of the abandoned log in the same lap. If writing
> then crosses into that file and a crash leaves the new FD unwritten, the scan accepts the
> old FD and FILLER. [...] S6.6 should take this order.

The unit test's restart model does the zeroing (`pmem_redo_scan-t.cpp`, `restart()`, step 3,
lines 391-392 and 418-431), so the unit test passes while the kernel lacks the step.

Scenario (one log part, files f and f+1, lap L):

1. An NR, or an SR without durable commits, moves the head from file f+1 back to H in file f.
   `redoPmemSrZero` zeroes [H, E) except page 0 of f+1:
   `if (begin < PmemRedo::PAGE_BYTES) begin = PmemRedo::PAGE_BYTES;` (1504). Page 0 of f+1
   keeps a valid header, FD and FILLER of lap L, with the GCI arrays of the abandoned log.
2. The log runs to the end of f again. `redoPmemEndMbyte` (377-394) fences the NEXT_MBYTE.
   The whole cluster loses power before `redoCopyPageZero` (1034-1049) has its fence. This is
   the window of error insert 5203, or 5204 with every line reverted.
3. Durable SR. The slot names f. `findEnd` follows the NEXT_MBYTE into f+1, accepts the old
   FD and FILLER, and ends at E = (f+1, page 1, word 32). `redoTailHeadAtEnd` steps back to
   the NEXT_MBYTE only when E is at an mbyte start:

   ```cpp
   if (head.pageNo % PmemRedo::PAGES_IN_MBYTE == 0 &&
       head.pageIndex == PmemRedo::HEADER_WORDS &&
       logPartPtrP->m_pmem_end_after_next_mbyte) {
   ```

   Page 1 fails the test, so the head stays in f+1 and the slot is written for f+1. Page 0 is
   not written again in this lap.
4. Next restart, with the head still in f+1. Step C of phase 1 (1350-1383) loads the arrays of
   file f from the old FD. For the mbytes of f after H they are too low, as that part was
   written again with later GCIs.
5. `srLogLimits` searches backwards for the first mbyte with
   `logMaxGciStarted[tmbyte] < logStartGci` (`DblqhMain.cpp:40780`). With values that are too
   low it stops too early, that is at a start mbyte too late in the log, and it takes the old
   `logLastPrepRef` there.
6. Records of GCIs >= `logStartGci` in the skipped mbytes are not executed. No message is given
   if COMPLETED_GCI(last) lies after the start. Otherwise phase 3 ends with "end of log wo/
   having found last GCI" and the node cannot start.

The wrap has the same case: f is the last file, f+1 is file 0, lap L+1.

Why no guard stops it: the checksum binds lap, part, file and position, and all four are the
same for the old and the new page 0. The comment at 1350-1355 and `step1_phases.md:1288-1292`
argue only about step C, for files after the head, and not about `findEnd` walking into the
file. A restart that is not durable is safe, as its head returns to f and the switch is redone.

**Proposed fix (covers P2 too, not applied).** Treat "E at the first record of page 1 of a file
reached through the NEXT_MBYTE of the file before" like "E at page 0": the file holds no record
yet, so go back and redo the switch. In `redoTailHeadAtEnd`:

```diff
   PmemRedo::Pos head = logPartPtrP->m_pmem_end;
-  if (head.pageNo % PmemRedo::PAGES_IN_MBYTE == 0 &&
-      head.pageIndex == PmemRedo::HEADER_WORDS &&
-      logPartPtrP->m_pmem_end_after_next_mbyte) {
+  /**
+   * E right after page 0 of a file that the scan entered through the
+   * NEXT_MBYTE of the file before: no record is in the file yet. Its page 0
+   * may be that of a log the head was moved back from, in the same lap, and
+   * the slot does not name the file. The switch is redone, with a new FD.
+   */
+  const bool newFileEmpty =
+      head.pageNo == 1 && head.pageIndex == PmemRedo::HEADER_WORDS &&
+      logPartPtrP->m_pmem_end_after_next_mbyte &&
+      logPartPtrP->m_pmem_end_next_mbyte.fileNo != head.fileNo;
+  if (newFileEmpty ||
+      (head.pageNo % PmemRedo::PAGES_IN_MBYTE == 0 &&
+       head.pageIndex == PmemRedo::HEADER_WORDS &&
+       logPartPtrP->m_pmem_end_after_next_mbyte)) {
```

The log line in that branch prints "mbyte 0", which stays right. `redoPmemSrFourth` already
handles H < E and keeps page 0. `NoOfFragmentLogFiles` is at least 3 (`ConfigInfo.cpp:1285`), so
comparing `fileNo` is enough.

The alternative is decision 10 itself: after the slot of phase 4, zero the start of page 0 of
every later file up to E's file, fenced, then close the unit. In file 0 only the words before
the control area (word 8128) may be zeroed. That closes P1 but not P2, so the first fix is the
better one. Doing both is reasonable.

**Tests to add.**
- `testRestartGci`, PMEM mode with durable commits: move the head back over a file boundary (a
  node restart just after a file switch, small `FragmentLogFileSize`), run to the end of the
  file with 5203 set in every node, SR, load, second SR before the head leaves f+1, ledger check.
- `pmem_redo_scan-t`: a control run of the restart model without step 3. It must fail; today
  nothing shows that the step is needed or that the kernel lacks it.

### P2. E in a new file whose slot was not written: the GCI arrays of its mbyte 0 are never set

**CONFIRMED by reading. Severity: node crash in lap 1; wrong start mbyte or tail in later laps.
Narrow window: a crash between page 0 and the slot of a file switch (error insert 5206), or P1.**

Location: `DblqhPmemRedo.cpp:1336-1383` (steps B and C), `1791-1824`; `DblqhMain.cpp:42800-42804`,
`35145-35155`, `37440-37444`.

Scenario:

1. Crash after page 0 of f+1 is fenced and before the slot is (5206). Durable SR.
2. The slot names f. Step B loads the arrays from the mbyte headers of f only. Step C reads FDs
   backwards from f, so f+1 gets its values from the previous lap, or keeps `(UintR)-1` from
   `initLogfile` (37441-37442) and from the FDs written at the initial start.
3. E = (f+1, page 1, word 32), and the head stays there. `readSrFourthPhaseLab` sets
   `currentMbyte` only (42802). `writeFileDescriptor()`, which sets the arrays at run time, is
   called only from `changeMbyte()`, so mbyte 0 of f+1 keeps the old values.
   `ScanResult.nextFile` (`PmemRedoScan.cpp:189`) reports this case, but no kernel code reads it.
4. (a) Lap 1: when LCPs let the tail pass file f, `setLogTail` reaches f+1 mbyte 0 with -1.
   That is >= keepGci, so it hits
   `ndbrequire(sltLogFilePtr.p->logMaxGciStarted[tsltIndex] != ((Uint32)-1))` (35154) and the
   node crashes. Every node that was in the window crashes the same way.
   (b) Later laps: the too low value goes into the FD of f+2. A later restart may then take
   f+1 mbyte 0 as the start although records before it are needed.

Fix: the diff in P1. The switch is redone by `changeMbyte()`, which sets the arrays, writes a new
FD and writes the slot.

Test: 5206 in every node in lap 1, SR with durable commits, then LCPs under load until the tail
passes the file. `ndb_redo_pmem_crash_points` and `ndb_redo_pmem_ledger_crash` set 5206, but I
saw no step that drives the tail past the file afterwards.

### P3. The node-failure file is lost when `FileSystemPathRedoLog` is reordered

**CONFIRMED by reading. Severity: half-applied transaction or lost acknowledged commit. Needs a
configuration change without `--initial`, which the documentation forbids and nothing enforces.**

Location: `Ndbfs.cpp:517`; `QmgrMain.cpp:953, 983-987, 8055-8125`.

```cpp
/* RONDB-1150, X6.1: the node-failure file lives beside REDO path 0 */
globalData.theNodeFailFileDir = m_base_path[get_redo_base_path(0)].c_str();
```

Scenario:

1. A node runs with `FileSystemPathRedoLog=0:/pmem0,1:/pmem1`; `nodefail.dat` is under `/pmem0`.
2. Node X fails; the survivors record it. The cluster then stops before X is restorable again
   (case D3).
3. The survivors are started with `1:/pmem1,0:/pmem0`. Their REDO files are found, because the
   lookup goes across all paths on purpose (`AsyncFile.cpp:160-190`;
   `DblqhPmemRedo.cpp:2818-2824`).
4. `nodefail.dat` is looked for under `/pmem1` only. `readFile()` returns false: no stale GCIs, no
   `TF_UNSAFE`, no dirty-shutdown counts. `mapNodeFailFile()` makes a new empty file there, with
   the usual info line and "0 records of failed nodes".
5. X is not stale and takes part in the SR. This is the divergence that the file exists to stop.

Why no guard stops it: the parameter is `CI_RESTART_INITIAL` (`ConfigInfo.cpp:1029-1041`), which is
documentation. The code comments promise the opposite: `NodeFailFile.hpp:311-313` says "a path is
found by its id, so that a path list given in another order compares each directory with itself".
That is true inside the file, but the file itself is found by position.

Fix: look for `nodefail.dat` under every configured REDO path and `FileSystemPath`. With one valid
file of this node, use it where it lies; with several, take the one with the highest seq and log
the others. Add P4's rule for the case that none is found.

Test: two paths, X failed as in the D3 test, survivors restarted with the list reversed. X must
be stale.

### P4. With durable commits on, a missing node-failure file or a lost header counts as "no failures"

**PLAUSIBLE (device fault, a deleted file, or P3). Severity as P3.**

Location: `QmgrMain.cpp:983-987` and `8107-8114`.

```cpp
globalData.theNodeFailUnsafeShutdown =
    ERROR_INSERTED(992) ||
    (NodeFailFile::readFile(globalData.theNodeFailFileDir, getOwnNodeId(), &file) &&
     NodeFailFile::unsafeShutdown(file.get(), pathCounts));
```

`readFile()` is false when there is no file or its header is not valid, and the result is then
"safe". `mapNodeFailFile()` next zeroes the whole file, valid records included. A lost start-state
line is taken as unsafe (`startStateLost()`, 300-303), but a lost header line, which is worse, is
not. `node_fail_file.html` section "limits" lists "a damaged header makes the file new" as a
limit, so the header case is known; the missing file and the contrast with `startStateLost()` are not
discussed.

This point is reached only after `if (!dih->durableCommitsOn()) return;` (963), so the node's own
sysfile says that durable commits are on. The file must have existed by then: it is mapped at start
phase 3, or in `durableGciLearned()` (`DbdihMain.cpp:19467-19493`).

Fix:

```diff
+  const bool haveFile = NodeFailFile::readFile(
+      globalData.theNodeFailFileDir, getOwnNodeId(), &file);
   globalData.theNodeFailUnsafeShutdown =
-      ERROR_INSERTED(992) ||
-      (NodeFailFile::readFile(globalData.theNodeFailFileDir, getOwnNodeId(),
-                              &file) &&
-       NodeFailFile::unsafeShutdown(file.get(), pathCounts));
+      ERROR_INSERTED(992) || !haveFile ||
+      NodeFailFile::unsafeShutdown(file.get(), pathCounts);
```

`startStateLost(file.get())` at 990-991 then needs a guard for `file == nullptr`, and the warning a
text of its own that names the path. One thing to check first: whether a crash between the
write of a sysfile with g != 0 and `durableGciLearned()` can leave a node without the file. The
outcome would be a stale node, which is safe, but if every node of a group did so the SR would wait.

Test: as error insert 995, but zeroing the header line instead of the start state.

### P5. A path whose dirty-shutdown count can no longer be read is treated as safe, and its record is erased

**PLAUSIBLE (sysfs or driver change, `ndctl` state, CXL device without Set Shutdown State). Severity:
data loss if it coincides with a real unsafe shutdown.**

Location: `QmgrMain.cpp:924-935, 8152-8161`; `NodeFailFile.hpp:327-333`; `DblqhPmemRedo.cpp:1446`.

1. At the last start path k had count 7 and the record holds (id, 7).
2. After an unsafe shutdown the count cannot be read. `region_dirty_shutdown`
   (`src/common/portlib/ndb_pmem_region.cpp:228-251`) gives up if any one DIMM has no count.
3. `redoPathCounts` gives id 0, so the inner comparison finds no match and the path is skipped.
4. `writeStartState` writes the record with id 0 ("A path with no count now clears its record").
   The next start has nothing to compare with either. `redoPmemCheckDirtyShutdown` returns at
   once. The only trace is "dirty-shutdown count not exposed" in an info line.

The comparison is also `>` only, so a replaced or moved device with a lower count is not noticed.
`node_fail_file.html` states both as intended ("Only a rise counts"; "a device that shows no
count is accepted"), but not the change from known to unknown.

Fix: `redoPathCounts` should give the id of every configured path plus a separate "known" flag.
If a recorded id is configured now but has no count, warn, keep the old record, and preferably take
the start as unsafe. Consider `!=` instead of `>` for the same id: a log directory with the same
name on another device is worth at least a warning.

Test: an error insert that hides the count at the second start; the `ndb_pmem_region` fixtures
already cover "ENOTSUP".

### P6. REDO files found under `FileSystemPath` while `FileSystemPathRedoLog` is set are not probed

**PLAUSIBLE, minor.** `Ndbfs.cpp:447` and `499` probe `FileSystemPath` only if some log part uses it.
A file that the cross-path lookup finds there gets path number 15 with `theRedoPmemPath[15]` at its
defaults, so the persistence-domain and dirty-shutdown checks are skipped without a message.
`MAP_SYNC` is still required, so the exposure is a DAX region with no persistence domain
(`memmap=`). Fix: probe at the first such find, or refuse to start.

### P7. A "Head/Tail met" stop in PMEM mode destroys the tail mbyte at the next start

**PLAUSIBLE, hardly reachable. Severity: the node cannot start.** `writeNextLog` fences the
NEXT_MBYTE (`DblqhMain.cpp:46270`) before it checks whether the next mbyte is the tail
(46402-46426). At restart E is the first record position of the tail mbyte. Phase 1 zeroes from E to
the end of that mbyte (`DblqhPmemRedo.cpp:1397-1421`) before phase 3 has read it. Phase 3 then stops
with "end of log wo/ having found last GCI". File mode invalidates only in phase 4, after the replay.

The P_TAIL_PROBLEM margin and the reservation with FILLERs (46447, 50637-50655) make this very
unlikely. Fix: in PMEM mode, check head against tail before `redoPmemEndMbyte`.

### Minor observations

- Bad blocks are checked when a REDO file is opened, and never for `nodefail.dat`. A media error
  later gives SIGBUS and a node crash. Documented as not planned.
- `NoOfFragmentLogFiles` has no PMEM limit, but file numbers have 16 bits in the COMMIT
  back-reference (`PmemRedoFormat.hpp:350`), in the checksum suffix (237) and in `logLastPrepRef`.
  More than 65535 files (at least 256 GB per part) would alias. One check in the PMEM config
  rules closes it.

---

## 2. Hypotheses checked and refuted

**Fences and threads**
- *Watermark over another core's unfenced bytes.* No. `redoCopyOut` (`DblqhPmemRedo.cpp:701-779`)
  copies, fences, then moves the watermark, all under the lock. `redoCopyPageZero` (1034),
  `redoWriteLastFileSlot` (1113) and `redoPmemInitFile` (1093) fence themselves. `unlock_log_part`
  asserts `m_pmem_unfenced == 0` (`Dblqh.hpp:7345`).
- *Lazy COMPLETE copied but not fenced.* It stays in the DRAM log page until the next persist, or
  until a full page is copied out, which fences (`redoEndOfRecord`, 786).
- *Once-per-round fencing (X8.2) lets a signal out early.* `redoResumeParked` (880) persists each
  parked operation's part, under its lock, before the signal. A full park array persists at once
  (`DblqhMain.cpp:16139-16148`).
- *No mutex on the log part.* `m_use_mutex_for_log_parts` is false only when each part has one
  owner thread (`DblqhMain.cpp:13938-13950`).
- *A missed barrier.* Queued COMMIT (938-943), dirty write (14193-14201), `commitReqLab`
  (16130-16150) and GCP save (35638, 35752) all persist before the unlock or the signal.
- *CPU migration between store and fence.* A context switch has a locked operation on x86 and
  `dsb ish` or stronger in Linux arm64 `__switch_to`. From general knowledge, not from this repo.

**Bytes that change after they were copied**
- *Unit written twice in a lap.* Every persist closes the unit (`redoPadToUnit`, 800-819).
- *Page header rewritten.* Stored once, with the first copy of the page (`redoCopyPage`, 559-582).
- *FILLER of page 0 over the control area.* Its body is never stored; static_assert at
  `PmemRedoFormat.hpp:510`, `ndbrequire` at `DblqhPmemRedo.cpp:434` and 1043.

**End of log**
- *Record over two pages, the second lost.* Header and checksum are checked across the crossing
  (`PmemRedoScan.cpp:115-122`, 150-161).
- *Hole followed by valid records.* E is at the hole and [E, end of mbyte) is zeroed and drained.
  No persist crosses an mbyte (W2), so nothing valid lies further on.
- *Crash during that zeroing; two crashes in a row.* E stays the same (5212, 5217).
- *Crash during the backward zeroing of phase 4.* The slot still names the later file, and phase 3
  stops at H before any zeroed byte.
- *Record of an earlier lap.* The lap is in the page header and in the suffix.
- *Weak checksum.* 32 bits, one candidate position per restart and log part: 2^-32 each time.
- *E at a new mbyte with a stored header and no record.* The page is zeroed from its start (1399,
  2317) and the header is stored again.
- *Torn page 0 at a file switch.* The FD checksum fails, E is at page 0 after a NEXT_MBYTE, and
  the head goes back. (With a whole old page 0 instead: P1.)

**In-place rewrites and slots**
- *Torn RF_INVALIDATED.* An aligned 4-byte store outside the checksum (2288), flushed, and drained
  at the end of the round (`DblqhMain.cpp:41089-41094`) and in `redoPmemSrFourth` (2307). A crash
  before that repeats the same stores.
- *Torn slot.* A new seq always goes to the other slot. Two bad slots stop the node with a message
  (1296-1303).

**Platform**
- *Wrong feature bits.* clflushopt, clwb, movdir64b, AVX2 with XCR0, DCPOP and DCPODP are right
  (`NdbHW.cpp:559-596`), as is the MOVDIR64B encoding. ARM without DC CVAP is refused
  (`Ndbfs.cpp:426-439`).
- *Unknown persistence domain accepted.* Refused, also when no region is found
  (`RedoLogPaths.cpp:188-207`). `nodax` and `emulated` are hidden parameters, warned about by the
  management server (`ConfigInfo.cpp:4349-4356`) and at every start (`Ndbfs.cpp:486-496`).
- *File metadata not durable.* Files are fsynced after OM_INIT and before mapping
  (`AsyncFile.cpp:692`), and MAP_SYNC covers the rest.
- *XXH3 variants differ.* SSE2, AVX2 and NEON give the same value.

**Paths and limits**
- *Same path under two NUMA numbers:* harmless. *Two nodes on one path:* separated by
  `ndb_<id>_fs/` and by the node id in header and control area.
- *Overflow.* LSN is 64-bit, lap 32-bit. With files of at most 1 GB the page number fits 16 bits.
- *Reservation ignores FILLERs.* It counts them (`PmemRedoFormat.hpp:135-137`).

---

## 3. Documentation and comments

### Wrong

| Where | Problem | Replacement |
|---|---|---|
| `DblqhPmemRedo.cpp:1350-1355` | Says a page 0 of lap L after f is harmless. Not true for `findEnd` (P1) | Add: "In step D the scan can enter such a file, if a crash came after the NEXT_MBYTE of f and before the new page 0. It then accepts the old FD. redoTailHeadAtEnd() goes back to the NEXT_MBYTE in that case." (true once P1 is fixed) |
| `DblqhPmemRedo.cpp:2302-2304` | "so that a later restart finds no record after the head" | "so that a later restart finds no record after the head, except the FD and FILLER in page 0 of a later file, which is kept" |
| `step1_phases.md:1288-1292` | Decision 2 of phase 8c contradicts decision 10 of phase 6 (1018-1028) | Append: "The scan of step D can still enter that file, see decision 10 of phase 6" |
| `impl_step1_recovery_test.md`, S6.6, steps 1-5 | Order "zero, close, slot", without page 0 of later files | Name decision 10 and say what the kernel does |
| `NodeFailFile.hpp:311-313`; `impl_next_steps.md:1488-1490`; `node_fail_file.html:658` | "a path list given in another order compares each directory with itself" | "The id finds the count of a path in the file wherever it stands in the list. The file itself is looked for under the first path only, so the first path must not change without --initial." (until P3 is fixed) |
| `ConfigInfo.cpp:1032-1035` | Does not mention `nodefail.dat` | Add: "The node-failure file of DurableCommits lies under the first path; do not change the order without --initial" |
| `durable_commits_plan.md:532-533` | "It is a ring of records" | "It has two slots per node id, a start state and the dirty-shutdown count of each REDO path (DI-12, X6.7; `node_fail_file.html`)" |

### Stale

| Where | Problem | Replacement |
|---|---|---|
| `pmem_redo_design.md:3-4`, `pmem_redo_format.md:3-4`, `pmem_redo_recovery.md:3-4`, `pmem_redo_write_path.md:3`, `impl_step1_lqh_write.md:3`, `impl_step1_platform.md:3`, `implementation_plan.md:3` | "No code has been changed" | "Built; `step1_phases.md` says what was built and where it differs" |
| `pmem_redo_write_path.md:33-38`, table rows 4, 7, 8, 9, 10 (398-404), §4.3, §6.4 | COMPLETE is persisted (barrier K) and rule F has a barrier | Banner as in `pmem_redo_format.md:9-13`: "Plan revisions 14 and 15: rule F is dropped; the COMPLETE is written before the row is visible but not fenced, so every barrier K below is gone" |
| `pmem_redo_format.md` §4.4 (266-279), 250, W6, W7, R2, R8 | Restart generation, fresh mbyte after a restart, no last-file word | Mark "Rejected, see E10 and E12 of `pmem_redo_design.md`: the word is 0, writing resumes in the head page after zeroing, and two slots name the last file" |
| `DblqhPmemRedo.cpp:1431-1437` | "Step 1 reports it [...]; X6 makes the node stale" | "This only reports it. QMGR decides whether the node is stale, from the path records in nodefail.dat (X6.7), and only with durable commits on." |
| `durable_commits_plan.md:914-916` (§9, item 8) | The adaptive scheme is "the expected second iteration" | Built as X8.2, behind the test setting `__RedoLogPmemPersistScheme` |

### Unclear terms

- **"COMPLETE written, not fenced"** (plan 117-121, 681; comments in `DblqhPmemRedo.cpp:295-307`).
  A reader takes this as "in the CPU cache". Suggested: "The COMPLETE is written to the log page in
  DRAM. The next persist in its log part copies and fences it. Until then a crash of the process
  loses it too, not only a power loss."
- **"persisted" and "durable"** are used for two things. Suggested, once, in the design: "*Persisted*:
  copied to the mapping and fenced on this replica. *Durable*: persisted on every live replica, so
  that every allowed restart keeps it."
- **"head", "E" and "H".** Suggested: "E is the first position where phase 1 finds no valid record.
  H is where writing resumes. In a durable SR H = E, except after a crash in a file or mbyte
  switch. In an NR and in an SR without durable commits H is after COMPLETED_GCI(R), and [H, E) is
  zeroed."

---

## 4. Not covered

- Nothing was executed: no build, unit test, MTR, TLC or cluster. P1 and P2 should be reproduced with
  the tests above before the fix is taken.
- Real devices: how dirty-shutdown counts behave on NVDIMM and CXL, and eADR in practice.
- `AsyncFile.cpp` and `Ndbfs.cpp` outside the PMEM parts; `redoLogReader/pmem_reader.cpp`; the test
  parts of `ndb_pmem_region.cpp`; Windows.
- The commit protocol, phase 2 and the takeover, except where they wait for a persist.
