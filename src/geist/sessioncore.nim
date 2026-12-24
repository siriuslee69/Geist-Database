## ---------------------------------------------------------------------
## Session core <- put / set / delete, save, compact, close
## ---------------------------------------------------------------------
##
## Opening and the Session type are ./sessionopen, reading is ./sessionread; both are
## re-exported here. See ./session for how all the parts fit.

import std/[os, sets, strutils, times]


import runePragmas
import ./types
import ./format
import ./lease
import ./rowid
import ./row
import ./store
import ./config
import ./backup
import ./keys
import ./sidecar
import ./changefile
import ./savejob
import ./transpose
import ./sessionopen
import ./sessionread
import protocols/containers/answer
import protocols/threads/errand

export sessionopen, sessionread

proc save*(S: var Session, whole: bool = false): Outcome {.role: orchestrator,
    tag: "appApi|db|orchestrator|storageIo|write".}
proc saveSoon*(S: var Session): Outcome {.role: orchestrator,
    tag: "appApi|db|orchestrator|storageIo|write".}
proc collectSave(S: var Session): Outcome {.role: orchestrator,
    tag: "db|orchestrator|storageIo|write".}
  ## Forward-declared: the write policy below has to be reachable from
  ## `put`, and it decides by calling these.

proc flushDue*(s: Session): bool {.role: parser,
    tag: "appApi|db|status".} =
  ## s: session asked whether its configuration wants a flush right now.
  ## Pure, so a caller driving `wmInterval` from its own event loop can ask
  ## without writing anything.
  case s.config.writeMode
  of wmManual, wmVolatile:
    result = false
  of wmOnChange:
    result = s.dirty
  of wmInterval:
    result = s.dirty and (uint64(getTime().toUnix()) - s.lastSaveAt >=
        uint64(s.config.writeIntervalSeconds) or
      (s.config.writeEveryRows > 0'u32 and s.pendingRows >= s.config.writeEveryRows) or
      (s.config.writeEveryBytes > 0'u64 and s.pendingBytes >= s.config.writeEveryBytes))

proc maybeFlush*(S: var Session): Outcome {.
    role: orchestrator, tag: "appApi|db|storageIo|write".} =
  ## S: session flushed if and only if `writeMode` says so.
  ##
  ## Called after every mutation, and safe to call from a timer as well: nothing
  ## watches the clock, so an idle `wmInterval` database flushes on its next write
  ## rather than on the second it came due. A caller that needs the wall-clock
  ## guarantee calls this on a tick.
  ##
  ##   wmOnChange   the put waits: it says "saved" and means it
  ##   wmInterval   the save runs beside the session (config.background). When one
  ##                went wrong, the next call of this says so.
  if S.run != nil and S.run.isOver():
    S.collectSave().orReturn
  if not S.flushDue():
    return succeeded()
  result = if S.config.writeMode == wmInterval and S.config.background: S.saveSoon()
           else: S.save()

proc writeRefusal*(s: Session): string {.role: helper,
    tag: "appApi|db|status".} =
  ## s: read-only session explaining ITSELF, because "read-only" alone does
  ## not tell an operator whether to close another window or fix their code.
  if s.leaseHolder.len > 0:
    result = "session is read-only: " & s.leaseHolder
  else:
    result = "session is read-only"

proc appendPacked*(S: var Session, A: openArray[uint8], id: RowId,
    flags: uint64, kind: ChangeKind): uint32 {.role: dataWriter,
    tag: "db|store|write".} =
  ## S: session receiving one already-packed row.
  ## A: the row bytes.
  ## id/flags: its identity, for the live view and the changefeed.
  ## kind: what this append MEANS to a follower.
  ##
  ## Every write in the session funnels through here -- typed, dynamic,
  ## update, delete and rows arriving from a peer -- so the log, the live
  ## view and the changefeed can never be updated by three paths that
  ## disagree.
  if S.readOnly:
    raise newException(IOError, S.writeRefusal())
  result = S.entries.addRowBytes(A)
  if id != 0'u64:
    S.live.noteAppend(S.entries, id, flags, result)
  S.dirty = true
  S.pendingRows = S.pendingRows + 1'u32
  S.pendingBytes = S.pendingBytes + uint64(A.len)
  S.backupState.noteWrite()
  S.noteChange(crEntry, result, kind, id)

proc packFor[T: object](S: var Session, x: T, id: RowId,
    flags: uint64): ByteSeq {.role: encryptor,
    tag: "db|store|write".} =
  ## S/x/id/flags: one object packed against the entry schema, with its
  ## identity columns filled in. Raises on a column policy violation, which
  ## is the caller's data being wrong rather than a defect here.
  var
    built: BuiltRow = default(BuiltRow)
    i: int = 0
  built = toRowBytes(x, S.entries.schema, S.sidecarStore, id, flags)
  if built.err.len > 0:
    raise newException(ValueError, built.err)
  S.entries.truncated = S.entries.truncated + built.truncated
  S.entries.externalised = S.entries.externalised + built.externalised
  while i < built.truncatedIn.len:
    if not (built.truncatedIn[i] in S.entries.truncatedIn):
      S.entries.truncatedIn.add built.truncatedIn[i]
    i = i + 1
  result = built.data

proc nextRowId(S: var Session): RowId {.role: actor,
    tag: "db|write".} =
  ## S: session allocating the next never-used identity. Zero when the
  ## database stores no identity, which is what tells the writers to skip
  ## the live view entirely.
  if not S.hasIdentity():
    return 0'u64
  result = S.live.freshRowId()

proc put*[T: object](S: var Session, x: T): RowId {.role: orchestrator,
    tag: "appApi|db|orchestrator|store|write",
    discardable.} =
  ## S: open session.
  ## x: object appended, then flushed if `writeMode` calls for it. A failed
  ##   automatic flush raises: the row is in memory either way, but a caller
  ##   who asked for durability per write must not be told it succeeded.
  ##
  ## Returns the row's ID, not its position. A position stops meaning the
  ## same row as soon as anything is replaced or removed; an id does not,
  ## which is what makes it the thing worth handing back.
  result = S.nextRowId()
  discard S.appendPacked(S.packFor(x, result, 0'u64), result, 0'u64, ckAdded)
  S.maybeFlush().orRaise(IOError)

proc put*[T: object](S: var Session, A: openArray[T]): seq[RowId] {.
    role: orchestrator, tag: "appApi|db|orchestrator|store|write", discardable.} =
  ## S: open session.
  ## A: objects appended in order, then flushed ONCE. Under `wmOnChange`
  ##   that is the difference between one whole-file rewrite and `A.len` of
  ##   them; the batch is still atomic from a reader's point of view,
  ##   because a reader only ever sees a committed generation.
  var
    i: int = 0
    id: RowId = 0'u64
  while i < A.len:
    id = S.nextRowId()
    discard S.appendPacked(S.packFor(A[i], id, 0'u64), id, 0'u64, ckAdded)
    result.add id
    i = i + 1
  S.maybeFlush().orRaise(IOError)

proc editFlags*(S: Session, id: RowId, removed: bool = false): uint64 {.role: parser,
    tag: "appApi|db|write".} =
  ## S/id: the `__flags` a change of this row made HERE is stored with: one version
  ## above the one held (./rowid, `flagsAfter`). 0 for a row nobody holds yet.
  ## removed: the change is a delete.
  var
    at: int = S.live.positionOf(id)
  if at >= 0:
    result = flagsAfter(S.entries.schema.rowFlagsOf(S.entries.rowBytesAt(uint32(at))),
      S.live.nodeTag, removed)

proc set*[T: object](S: var Session, id: RowId, x: T): bool {.
    role: orchestrator, tag: "appApi|db|orchestrator|store|write", discardable.} =
  ## S: open session.
  ## id: the row being replaced.
  ## x: its new contents.
  ##
  ## Appends a NEW version rather than editing the stored one. Returns
  ## false for an id that was never allocated -- a typo must not silently
  ## create a row, because the caller believes it is editing one.
  ##
  ## Replacing a deleted row revives it: the tombstone is just the previous
  ## version, and a later version supersedes it like any other.
  var
    flags: uint64 = 0'u64
  S.requireIdentity()
  if S.live.positionOf(id) < 0:
    return false
  flags = S.editFlags(id)
  discard S.appendPacked(S.packFor(x, id, flags), id, flags, ckUpdated)
  S.maybeFlush().orRaise(IOError)
  result = true

proc delete*(S: var Session, id: RowId): bool {.role: orchestrator,
    tag: "appApi|db|orchestrator|store|write",
    discardable.} =
  ## S: open session.
  ## id: the row being removed.
  ##
  ## Appends a TOMBSTONE: an empty row carrying the id and the removal bit.
  ## The rows before it stay in the log, so a follower that is behind can
  ## still be told what happened, and `compact` is what actually reclaims
  ## the space.
  ##
  ## Returns false for an unknown id, and for one already deleted -- both
  ## mean "there was nothing here to remove", and appending a second
  ## tombstone would only grow the log.
  var
    at: int = -1
    flags: uint64 = 0'u64
  S.requireIdentity()
  at = S.live.positionOf(id)
  if at < 0:
    return false
  if S.entries.schema.rowFlagsOf(S.entries.rowBytesAt(uint32(at))).isTombstone():
    return false
  flags = S.editFlags(id, removed = true)
  discard S.appendPacked(
    tombstoneRow(S.entries.schema, id, flags, S.sidecarStore), id,
    flags, ckDeleted)
  S.maybeFlush().orRaise(IOError)
  result = true

proc putRow*(S: var Session, r: Row): RowId {.role: dataWriter,
    tag: "appApi|db|store|write", discardable.} =
  ## S: open session.
  ## r: a row already built against `S.entries.schema` -- the path a
  ## schema-driven tool uses when it has no compile-time object type. A row from a
  ## peer goes through `applyRow` (./replicate).
  ##
  ## The row's OWN identity columns are honoured. A row that replaces another is
  ## built with `flags = editFlags(id)`; with older flags it is refused, because every
  ## other copy would drop it as out of date.
  ##
  ## Dense and varying schemas are both accepted: a row is self-contained,
  ## so the only thing it must agree with is the schema it was packed
  ## against. `buildRow` in dynamic.nim produces exactly that.
  var
    ident: tuple[id: RowId, flags: uint64] = (default(RowId), 0'u64)
    kind: ChangeKind = ckAdded
  if S.readOnly:
    raise newException(IOError, S.writeRefusal())
  # Check the SHAPE before reading anything out of it. This is the boundary
  # a hand-built row and a row from a peer both cross.
  validateRow(S.entries.schema, r.data).orRaise(ValueError, "this row does not fit the schema: ")
  ident = S.entries.schema.identityOf(r.data)
  if S.hasIdentity() and ident.id == 0'u64:
    raise newException(ValueError,
      "this database gives every row an identity, but the row offered " &
      "carries id 0. Build it with buildRow(schema, values, store, id) " &
      "using the id from nextIdFor, or use put[T].")
  if ident.id != 0'u64 and S.live.positionOf(ident.id) >= 0:
    if ident.flags.versionOf() < S.editFlags(ident.id).versionOf():
      raise newException(ValueError, "row " & $ident.id & " is held already in this version " &
        "or a newer one. Build the change with flags = editFlags(id)")
    kind = if ident.flags.isTombstone(): ckDeleted else: ckUpdated
  elif ident.flags.isTombstone():
    kind = ckDeleted
  result = ident.id
  discard S.appendPacked(r.data, ident.id, ident.flags, kind)
  S.maybeFlush().orRaise(IOError)

proc nextIdFor*(S: var Session): RowId {.role: actor,
    tag: "appApi|db|write".} =
  ## S: session handing out the id a schema-driven caller should stamp into
  ## the row it is about to build. Not consumed until that row is stored,
  ## so asking twice without storing gives the same answer.
  result = S.nextRowId()

proc compact*(S: var Session, forgetDeletes: bool = false): Answer[uint32] {.
    role: orchestrator, tag: "appApi|db|orchestrator|storageIo|write".} =
  ## S: session whose log is rewritten to hold only what is visible.
  ##
  ##   before  id1 v1 | id2 v1 | id1 v2 | id3 v1 | id3 tombstone
  ##   after   id2 v1 | id1 v2 | id3 tombstone
  ##
  ## forgetDeletes: tombstones go as well. Only for a store that no other machine
  ##   holds a copy of. A tombstone is an empty row with an id, and it is the only
  ##   thing that says "deleted": a copy that was away while it existed keeps the row
  ##   for ever without it, and hands it back on the next sync.
  ##
  ## Ids and their contents survive; superseded versions do not. That is the
  ## trade: the space comes back, and a follower that had not caught up can no
  ## longer be told what it missed row by row -- it has to take the whole log again.
  ##
  ## The allocator does NOT go backwards, even though the largest stored id
  ## may just have been removed. See the watermark note above.
  var
    fresh: ClusterBuild = default(ClusterBuild)
    i: int = 0
    keep: RowId = 0'u64
    at: uint32 = 0'u32
    before: uint32 = 0'u32
  if S.readOnly:
    return failed(S.writeRefusal())
  S.collectSave().orReturn
  if not S.hasIdentity():
    return failed("compaction needs row identity: without it every row is live and " &
      "there is nothing superseded to reclaim")
  before = S.entries.rowCount
  keep = S.live.nextCounter
  fresh = initClusterBuild(crEntry, cmAppend, S.entries.schema,
    S.sidecarStore, S.entries.schemaId, S.config.chainHash,
    S.config.treeHash)
  while i < S.live.order.len:
    at = uint32(S.live.positionOf(S.live.order[i]))
    if not forgetDeletes or
        not S.entries.schema.rowFlagsOf(S.entries.rowBytesAt(at)).isTombstone():
      fresh.addRowBytes(S.entries.rowBytesAt(at))
    i = i + 1
  S.entries = fresh
  S.indexLive()
  if S.live.nextCounter < keep:
    S.live.nextCounter = keep
  # Positions now mean different rows. Anyone following by position has to
  # be told, and this is the only thing that tells them.
  S.logEpoch = S.logEpoch + 1'u64
  S.onDisk.rewritten = true
  S.dirty = true
  result.value = before - S.entries.rowCount
  result.ok = true


proc transposeDue(S: Session): bool {.role: parser,
    tag: "db|status".} =
  ## S: whether this save should rebuild the column copy.
  ##
  ## `tmInterval` measures from the copy's own modification time rather
  ## than from a counter on the session. A counter would restart every
  ## time the process did, and the file already knows when it was written.
  var
    found: tuple[path: string, generation: uint64] = ("", 0'u64)
    age: int64 = 0
  case S.config.transpose
  of tmNone, tmManual:
    return false
  of tmOnSave:
    return true
  of tmInterval:
    found = existingTransposed(S.baseDir, S.baseName)
    if found.path.len == 0:
      return true
    try:
      age = getTime().toUnix() -
        getLastModificationTime(found.path).toUnix()
    except CatchableError:
      return true
    result = age >= int64(S.config.transposeEverySeconds)

proc writeTransposedNow*(S: Session,
    generation: uint64): Outcome {.role: orchestrator,
    tag: "db|storageIo|write".} =
  ## S/generation: build the column copy for one generation and drop the
  ## copies of every other. Old ones are not kept: nobody reads a stale
  ## column file, because a reader asks whether it is current first.
  result = writeTransposed(transposedPath(S.baseDir, S.baseName, generation),
    S.entries, generation)
  if result.ok:
    retireTransposed(S.baseDir, S.baseName, generation)

## ------------------------------ saving -------------------------------
##
##                      ┌ save       plan ─▶ write here ─▶ adopt       waits
##   rows in memory ────┤
##                      └ saveSoon   plan ─▶ write there … adopt later  does not wait
##
## Def. (what a save writes). The change file gets the rows added since the last save.
## A whole save (savejob.nim) happens instead when one of these is true:
##
##   the store's file is smaller than `appendFrom`, so writing it whole costs no more
##   the change file would grow larger than the store's file
##   rows were moved (`compact`), or the password or the key set changed
##   a column copy is due, or a backup that has waited a day

const
  backupWaits = 24 * 60 * 60
    ## Seconds. Backups are copies of whole files, so they come with whole saves. A due
    ## one asks for a whole save only when the last is older than this.
  leaseEvery = 30
    ## Seconds between two signs of life in the lock file (lease.nim, 120 to be stale).

proc newBytes(C: ClusterBuild, saved: uint32): int {.role: math, inline.} =
  ## C/saved: bytes of the rows from position `saved` on.
  if saved < C.rowCount:
    result = C.rows.len - C.rowSpan(saved).at

proc needsWhole(S: Session): bool {.role: parser, tag: "db|status".} =
  ## S: see the definition above.
  var
    now: int64 = getTime().toUnix()
    added: int64 = S.tail.bytes +
      int64(newBytes(S.entries, S.onDisk.rows[entries])) +
      int64(newBytes(S.journal, S.onDisk.rows[journal]))
  result = S.config.appendFrom < 0 or S.tail.id.path.len == 0 or
    S.onDisk.bytes < S.config.appendFrom or added > S.onDisk.bytes or
    S.onDisk.rewritten or S.tail.broken or S.recoveredFrom != 0'u64 or
    S.onDisk.rows[meta] != S.meta.rowCount or
    S.onDisk.password != S.password or S.onDisk.keys != S.keySet.records.len or
    S.transposeDue() or
    (now - S.onDisk.since > backupWaits and
      shouldBackup(S.backupPolicy, S.backupState, now).yes)

proc planChange(S: Session, p: var SavePlan, i: int, C: ClusterBuild) {.
    role: truthBuilder, tag: "db".} =
  ## p: gains one record with the rows of cluster i that are not on the disk yet.
  var
    first: uint32 = S.onDisk.rows[i]
    lens: seq[uint32] = newSeqOfCap[uint32](int(C.rowCount - min(first, C.rowCount)))
    seals: bool = S.encrypted and (i == entries or S.config.sealJournal)
  if first >= C.rowCount:
    return
  for r in first ..< C.rowCount:
    lens.add uint32(C.rowSpan(r).len)
  p.records.add newRecord(savedRoles[i], first, lens,
    C.rows.toOpenArray(C.rowSpan(first).at, C.rows.len - 1), uint64(S.live.nextCounter))
  p.ciphers.add(if seals: S.config.cipher else: ckNone)

proc planSave(S: var Session, whole: bool): SavePlan {.role: truthBuilder,
    tag: "db|orchestrator".} =
  ## S: nothing is being saved now. whole: asked for by the caller.
  ## The plan holds copies: the session keeps its rows in plaintext, and keeps on
  ## taking new ones while the plan is written.
  if whole or S.needsWhole():
    # The allocator's position travels with the data, so a reopened database
    # never hands out an id that a peer has already seen retired.
    S.stampMetaCounters()
    result.whole = true
    result.C = [S.meta, S.journal, S.entries]
    for c in result.C.mitems:
      # Its list of unsaved payloads belongs to this thread.
      c.store = SidecarStore()
    result.L = [S.metaLedger, S.journalLedger, S.ledger]
  else:
    S.planChange(result, journal, S.journal)
    S.planChange(result, entries, S.entries)
    result.changes = S.tail
  result.upTo = [S.meta.rowCount, S.journal.rowCount, S.entries.rowCount]
  result.baseDir = S.baseDir
  result.baseName = S.baseName
  result.generation = S.generation
  result.config = S.config
  result.encrypted = S.encrypted
  result.password = S.password
  if S.encrypted:
    result.keys = S.keySet.clone()
  result.policy = S.backupPolicy
  result.backup = S.backupState
  result.stems = S.backupStems()
  if S.sidecarStore.unsaved != nil:
    for path in S.sidecarStore.unsaved[]:
      result.payloads.add path
  result.lease = S.writeLease
  result.leaseDue = getTime().toUnix() - S.writeLease.info.at >= leaseEvery
  S.dirty = false
  S.pendingRows = 0'u32
  S.pendingBytes = 0'u64

proc adoptPlan(S: var Session, p: var SavePlan): Outcome {.role: truthBuilder,
    tag: "db|orchestrator".} =
  ## S: learns what the files hold now. p: written, well or not.
  ## The ledgers are taken over in any case: their epochs were used, and one that is
  ## used twice would seal two texts with one key.
  result = p.outcome
  if p.whole:
    S.metaLedger = move(p.L[meta])
    S.journalLedger = move(p.L[journal])
    S.ledger = move(p.L[entries])
    S.backupState.lastBackupAt = p.backup.lastBackupAt
    if p.backup.writesSinceBackup == 0'u32:
      S.backupState.writesSinceBackup = 0'u32
    if p.encrypted:
      S.keySet.sealing = move(p.keys.sealing)
  else:
    S.tail = p.changes
  if p.leaseDue:
    S.writeLease.info.at = p.lease.info.at
  S.mirrorError = p.mirrorError
  if not p.published and not result.ok:
    S.dirty = true
    S.pendingRows = S.pendingRows + (p.upTo[entries] - min(p.upTo[entries],
      S.onDisk.rows[entries]))
    return
  for path in p.payloads:
    S.sidecarStore.unsaved[].excl(path)
  if p.whole:
    S.generation = p.generation + 1'u64
    S.recoveredFrom = 0'u64
    S.noteOnDisk()
    S.tail = writerAt(changeIdOf(S.dataPath(), S.baseName).orReturn, ChangeFile())
    S.onDisk.password = p.password
    S.onDisk.keys = p.keys.records.len
  S.onDisk.rows = p.upTo
  S.lastSaveAt = uint64(getTime().toUnix())
  # The column copy is written AFTER the generation is published, and its
  # failure does not fail the save: the rows are on disk either way, and a
  # save reported as failed would send a caller looking for lost data
  # rather than for a full disk. A copy that did not get written is stale,
  # which is a state the freshness check already has a name for.
  if p.whole and S.transposeDue():
    discard S.writeTransposedNow(S.generation)

proc collectSave(S: var Session): Outcome =
  ## S: the save that runs beside it, if there is one, is waited for and adopted.
  var run: SaveRun = S.run
  if run == nil:
    return succeeded()
  S.run = nil
  discard run.finish()
  result = S.adoptPlan(run.bag)

proc save*(S: var Session, whole: bool = false): Outcome =
  ## S: everything in it is on the disk when this returns ok.
  ## whole: write the whole store anew even if appending would do.
  ##
  ## An EXPLICIT save always writes, whatever `writeMode` says -- including
  ## `wmVolatile`. The mode governs what happens on its own; a caller who
  ## asks in so many words is answered.
  var p: SavePlan = default(SavePlan)
  if S.readOnly:
    return failed(S.writeRefusal())
  # One that went wrong is made good here: its rows still count as unsaved.
  discard S.collectSave()
  S.again = false
  p = S.planSave(whole)
  runSave(p)
  result = S.adoptPlan(p)

proc saveSoon*(S: var Session): Outcome =
  ## S: a save of everything in it starts beside it, and this returns at once. Rows can
  ## be put and read meanwhile. ok says only that it started; `waitSaved` says how it
  ## ended. When one is running already, the next one follows it and takes all rows that
  ## came in between: many small saves become one.
  if S.readOnly:
    return failed(S.writeRefusal())
  if S.run != nil and not S.run.isOver():
    S.again = true
    return succeeded()
  S.collectSave().orReturn
  S.again = false
  if S.dirty:
    S.run = startSave(S.planSave(false))
  result = succeeded()

proc saving*(S: Session): bool {.role: parser, tag: "appApi|db|status".} =
  ## S: is a save running beside it at this moment? Never waits.
  result = S.run != nil and not S.run.isOver()

proc waitSaved*(S: var Session): Outcome {.role: orchestrator,
    tag: "appApi|db|orchestrator|storageIo|write".} =
  ## S: comes back when every `saveSoon` so far is on the disk, or with why not.
  S.collectSave().orReturn
  if S.again:
    return S.save()
  result = succeeded()

proc checkpoint*(S: var Session, message: string = "checkpoint"): uint32 {.
    role: actor, tag: "appApi|db|stateController|sync|write", discardable.} =
  ## S: session whose journal receives a hash-chained checkpoint row.
  ## message: human-readable reason.
  var
    r: Record = default(Record)
  if not S.config.keepHistory:
    raise newException(ValueError,
      S.config.name & " configuration disables history")
  r.kind = rkCheckpoint
  r.at = uint64(getTime().toUnix())
  r.label = message
  r.parentHash = S.journal.chainHash
  result = S.journal.addRow(r)
  S.dirty = true
  S.noteChange(crJournal, result)
  S.maybeFlush().orRaise(IOError)

proc close*(S: var Session) {.role: actor,
    tag: "appApi|db|lifecycle|stateController|storageIo".} =
  ## S: session persisted if dirty, then cleared from memory.
  ##
  ## `wmVolatile` DISCARDS instead. That is the whole meaning of the mode:
  ## a database that exists only while the process does. A caller who wants
  ## the rows kept calls `save` before closing, and gets them.
  ##
  ## The write lease is released LAST and unconditionally: a save that fails
  ## must still let the next process in, or one bad write locks the database
  ## until somebody deletes a file by hand.
  var
    written: Outcome = (true, "")
  try:
    # A failed one leaves its rows unsaved, so the save below tries them again.
    discard S.collectSave()
    if S.dirty and not S.readOnly and S.config.writeMode != wmVolatile:
      written = S.save()
    if not written.ok:
      raise newException(IOError, written.err)
  finally:
    S.writeLease.releaseLease()
  S.entries = ClusterBuild()
  S.meta = ClusterBuild()
  S.journal = ClusterBuild()
  S.keySet = KeySet()

proc restoreSlot*(S: var Session, slot: int): Outcome {.
    role: orchestrator, tag: "appApi|backup|db|orchestrator|storageIo|write".} =
  ## S: session whose database is replaced by one of its backup slots.
  ## slot: 1 is the most recent copy.
  ##
  ## A restore publishes the backed-up bytes as a NEW generation, through
  ## exactly the protocol a save uses: write, verify, then rename the
  ## manifest. So a restore that fails half way leaves the current database
  ## untouched, and a reader mid-read keeps reading a complete file.
  ##
  ##   .b2 (the bytes)  ->  .gN+1  ->  verify  ->  manifest  ->  live
  ##
  ## The session must be REOPENED afterwards: the rows in memory are the
  ## ones just replaced.
  var
    stems: seq[string] = @[]
    src: seq[string] = @[]
    next: uint64 = 0'u64
    staging: Generation = default(Generation)
    dst: seq[string] = @[]
    i: int = 0
    step: Outcome = (false, "")
  if S.readOnly:
    return failed(S.writeRefusal())
  discard S.collectSave()
  stems = S.backupStems()
  src = restorePaths(stems, slot)
  while i < src.len:
    if not fileExists(src[i]):
      return failed("cannot restore: missing " & src[i])
    i = i + 1
  next = S.generation + 1'u64
  staging = generationPaths(S.baseDir, S.baseName, next)
  dst = @[staging.dataPath]
  if S.encrypted:
    dst.add staging.keyPath
    dst.add staging.ledgerPath
  if dst.len != src.len:
    return failed("backup slot " & $slot & " has " & $src.len &
      " artifacts but this database needs " & $dst.len)
  try:
    i = 0
    while i < src.len:
      copyFile(src[i], dst[i])
      i = i + 1
    # The copied file still declares the generation it was written under.
    step = stampGeneration(staging.dataPath, next)
  except CatchableError as exc:
    step = (false, exc.msg)
  publishGeneration(S.baseDir, S.baseName, S.generation, S.encrypted, step).orReturn
  S.generation = next
  S.onDisk.rewritten = true
  S.dirty = false
  result = succeeded()

