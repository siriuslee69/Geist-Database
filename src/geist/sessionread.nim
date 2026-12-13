## ---------------------------------------------------------------------
## Session read <- what an open database holds: counts, rows, ids, search
## ---------------------------------------------------------------------
##
##   log (every version)  --`rowid.LiveIndex`-->  live view  -->  these routines
##
## Nothing here changes a session. Writing and saving are ./sessioncore, which hands
## this module on; see ./session for how all the parts fit.

import runePragmas
import ./types
import ./rowid
import ./row
import ./store
import ./sessionopen

proc storageStats*(s: Session): StorageStats {.role: parser,
    tag: "appApi|db|read|status".} =
  ## s: session reporting what its column policy cost.
  ##
  ## Read this after a bulk load. A non-zero `truncated` means values were
  ## cut to fit a `colFixed` column carrying `opTruncate` -- legal, asked
  ## for, and invisible in the stored rows, so this is where it surfaces.
  ## `truncatedIn` names the columns responsible.
  result.rows = s.entries.rowCount
  result.truncated = s.entries.truncated + s.meta.truncated +
    s.journal.truncated
  result.externalised = s.entries.externalised + s.meta.externalised +
    s.journal.externalised
  result.truncatedIn = s.entries.truncatedIn

## ------------------------- reading the live view --------------------
##
## Two numbers, and they answer different questions:
##
##   entryCount   how many rows a CALLER has        <- the live view
##   logCount     how many rows are STORED          <- the append log
##
## They are equal until the first update or delete. After that the log
## keeps the superseded versions -- which is what a follower catching up
## needs -- and `compact` is what makes them equal again.

proc entryCount*(s: Session): uint32 {.role: parser, inline,
    tag: "appApi|db|read".} =
  ## s: session whose VISIBLE row count is returned: current versions,
  ## tombstones excluded.
  if not s.hasIdentity():
    return s.entries.rowCount
  result = s.live.liveCount()

proc logCount*(s: Session): uint32 {.role: parser, inline,
    tag: "appApi|db|read|status".} =
  ## s: session whose STORED row count is returned, superseded versions
  ## and tombstones included. The number `compact` reduces.
  result = s.entries.rowCount

proc livePosition*(s: Session, i: uint32): uint32 {.role: parser,
    tag: "appApi|db|read".} =
  ## s/i: the i-th visible row resolved to its position in the log.
  ## Identity-free databases pass positions straight through, because there
  ## the log IS the view.
  if not s.hasIdentity():
    return i
  if int(i) >= s.live.live.len:
    raise newException(IndexDefect,
      "row " & $i & " is out of range for " & $s.live.live.len & " rows")
  result = s.live.live[int(i)]

proc rowIds*(s: Session): seq[RowId] {.role: parser,
    tag: "appApi|db|read".} =
  ## s: the ids of every visible row, in view order -- what a caller
  ## iterates when it intends to `set` or `delete` afterwards.
  var
    i: int = 0
  if not s.hasIdentity():
    return @[]
  while i < s.live.order.len:
    if s.live.positionOf(s.live.order[i]) >= 0 and
        not s.entries.schema.rowFlagsOf(
          s.entries.rowBytesAt(uint32(s.live.positionOf(s.live.order[i])))
        ).isTombstone():
      result.add s.live.order[i]
    i = i + 1

proc get*[T: object](s: Session, i: uint32): T {.role: parser,
    tag: "appApi|db|read".} =
  ## s: session to read from.
  ## i: index into the VISIBLE rows, not into the log. Superseded versions
  ##   and tombstones are not addressable this way -- `get(0)` is the first
  ##   row a caller would say it has.
  result = objectAt[T](s.entries, s.livePosition(i))

proc rawRowAt*(s: Session, i: uint32): Row {.role: parser,
    tag: "appApi|db|read".} =
  ## s/i: one row of the LOG, by log position, exactly as stored. For
  ## replication and inspection: `get` is what an application wants.
  result = s.entries.rowAt(i)

proc byId*[T: object](s: Session, id: RowId): tuple[found: bool, value: T] {.
    role: parser, tag: "appApi|db|read".} =
  ## s/id: the newest version of one row.
  ## `found` is false for an id that never existed AND for one that was
  ## deleted: both mean the caller has nothing to show.
  var
    at: int = -1
  if not s.hasIdentity():
    return (false, default(T))
  at = s.live.positionOf(id)
  if at < 0:
    return (false, default(T))
  if s.entries.schema.rowFlagsOf(
      s.entries.rowBytesAt(uint32(at))).isTombstone():
    return (false, default(T))
  result = (true, objectAt[T](s.entries, uint32(at)))

proc idAt*(s: Session, i: uint32): RowId {.role: parser,
    tag: "appApi|db|read".} =
  ## s/i: the id of the i-th visible row, so a caller that found something
  ## by reading can name it when changing it.
  if not s.hasIdentity():
    return 0'u64
  result = s.entries.schema.rowIdOf(
    s.entries.rowBytesAt(s.livePosition(i)))

proc find*[T: object](s: Session, field, value: string): seq[T] {.
    role: parser, tag: "appApi|db|read".} =
  ## s: session to search.
  ## field: object field name.
  ## value: exact text match.
  ##
  ## Visible rows only: a search that returned superseded versions would
  ## hand back text the caller already replaced.
  var
    slot: int = -1
    i: uint32 = 0'u32
    at: uint32 = 0'u32
    n: uint32 = 0'u32
    raw: ByteSeq = @[]
  slot = s.entries.schema.slotIndex(field)
  if slot < 0:
    raise newException(ValueError, "no such field in schema: " & field)
  # Compare the field in place: resolving offsets and reading one column
  # avoids materialising an object per candidate row.
  n = s.entryCount()
  while i < n:
    at = s.livePosition(i)
    raw = s.entries.rowBytesAt(at)
    if s.entries.schema.textAt(raw, fieldOffsets(s.entries.schema, raw), slot,
        s.sidecarStore) == value:
      result.add objectAt[T](s.entries, at)
    i = i + 1

proc findIds*(s: Session, field, value: string): seq[RowId] {.role: parser,
    tag: "appApi|db|read".} =
  ## s/field/value: the same search, returning IDS instead of objects --
  ## the call to make when the next step is `set` or `delete`.
  var
    slot: int = -1
    i: uint32 = 0'u32
    at: uint32 = 0'u32
    n: uint32 = 0'u32
    raw: ByteSeq = @[]
  s.requireIdentity()
  slot = s.entries.schema.slotIndex(field)
  if slot < 0:
    raise newException(ValueError, "no such field in schema: " & field)
  n = s.entryCount()
  while i < n:
    at = s.livePosition(i)
    raw = s.entries.rowBytesAt(at)
    if s.entries.schema.textAt(raw, fieldOffsets(s.entries.schema, raw), slot,
        s.sidecarStore) == value:
      result.add s.entries.schema.rowIdOf(raw)
    i = i + 1
