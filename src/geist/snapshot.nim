## ---------------------------------------------------------------------
## Snapshot <- a save kept for good, with a message: like a commit in git
## ---------------------------------------------------------------------
##
##   S.snapshot("before the import")      keep the current save, numbered
##   snapshots(dir)                        the list: number, parent, time, hash, message
##   openSnapshot[T](dir, name, n)         read an old one (read-only)
##   diffRows(old, new)                    which rows came, changed, went
##
## On disk, beside the store:
##
##   <dir>/snapshots/log.txt               one line per snapshot (below)
##   <dir>/snapshots/<n>/                  the save's files and its `current`
##
##   log.txt, one line, tab between fields:
##   number | parent | unix ms | BLAKE3 of the data file (hex) | message
##
## A save never changes a file it wrote: the next save writes a new generation
## and only then removes the old one (sessioncore.save). So a snapshot can be a
## HARD LINK to the save's files: it costs no room until the store moves on, and
## then exactly one copy of the old save. Where links do not work (another
## drive, some Windows folders) the files are copied.
##
## Def. 1 (parent): the snapshot before it, 0 for the first. One line, no
##   branches: Geist keeps a history, a version-control program built on it
##   (a Nim git, for Wald) keeps its own branch names and points them at numbers.

import std/[os, strutils, tables, times]

import runePragmas
import tyr/hashes/blake3/blake3
import ./durable
import ./keys
import ./config
import ./types
import ./session
import ./folder
import protocols/io/le_bytes
import protocols/containers/answer

const
  snapshotFolder* = "snapshots"
  snapshotLog = "log.txt"

type
  Snapshot* {.role: preparedData, tag: "backup|types",
      expectedCount: [0, -1], lifeCycle: lcJob.} = object
    ## One line of log.txt.
    number*: int
    parent*: int
    atMs*: int64
    dataHash*: string
    message*: string

  RowDiff* {.role: preparedData, tag: "backup|types".} = object
    ## What changed between two saves, by row id.
    added*: seq[RowId]
    changed*: seq[RowId]
    removed*: seq[RowId]

proc snapshotDir*(baseDir: string, n: int): string {.role: helper, inline,
    tag: "appApi|backup".} =
  ## baseDir/n: where snapshot n of the store in baseDir lives.
  result = baseDir / snapshotFolder / $n

proc parseLine(line: string): tuple[ok: bool, s: Snapshot] {.role: parser.} =
  ## line: one line of log.txt; a damaged line is skipped, not fatal.
  var
    F: seq[string] = line.split('\t', 4)
  if F.len != 5:
    return
  try:
    result = (true, Snapshot(number: parseInt(F[0]), parent: parseInt(F[1]),
      atMs: parseBiggestInt(F[2]), dataHash: F[3], message: F[4]))
  except ValueError:
    result = (false, Snapshot())

proc snapshots*(baseDir: string): seq[Snapshot] {.role: dataFetcher,
    tag: "appApi|backup|read".} =
  ## baseDir: the store. Oldest first.
  var
    path: string = baseDir / snapshotFolder / snapshotLog
    one: tuple[ok: bool, s: Snapshot] = (false, Snapshot())
  if not fileExists(path):
    return
  for line in readFile(path).splitLines():
    one = parseLine(line)
    if one.ok:
      result.add(one.s)

proc linkOrCopy(src, dst: string) {.role: dataWriter, inline.} =
  ## src/dst: a hard link when the drive allows it, else a copy.
  try:
    createHardlink(src, dst)
  except OSError:
    copyFile(src, dst)

proc snapshot*(S: var Session, message: string): Answer[Snapshot] {.role: orchestrator,
    tag: "appApi|backup|storageIo|write".} =
  ## S: the store; saved first when something waits. message: why, one line.
  var
    saved: Outcome = (true, "")
    L: seq[Snapshot] = snapshots(S.baseDir)
    s: Snapshot = default(Snapshot)
    dir: string = ""
    log: string = ""
  if S.dirty:
    saved = S.save()
  else:
    saved = S.waitSaved()
  if not saved.ok:
    return failed("cannot save before the snapshot: " & saved.err)
  s.number = if L.len > 0: L[^1].number + 1 else: 1
  s.parent = if L.len > 0: L[^1].number else: 0
  s.atMs = getTime().toUnix() * 1000 + int64(getTime().nanosecond div 1_000_000)
  s.message = message.replace("\n", " ").replace("\t", " ")
  dir = snapshotDir(S.baseDir, s.number)
  try:
    createDir(dir)
    for a in S.artifactSet():
      linkOrCopy(a, dir / extractFilename(a))
    # The change file goes on growing, so it is copied, never linked.
    if S.tail.bytes > 0:
      copyFile(S.tail.id.path, dir / extractFilename(S.tail.id.path))
    copyFile(manifestPath(S.baseDir), dir / manifestName)
    for f in folderFilesOf(S.baseDir, S.baseName):
      copyFile(f, dir / extractFilename(f))
    s.dataHash = hexOf(blake3Hash(stringToBytes(readFile(S.dataPath())) &
      (if S.tail.bytes > 0: S.tail.link else: @[]), 32))
  except CatchableError as e:
    return failed("snapshot failed: " & e.msg)
  log = if fileExists(S.baseDir / snapshotFolder / snapshotLog):
    readFile(S.baseDir / snapshotFolder / snapshotLog) else: ""
  log.add($s.number & "\t" & $s.parent & "\t" & $s.atMs & "\t" & s.dataHash & "\t" &
    s.message & "\n")
  saved = replaceDurable(S.baseDir / snapshotFolder / snapshotLog, log)
  if not saved.ok:
    return failed(saved.err)
  result = answer(s)

proc openSnapshot*[T: object](baseDir, baseName: string, n: int,
    c: GeistConfig = appConfig(), password: string = ""): Session {.
    role: orchestrator, tag: "appApi|backup|read".} =
  ## baseDir/baseName: the store. n: the snapshot. Opened read-only: an old
  ## save is looked at, never written to.
  result = openSession[T](snapshotDir(baseDir, n), baseName, c, password,
    readOnly = true)

proc rowsById(S: Session): Table[RowId, seq[uint8]] {.role: parser.} =
  ## S: every visible row, by id.
  var
    i: uint32 = 0
  result = initTable[RowId, seq[uint8]]()
  while i < S.entryCount():
    result[S.idAt(i)] = S.visibleRow(i).data
    i = i + 1

proc diffRows*(a, b: Session): RowDiff {.role: parser,
    tag: "appApi|backup|read".} =
  ## a/b: an older and a newer save of one store (rows need ids).
  var
    A: Table[RowId, seq[uint8]] = rowsById(a)
    B: Table[RowId, seq[uint8]] = rowsById(b)
  for id, row in B:
    if not A.hasKey(id):
      result.added.add(id)
    elif A[id] != row:
      result.changed.add(id)
  for id in A.keys:
    if not B.hasKey(id):
      result.removed.add(id)
