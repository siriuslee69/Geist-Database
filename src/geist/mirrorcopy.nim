## ---------------------------------------------------------------------
## Mirror copy <- every save, a second time, into another folder
## ---------------------------------------------------------------------
##
##   save:  write generation N here ──▶ publish here ──▶ copyToMirrors
##
##   in each mirror folder M, for store "notes":
##     1. M/notes/<the generation's files>      new names, nobody reads them yet
##     2. M/notes/current                       switched last: now the copy is N
##     3. M/notes/<older generations' files>    removed
##
##   a save that only adds rows (changefile.nim) adds the same bytes to the mirror's
##   own change file, when the mirror holds this very generation. Else it is copied
##   from the start, as above.
##
## A crash in 1 leaves the mirror at N-1, whole. A crash after 2 leaves an extra
## old file that the next save removes. So a mirror is always a store that opens:
## point `openGeist` at M/notes and it reads the last copied save.
##
## Def. 1 (unplugged): a mirror folder that is not there is NOT created -- it is a
##   drive that is not plugged in, and writing into the empty mount point would
##   fill the system disk. The save says so in `mirrorError`.

import std/[os, strutils]

import runePragmas
import ./durable
import ./types
import ./store
import ./keys
import ./folder
import protocols/containers/answer

proc oldGeneration(name, baseName: string, keep: openArray[string]): bool {.
    role: parser, inline.} =
  ## name/baseName/keep: a file of this store that the new copy does not use.
  result = name.startsWith(baseName & ".") and name notin keep and
    not name.endsWith(".tmp")

proc copyOne(dir: string, A: openArray[string], baseDir: string): Outcome {.role: dataWriter.} =
  ## dir/A/baseDir: Def. 1-3 for one mirror folder.
  var
    names: seq[string] = @[]
    gone: seq[string] = @[]
    data: string = ""
  for a in A:
    names.add(extractFilename(a))
    data = readFile(a)
    writeDurable(dir / extractFilename(a), data.toOpenArrayByte(0,
      data.len - 1)).orReturn
  for f in folderFilesOf(baseDir, extractFilename(dir)):
    names.add(extractFilename(f))
    replaceDurable(dir / extractFilename(f), readFile(f)).orReturn
  replaceDurable(dir / manifestName, readFile(manifestPath(baseDir))).orReturn
  for kind, path in walkDir(dir):
    if kind == pcFile and oldGeneration(extractFilename(path), extractFilename(dir), names):
      gone.add(path)
  for path in gone:
    removeFile(path)
  result = succeeded()

proc growOne(dir, baseDir, changePath: string, A: openArray[string]): Outcome {.
    role: dataWriter.} =
  ## dir: one mirror of the store. changePath: the store's change file, just written.
  ## A: the whole files of the generation it belongs to.
  var
    dst: string = dir / extractFilename(changePath)
    have: int64 = 0
    data: ByteSeq = @[]
    f: File = nil
    good: bool = false
  if not fileExists(dir / manifestName) or
      readFile(dir / manifestName) != readFile(manifestPath(baseDir)):
    copyOne(dir, A, baseDir).orReturn
  for p in folderFilesOf(baseDir, extractFilename(dir)):
    if not fileExists(dir / extractFilename(p)) or
        readFile(dir / extractFilename(p)) != readFile(p):
      replaceDurable(dir / extractFilename(p), readFile(p)).orReturn
  if fileExists(dst):
    have = getFileSize(dst)
  if have > getFileSize(changePath):
    shortenFile(dst, 0).orReturn
    have = 0
  data = readAt(changePath, uint64(have), int(getFileSize(changePath) - have))
  if not open(f, dst, fmAppend):
    return failed("cannot open for writing: " & dst)
  good = f.appendBytes(data)
  good = f.syncFile() and good
  f.close()
  if not good:
    discard shortenFile(dst, have)
    return failed("could not write all of " & dst & " (is the disk full?)")
  result = syncDir(dir)

proc tryMirror(m, baseName: string,
    one: proc (dir: string): Outcome {.gcsafe.}): Outcome {.role: orchestrator.} =
  ## m: one mirror folder. baseName/one: as for `forMirrors`.
  if not dirExists(m):
    return failed("mirror folder is not there (unplugged?): " & m)
  try:
    result = one(m / baseName)
  except CatchableError as e:
    result = failed(m & ": " & e.msg)

proc forMirrors(M: openArray[string], baseName: string,
    one: proc (dir: string): Outcome {.gcsafe.}): Outcome {.
    role: orchestrator.} =
  ## M/baseName: every mirror folder. one: what is done with the store's folder in it.
  ## Every mirror is tried; the first failure is the answer.
  var got: Outcome = succeeded()
  result = succeeded()
  for m in M:
    got = tryMirror(m, baseName, one)
    if not got.ok and result.ok:
      result = got

proc growMirrors*(M: openArray[string], baseDir, baseName, changePath: string,
    A: openArray[string]): Outcome {.role: dataWriter, tag: "backup|storageIo|write".} =
  ## M/baseDir/baseName: as for `copyToMirrors`. changePath/A: as for `growOne`.
  var files: seq[string] = @A
  result = forMirrors(M, baseName, proc (dir: string): Outcome =
    growOne(dir, baseDir, changePath, files))

proc copyToMirrors*(M: openArray[string], baseDir, baseName: string,
    A: openArray[string]): Outcome {.role: dataWriter,
    tag: "backup|storageIo|write".} =
  ## M: the mirror folders. baseDir/baseName: the store. A: its artifact set
  ## (data, and key and ledger when sealed), as `artifactSet` lists them.
  var files: seq[string] = @A
  result = forMirrors(M, baseName, proc (dir: string): Outcome =
    copyOne(dir, files, baseDir))
