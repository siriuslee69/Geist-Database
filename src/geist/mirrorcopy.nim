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
import ./keys
import ./folder

proc oldGeneration(name, baseName: string, keep: openArray[string]): bool {.
    role: parser, inline.} =
  ## name/baseName/keep: a file of this store that the new copy does not use.
  result = name.startsWith(baseName & ".") and name notin keep and
    not name.endsWith(".tmp")

proc copyOne(dir: string, A: openArray[string], baseDir: string): tuple[ok: bool,
    err: string] {.role: dataWriter.} =
  ## dir/A/baseDir: Def. 1-3 for one mirror folder.
  var
    names: seq[string] = @[]
    gone: seq[string] = @[]
    written: tuple[ok: bool, err: string] = (true, "")
    data: string = ""
  for a in A:
    names.add(extractFilename(a))
    data = readFile(a)
    written = writeDurable(dir / extractFilename(a), data.toOpenArrayByte(0,
      data.len - 1))
    if not written.ok:
      return written
  for f in folderFilesOf(baseDir, extractFilename(dir)):
    names.add(extractFilename(f))
    written = replaceDurable(dir / extractFilename(f), readFile(f))
    if not written.ok:
      return written
  written = replaceDurable(dir / manifestName, readFile(manifestPath(baseDir)))
  if not written.ok:
    return written
  for kind, path in walkDir(dir):
    if kind == pcFile and oldGeneration(extractFilename(path), extractFilename(dir), names):
      gone.add(path)
  for path in gone:
    removeFile(path)
  result = (true, "")

proc copyToMirrors*(M: openArray[string], baseDir, baseName: string,
    A: openArray[string]): tuple[ok: bool, err: string] {.role: dataWriter,
    tag: "backup|storageIo|write".} =
  ## M: the mirror folders. baseDir/baseName: the store. A: its artifact set
  ## (data, and key and ledger when sealed), as `artifactSet` lists them.
  ## Every mirror is tried; the first failure is the answer.
  var
    one: tuple[ok: bool, err: string] = (true, "")
  result = (true, "")
  for m in M:
    if not dirExists(m):
      one = (false, "mirror folder is not there (unplugged?): " & m)
    else:
      try:
        one = copyOne(m / baseName, A, baseDir)
      except CatchableError as e:
        one = (false, m & ": " & e.msg)
    if not one.ok and result.ok:
      result = one
