## A small store with one whole save, for the tests of change files and of saves that run
## beside the session (test_change_file, test_save_beside).
import std/[os, strutils]
import geist

type Note* = object
  title*: string
  body*: string
  n*: int64

const
  baseRows* = 400
  firstSave* = 2'u64
    ## the generation the first save of a new store gets

proc cfg*(sealed: bool): GeistConfig =
  result = if sealed: secureAppConfig() else: appConfig()
  result.appendFrom = 0
  result.backup.enabled = false

proc openNotes*(root: string, sealed: bool, c: GeistConfig, readOnly = false): Session =
  result = openSession[Note](root, "main", c, password = (if sealed: "pw" else: ""),
    readOnly = readOnly)

proc note*(i: int): Note =
  Note(title: "t" & $i, body: repeat(char(97 + i mod 26), i mod 700), n: int64(i))

proc freshStore*(name: string, sealed: bool, rows = baseRows): string =
  ## a store with one whole save of `rows` rows
  var S = default(Session)
  result = getTempDir() / ("geist_t_change_" & name & "_" & $sealed)
  removeDir(result)
  S = openNotes(result, sealed, cfg(sealed))
  for i in 0 ..< rows: discard S.put(note(i))
  doAssert S.save().ok
  S.close()

proc tailOf*(root: string): string = changePathOf(liveDataPath(root))

proc titles*(S: Session): seq[string] =
  for i in 0'u32 ..< S.entryCount(): result.add get[Note](S, i).title
