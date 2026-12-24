## ---------------------------------------------------------------------
## Write rule <- when, how much, where and how many old saves, per store
## ---------------------------------------------------------------------
##
## Two tables of configs/default.toml (or a preset laid over it):
##
##   [runtime.write]            every store opened with defaultGeistConfig/configFor
##   [runtime.stores.<name>]    one store, by its name; only what differs
##
##   key                 meaning                                          off / keep
##   ------------------  -----------------------------------------------  ----------
##   mode                manual | onChange | interval | volatile          not named
##   everySeconds        interval: at most this long unsaved              0
##   everyRows           interval: also save once this many rows wait     0
##   everyBytes          interval: also save once this many bytes wait    0
##   mirrors             folders that get a second copy of every save     []
##   mirrorRequired      a mirror that fails fails the save               false
##   copies              older saves kept beside the newest (.b1 .. .bN); not named
##                       0 = a new save replaces the old one, nothing kept
##   backupEverySeconds  rotate the old saves at most this often          0
##   backupEveryWrites   ... or after this many writes                    0
##
## Example 1. Logins: small, read often, written rarely; one copy on the big disk.
##
##   [runtime.stores.logins]
##   mode = "interval"
##   everySeconds = 60
##   mirrors = ["/mnt/archive/geist"]
##   copies = 5
##
## Example 2. A chat buffer: written all the time, saved by size, nothing old kept.
##
##   [runtime.stores.chatbuffer]
##   mode = "interval"
##   everySeconds = 5
##   everyBytes = 4194304
##   copies = 0

import std/json

import runePragmas
import ./config
import ./toml_read
import protocols/containers/answer

const
  ruleKeys*: array[11, string] = ["mode", "everySeconds", "everyRows", "everyBytes",
    "mirrors", "mirrorRequired", "copies", "backupEverySeconds", "backupEveryWrites",
    "appendFrom", "background"]

type
  WriteRule* {.role: configurator, tag: "config|storageIo|types".} = object
    ## One [runtime.write] or [runtime.stores.<name>] table. A key the table
    ## does not name changes nothing (`mode` empty, numbers 0, `*Named` false).
    mode*: string
    everySeconds*: uint32
    everyRows*: uint32
    everyBytes*: uint64
    mirrors*: seq[string]
    mirrorsNamed*: bool
    mirrorRequired*: bool
    mirrorRequiredNamed*: bool
    copies*: int
    copiesNamed*: bool
    backupEverySeconds*: uint32
    backupEveryWrites*: uint32
    appendFrom*: int64
    appendFromNamed*: bool
    background*: bool
    backgroundNamed*: bool

proc modeOf(word: string): tuple[ok: bool, mode: WriteMode] {.role: parser.} =
  ## word: a `mode` value from the file.
  case word
  of "manual": result = (true, wmManual)
  of "onChange": result = (true, wmOnChange)
  of "interval": result = (true, wmInterval)
  of "volatile": result = (true, wmVolatile)
  else: result = (false, wmManual)

proc readWriteRule*(n: JsonNode, where: string): Answer[WriteRule] {.
    role: sanitizer, tag: "config|parsing".} =
  ## n: one table (nil = empty). where: its name, for the error.
  var
    r: WriteRule = default(WriteRule)
    complaint: string = ""
  if n == nil or n.kind != JObject:
    return answer(r)
  complaint = checkKeys(n, ruleKeys, where)
  if complaint.len > 0:
    return failed(complaint)
  r.mode = n.setting("mode", "")
  if r.mode.len > 0 and not modeOf(r.mode).ok:
    return failed(where & " mode must be manual, onChange, interval or " &
      "volatile, got '" & r.mode & "'")
  r.everySeconds = n.setting("everySeconds", 0'u32)
  r.everyRows = n.setting("everyRows", 0'u32)
  r.everyBytes = n.setting("everyBytes", 0'u64)
  r.mirrors = n.setting("mirrors", newSeq[string]())
  r.mirrorsNamed = n.hasKey("mirrors")
  r.mirrorRequired = n.setting("mirrorRequired", false)
  r.mirrorRequiredNamed = n.hasKey("mirrorRequired")
  r.copies = n.setting("copies", 0)
  r.copiesNamed = n.hasKey("copies")
  if r.copies < 0 or r.copies > 255:
    return failed(where & " copies must be 0 to 255")
  r.backupEverySeconds = n.setting("backupEverySeconds", 0'u32)
  r.backupEveryWrites = n.setting("backupEveryWrites", 0'u32)
  r.appendFrom = n.setting("appendFrom", 0'i64)
  r.appendFromNamed = n.hasKey("appendFrom")
  r.background = n.setting("background", true)
  r.backgroundNamed = n.hasKey("background")
  result = answer(r)

proc applyWriteRule*(c: GeistConfig, r: WriteRule): GeistConfig {.role: configurator,
    tag: "appApi|config".} =
  ## c/r: c with what r names; the rest of c stays.
  result = c
  if r.mode.len > 0:
    result.writeMode = modeOf(r.mode).mode
  if r.everySeconds > 0'u32:
    result.writeIntervalSeconds = r.everySeconds
  if r.everyRows > 0'u32:
    result.writeEveryRows = r.everyRows
  if r.everyBytes > 0'u64:
    result.writeEveryBytes = r.everyBytes
  if r.mirrorsNamed:
    result.mirrors = r.mirrors
  if r.mirrorRequiredNamed:
    result.mirrorRequired = r.mirrorRequired
  if r.copiesNamed:
    result.backup.enabled = r.copies > 0
    result.backup.copies = uint8(r.copies)
  if r.backupEverySeconds > 0'u32:
    result.backup.everySeconds = r.backupEverySeconds
  if r.backupEveryWrites > 0'u32:
    result.backup.everyNWrites = r.backupEveryWrites
  if r.appendFromNamed:
    result.appendFrom = r.appendFrom
  if r.backgroundNamed:
    result.background = r.background
