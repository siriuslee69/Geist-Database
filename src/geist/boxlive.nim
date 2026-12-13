## ---------------------------------------------------------------------
## Box live <- the newest value per key, in memory only
## ---------------------------------------------------------------------
##
## For values nobody needs tomorrow: who is here, who is typing, where a ship is.
## The box itself (who owns it, who may use it) is on the disk like any other; its
## items never are. A restart, or a box closed to make room, empties it.
##
##   put "ship/alice" (3,4)   number 1800000000000   in memory, no trip to the disk
##   put "ship/alice" (3,5)   number 1800000000033   replaces it; no version asked
##   put "ship/alice" by bob  refused                the name is alice's while it lives
##
## Def. 1 (number): never below the clock in milliseconds. So after a restart the
##   numbers go on rising, and a reader that kept its last number misses nothing.
## Def. 2 (whose name): a key belongs to whoever wrote it, until it expires. The
##   box's owner may replace any.

import std/[algorithm, tables]

import runePragmas
import ./boxtypes

const
  boxLiveMaxBytes* = 4 * 1024 * 1024
    ## what all live values of ONE box may weigh together

proc isOver(R: BoxRule, x: BoxItem, nowMs: uint64): bool {.role: parser, inline.} =
  ## R/x/nowMs: the rule keeps values for a time, and this one's is over.
  result = R.keepMs > 0'u64 and nowMs > x.atMs + R.keepMs

proc sweepLive*(B: BoxFile, R: BoxRule, nowMs: uint64): int {.role: actor,
    tag: "boxes|lifecycle".} =
  ## B/R/nowMs: values whose time is over, dropped. Returns how many.
  var
    old: seq[string] = @[]
  for key, x in B.live.pairs:
    if isOver(R, x, nowMs):
      old.add(key)
  for key in old:
    B.live.del(key)
  result = old.len

proc liveBytesBut(B: BoxFile, key: string): int {.role: parser.} =
  ## B/key: what every other value weighs.
  for k, x in B.live.pairs:
    if k != key:
      result = result + k.len + x.data.len

proc liveCountBy(B: BoxFile, writer: string): int {.role: parser.} =
  ## B/writer: how many values this writer has here.
  for x in B.live.values:
    if x.writer == writer:
      result = result + 1

proc liveError(B: BoxFile, R: BoxRule, subject, key: string, n: int): string {.
    role: sanitizer, tag: "boxes|limits".} =
  ## B/R/subject/key/n: "" when this value may be put.
  var
    isNew: bool = not B.live.hasKey(key)
  if key.len == 0 or key.len > boxMaxKeyLen:
    return "an item key is 1 to " & $boxMaxKeyLen & " characters"
  if n > R.maxItemBytes:
    return "the item is larger than this box allows (" & $R.maxItemBytes & " bytes)"
  if not isNew and B.live[key].writer != subject and subject != B.head.owner:
    return "that name belongs to another writer"
  if isNew and B.live.len >= R.maxItems:
    return "the box is full (" & $R.maxItems & " items)"
  if isNew and R.maxPerWriter > 0 and subject != B.head.owner and
      B.liveCountBy(subject) >= R.maxPerWriter:
    return "you have as many items in this box as one writer may (" & $R.maxPerWriter & ")"
  if B.liveBytesBut(key) + key.len + n > boxLiveMaxBytes:
    return "the live values of this box weigh too much"
  result = ""

proc putLive*(B: BoxFile, R: BoxRule, subject, key: string,
    data: openArray[uint8], nowMs: uint64): BoxResult {.role: actor,
    tag: "boxes|write".} =
  ## B/R: the box and its rule; the caller checked that the subject may write.
  ## subject/key/data: whose value, under which name. nowMs: the clock.
  var
    why: string = ""
  discard B.sweepLive(R, nowMs)
  why = B.liveError(R, subject, key, data.len)
  if why.len > 0:
    return BoxResult(ok: false, err: why)
  B.counter = max(B.counter + 1'u64, nowMs)
  B.live[key] = BoxItem(key: key, number: B.counter, version: 1'u64,
    writer: subject, atMs: nowMs, data: @data)
  result = BoxResult(ok: true, number: B.counter, version: 1'u64)

proc liveItems*(B: BoxFile, R: BoxRule, afterNumber: uint64, limit: int,
    nowMs: uint64): seq[BoxItem] {.role: dataFetcher, tag: "boxes|read".} =
  ## B/R/afterNumber/limit/nowMs: values newer than this number, oldest first.
  for x in B.live.values:
    if x.number > afterNumber and not isOver(R, x, nowMs):
      result.add(x)
  result.sort(proc (a, b: BoxItem): int = cmp(a.number, b.number))
  if result.len > limit:
    result.setLen(max(0, limit))
