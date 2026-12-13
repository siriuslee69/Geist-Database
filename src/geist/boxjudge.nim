## ---------------------------------------------------------------------
## Box judge <- how did each writer fill this box: like a person, or a program?
## ---------------------------------------------------------------------
##
## A box in append mode already is a replay: who wrote, in which order, and when it
## ARRIVED here (this machine's clock, so the writer cannot lie about it). The judge
## reads that and nothing else. It does not know what the items mean.
##
##   items of one box ──▶ rhythmOf ──▶ one WriterRhythm per writer ──▶ flags
##
## Def. 1 (gap): the time between two items of the same writer. A gap above
##   `pauseMs` is a pause; pauses are left out, they say nothing.
## Def. 2 (fast gap): the gap that one in ten of a writer's gaps is shorter than.
##   One lucky double press does not move it.
## Def. 3 (spread): how unlike each other the gaps are: the width of their middle
##   half, divided by the middle gap. People: about 0.4 and more. A timer: near 0.
## Def. 4 (vouch): an item whose key is  agree/<what>/<value>/<writer>.  It says "I
##   hold <value> for <what>", for example the hash of the game's state at tick 4200.
##   Whoever says something else than most writers said is counted as `disagrees`.
##
##   gaps of alice   310 150 900 220 480 ...   middle 310   spread 1.1    fine
##   gaps of bob      50  50  51  50  50 ...   middle  50   spread 0.02   steady, fast
##   agree/4200      alice 9f3c   carol 9f3c   bob 77aa                   bob disagrees
##
## ⚠️ A flag is a reason to LOOK, never a verdict. A line that was down delivers many
##    items at once, which reads as fast. Keep the box, watch the replay, then decide.

import std/[algorithm, strutils, tables]

import runePragmas
import ./box
import protocols/containers/answer

const
  agreePrefix* = "agree/"
    ## Def. 4

type
  JudgeRule* {.role: configurator, tag: "boxes|config|types".} = object
    ## When a writer is worth a look.
    minItems*: int
      ## fewer gaps than this: too little to say anything
    minGapMs*: int
      ## a fast gap (Def. 2) below this: flag "fast"
    minSpreadPercent*: int
      ## a spread (Def. 3) below this many hundredths: flag "steady"
    maxDisagree*: int
      ## more differing vouches (Def. 4) than this: flag "disagrees"
    pauseMs*: int

  WriterRhythm* {.role: preparedData, tag: "boxes|types",
      expectedCount: [0, 1024], lifeCycle: lcJob.} = object
    ## What one writer did in one box.
    writer*: string
    items*: int
    gaps*: int
    middleGapMs*: int
    fastGapMs*: int
    spreadPercent*: int
    vouched*: int
    disagreed*: int
    flags*: seq[string]
      ## any of "fast", "steady", "disagrees"; empty: nothing to see

  Vouch = object
    ## Def. 4, taken apart.
    what: string
    value: string
    writer: string

proc defaultJudgeRule*(): JudgeRule {.role: configurator, tag: "boxes|config".} =
  ## Loose on purpose: these flag a timer, not a quick player.
  result = JudgeRule(minItems: 40, minGapMs: 45, minSpreadPercent: 8,
    maxDisagree: 0, pauseMs: 5_000)

proc judgeRuleError*(R: JudgeRule): string {.role: sanitizer, tag: "boxes|config".} =
  ## R: "" when the numbers can be used.
  result = ""
  if R.minItems < 4:
    return "judgeMinItems must be at least 4"
  if R.minGapMs < 0 or R.minSpreadPercent < 0 or R.maxDisagree < 0 or R.pauseMs < 1:
    return "the judge's limits cannot be negative"

proc vouchKey*(what, value, writer: string): string {.role: helper,
    tag: "boxes|appApi".} =
  ## what/value/writer: Def. 4 as an item key. value: a hash as hex text.
  result = agreePrefix & what & "/" & value & "/" & writer

proc vouchOf(x: BoxItem): tuple[ok: bool, v: Vouch] {.role: parser.} =
  ## x: Def. 4 read back. The writer is the one the box knows, not the one written
  ## in the key, so nobody vouches in another's name.
  var
    A: seq[string] = @[]
  if not x.key.startsWith(agreePrefix):
    return
  A = x.key.split('/')
  if A.len != 4 or A[1].len == 0 or A[2].len == 0:
    return
  result = (true, Vouch(what: A[1], value: A[2], writer: x.writer))

proc at(A: seq[int], part, whole: int): int {.role: math, inline.} =
  ## A: sorted, not empty. part/whole: the value that far along.
  result = A[min(A.len - 1, A.len * part div whole)]

proc gapsOf(T: seq[uint64], pauseMs: int): seq[int] {.role: math.} =
  ## T/pauseMs: arrival times in order -> the gaps of Def. 1, sorted.
  var
    i: int = 1
    d: uint64 = 0
  while i < T.len:
    d = if T[i] > T[i - 1]: T[i] - T[i - 1] else: 0'u64
    if d <= uint64(pauseMs):
      result.add(int(d))
    i = i + 1
  result.sort()

proc measureGaps(W: var WriterRhythm, G: seq[int]) {.role: math.} =
  ## W/G: Def. 2 and 3 filled in from sorted gaps.
  W.gaps = G.len
  if G.len == 0:
    return
  W.middleGapMs = G.at(1, 2)
  W.fastGapMs = G.at(1, 10)
  W.spreadPercent = 100 * (G.at(3, 4) - G.at(1, 4)) div max(1, W.middleGapMs)

proc mostSaid(V: seq[Vouch]): string {.role: math.} =
  ## V: every vouch about one thing -> the value most writers hold; "" when two
  ## values are held by equally many, because then nobody can be called wrong.
  var
    n: CountTable[string] = initCountTable[string]()
    best: int = 0
    tied: bool = false
  for v in V:
    n.inc(v.value)
  for value, count in n.pairs:
    if count > best:
      best = count
      result = value
      tied = false
    elif count == best:
      tied = true
  if tied:
    result = ""

proc countDisagreement(W: var OrderedTable[string, WriterRhythm],
    byWhat: Table[string, seq[Vouch]]) {.role: truthBuilder.} =
  ## W/byWhat: each vouch held against what most writers said.
  var
    most: string = ""
  for V in byWhat.values:
    most = mostSaid(V)
    for v in V:
      W[v.writer].vouched = W[v.writer].vouched + 1
      if most.len > 0 and v.value != most:
        W[v.writer].disagreed = W[v.writer].disagreed + 1

proc flagsOf(W: WriterRhythm, R: JudgeRule): seq[string] {.role: parser.} =
  ## W/R: which of the three flags this writer earns.
  if W.gaps >= R.minItems and W.fastGapMs < R.minGapMs:
    result.add("fast")
  if W.gaps >= R.minItems and W.spreadPercent < R.minSpreadPercent:
    result.add("steady")
  if W.disagreed > R.maxDisagree:
    result.add("disagrees")

proc judgeItems*(items: openArray[BoxItem], R: JudgeRule = defaultJudgeRule()):
    seq[WriterRhythm] {.role: orchestrator, tag: "boxes|appApi".} =
  ## items: one box in the order it accepted them. R: the limits.
  ## One entry per writer, in order of their first item.
  var
    W: OrderedTable[string, WriterRhythm] = initOrderedTable[string, WriterRhythm]()
    times: Table[string, seq[uint64]] = initTable[string, seq[uint64]]()
    byWhat: Table[string, seq[Vouch]] = initTable[string, seq[Vouch]]()
    v: tuple[ok: bool, v: Vouch] = (false, Vouch())
  for x in items:
    discard W.hasKeyOrPut(x.writer, WriterRhythm(writer: x.writer))
    v = vouchOf(x)
    if v.ok:
      byWhat.mgetOrPut(v.v.what, @[]).add(v.v)
      continue
    W[x.writer].items = W[x.writer].items + 1
    times.mgetOrPut(x.writer, @[]).add(x.atMs)
  for writer, T in times.pairs:
    W[writer].measureGaps(gapsOf(T, R.pauseMs))
  W.countDisagreement(byWhat)
  for w in W.mvalues:
    w.flags = flagsOf(w, R)
    result.add(w)

proc judgeBox*(S: BoxShelf, kind, id, subject: string, nowMs: uint64,
    R: JudgeRule = defaultJudgeRule()): Answer[seq[WriterRhythm]] {.
    role: orchestrator, tag: "boxes|appApi|storageIo|read".} =
  ## S/kind/id/subject: a box this subject may read. nowMs: the clock. R: the limits.
  var
    got: BoxResult = S.fetchBoxItems(kind, id, subject, 0, high(int), nowMs)
  if not got.ok:
    return refuse[seq[WriterRhythm]](got.err)
  result = answer(judgeItems(got.items, R))
