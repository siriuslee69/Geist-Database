## Live boxes and the judge <- values kept in memory, and who plays like a program.
##
##   suite        what it holds down
##   -----------  ---------------------------------------------------------
##   "live"       newest wins, whose name it is, time-out, nothing on the disk
##   "judge"      rhythm flags a timer and not a person; agreement; strangers' keys

import std/[os, strutils, unittest]

import runePragmas
import geist/types
import geist/textfile
import geist/box
import geist/boxjudge
import protocols/containers/answer

const
  T = 1_800_000_000_000'u64

proc rule(name: string, mode: BoxMode, keepMs: uint64 = 0): BoxRule =
  ## name/mode/keepMs: a box its members read and write.
  result = defaultBoxRule(name)
  result.owner = boSpace
  result.read = baMembers
  result.write = baMembers
  result.mode = mode
  result.keepMs = keepMs
  result.maxItemBytes = 64
  result.maxItems = 4

proc fresh(name: string): BoxShelf =
  ## name: a shelf with one live box "here/room" of alice, with bob in it.
  var
    dir: string = getTempDir() / "geist_box_live_test" / name
    got: Answer[BoxShelf] = default(Answer[BoxShelf])
  removeDir(dir)
  got = openShelf(dir, [rule("here", bmLive, 10_000'u64)])
  doAssert got.ok, got.err
  result = got.value
  doAssert result.createBox("here", "room", "alice").ok
  doAssert result.setBoxPeople("here", "room", "alice", ["bob"], []).ok

proc item(writer, key: string, atMs: uint64): BoxItem =
  ## writer/key/atMs: one item as a box would hand it out.
  result = BoxItem(key: key, writer: writer, atMs: atMs)

proc played(writer: string, gaps: openArray[int], times: int): seq[BoxItem] =
  ## writer/gaps/times: items that far apart, the list of gaps repeated.
  var
    now: uint64 = T
    i: int = 0
  while i < gaps.len * times:
    result.add(item(writer, writer & $i, now))
    now = now + uint64(gaps[i mod gaps.len])
    i = i + 1

suite "live":
  # {.testKind: tkUnit, covers: "putLive|liveItems|getBoxItem|fetchBoxItems|boxCounter".}
  test "the newest value per name, no version asked, numbers only rise":
    var
      S: BoxShelf = fresh("newest")
      first: uint64 = 0
    check S.putBoxItem("here", "room", "bob", "ship/bob", stringToBytes("3,4"), 0, T).ok
    first = S.boxCounter("here", "room")
    check S.putBoxItem("here", "room", "bob", "ship/bob", stringToBytes("3,5"), 0, T).ok
    check S.boxCounter("here", "room") > first
    check S.fetchBoxItems("here", "room", "alice", first, 10, T).items.len == 1
    check S.getBoxItem("here", "room", "alice", "ship/bob", T).items[0].data == stringToBytes("3,5")
    S.closeShelf()

  # {.testKind: tkEdgeCase, covers: "putLive|liveError".}
  test "a name belongs to its writer; strangers, long names and big values are refused":
    var
      S: BoxShelf = fresh("whose")
      i: int = 0
    check S.putBoxItem("here", "room", "bob", "ship/bob", stringToBytes("1"), 0, T).ok
    check S.putBoxItem("here", "room", "alice", "ship/bob", stringToBytes("2"), 0, T).ok   # the box's owner
    check not S.putBoxItem("here", "room", "bob", "ship/bob", stringToBytes("3"), 0, T).ok
    check S.putBoxItem("here", "room", "carol", "x", stringToBytes("1"), 0, T).err == boxRefused
    check not S.putBoxItem("here", "room", "bob", "", stringToBytes("1"), 0, T).ok
    check not S.putBoxItem("here", "room", "bob", repeat('k', 300), stringToBytes("1"), 0, T).ok
    check not S.putBoxItem("here", "room", "bob", "big", newSeq[uint8](65), 0, T).ok
    while i < 3:
      check S.putBoxItem("here", "room", "bob", "n" & $i, stringToBytes("1"), 0, T).ok
      i = i + 1
    check "full" in S.putBoxItem("here", "room", "bob", "n9", stringToBytes("1"), 0, T).err
    S.closeShelf()

  # {.testKind: tkEdgeCase, covers: "sweepLive|liveItems|sweepBox".}
  test "a value expires, and its name is free again":
    var
      S: BoxShelf = fresh("expire")
    check S.putBoxItem("here", "room", "alice", "seat", stringToBytes("a"), 0, T).ok
    check S.fetchBoxItems("here", "room", "bob", 0, 10, T + 10_001'u64).items.len == 0
    check S.putBoxItem("here", "room", "bob", "seat", stringToBytes("b"), 0, T + 10_001'u64).ok
    check S.sweepBox("here", "room", T + 30_000'u64) == 1
    S.closeShelf()

  # {.testKind: tkIntegration, covers: "putLive".}
  test "nothing reaches the disk, and numbers go on rising after a restart":
    var
      S: BoxShelf = fresh("restart")
      dir: string = S.root
      size: int64 = getFileSize(dir / "here" / "room" / "box.log")
      last: uint64 = 0
      again: Answer[BoxShelf] = default(Answer[BoxShelf])
    last = S.putBoxItem("here", "room", "alice", "k", stringToBytes("v"), 0, T).number
    S.closeShelf()
    check getFileSize(dir / "here" / "room" / "box.log") == size
    again = openShelf(dir, [rule("here", bmLive)])
    check again.ok
    check again.value.fetchBoxItems("here", "room", "bob", 0, 10, T).items.len == 0
    check again.value.putBoxItem("here", "room", "alice", "k", stringToBytes("v"), 0, T + 5).number > last
    again.value.closeShelf()

suite "judge":
  # {.testKind: tkUnit, covers: "judgeItems|judgeBox".}
  test "a timer is flagged, a quick person is not":
    var
      J: seq[WriterRhythm] = judgeItems(
        played("alice", [310, 150, 900, 220, 480, 90, 640], 10) &
        played("bob", [30, 31, 30, 30], 20) &
        played("carol", [200, 201, 200], 20))
    check J.len == 3
    check J[0].writer == "alice" and J[0].flags.len == 0
    check J[1].flags == @["fast", "steady"]
    check J[2].flags == @["steady"]

  # {.testKind: tkEdgeCase, covers: "judgeItems|gapsOf".}
  test "pauses do not count, few items say nothing, no items is no writer":
    check judgeItems([]).len == 0
    check judgeItems(played("bob", [30], 10))[0].flags.len == 0
    check judgeItems(played("bob", [60_000], 50))[0].gaps == 0
    # a clock that went back must not become a huge gap
    check judgeItems([item("a", "1", T), item("a", "2", T - 50)])[0].fastGapMs == 0

  # {.testKind: tkUnit, covers: "vouchKey|countDisagreement|mostSaid".}
  test "who holds another state than most is counted; a tie blames nobody":
    var
      J: seq[WriterRhythm] = judgeItems([
        item("alice", vouchKey("4200", "9f3c", "alice"), T),
        item("carol", vouchKey("4200", "9f3c", "carol"), T),
        item("bob", vouchKey("4200", "77aa", "bob"), T)])
    check J[2].writer == "bob" and J[2].flags == @["disagrees"]
    check J[0].vouched == 1 and J[0].flags.len == 0
    J = judgeItems([item("alice", vouchKey("1", "aa", "alice"), T),
      item("bob", vouchKey("1", "bb", "bob"), T)])
    check J[0].disagreed == 0 and J[1].disagreed == 0

  # {.testKind: tkFuzz, covers: "vouchOf".}
  test "keys a stranger made up are counted as items, and nobody vouches for another":
    var
      J: seq[WriterRhythm] = judgeItems([item("bob", "agree/", T),
        item("bob", "agree//x/bob", T), item("bob", "agree/1/2/3/4", T),
        item("bob", "agree/1/ff/alice", T)])
    check J.len == 1
    check J[0].items == 3 and J[0].vouched == 1

  # {.testKind: tkIntegration, covers: "judgeBox".}
  test "a box on a shelf is judged for who may read it, refused for a stranger":
    var
      S: BoxShelf = fresh("judged")
      got: Answer[seq[WriterRhythm]] = default(Answer[seq[WriterRhythm]])
    check S.putBoxItem("here", "room", "bob", "ship/bob", stringToBytes("3,4"), 0, T).ok
    got = S.judgeBox("here", "room", "alice", T)
    check got.ok and got.value.len == 1 and got.value[0].writer == "bob"
    check not S.judgeBox("here", "room", "mallory", T).ok
    S.closeShelf()
