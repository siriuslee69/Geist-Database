## A full disk: a write that did not fit is an error, and the old file stays.
##
##   a file may hold at most `roomBytes`    (the system's own limit, RLIMIT_FSIZE,
##                                           stands in for a disk with no room left)
##   write more than that                   -> refused, and said so
##   the file that was there before         -> the same bytes as before
##
## Linux only: Windows has no such limit to set.

import std/[os, strutils, tables, unittest]
import geist/durable
import geist/types
import geist/boxlog
import geist/box

when defined(posix):
  import std/posix

  const
    roomBytes: int = 4096
    RLIMIT_FSIZE: cint = 1   # std/posix does not name it
    SIGXFSZ: cint = 25

  proc limitFiles(bytes: int) =
    ## bytes: no file may grow past this many; -1 = no limit.
    var
      r: RLimit = default(RLimit)
    check getrlimit(RLIMIT_FSIZE, r) == 0
    r.rlim_cur = if bytes < 0: r.rlim_max else: bytes
    check setrlimit(RLIMIT_FSIZE, r) == 0

  proc shelf(root: string): BoxShelf =
    ## root: a shelf with one kind: the owner writes, a key holds its newest value.
    var
      r: BoxRule = defaultBoxRule("vault")
    r.read = baOwner
    r.write = baOwner
    r.mode = bmOverwrite
    result = openShelf(root, [r]).value

  suite "a full disk":
    setup:
      var
        dir: string = getTempDir() / ("geist-full-disk-" & $getCurrentProcessId())
        path: string = dir / "settings"
        done: tuple[ok: bool, err: string] = (false, "")
      createDir(dir)
      signal(SIGXFSZ, SIG_IGN)
      check replaceDurable(path, "the old file").ok

    teardown:
      limitFiles(-1)
      removeDir(dir)

    # {.testKind: tkRegression, covers: "replaceDurable|writeDurable",
    #   pins: "a short write was reported as saved and replaced the good file".}
    test "a write that does not fit is refused, and the old file is still there":
      for size in [roomBytes + 1, 3 * roomBytes, 100 * roomBytes]:
        limitFiles(roomBytes)
        done = replaceDurable(path, repeat('x', size))
        limitFiles(-1)
        check not done.ok
        check readFile(path) == "the old file"
        check not fileExists(path & ".tmp")

    # {.testKind: tkRegression, covers: "putBoxItem|syncBox|reloadBox",
    #   pins: "an item that did not fit stayed in memory, and later writes lay behind half a record".}
    test "a box refuses what does not fit, keeps the rest, and goes on when there is room":
      for size in [10 * roomBytes, 1000, 5000]:
        removeDir(dir / "boxes")
        var
          S: BoxShelf = shelf(dir / "boxes")
          log: string = S.boxDir("vault", "a") / "box.log"
          big: seq[uint8] = newSeq[uint8](size)
          put: BoxResult = default(BoxResult)
        check S.createBox("vault", "a", "a").ok
        check S.putBoxItem("vault", "a", "a", "first", stringToBytes("1"), 0, 1'u64).ok
        limitFiles(int(getFileSize(log)) + 100)
        put = S.putBoxItem("vault", "a", "a", "big", big, 0, 2'u64)
        check not put.ok
        check not S.putBoxItem("vault", "a", "a", "big", big, 0, 3'u64).ok
        check S.fetchBoxItems("vault", "a", "a", 0, 9, 4'u64).items.len == 1
        limitFiles(-1)
        check S.putBoxItem("vault", "a", "a", "last", stringToBytes("2"), 0, 5'u64).ok
        check S.fetchBoxItems("vault", "a", "a", 0, 9, 6'u64).items.len == 2
        S.closeShelf()
        S = shelf(dir / "boxes")
        check S.fetchBoxItems("vault", "a", "a", 0, 9, 7'u64).items.len == 2
        S.closeShelf()

    # {.testKind: tkRegression, covers: "compactBox",
    #   pins: "a rewrite on a full disk replaced the whole log by a cut one".}
    test "rewriting a log with no room leaves the old one, and every item in it":
      var
        S: BoxShelf = shelf(dir / "boxes")
        log: string = S.boxDir("vault", "a") / "box.log"
        box: BoxFile = nil
      check S.createBox("vault", "a", "a").ok
      for i in 1 .. 20:
        check S.putBoxItem("vault", "a", "a", "k" & $i, newSeq[uint8](900), 0, uint64(i)).ok
      box = makeBoxFile(S.boxDir("vault", "a"), "vault/a", nil)
      S.closeShelf()
      check openBoxFile(box).ok
      limitFiles(int(getFileSize(log)) - 50)
      check not compactBox(box).ok
      limitFiles(-1)
      check not fileExists(log & ".tmp")
      check box.index.len == 20
      check compactBox(box).ok
      check box.index.len == 20
      closeBoxFile(box)

    # {.testKind: tkUnit, covers: "shortenFile".}
    test "a file is shortened with no room left":
      limitFiles(4)
      check shortenFile(path, 3).ok
      limitFiles(-1)
      check readFile(path) == "the"
      check not shortenFile(dir / "nothing", 3).ok

    # {.testKind: tkUnit, covers: "writeDurable|replaceDurable".}
    test "a private file is for its owner only, also when a looser one was there":
      setFilePermissions(path, {fpUserRead, fpUserWrite, fpGroupRead, fpOthersRead})
      check replaceDurable(path, "a secret", private = true).ok
      check getFilePermissions(path) == {fpUserRead, fpUserWrite}
