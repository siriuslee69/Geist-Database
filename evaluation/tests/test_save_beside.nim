## Saves that run beside the session, and payloads that wait for the save.
import std/[os, sets, strutils, unittest]
import geist
import ./change_store

suite "saves beside the session":
  # {.testKind: tkIntegration, covers: "saveSoon|waitSaved".}
  test "rows go in and come out while a save runs, and all of them arrive":
    for sealed in [false, true]:
      var
        root = freshStore("soon", sealed)
        S = openNotes(root, sealed, cfg(sealed))
      for i in 0 ..< 300:
        discard S.put(note(i))
        check S.saveSoon().ok
        check get[Note](S, S.entryCount() - 1).n == int64(i)
      check S.waitSaved().ok
      check not S.saving() and not S.dirty
      var want = titles(S)
      S.close()
      S = openNotes(root, sealed, cfg(sealed))
      check titles(S) == want and want.len == baseRows + 300
      S.close()

  # {.testKind: tkEdgeCase, covers: "maybeFlush|saveSoon".}
  test "a save that fails beside the session is told, and its rows are not lost":
    var
      root = freshStore("fail", false)
      c = cfg(false)
      S = default(Session)
    c.writeMode = wmInterval
    c.writeEveryRows = 1
    S = openNotes(root, false, c)
    # a folder where the change file should be: no write can succeed
    createDir(tailOf(root))
    discard S.put(note(1))
    check not S.waitSaved().ok
    check S.dirty
    removeDir(tailOf(root))
    check S.save().ok
    S.close()
    S = openNotes(root, false, cfg(false))
    check S.entryCount() == uint32(baseRows + 1)
    S.close()

  # {.testKind: tkEdgeCase, covers: "close".}
  test "closing, or dropping, a session waits for the save that runs":
    var root = freshStore("drop", false)
    proc dropped(root: string) =
      var S = openNotes(root, false, cfg(false))
      for i in 0 ..< 50: discard S.put(note(i))
      check S.saveSoon().ok
      S.writeLease.releaseLease()
    dropped(root)
    var S = openNotes(root, false, cfg(false))
    check S.entryCount() == uint32(baseRows + 50)
    discard S.put(note(1))
    check S.saveSoon().ok
    discard S.put(note(2))
    S.close()
    S = openNotes(root, false, cfg(false))
    check S.entryCount() == uint32(baseRows + 52)
    S.close()

  # {.testKind: tkIntegration, covers: "settlePayloads|putSidecar|getSidecar".}
  test "a large value is readable at once and settled with the save":
    var
      root = getTempDir() / "geist_t_change_late"
      c = cfg(false)
      S = default(Session)
      big = repeat("0123456789", 5000)
    removeDir(root)
    c.sidecarThreshold = 1000
    c.columnPolicy = @[cappedColumn("body")]
    S = openNotes(root, false, c)
    discard S.put(Note(title: "a", body: big))
    discard S.put(Note(title: "b", body: big))
    check S.sidecarStore.unsaved[].len == 1
    check get[Note](S, 0'u32).body == big
    check S.save().ok
    check S.sidecarStore.unsaved[].len == 0
    check get[Note](S, 1'u32).body == big
    for path in walkDirRec(root / ".geist-sidecar"): check not path.endsWith(".new")
    S.close()
    S = openNotes(root, false, c, readOnly = true)
    check get[Note](S, 1'u32).body == big
    S.close()
