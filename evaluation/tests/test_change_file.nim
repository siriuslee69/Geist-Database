## Saves that write only the new rows: what lands in the change file, who reads it, and
## what happens when it is cut or changed.
import std/[os, strutils, unittest]
import geist
import ./change_store

suite "change file":
  # {.testKind: tkIntegration, covers: "save|readChanges|addRecords".}
  test "a save appends the new rows and leaves the whole file alone":
    for sealed in [false, true]:
      var
        root = freshStore("append", sealed)
        before = readFile(liveDataPath(root))
        S = openNotes(root, sealed, cfg(sealed))
        a = S.put(note(1000))
      check S.generation == firstSave
      check S.save().ok
      check S.set(a, note(1001))
      check S.delete(S.idAt(3'u32))
      check S.save().ok
      check S.generation == firstSave
      check readFile(liveDataPath(root)) == before
      var want = titles(S)
      S.close()
      S = openNotes(root, sealed, cfg(sealed))
      check titles(S) == want
      check S.entryCount() == uint32(baseRows)
      check byId[Note](S, a).value.title == "t1001"
      check S.unfinished == 0
      # an id is never given twice, also when only the change file knows of it
      check S.put(note(2)) > a
      S.close()

  # {.testKind: tkEdgeCase, covers: "needsWhole".}
  test "once the change file is as large as the store, a whole save starts anew":
    var
      root = freshStore("fold", false, 50)
      S = openNotes(root, false, cfg(false))
      saves = 0
    while S.generation == firstSave and saves < 500:
      discard S.put(note(300 + saves))
      check S.save().ok
      saves = saves + 1
    check saves > 5 and S.generation == firstSave + 1
    check not fileExists(tailOf(root))
    check fileExists(changePathOf(generationPaths(root, "main", firstSave).dataPath))
    check S.entryCount() == uint32(50 + saves)
    S.close()
    S = openNotes(root, false, cfg(false))
    check S.entryCount() == uint32(50 + saves)
    S.close()

  # {.testKind: tkEdgeCase, covers: "needsWhole|compact|changePassword".}
  test "compacting, and a new password, ask for a whole save":
    var
      root = freshStore("whole", true)
      S = openNotes(root, true, cfg(true))
    discard S.put(note(9))
    check S.save().ok
    check S.generation == firstSave
    check S.delete(S.idAt(0'u32))
    check S.compact().ok
    check S.save().ok
    check S.generation == firstSave + 1
    discard S.put(note(10))
    check S.save().ok
    check S.generation == firstSave + 1
    S.password = "other"
    check S.save() == (true, "")
    check S.generation == firstSave + 2
    S.close()
    expect IOError: discard openNotes(root, true, cfg(true))
    S = openSession[Note](root, "main", cfg(true), password = "other")
    check S.entryCount() == uint32(baseRows + 1)
    S.close()

  # {.testKind: tkFuzz, covers: "readChanges|cutUnfinished".}
  test "a change file cut at any byte opens with every save before the cut":
    for sealed in [false, true]:
      var
        root = freshStore("cut", sealed, 60)
        S = openNotes(root, sealed, cfg(sealed))
        ends: seq[int] = @[0]
        whole = ""
        path = tailOf(root)
      for i in 0 ..< 3:
        discard S.put(note(20 + i))
        check S.save().ok
        ends.add int(getFileSize(path))
      S.close()
      whole = readFile(path)
      var cut = 0
      while cut <= whole.len:
        writeFile(path, whole[0 ..< cut])
        var full = 0
        for e in ends[1 .. ^1]:
          if e <= cut: full = full + 1
        S = openNotes(root, sealed, cfg(sealed), readOnly = true)
        check S.entryCount() == uint32(60 + full)
        check (S.unfinished > 0) == (cut notin ends and cut != 48)
        S.close()
        check int(getFileSize(path)) == cut              # a reader changes nothing
        cut = cut + (if sealed: whole.len div 5 else: 7)     # a password costs a second
      # the writer cuts it off, keeps the bytes, and goes on behind the last good save
      writeFile(path, whole[0 ..< ends[^1] - 5])
      S = openNotes(root, sealed, cfg(sealed))
      check S.entryCount() == 62'u32
      check int(getFileSize(path)) == ends[^2]
      check readFile(cutPathOf(path)) == whole[ends[^2] ..< ends[^1] - 5]
      discard S.put(note(30))
      check S.save().ok
      S.close()
      S = openNotes(root, sealed, cfg(sealed))
      check titles(S)[^1] == "t30"
      S.close()

  # {.testKind: tkFuzz, covers: "readChanges|verifyStoreIntegrity".}
  test "a flipped byte never gives other rows, and never crashes":
    for sealed in [false, true]:
      var
        root = freshStore("flip", sealed, 60)
        S = openNotes(root, sealed, cfg(sealed))
        path = tailOf(root)
        whole = ""
        want: seq[string] = @[]
        seen = 0
      for i in 0 ..< 3:
        discard S.put(note(20 + i))
        check S.save().ok
      want = titles(S)
      S.close()
      whole = readFile(path)
      var p = 0
      while p < whole.len:
        var raw = whole
        raw[p] = char(uint8(raw[p]) xor 0x10'u8)
        writeFile(path, raw)
        try:
          S = openNotes(root, sealed, cfg(sealed), readOnly = true)
          check titles(S) == want[0 ..< int(S.entryCount())]
          S.close()
        except IOError, ValueError:
          seen = seen + 1
        p = p + (if sealed: whole.len div 5 else: 5)
      check seen > 0
      if not sealed:
        # not sealed is a note, no damage; damage in the change file is a problem
        writeFile(path, whole)
        check verifyStoreIntegrity(root).ok and verifyStoreIntegrity(root).notes.len == 1
        var raw = whole
        raw[200] = char(uint8(raw[200]) xor 1'u8)
        writeFile(path, raw)
        check verifyStoreIntegrity(root).problems.len == 1
      if sealed:
        writeFile(path, whole)
        check verifyStoreIntegrity(root).ok
        var raw = whole
        raw[200] = char(uint8(raw[200]) xor 1'u8)
        writeFile(path, raw)
        check not verifyStoreIntegrity(root).ok

  # {.testKind: tkFuzz, covers: "readChanges|addRecords".}
  test "sealed records: every flipped byte and every cut is refused or left out":
    var
      dir = getTempDir() / "geist_t_change_sealed"
      key = initSecret(newSeq[uint8](32))
      id = ChangeId(path: dir / "main.tail.g1", databaseId: "main", anchor: newSeq[uint8](32))
      W = writerAt(id, ChangeFile(link: newSeq[uint8](32)))
      F = default(ChangeFile)
      whole = ""
      R: seq[ByteSeq] = @[]
      parts = 0
    removeDir(dir)
    createDir(dir)
    W = writerAt(id, readChanges(id, addr key))
    for i in 0 ..< 3:
      R = @[newRecord(crEntry, uint32(i * 2), [3'u32, 2], [uint8(i), 1, 2, 3, 4], uint64(i))]
      check addRecords(W, R, [ckCascade], addr key).ok
    whole = readFile(id.path)
    F = readChanges(id, addr key, {crEntry})
    check F.parts.len == 3 and F.unfinished == 0
    check F.parts[2].rows == @[2'u8, 1, 2, 3, 4] and F.parts[2].nextId == 2
    check readChanges(id).parts[1].sealed                      # no key: counted, not shown
    for p in 0 ..< whole.len:
      for bit in [1'u8, 0x80]:
        var raw = whole
        raw[p] = char(uint8(raw[p]) xor bit)
        writeFile(id.path, raw)
        try:
          F = readChanges(id, addr key, {crEntry})
          parts = F.parts.len
          # the 8 spare bytes of the file's head mean nothing; else something is missing
          check parts < 3 or p in 40 .. 47
          for i in 0 ..< parts: check F.parts[i].rows == @[uint8(i), 1, 2, 3, 4]
        except IOError, ValueError:
          discard
    for n in 0 ..< whole.len:
      writeFile(id.path, whole[0 ..< n])
      F = readChanges(id, addr key, {crEntry})
      check F.good + F.unfinished == n and F.parts.len < 3

  # {.testKind: tkEdgeCase, covers: "readChanges".}
  test "records of another store, or in another order, are refused":
    var
      a = freshStore("mixa", true, 60)
      b = freshStore("mixb", true, 61)
      S = openNotes(a, true, cfg(true))
    discard S.put(note(1))
    check S.save().ok
    S.close()
    copyFile(tailOf(a), tailOf(b))
    expect IOError: discard openNotes(b, true, cfg(true))
    # a plain record slipped into a sealed store by someone without the key
    var
      id = changeIdOf(liveDataPath(b), "main").value
      W = writerAt(id, ChangeFile())
      R = @[newRecord(crEntry, 61'u32, [], [], 9'u64)]
    removeFile(tailOf(b))
    check addRecords(W, R, [ckNone], nil).ok
    expect IOError: discard openNotes(b, true, cfg(true))

  # {.testKind: tkIntegration, covers: "seekRow|seekRange|seekFixedColumn|observeStore|isStale".}
  test "readers without a session see the rows of the change file":
    var
      root = freshStore("seek", false)
      S = openNotes(root, false, cfg(false))
      seen = observeStore(root).f
      h = openSeek(liveDataPath(root)).value
    check h.rowCount() == uint32(baseRows) and not isStale(h)
    for i in 0 ..< 5: discard S.put(note(500 + i))
    check S.save().ok
    check isStale(h)
    var step = followStore(seen, root)
    check step.ok and step.changed.len == 1
    check step.f.rowsOf(crEntry) == uint32(baseRows + 5)
    check followStore(step.f, root).changed.len == 0
    h = openSeek(liveDataPath(root)).value
    check h.rowCount() == uint32(baseRows + 5)
    check seekObject[Note](h, uint32(baseRows + 4)).title == "t504"
    check seekRange(h, uint32(baseRows - 2), 4'u32).len == 4
    check seekRange(h, uint32(baseRows - 2), 4'u32)[3].data ==
      seekRow(h, uint32(baseRows + 1)).data
    check seekRange(h, uint32(baseRows + 3), 100'u32).len == 2
    check seekFixedColumn(h, 0).len == baseRows + 5
    check seekFixedColumn(h, 0)[^1] == S.idAt(uint32(baseRows + 4))
    S.close()

  # {.testKind: tkIntegration, covers: "growMirrors|snapshot|transposeState".}
  test "mirrors, snapshots and the column copy keep up":
    var
      root = freshStore("copies", false)
      far = getTempDir() / "geist_t_change_mirror"
      c = cfg(false)
      S = default(Session)
      M = default(Session)
    removeDir(far)
    createDir(far)
    c.mirrors = @[far]
    S = openNotes(root, false, c)
    check S.save().ok
    check S.writeTransposedNow(S.generation).ok
    check S.transposeState().state == tsCurrent
    for i in 0 ..< 3:
      discard S.put(note(700 + i))
      check S.save().ok and S.mirrorError == ""
    check S.transposeState().state == tsStale
    M = openNotes(far / "main", false, cfg(false), readOnly = true)
    check titles(M) == titles(S)
    M.close()
    var snap = S.snapshot("three more")
    check snap.ok
    discard S.put(note(800))
    check S.save().ok
    M = openSnapshot[Note](root, "main", snap.value.number)
    check M.entryCount() == uint32(baseRows + 3)
    M.close()
    S.close()

  # {.testKind: tkEdgeCase, covers: "markChangeFiles|checkFolder".}
  test "the folder says that it holds change files, so an older Geist refuses it":
    var
      root = freshStore("format", false)
      S = openNotes(root, false, cfg(false))
    proc formatLine(): string =
      for l in lines(root / "geist.version"):
        if l.startsWith("format"): return l
    check formatLine().endsWith("4")
    discard S.put(note(1))
    check S.save().ok
    S.close()
    check formatLine().endsWith("5")
