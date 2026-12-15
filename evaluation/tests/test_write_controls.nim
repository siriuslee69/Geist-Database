## Write controls: when a store reaches the disk, a second place, how many old
## saves stay, and snapshots (src/geist/writerule.nim, mirrorcopy.nim, snapshot.nim).

import runePragmas
import std/[os, unittest]
import geist
import protocols/containers/answer

type
  Note = object
    title: string
    n: int

proc scratch(name: string): string {.role: helper.} =
  result = getTempDir() / name
  removeDir(result)
  createDir(result)

proc intervalConfig(): GeistConfig {.role: helper.} =
  result = appConfig()
  result.writeMode = wmInterval
  result.writeIntervalSeconds = 3600'u32

suite "how much waits before a save":
  # {.testKind: tkUnit.}
  test "everyRows: the third row saves, the second does not":
    var
      c: GeistConfig = intervalConfig()
      s: Session = default(Session)
    c.writeEveryRows = 3'u32
    s = openSession[Note](scratch("geist_t_wc_rows"), "notes", c)
    discard s.put(Note(title: "a", n: 1))
    discard s.put(Note(title: "b", n: 2))
    check s.dirty
    discard s.put(Note(title: "c", n: 3))
    check not s.dirty
    check s.pendingRows == 0'u32
    s.close()

  # {.testKind: tkUnit.}
  test "everyBytes: a large row saves at once":
    var
      c: GeistConfig = intervalConfig()
      s: Session = default(Session)
    c.writeEveryBytes = 64'u64
    s = openSession[Note](scratch("geist_t_wc_bytes"), "notes", c)
    discard s.put(Note(title: "a", n: 1))
    check s.dirty
    discard s.put(Note(title: newString(100), n: 2))
    check not s.dirty
    s.close()

suite "a second place":
  # {.testKind: tkIntegration.}
  test "every save lands in the mirror, and the mirror opens as a store":
    var
      d: string = scratch("geist_t_wc_m1")
      m: string = scratch("geist_t_wc_m1_mirror")
      c: GeistConfig = appConfig()
      s: Session = default(Session)
      copy: Session = default(Session)
    c.mirrors = @[m]
    s = openSession[Note](d, "notes", c)
    discard s.put(Note(title: "a", n: 1))
    check s.save().ok
    discard s.put(Note(title: "b", n: 2))
    check s.save().ok
    check s.mirrorError == ""
    copy = openSession[Note](m / "notes", "notes", c, readOnly = true)
    check copy.entryCount() == 2'u32
    copy.close()
    s.close()

  # {.testKind: tkEdgeCase.}
  test "an unplugged mirror is named, not created; mirrorRequired fails the save":
    var
      d: string = scratch("geist_t_wc_m2")
      gone: string = getTempDir() / "geist_t_wc_not_plugged_in"
      c: GeistConfig = appConfig()
      s: Session = default(Session)
    removeDir(gone)
    c.mirrors = @[gone]
    s = openSession[Note](d, "notes", c)
    discard s.put(Note(title: "a", n: 1))
    check s.save().ok
    check s.mirrorError.len > 0
    check not dirExists(gone)
    s.config.mirrorRequired = true
    discard s.put(Note(title: "b", n: 2))
    check not s.save().ok
    s.close()

suite "snapshots":
  # {.testKind: tkIntegration.}
  test "a snapshot keeps a save; diffRows says what came, changed and went":
    var
      d: string = scratch("geist_t_wc_snap")
      c: GeistConfig = appConfig()
      s: Session = default(Session)
      old: Session = default(Session)
      first: RowId = 0'u64
      snap: Answer[Snapshot] = default(Answer[Snapshot])
      df: RowDiff = default(RowDiff)
    s = openSession[Note](d, "notes", c)
    first = s.put(Note(title: "a", n: 1))
    discard s.put(Note(title: "b", n: 2))
    snap = s.snapshot("two notes")
    check snap.ok
    check snap.value.number == 1
    check s.set(first, Note(title: "a2", n: 1))
    discard s.put(Note(title: "c", n: 3))
    check s.save().ok
    check s.snapshot("three").value.parent == 1
    old = openSnapshot[Note](d, "notes", 1, c)
    check old.entryCount() == 2'u32
    df = diffRows(old, s)
    check df.added.len == 1
    check df.changed == @[first]
    check df.removed.len == 0
    check snapshots(d).len == 2
    old.close()
    s.close()

suite "rules per store, from the config file":
  # {.testKind: tkUnit.}
  test "[runtime.stores.<name>] reaches only that store; a wrong key is an error":
    var
      d: string = scratch("geist_t_wc_cfg")
      got: Answer[GeistDefaults] = default(Answer[GeistDefaults])
      c: GeistConfig = default(GeistConfig)
    writeFile(d / "default.toml", "[runtime.stores.logins]\nmode = \"interval\"\n" &
      "everySeconds = 60\nmirrors = [\"/mnt/archive\"]\ncopies = 0\n")
    got = loadGeistDefaults(d / "default.toml")
    check got.ok
    useGeistDefaults(got.value)
    c = configFor("logins", appConfig())
    check c.writeMode == wmInterval
    check c.writeIntervalSeconds == 60'u32
    check c.mirrors == @["/mnt/archive"]
    check not c.backup.enabled
    check configFor("chat", appConfig()).mirrors.len == 0
    writeFile(d / "default.toml", "[runtime.stores.logins]\neverySecond = 60\n")
    check not loadGeistDefaults(d / "default.toml").ok
    useGeistDefaults(builtinDefaults())
