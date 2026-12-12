## ------------------------------------------------------
## Geist Quickstart <- open, store, query, save, observe
## ------------------------------------------------------
##
## Run from the repo root:
##   nim c -r examples/geist_quickstart.nim

import std/os

import geist

type
  Note = object
    noteId: int
    title: string
    body: string

  ExtendedNote = object
    noteId: int
    title, body, image: string

when isMainModule:
  var
    root: string = ""
    db: Session = default(Session)
    found: seq[Note] = @[]
    seen: tuple[ok: bool, f: GeistFile, path: string, err: string] =
      (false, default(GeistFile), "", "")
    later: FollowStep = default(FollowStep)

  root = getTempDir() / "geist_quickstart"
  removeDir(root)

  db = openGeist[Note](root, appConfig())
  db.put(Note(noteId: 1, title: "first", body: "hello"))
  db.put(Note(noteId: 2, title: "second", body: "world"))
  discard db.subscribe("watcher")
  db.put(Note(noteId: 3, title: "third", body: "after subscribe"))
  discard db.checkpoint("initial import")
  echo "stored: ", db.entryCount()
  echo "save:   ", db.save()

  found = find[Note](db, "title", "second")
  echo "find title=second -> ", found

  echo "changes since subscribe: ", poll(db, "watcher").len
  db.close()

  # An appended field reads as its default until the rows are migrated.
  db = openGeist[ExtendedNote](root, appConfig(), readOnly = true)
  doAssert find[ExtendedNote](db, "title", "second")[0].image == ""
  db.close()

  # observeStore resolves the live generation through the manifest, so it
  # keeps working after a save has published a new file name.
  seen = observeStore(root)
  echo "index-only observe: ", seen.f.indexBytes, " B of ",
    getFileSize(seen.path), " B"

  db = openGeist[Note](root, appConfig())
  db.put(Note(noteId: 4, title: "fourth", body: "later"))
  discard db.save()
  db.close()

  later = followStore(seen.f, root)
  echo "clusters changed since first observation: ", later.changed
  echo "live file now:                            ", later.path.extractFilename

  # Keep the original and publish the wider layout under a different name.
  var
    old = openCollection[ExtendedNote](root, "main", readOnly = true)
    wider = openCollection[ExtendedNote](root, "wider")
    copied = old.migrateAppended(wider)
  doAssert copied.ok, copied.err
  doAssert wider.ids() == old.ids()
  wider.add ExtendedNote(noteId: 5, title: "photo", image: "cover.jpg")
  wider.close()
  old.close()
