## ---------------------------------------------------------------------
## Durable <- writes that survive a crash, and the rename that publishes
## ---------------------------------------------------------------------
##
##   writeDurable(p, A)        bytes (or pieces) -> new file -> flush -> fsync
##   replaceDurable(p, A|s)    bytes -> p.tmp -> fsync -> rename -> fsync dir
##   syncDir(d)                make a rename itself durable
##   shortenFile(p, n)         the file cut to its first n bytes
##   private = true            only the owner may read the file (0600), and it is
##                             so BEFORE the first byte is written: keys, secrets
##
## A full disk is an error here, never a short file called saved: the flush is
## asked whether it worked (`syncFile`), and a file that did not fit is removed.
##
## Why two shapes:
##
##   a NEW file (generation N+1)     already has a name nobody reads yet,
##                                   so writing it and fsyncing is enough
##   a file replaced IN PLACE        (the manifest) can be observed while
##                                   half written, so it is staged beside
##                                   itself and renamed over
##
## `rename()` is atomic on POSIX and `MoveFileEx` is on Windows. That is the
## whole reason the generation manifest exists: three artifacts must appear
## together, and only one file is ever renamed.
##
##   write .gN+1 ---> fsync ---> verify ---> rename current ---> fsync dir
##        |              |          |             |                  |
##    still invisible    |    reject a bad     THE atomic       so the swap
##    to any reader      |    write BEFORE      step            outlives a
##                  bytes are on   publishing                   power cut
##                  the platter
##
## Without the fsync, "the bytes are in the file" only means the kernel
## agreed to remember them. A power cut before writeback loses them and
## leaves a file whose name says it is complete.

import std/os

import runePragmas
import protocols/containers/answer

when defined(posix):
  import std/posix
elif defined(windows):
  import std/winlean

  proc flushFileBuffers(h: Handle): WINBOOL {.role: dataWriter,
    importc: "FlushFileBuffers", stdcall, dynlib: "kernel32".}

proc cFlush(f: File): cint {.role: dataWriter, importc: "fflush", header: "<stdio.h>".}
  ## f: 0 when every byte waiting in memory was taken by the system. Nim's own
  ## `flushFile` throws this answer away, and with it "no space left".

proc cFailed(f: File): cint {.role: parser, importc: "ferror", header: "<stdio.h>".}
  ## f: not 0 when an EARLIER write to this file failed.

proc cWrite(p: pointer, size, n: csize_t, f: File): csize_t {.role: dataWriter,
  importc: "fwrite", header: "<stdio.h>".}
  ## p/size/n/f: how many of the n pieces were taken.

proc appendBytes*(f: File, A: openArray[uint8]): bool {.role: dataWriter,
    tag: "storageIo|write".} =
  ## f/A: written at the end of what was written so far. False when not all of it
  ## fit. (Nim's `writeBuffer` raises instead, so a caller that asks for the count
  ## never gets to clean up.) True is not yet "on the disk": `syncFile` says that.
  result = A.len == 0 or cWrite(unsafeAddr A[0], 1, csize_t(A.len), f) == csize_t(A.len)

proc handedOver*(f: File): bool {.role: dataWriter, tag: "storageIo|write".} =
  ## f: everything written so far is out of this program and with the system; false
  ## when any of it did not fit. It outlives a crash of the program, not a power
  ## cut: `syncFile` is the stronger promise, and slower.
  result = cFlush(f) == 0 and cFailed(f) == 0

proc syncFile*(f: File): bool {.role: dataWriter,
    tag: "storageIo|write".} =
  ## f: an open file. Everything written so far goes to the device. False when
  ## any of it did not fit; the file is then shorter than what was written.
  if not f.handedOver():
    return false
  when defined(posix):
    result = fsync(getFileHandle(f)) == 0
  elif defined(windows):
    result = flushFileBuffers(getOsFileHandle(f)) != 0
  else:
    result = true

proc syncDir*(dir: string): Outcome {.role: dataWriter,
    tag: "storageIo|write".} =
  ## dir: directory whose ENTRY LIST is made durable, which is what a
  ## rename actually changes. Renaming without this can leave a committed
  ## manifest pointing at a name the directory forgot.
  ##
  ## Windows has no directory handle to flush and does not need one: its
  ## metadata journal covers the rename, so this succeeds by doing nothing.
  var
    fd: cint = 0
  result = succeeded()
  when defined(posix):
    if dir.len == 0:
      return succeeded()
    fd = open(dir.cstring, O_RDONLY)
    if fd < 0:
      return failed("cannot open directory for sync: " & dir)
    if fsync(fd) != 0:
      discard close(fd)
      return failed("fsync failed on directory: " & dir)
    discard close(fd)

proc shortenFile*(path: string, bytes: int64): Outcome {.
    role: dataWriter, tag: "storageIo|write".} =
  ## path/bytes: the file keeps its first `bytes` bytes, and that is on the disk
  ## when this returns. Needs no free room, so it works on a full disk.
  var
    f: File = nil
    done: bool = false
  when defined(windows):
    var high: LONG = 0
  if not open(f, path, fmReadWriteExisting):
    return failed("cannot open for writing: " & path)
  when defined(windows):
    high = LONG(bytes shr 32)
    discard setFilePointer(getOsFileHandle(f), LONG(cast[int32](bytes and 0xFFFFFFFF)), addr high,
      FILE_BEGIN)
    done = setEndOfFile(getOsFileHandle(f)) != 0
  else:
    done = ftruncate(getFileHandle(f), Off(bytes)) == 0
  done = done and syncFile(f)
  f.close()
  if not done:
    return failed("cannot shorten " & path)
  result = succeeded()

proc keepPrivate(path: string, private: bool) {.role: dataWriter,
    tag: "storageIo|write".} =
  ## path/private: nobody but the owner may read it, when `private`. Windows keeps
  ## the rights of the user's own folder.
  when defined(posix):
    if private:
      setFilePermissions(path, {fpUserRead, fpUserWrite})

type
  ByteRun* = tuple[at: ptr uint8, len: int]
    ## ByteRun that belong to somebody else, who keeps them until the write is done.

proc bytesOf*(A: openArray[uint8]): ByteRun {.role: helper, inline.} =
  ## A: named by its place, not copied.
  if A.len > 0:
    result = (unsafeAddr A[0], A.len)

proc appendRun(f: File, p: ByteRun): bool {.role: dataWriter, inline.} =
  ## f/p: written behind what is there. Nothing to write is fine.
  result = p.len == 0 or f.appendBytes(toOpenArray(
    cast[ptr UncheckedArray[uint8]](p.at), 0, p.len - 1))

proc writeDurable*(path: string, P: openArray[ByteRun], private: bool = false): tuple[
    ok: bool, err: string] {.role: dataWriter, tag: "storageIo|write".} =
  ## path: destination, created or truncated.
  ## P: pieces written one behind the other, flushed and fsynced before this returns.
  ##   In pieces, so a large store is not put together in memory a second time.
  ## private: only the owner may read it.
  ##
  ## Use for a file whose NAME is not yet published -- a new generation.
  ## For anything that exists already, use `replaceDurable`: a failure here
  ## removes the file, so half a file is never left behind.
  var
    f: File = nil
    done: bool = false
  try:
    if parentDir(path).len > 0 and not dirExists(parentDir(path)):
      createDir(parentDir(path))
    if not open(f, path, fmWrite):
      return (false, "cannot open for writing: " & path)
    keepPrivate(path, private)
    done = true
    for p in P:
      done = done and f.appendRun(p)
    done = syncFile(f) and done
    f.close()
    f = nil
    if not done:
      removeFile(path)
      return (false, "could not write all of " & path & " (is the disk full?)")
    result = (true, "")
  except CatchableError as exc:
    if f != nil:
      f.close()
    result = (false, exc.msg)

proc writeDurable*(path: string, A: openArray[uint8], private: bool = false): Outcome {.
    role: dataWriter, tag: "storageIo|write".} =
  ## path/A/private: as above, from one piece.
  result = writeDurable(path, [bytesOf(A)], private)

proc replaceDurable*(path: string, A: openArray[uint8], private: bool = false): tuple[
    ok: bool, err: string] {.role: dataWriter, tag: "storageIo|write".} =
  ## path: file replaced ATOMICALLY -- a reader sees the old bytes or the
  ##   new ones, never a mixture, and never an empty file.
  ## A: payload. private: only the owner may read it.
  var
    tmp: string = path & ".tmp"
    written: Outcome = writeDurable(tmp, A, private)
  if not written.ok:
    return written
  try:
    moveFile(tmp, path)
  except CatchableError as exc:
    removeFile(tmp)
    return (false, exc.msg)
  result = syncDir(parentDir(path))

proc replaceDurable*(path, s: string, private: bool = false): Outcome {.
    role: dataWriter, tag: "storageIo|write".} =
  ## path/s: the same replacement for text -- the manifest and the lock
  ## file, both of which are one line a person may want to read.
  result = replaceDurable(path, toOpenArrayByte(s, 0, s.len - 1), private)
