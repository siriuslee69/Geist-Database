## ---------------------------------------------------------------------
## Sidecar <- content-addressed store for values too large to inline
## ---------------------------------------------------------------------
##
##   capped/variable column, value too large  ->  <root>/ab/cd/abcdef...  ->  Ref in the row
##                                                                `-> hash verified on read
##
## <root> is one of the store's roots (`roots` below): a folder inside a storage
## path, or the store's own `.geist-sidecar` (storeRootsOf). That own folder is
## the last root, so a store made before storage paths existed still reads.
##
## A payload may have no file in any root. Geist then knows only two things:
##   <hash>.locator   a tracked file where it lies (track.nim)
##   <hash>.note     a note a program left in its place (leaveNote). Geist reads it
##                    and checks its signature (trust.nim); it keeps it while in use
## and when neither is there, it asks `gSidecarProvider` for the bytes.
## Geist never knows where those bytes come from.
##
## WHICH values leave their row (row.nim):
##   variable column   a value at or above `sidecarThreshold` (1 KiB by default)
##   capped column     the same, and also any value wider than the column
##   fixed column      never: its width is fixed by the schema
## Only while sidecars are on. With them off, a capped value that does not fit
## follows the column's overflow policy (cut and counted, or refused). A column
## of slot kind "ref" is always an own-file reference to a payload here.
##
## Naming is content-addressed with two levels of fan-out, so a directory
## never accumulates more than 256 children at either level and identical
## payloads deduplicate for free.

import std/[os, sets, strutils, tables]

import tyr

import runePragmas
import ./durable
import ./types
import ./crypto/hashing
import ./crypto/spread
import ./format
import ./textfile
import ./storage
import ./trust
import protocols/containers/answer

const
  sidecarFolderName*: string = ".geist-sidecar"
    ## The folder inside a store folder that holds the sidecar payloads.
  sidecarsCompiled*: bool = defined(sidecars)
    ## Compile-time switch: `[define] sidecars` in configs/default.toml, or
    ## -d:sidecars. A build without it never writes a sidecar and refuses to
    ## read a row that names one. Inline values work either way.

type
  SidecarStore* {.role: truthState, tag: "sidecar|storageIo|types".} = object
    ## roots: every folder payloads may live in, in the order they are tried. A new
    ##   payload goes to the first root the policy picks; a read searches them all.
    ##   Empty: the store has no folder, so no value may leave its row.
    ## policy: how the root of a new payload is picked (storage.nim).
    ## threshold: byte size at or above which a value moves out of the row.
    ## escapes: whether NEW values may leave their rows (the runtime setting
    ##   `sidecars`). False still lets existing references be read.
    ## hash: content-hash family; the own-file tier addresses BY this hash.
    ## writes/reused: counters surfaced through database metadata.
    roots*: seq[string]
    policy*: StoragePolicy
    threshold*: uint32
    escapes*: bool
    hash*: HashKind
    writes*: uint32
    reused*: uint32
    bytesWritten*: uint64
    ## trust: the keys whose signatures on notes this store believes (trust.nim).
    ## trustUnsigned: whether a payload may be fetched on a note that is unsigned,
    ##   or on no note at all, by its hash alone (`[default] unsafeRetrieval`).

    trust*: TrustTable
    trustUnsigned*: bool
    trustErr*: string
    ## unsaved: payloads written and not settled yet, by their final path. A new payload
    ##   is then written at once but waits for the disk only when `settlePayloads` runs,
    ##   as part of the save: a put costs a write, not a wait. nil for anyone who writes
    ##   payloads without saving a store afterwards; those wait at once.
    ##   A ref, because every row writer holds a copy of this object, and all of them
    ##   add to the one list of their session.
    unsaved*: ref HashSet[string]
      ## trustErr: why the trusted keys file could not be read, "" when it could. A
      ## store with such an error refuses every note rather than trust by accident.

const
  unsavedSuffix* = ".new"
    ## A payload that is not on the disk for sure carries it, so a power cut can never
    ## leave half a payload under the name that says it is whole.

proc putLate*(S: var SidecarStore) {.role: configurator.} =
  ## S: the store of a session that saves; see `unsaved`.
  new(S.unsaved)

proc initSidecarRoots*(roots: seq[string], threshold: uint32 = defaultSidecarThreshold,
    hash: HashKind = hkBlake3, policy: StoragePolicy = spPriority): SidecarStore {.
    role: configurator, tag: "sidecar|storageIo".} =
  ## roots: the folders payloads may live in, in the order they are tried. A new
  ##   payload goes to the first root the policy picks. An empty list disables
  ##   the store.
  ## threshold: size at or above which values are externalised.
  ## hash: content-hash family. Always applied at full width here, because
  ##   in this tier the digest is the path: truncating it would turn a
  ##   chosen-payload collision into a 2^64 search.
  ## policy: how the root is picked (see storage.nim, Def. 1 and 2).
  result.roots = roots
  result.policy = policy
  result.threshold = if threshold == 0'u32: defaultSidecarThreshold
    else: threshold
  result.escapes = true
  result.hash = hash

proc initSidecarStore*(root: string,
    threshold: uint32 = defaultSidecarThreshold,
    hash: HashKind = hkBlake3): SidecarStore {.
    role: configurator, tag: "sidecar|storageIo".} =
  ## root: one sidecar folder, created lazily on first write. "" disables the store.
  var
    roots: seq[string] = @[]
  if root.len > 0:
    roots.add root
  result = initSidecarRoots(roots, threshold, hash)

proc sidecarLocator*(A: openArray[uint8]): string {.role: helper,
    tag: "sidecar|storageIo".} =
  ## A: content hash whose two-level fan-out path is returned.
  var
    h: string = ""
  h = hexOf(A)
  result = h[0 .. 1] & "/" & h[2 .. 3] & "/" & h

proc storeFolderName*(baseDir: string): string {.role: helper,
    tag: "sidecar|storageIo".} =
  ## baseDir: a store folder. The name its sidecar folder takes inside a storage
  ## path: the store's folder name, then 12 hex digits of the hash of its absolute
  ## path. Two stores never share a name, so one store's sweep cannot delete the
  ## payloads of another. Moving a store changes its absolute path, so its storage
  ## folders must move with it, or their payloads read as missing (loudly).
  var
    full: string = absolutePath(baseDir).strip(chars = {'/', '\\'})
    digest: ByteSeq = geistHash(hkBlake3, cast[ByteSeq](full), fullDigestBytes)
  result = extractFilename(full) & "-" & hexOf(digest[0 ..< 6]) & ".geist-sidecar"

proc storeRootsOf*(baseDir: string, paths: seq[string]): seq[string] {.
    role: configurator, tag: "sidecar|storageIo".} =
  ## baseDir/paths: the folders a store's payloads may live in: one folder inside each
  ## storage path (named by storeFolderName), then the store's own folder LAST.
  ## Payloads made before storage paths existed stay readable there, and it is the
  ## fallback when no storage path has room.
  for p in paths:
    result.add p / storeFolderName(baseDir)
  result.add baseDir / sidecarFolderName

proc storedAt*(s: SidecarStore, locator: string): string {.role: helper,
    tag: "sidecar|storageIo".} =
  ## s/locator: the path of a stored file (payload or locator) in the first root
  ## that holds it, or "" when no root does.
  for r in s.roots:
    if fileExists(r / locator):
      return r / locator
  result = ""

proc writeRootFor*(s: SidecarStore, need: int64): string {.role: parser,
    tag: "sidecar|storageIo".} =
  ## s/need: the root a new payload of `need` bytes goes to, by the store's policy.
  ## "" when no root can take it. A root is usable only when the folder holding it
  ## exists, so a storage path on an unplugged drive is never written into.
  var
    free: Table[string, FreeSpace] = initTable[string, FreeSpace]()
    speeds: Table[string, float] = initTable[string, float]()
    order: seq[string] = @[]
    storagePath: string = ""
  for r in s.roots:
    # Room and speed belong to the storage path the root sits in, not to the root.
    storagePath = parentDir(r)
    if dirExists(storagePath):
      free[r] = freeSpaceOf(storagePath)
      speeds[r] = measuredSpeedOf(storagePath)
  order = orderedByPolicy(s.roots, s.policy, free, uint64(max(need, 0'i64)), speeds)
  if order.len > 0:
    result = order[0]

proc canEscape*(s: SidecarStore): bool {.role: parser, inline,
    tag: "sidecar|read".} =
  ## s: sidecar store. True when NEW values may leave their rows: this build has
  ## sidecars, the runtime setting allows them, and the store has a folder.
  result = sidecarsCompiled and s.escapes and s.roots.len > 0

proc shouldExternalise*(s: SidecarStore, n: int): bool {.role: parser, inline,
    tag: "sidecar|read".} =
  ## s: sidecar store carrying the threshold.
  ## n: candidate value length in bytes. At or above the threshold, and only
  ## when `canEscape` says a value may leave its row.
  result = s.canEscape() and uint32(n) >= s.threshold

proc describeRef*(r: Ref): string {.role: helper,
    tag: "formatting|sidecar".} =
  ## r: reference rendered for a CLI listing. A size is deliberately not
  ## shown: it is no longer stored, and reading the payload just to print
  ## its length would defeat the point of a cheap listing.
  case r.target
  of rtSidecar:
    result = "<sidecar " & hexOf(r.hash)[0 .. 15] & "...>"
  of rtPacked:
    result = "<packed " & $r.fileId & ":" & $r.slot & ">"
  of rtEntry:
    result = "<entry " & $r.entryId & ">"
  of rtExternal:
    result = "<external " & r.databaseId & ">"

proc refLocator*(r: Ref): string {.role: helper,
    tag: "sidecar|storageIo".} =
  ## r: own-file reference whose path is DERIVED, never stored. This is the
  ## whole reason the cell is 33 bytes instead of 118.
  result = sidecarLocator(r.hash)

proc payloadAt*(s: SidecarStore, locator: string): string {.role: helper,
    tag: "sidecar|storageIo".} =
  ## s/locator: where the payload can be read now, or "". One of this session that is
  ## not settled yet counts. The last look is for one settled between the two before.
  result = s.storedAt(locator)
  if result.len > 0 or s.unsaved == nil:
    return
  for r in s.roots:
    if (r / locator) in s.unsaved[] and fileExists(r / (locator & unsavedSuffix)):
      return r / (locator & unsavedSuffix)
  result = s.storedAt(locator)

proc writeUnsaved(path: string, A: openArray[uint8]): Outcome {.role: dataWriter,
    tag: "sidecar|storageIo|write".} =
  ## path/A: written and handed to the system, without waiting for the disk.
  var
    f: File = nil
    good: bool = false
  createDir(parentDir(path))
  if not open(f, path, fmWrite):
    return failed("cannot open for writing: " & path)
  good = f.appendBytes(A)
  good = f.handedOver() and good
  f.close()
  if good:
    return succeeded()
  removeFile(path)
  result = failed("could not write all of " & path & " (is the disk full?)")

proc settleOne(env: pointer, i: int) {.role: dataWriter, nimcall, gcsafe.} =
  ## env: seq of final paths. i: that payload, on the disk under its final name.
  ## One that is there already was settled by an earlier try.
  var
    path: string = cast[ptr seq[string]](env)[i]
    f: File = nil
    good: bool = false
  if not fileExists(path & unsavedSuffix) and fileExists(path):
    return
  if not open(f, path & unsavedSuffix, fmReadWriteExisting):
    raise newException(IOError, "a payload is gone before it was saved: " & path)
  good = f.syncFile()
  f.close()
  if not good:
    raise newException(IOError, "could not write all of " & path & " (is the disk full?)")
  moveFile(path & unsavedSuffix, path)

proc settleDir(env: pointer, i: int) {.role: dataWriter, nimcall, gcsafe.} =
  ## env: seq of folders. i: that folder's list of names, on the disk.
  syncDir(cast[ptr seq[string]](env)[i]).orRaise(IOError)

proc settlePayloads*(P: seq[string]): Outcome {.role: orchestrator,
    tag: "sidecar|storageIo|write".} =
  ## P: `unsaved` of a store -> all of them on the disk under their final names.
  ##
  ##   ab/cd/<hash>.new ──fsync──▶ rename ──▶ ab/cd/<hash>, then each folder once
  ##
  ## The waits happen side by side: a disk takes many at once, so a thousand payloads
  ## cost about as much as a few dozen one after the other.
  var
    A: seq[string] = P
    D: HashSet[string] = default(HashSet[string])
    dirs: seq[string] = @[]
  if P.len == 0:
    return succeeded()
  for path in P:
    D.incl(parentDir(path))
    D.incl(parentDir(parentDir(path)))
    D.incl(parentDir(parentDir(parentDir(path))))
  for d in D:
    dirs.add(d)
  try:
    spread(A.len, A.len * worthBytes, addr A, settleOne)
    spread(dirs.len, dirs.len * worthBytes, addr dirs, settleDir)
    result = succeeded()
  except CatchableError as e:
    result = failed(e.msg)

proc putSidecar*(S: var SidecarStore, A: openArray[uint8]): Ref {.
    role: dataWriter, tag: "sidecar|storageIo|write".} =
  ## S: sidecar store updated with write counters.
  ## A: payload written under its own content hash.
  var
    hash: ByteSeq = @[]
    locator: string = ""
    full: string = ""
    root: string = ""
  hash = geistHash(S.hash, A, fullDigestBytes)
  locator = sidecarLocator(hash)
  result.target = rtSidecar
  result.hash = hash
  if S.payloadAt(locator).len > 0:
    S.reused = S.reused + 1'u32
    return
  root = S.writeRootFor(int64(A.len))
  if root.len == 0:
    raise newException(IOError, "no storage path has room for a sidecar of " &
      $A.len & " bytes; add a folder to [default] storage or free some space")
  full = root / locator
  if S.unsaved != nil:
    writeUnsaved(full & unsavedSuffix, A).orRaise(IOError)
    S.unsaved[].incl(full)
  else:
    replaceDurable(full, A).orRaise(IOError)
  S.writes = S.writes + 1'u32
  S.bytesWritten = S.bytesWritten + uint64(A.len)

const
  locatorSuffix*: string = ".locator"
    ## A locator names a payload that is NOT in the sidecar folder: a tracked
    ## file, where it lies. It sits beside where the payload would be.

type
  SidecarLocator* {.role: truthState, tag: "sidecar|types".} = object
    ## kind: "path", a tracked file read where it lies.
    ## hash: the content hash the row keeps. The payload must hash to it.
    ## size: bytes when the file was tracked. A different size means it changed.
    ## name: what the file is called, for a person reading the listing.
    ## target: the path the file lies at.
    kind*: string
    hash*: ByteSeq
    size*: int64
    name*: string
    target*: string

  SidecarProvider* {.role: dataFetcher, tag: "sidecar|storageIo|read".} = proc (
    s: SidecarStore, hash: ByteSeq, note: SidecarNote, trust: NoteTrust): Answer[ByteSeq] {.
        closure, gcsafe.}
    ## s/hash: asked for the payload of a hash that `s` has no file for.
    ## note/trust: the note beside it, already parsed, and how far Geist trusts it.
    ##   With no note at all, note.hash is empty and trust is ntNone.
    ## Returns the bytes, or why not. Geist does not care where the bytes come from.
    ## The caller checks them against the hash, so a provider that returns other
    ## bytes is refused.

var
  gUnsafeReads*: uint32 = 0'u32
    ## Payloads this run took WITHOUT a trusted signature (hash alone, allowed by
    ## `trustUnsigned`). A tool can report it, so unsafe reads are never silent.
  gSidecarProvider*: SidecarProvider = nil
    ## Installed by a program that can supply payloads this store does not hold
    ## (nebel does, see nebel/remote_sidecar.nim). Unset: a missing payload is an
    ## error, and the error says so.

const
  noteSuffix*: string = ".note"
    ## A note a program left in place of a payload (Def. 6). It is named after the
    ## payload, and Geist reads it with parseNote (trust.nim).

proc locatorPathOf*(s: SidecarStore, hash: ByteSeq): string {.role: helper,
    tag: "sidecar|storageIo".} =
  ## s/hash: where the locator for this content hash is kept.
  var
    root: string = s.writeRootFor(0'i64)
  result = ""
  if root.len > 0:
    result = root / (sidecarLocator(hash) & locatorSuffix)

proc locatorText*(l: SidecarLocator): string {.role: helper,
    tag: "sidecar|write".} =
  ## l: the locator as text, with its digest last (see textfile.nim).
  var
    pairs: seq[tuple[key, value: string]] = @[
      ("geist-locator", "1"), ("kind", l.kind), ("hash", hexOf(l.hash)),
      ("size", $l.size), ("name", l.name), ("target", l.target)]
  result = renderFile(pairs)

proc parseLocator*(text: string): Answer[SidecarLocator] {.
    role: parser, tag: "sidecar|read".} =
  ## text: a locator file. Refused when the digest does not match or a field is
  ## missing: a locator that cannot be trusted names nothing.
  var
    got: Table[string, string] = parseKeyFile(text).orReturn
  for key in ["kind", "hash", "size", "target"]:
    if not got.hasKey(key):
      return failed("a locator must say " & key)
  result.value.kind = got["kind"]
  result.value.hash = unhexText(got["hash"])
  if result.value.hash.len == 0:
    result.err = "a locator's hash is not hex"
    return
  try:
    result.value.size = parseBiggestInt(got["size"])
  except ValueError:
    result.err = "a locator's size is not a number"
    return
  result.value.name = got.getOrDefault("name", "")
  result.value.target = got["target"]
  result.ok = true

proc putLocator*(s: SidecarStore, l: SidecarLocator): Outcome {.
    role: dataWriter, tag: "sidecar|storageIo|write".} =
  ## s/l: write the locator for a payload that lives outside the sidecar folder.
  ## Written beside its name and renamed into place, so a crash leaves the old file
  ## or the new one. Refused while sidecars are off for this store.
  var
    path: string = locatorPathOf(s, l.hash)
  if not s.canEscape():
    return failed("sidecars are off for this store, so no locator is written")
  if path.len == 0:
    return failed("no storage path has room for a locator")
  createDir(parentDir(path))
  result = replaceDurable(path, locatorText(l))

proc applyTrust*(s: var SidecarStore, path: string, trustUnsigned: bool) {.
    role: configurator, tag: "cryptoBoundary|storageIo|read".} =
  ## s/path/trustUnsigned: the keys this store believes, from the trusted keys file at
  ## `path` ("" is the default place), and the unsafe-retrieval policy. A file that
  ## cannot be read is recorded in trustErr, and notes are then refused.
  var
    loaded: Answer[TrustTable] = default(Answer[TrustTable])
  loaded = loadTrustFile(path)
  if loaded.ok:
    s.trust = loaded.value
    s.trustErr = ""
  else:
    s.trust = TrustTable()
    s.trustErr = loaded.err
  s.trustUnsigned = trustUnsigned

proc noteOfPayload*(path: string): string {.role: parser, tag: "sidecar|storageIo".} =
  ## path: a file inside a sidecar folder, relative to it, with '/' between parts.
  ## Returns the payload it belongs to. A payload is named by its hash, which has no
  ## dot, and a file beside it is named <hash>.note, so the name is cut at the
  ## first dot after the last '/':
  ##
  ##   ab/cd/<hash>.locator   ->  ab/cd/<hash>
  ##   ab/cd/<hash>           ->  ab/cd/<hash>
  var
    dot: int = path.find('.', path.rfind('/') + 1)
  result = if dot < 0: path else: path[0 ..< dot]

proc leaveNote*(s: SidecarStore, hash: ByteSeq, text: string): Outcome {.
    role: dataWriter, tag: "sidecar|storageIo|write".} =
  ## s/hash/text: put a note in the place of the payload of `hash`. `text` is a note
  ## as trust.nim renders it. The note is written beside the payload as <hash>.note,
  ## and the payload file is removed. The note is renamed into place first, so a crash
  ## leaves the payload or the note, never neither. The sweep keeps a note while its
  ## payload is referenced. Refused when the payload is not stored here.
  var
    full: string = s.storedAt(sidecarLocator(hash))
  if full.len == 0:
    return failed("no payload with that hash is stored here, so there is nothing " &
      "to leave a note for")
  result = replaceDurable(full & noteSuffix, text)
  if result.ok:
    removeFile(full)

proc hashFileFor*(k: HashKind, path: string): ByteSeq {.role: parser,
    tag: "cryptoBoundary|storageIo|read".} =
  ## k/path: the content hash of a file under family k. BLAKE3 is streamed, so a
  ## large file is hashed without being read whole. The other families read it.
  if k == hkBlake3:
    result = blake3HashFile(path, fullDigestBytes)
  else:
    result = geistHash(k, cast[ByteSeq](readFile(path)), fullDigestBytes)

proc readProvided*(s: SidecarStore, r: Ref): Answer[ByteSeq] {.
    role: dataFetcher, tag: "sidecar|storageIo|read".} =
  ## s/r: the payload of a row that has no file here. Its note, if there is one, is
  ## read and checked first (trust.nim):
  ##   a note that does not read, or names another payload -> refused
  ##   a note whose signature does not verify (ntBad)       -> refused
  ##   an unsigned note, or no note (ntUnsigned / ntNone)    -> refused unless
  ##       `trustUnsigned` says a hash alone is enough; then it is counted
  ## Only then the provider is asked. Its bytes are checked against the row's hash.
  var
    got: ByteSeq = default(ByteSeq)
    parsed: SidecarNote = default(SidecarNote)
    note: SidecarNote = SidecarNote()
    trust: NoteTrust = ntNone
    check: ByteSeq = @[]
    path: string = s.storedAt(r.refLocator() & noteSuffix)
  if path.len > 0 and s.trustErr.len > 0:
    return failed("the note beside payload " & hexOf(r.hash)[0 .. 15] &
      "... cannot be checked: " & s.trustErr)
  if path.len > 0:
    parsed = parseNote(readFile(path)).orReturn("the note beside payload " & hexOf(
        r.hash)[0 .. 15] & "... cannot be trusted: ")
    if parsed.hash != r.hash:
      return failed("the note beside payload " & hexOf(r.hash)[0 .. 15] &
        "... names another payload")
    note = parsed
    trust = trustOf(note, s.trust)
  if trust == ntBad:
    return failed("the note for payload " & hexOf(r.hash)[0 .. 15] &
      "... has a signature that does not verify under the trusted keys")
  if trust != ntSigned and not s.trustUnsigned:
    return failed("payload " & hexOf(r.hash)[0 .. 15] & "... has no trusted " &
      "signature, and unsafe retrieval is off ([default] unsafeRetrieval)")
  if gSidecarProvider.isNil:
    if path.len > 0:
      result.err = "the payload is held elsewhere (its note is " & path &
        "), and no provider is installed to fetch it"
    else:
      result.err = "sidecar payload is missing: " & hexOf(r.hash)[0 .. 15] &
        "... and no provider is installed to supply it"
    return
  got = gSidecarProvider(s, r.hash, note, trust).orReturn
  check = geistHash(s.hash, got, r.hash.len)
  if not constantTimeEq(check, r.hash):
    return failed("the provider returned bytes that fail hash verification for " &
      hexOf(r.hash)[0 .. 15] & "...")
  if trust != ntSigned:
    gUnsafeReads = gUnsafeReads + 1'u32
  result.value = got
  result.ok = true

proc readLocated*(s: SidecarStore, r: Ref, lf: string): Answer[ByteSeq] {.
    role: dataFetcher, tag: "sidecar|storageIo|read".} =
  ## s/r/lf: the payload of a reference whose locator is `lf`. Its locator names
  ## where the bytes lie, and they are verified against the row's hash before they
  ## are returned. A file that changed since it was tracked is refused.
  var
    parsed: SidecarLocator = parseLocator(readFile(lf)).orReturn(
        "locator " & lf & " cannot be trusted: ")
    check: ByteSeq = @[]
  if parsed.hash != r.hash:
    return failed("locator " & lf & " names another payload than the row does")
  if parsed.kind != "path":
    return failed("locator " & lf & " has an unknown kind '" & parsed.kind & "'")
  if not fileExists(parsed.target):
    return failed("tracked file is missing: " & parsed.target)
  if getFileSize(parsed.target) != parsed.size:
    return failed("tracked file changed size since it was tracked: " & parsed.target)
  check = hashFileFor(s.hash, parsed.target)
  if not constantTimeEq(check, r.hash):
    return failed("tracked file failed hash verification (its content changed): " &
      parsed.target)
  result.value = cast[ByteSeq](readFile(parsed.target))
  result.ok = true

proc getSidecar*(s: SidecarStore, r: Ref): Answer[ByteSeq] {.
    role: dataFetcher,
    tag: "sidecar|storageIo|read".} =
  ## s: sidecar store to read from.
  ## r: reference produced by `putSidecar`; its hash is re-verified.
  when not sidecarsCompiled:
    return failed("this build was compiled with sidecars off, so a row " &
      "that names a sidecar cannot be read; build with [define] sidecars = true")
  var
    full: string = ""
    lf: string = ""
    raw: string = ""
    check: ByteSeq = @[]
    locator: string = ""
  if not validRef(r):
    return failed("sidecar reference has no full-width hash, so it addresses nothing")
  locator = r.refLocator()
  full = s.payloadAt(locator)
  if full.len == 0:
    lf = s.storedAt(locator & locatorSuffix)
    if lf.len > 0:
      return readLocated(s, r, lf)
    return readProvided(s, r)
  raw = readFile(full)
  result.value = cast[ByteSeq](raw)
  # Re-hashing is the integrity check, not overhead: the path only says
  # WHERE the bytes are, and the row's committed hash is what says they
  # are the right bytes. That hash is inside a Merkle leaf, so a tampered
  # payload cannot be made to verify without forging the root.
  check = geistHash(s.hash, result.value, r.hash.len)
  if not constantTimeEq(check, r.hash):
    return failed("sidecar payload failed hash verification: " & locator)
  result.ok = true

proc encodeRef*(r: Ref): ByteSeq {.role: encryptor,
    tag: "codecBoundary|sidecar|write".} =
  ## r: reference serialised into a cluster overflow region.
  ##
  ##   rtSidecar  tag | hash32                     33 B
  ##   rtPacked   tag | hash16 | fileId | slot      23 B
  ##
  ## The previous encoding was 118 B, of which 66 were a hex rendering of
  ## the 32-byte hash stored immediately after it. Neither the locator nor
  ## the size is written now: the locator is `hex(hash)` (a pure function
  ## of a field already present) and the size is known by the file or the
  ## slot row. See docs/STORAGE_PLAN.md 6.1.
  var
    i: int = 0
  result = @[]
  result.add uint8(ord(r.target))
  case r.target
  of rtSidecar, rtExternal:
    while i < r.hash.len:
      result.add r.hash[i]
      i = i + 1
  of rtPacked:
    while i < r.hash.len:
      result.add r.hash[i]
      i = i + 1
    result.add uint8(r.fileId and 0xFF'u16)
    result.add uint8((r.fileId shr 8) and 0xFF'u16)
    i = 0
    while i < 4:
      result.add uint8((r.slot shr (i * 8)) and 0xFF'u32)
      i = i + 1
  of rtEntry:
    i = 0
    while i < 8:
      result.add uint8((r.entryId shr (i * 8)) and 0xFF'u64)
      i = i + 1

proc decodeRef*(A: openArray[uint8]): Ref {.role: parser,
    tag: "codecBoundary|sidecar|read".} =
  ## A: bytes produced by `encodeRef`, POSSIBLY PADDED.
  ##
  ## Each target implies its own length, so a reference is self-delimiting
  ## and decodes correctly out of a `colCapped` column wider than it is.
  ## Deriving the hash width from `A.len` instead would read the column's
  ## zero padding as part of the digest and fail verification.
  var
    i: int = 0
    n: int = 0
  if A.len < refTagBytes + 1:
    return
  result.target = enumAt[RefTarget](A[0], "reference target")
  case result.target
  of rtSidecar, rtExternal:
    n = min(fullDigestBytes, A.len - refTagBytes)
    result.hash = newSeq[uint8](n)
    while i < n:
      result.hash[i] = A[refTagBytes + i]
      i = i + 1
  of rtPacked:
    n = shortDigestBytes
    if A.len < refTagBytes + n + 6:
      return
    result.hash = newSeq[uint8](n)
    while i < n:
      result.hash[i] = A[refTagBytes + i]
      i = i + 1
    result.fileId = uint16(A[refTagBytes + n]) or
      (uint16(A[refTagBytes + n + 1]) shl 8)
    i = 0
    while i < 4:
      result.slot = result.slot or
        (uint32(A[refTagBytes + n + 2 + i]) shl (i * 8))
      i = i + 1
  of rtEntry:
    i = 0
    while i < 8 and refTagBytes + i < A.len:
      result.entryId = result.entryId or
        (uint64(A[refTagBytes + i]) shl (i * 8))
      i = i + 1
