## ---------------------------------------------------------------------
## Change file <- what came after the last whole save, one record per save
## ---------------------------------------------------------------------
##
## A store's rows are a log: an edit is a new row, a delete is a marker row. So what
## a save adds is always "the rows since the last save", and only those are written:
##
##   main.ge1st.g7    the whole store, as of the last WHOLE save; never touched again
##   main.tail.g7     ┌──────┬──────────┬──────────┬──────────┐
##                    │ head │ record 1 │ record 2 │ record 3 │ ◀── the next save
##                    └──────┴──────────┴──────────┴──────────┘
##
## Opening reads the whole file, then the records in order. When the change file has
## grown as large as the store, one whole save writes `main.ge1st.g8` and starts anew.
## So a row is written about twice in its life, however large the store is.
##
## ╭─ ❧ Def. 1: the file 🌊
##
##   head, 48 bytes    "GTAIL001"  8 │ anchor 32 │ zero 8
##   anchor            BLAKE3 of the whole file's generation and index: a change file
##                     put beside another store, or another save of it, is refused
##
## ╭─ ❧ Def. 2: one record 🍣         (numbers lowest byte first)
##
##     0  "GEISTREC"                 8
##     8  bytes of the body          8
##    16  cluster                    1   0 meta, 1 entry, 2 journal … (ClusterRole)
##    17  cipher                     1   0: the body is not sealed
##    18  zero                       2
##    20  rows in this record        4
##    24  position of its first row  4
##    28  zero                      28
##    56  salt                      16   random, new for every record
##    72  head check                 8   first bytes of BLAKE3(anchor │ bytes 0..71)
##    80  body                           next row id 8 │ length of each row, 4 each │ rows
##     …  digest                    32   BLAKE3(digest of the record before │ head │ body)
##     …  tag                       32   sealed store: BLAKE3 with a key, of the digest
##
## The digest is made over the body as it lies on the disk, so damage is found without
## a password. The tag proves that a key holder wrote it. Each digest holds the one
## before, so a record cannot be taken out, doubled or moved.
##
## ╭─ ❧ Def. 3: unfinished and damaged 🐦‍🔥
##
##   unfinished   the last record is cut short or its check is wrong, and no good record
##                follows. The power went off during that save; `save` had not said ok.
##                It is left out, and cut off by the next writer.
##   damaged      a record is wrong and good ones follow: IOError. Nothing is guessed.

import std/[os, strutils]

import tyr
import runePragmas
import ./types
import ./format
import ./durable
import ./store
import ./crypto/cipher
import ./crypto/hashing
import protocols/containers/answer

const
  changeSuffix* = ".tail"
  changeMagic = "GTAIL001"
  recordMagic = "GEISTREC"
  changeHead = 48
  recordHead = 80
  recordEnd = 64
    ## digest and tag
  linkBytes = 32

type
  ChangeId* {.role: preparedData.} = object
    ## Which change file: where it lies, and which store and save it belongs to.
    path*: string
    databaseId*: string
    anchor*: ByteSeq

  ChangePart* {.role: preparedData.} = object
    ## The rows one save added to one cluster. nextId: the store's next row id after
    ## that save. sealed: nothing but role, first and count is filled, for want of a key.
    role*: ClusterRole
    first*: uint32
    count*: uint32
    nextId*: uint64
    lens*: seq[uint32]
    rows*: ByteSeq
    sealed*: bool

  ChangeFile* {.role: preparedData.} = object
    ## parts: every good record. good: bytes up to the end of the last good one.
    ## unfinished: bytes after that. link: the digest the next record holds.
    parts*: seq[ChangePart]
    good*: int64
    unfinished*: int64
    link*: ByteSeq

  ChangeWriter* {.role: truthState, expectedCount: 1, lifeCycle: lcSession.} = object
    ## The end of one change file. bytes: 0 while the file is not there yet.
    ## broken: a failed write could not be taken back; the next save is a whole one.
    id*: ChangeId
    link*: ByteSeq
    bytes*: int64
    broken*: bool

proc putMark(A: var ByteSeq, at: int, mark: string) {.role: helper.} =
  ## A/at/mark: the 8 letters a file or a record begins with.
  for i in 0 ..< mark.len:
    A[at + i] = uint8(mark[i])

proc hasMark(A: ByteSeq, at: int, mark: string): bool {.role: parser.} =
  ## A/at/mark: do they stand there?
  if at + mark.len > A.len:
    return false
  for i in 0 ..< mark.len:
    if A[at + i] != uint8(mark[i]):
      return false
  result = true

proc changePathOf*(dataPath: string): string {.role: helper.} =
  ## "…/main.ge1st.g7" -> "…/main.tail.g7"
  var at: int = dataPath.rfind(".ge1st")
  if at < 0:
    return dataPath & changeSuffix
  result = dataPath[0 ..< at] & changeSuffix & dataPath[at + ".ge1st".len .. ^1]

proc cutPathOf*(changePath: string): string {.role: helper.} =
  ## changePath: where the bytes of an unfinished record are kept when they are cut off.
  result = changePath & ".cut"

proc changeIdOf*(dataPath, databaseId: string): Answer[ChangeId] {.role: dataFetcher.} =
  ## dataPath: a whole file. Reads its header and index, never its rows.
  var
    f: GeistFile = readIndex(dataPath).orReturn
    A: ByteSeq = stringToBytes("geist-change-anchor-v1")
  A.appendU64Le(f.header.generation)
  for e in f.index:
    A.add(encodeIndexEntry(e))
  result = answer(ChangeId(path: changePathOf(dataPath), databaseId: databaseId,
    anchor: geistHash(hkBlake3, A)))

proc firstLink(id: ChangeId): ByteSeq {.role: encryptor.} =
  ## What the first record holds in place of a digest before it.
  result = geistHash(hkBlake3, id.anchor)

proc writerAt*(id: ChangeId, F: ChangeFile): ChangeWriter {.role: truthBuilder.} =
  ## F: what `readChanges` found -> a writer that goes on behind it. An empty F is a
  ## change file that is not there yet.
  result = ChangeWriter(id: id, bytes: F.good,
    link: if F.link.len > 0: F.link else: firstLink(id))

## ------------------------------ sealing ------------------------------

proc headCheck(anchor: ByteSeq, R: openArray[uint8]): ByteSeq {.role: encryptor.} =
  ## R: a record's first 72 bytes.
  result = geistHash(hkBlake3, anchor & @R, 32)[0 .. 7]

proc keysOf(master: Secret, databaseId: string, head: openArray[uint8]): tuple[
    stream: StreamKeys, mac: Secret] {.role: encryptor.} =
  ## head: a record's first 72 bytes. Its random salt gives every record keys of its own.
  var
    label: ByteSeq = stringToBytes("geist-change-key-v1")
    key: Secret = initSecret(blake3TyrKeyedHash(master.use(), label & @(head[56 .. 71]), 32))
  result.stream = deriveStreamKeys(key, stringToBytes(databaseId) & @head)
  result.mac = initSecret(blake3TyrKeyedHash(key.use(),
    stringToBytes("geist-change-mac-v1"), 32))

proc newRecord*(role: ClusterRole, first: uint32, lens: openArray[uint32],
    rows: openArray[uint8], nextId: uint64): ByteSeq {.role: encryptor.} =
  ## One record with its checks still empty, and `linkBytes` of room in front for the
  ## digest before it: so the digest is made over one piece of memory.
  var
    o: int = linkBytes
    body: int = 8 + lens.len * 4 + rows.len
  result = newSeq[uint8](linkBytes + recordHead + body + recordEnd)
  result.putMark(o, recordMagic)
  result.putU64(o + 8, uint64(body))
  result[o + 16] = uint8(ord(role))
  result.putU32(o + 20, uint32(lens.len))
  result.putU32(o + 24, first)
  o = o + recordHead
  result.putU64(o, nextId)
  o = o + 8
  for n in lens:
    result.putU32(o, n)
    o = o + 4
  if rows.len > 0:
    copyMem(addr result[o], unsafeAddr rows[0], rows.len)

proc finish(W: var ChangeWriter, R: var ByteSeq, cipher: CipherKind, master: ptr Secret)
    {.role: encryptor.} =
  ## R: from `newRecord`; sealed and linked to the record before it.
  ## master: nil for a store without encryption.
  var
    z: int = R.len - recordEnd
    keys: tuple[stream: StreamKeys, mac: Secret] = default(tuple[stream: StreamKeys, mac: Secret])
    salt: ByteSeq = @(cryptoRandomBytes(16))
    check: ByteSeq = @[]
  copyMem(addr R[linkBytes + 56], addr salt[0], 16)
  R[linkBytes + 17] = uint8(ord(cipher))
  check = headCheck(W.id.anchor, R.toOpenArray(linkBytes, linkBytes + 71))
  copyMem(addr R[linkBytes + 72], addr check[0], 8)
  copyMem(addr R[0], addr W.link[0], linkBytes)
  if master != nil:
    keys = keysOf(master[], W.id.databaseId, R.toOpenArray(linkBytes, linkBytes + 71))
    applyKeystreamInPlace(cipher, keys.stream, 0,
      R.toOpenArray(linkBytes + recordHead, z - 1))
  W.link = geistHash(hkBlake3, R.toOpenArray(0, z - 1))
  copyMem(addr R[z], addr W.link[0], 32)
  if master != nil:
    check = geistKeyedHash(hkBlake3, keys.mac, W.link)
    copyMem(addr R[z + 32], addr check[0], 32)

## ------------------------------ writing ------------------------------

proc cutUnfinished*(id: ChangeId, F: ChangeFile): Outcome {.role: dataWriter.} =
  ## id/F: the change file ends behind its last good record afterwards. The bytes cut
  ## off are kept beside it: they may be a save that a failing disk damaged.
  if F.unfinished == 0:
    return succeeded()
  writeDurable(cutPathOf(id.path), readAt(id.path, uint64(F.good),
    int(F.unfinished))).orReturn
  result = shortenFile(id.path, F.good)

proc startFile(W: var ChangeWriter): Outcome {.role: dataWriter.} =
  ## The file with its head only (Def. 1), on the disk.
  var H: ByteSeq = newSeq[uint8](changeHead)
  H.putMark(0, changeMagic)
  copyMem(addr H[8], addr W.id.anchor[0], 32)
  writeDurable(W.id.path, H).orReturn
  syncDir(parentDir(W.id.path)).orReturn
  W.bytes = changeHead
  result = succeeded()

proc addRecords*(W: var ChangeWriter, A: var seq[ByteSeq], ciphers: openArray[CipherKind],
    master: ptr Secret): Outcome {.role: dataWriter.} =
  ## A: from `newRecord`, in order; ciphers: one for each. Written with ONE wait for the
  ## disk. When that fails the file is as it was before, and so is W.
  var
    f: File = nil
    before: tuple[link: ByteSeq, bytes: int64] = default(tuple[link: ByteSeq, bytes: int64])
    good: bool = false
  if W.bytes == 0:
    startFile(W).orReturn
  before = (W.link, W.bytes)
  if not open(f, W.id.path, fmAppend):
    return failed("cannot open for writing: " & W.id.path)
  good = true
  for i in 0 ..< A.len:
    finish(W, A[i], ciphers[i], master)
    good = good and f.appendBytes(A[i].toOpenArray(linkBytes, A[i].len - 1))
    W.bytes = W.bytes + int64(A[i].len - linkBytes)
  good = good and f.syncFile()
  f.close()
  if good:
    return succeeded()
  (W.link, W.bytes) = before
  W.broken = not shortenFile(W.id.path, W.bytes).ok
  result = failed("could not write all of " & W.id.path & " (is the disk full?)")

## ------------------------------ reading ------------------------------

proc goodHead(A: ByteSeq, at: int, anchor: ByteSeq): bool {.role: sanitizer.} =
  ## A whole record head stands at `at`, and its own check is right.
  if at + recordHead > A.len or not A.hasMark(at, recordMagic):
    return false
  result = headCheck(anchor, A.toOpenArray(at, at + 71)) == A[at + 72 .. at + 79]

proc headFollows(A: ByteSeq, start: int, anchor: ByteSeq): bool {.role: sanitizer.} =
  ## A good head stands somewhere behind `start`: the bad record is not the last one.
  var at: int = start + 1
  while at + recordHead <= A.len:
    if A[at] == uint8('G') and goodHead(A, at, anchor):
      return true
    at = at + 1

proc partOf(A: ByteSeq, at, body: int): Answer[ChangePart] {.role: parser.} =
  ## A: a record whose digest is right and whose body is open.
  var
    p: ChangePart = ChangePart(role: enumAt[ClusterRole](A[at + 16], "cluster"),
      count: A.readU32Le(at + 20), first: A.readU32Le(at + 24))
    o: int = at + recordHead + 8
    left: int64 = int64(body) - 8 - int64(p.count) * 4
  if left < 0:
    return failed("it names more rows than it holds")
  p.nextId = A.readU64Le(at + recordHead)
  p.lens = newSeqOfCap[uint32](int(p.count))
  for i in 0 ..< int(p.count):
    p.lens.add(A.readU32Le(o))
    left = left - int64(p.lens[^1])
    o = o + 4
  if left != 0:
    return failed("its rows are not as long as it says")
  p.rows = A[o ..< at + recordHead + body]
  result = answer(p)

proc readRecord(A: var ByteSeq, at, body: int, id: ChangeId, master: ptr Secret,
    mustSeal: set[ClusterRole]): Answer[ChangePart] {.role: decryptor.} =
  ## A: the file. at/body: a record whose digest is right.
  var
    z: int = at + recordHead + body
    keys: tuple[stream: StreamKeys, mac: Secret] = default(tuple[stream: StreamKeys, mac: Secret])
    cipher: CipherKind = enumAt[CipherKind](A[at + 17], "cipher")
    role: ClusterRole = enumAt[ClusterRole](A[at + 16], "cluster")
  if master == nil and cipher != ckNone:
    return answer(ChangePart(role: role, count: A.readU32Le(at + 20),
      first: A.readU32Le(at + 24), sealed: true))
  if master != nil:
    keys = keysOf(master[], id.databaseId, A.toOpenArray(at, at + 71))
    if not constantTimeEq(geistKeyedHash(hkBlake3, keys.mac,
        A.toOpenArray(z, z + 31)), A.toOpenArray(z + 32, z + 63)):
      return failed("it was changed after it was written, or this is the wrong key")
    if cipher == ckNone and role in mustSeal:
      return failed("it is not sealed though this store is")
    applyKeystreamInPlace(cipher, keys.stream, 0, A.toOpenArray(at + recordHead, z - 1))
  result = partOf(A, at, body)

proc wholeRecord(A: ByteSeq, at: int, id: ChangeId): int {.role: sanitizer.} =
  ## A/at: how many bytes of body the record there has, or -1 when it is not whole.
  var body: uint64 = 0
  if not goodHead(A, at, id.anchor):
    return -1
  body = A.readU64Le(at + 8)
  if body < 8 or body > uint64(A.len) or
      at + recordHead + int(body) + recordEnd > A.len:
    return -1
  result = int(body)

proc readChanges*(id: ChangeId, master: ptr Secret = nil,
    mustSeal: set[ClusterRole] = {}): ChangeFile {.role: dataFetcher,
    input: thirdParty.} =
  ## id: a change file; one that is not there has no records.
  ## master: opens sealed records; nil reads only what is not sealed.
  ## mustSeal: clusters whose records may not be in the clear.
  ## IOError when it is damaged (Def. 3) or belongs to another store.
  var
    A: ByteSeq = @[]
    at: int = changeHead
    body: int = 0
    z: int = 0
    link: ByteSeq = @[]
    got: Answer[ChangePart] = Answer[ChangePart]()
  result.link = firstLink(id)
  if not fileExists(id.path):
    return
  A = cast[ByteSeq](readFile(id.path))
  if A.len < changeHead:
    result.unfinished = A.len
    return
  if not A.hasMark(0, changeMagic) or A[8 .. 39] != id.anchor:
    raise newException(IOError, id.path & " does not belong to the store beside it")
  while at < A.len:
    body = wholeRecord(A, at, id)
    if body < 0:
      break
    z = at + recordHead + body
    link = geistHashOf(hkBlake3, result.link, A.toOpenArray(at, z - 1))
    if link != A[z ..< z + 32]:
      break
    got = readRecord(A, at, body, id, master, mustSeal)
    if not got.ok:
      raise newException(IOError, id.path & ", record at byte " & $at & ": " & got.err)
    result.parts.add(move(got.value))
    result.link = link
    at = z + recordEnd
  if at < A.len and headFollows(A, at, id.anchor):
    raise newException(IOError, id.path & " is damaged at byte " & $at &
      ": good records follow a bad one")
  result.good = at
  result.unfinished = A.len - at

proc changeTotals*(id: ChangeId): array[ClusterRole, Added] {.role: dataFetcher,
    input: thirdParty.} =
  ## id: what its records add, read from their heads alone: 80 bytes and one digest for
  ## each, however many rows it holds. For someone who asks "is there anything new?"
  ## often. A record still being written is not counted.
  var
    f: File = nil
    H: ByteSeq = newSeq[uint8](recordHead)
    D: ByteSeq = newSeq[uint8](linkBytes)
    size: int64 = 0
    at: int64 = changeHead
    z: int64 = 0
    role: ClusterRole = crMeta
  if not fileExists(id.path) or not open(f, id.path):
    return
  defer: f.close()
  size = getFileSize(f)
  while at + recordHead + recordEnd <= size:
    f.setFilePos(at)
    if f.readBytes(H, 0, recordHead) != recordHead or not goodHead(H, 0, id.anchor) or
        H.readU64Le(8) > uint64(size):
      return
    z = at + recordHead + int64(H.readU64Le(8))
    if z + recordEnd > size:
      return
    f.setFilePos(z)
    if f.readBytes(D, 0, linkBytes) != linkBytes:
      return
    role = enumAt[ClusterRole](H[16], "cluster")
    result[role].rows = result[role].rows + H.readU32Le(20)
    result[role].mark = D
    at = z + recordEnd

proc addPart*(C: var ClusterBuild, p: ChangePart): Outcome {.role: truthBuilder.} =
  ## C: the cluster as it was when the record was written; gains the record's rows.
  var o: int = 0
  if p.first != C.rowCount:
    return failed("a record adds rows at position " & $p.first & ", but there are " &
      $C.rowCount)
  for n in p.lens:
    C.addRowBytes(p.rows.toOpenArray(o, o + int(n) - 1))
    o = o + int(n)
  result = succeeded()
