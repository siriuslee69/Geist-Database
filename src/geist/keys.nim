## ---------------------------------------------------------------------
## Keys <- key file, generation manifest, and graceful rekey
## ---------------------------------------------------------------------
##
##   <name>.keys     master key material, sealed under an Argon2id key
##   <name>.ledger   algo | keyRef | epoch | root   (public, integrity only)
##   current         one line naming the live generation
##
## The manifest exists because THREE files must swap together. Renaming
## them one at a time leaves a window where the data is generation N+1 and
## the ledger is still N, which is unrecoverable. Only `current` is
## renamed, and rename() is atomic on POSIX and via MoveFileEx on Windows.
##
##   1. take write lock          readers continue on generation N
##   2. write generation N+1     .ge1st.gN / .keys.gN / .ledger.gN
##   3. fsync, verify
##   4. rename current -> N+1    <- the ONLY atomic step
##   5. retain N until N+1 survives one clean cycle
##
## Rekey is PER BATCH first. A fresh keyRef is a fresh nonce space, so an
## epoch approaching its high-water mark never forces a global rewrite.
## Global rekey is reserved for key compromise and policy rotation.
##
## 2-of-2: an encrypted database without BOTH the key file and the ledger
## is unrecoverable, because the ledger holds the epochs the nonces derive
## from. That is intentional -- and a footgun. Back up all three together.

import std/[os, strutils]

import tyr

import runePragmas
import ./types
import ./durable
import ./format
import ./changefile
import ./crypto/cipher
import ./crypto/mac
import ./crypto/batch
import protocols/containers/answer

const
  manifestName* = "current"
  keySuffix* = ".keys"
  ledgerSuffix* = ".ledger"
  argonPasses* = 3
  argonMemoryKiB* = 65536
  argonLanes* = 4
  keyRecordLeast = 30
    ## The fixed part of one key record, so the fewest bytes one can have:
    ## id 8 | label length 4 | purpose 2 | created 8 | retired 8
  ledgerEntryLeast = 24
    ## The same for one ledger entry: what stands before its three digests.
  ledgerLeast = 16
    ## And for one ledger: id length 4 | batch rows 4 | two counts of 4
  keyFileMagic* = "GEKEY\x02"
  ledgerMagic* = "GELED\x02"
    ## Ledger files start with this. Version 2 entries carry the per-batch
    ## digest and tag; an older ledger has neither and is refused, because
    ## accepting it would let anyone strip the checks off a store.

type
  KeySealing* {.role: memory, tag: "cryptoBoundary|keyLifecycle|types".} = object
    ## The Argon2id result for one password, kept from the last read or
    ## write of the key file so a save does not pay for it again.
    ##   password      what it was derived from
    ##   salt/fileKey  the salt in the file and the key Argon2id made of it
    ##   sealedMaster  the master as sealed with that key: a save reuses the
    ##                 key ONLY while the master still seals to these bytes
    password: string
    salt: ByteSeq
    fileKey: Secret
    sealedMaster: ByteSeq

  KeySet* {.role: truthState, tag: "cryptoBoundary|keyLifecycle|types".} = object
    ## master: the root secret every batch key derives from.
    ## records: the public key ledger rows.
    ## nextKeyRef: monotonic allocator for per-batch key references.
    ## sealing: see KeySealing; empty until the key file is read or sealed.
    master*: Secret
    records*: seq[KeyRecord]
    nextKeyRef*: KeyId
    sealing*: KeySealing

  Generation* {.role: truthState, tag: "keyLifecycle|storageIo|types".} = object
    ## The manifest contents: which generation is live, and since when.
    number*: uint64
    dataPath*: string
    keyPath*: string
    ledgerPath*: string
    updatedAt*: uint64

proc clone*(K: KeySet): KeySet {.role: helper, tag: "cryptoBoundary".} =
  ## K: a second one, for a save that runs beside the session. Said aloud, as for one
  ## secret (secret.nim): each copy is one more place to clear, and each clears itself.
  result = KeySet(master: K.master.clone(), records: K.records, nextKeyRef: K.nextKeyRef,
    sealing: KeySealing(password: K.sealing.password, salt: K.sealing.salt,
      fileKey: K.sealing.fileKey.clone(), sealedMaster: K.sealing.sealedMaster))

proc generationSuffix*(n: uint64): string {.role: helper,
    tag: "keyLifecycle|storageIo".} =
  ## n: generation number rendered as the `.gN` filename suffix.
  result = ".g" & $n

proc generationPaths*(baseDir, baseName: string, n: uint64): Generation {.
    role: configurator, tag: "keyLifecycle|storageIo".} =
  ## baseDir/baseName: store root and database stem.
  ## n: generation whose three artifact paths are produced as a set.
  var
    sfx: string = ""
  sfx = generationSuffix(n)
  result.number = n
  result.dataPath = baseDir / (baseName & ".ge1st" & sfx)
  result.keyPath = baseDir / (baseName & keySuffix & sfx)
  result.ledgerPath = baseDir / (baseName & ledgerSuffix & sfx)

proc manifestPath*(baseDir: string): string {.role: helper,
    tag: "keyLifecycle|storageIo".} =
  ## baseDir: store root holding the single atomic swap point.
  result = baseDir / manifestName

proc readManifest*(baseDir: string): Answer[uint64] {.
    role: dataFetcher, tag: "keyLifecycle|read|storageIo".} =
  ## baseDir: store root whose live generation number is read.
  var
    p: string = ""
    raw: string = ""
  p = manifestPath(baseDir)
  if not fileExists(p):
    return failed("no generation manifest at " & p)
  raw = readFile(p).strip()
  try:
    result = answer[uint64](parseBiggestUInt(raw).uint64)
  except ValueError:
    result = failed("malformed generation manifest: " & raw)

proc commitManifest*(baseDir: string, n: uint64): Outcome {.
    role: dataWriter, tag: "keyLifecycle|storageIo|write".} =
  ## baseDir: store root.
  ## n: generation to publish. Written to a temporary file, fsynced and
  ## renamed over, so a reader never observes a half-written manifest and a
  ## power cut never leaves one behind. THE atomic step of a save.
  var
    p: string = ""
  p = manifestPath(baseDir)
  result = replaceDurable(p, $n & "\n")

proc generationArtifacts*(baseDir, baseName: string, n: uint64,
    encrypted: bool): seq[string] {.role: helper,
    tag: "backup|keyLifecycle|storageIo".} =
  ## baseDir/baseName: store root and database stem.
  ## n: generation whose files are named as a SET.
  ## encrypted: false leaves out the key and ledger, which do not exist for
  ##   a plaintext database.
  var
    g: Generation = default(Generation)
  g = generationPaths(baseDir, baseName, n)
  result = @[g.dataPath]
  if encrypted:
    result.add g.keyPath
    result.add g.ledgerPath

proc removeQuietly(path: string): int {.role: dataWriter,
    tag: "keyLifecycle|storageIo|write".} =
  ## path: removed when it is there -> 1 if it was, 0 if it was not or
  ## could not be. Retiring is tidying; a file that will not go is left.
  if not fileExists(path):
    return 0
  try:
    removeFile(path)
    result = 1
  except CatchableError:
    result = 0

proc retireGeneration*(baseDir, baseName: string, n: uint64): int {.
    role: dataWriter, tag: "keyLifecycle|storageIo|write",
    discardable.} =
  ## baseDir/baseName: store root and stem.
  ## n: generation removed, whatever it consists of. Returns how many files
  ##   went, so a caller can log a retirement that found nothing.
  ##
  ## Called for generation N-1 AFTER N+1 is committed, which is the
  ## "retain N until N+1 survives one clean cycle" rule: at any instant the
  ## disk holds the live generation and the one before it, so a manifest
  ## that fails to load still has a complete set to fall back to.
  var
    A: seq[string] = @[]
    i: int = 0
  if n == 0'u64:
    return 0
  A = generationArtifacts(baseDir, baseName, n, true)
  A.add changePathOf(A[0])
  A.add cutPathOf(changePathOf(A[0]))
  while i < A.len:
    result = result + removeQuietly(A[i])
    i = i + 1

proc sweepUncommitted*(baseDir, baseName: string, live: uint64): int {.
    role: dataWriter, tag: "keyLifecycle|storageIo|write",
    discardable.} =
  ## baseDir/baseName: store root and stem.
  ## live: the committed generation. Anything ABOVE it was being written
  ##   when a process died: it was never published, so nobody has ever read
  ##   it and nobody ever will.
  ##
  ## Call ONLY while holding the write lease. Without it, a generation above
  ## the live one is not debris -- it is another process's save in progress.
  ##
  ## Stops at the first gap, so a single surviving high-numbered file cannot
  ## make this walk forever.
  var
    n: uint64 = 0'u64
    removed: int = 0
  n = live + 1'u64
  while fileExists(generationPaths(baseDir, baseName, n).dataPath):
    removed = retireGeneration(baseDir, baseName, n)
    result = result + removed
    n = n + 1'u64

proc liveGeneration*(baseDir: string): uint64 {.role: parser,
    tag: "keyLifecycle|read|storageIo".} =
  ## baseDir: store root whose committed generation number is returned.
  ## One before any file was ever committed, so a fresh directory and a
  ## first-generation database name the same paths.
  var
    m: Answer[uint64] = default(Answer[uint64])
  m = readManifest(baseDir)
  result = if m.ok: m.value else: 1'u64

proc liveDataPath*(baseDir: string, baseName: string = "main"): string {.
    role: parser, tag: "appApi|keyLifecycle|read|storageIo".} =
  ## baseDir/baseName: store root and stem.
  ##
  ## The path an OBSERVER should read. A save publishes a new generation, so
  ## the file name changes underneath anyone holding a fixed one -- resolve
  ## it through the manifest each time rather than remembering it.
  result = generationPaths(baseDir, baseName, liveGeneration(baseDir)).dataPath

## ---------------------------- key file ------------------------------

proc deriveFileKey(password: string, salt: openArray[uint8]): Secret {.
    role: encryptor, tag: "cryptoBoundary|keyLifecycle".} =
  ## password: operator credential.
  ## salt: per-file random salt stored in clear beside the ciphertext.
  result = initSecret(argon2idTyrHash(cast[seq[byte]](password), salt,
    argonPasses, argonMemoryKiB, argonLanes, 32))

proc newKeySet*(): KeySet {.role: configurator,
    tag: "cryptoBoundary|keyLifecycle".} =
  ## Allocate a fresh master secret and an empty key ledger.
  result.master = initSecret(cryptoRandomBytes(32))
  result.nextKeyRef = 1'u64

proc allocKeyRef*(K: var KeySet, label: string): KeyId {.role: actor,
    tag: "cryptoBoundary|keyLifecycle|ledger|write".} =
  ## K: key set whose allocator advances.
  ## label: human-readable purpose recorded in the ledger.
  var
    r: KeyRecord = default(KeyRecord)
  result = K.nextKeyRef
  K.nextKeyRef = K.nextKeyRef + 1'u64
  r.keyId = result
  r.label = label
  r.createdAt = 0'u64
  K.records.add r

proc sealedMasterWith(fileKey: Secret, salt: ByteSeq, K: KeySet): ByteSeq {.
    role: encryptor, tag: "cryptoBoundary|keyLifecycle".} =
  ## fileKey/salt: an Argon2id result and its salt. K: whose master is sealed.
  result = applyKeystream(ckCascade, deriveStreamKeys(fileKey, salt), 0'u64,
    K.master.use())

proc encodeKeyFile(salt: ByteSeq, fileKey: Secret, K: KeySet): ByteSeq {.
    role: encryptor, tag: "cryptoBoundary|keyLifecycle|write".} =
  ## salt/fileKey: the Argon2id result sealing this file. K: what it holds.
  var
    body: ByteSeq = @[]
    sealedMaster: ByteSeq = sealedMasterWith(fileKey, salt, K)
    tag: ByteSeq = @[]
    buf: ByteSeq = @[]
    i: int = 0
  body.appendU64Le(K.nextKeyRef)
  body.appendU32Le(uint32(K.records.len))
  while i < K.records.len:
    body.appendU64Le(K.records[i].keyId)
    body.addText(K.records[i].label)
    body.appendU16Le(K.records[i].purpose)
    body.appendU64Le(K.records[i].createdAt)
    body.appendU64Le(K.records[i].retiredAt)
    i = i + 1
  tag = authTag(mkCombined, fileKey, sealedMaster & body, salt)
  buf = @(cast[ByteSeq](keyFileMagic))
  buf.appendU32Le(uint32(salt.len));        buf.add(salt)
  buf.appendU32Le(uint32(sealedMaster.len));buf.add(sealedMaster)
  buf.appendU32Le(uint32(tag.len));         buf.add(tag)
  buf.appendU32Le(uint32(body.len));        buf.add(body)
  result = buf

proc writeKeyFile*(path, password: string, K: KeySet): Outcome {.
    role: dataWriter, tag: "cryptoBoundary|keyLifecycle|storageIo|write".} =
  ## path: `<name>.keys` destination.
  ## password: credential whose Argon2id output seals the master secret.
  ## K: key set being persisted. Always a fresh salt and a fresh Argon2id
  ## run; `sealKeyFile` is the variant that may reuse the last one.
  var
    salt: ByteSeq = @(cryptoRandomBytes(16))
    fileKey: Secret = deriveFileKey(password, salt)
  result = replaceDurable(path, encodeKeyFile(salt, fileKey, K), private = true)

proc sealKeyFile*(path, password: string, K: var KeySet): Outcome {.
    role: dataWriter, tag: "cryptoBoundary|keyLifecycle|storageIo|write".} =
  ## path/password: as for `writeKeyFile`.
  ## K: key set being persisted; its `sealing` is reused or refreshed.
  ##
  ##   same password, master still seals to the remembered bytes
  ##     -> same salt, same key: no Argon2id run (~1 s on a phone)
  ##   anything else
  ##     -> fresh salt, fresh Argon2id, remembered for next time
  ##
  ## Reusing a key while the master CHANGED would seal two different
  ## masters with the same keystream; the sealed-bytes comparison is what
  ## rules that out.
  var
    reuse: bool = K.sealing.salt.len > 0 and constantTimeEq(
      K.sealing.password.toOpenArrayByte(0, K.sealing.password.high),
      password.toOpenArrayByte(0, password.high))
  if reuse:
    reuse = constantTimeEq(sealedMasterWith(K.sealing.fileKey, K.sealing.salt, K),
      K.sealing.sealedMaster)
  if not reuse:
    K.sealing.password = password
    K.sealing.salt = @(cryptoRandomBytes(16))
    K.sealing.fileKey = deriveFileKey(password, K.sealing.salt)
    K.sealing.sealedMaster = sealedMasterWith(K.sealing.fileKey, K.sealing.salt, K)
  result = replaceDurable(path, encodeKeyFile(K.sealing.salt, K.sealing.fileKey, K),
    private = true)

proc startsWithText(A: ByteSeq, s: string): bool {.role: parser, tag: "read".} =
  ## A/s: whether the first bytes are the mark a kind of file begins with.
  result = A.len >= s.len and bytesToString(A.toOpenArray(0, s.len - 1)) == s

proc decodeKeyFile(raw: ByteSeq, password: string): Answer[KeySet] {.role: parser,
    tag: "cryptoBoundary|keyLifecycle|read".} =
  ## raw: the bytes of a `<name>.keys` file. Raises ValueError when a length in it
  ##   reaches past the end.
  ## password: credential; a wrong one fails the tag check, not the parse.
  var
    o: int = keyFileMagic.len
    salt: ByteSeq = @[]
    sealedMaster: ByteSeq = @[]
    tag: ByteSeq = @[]
    body: ByteSeq = @[]
    fileKey: Secret = default(Secret)
    strm: StreamKeys = default(StreamKeys)
    n: int = 0
    i: int = 0
    bo: int = 0
    r: KeyRecord = default(KeyRecord)
  if not raw.startsWithText(keyFileMagic):
    return failed("not a Geist key file")
  salt = raw.takeSized(o, 4)
  sealedMaster = raw.takeSized(o, 4)
  tag = raw.takeSized(o, 4)
  body = raw.takeSized(o, 4)
  fileKey = deriveFileKey(password, salt)
  if not verifyTag(mkCombined, fileKey, sealedMaster & body, salt, tag):
    return failed("key file rejected: wrong password or tampering")
  strm = deriveStreamKeys(fileKey, salt)
  result.value.master = initSecret(applyKeystream(ckCascade, strm, 0'u64,
    sealedMaster))
  result.value.nextKeyRef = body.takeLE(bo, 8)
  n = body.takeCount(bo, 4, keyRecordLeast)
  while i < n:
    r = KeyRecord()
    r.keyId = body.takeLE(bo, 8)
    r.label = body.takeText(bo, 4)
    r.purpose = uint16(body.takeLE(bo, 2))
    r.createdAt = body.takeLE(bo, 8)
    r.retiredAt = body.takeLE(bo, 8)
    result.value.records.add r
    i = i + 1
  # Remember the Argon2id result: the next save of this key set reuses it.
  result.value.sealing.password = password
  result.value.sealing.salt = salt
  result.value.sealing.sealedMaster = sealedMaster
  result.value.sealing.fileKey = move(fileKey)
  result.ok = true

proc readKeyFile*(path, password: string): Answer[KeySet] {.role: dataFetcher,
    tag: "cryptoBoundary|keyLifecycle|read|storageIo".} =
  ## path: `<name>.keys` source. password: see `decodeKeyFile`. A file cut short
  ## or changed is an answer, never a crash.
  if not fileExists(path):
    return failed("no key file at " & path)
  try:
    result = decodeKeyFile(cast[ByteSeq](readFile(path)), password)
  except ValueError as e:
    result = failed("key file is damaged: " & e.msg)

## ----------------------------- ledger -------------------------------

proc encodeLedger(L: Ledger): ByteSeq {.role: encryptor,
    tag: "codecBoundary|ledger|write".} =
  ## L: one ledger serialised as groups followed by batch entries.
  var
    i: int = 0
    j: int = 0
  result = @[]
  result.addText(L.databaseId)
  result.appendU32Le(L.batchRows)
  result.appendU32Le(uint32(L.groups.len))
  while i < L.groups.len:
    result.appendU16Le(L.groups[i].groupId)
    result.appendU32Le(uint32(L.groups[i].slots.len))
    j = 0
    while j < L.groups[i].slots.len:
      result.appendU32Le(uint32(L.groups[i].slots[j]))
      j = j + 1
    i = i + 1
  i = 0
  result.appendU32Le(uint32(L.entries.len))
  while i < L.entries.len:
    result.add(encodeLedgerEntry(L.entries[i]))
    i = i + 1

proc decodeLedger(A: openArray[uint8], o: var int): Ledger {.role: parser,
    tag: "codecBoundary|ledger|read".} =
  ## A/o: buffer and cursor advanced past one encoded ledger.
  var
    n: int = 0
    i: int = 0
    j: int = 0
    g: ColumnGroup = default(ColumnGroup)
  result.databaseId = A.takeText(o, 4)
  result.batchRows = uint32(A.takeLE(o, 4))
  n = A.takeCount(o, 4, 6)
  while i < n:
    g = ColumnGroup()
    g.groupId = uint16(A.takeLE(o, 2))
    j = A.takeCount(o, 4, 4)
    while g.slots.len < j:
      g.slots.add int(A.takeLE(o, 4))
    result.groups.add g
    i = i + 1
  n = A.takeCount(o, 4, ledgerEntryLeast)
  i = 0
  while i < n:
    result.entries.add decodeLedgerEntry(A, o)
    i = i + 1

proc writeLedgerFile*(path: string, L: openArray[Ledger]): Outcome {.role: dataWriter,
    tag: "ledger|storageIo|write".} =
  ## path: `<name>.ledger` destination.
  ## L: one ledger per sealed cluster, in cluster order. Public material:
  ## it needs integrity, NOT confidentiality. Only the key file is secret.
  ## Getting this backwards is a common error.
  var
    buf: ByteSeq = @(cast[ByteSeq](ledgerMagic))
    i: int = 0
  buf.appendU32Le(uint32(L.len))
  while i < L.len:
    buf.add(encodeLedger(L[i]))
    i = i + 1
  buf.add(blake3TyrHash(buf, 32))
  result = writeDurable(path, buf)

proc decodeLedgerFile(raw: ByteSeq): Answer[seq[Ledger]] {.role: parser,
    tag: "ledger|read".} =
  ## raw: the bytes of a `<name>.ledger` file; the trailing hash is checked
  ## first. Raises ValueError when a length in it reaches past the end.
  var
    o: int = 0
    n: int = 0
    i: int = 0
    check: ByteSeq = @[]
  if raw.len < 36:
    return failed("ledger file is truncated")
  check = @(blake3TyrHash(raw[0 ..< raw.len - 32], 32))
  while i < 32:
    if check[i] != raw[raw.len - 32 + i]:
      return failed("ledger file failed integrity check")
    i = i + 1
  if not raw.startsWithText(ledgerMagic):
    return failed("ledger from an older Geist: its batches carry no integrity " &
      "digest or authentication tag, so it is refused. Recreate the store.")
  o = ledgerMagic.len
  n = raw.takeCount(o, 4, ledgerLeast)
  i = 0
  while i < n:
    result.value.add decodeLedger(raw, o)
    i = i + 1
  result.ok = true

proc readLedgerFile*(path: string): Answer[seq[Ledger]] {.role: dataFetcher,
    tag: "ledger|read|storageIo".} =
  ## path: `<name>.ledger` source. A damaged file is an answer, never a crash.
  if not fileExists(path):
    return failed("no ledger file at " & path)
  try:
    result = decodeLedgerFile(cast[ByteSeq](readFile(path)))
  except ValueError as e:
    result = failed("ledger file is damaged: " & e.msg)

## ----------------------------- rekey --------------------------------

proc rekeyBatch*(K: var KeySet, L: var Ledger, batchIndex: uint32,
    groupId: uint16): KeyId {.role: actor,
    tag: "batch|cryptoBoundary|keyLifecycle|write".} =
  ## K/L: key set and ledger.
  ## batchIndex/groupId: the ONE batch being re-keyed.
  ## A new keyRef is a fresh nonce space, so an epoch nearing its
  ## high-water mark is handled here without a global rewrite. The caller
  ## must re-seal that batch's payload with the returned reference.
  var
    i: int = 0
    previous: KeyId = 0'u64
  i = int(batchIndex) * max(1, L.groups.len) + int(groupId)
  L.ensureCapacity(batchIndex)
  if i < L.entries.len:
    previous = L.entries[i].keyRef
  # A ledger loaded from disk can reference a keyRef the allocator has not
  # caught up to. Handing back the same reference would reset the epoch on
  # an UNCHANGED key, which is exactly the (key, nonce) reuse this design
  # exists to prevent -- so advance past it rather than trusting the counter.
  if K.nextKeyRef <= previous:
    K.nextKeyRef = previous + 1'u64
  result = K.allocKeyRef("rekey-b" & $batchIndex & "-g" & $groupId)
  if i < L.entries.len:
    L.entries[i].keyRef = result
    L.entries[i].epoch = 0'u64

proc batchesNeedingRekey*(L: Ledger,
    highWater: uint64 = defaultRekeyAtEpoch): seq[tuple[batchIndex: uint32,
    groupId: uint16]] {.role: parser,
    tag: "batch|keyLifecycle|read|status".} =
  ## L: ledger scanned for batches approaching epoch wrap.
  ## highWater: threshold; the default is far below any u64 wrap so the
  ## rekey happens long before it could ever be needed.
  var
    i: int = 0
  while i < L.entries.len:
    if L.entries[i].needsRekey(highWater):
      result.add (batchIndex: L.entries[i].batchIndex,
        groupId: L.entries[i].groupId)
    i = i + 1
