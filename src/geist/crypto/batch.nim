## ---------------------------------------------------------------------
## Batch <- two-dimensional encryption units and the keyref ledger
## ---------------------------------------------------------------------
##
##   A batch is (row range x column group).
##
##        columns ->     [group 0]      [group 1]
##   rows  0..N-1        ledger[0][0]   ledger[0][1]
##         N..2N-1       ledger[1][0]   ledger[1][1]
##
##        ledgerRow = floor(rowIndex / batchRows)
##
##   Row 33 with batchRows = 10  ->  ledger row 3.  A column group of one
##   is the degenerate case, so this generalises per-column encryption
##   rather than replacing it.
##
## The nonce is NEVER stored. It derives from
##   (keyRef, groupId, batchIndex, epoch)
## and `epoch` increments on every rewrite of that batch, so re-encrypting
## after an edit cannot reuse a (key, nonce) pair. That failure mode is
## catastrophic for stream ciphers and is the single easiest mistake to
## make with a stored nonce, so the format removes the opportunity.
##
## The AAD binds position. Without it a batch can be moved to a different
## ledger row -- or a different column group under the same key -- and it
## will decrypt cleanly and authenticate. See DESIGN_RATIONALE section 9.
##
## Every sealed batch carries TWO checks in its ledger entry, both over the
## SEALED bytes and the batch's public position (encrypt-then-check):
##
##   check    made with        key?   answers                          on failure
##   -------  ---------------  -----  -------------------------------  ----------
##   digest   Gimli (unkeyed)  no     "are these the bytes written?"   damaged
##   tag      BLAKE3 (keyed)   yes    "did a key holder write them?"   tampered
##
## The digest lets anyone (a backup tool, a relay, `geist verify`) find a
## damaged batch without the password. Anyone can also RECOMPUTE it, so it
## proves nothing about intent; the tag does, and opening a batch checks
## both before a single byte is decrypted.
##
##   position (public)  = databaseId | groupId | batchIndex | epoch | schema version
##   layout   (public)  = cluster binding | rows in batch | each row's length
##   cluster binding    = BLAKE3(encoded schema | cluster's total row count)
##   bound              = position | layout
##   digest = Gimli-XOF("geist-batch-digest-v1" | len | bound | sealed)
##   tag    = BLAKE3-keyed(macKey, len | bound | sealed)
##
## The layout is what stops a re-split: the row offsets and the schema are
## stored in clear, so without it a reader could be handed the same sealed
## bytes cut at other row boundaries, or read under other field types. The
## total row count is in it too: lowering the count in the index would
## otherwise drop whole trailing batches while every remaining one checks.
##   macKey = BLAKE3-keyed(batchKey, "geist-batch-mac-v1")   -- never the cipher key

import tyr

import runePragmas
import ../types
import ../format
import ./cipher
import ./mac

const
  batchCheckBytes* = 32
    ## Width of both per-batch checks (digest and tag): full strength, fixed.

type
  ColumnGroup* {.role: configurator, tag: "batch|config|cryptoBoundary|types".} = object
    ## groupId: stable identifier bound into the nonce and the AAD.
    ## slots: slot indices encrypted together.
    groupId*: uint16
    slots*: seq[int]

  LedgerEntry* {.role: truthState, tag: "batch|cryptoBoundary|ledger|types".} = object
    ## One (batch, column group) tuple. No nonce -- it derives.
    ## `treeHash` is stored per entry for the same reason `cipher` is: a
    ## database written under one configuration must stay readable after
    ## the configuration changes, so the algorithm travels with the data.
    ## digest/tag: the two checks over the sealed bytes (module notes).
    cipher*: CipherKind
    treeHash*: HashKind
    keyRef*: KeyId
    groupId*: uint16
    batchIndex*: uint32
    epoch*: uint64
    root*: ByteSeq
    digest*: ByteSeq
    tag*: ByteSeq

  Ledger* {.role: truthState, tag: "batch|ledger|types".} = object
    ## Rows are batches, columns are groups. Lookup is O(1) division;
    ## no scan, because the mapping is arithmetic.
    databaseId*: string
    batchRows*: uint32
    groups*: seq[ColumnGroup]
    entries*: seq[LedgerEntry]

proc ledgerRowOf*(rowIndex: uint32, batchRows: uint32): uint32 {.role: math,
    inline, tag: "batch|read".} =
  ## rowIndex: data row.
  ## batchRows: N. Row 33 with N=10 lands in ledger row 3.
  if batchRows == 0'u32:
    return 0'u32
  result = rowIndex div batchRows

proc entrySlot(L: Ledger, batchIndex: uint32, groupId: uint16): int {.
    role: parser, tag: "batch|ledger|read".} =
  ## L/batchIndex/groupId: ledger coordinates resolved to a storage index.
  result = int(batchIndex) * max(1, L.groups.len) + int(groupId)

proc ensureCapacity*(L: var Ledger, batchIndex: uint32) {.
    role: actor, tag: "batch|ledger|write".} =
  ## L: ledger grown so `batchIndex` is addressable for every group.
  var
    need: int = 0
  need = (int(batchIndex) + 1) * max(1, L.groups.len)
  while L.entries.len < need:
    L.entries.add LedgerEntry()

proc buildAad*(databaseId: string, groupId: uint16, batchIndex: uint32,
    epoch: uint64, schemaVersion: uint16): ByteSeq {.role: truthBuilder,
    tag: "batch|cryptoBoundary".} =
  ## databaseId/groupId/batchIndex/epoch/schemaVersion: the full position
  ## of this batch. Authenticating it is what stops a batch being relocated.
  result = @[]
  result.addText(databaseId)
  result.appendU16Le(groupId)
  result.appendU32Le(batchIndex)
  result.appendU64Le(epoch)
  result.appendU16Le(schemaVersion)

proc deriveBatchKey*(master: Secret, keyRef: KeyId, groupId: uint16,
    batchIndex: uint32, epoch: uint64): Secret {.role: encryptor,
    tag: "batch|cryptoBoundary|keyLifecycle".} =
  ## master: long-lived key material from the key file.
  ## keyRef/groupId/batchIndex/epoch: full batch coordinates. A new keyRef
  ##   is a fresh nonce space, which is what makes per-batch rekey safe.
  var
    info: ByteSeq = @[]
  info = @(cast[ByteSeq]("geist-batch-key-v1"))
  info.appendU64Le(keyRef)
  info.appendU16Le(groupId)
  info.appendU32Le(batchIndex)
  info.appendU64Le(epoch)
  result = initSecret(blake3TyrKeyedHash(master.use(), info, 32))

proc clusterBinding*(s: Schema, rowCount: uint32): ByteSeq {.role: encryptor,
    tag: "batch|cryptoBoundary".} =
  ## s/rowCount: a cluster's schema and total row count -> BLAKE3 of the
  ## schema's stored encoding and the count, bound into every batch check
  ## of that cluster (module notes).
  var
    t: ByteSeq = encodeSchema(s)
  t.appendU32Le(rowCount)
  result = geistHash(hkBlake3, t, 32)

proc boundOf*(databaseId: string, e: LedgerEntry, schemaVersion: uint16,
    lens: openArray[int], binding: openArray[uint8]): ByteSeq {.
    role: truthBuilder, tag: "batch|cryptoBoundary".} =
  ## The public data a batch's two checks are bound to (module notes).
  ## lens: each row's length in this batch. binding: see `clusterBinding`.
  result = buildAad(databaseId, e.groupId, e.batchIndex, e.epoch, schemaVersion)
  result.add(binding)
  result.appendU32Le(uint32(lens.len))
  for n in lens:
    result.appendU32Le(uint32(n))

proc addFramed(t: var ByteSeq, aad, A: openArray[uint8]) {.role: helper,
    tag: "batch|cryptoBoundary".} =
  ## t: gains position and sealed bytes, with the position's length in front so no
  ## (position, bytes) pair can be re-split into another.
  t.appendU32Le(uint32(aad.len))
  t.add(aad)
  t.add(A)

proc batchDigest*(aad, A: openArray[uint8]): ByteSeq {.role: encryptor,
    tag: "batch|cryptoBoundary".} =
  ## aad/A: position and sealed bytes -> the unkeyed Gimli integrity digest.
  ## Public on purpose: anyone may compute it (see `checkBatch`).
  const label = "geist-batch-digest-v1"
  var t: ByteSeq = newSeqOfCap[uint8](label.len + 4 + aad.len + A.len)
  t.add(label.toOpenArrayByte(0, label.high))
  t.addFramed(aad, A)
  result = geistHash(hkGimli, t, batchCheckBytes)

proc batchTag(batchKey: Secret, aad, A: openArray[uint8]): ByteSeq {.
    role: encryptor, tag: "batch|cryptoBoundary".} =
  ## batchKey/aad/A: the keyed BLAKE3 tag. Its key is derived under its own
  ## label, so the MAC never shares a key with either cipher leg.
  var
    t: ByteSeq = newSeqOfCap[uint8](4 + aad.len + A.len)
    macKey: Secret = initSecret(blake3TyrKeyedHash(batchKey.use(),
      cast[ByteSeq]("geist-batch-mac-v1"), 32))
  t.addFramed(aad, A)
  result = geistKeyedHash(hkBlake3, macKey, t, batchCheckBytes)

proc sealBatchInPlace*(master: Secret, e: var LedgerEntry, databaseId: string,
    schemaVersion: uint16, A: var openArray[uint8], lens: openArray[int],
    binding: openArray[uint8]) {.role: encryptor,
    tag: "appApi|batch|cryptoBoundary|write".} =
  ## master: key material.
  ## e: ledger entry; its epoch is incremented here, never reused.
  ## databaseId/schemaVersion: AAD components binding the batch in place.
  ## A: the batch's rows, one behind the other; sealed in place.
  ## lens: each row's length; the rows are the Merkle leaves.
  ## binding: the cluster's `clusterBinding`, bound into both checks.
  var
    key: Secret = default(Secret)
    aad: ByteSeq = @[]
    leaves: seq[ByteSeq] = newSeqOfCap[ByteSeq](lens.len)
    bound: ByteSeq = @[]
    o: int = 0
  e.epoch = e.epoch + 1'u64
  key = deriveBatchKey(master, e.keyRef, e.groupId, e.batchIndex, e.epoch)
  aad = buildAad(databaseId, e.groupId, e.batchIndex, e.epoch, schemaVersion)
  for i, n in lens:
    leaves.add leafHash(key, uint32(i), A.toOpenArray(o, o + n - 1), e.treeHash)
    o = o + n
  e.root = merkleRoot(leaves, e.treeHash)
  applyKeystreamInPlace(e.cipher, deriveStreamKeys(key, aad), 0'u64, A)
  bound = boundOf(databaseId, e, schemaVersion, lens, binding)
  e.digest = batchDigest(bound, A)
  e.tag = batchTag(key, bound, A)

proc sealBatch*(master: Secret, e: var LedgerEntry, databaseId: string,
    schemaVersion: uint16, A: openArray[uint8], lens: openArray[int],
    binding: openArray[uint8]): ByteSeq {.role: encryptor,
    tag: "appApi|batch|cryptoBoundary|write".} =
  ## As `sealBatchInPlace`, into a new sequence; A stays as it is.
  result = @A
  sealBatchInPlace(master, e, databaseId, schemaVersion, result, lens, binding)

proc checkBatch*(e: LedgerEntry, databaseId: string, schemaVersion: uint16,
    A: openArray[uint8], lens: openArray[int], binding: openArray[uint8]): bool {.
    role: sanitizer, tag: "appApi|batch|cryptoBoundary|read".} =
  ## e/databaseId/schemaVersion: the batch and its public position.
  ## A: its sealed bytes; lens: its row lengths; binding: its cluster's.
  ## Needs NO key: true when they are the bytes, cut and typed as the ledger
  ## says they were written. Proves no intent -- see `openBatch`.
  result = e.digest.len == batchCheckBytes and constantTimeEq(
    batchDigest(boundOf(databaseId, e, schemaVersion, lens, binding), A), e.digest)

proc openBatchInPlace*(master: Secret, e: LedgerEntry, databaseId: string,
    schemaVersion: uint16, A: var openArray[uint8], lens: openArray[int],
    binding: openArray[uint8]) {.role: decryptor,
    tag: "appApi|batch|cryptoBoundary|read".} =
  ## master/e/databaseId/schemaVersion/binding: as for `sealBatchInPlace`.
  ## A: the whole ciphertext for this (batch, group), opened in place; lens: its row
  ## lengths. Both checks come first; nothing is decrypted from bytes that fail one:
  ##   digest wrong -> IOError "damaged"     (no key needed to see it)
  ##   tag wrong    -> IOError "tampered"    (digest recomputed, or a wrong key)
  var
    key: Secret = deriveBatchKey(master, e.keyRef, e.groupId, e.batchIndex, e.epoch)
    at: string = " (batch " & $e.batchIndex & ", column group " & $e.groupId & ")"
  if not checkBatch(e, databaseId, schemaVersion, A, lens, binding):
    raise newException(IOError, "sealed data is damaged" & at &
      ": its bytes do not match the integrity digest in the ledger")
  if e.tag.len != batchCheckBytes or not constantTimeEq(
      batchTag(key, boundOf(databaseId, e, schemaVersion, lens, binding), A), e.tag):
    raise newException(IOError, "sealed data failed authentication" & at &
      ": it was changed after sealing, or this is the wrong key")
  applyKeystreamInPlace(e.cipher, deriveStreamKeys(key,
    buildAad(databaseId, e.groupId, e.batchIndex, e.epoch, schemaVersion)), 0'u64, A)

proc openBatch*(master: Secret, e: LedgerEntry, databaseId: string,
    schemaVersion: uint16, A: openArray[uint8], lens: openArray[int],
    binding: openArray[uint8]): ByteSeq {.role: decryptor,
    tag: "appApi|batch|cryptoBoundary|read".} =
  ## As `openBatchInPlace`, into a new sequence; A stays as it is.
  result = @A
  openBatchInPlace(master, e, databaseId, schemaVersion, result, lens, binding)

proc openRow*(master: Secret, e: LedgerEntry, databaseId: string,
    schemaVersion: uint16, byteOffset: uint64,
    A: openArray[uint8]): ByteSeq {.role: decryptor,
    tag: "appApi|batch|cryptoBoundary|read".} =
  ## Decrypt ONE row out of a batch without touching the others.
  ## byteOffset: that row's offset inside the batch payload.
  ## Only valid for a seekable cipher; callers must check `isSeekable`
  ## and fall back to `openBatch` otherwise.
  var
    key: Secret = default(Secret)
    keys: StreamKeys = default(StreamKeys)
    aad: ByteSeq = @[]
  if not isSeekable(e.cipher):
    raise newException(ValueError,
      "cipher " & $e.cipher & " cannot decrypt a single row; use openBatch")
  key = deriveBatchKey(master, e.keyRef, e.groupId, e.batchIndex, e.epoch)
  aad = buildAad(databaseId, e.groupId, e.batchIndex, e.epoch, schemaVersion)
  keys = deriveStreamKeys(key, aad)
  result = applyKeystream(e.cipher, keys, byteOffset, A)

proc verifyRow*(master: Secret, e: LedgerEntry, rowIndex: uint32,
    rowPlain: openArray[uint8], proof: seq[ByteSeq]): bool {.
    role: sanitizer, tag: "appApi|batch|cryptoBoundary|read".} =
  ## Verify one row against the batch root with a log2(N) sibling path
  ## instead of re-hashing every row in the batch.
  var
    key: Secret = default(Secret)
    leaf: ByteSeq = @[]
  key = deriveBatchKey(master, e.keyRef, e.groupId, e.batchIndex, e.epoch)
  leaf = leafHash(key, rowIndex, rowPlain, e.treeHash)
  result = verifyMerkle(leaf, int(rowIndex), proof, e.root, e.treeHash)

proc encodeLedgerEntry*(e: LedgerEntry): ByteSeq {.role: encryptor,
    tag: "codecBoundary|ledger|write".} =
  ## e: ledger tuple serialised as
  ##   cipher(1) treeHash(1) keyRef(8) groupId(2) batchIndex(4) epoch(8)
  ##   rootLen(4) root  digestLen(4) digest  tagLen(4) tag
  result = @[]
  result.add uint8(ord(e.cipher))
  result.add uint8(ord(e.treeHash))
  result.appendU64Le(e.keyRef)
  result.appendU16Le(e.groupId)
  result.appendU32Le(e.batchIndex)
  result.appendU64Le(e.epoch)
  result.appendU32Le(uint32(e.root.len))
  result.add(e.root)
  result.appendU32Le(uint32(e.digest.len))
  result.add(e.digest)
  result.appendU32Le(uint32(e.tag.len))
  result.add(e.tag)

proc decodeLedgerEntry*(A: openArray[uint8], o: var int): LedgerEntry {.
    role: parser, tag: "codecBoundary|ledger|read".} =
  ## A/o: buffer and cursor advanced past one encoded ledger tuple.
  result.cipher = enumAt[CipherKind](uint8(A.takeLE(o, 1)), "cipher")
  result.treeHash = enumAt[HashKind](uint8(A.takeLE(o, 1)), "tree hash")
  result.keyRef = A.takeLE(o, 8)
  result.groupId = uint16(A.takeLE(o, 2))
  result.batchIndex = uint32(A.takeLE(o, 4))
  result.epoch = A.takeLE(o, 8)
  result.root = A.takeSized(o, 4)
  result.digest = A.takeSized(o, 4)
  result.tag = A.takeSized(o, 4)

proc needsRekey*(e: LedgerEntry, highWater: uint64 = defaultRekeyAtEpoch): bool {.
    role: parser, inline, tag: "batch|keyLifecycle|read".} =
  ## e: ledger entry whose epoch is checked against the rekey high-water
  ##   mark. Rekeying ONE batch is enough: a fresh keyRef is a fresh nonce
  ##   space, so an epoch approaching wrap never forces a global rekey.
  result = e.epoch >= highWater
