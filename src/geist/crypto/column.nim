## ---------------------------------------------------------------------
## Column crypto <- applying batches to a cluster's rows
## ---------------------------------------------------------------------
##
##   for each column group g, for each batch b of N rows:
##       plaintext = concat over rows r in b, over slots s in g of
##                     row r's byte range for column s
##
## A column group is a set of byte RANGES, which only exists when every row
## has the same shape. That restricts group sealing to dense schemas, and
## `sealCluster` enforces it; a varying schema seals whole rows instead
## through `sealPacked` below.
##
## Values no longer live outside their row, so there is no second region
## to navigate and no clear-text pointer to leak a length. What a group
## seals is exactly the columns named in it, in place.
##
## See docs/DESIGN_RATIONALE.md section 10.

import runePragmas
import ../types
import ./batch
import ./spread

type
  # otter: kind keep an offset into the row region, not an address like ByteRun
  Piece* {.role: truthState, tag: "batch|cryptoBoundary|types".} = object
    ## One contiguous run of bytes belonging to a batch, as an offset into
    ## the cluster's row region. There is no second region to point at.
    at*: int
    len*: int

proc piecesFor*(s: Schema, rows: ByteSeq, rowIndex: uint32,
    slots: seq[int]): seq[Piece] {.role: truthBuilder,
    tag: "batch|cryptoBoundary|read".} =
  ## s: cluster schema; MUST be dense.
  ## rows: the cluster's contiguous row region.
  ## rowIndex/slots: the row and the group's column indices.
  ##
  ## A column group is a byte range only when every row has the same
  ## shape. `sealCluster` enforces that; a varying schema goes through
  ## `sealPacked`, which seals whole rows instead.
  var
    base: int = 0
    i: int = 0
  base = int(rowIndex) * int(s.rowBytes())
  while i < slots.len:
    result.add Piece(at: base + int(s.slotAt(slots[i])),
      len: int(s.slots[slots[i]].width))
    i = i + 1

proc gather(rows: ByteSeq, P: seq[Piece]): ByteSeq {.role: helper,
    tag: "batch|cryptoBoundary|read".} =
  ## rows: the cluster's row region.
  ## P: pieces copied out in order to form one contiguous batch buffer.
  for p in P:
    result.add rows.toOpenArray(p.at, p.at + p.len - 1)

proc scatter(rows: var ByteSeq, P: seq[Piece], A: ByteSeq) {.
    role: dataWriter, tag: "batch|cryptoBoundary|write".} =
  ## rows: row region written back in place.
  ## P/A: the same piece list and the transformed bytes.
  var k: int = 0
  for p in P:
    if p.len > 0:
      copyMem(addr rows[p.at], unsafeAddr A[k], p.len)
    k = k + p.len

proc batchPieces(s: Schema, rows: ByteSeq, first, last: uint32,
    slots: seq[int]): tuple[pieces: seq[Piece], rowLens: seq[int]] {.
    role: truthBuilder, tag: "batch|cryptoBoundary".} =
  ## s/rows: schema and fixed-row region.
  ## first/last: inclusive row range of this batch.
  ## slots: the column group.
  var
    r: uint32 = first
    p: seq[Piece] = @[]
    total: int = 0
    i: int = 0
  while r <= last:
    p = piecesFor(s, rows, r, slots)
    total = 0
    i = 0
    while i < p.len:
      result.pieces.add p[i]
      total = total + p[i].len
      i = i + 1
    result.rowLens.add total
    r = r + 1'u32

proc lastRowOf(L: Ledger, b: uint32, rowCount: uint32): uint32 {.role: math,
    inline, tag: "batch".} =
  ## L/b/rowCount: the last row of batch b; the final batch may be short.
  result = min(b * L.batchRows + L.batchRows - 1'u32, rowCount - 1'u32)

proc slotOf(L: Ledger, g: int, b: uint32): int {.role: math, inline,
    tag: "batch".} =
  ## L/g/b: where group g's entry for batch b sits in the ledger:
  ##
  ##   entries = | b0 g0 | b0 g1 | ... | b1 g0 | b1 g1 | ...
  result = int(b) * max(1, L.groups.len) + int(L.groups[g].groupId)

proc storedEntry(L: Ledger, g: int, b: uint32): LedgerEntry {.role: parser,
    tag: "batch|cryptoBoundary".} =
  ## L/g/b: the entry batch b of group g was sealed under; ValueError when
  ## the ledger does not have it.
  if L.slotOf(g, b) >= L.entries.len:
    raise newException(ValueError,
      "ledger is missing batch " & $b & " for column group " &
      $L.groups[g].groupId & ": the database cannot be decrypted " &
      "without its ledger")
  result = L.entries[L.slotOf(g, b)]

proc lensOf(offsets: seq[uint32], first, last: uint32): seq[int] {.role: parser,
    tag: "batch|read".} =
  ## offsets/first/last: each row's length in one packed batch (call after
  ## `spanOf`, which has already checked the table covers these rows). A
  ## stored table running backwards is damage: ValueError, not a crash.
  var
    r: uint32 = first
  while r <= last:
    result.add int(offsets[int(r) + 1]) - int(offsets[int(r)])
    if result[^1] < 0:
      raise newException(ValueError, "damaged data: row-offset table runs backwards at row " & $r)
    r = r + 1'u32

proc spanOf(offsets: seq[uint32], first, last: uint32, n: int): tuple[a, z: int] {.
    role: sanitizer, tag: "batch|read".} =
  ## offsets: a stored (so possibly damaged) row-offset table. first/last:
  ## the batch's rows. n: bytes in the row region. Where the batch starts
  ## and ends; ValueError ("damaged") instead of a crash when the table
  ## points outside the rows or backwards.
  if int(last) + 1 >= offsets.len:
    raise newException(ValueError, "damaged data: row-offset table is too short")
  result = (int(offsets[int(first)]), int(offsets[int(last) + 1]))
  if result.a > result.z or result.z > n:
    raise newException(ValueError, "damaged data: row offsets " & $result.a & ".." &
      $result.z & " lie outside the " & $n & " stored bytes")

## ------------------------- one batch, any core ------------------------
##
## No batch needs another one: each has its own bytes, its own key and its own ledger
## entry. So sealing and opening a cluster is "spread the batches" (spread.nim).
## The ledger is grown first; after that a core only writes into its own entry.

type
  Work {.role: preparedData, tag: "batch|cryptoBoundary|types".} = object
    ## What every core needs. The pointers are the caller's, who waits.
    master: ptr Secret
    L: ptr Ledger
    s: ptr Schema
    rows: ptr ByteSeq
    offsets: ptr seq[uint32]
    rowCount: uint32
    batches: int
    databaseId: string
    schemaVersion: uint16
    binding: ByteSeq
    cipher: CipherKind
    treeHash: HashKind
    keyRef: KeyId
    sealing: bool

proc runBatch(w: ptr Work, slot: int, groupId: uint16, b: uint32,
    A: var openArray[uint8], lens: seq[int]) {.role: orchestrator,
    tag: "batch|cryptoBoundary".} =
  ## slot: the batch's place in the ledger. A/lens: its bytes and row lengths.
  ## An entry that names a key keeps it: sealing again must not move a batch to
  ## another key behind the ledger's back.
  template e: untyped = w.L.entries[slot]
  if not w.sealing:
    openBatchInPlace(w.master[], e, w.databaseId, w.schemaVersion, A, lens, w.binding)
    return
  e.cipher = w.cipher
  e.treeHash = w.treeHash
  e.groupId = groupId
  e.batchIndex = b
  if e.keyRef == 0'u64:
    e.keyRef = w.keyRef
  sealBatchInPlace(w.master[], e, w.databaseId, w.schemaVersion, A, lens, w.binding)

proc packedPiece(env: pointer, i: int) {.role: orchestrator, nimcall, gcsafe.} =
  ## env: Work. i: the batch.
  var
    w: ptr Work = cast[ptr Work](env)
    first: uint32 = uint32(i) * w.L.batchRows
    last: uint32 = w.L[].lastRowOf(uint32(i), w.rowCount)
    at: tuple[a, z: int] = spanOf(w.offsets[], first, last, w.rows[].len)
  runBatch(w, i * max(1, w.L.groups.len), 0'u16, uint32(i),
    w.rows[].toOpenArray(at.a, at.z - 1), lensOf(w.offsets[], first, last))

proc densePiece(env: pointer, i: int) {.role: orchestrator, nimcall, gcsafe.} =
  ## env: Work. i: all batches of group 0, then all of group 1 …
  var
    w: ptr Work = cast[ptr Work](env)
    g: int = i div w.batches
    b: uint32 = uint32(i mod w.batches)
    built: tuple[pieces: seq[Piece], rowLens: seq[int]] = batchPieces(w.s[], w.rows[],
      b * w.L.batchRows, w.L[].lastRowOf(b, w.rowCount), w.L.groups[g].slots)
    A: ByteSeq = gather(w.rows[], built.pieces)
  runBatch(w, w.L[].slotOf(g, b), w.L.groups[g].groupId, b, A, built.rowLens)
  scatter(w.rows[], built.pieces, A)

proc allBatches(w: var Work) {.role: orchestrator, tag: "batch|cryptoBoundary".} =
  ## w: every batch of the cluster sealed or opened, on as many cores as it is worth.
  var last: uint32 = (w.rowCount - 1'u32) div w.L.batchRows
  w.batches = int(last) + 1
  w.binding = clusterBinding(w.s[], w.rowCount)
  if w.sealing:
    w.L[].ensureCapacity(last)
  elif w.batches * max(1, w.L.groups.len) > w.L.entries.len:
    raise newException(ValueError, "ledger is missing batches: it has " &
      $w.L.entries.len & " entries for " & $w.batches & " batches. The database " &
      "cannot be decrypted without its ledger")
  if w.offsets == nil:
    spread(w.batches * w.L.groups.len, w.rows[].len, addr w, densePiece)
  else:
    spread(w.batches, w.rows[].len, addr w, packedPiece)

## ------------------------- dense: column groups -----------------------

proc sealCluster*(master: Secret, L: var Ledger, s: Schema,
    rows: var ByteSeq, rowCount: uint32,
    databaseId: string, schemaVersion: uint16,
    cipher: CipherKind, keyRef: KeyId,
    treeHash: HashKind = hkBlake3) {.role: encryptor,
    tag: "appApi|batch|cryptoBoundary|write".} =
  ## master/L: key material and the ledger receiving one entry per batch.
  ## s/rows/rowCount: the cluster being sealed in place.
  ## databaseId/schemaVersion: AAD components binding each batch's position.
  ## cipher/keyRef/treeHash: policy from the configuration. Each is
  ##   recorded in the ledger entry so the data stays readable if the
  ##   configuration later changes.
  var w: Work = Work(master: unsafeAddr master, L: addr L, s: unsafeAddr s,
    rows: addr rows, rowCount: rowCount, databaseId: databaseId,
    schemaVersion: schemaVersion, cipher: cipher, treeHash: treeHash, keyRef: keyRef,
    sealing: true)
  if L.batchRows == 0'u32 or rowCount == 0'u32:
    return
  if not s.isDense():
    raise newException(ValueError,
      "sealCluster needs a dense schema: a column group is only a byte " &
      "range when every row has the same shape. Use sealPacked.")
  allBatches(w)

proc openCluster*(master: Secret, L: Ledger, s: Schema,
    rows: var ByteSeq, rowCount: uint32,
    databaseId: string, schemaVersion: uint16) {.role: decryptor,
    tag: "appApi|batch|cryptoBoundary|read".} =
  ## master/L: key material and the ledger holding each batch's coordinates.
  ## s/rows/rowCount: the cluster decrypted in place.
  ## databaseId/schemaVersion: the same AAD components used when sealing.
  var w: Work = Work(master: unsafeAddr master, L: unsafeAddr L, s: unsafeAddr s,
    rows: addr rows, rowCount: rowCount, databaseId: databaseId,
    schemaVersion: schemaVersion)
  if L.batchRows == 0'u32 or rowCount == 0'u32:
    return
  allBatches(w)

## ------------------------- packed (P1) -------------------------------
##
## A packed row is variable length, so a column group is NOT a byte range:
## you cannot locate group G in row i without parsing rows 0..i-1 of that
## row first. Column-group sealing therefore does not apply, and the unit
## becomes the whole row.
##
## That costs nothing this profile wanted. P1 rewrites the entire file on
## save (STORAGE_PLAN 4), so per-column seek was never available to it --
## and sealing whole rows means the null bitmap is covered too, which
## column sealing would have left in clear.

proc sealPacked*(master: Secret, L: var Ledger, s: Schema, rows: var ByteSeq,
    offsets: seq[uint32], rowCount: uint32, databaseId: string,
    schemaVersion: uint16, cipher: CipherKind, keyRef: KeyId,
    treeHash: HashKind = hkBlake3) {.role: encryptor,
    tag: "appApi|batch|cryptoBoundary|write".} =
  ## master/L: key material and the ledger receiving one entry per batch.
  ## s: the cluster's schema, bound into each batch's checks.
  ## rows/offsets/rowCount: the varying cluster, sealed in place.
  ## The offset table stays in CLEAR: encrypting it would make the rows
  ## region un-navigable -- you could not find the row to decrypt without
  ## first decrypting something to learn where it starts. It leaks row
  ## LENGTH, not row content.
  var w: Work = Work(master: unsafeAddr master, L: addr L, s: unsafeAddr s,
    rows: addr rows, offsets: unsafeAddr offsets, rowCount: rowCount,
    databaseId: databaseId, schemaVersion: schemaVersion, cipher: cipher,
    treeHash: treeHash, keyRef: keyRef, sealing: true)
  if L.batchRows == 0'u32 or rowCount == 0'u32 or offsets.len == 0:
    return
  allBatches(w)

proc openPacked*(master: Secret, L: Ledger, s: Schema, rows: var ByteSeq,
    offsets: seq[uint32], rowCount: uint32, databaseId: string,
    schemaVersion: uint16) {.role: decryptor,
    tag: "appApi|batch|cryptoBoundary|read".} =
  ## master/L/s/rows/offsets/rowCount: the inverse of `sealPacked`.
  var w: Work = Work(master: unsafeAddr master, L: unsafeAddr L, s: unsafeAddr s,
    rows: addr rows, offsets: unsafeAddr offsets, rowCount: rowCount,
    databaseId: databaseId, schemaVersion: schemaVersion)
  if L.batchRows == 0'u32 or rowCount == 0'u32 or offsets.len == 0:
    return
  allBatches(w)

## ------------------------- sealed batches ----------------------------
##
## Where each batch's SEALED bytes sit, worked out from public data only:
## the ledger, the clear offset table (packed rows) and the schema (dense
## rows). This is what lets `checkBatch` run without a key.

proc packedBatch(L: Ledger, rows: ByteSeq, offsets: seq[uint32], b, last: uint32):
    tuple[e: LedgerEntry, sealed: ByteSeq, lens: seq[int]] {.role: parser, inline,
    tag: "batch|cryptoBoundary|read".} =
  ## L/rows/offsets: a packed cluster. b/last: the batch and its last row.
  var
    s: tuple[a, z: int] = spanOf(offsets, b * L.batchRows, last, rows.len)
  if int(b) * max(1, L.groups.len) >= L.entries.len:
    raise newException(ValueError, "ledger is missing batch " & $b)
  result = (L.entries[int(b) * max(1, L.groups.len)], rows[s.a ..< s.z],
    lensOf(offsets, b * L.batchRows, last))

proc denseBatches(L: Ledger, s: Schema, rows: ByteSeq, b, last: uint32):
    seq[tuple[e: LedgerEntry, sealed: ByteSeq, lens: seq[int]]] {.role: parser, inline,
    tag: "batch|cryptoBoundary|read".} =
  ## L/s/rows: a dense cluster. b/last: the batch and its last row; one
  ## result per column group.
  var
    g: int = 0
    built: tuple[pieces: seq[Piece], rowLens: seq[int]] = (@[], @[])
  while g < L.groups.len:
    built = batchPieces(s, rows, b * L.batchRows, last, L.groups[g].slots)
    result.add (L.storedEntry(g, b), gather(rows, built.pieces), built.rowLens)
    g = g + 1

proc sealedBatches*(L: Ledger, s: Schema, rows: ByteSeq, offsets: seq[uint32],
    rowCount: uint32, varying: bool): seq[tuple[e: LedgerEntry, sealed: ByteSeq, lens: seq[int]]] {.
    role: parser, tag: "appApi|batch|cryptoBoundary|read".} =
  ## L: the cluster's ledger. s/rows/offsets/rowCount: the cluster as stored.
  ## varying: packed (whole rows per batch) or dense (column groups).
  ## ValueError when the ledger lacks an entry the rows need.
  var
    b: uint32 = 0'u32
  if L.batchRows == 0'u32 or rowCount == 0'u32 or L.entries.len == 0:
    return
  while b * L.batchRows < rowCount:
    if varying:
      result.add packedBatch(L, rows, offsets, b, L.lastRowOf(b, rowCount))
    else:
      result.add denseBatches(L, s, rows, b, L.lastRowOf(b, rowCount))
    b = b + 1'u32
