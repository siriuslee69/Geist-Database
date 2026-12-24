## ---------------------------------------------------------------------
## Format <- little-endian primitives and the seekable file header
## ---------------------------------------------------------------------
##
##  +----------------------------------------------------------------+
##  | header: magic | version | clusterCount | generation             |  32 B
##  +----------------------------------------------------------------+
##  | cluster index: N x IndexEntry                                   |  76 B each
##  |   role | mode | schemaId | rowCount | rowBytes                  |
##  |   at | len | auxAt | auxLen | hash32                            |
##  +----------------------------------------------------------------+
##  | cluster 0 ... cluster N-1   (schema | rows | aux)               |
##  +----------------------------------------------------------------+
##
## The index is 32 B + 80 B per cluster REGARDLESS of file size, so a
## reader learns row counts and per-cluster hashes for a multi-gigabyte
## database in a few hundred bytes. That is what lets the daemon observe
## a file it does not own. See docs/DESIGN_RATIONALE.md section 4.
##
## Every integer is written little-endian through explicit byte loops.
## Native struct punning would not survive x86 <-> ARM, and Geist targets
## Linux, Windows and Android on both.

import runePragmas
import ./types
import protocols/containers/answer

const
  schemaSlotBytes = 9
    ## One column of a stored schema: name 2 | kind, column, overflow 3 | width 4
  geistMagic* = "GE1ST"
  geistFormatVersion* = 4'u16
  changeFileFormat* = 5
    ## What a FOLDER's version file says once it has held a change file
    ## (changefile.nim). The store files themselves are still version 4.
  headerBytes* = 32
  indexEntryBytes* = 76

type
  IndexEntry* {.role: truthState, tag: "db|storageIo|types".} = object
    ## One row of the seekable cluster index.
    ##
    ## Version 4 dropped the `layout` byte. It named a table-level cell
    ## layout that no longer exists -- storage is per column now, and
    ## whether rows vary is already told by `rowBytes == 0`. A stored byte
    ## that duplicates a derivable fact can disagree with it, so it went.
    role*: ClusterRole
    mode*: ClusterMode
    schemaId*: uint16
    rowCount*: uint32
    rowBytes*: uint32    ## 0 declares "rows vary; consult the offset table"
    at*: uint64          ## absolute offset of the cluster's schema block
    len*: uint64         ## schema block + rows
    auxAt*: uint64       ## absolute offset of the auxiliary region
    auxLen*: uint64      ## the row offset table, or 0 for a dense cluster
    hash*: ByteSeq       ## 32 B content hash, lets a reader detect change

  FileHeader* {.role: truthState, tag: "db|storageIo|types".} = object
    version*: uint16
    clusterCount*: uint32
    generation*: uint64

proc putU16*(A: var ByteSeq, o: int, v: uint16) {.role: helper,
    tag: "codecBoundary|write".} =
  ## A/o/v: destination buffer, byte offset, value.
  A[o] = uint8(v and 0xFF)
  A[o + 1] = uint8((v shr 8) and 0xFF)

proc enumAt*[T: enum](b: uint8, what: string): T {.role: parser,
    tag: "codecBoundary|read".} =
  ## b: a stored byte meant to be one of T's values; what: its name for the
  ## message. A damaged file gives a byte past the last value: that is a
  ## ValueError ("damaged"), never a crash.
  if int(b) > ord(high(T)):
    raise newException(ValueError, "damaged data: " & what & " byte " & $b &
      " is not a known value")
  result = T(b)

proc putU32*(A: var ByteSeq, o: int, v: uint32) {.role: helper,
    tag: "codecBoundary|write".} =
  ## A/o/v: destination buffer, byte offset, value.
  var
    i: int = 0
  while i < 4:
    A[o + i] = uint8((v shr (i * 8)) and 0xFF)
    i = i + 1

proc putU64*(A: var ByteSeq, o: int, v: uint64) {.role: helper,
    tag: "codecBoundary|write".} =
  ## A/o/v: destination buffer, byte offset, value.
  var
    i: int = 0
  while i < 8:
    A[o + i] = uint8((v shr (i * 8)) and 0xFF)
    i = i + 1

proc addText*(A: var ByteSeq, s: string) {.role: helper,
    tag: "codecBoundary|write".} =
  ## A/s: s with its length in four bytes in front. Read with `takeText(A, o, 4)`.
  A.addSized(s, 4)

proc encodeHeader*(h: FileHeader): ByteSeq {.role: encryptor,
    tag: "codecBoundary|storageIo|write".} =
  ## h: header written at offset zero of every Geist file.
  var
    i: int = 0
  result = newSeq[uint8](headerBytes)
  while i < geistMagic.len:
    result[i] = uint8(geistMagic[i])
    i = i + 1
  result.putU16(8, h.version)
  result.putU32(10, h.clusterCount)
  result.putU64(14, h.generation)

proc decodeHeader*(A: openArray[uint8]): Answer[FileHeader] {.
    role: parser,
    tag: "codecBoundary|storageIo|read".} =
  ## A: first `headerBytes` bytes of a candidate Geist file.
  var
    i: int = 0
  if A.len < headerBytes:
    return failed("file shorter than a Geist header")
  while i < geistMagic.len:
    if A[i] != uint8(geistMagic[i]):
      return failed("not a Geist file: bad magic")
    i = i + 1
  result.value.version = A.readU16Le(8)
  result.value.clusterCount = A.readU32Le(10)
  result.value.generation = A.readU64Le(14)
  if result.value.version != geistFormatVersion:
    return Answer[FileHeader](ok: false, value: result.value, err: "unsupported Geist format version " &
      $result.value.version)
  result.ok = true

proc encodeIndexEntry*(e: IndexEntry): ByteSeq {.role: encryptor,
    tag: "codecBoundary|storageIo|write".} =
  ## e: one cluster index row.
  var
    i: int = 0
  result = newSeq[uint8](indexEntryBytes)
  result[0] = uint8(ord(e.role))
  result[1] = uint8(ord(e.mode))
  result.putU16(2, e.schemaId)
  result.putU32(4, e.rowCount)
  result.putU32(8, e.rowBytes)
  result.putU64(12, e.at)
  result.putU64(20, e.len)
  result.putU64(28, e.auxAt)
  result.putU64(36, e.auxLen)
  while i < 32 and i < e.hash.len:
    result[44 + i] = e.hash[i]
    i = i + 1

proc decodeIndexEntry*(A: openArray[uint8], o: int): IndexEntry {.role: parser,
    tag: "codecBoundary|storageIo|read".} =
  ## A/o: buffer and offset of one encoded index row.
  var
    i: int = 0
  result.role = enumAt[ClusterRole](A[o], "cluster role")
  result.mode = enumAt[ClusterMode](A[o + 1], "cluster mode")
  result.schemaId = A.readU16Le(o + 2)
  result.rowCount = A.readU32Le(o + 4)
  result.rowBytes = A.readU32Le(o + 8)
  result.at = A.readU64Le(o + 12)
  result.len = A.readU64Le(o + 20)
  result.auxAt = A.readU64Le(o + 28)
  result.auxLen = A.readU64Le(o + 36)
  result.hash = newSeq[uint8](32)
  while i < 32:
    result.hash[i] = A[o + 44 + i]
    i = i + 1

proc encodeSchema*(s: Schema): ByteSeq {.role: encryptor,
    tag: "codecBoundary|storageIo|write".} =
  ## s: schema block preceding a cluster's fixed rows.
  var
    i: int = 0
  result = @[]
  result.addText(s.typeName)
  result.appendU32Le(uint32(s.names.len))
  while i < s.names.len:
    result.addText(s.names[i])
    i = i + 1
  i = 0
  result.add (if s.autoCollapse: 1'u8 else: 0'u8)
  result.appendU32Le(uint32(s.slots.len))
  while i < s.slots.len:
    result.appendU16Le(s.slots[i].nameId)
    result.add uint8(ord(s.slots[i].kind))
    result.add uint8(ord(s.slots[i].column))
    result.add uint8(ord(s.slots[i].onOverflow))
    result.appendU32Le(s.slots[i].width)
    i = i + 1
  i = 0
  result.appendU32Le(uint32(s.aliases.len))
  while i < s.aliases.len:
    result.addText(s.aliases[i].old)
    result.addText(s.aliases[i].current)
    i = i + 1

proc decodeSchema*(A: openArray[uint8], o: var int): Schema {.role: parser,
    tag: "codecBoundary|storageIo|read".} =
  ## A: buffer holding an encoded schema.
  ## o: cursor advanced past the schema block.
  var
    n: int = 0
    i: int = 0
    sl: Slot = default(Slot)
    a: string = ""
    b: string = ""
  result.typeName = A.takeText(o, 4)
  n = A.takeCount(o, 4, 4)
  while i < n:
    result.names.add A.takeText(o, 4)
    i = i + 1
  i = 0
  result.autoCollapse = A.takeLE(o, 1) != 0'u64
  n = A.takeCount(o, 4, schemaSlotBytes)
  while i < n:
    sl.nameId = A.readU16Le(o)
    sl.kind = enumAt[SlotKind](A[o + 2], "slot kind")
    sl.column = enumAt[ColumnKind](A[o + 3], "column kind")
    sl.onOverflow = enumAt[OverflowPolicy](A[o + 4], "overflow policy")
    sl.width = A.readU32Le(o + 5)
    result.slots.add sl
    o = o + schemaSlotBytes
    i = i + 1
  i = 0
  n = A.takeCount(o, 4, 8)
  while i < n:
    a = A.takeText(o, 4)
    b = A.takeText(o, 4)
    result.aliases.add (old: a, current: b)
    i = i + 1
