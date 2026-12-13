## ---------------------------------------------------------------------
## Box frame <- one record of a box log, as bytes (./boxlog says where they go)
## ---------------------------------------------------------------------
##
## All numbers little-endian. The layouts are drawn in ./boxlog, Def. 2 and 3.

import std/strutils

import runePragmas
import ./types
import ./textfile
import ./trust
import ./crypto/hashing
import ./crypto/hashwidths
import ./boxtypes
import protocols/containers/answer

const
  boxCheckBytes* = 16

type
  BoxRecordKind* = enum
    brHead = 1, brItem = 2, brGone = 3

  BoxItemParts* {.role: preparedData, tag: "boxes|types".} = object
    ## Def. 3, read from a record.
    item*: BoxItem
    isBlob*: bool
    blobSize*: int64
    blobHash*: ByteSeq

proc trustText(T: TrustTable): string {.role: helper.} =
  ## T: one key per line: signer, algorithm, hex.
  var
    lines: seq[string] = @[]
  for k in T.keys:
    lines.add(k.signer & " " & k.algorithm & " " & hexOf(k.publicKey))
  result = lines.join("\n")

proc trustOfText(s: string): TrustTable {.role: parser.} =
  ## s: as `trustText` wrote it.
  var
    p: seq[string] = @[]
  for line in s.splitLines():
    p = line.split(' ')
    if p.len == 3:
      result.keys.add(TrustedKey(signer: p[0], algorithm: p[1], publicKey: unhexText(p[2])))

proc encodeHead*(H: BoxHead, counter: uint64): ByteSeq {.role: dataWriter,
    tag: "boxes|wire".} =
  ## H/counter: kind 1 of Def. 2.
  addSized(result, H.kind, 2)
  addSized(result, H.id, 2)
  addSized(result, H.owner, 2)
  addSized(result, H.members.join("\n"), 4)
  addSized(result, H.whitelist.join("\n"), 4)
  addLE(result, counter, 8)
  addSized(result, trustText(H.trust), 4)

proc linesOf(s: string): seq[string] {.role: parser.} =
  ## s: the non-empty lines.
  for x in s.splitLines():
    if x.len > 0:
      result.add x

proc decodeHead*(A: openArray[uint8]): tuple[head: BoxHead, counter: uint64] {.
    role: parser, tag: "boxes|wire".} =
  ## A: kind 1 of Def. 2. Raises when malformed.
  var
    o: int = 0
  result.head.kind = takeText(A, o, 2)
  result.head.id = takeText(A, o, 2)
  result.head.owner = takeText(A, o, 2)
  result.head.members = linesOf(takeText(A, o, 4))
  result.head.whitelist = linesOf(takeText(A, o, 4))
  result.counter = takeLE(A, o, 8)
  result.head.trust = trustOfText(takeText(A, o, 4))

proc encodeItemHead(R: BoxItem): ByteSeq {.role: dataWriter.} =
  ## R: Def. 3 up to the label.
  addSized(result, R.key, 2)
  addLE(result, R.number, 8)
  addLE(result, R.version, 8)
  addSized(result, R.writer, 2)
  addLE(result, R.atMs, 8)
  addSized(result, R.label, 4)

proc encodeItem*(R: BoxItem): ByteSeq {.role: dataWriter, tag: "boxes|wire".} =
  ## R: Def. 3, the data right here.
  result = encodeItemHead(R)
  result.add(0'u8)
  addLE(result, uint64(R.data.len), 4)
  result.add(R.data)

proc encodeBlobItem*(R: BoxItem, size: int64, hash: openArray[uint8]): ByteSeq {.
    role: dataWriter, tag: "boxes|wire".} =
  ## R/size/hash: Def. 3, the data in its own file.
  result = encodeItemHead(R)
  result.add(1'u8)
  addLE(result, uint64(size), 8)
  result.add(hash)

proc decodeItem*(A: openArray[uint8]): BoxItemParts {.role: parser,
    tag: "boxes|wire".} =
  ## A: Def. 3. Raises when malformed.
  var
    o: int = 0
    n: int = 0
  result.item.key = takeText(A, o, 2)
  result.item.number = takeLE(A, o, 8)
  result.item.version = takeLE(A, o, 8)
  result.item.writer = takeText(A, o, 2)
  result.item.atMs = takeLE(A, o, 8)
  result.item.label = takeText(A, o, 4)
  if o >= A.len:
    raise newException(ValueError, "box record is short")
  result.isBlob = A[o] == 1'u8
  o = o + 1
  if result.isBlob:
    result.blobSize = int64(takeLE(A, o, 8))
    result.blobHash = takeBytes(A, o, fullDigestBytes)
    return
  n = int(takeLE(A, o, 4))
  result.item.data = takeBytes(A, o, n)

proc labelHead*(label: string): string {.role: helper, tag: "boxes|cryptoBoundary".} =
  ## label: a signed label -> what the next label must name as `prev`.
  var
    n: Answer[SidecarNote] = parseNote(label)
  if n.ok:
    result = hexOf(geistHash(hkBlake3, stringToBytes(noteSignedText(n.value.fields)),
      fullDigestBytes))

proc frameOf*(kind: BoxRecordKind, body: openArray[uint8]): ByteSeq {.
    role: dataWriter, tag: "boxes|wire".} =
  ## kind/body: Def. 2, whole.
  addLE(result, uint64(body.len), 4)
  result.add(uint8(ord(kind)))
  result.add(body)
  result.add(geistHash(hkBlake3, result, boxCheckBytes))

