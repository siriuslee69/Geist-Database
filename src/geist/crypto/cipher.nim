## ---------------------------------------------------------------------
## Cipher <- seekable keystreams and the ChaCha20 (+) AES-CTR cascade
## ---------------------------------------------------------------------
##
##   ckChaCha20 : ChaCha20 keystream                     seekable
##   ckAesCtr   : AES-256-CTR keystream                  seekable
##   ckCascade  : ChaCha20 XOR AES-CTR, independent keys seekable
##
##        offset o  ->  block floor(o/64)  ->  generate only what is needed
##
## Why a cascade: XOR of two independent keystreams is a sound combiner --
## the result is at least as strong as the stronger of the two, so a break
## in one primitive does not break the database. Keys are derived with
## distinct KDF labels so the two streams are independent.
##
## Why seekable matters: reading one row out of a batch of N would
## otherwise cost N rows of decryption. With a block counter it costs the
## row. Gimli is deliberately NOT offered as a cipher here: its sponge
## squeeze is sequential and cannot skip blocks. It remains available on
## the authentication side, where that property is irrelevant.
##
## Cores: a long text is cut into stretches of `stretchBytes`. Each stretch knows
## its own offset, so any core can take any of them (spread.nim).
## See docs/DESIGN_RATIONALE.md section 7.

import tyr

import runePragmas
import ../types
import ./spread

const
  chachaBlockBytes* = 64
  aesBlockBytes* = 16
  cipherKeyBytes* = 32
  chachaNonceBytes* = 12
  aesNonceBytes* = 16
  stretchBytes = 1024 * 1024
    ## What one core takes at a time. A multiple of both block sizes.

type
  StreamKeys* {.role: truthState, tag: "cryptoBoundary|types".} = object
    ## Two independent keys and nonces, one per cascade leg.
    chachaKey*: ByteSeq
    chachaNonce*: ByteSeq
    aesKey*: ByteSeq
    aesNonce*: ByteSeq

proc deriveStreamKeys*(base: Secret, aad: openArray[uint8]): StreamKeys {.
    role: encryptor, tag: "cryptoBoundary|batch".} =
  ## base: batch key material.
  ## aad: position binding (database, column group, batch index, epoch).
  ## Distinct labels keep the two cascade legs independent, which is what
  ## makes the XOR combiner sound.
  var
    seedA: ByteSeq = @[]
    seedB: ByteSeq = @[]
  seedA = @(blake3TyrKeyedHash(base.use(),
    @(cast[ByteSeq]("geist-cascade-chacha-v1")) & @aad, 44))
  seedB = @(blake3TyrKeyedHash(base.use(),
    @(cast[ByteSeq]("geist-cascade-aesctr-v1")) & @aad, 48))
  result.chachaKey = seedA[0 ..< cipherKeyBytes]
  result.chachaNonce = seedA[cipherKeyBytes ..< cipherKeyBytes + chachaNonceBytes]
  result.aesKey = seedB[0 ..< cipherKeyBytes]
  result.aesNonce = seedB[cipherKeyBytes ..< cipherKeyBytes + aesNonceBytes]

proc advanceCounter(n: openArray[uint8], blocks: uint64): ByteSeq {.
    role: math, tag: "cryptoBoundary".} =
  ## n: 16-byte AES-CTR counter block.
  ## blocks: number of blocks to skip. Tyr exposes no seek for AES-CTR, so
  ## the counter is advanced here as a big-endian 128-bit add.
  var
    carry: uint64 = blocks
    i: int = 0
    sum: uint64 = 0'u64
  result = @n
  i = result.len - 1
  while i >= 0 and carry > 0'u64:
    sum = uint64(result[i]) + (carry and 0xFF'u64)
    result[i] = uint8(sum and 0xFF'u64)
    carry = (carry shr 8) + (sum shr 8)
    i = i - 1

proc xorBlocks(c: CipherKind, k: StreamKeys, byteOffset: uint64,
    A: var openArray[uint8]) {.role: encryptor, tag: "cryptoBoundary".} =
  ## c/k: cipher and keys. byteOffset: where A starts; a multiple of 64.
  ## A: changed in place. The cascade is simply both streams, one after the other.
  var aes: AesCtrState = default(AesCtrState)
  if c in {ckChaCha20, ckCascade}:
    chacha20XorInPlace(k.chachaKey, k.chachaNonce,
      uint32(byteOffset div uint64(chachaBlockBytes)), A)
  if c in {ckAesCtr, ckCascade}:
    aes = initAesCtrTyrState(k.aesKey,
      advanceCounter(k.aesNonce, byteOffset div uint64(aesBlockBytes)))
    aesCtrXorInPlace(aes, A)
    aes.clear()

type
  Stretches {.role: preparedData.} = object
    ## One long text for several cores. A: its first byte; it stays the caller's.
    cipher: CipherKind
    keys: ptr StreamKeys
    byteOffset: uint64
    A: ptr UncheckedArray[uint8]
    bytes: int

proc xorStretch(env: pointer, i: int) {.role: encryptor, nimcall, gcsafe.} =
  ## env: Stretches. i: which stretch of `stretchBytes`.
  var
    s: ptr Stretches = cast[ptr Stretches](env)
    a: int = i * stretchBytes
    z: int = min(a + stretchBytes, s.bytes)
  xorBlocks(s.cipher, s.keys[], s.byteOffset + uint64(a), toOpenArray(s.A, a, z - 1))

proc xorAligned(c: CipherKind, k: StreamKeys, byteOffset: uint64,
    A: var openArray[uint8]) {.role: orchestrator, tag: "cryptoBoundary".} =
  ## As `xorBlocks`, on several cores when A is long.
  var s: Stretches = default(Stretches)
  if A.len <= stretchBytes:
    xorBlocks(c, k, byteOffset, A)
    return
  s = Stretches(cipher: c, keys: unsafeAddr k, byteOffset: byteOffset,
    A: cast[ptr UncheckedArray[uint8]](addr A[0]), bytes: A.len)
  spread((A.len + stretchBytes - 1) div stretchBytes, A.len, addr s, xorStretch)

proc applyKeystreamInPlace*(c: CipherKind, k: StreamKeys, byteOffset: uint64,
    A: var openArray[uint8]) {.role: encryptor, tag: "cryptoBoundary".} =
  ## c/k: cipher and keys.
  ## byteOffset: absolute offset of A inside the batch; need not be zero, that is the
  ##   point of a seekable cipher.
  ## A: plaintext or ciphertext, changed in place; doing it twice gives it back.
  ##
  ##   A starts inside a block:   ┊··skew··│ head │ whole blocks …
  ##                              └── one block is made, its end is used ──┘
  var
    B: array[chachaBlockBytes, uint8] = default(array[chachaBlockBytes, uint8])
    skew: int = int(byteOffset mod uint64(chachaBlockBytes))
    head: int = 0
  if A.len == 0 or c == ckNone:
    return
  if skew > 0:
    head = min(chachaBlockBytes - skew, A.len)
    copyMem(addr B[skew], addr A[0], head)
    xorBlocks(c, k, byteOffset - uint64(skew), B)
    copyMem(addr A[0], addr B[skew], head)
  if head < A.len:
    xorAligned(c, k, byteOffset + uint64(head), A.toOpenArray(head, A.high))

proc applyKeystream*(c: CipherKind, k: StreamKeys, byteOffset: uint64,
    A: openArray[uint8]): ByteSeq {.role: encryptor,
    tag: "cryptoBoundary".} =
  ## As `applyKeystreamInPlace`, into a new sequence; A stays as it is.
  result = @A
  applyKeystreamInPlace(c, k, byteOffset, result)

proc isSeekable*(c: CipherKind): bool {.role: parser, inline,
    tag: "cryptoBoundary|read".} =
  ## c: cipher whose single-row decrypt capability is reported.
  result = c in {ckChaCha20, ckAesCtr, ckCascade}
