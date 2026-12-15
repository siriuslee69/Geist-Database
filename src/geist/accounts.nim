## ---------------------------------------------------------------------
## Accounts <- who somebody is: a name, public keys, a login check
## ---------------------------------------------------------------------
##
##   account   a name, a random id, the keys of its devices
##   id        32 hex characters. Boxes list ids, not names, so a box means the
##             same on every machine and a name can change.
##   key id    names one device's public key. Made by the caller.
##
## The password never comes here. The caller hands over a hash that only proves
## knowledge of it, and bytes this module never looks into:
##
##   stored per account      what it is for
##   ----------------------  -------------------------------------------------
##   login                   a Mani password record: salt + BLAKE3(salt | hash).
##                           The hash the device sends is NOT kept, so a copy of
##                           this store cannot be sent back as a login.
##   credentials             more Mani records: account keys (a challenge is
##                           signed), app codes, recovery codes. At most one of
##                           each kind; `putAccountCredential` replaces it.
##   settings                how the device makes its keys from the password
##   sealedMaster            the master key, sealed; opens only on a device
##
## Def. 3 (old rows): a row written before Mani holds the hash itself ("auth").
##   It is read as a password record, and `openAccounts` writes it again in the
##   new form. The old record stays in the log until the box is compacted.
##
## Def. 1 (decoys): for a name that does not exist, `accountIdOf` still answers,
##   with an id made from a secret of this store and the name. The same name
##   always gets the same answer, so nobody can list accounts by asking.
## Def. 2 (login): a known and an unknown name take the same path and give the
##   same answer.
##
## Everything is one log (./boxlog): an account changes in one record, so a
## crash leaves the old state or the new one, never half.

import std/[json, os, strutils, sysrand, tables, times]

import runePragmas
import ./types
import ./durable
import ./textfile
import ./crypto/hashing
import ./crypto/hashwidths
import ./boxtypes
import ./boxlog
import ./boxshelf
import ./box
import protocols/containers/answer
from mani import Credential, CredentialKind, passwordCredential, checkPassword,
  valueProof, encodeCredential, decodeCredential

export Credential, CredentialKind

const
  accountMaxDevices* = 8
  accountNameMax* = 64
  accountsKind* = "accounts"
  accountsId* = "all"
  decoyFile = "decoy.key"
  accountIdBytes = 16

type
  AccountRow* {.role: truthState, tag: "accounts|types",
      expectedCount: [0, -1], lifeCycle: lcForever.} = object
    ## One account.
    id*: string
    name*: string
    login*: Credential
    credentials*: seq[Credential]
    settings*: ByteSeq
    sealedMaster*: ByteSeq
    keys*: seq[string]
    createdMs*: uint64
    disabled*: bool

  Accounts* {.role: truthState, tag: "accounts|types",
      expectedCount: 1, lifeCycle: lcForever.} = ref object
    ## Every account of one store.
    shelf*: BoxShelf
      ## one box holds every account; so a copy on another machine is ordinary
      ## (./boxcopy), followed by `reloadAccounts`
    log*: BoxFile
    byName*: Table[string, AccountRow]
    nameOfId*: Table[string, string]
    nameOfKey*: Table[string, string]
    decoySecret*: ByteSeq
    decoyLogin*: Credential
      ## checked for a name that does not exist, so it costs the same (Def. 2)

  AccountLogin* {.role: preparedData, tag: "accounts|types".} = object
    ## What a successful login gives.
    ok*: bool
    id*: string
    settings*: ByteSeq
    sealedMaster*: ByteSeq

proc validAccountName*(s: string): bool {.role: sanitizer, tag: "accounts".} =
  ## s: 1 to 64 lower-case letters, digits, '-', '_', '.'; never '.' first.
  result = s.len > 0 and s.len <= accountNameMax and s[0] != '.' and
    s.allCharsInSet({'a'..'z', '0'..'9', '-', '_', '.'})

proc loginId(id: string): string {.role: helper, inline.} =
  ## id: the account; its password record's own id.
  result = id & "/login"

proc rowJson(R: AccountRow): string {.role: dataWriter.} =
  ## R: as text, for the log.
  var
    C: seq[string] = @[]
  for c in R.credentials:
    C.add(hexOf(encodeCredential(c)))
  result = $(%*{"id": R.id, "name": R.name, "login": hexOf(encodeCredential(R.login)),
    "creds": C, "settings": hexOf(R.settings), "master": hexOf(R.sealedMaster),
    "keys": R.keys, "at": $R.createdMs, "off": R.disabled})

proc credentialOf(s: string): Credential {.role: sanitizer.} =
  ## s: one record as hex. Raises when damaged.
  var
    got: Answer[Credential] = decodeCredential(unhexText(s))
  if not got.ok:
    raise newException(ValueError, got.err)
  result = got.value

proc rowOf(s: string): tuple[row: AccountRow, old: bool] {.role: parser.} =
  ## s: as `rowJson` wrote it. old: a row of Def. 3. Raises when malformed.
  var
    n: JsonNode = parseJson(s)
    R: AccountRow = AccountRow(id: n["id"].getStr(), name: n["name"].getStr(),
      settings: unhexText(n["settings"].getStr()),
      sealedMaster: unhexText(n["master"].getStr()),
      createdMs: parseBiggestUInt(n["at"].getStr()), disabled: n["off"].getBool())
  for k in n["keys"].items:
    R.keys.add(k.getStr())
  for c in n{"creds"}.getElems():
    R.credentials.add(credentialOf(c.getStr()))
  if n.hasKey("auth"):
    R.login = passwordCredential(loginId(R.id), unhexText(n["auth"].getStr()))
  else:
    R.login = credentialOf(n["login"].getStr())
  result = (R, n.hasKey("auth"))

proc remember(A: Accounts, R: AccountRow) {.role: truthBuilder.} =
  ## A/R: this row is the newest; every map follows it.
  if A.byName.hasKey(R.name):
    for old in A.byName[R.name].keys:
      A.nameOfKey.del(old)
  A.byName[R.name] = R
  A.nameOfId[R.id] = R.name
  for k in R.keys:
    A.nameOfKey[k] = R.name

proc loadDecoySecret(dir: string): ByteSeq {.role: dataFetcher.} =
  ## dir: the secret of Def. 1, made once.
  var
    path: string = dir / decoyFile
    done: tuple[ok: bool, err: string] = (false, "")
  if fileExists(path):
    return cast[ByteSeq](readFile(path))
  result = urandom(fullDigestBytes)
  done = replaceDurable(path, result, private = true)
  if not done.ok:
    raise newException(IOError, done.err)

proc replayRows(A: Accounts): seq[string] {.role: truthBuilder.} =
  ## A: every row read back from the log. Gives the names of Def. 3 rows.
  var
    got: tuple[ok: bool, item: BoxItem] = (false, BoxItem())
    one: tuple[row: AccountRow, old: bool] = (AccountRow(), false)
  A.byName = initTable[string, AccountRow]()
  A.nameOfId = initTable[string, string]()
  A.nameOfKey = initTable[string, string]()
  for key, slot in A.log.index.pairs:
    got = readWholeItem(A.log, slot)
    if not got.ok:
      raise newException(IOError, "the account " & key & " is damaged")
    one = rowOf(bytesToString(got.item.data))
    A.remember(one.row)
    if one.old:
      result.add(one.row.name)

proc accountsRule(): BoxRule {.role: configurator.} =
  ## The kind of the one box that holds the accounts.
  result = defaultBoxRule(accountsKind)
  result.owner = boSpace
  result.mode = bmOverwrite
  result.maxItems = high(int)
  result.maxItemBytes = 64 * 1024

proc saveRow(A: Accounts, R: AccountRow, nowMs: uint64): tuple[ok: bool, err: string] {.
    role: dataWriter, tag: "accounts|storageIo|write".} =
  ## A/R/nowMs: the newest state of one account, durably.
  var
    item: BoxItem = BoxItem(key: R.name, number: A.log.counter + 1'u64, version: 1'u64,
      writer: "system", atMs: nowMs, data: stringToBytes(rowJson(R)))
  try:
    appendFrame(A.log, brItem, encodeItem(item))
    result = A.shelf.commitBox(A.log)
    if result.ok:
      A.remember(R)
  except CatchableError as e:
    result = (false, e.msg)

proc loadRows(A: Accounts): tuple[err: string, old: seq[string]] {.role: truthBuilder.} =
  ## A: every map rebuilt from the log. old: the names of Def. 3 rows.
  var
    got: tuple[found: bool, box: BoxFile] = A.shelf.boxOf(accountsKind, accountsId)
  if not got.found:
    return ("the account store is missing or damaged", @[])
  A.log = got.box
  try:
    result.old = A.replayRows()
  except CatchableError as e:
    result.err = e.msg

proc reloadAccounts*(A: Accounts): string {.role: truthBuilder,
    tag: "accounts|appApi|storageIo|read".} =
  ## A: every map rebuilt from the log (after a copy arrived). "" or what is wrong.
  ## Old rows (Def. 3) are only read here: a copy is rewritten by its owner.
  result = A.loadRows().err

proc openAccounts*(dir: string, atRest: BoxKey = nil): Answer[Accounts] {.
    role: orchestrator,
    tag: "accounts|appApi|storageIo".} =
  ## dir: the folder. atRest: seals the rows, nil for none. One program at a time.
  var
    got: Answer[BoxShelf] = default(Answer[BoxShelf])
    A: Accounts = nil
    why: string = ""
    loaded: tuple[err: string, old: seq[string]] = ("", @[])
  try:
    got = openShelf(dir, [accountsRule()], atRest = atRest)
    if not got.ok:
      return refuse[Accounts](got.err)
    A = Accounts(shelf: got.value, decoySecret: loadDecoySecret(dir))
    A.decoyLogin = passwordCredential("decoy", A.decoySecret)
    if not got.value.boxOf(accountsKind, accountsId).found:
      discard got.value.createBox(accountsKind, accountsId, "system")
    loaded = A.loadRows()
    if loaded.err.len > 0:
      return refuse[Accounts](loaded.err)
    for name in loaded.old:
      why = A.saveRow(A.byName[name], uint64(epochTime() * 1000)).err
      if why.len > 0:
        return refuse[Accounts]("cannot rewrite an old account row: " & why)
    result = answer(A)
  except CatchableError as e:
    result = refuse[Accounts](e.msg)

proc closeAccounts*(A: Accounts) {.role: actor, tag: "accounts|appApi|storageIo".} =
  ## A: the log closed, the lease given back.
  closeShelf(A.shelf)

proc decoyId(A: Accounts, name: string): string {.role: helper.} =
  ## A/name: Def. 1.
  result = hexOf(geistHash(hkBlake3, A.decoySecret & stringToBytes("id:" & name),
    accountIdBytes))

proc accountIdOf*(A: Accounts, name: string): string {.role: parser,
    tag: "accounts|appApi".} =
  ## A/name: the id of this account, or a decoy (Def. 1).
  if A.byName.hasKey(name):
    return A.byName[name].id
  result = A.decoyId(name)

proc accountOfKey*(A: Accounts, keyId: string): string {.role: parser,
    tag: "accounts|appApi".} =
  ## A/keyId: the id of the account this device key belongs to, or "".
  var
    n: string = A.nameOfKey.getOrDefault(keyId)
  if n.len > 0 and not A.byName[n].disabled:
    result = A.byName[n].id

proc accountSettings*(A: Accounts, name: string): tuple[found: bool, settings: ByteSeq] {.
    role: parser, tag: "accounts|appApi".} =
  ## A/name: how this account's device makes its keys. found = false: the caller
  ## must answer with made-up settings, and can make them from `decoySecret`.
  if A.byName.hasKey(name):
    result = (true, A.byName[name].settings)

proc createAccount*(A: Accounts, name: string, authHash, settings,
    sealedMaster: openArray[uint8], keyId: string, nowMs: uint64): Answer[string] {.
        role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/name: the new account. authHash/settings/sealedMaster: see the top.
  ## keyId: its first device. nowMs: the clock.
  var
    R: AccountRow = AccountRow()
    done: tuple[ok: bool, err: string] = (false, "")
  if not validAccountName(name):
    return refuse[string]("a name is 1 to 64 of a-z, 0-9, - _ .")
  if authHash.len != fullDigestBytes or keyId.len == 0:
    return refuse[string]("an account needs a login hash and a device key")
  if A.byName.hasKey(name):
    return refuse[string]("that name is taken")
  if A.nameOfKey.hasKey(keyId):
    return refuse[string]("this device key already belongs to an account")
  R = AccountRow(id: hexOf(urandom(accountIdBytes)), name: name,
    settings: @settings, sealedMaster: @sealedMaster, keys: @[keyId], createdMs: nowMs)
  R.login = passwordCredential(loginId(R.id), authHash)
  done = A.saveRow(R, nowMs)
  if not done.ok:
    return refuse[string](done.err)
  result = answer(R.id)

proc checkAccountLogin*(A: Accounts, name: string, authHash: openArray[uint8]): AccountLogin {.
    role: parser, tag: "accounts|appApi|cryptoBoundary".} =
  ## A/name/authHash: Def. 2. ok = false for an unknown name, a wrong hash, or a
  ## disabled account, and nothing tells them apart.
  var
    known: bool = A.byName.hasKey(name)
    R: AccountRow = if known: A.byName[name] else: AccountRow(login: A.decoyLogin)
  if checkPassword(R.login, valueProof(authHash)) and known and not R.disabled:
    result = AccountLogin(ok: true, id: R.id, settings: R.settings,
      sealedMaster: R.sealedMaster)

proc joinAccountKey*(A: Accounts, id, keyId: string, nowMs: uint64): bool {.
    role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/id: an account whose login the CALLER has checked (a password here, account
  ## keys or a code through Mani). keyId: this device, which joins it. False when
  ## the key belongs to another account or the account is full. Already here: true.
  var
    n: string = A.nameOfId.getOrDefault(id)
    R: AccountRow = AccountRow()
  if n.len == 0 or keyId.len == 0 or A.byName[n].disabled:
    return false
  R = A.byName[n]
  if keyId in R.keys:
    return true
  if A.nameOfKey.hasKey(keyId) or R.keys.len >= accountMaxDevices:
    return false
  R.keys.add(keyId)
  result = A.saveRow(R, nowMs).ok

proc addAccountKey*(A: Accounts, name: string, authHash: openArray[uint8],
    keyId: string, nowMs: uint64): AccountLogin {.role: actor,
    tag: "accounts|appApi|storageIo|write".} =
  ## A/name/authHash: a login. keyId: this device, which joins the account.
  ## Refused when the login fails, the key belongs to another account, or the
  ## account already has `accountMaxDevices`. A key that is already here is fine.
  result = A.checkAccountLogin(name, authHash)
  if not result.ok or not A.joinAccountKey(result.id, keyId, nowMs):
    return AccountLogin()

proc removeAccountKey*(A: Accounts, id, keyId: string, nowMs: uint64): bool {.
    role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/id/keyId: this device is no longer part of the account. False when it was
  ## not, or when it is the last one (an account with no device is locked out).
  var
    n: string = A.nameOfId.getOrDefault(id)
    R: AccountRow = AccountRow()
  if n.len == 0:
    return false
  R = A.byName[n]
  if keyId notin R.keys or R.keys.len <= 1:
    return false
  A.nameOfKey.del(keyId)
  R.keys.delete(R.keys.find(keyId))
  result = A.saveRow(R, nowMs).ok

proc changeAccountPassword*(A: Accounts, id: string, authHash, settings,
    sealedMaster: openArray[uint8], nowMs: uint64): bool {.role: actor,
    tag: "accounts|appApi|storageIo|write".} =
  ## A/id: whose. authHash/settings/sealedMaster: all three replaced in one
  ## record, so a crash leaves the old password working or the new one.
  var
    n: string = A.nameOfId.getOrDefault(id)
    R: AccountRow = AccountRow()
  if n.len == 0 or authHash.len != fullDigestBytes:
    return false
  R = A.byName[n]
  R.login = passwordCredential(loginId(R.id), authHash)
  R.settings = @settings
  R.sealedMaster = @sealedMaster
  result = A.saveRow(R, nowMs).ok

proc accountCredentials*(A: Accounts, name: string): tuple[found: bool, id: string,
    C: seq[Credential]] {.role: parser, tag: "accounts|appApi|cryptoBoundary".} =
  ## A/name: every record this account logs in with, the password record first.
  ## found = false (unknown or disabled): the decoy id of Def. 1 and a decoy
  ## password record, so the caller takes the same path for every name.
  var
    known: bool = A.byName.hasKey(name) and not A.byName[name].disabled
  if not known:
    return (false, A.decoyId(name), @[A.decoyLogin])
  result = (true, A.byName[name].id, @[A.byName[name].login] & A.byName[name].credentials)

proc putAccountCredential*(A: Accounts, id: string, C: Credential,
    nowMs: uint64): bool {.role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/id: whose. C: a record of Mani (account keys, app codes, recovery codes),
  ## replacing the one of its kind. Also how a used recovery code or app code is
  ## written back (Mani's `auth` hands the changed record). The password record
  ## changes only through `changeAccountPassword`, with its settings.
  var
    n: string = A.nameOfId.getOrDefault(id)
    R: AccountRow = AccountRow()
    i: int = 0
  if n.len == 0 or C.kind == ckPassword:
    return false
  R = A.byName[n]
  while i < R.credentials.len and R.credentials[i].kind != C.kind:
    i = i + 1
  if i < R.credentials.len:
    R.credentials[i] = C
  else:
    R.credentials.add(C)
  result = A.saveRow(R, nowMs).ok

proc removeAccountCredential*(A: Accounts, id: string, kind: CredentialKind,
    nowMs: uint64): bool {.role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/id/kind: this way of logging in is gone. False when there was none.
  var
    n: string = A.nameOfId.getOrDefault(id)
    R: AccountRow = AccountRow()
    i: int = 0
  if n.len == 0:
    return false
  R = A.byName[n]
  while i < R.credentials.len and R.credentials[i].kind != kind:
    i = i + 1
  if i >= R.credentials.len:
    return false
  R.credentials.delete(i)
  result = A.saveRow(R, nowMs).ok
