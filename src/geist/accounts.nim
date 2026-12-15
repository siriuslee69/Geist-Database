## ---------------------------------------------------------------------
## Accounts <- who somebody is: a name, an id, and the ways to prove it
## ---------------------------------------------------------------------
##
##   account   a name, a random id, and records (the ways in)
##   id        32 hex characters. Boxes list ids, not names, so a box means the
##             same on every machine and a name can change.
##   record    one way to prove the account (Mani's Credential):
##
##   kind       how many        what is kept                     what is sent
##   ---------  --------------  -------------------------------  -----------------------
##   password   at most one     salt + BLAKE3(salt | hash)       a hash of the password
##   app code   at most one     the app's secret                 six digits
##   recovery   at most one     hashes of one-time codes         one code
##   pass keys  one per device  public keys                      signatures of a challenge
##              or machine
##
## A person has a password record. A MACHINE account (a server, a sync agent) has
## only pass keys: nobody can log in to it with a password.
##
## Nothing here knows about links or devices. Which link speaks for which account
## is decided by a login on that link (Nebel's door), never by a key stored here.
##
## The password never comes here. The caller hands over a hash that only proves
## knowledge of it, and keeps it as a record that is not itself a login, so a copy
## of this store cannot be sent back to log in. Also kept, never looked into:
##
##   settings       how the device makes its keys from the password
##   sealedMaster   the master key, sealed; opens only on a device
##
## Def. 1 (decoys): for a name that does not exist, `accountIdOf` still answers,
##   with an id made from a secret of this store and the name. The same name
##   always gets the same answer, so nobody can list accounts by asking.
## Def. 2 (login): a known and an unknown name take the same path and give the
##   same answer.
## Def. 3 (old rows): a row of an older form (the hash itself as "auth", a separate
##   "login", or a list of device keys) is read, and `openAccounts` writes it again
##   in this form. The device keys are dropped: they gave access by themselves.
##   An old record stays in the log until the box is compacted.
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
  accountMaxRecords* = 16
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
    records*: seq[Credential]
      ## the ways in; the password record, when there is one, first
    settings*: ByteSeq
    sealedMaster*: ByteSeq
    machine*: bool
      ## pass keys only, no password, no master key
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
    decoySecret*: ByteSeq
    decoyLogin*: Credential
      ## checked for a name that does not exist, so it costs the same (Def. 2)

  AccountLogin* {.role: preparedData, tag: "accounts|types".} = object
    ## What a successful password check gives.
    ok*: bool
    id*: string
    settings*: ByteSeq
    sealedMaster*: ByteSeq

proc validAccountName*(s: string): bool {.role: sanitizer, tag: "accounts".} =
  ## s: 1 to 64 lower-case letters, digits, '-', '_', '.'; never '.' first.
  result = s.len > 0 and s.len <= accountNameMax and s[0] != '.' and
    s.allCharsInSet({'a'..'z', '0'..'9', '-', '_', '.'})

proc passwordId*(id: string): string {.role: helper, inline, tag: "accounts|appApi".} =
  ## id: the account; the id of its password record.
  result = id & "/login"

proc recordAt(R: AccountRow, kind: CredentialKind): int {.role: parser.} =
  ## R/kind: where its first record of this kind is, -1 for none.
  result = -1
  for i, c in R.records:
    if c.kind == kind and result < 0:
      result = i

proc recordIdAt(R: AccountRow, id: string): int {.role: parser.} =
  ## R/id: where the record with this id is, -1 for none.
  result = -1
  for i, c in R.records:
    if c.id == id and result < 0:
      result = i

proc setPassword(R: var AccountRow, authHash: openArray[uint8]) {.role: truthBuilder.} =
  ## R/authHash: the password record replaced (or added first).
  var
    C: Credential = passwordCredential(passwordId(R.id), authHash)
    i: int = R.recordAt(ckPassword)
  if i >= 0:
    R.records[i] = C
  else:
    R.records.insert(C, 0)

proc rowJson(R: AccountRow): string {.role: dataWriter.} =
  ## R: as text, for the log.
  var
    C: seq[string] = @[]
  for c in R.records:
    C.add(hexOf(encodeCredential(c)))
  result = $(%*{"id": R.id, "name": R.name, "records": C,
    "settings": hexOf(R.settings), "master": hexOf(R.sealedMaster),
    "machine": R.machine, "at": $R.createdMs, "off": R.disabled})

proc credentialOf(s: string): Credential {.role: sanitizer.} =
  ## s: one record as hex. Raises when damaged.
  var
    got: Answer[Credential] = decodeCredential(unhexText(s))
  if not got.ok:
    raise newException(ValueError, got.err)
  result = got.value

proc oldRow(n: JsonNode): bool {.role: parser, inline.} =
  ## n: a row; true for a form of Def. 3.
  result = n.hasKey("auth") or n.hasKey("login") or n.hasKey("keys") or
    not n.hasKey("records")

proc rowOf(s: string): tuple[row: AccountRow, old: bool] {.role: parser.} =
  ## s: as `rowJson` (or an older form, Def. 3) wrote it. Raises when malformed.
  var
    n: JsonNode = parseJson(s)
    R: AccountRow = AccountRow(id: n["id"].getStr(), name: n["name"].getStr(),
      settings: unhexText(n["settings"].getStr()),
      sealedMaster: unhexText(n["master"].getStr()), machine: n{"machine"}.getBool(),
      createdMs: parseBiggestUInt(n["at"].getStr()), disabled: n["off"].getBool())
  for c in n{"records"}.getElems():
    R.records.add(credentialOf(c.getStr()))
  for c in n{"creds"}.getElems():
    R.records.add(credentialOf(c.getStr()))
  if n.hasKey("login"):
    R.records.insert(credentialOf(n["login"].getStr()), 0)
  if n.hasKey("auth"):
    R.setPassword(unhexText(n["auth"].getStr()))
  result = (R, oldRow(n))

proc remember(A: Accounts, R: AccountRow) {.role: truthBuilder.} =
  ## A/R: this row is the newest; every map follows it.
  A.byName[R.name] = R
  A.nameOfId[R.id] = R.name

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

proc accountNameOf*(A: Accounts, id: string): string {.role: parser,
    tag: "accounts|appApi".} =
  ## A/id: the name of this account, or "".
  result = A.nameOfId.getOrDefault(id)

proc accountSettings*(A: Accounts, name: string): tuple[found: bool, settings: ByteSeq] {.
    role: parser, tag: "accounts|appApi".} =
  ## A/name: how this account's device makes its keys. found = false: the caller
  ## must answer with made-up settings, and can make them from `decoySecret`.
  if A.byName.hasKey(name) and not A.byName[name].machine:
    result = (true, A.byName[name].settings)

proc newRow(A: Accounts, name: string, nowMs: uint64): Answer[AccountRow] {.
    role: sanitizer.} =
  ## A/name/nowMs: a fresh row with a free, valid name.
  if not validAccountName(name):
    return refuse[AccountRow]("a name is 1 to 64 of a-z, 0-9, - _ .")
  if A.byName.hasKey(name):
    return refuse[AccountRow]("that name is taken")
  result = answer(AccountRow(id: hexOf(urandom(accountIdBytes)), name: name,
    createdMs: nowMs))

proc createAccount*(A: Accounts, name: string, authHash, settings,
    sealedMaster: openArray[uint8], nowMs: uint64): Answer[string] {.
        role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/name: a person's new account. authHash/settings/sealedMaster: see the top.
  ## nowMs: the clock. Gives its id.
  var
    R: Answer[AccountRow] = A.newRow(name, nowMs)
    done: tuple[ok: bool, err: string] = (false, "")
  if authHash.len != fullDigestBytes:
    return refuse[string]("an account needs a login hash")
  if not R.ok:
    return refuse[string](R.err)
  R.value.setPassword(authHash)
  R.value.settings = @settings
  R.value.sealedMaster = @sealedMaster
  done = A.saveRow(R.value, nowMs)
  if not done.ok:
    return refuse[string](done.err)
  result = answer(R.value.id)

proc createMachineAccount*(A: Accounts, name: string, keys: Credential,
    nowMs: uint64): Answer[string] {.role: actor,
    tag: "accounts|appApi|storageIo|write".} =
  ## A/name: a machine's new account (a server, a sync agent). keys: its pass keys
  ## (Mani's `keysCredential`), the only way in. Gives its id.
  var
    R: Answer[AccountRow] = A.newRow(name, nowMs)
    done: tuple[ok: bool, err: string] = (false, "")
  if keys.kind != ckKeys or keys.keys.len == 0:
    return refuse[string]("a machine account needs pass keys")
  if not R.ok:
    return refuse[string](R.err)
  R.value.machine = true
  R.value.records = @[keys]
  done = A.saveRow(R.value, nowMs)
  if not done.ok:
    return refuse[string](done.err)
  result = answer(R.value.id)

proc checkAccountLogin*(A: Accounts, name: string, authHash: openArray[uint8]): AccountLogin {.
    role: parser, tag: "accounts|appApi|cryptoBoundary".} =
  ## A/name/authHash: Def. 2. ok = false for an unknown name, a wrong hash, a
  ## machine, or a disabled account, and nothing tells them apart.
  var
    known: bool = A.byName.hasKey(name)
    R: AccountRow = if known: A.byName[name] else: AccountRow()
    i: int = R.recordAt(ckPassword)
    C: Credential = if i >= 0: R.records[i] else: A.decoyLogin
  if checkPassword(C, valueProof(authHash)) and known and i >= 0 and not R.disabled:
    result = AccountLogin(ok: true, id: R.id, settings: R.settings,
      sealedMaster: R.sealedMaster)

proc changeAccountPassword*(A: Accounts, id: string, authHash, settings,
    sealedMaster: openArray[uint8], nowMs: uint64): bool {.role: actor,
    tag: "accounts|appApi|storageIo|write".} =
  ## A/id: whose. authHash/settings/sealedMaster: all three replaced in one
  ## record, so a crash leaves the old password working or the new one.
  var
    n: string = A.accountNameOf(id)
    R: AccountRow = AccountRow()
  if n.len == 0 or authHash.len != fullDigestBytes or A.byName[n].machine:
    return false
  R = A.byName[n]
  R.setPassword(authHash)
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
  result = (true, A.byName[name].id, A.byName[name].records)

proc putAccountCredential*(A: Accounts, id: string, C: Credential,
    nowMs: uint64): bool {.role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/id: whose. C: a record of Mani. Pass keys replace the record with the same
  ## id (one per device or machine); an app code or recovery codes replace the one
  ## of their kind. Also how a used code is written back (Mani's `auth` hands the
  ## changed record). The password changes only through `changeAccountPassword`.
  ## False past `accountMaxRecords`.
  var
    n: string = A.accountNameOf(id)
    R: AccountRow = AccountRow()
    i: int = -1
  if n.len == 0 or C.kind == ckPassword:
    return false
  R = A.byName[n]
  i = if C.kind == ckKeys: R.recordIdAt(C.id) else: R.recordAt(C.kind)
  if i >= 0:
    R.records[i] = C
  elif R.records.len < accountMaxRecords:
    R.records.add(C)
  else:
    return false
  result = A.saveRow(R, nowMs).ok

proc removeAccountCredential*(A: Accounts, id, recordId: string,
    nowMs: uint64): bool {.role: actor, tag: "accounts|appApi|storageIo|write".} =
  ## A/id/recordId: this way in is gone (a device's pass keys, the app code ...).
  ## False when there was none, for the password record, and for the last record
  ## of a machine (it would be locked out).
  var
    n: string = A.accountNameOf(id)
    R: AccountRow = AccountRow()
    i: int = -1
  if n.len == 0:
    return false
  R = A.byName[n]
  i = R.recordIdAt(recordId)
  if i < 0 or R.records[i].kind == ckPassword or R.records.len <= 1:
    return false
  R.records.delete(i)
  result = A.saveRow(R, nowMs).ok
