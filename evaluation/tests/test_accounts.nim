## Account tests <- names, records (the ways in), machines, and a login that
## reveals nothing.

import std/[json, os, strutils, tables, unittest]

import runePragmas
import geist/types
import geist/accounts
import geist/[boxtypes, boxframe, boxlog, boxshelf]
import mani

proc fresh(name: string): Accounts {.role: helper.} =
  ## name: an empty store.
  var
    dir = getTempDir() / "geist_accounts" / name
  removeDir(dir)
  result = openAccounts(dir).value

proc h(v: uint8): seq[uint8] {.role: helper.} =
  ## v: a test login hash.
  result = newSeq[uint8](32)
  result[0] = v

proc ringKeys(id: string, seed: uint8): Credential {.role: helper.} =
  ## id/seed: a pass-key record of one device.
  var
    s: seq[uint8] = newSeq[uint8](32)
  s[0] = seed
  result = keysCredential(id, newKeyRing([saEd25519], s).publicKeys)

proc newestRow(A: Accounts, name: string): JsonNode {.role: helper.} =
  ## A/name: the row as the log holds it now.
  result = parseJson(bytesToString(readWholeItem(A.log, A.log.index[name]).item.data))

suite "accounts":
  # {.testKind: tkIntegration, covers: "createAccount|checkAccountLogin".}
  test "an account is made and logs in with its password":
    var
      A = fresh("make")
      c = A.createAccount("alice", h(1), [9'u8], [8'u8], 5)
    check c.ok and c.value.len == 32
    var l = A.checkAccountLogin("alice", h(1))
    check l.ok and l.id == c.value and l.settings == @[9'u8] and l.sealedMaster == @[8'u8]
    check A.accountNameOf(c.value) == "alice"
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "createAccount".}
  test "names are checked and taken once":
    var A = fresh("names")
    check not A.createAccount("Alice", h(1), [], [], 5).ok
    check not A.createAccount("../x", h(1), [], [], 5).ok
    check not A.createAccount("", h(1), [], [], 5).ok
    check not A.createAccount("alice", [1'u8], [], [], 5).ok
    check A.createAccount("alice", h(1), [], [], 5).ok
    check A.createAccount("alice", h(2), [], [], 5).err == "that name is taken"
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "checkAccountLogin".}
  test "a wrong password and an unknown name give the same nothing":
    var A = fresh("same")
    check A.createAccount("alice", h(1), [], [], 5).ok
    check A.checkAccountLogin("alice", h(2)) == AccountLogin()
    check A.checkAccountLogin("bob", h(1)) == AccountLogin()
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "accountIdOf".}
  test "asking for a name that does not exist looks like one that does":
    var
      A = fresh("decoy")
      real = A.createAccount("alice", h(1), [], [], 5).value
    check A.accountIdOf("alice") == real
    check A.accountIdOf("ghost").len == real.len
    check A.accountIdOf("ghost") == A.accountIdOf("ghost")
    check A.accountIdOf("ghost") != A.accountIdOf("ghost2")
    A.closeAccounts()

  # {.testKind: tkIntegration, covers: "changeAccountPassword".}
  test "a new password replaces all three parts at once":
    var
      A = fresh("pw")
      id = A.createAccount("alice", h(1), [1'u8], [1'u8], 5).value
    check A.changeAccountPassword(id, h(2), [2'u8], [2'u8], 6)
    check not A.checkAccountLogin("alice", h(1)).ok
    check A.checkAccountLogin("alice", h(2)).sealedMaster == @[2'u8]
    A.closeAccounts()

  # {.testKind: tkRegression, covers: "openAccounts".}
  test "everything comes back after a restart":
    var
      dir = getTempDir() / "geist_accounts" / "back"
    removeDir(dir)
    var
      A = openAccounts(dir).value
      id = A.createAccount("alice", h(1), [], [], 5).value
      decoy = A.accountIdOf("ghost")
    check A.putAccountCredential(id, ringKeys(id & "/keys/phone", 1), 6)
    A.closeAccounts()
    A = openAccounts(dir).value
    check A.accountIdOf("ghost") == decoy
    check A.checkAccountLogin("alice", h(1)).ok
    check A.accountCredentials("alice").C.len == 2
    A.closeAccounts()

suite "records":
  # {.testKind: tkRegression, covers: "createAccount|checkAccountLogin", pins: "pass-the-hash"}
  test "the store keeps no login hash: what it holds does not log in":
    var
      A = fresh("nohash")
      row: JsonNode = nil
      kept: seq[uint8] = @[]
    discard A.createAccount("alice", h(1), [], [], 5)
    row = A.newestRow("alice")
    check not row.hasKey("auth")
    check not ($row).toLowerAscii.contains(toHex(bytesToString(h(1))).toLowerAscii)
    kept = A.byName["alice"].records[0].stored
    check kept.len == 32
    check not A.checkAccountLogin("alice", kept).ok
    check A.checkAccountLogin("alice", h(1)).ok
    A.closeAccounts()

  # {.testKind: tkRegression, covers: "openAccounts", pins: "old rows rewritten; device keys gave access"}
  test "an older row logs in, is written again, and its device keys are gone":
    var
      dir = getTempDir() / "geist_accounts" / "oldrow"
      A: Accounts = nil
      old: string = ""
      row: JsonNode = nil
    removeDir(dir)
    A = openAccounts(dir).value
    old = $(%*{"id": "00112233445566778899aabbccddeeff", "name": "bob",  # otter:allow a made-up id
      "auth": toHex(bytesToString(h(7))).toLowerAscii, "settings": "", "master": "",
      "keys": ["kb"], "at": "1", "off": false})
    appendFrame(A.log, brItem, encodeItem(BoxItem(key: "bob", number: A.log.counter + 1,
      version: 1, writer: "system", atMs: 1, data: stringToBytes(old))))
    check A.shelf.commitBox(A.log).ok
    A.closeAccounts()
    A = openAccounts(dir).value
    check A.checkAccountLogin("bob", h(7)).ok
    row = A.newestRow("bob")
    check not row.hasKey("auth") and not row.hasKey("keys") and row.hasKey("records")
    check A.accountIdOf("bob") == "00112233445566778899aabbccddeeff"
    A.closeAccounts()

  # {.testKind: tkIntegration, covers: "accountCredentials|putAccountCredential|removeAccountCredential"}
  test "pass keys per device, one app code, one set of recovery codes":
    var
      A = fresh("records")
      id: string = A.createAccount("alice", h(1), [], [], 5).value
      got: tuple[found: bool, id: string, C: seq[Credential]] = (false, "", @[])
    check A.putAccountCredential(id, ringKeys(id & "/keys/phone", 1), 6)
    check A.putAccountCredential(id, ringKeys(id & "/keys/laptop", 2), 6)
    check A.putAccountCredential(id, ringKeys(id & "/keys/phone", 3), 6)
    check A.putAccountCredential(id, otpCredential(id & "/otp"), 6)
    check A.putAccountCredential(id, otpCredential(id & "/otp2"), 7)
    check not A.putAccountCredential(id, passwordCredential("x", h(2)), 7)
    got = A.accountCredentials("alice")
    check got.found and got.id == id and got.C.len == 4
    check got.C[0].kind == ckPassword
    check got.C[3].id == id & "/otp2"
    check A.removeAccountCredential(id, id & "/keys/phone", 8)
    check not A.removeAccountCredential(id, id & "/keys/phone", 8)
    check not A.removeAccountCredential(id, passwordId(id), 8)
    check A.accountCredentials("alice").C.len == 3
    got = A.accountCredentials("ghost")
    check not got.found and got.id == A.accountIdOf("ghost") and got.C.len == 1
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "putAccountCredential"}
  test "an account holds at most accountMaxRecords records":
    var
      A = fresh("full")
      id: string = A.createAccount("alice", h(1), [], [], 5).value
      i: int = 1
    while i < accountMaxRecords:
      check A.putAccountCredential(id, ringKeys(id & "/keys/" & $i, uint8(i)), 6)
      i = i + 1
    check not A.putAccountCredential(id, ringKeys(id & "/keys/more", 99), 6)
    A.closeAccounts()

suite "machines":
  # {.testKind: tkIntegration, covers: "createMachineAccount|checkAccountLogin|accountSettings"}
  test "a machine account has pass keys only: no password logs in to it":
    var
      A = fresh("machine")
      m: Answer[string] = A.createMachineAccount("desk", ringKeys("desk/keys", 4), 5)
      got: tuple[found: bool, id: string, C: seq[Credential]] = (false, "", @[])
    check m.ok
    check not A.createMachineAccount("lamp", passwordCredential("x", h(1)), 5).ok
    check not A.createMachineAccount("desk", ringKeys("desk/keys", 5), 5).ok
    check not A.checkAccountLogin("desk", h(1)).ok
    check not A.accountSettings("desk").found
    check not A.changeAccountPassword(m.value, h(1), [], [], 6)
    got = A.accountCredentials("desk")
    check got.found and got.C.len == 1 and got.C[0].kind == ckKeys
    check not A.removeAccountCredential(m.value, "desk/keys", 6)
    A.closeAccounts()
