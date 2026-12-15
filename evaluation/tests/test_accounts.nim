## Account tests <- names, device keys, and a login that reveals nothing.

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

suite "accounts":
  # {.testKind: tkIntegration, covers: "createAccount|accountOfKey|checkAccountLogin".}
  test "an account is made, found by its key, and logs in":
    var
      A = fresh("make")
      c = A.createAccount("alice", h(1), [9'u8], [8'u8], "key1", 5)
    check c.ok and c.value.len == 32
    check A.accountOfKey("key1") == c.value
    var l = A.checkAccountLogin("alice", h(1))
    check l.ok and l.id == c.value and l.settings == @[9'u8] and l.sealedMaster == @[8'u8]
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "createAccount".}
  test "names are checked, taken once, and a key serves one account":
    var A = fresh("names")
    check not A.createAccount("Alice", h(1), [], [], "k", 5).ok
    check not A.createAccount("../x", h(1), [], [], "k", 5).ok
    check not A.createAccount("", h(1), [], [], "k", 5).ok
    check not A.createAccount("alice", [1'u8], [], [], "k", 5).ok
    check A.createAccount("alice", h(1), [], [], "k", 5).ok
    check A.createAccount("alice", h(2), [], [], "k2", 5).err == "that name is taken"
    check not A.createAccount("bob", h(2), [], [], "k", 5).ok
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "checkAccountLogin".}
  test "a wrong password and an unknown name give the same nothing":
    var A = fresh("login")
    check A.createAccount("alice", h(1), [], [], "k", 5).ok
    check A.checkAccountLogin("alice", h(2)) == AccountLogin()
    check A.checkAccountLogin("ghost", h(1)) == AccountLogin()
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "accountIdOf".}
  test "asking for a name that does not exist looks like one that does":
    var
      A = fresh("decoy")
      real = A.createAccount("alice", h(1), [], [], "k", 5).value
    check A.accountIdOf("alice") == real
    check A.accountIdOf("ghost").len == real.len
    check A.accountIdOf("ghost") == A.accountIdOf("ghost")
    check A.accountIdOf("ghost") != A.accountIdOf("other")
    check A.accountOfKey("nothing") == ""
    A.closeAccounts()

  # {.testKind: tkIntegration, covers: "addAccountKey|removeAccountKey".}
  test "a new device logs in and joins; a lost one is removed":
    var
      A = fresh("dev")
      id = A.createAccount("alice", h(1), [], [], "phone", 5).value
    check not A.addAccountKey("alice", h(9), "laptop", 6).ok
    check A.accountOfKey("laptop") == ""
    check A.addAccountKey("alice", h(1), "laptop", 6).ok
    check A.accountOfKey("laptop") == id
    check A.addAccountKey("alice", h(1), "laptop", 6).ok
    check A.removeAccountKey(id, "phone", 7)
    check A.accountOfKey("phone") == ""
    check not A.removeAccountKey(id, "laptop", 7)
    A.closeAccounts()

  # {.testKind: tkEdgeCase, covers: "addAccountKey".}
  test "an account has a limited number of devices":
    var
      A = fresh("many")
      i = 1
    check A.createAccount("alice", h(1), [], [], "k0", 5).ok
    while i < accountMaxDevices:
      check A.addAccountKey("alice", h(1), "k" & $i, 5).ok
      i = i + 1
    check not A.addAccountKey("alice", h(1), "one-more", 5).ok
    A.closeAccounts()

  # {.testKind: tkIntegration, covers: "changeAccountPassword".}
  test "a new password replaces all three parts at once":
    var
      A = fresh("pw")
      id = A.createAccount("alice", h(1), [1'u8], [1'u8], "k", 5).value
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
      id = A.createAccount("alice", h(1), [], [], "k", 5).value
      decoy = A.accountIdOf("ghost")
    check A.addAccountKey("alice", h(1), "k2", 6).ok
    A.closeAccounts()
    A = openAccounts(dir).value
    check A.accountOfKey("k2") == id
    check A.accountIdOf("ghost") == decoy
    check A.checkAccountLogin("alice", h(1)).ok
    A.closeAccounts()

proc newestRow(A: Accounts, name: string): JsonNode {.role: helper.} =
  ## A/name: the row as the log holds it now.
  result = parseJson(bytesToString(readWholeItem(A.log, A.log.index[name]).item.data))

suite "accounts keep Mani records":
  # {.testKind: tkRegression, covers: "createAccount|checkAccountLogin", pins: "pass-the-hash"}
  test "the store keeps no login hash: what it holds does not log in":
    var
      A = fresh("nohash")
      row: JsonNode = nil
      kept: seq[uint8] = @[]
    discard A.createAccount("alice", h(1), [], [], "k", 5)
    row = A.newestRow("alice")
    check not row.hasKey("auth")
    check not ($row).toLowerAscii.contains(toHex(bytesToString(h(1))).toLowerAscii)
    kept = A.byName["alice"].login.stored
    check kept.len == 32
    check not A.checkAccountLogin("alice", kept).ok
    check A.checkAccountLogin("alice", h(1)).ok
    A.closeAccounts()

  # {.testKind: tkRegression, covers: "openAccounts", pins: "old rows rewritten"}
  test "a row from before Mani logs in and is written again without the hash":
    var
      dir = getTempDir() / "geist_accounts" / "oldrow"
      A: Accounts = nil
      old: string = ""
    removeDir(dir)
    A = openAccounts(dir).value
    old = $(%*{"id": "00112233445566778899aabbccddeeff", "name": "bob",
      "auth": toHex(bytesToString(h(7))).toLowerAscii, "settings": "", "master": "",
      "keys": ["kb"], "at": "1", "off": false})
    appendFrame(A.log, brItem, encodeItem(BoxItem(key: "bob", number: A.log.counter + 1,
      version: 1, writer: "system", atMs: 1, data: stringToBytes(old))))
    check A.shelf.commitBox(A.log).ok
    A.closeAccounts()
    A = openAccounts(dir).value
    check A.checkAccountLogin("bob", h(7)).ok
    check not A.newestRow("bob").hasKey("auth")
    check A.accountOfKey("kb") == "00112233445566778899aabbccddeeff"
    A.closeAccounts()

  # {.testKind: tkIntegration, covers: "accountCredentials|putAccountCredential|removeAccountCredential"}
  test "account keys, app codes and recovery codes are kept, replaced and removed":
    var
      dir = getTempDir() / "geist_accounts" / "creds"
      A: Accounts = nil
      id: string = ""
      ring: KeyRing = newKeyRing([saEd25519], newSeq[uint8](32))
      got: tuple[found: bool, id: string, C: seq[Credential]] = (false, "", @[])
    removeDir(dir)
    A = openAccounts(dir).value
    id = A.createAccount("alice", h(1), [], [], "k", 5).value
    check A.putAccountCredential(id, keysCredential(id & "/keys", ring.publicKeys), 6)
    check A.putAccountCredential(id, otpCredential(id & "/otp"), 6)
    check A.putAccountCredential(id, otpCredential(id & "/otp"), 7)
    check not A.putAccountCredential(id, passwordCredential("x", h(2)), 7)
    A.closeAccounts()
    A = openAccounts(dir).value
    got = A.accountCredentials("alice")
    check got.found and got.id == id
    check got.C.len == 3
    check got.C[0].kind == ckPassword and got.C[1].kind == ckKeys and got.C[2].kind == ckOtp
    check A.removeAccountCredential(id, ckOtp, 8)
    check not A.removeAccountCredential(id, ckOtp, 8)
    check A.accountCredentials("alice").C.len == 2
    got = A.accountCredentials("ghost")
    check not got.found and got.id == A.accountIdOf("ghost") and got.C.len == 1
    A.closeAccounts()
