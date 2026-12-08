## One folder per machine.
##
## The property under test is that the path on disk and the address on the
## wire are the same shape: a store reached as
## `geist://fjord/mail/alice/inbox` lives at `db/fjord/mail/alice/inbox`,
## so an operator holding one can find the other without a lookup table.
##
## And that `..` cannot get through, because this is the function that
## turns an address into a filesystem path.

import runePragmas
import std/[os, strutils, unittest]

import geist/layout

proc scratch(name: string): string {.role: helper.} =
  result = getTempDir() / "geist_layout_test" / name
  removeDir(result)

suite "where the folder is":

  # {.testKind: tkUnit.}
  test "an explicit base wins and is marked explicit":
    var h = openHome("/tmp/somewhere", nrClient)
    check h.ok
    check h.value.base == "/tmp/somewhere"
    check h.value.explicit

  # {.testKind: tkEdgeCase.}
  test "a relative base is made absolute, so a chdir cannot move a store":
    var h = openHome("relative/place", nrClient)
    check h.ok
    check h.value.base.isAbsolute()

  # {.testKind: tkEdgeCase.}
  test "the environment is used when nothing was passed":
    putEnv(geistHomeEnv, "/tmp/from-the-env")
    var h = openHome("", nrClient)
    check h.ok
    check h.value.base == "/tmp/from-the-env"
    check h.value.explicit
    delEnv(geistHomeEnv)

  # {.testKind: tkUnit.}
  test "and the platform default when neither was":
    delEnv(geistHomeEnv)
    var h = openHome("", nrClient)
    check h.ok
    check not h.value.explicit
    check h.value.base.len > 0

  # {.testKind: tkUnit.}
  test "a server and a client default to different places":
    delEnv(geistHomeEnv)
    check defaultHomeFor(nrServer) != defaultHomeFor(nrClient)
    when not defined(windows) and not defined(android):
      check defaultHomeFor(nrServer) == "/var/lib/geist"

  # {.testKind: tkEdgeCase.}
  test "opening creates nothing":
    var p = scratch("untouched")
    discard openHome(p, nrClient)
    check not dirExists(p)

suite "the storage subdirectories":

  setup:
    var
      p = scratch("tree")
      h = openHome(p, nrClient).value

  # {.testKind: tkUnit.}
  test "are all under the one base":
    check h.configDir() == p / "config"
    check h.keysDir() == p / "keys"
    check h.keystoreDir() == p / "keys" / "keystore"
    check h.dbDir() == p / "db"

  # {.testKind: tkUnit.}
  test "and ensureHome makes them":
    check h.ensureHome().ok
    check dirExists(h.configDir())
    check dirExists(h.keysDir())
    check dirExists(h.keystoreDir())
    check dirExists(h.dbDir())

  # {.testKind: tkEdgeCase.}
  test "but not the app directories: db/ lists what is actually here":
    check h.ensureHome().ok
    check h.appNames().len == 0

  # {.testKind: tkEdgeCase.}
  test "ensureHome twice is fine":
    check h.ensureHome().ok
    check h.ensureHome().ok

suite "named files":

  setup:
    var h = openHome(scratch("named"), nrClient).value

  # {.testKind: tkEdgeCase.}
  test "a config gets .toml when the caller did not write it":
    check h.configPath("fjord").endsWith("config/fjord.toml")
    check h.configPath("fjord.toml").endsWith("config/fjord.toml")

  # {.testKind: tkUnit.}
  test "and json is left alone":
    check h.configPath("export.json").endsWith("config/export.json")


suite "what an operator is shown":

  # {.testKind: tkEdgeCase.}
  test "the tree, with what is missing marked":
    var
      h = openHome(scratch("described"), nrClient).value
      before = h.describeHome()
    check "-- missing" in before
    check h.ensureHome().ok
    var after = h.describeHome()
    check "-- missing" notin after
    check "no application has stored anything yet" in after
    check h.base in after

  # {.testKind: tkUnit.}
  test "and the apps that have stored something":
    var h = openHome(scratch("described2"), nrClient).value
    check h.ensureHome().ok
    createDir(h.appDir("fjord"))
    createDir(h.appDir("eris", "games"))
    var names = h.appNames()
    check "fjord" in names
    check "eris.games" in names
    check "fjord" in h.describeHome()

  # {.testKind: tkUnit.}
  test "an explicit base says so, and a default says which role":
    var h = openHome(scratch("d3"), nrServer).value
    check "(explicit)" in h.describeHome()
    delEnv(geistHomeEnv)
    var d = openHome("", nrServer).value
    check "a server" in d.describeHome()
