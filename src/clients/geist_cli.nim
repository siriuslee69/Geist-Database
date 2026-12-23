## ---------------------------------------------------------------------
## geist <- command line client for a database on this machine
## ---------------------------------------------------------------------
##
##   geist --path data/notes list
##   geist --path data/notes put title=hello
##
## Everything here opens the database FILES in this process. Nothing is
## sent to another machine: talking to a peer, a daemon or a relay is the
## job of nebel, which reuses the two tables below and adds its own
## commands on top.
##
## Commands that need the at-rest password or rewrite local files -- init,
## checkpoint, compact, sweep, backup, restore, rekey -- are all here.
##
##   inspect  -> works WITHOUT a password: reads only header + index
##   list/get -> needs the password when the database is encrypted
##
## A `userconfig.toml` fills in anything not typed, and `configs/default.toml`
## carries the library defaults a preset is adjusted by. An option on the
## command line always wins over either.
##
## The code is in five parts under src/clients/cli/:
##
##   common    options, userconfig, opening a store, printing rows
##   direct    commands that open the files in this process
##   keys      the symmetric keys in the key folder (`geist keys ...`)
##   tables    export and import: the database as a JSON or TOML file
##   sidecars  track (files kept in place), folder (force read), storage (drives)
##
## This file holds only the entry point: which part answers which command.

import std/os

import runePragmas
import protocols/io/cli_words
import ../geist
import ./cli/common
import ./cli/direct
import ./cli/keys
import ./cli/tables
import ./cli/sidecars
import protocols/containers/answer

export common
export cli_words

## ----------------------------- commands -----------------------------
##
##   anyCommands  answered first. They do not need a database to be open.
##   directOnly   the rest: each one opens the files named by --path

type
  GeistCommand* = Command[proc(o: Options) {.nimcall.}]
    ## One word typed after `geist`, and what answers it.

const
  anyCommands*: array[5, GeistCommand] = [
    GeistCommand(name: "convert", run: cmdConvert),
    GeistCommand(name: "presets", run: cmdPresets),
    GeistCommand(name: "keys", run: cmdKeys),
    GeistCommand(name: "folder", run: cmdFolder),
    GeistCommand(name: "storage", run: cmdStorage)]
  directOnly*: array[23, GeistCommand] = [
    GeistCommand(name: "inspect", run: cmdInspect),
    GeistCommand(name: "verify", run: cmdVerify),
    GeistCommand(name: "schema", run: cmdSchema),
    GeistCommand(name: "info", run: cmdInfo),
    GeistCommand(name: "init", run: cmdInit),
    GeistCommand(name: "put", run: cmdPut),
    GeistCommand(name: "set", run: cmdSet),
    GeistCommand(name: "delete", run: cmdDelete),
    GeistCommand(name: "del", run: cmdDelete),
    GeistCommand(name: "rm", run: cmdDelete),
    GeistCommand(name: "compact", run: cmdCompact),
    GeistCommand(name: "sweep", run: cmdSweep),
    GeistCommand(name: "transpose", run: cmdTranspose),
    GeistCommand(name: "get", run: cmdGet),
    GeistCommand(name: "list", run: cmdList),
    GeistCommand(name: "find", run: cmdFind),
    GeistCommand(name: "checkpoint", run: cmdCheckpoint),
    GeistCommand(name: "backup", run: cmdBackup),
    GeistCommand(name: "restore", run: cmdRestore),
    GeistCommand(name: "rekey", run: cmdRekey),
    GeistCommand(name: "export", run: cmdExport),
    GeistCommand(name: "import", run: cmdImport),
    GeistCommand(name: "track", run: cmdTrack)]

## ------------------------------ entry -------------------------------

proc dispatchCli(argv: seq[string]): int {.role: metaOrchestrator,
    tag: "cli|entrypoint|orchestrator".} =
  ## argv: command line without the executable name.
  var
    o: Options = parseOptions(argv)
    defaults: Outcome = (false, "")
    at: int = -1
  if o.command.len == 0 or o.command == "help":
    echo usageText
    return 0
  # A userconfig.toml fills in what was not typed, and nothing more.
  o = withUserConfig(o)
  # configs/default.toml carries the library defaults every preset is adjusted by.
  defaults = initGeistDefaults()
  if not defaults.ok:
    fail(defaults.err)
  at = anyCommands.commandAt(o.command)
  if at >= 0:
    anyCommands[at].run(o)
    return 0
  at = directOnly.commandAt(o.command)
  if at < 0:
    fail("unknown command '" & o.command & "'; try `geist help`")
  directOnly[at].run(o)
  result = 0

proc runGeistCli*(argv: seq[string]): int {.role: metaOrchestrator,
    tag: "cli|entrypoint|orchestrator".} =
  ## argv: command line without the executable name -> the exit code.
  ##
  ##   dispatchCli  ->  0                  the command did its job
  ##                ->  GeistCliFailure    "geist: <why>" on stderr, 1
  try:
    result = dispatchCli(argv)
  except GeistCliFailure as e:
    stderr.writeLine("geist: " & e.msg)
    result = 1

when isMainModule:
  quit(runGeistCli(commandLineParams()))
