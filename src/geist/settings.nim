## ---------------------------------------------------------------------
## Settings <- configs/default.toml for the library, userconfig.toml for this machine
## ---------------------------------------------------------------------
##
##   configs/default.toml  what the LIBRARY defaults to  -> geistDefaults()
##   userconfig.toml       what THIS machine's database is  -> loadUserConfig()
##
## Two files because they answer to different people. `configs/default.toml` ships
## with the project and sets the defaults every embedding application
## inherits: which preset, how large a value has to be before it moves to
## the sidecar, how many backup copies to keep. `userconfig.toml` belongs
## to whoever runs the CLI or the daemon on this machine: where the
## database is, what to listen on, which peers to trust.
##
## Neither is required. A missing file means "use the built-in defaults",
## which is why an application that never writes one still runs -- and why
## these are settings rather than configuration a program cannot start
## without.
##
## The TOML parsing is Fylgia's (`parseTomlNode`), not another hand-rolled
## one. What is here is the mapping from names to meanings, and the rule
## that an unknown key is an ERROR rather than a shrug: a typo in a
## setting file otherwise looks exactly like a setting that had no effect.

import std/[json, os]

import runePragmas
import ./config
import ./toml_read
import ./layout
import ./types
import ./storage
import ./writerule
import protocols/containers/answer

export writerule

const
  userConfigName* = "userconfig.toml"

type
  GeistDefaults* {.role: configurator, tag: "config|types".} = object
    ## Library-wide defaults, read once and used wherever a caller does not
    ## say otherwise. Deliberately small: anything that varies per database
    ## belongs in `GeistConfig`, which a caller passes explicitly.
    preset*: string
    sidecarThreshold*: uint32
    sidecars*: bool
    sidecarsNamed*: bool
      ## sidecarsNamed: whether the FILE said anything about sidecars. A bool has
      ## no absent value, so this flag is what tells "off" from "not mentioned".
    follow*: string
      ## follow: how search reads a sidecar value: "never", "named" or "always"
      ## (geist/search.nim, Def. 4). A runtime setting, `[default] follow`.
    storagePaths*: seq[string]
      ## storagePaths: folders for sidecar payloads, preferred first. `[default] storage`.
    storagePolicy*: string
    unsafeRetrieval*: bool
      ## unsafeRetrieval: may a payload be fetched on an unsigned note, or with no note,
      ## by its hash alone (Def. 2 and 4 of trust.nim). `[default] unsafeRetrieval`.
    trustedKeys*: string
      ## trustedKeys: the trusted keys file; "" is the default place. `[default] trustedKeys`.
      ## storagePolicy: "priority" or "speed" (geist/storage.nim). `[default] storagePolicy`.
    backupCopies*: uint8
    backupEverySeconds*: uint32
    rowIdentity*: bool
    ## rowIdentityNamed: whether the FILE said anything about rowIdentity.
    ##
    ## The other settings here carry their own "absent" value -- a zero
    ## threshold or zero copies means the file did not mention it, so
    ## `applyDefaults` can leave the preset's choice alone. A bool has no
    ## such value: `false` and "not mentioned" are the same bit. Without
    ## this flag the built-in `true` silently overrode every preset that
    ## turns identity OFF, which doubled the row size of exactly the
    ## telemetry workloads those presets exist to shrink.
    rowIdentityNamed*: bool
    ## transpose: the column-first search copy, named the way the enum is
    ## written without its prefix -- "none", "onSave", "interval",
    ## "manual". Empty means the file said nothing and the preset keeps
    ## its choice, the same rule rowIdentity needs a flag for.
    transpose*: string
    transposeEverySeconds*: uint32
    ## write: [runtime.write], for every store. stores: [runtime.stores.<name>],
    ## one store each (./writerule).
    write*: WriteRule
    stores*: seq[tuple[name: string, rule: WriteRule]]
    loadedFrom*: string

  UserConfig* {.role: configurator, tag: "cli|config|types".} = object
    ## What one installation does to its LOCAL database. Every field maps to
    ## a command line option, and the option WINS: a config file is a way to
    ## stop typing, not a way to override what was typed.
    ##
    ## The network half of the same file ([daemon], [client]) is read by
    ## nebel's sync_settings.nim, not here.
    path*: string
    preset*: string
    passwordFile*: string
    loadedFrom*: string

proc builtinDefaults*(): GeistDefaults {.role: configurator, stage: stDone,
    tag: "config".} =
  ## What the library does with no configs/default.toml at all. These are the same
  ## values the presets carry, restated here so a reader can see them
  ## without reading config.nim.
  result.preset = "app"
  result.sidecarThreshold = defaultSidecarThreshold
  result.sidecars = true
  result.follow = "named"
  result.storagePolicy = "priority"
  result.unsafeRetrieval = false
  result.trustedKeys = ""
  result.backupCopies = 2'u8
  result.backupEverySeconds = 0'u32
  result.rowIdentity = true

proc loadGeistDefaults*(path: string = libraryConfigName): Answer[GeistDefaults] {.
    role: configurator,
    tag: "config|parsing|read".} =
  ## path: `configs/default.toml`, relative to the working directory
  ## unless given. Only its `[runtime]` table is read, with the build
  ## preset's file laid over it (see `runtimeOf`).
  ##
  ##   [runtime.storage]
  ##   preset = "secure-app"
  ##   sidecarThreshold = 1024
  ##   rowIdentity = true
  ##
  ##   [runtime.backup]
  ##   copies = 3
  ##   everySeconds = 3600
  ##
  ## `[runtime.transport]` is read by `transport_settings.nim` instead, out of the
  ## same file. That section names algorithm tiers, and a storage-only
  ## build has no algorithms to name -- keeping it here is what used to
  ## drag the whole AME stack into a program that only writes rows.
  var
    doc: Answer[JsonNode] =
      default(Answer[JsonNode])
    rubric: Answer[JsonNode] =
      default(Answer[JsonNode])
    storage: JsonNode = default(JsonNode)
    backup: JsonNode = default(JsonNode)
    complaint: string = ""
    rule: Answer[WriteRule] = default(Answer[WriteRule])
  result.value = builtinDefaults()
  doc = runtimeOf(path)
  if not doc.ok:
    return Answer[GeistDefaults](ok: false, value: result.value, err: doc.err)
  rubric = rubricOf(path)
  if not rubric.ok:
    return Answer[GeistDefaults](ok: false, value: result.value, err: rubric.err)
  complaint = checkKeys(rubric.value, ["sidecars", "sidecarThreshold", "follow", "unsafeRetrieval", "trustedKeys",
    "storage", "storagePolicy"], "[default]")
  if complaint.len > 0:
    return Answer[GeistDefaults](ok: false, value: result.value, err: complaint)
  result.value.sidecars = rubric.value.setting("sidecars",
    result.value.sidecars)
  result.value.sidecarsNamed = rubric.value.hasKey("sidecars")
  result.value.sidecarThreshold = rubric.value.setting("sidecarThreshold",
    result.value.sidecarThreshold)
  result.value.follow = rubric.value.setting("follow", result.value.follow)
  result.value.storagePaths = rubric.value.setting("storage",
    result.value.storagePaths)
  result.value.unsafeRetrieval = rubric.value.setting("unsafeRetrieval",
    result.value.unsafeRetrieval)
  result.value.trustedKeys = rubric.value.setting("trustedKeys",
    result.value.trustedKeys)
  result.value.storagePolicy = rubric.value.setting("storagePolicy",
    result.value.storagePolicy)
  storage = doc.value.section("storage")
  backup = doc.value.section("backup")
  complaint = checkKeys(storage,
    ["preset", "sidecarThreshold", "rowIdentity", "transpose",
     "transposeEverySeconds"], "[runtime.storage]")
  if complaint.len > 0:
    return Answer[GeistDefaults](ok: false, value: result.value, err: complaint)
  complaint = checkKeys(backup, ["copies", "everySeconds"], "[runtime.backup]")
  if complaint.len > 0:
    return Answer[GeistDefaults](ok: false, value: result.value, err: complaint)
  result.value.preset = storage.setting("preset", result.value.preset)
  result.value.sidecarThreshold = storage.setting("sidecarThreshold",
    result.value.sidecarThreshold)
  result.value.rowIdentity = storage.setting("rowIdentity",
    result.value.rowIdentity)
  result.value.rowIdentityNamed = storage.hasKey("rowIdentity")
  result.value.transpose = storage.setting("transpose",
    result.value.transpose)
  result.value.transposeEverySeconds = storage.setting(
    "transposeEverySeconds", result.value.transposeEverySeconds)
  result.value.backupCopies = backup.setting("copies",
    result.value.backupCopies)
  result.value.backupEverySeconds = backup.setting("everySeconds",
    result.value.backupEverySeconds)
  rule = readWriteRule(doc.value.section("write"), "[runtime.write]")
  if not rule.ok:
    return Answer[GeistDefaults](ok: false, value: result.value, err: rule.err)
  result.value.write = rule.value
  for name, table in doc.value.section("stores").pairs:
    rule = readWriteRule(table, "[runtime.stores." & name & "]")
    if not rule.ok:
      return Answer[GeistDefaults](ok: false, value: result.value, err: rule.err)
    result.value.stores.add((name, rule.value))
  # A preset name that does not exist must fail HERE, not at the first
  # open: the file is where the mistake is. Same for a transpose mode --
  # a misspelling that silently left the copy switched off would look
  # exactly like the feature not working.
  try:
    discard geistConfigPreset(result.value.preset)
  except ValueError as exc:
    return Answer[GeistDefaults](ok: false, value: builtinDefaults(), err: path & ": " & exc.msg)
  if result.value.transpose notin ["", "none", "onSave", "interval",
      "manual"]:
    return Answer[GeistDefaults](ok: false, value: builtinDefaults(), err: path &
      ": [storage] transpose must be none, onSave, interval or manual, got '" &
      result.value.transpose & "'")
  result.value.loadedFrom = if fileExists(path): path else: ""
  result.ok = true

proc applyDefaults*(c: GeistConfig, d: GeistDefaults): GeistConfig {.
    role: configurator, tag: "appApi|config".} =
  ## c: a configuration, usually straight from a preset.
  ## d: the library defaults read from configs/default.toml.
  ##
  ## Only the settings configs/default.toml actually names are applied. Everything
  ## else the preset chose stays chosen -- a defaults file is a nudge, not
  ## a replacement for the preset a caller asked for by name.
  result = c
  if d.sidecarThreshold > 0'u32:
    result.sidecarThreshold = d.sidecarThreshold
  if d.sidecarsNamed:
    result.sidecars = d.sidecars
  if d.storagePaths.len > 0:
    result.storagePaths = d.storagePaths
  result.storagePolicy = if d.storagePolicy == "speed": spSpeed else: spPriority
  result.trustUnsigned = d.unsafeRetrieval
  result.trustedKeys = d.trustedKeys
  # Only when the file actually said so. `iotConfig` and `streamConfig`
  # turn identity off on purpose -- 16 bytes of id on a 32-byte sensor row
  # is half again as much disk for a feature append-only telemetry never
  # uses -- and a built-in default has no business overruling the preset
  # the caller asked for by name.
  if d.rowIdentityNamed:
    result.rowIdentity = d.rowIdentity
  if d.backupCopies > 0'u8:
    result.backup.copies = d.backupCopies
  if d.backupEverySeconds > 0'u32:
    result.backup.everySeconds = d.backupEverySeconds
  # An empty name is the file staying silent, exactly like a zero
  # threshold. A name it does not know is a mistake worth stopping for,
  # but `applyDefaults` has no way to report one -- so it is checked when
  # the file is READ, in loadGeistDefaults, and here it can only be one of
  # the four.
  case d.transpose
  of "none": result.transpose = tmNone
  of "onSave": result.transpose = tmOnSave
  of "interval": result.transpose = tmInterval
  of "manual": result.transpose = tmManual
  else: discard
  if d.transposeEverySeconds > 0'u32:
    result.transposeEverySeconds = d.transposeEverySeconds
  result = normalizeGeistConfig(result)

## ------------------------ the library's own copy --------------------
##
## One process-wide set of defaults, so an application that reads
## configs/default.toml at startup does not have to thread the result through every
## call. Set it ONCE, before opening anything: it is read on every
## `defaultGeistConfig`, and moving it underneath a running program would
## make two databases opened the same way behave differently.

var
  activeDefaults: GeistDefaults = builtinDefaults()

proc useGeistDefaults*(d: GeistDefaults) {.role: actor,
    tag: "config|lifecycle".} =
  ## d: defaults every later `defaultGeistConfig` is built from.
  {.gcsafe.}:
    activeDefaults = d

proc geistDefaults*(): GeistDefaults {.role: parser, stage: stDone,
    tag: "config|read".} =
  ## The defaults in force, built-in unless a configs/default.toml replaced them.
  {.gcsafe.}:
    result = activeDefaults

proc initGeistDefaults*(path: string = libraryConfigName): tuple[ok: bool,
    err: string] {.role: configurator,
    tag: "config|lifecycle|read".} =
  ## path: configs/default.toml, read and adopted in one step. A missing file is
  ## success -- the built-in defaults ARE the answer in that case.
  var
    got: Answer[GeistDefaults] =
      default(Answer[GeistDefaults])
  got = loadGeistDefaults(path)
  if not got.ok:
    return (false, got.err)
  useGeistDefaults(got.value)
  result = (true, "")

proc defaultGeistConfig*(): GeistConfig {.role: configurator,
    tag: "appApi|config".} =
  ## The preset configs/default.toml names, with the settings it names applied. This
  ## is what a caller who has no opinion should open with.
  result = applyDefaults(geistConfigPreset(geistDefaults().preset),
    geistDefaults()).applyWriteRule(geistDefaults().write)

proc configFor*(name: string, c: GeistConfig = defaultGeistConfig()): GeistConfig {.
    role: configurator, tag: "appApi|config".} =
  ## name: a store name. c: where to start (a preset, or the default).
  ## c with [runtime.stores.<name>] laid over it: how often, how much, where and
  ## how many old saves THIS store gets (./writerule, Example 1 and 2).
  result = c
  for s in geistDefaults().stores:
    if s.name == name:
      result = result.applyWriteRule(s.rule)
  result = normalizeGeistConfig(result)

proc loadUserConfig*(path: string = userConfigName): Answer[UserConfig] {.
    role: configurator,
    tag: "cli|config|parsing|read".} =
  ## path: `userconfig.toml`. Only its `[database]` table is read here.
  ##
  ##   [database]
  ##   path = "data/notes"
  ##   preset = "secure-app"
  ##   passwordFile = "secrets/db.pw"
  var
    doc: Answer[JsonNode] =
      default(Answer[JsonNode])
    db: JsonNode = default(JsonNode)
    complaint: string = ""
  doc = tomlOf(path)
  if not doc.ok:
    return refuse[UserConfig](doc.err)
  db = doc.value.section("database")
  complaint = checkKeys(db, ["path", "preset", "passwordFile"], "[database]")
  if complaint.len > 0:
    return refuse[UserConfig](complaint)
  result.value.path = db.setting("path", "")
  result.value.preset = db.setting("preset", "")
  result.value.passwordFile = db.setting("passwordFile", "")
  result.value.loadedFrom = if fileExists(path): path else: ""
  result.ok = true

proc firstExisting*(candidates: openArray[string]): string {.role: parser,
    tag: "cli|config|read".} =
  ## candidates: paths tried in order; the first that exists is returned,
  ## and an empty string when none does.
  var
    i: int = 0
  while i < candidates.len:
    if candidates[i].len > 0 and fileExists(candidates[i]):
      return candidates[i]
    i = i + 1

proc userConfigCandidates*(explicit: string = "",
    role: NodeRole = nrClient): seq[string] {.role: parser,
    tag: "cli|config|read".} =
  ## explicit: a path named on the command line, which always wins.
  ## role: which Geist folder to look in when nothing was named.
  ##
  ## The order, and why:
  ##
  ##   1. what was typed             an argument beats everything
  ##   2. ./userconfig.toml          a project-local file is what someone
  ##                                 editing it expects to take effect
  ##   3. <geist home>/config/       THE machine's config folder
  ##   4. ~/.config/geist/           where it used to be
  ##
  ## Step 4 is kept so an installation that predates the Geist folder
  ## keeps working. It is last, so a machine that has both uses the one
  ## inside the folder -- which is the one a backup of that folder
  ## contains.
  var
    home: Answer[GeistHome] =
      default(Answer[GeistHome])
  if explicit.len > 0:
    return @[explicit]
  result = @[userConfigName]
  home = openHome("", role)
  if home.ok:
    result.add home.value.configPath(userConfigName)
  result.add getConfigDir() / "geist" / userConfigName
