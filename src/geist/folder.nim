## ---------------------------------------------------------------------
## Folder <- the hashed version, permission and parameter files of a database folder
## ---------------------------------------------------------------------
##
## A folder that holds Geist databases carries two small text files:
##
##   geist.version       which format the databases use, and when they were made
##   geist.permissions   whether the folder may be read, written, and given sidecars
##
## Each database in the folder also has a parameters file, <name>.params, with the
## settings its bytes depend on: the hash families, the cipher, the batch size.
## A reader takes those from the file, not from its own preset, so a store made
## under one preset opens under any build that has the same families.
##
##   folder/
##     geist.version           format, created, digest
##     geist.permissions       read / write / sidecars, digest
##     main.params             contentHash, treeHash, chainHash, cipher, ..., digest
##     main.ge1st.g1 ...       the data
##
## Every file ends with a `digest` line: the BLAKE3 hash of the lines above it.
##
## Def. 1 (fail closed): when a check cannot be made, refuse. A folder whose files
##   are missing, do not parse, or whose digest does not match is read by nobody
##   and written by nobody, until someone adopts it or repairs the files.
## Def. 2 (fresh folder): a folder with no database in it yet. A writable open
##   creates its files; a read-only open finds nothing and reads nothing.
## Def. 3 (force read): `inspectFolder` shows the files and the rows, as text or
##   JSON, without any check. It never writes.

import std/[os, strutils, json, tables, times]

import runePragmas
import ./durable
import ./types
import ./config
import ./format
import ./crypto/hashing
import ./seek
import ./dynamic
import ./textfile
import protocols/containers/answer

const
  folderVersionName*: string = "geist.version"
  folderPermissionsName*: string = "geist.permissions"
  paramsSuffix*: string = ".params"
  folderFileFormat*: int = 1
    ## Version of these three text files, not of the database format.

type
  FolderPolicy* {.role: truthState, tag: "appApi|db|types".} = object
    ## What the folder allows. Each flag is "allow" or "deny" in the file.
    read*: bool
    write*: bool
    sidecars*: bool

  FolderCheck* {.role: truthState, tag: "appApi|db|types".} = object
    ## ok: the folder may be used as its files say. fresh: there is no database
    ## in the folder yet, so a writable open should create the files.
    ok*: bool
    fresh*: bool
    policy*: FolderPolicy
    entries*: Table[string, string]
      ## the lines of the version file, as read by the check
    err*: string

  StoreParams* {.role: truthState, tag: "appApi|db|types".} = object
    ## The configuration values that a reader of the bytes must agree with.
    contentHash*: HashKind
    contentHashBytes*: uint8
    treeHash*: HashKind
    treeHashBytes*: uint8
    chainHash*: HashKind
    cipher*: CipherKind
    batchRows*: uint32
    autoCollapse*: bool
    rowIdentity*: bool

  ParamsLoad* {.role: truthState, tag: "appApi|db|types".} = object
    ok*: bool
    found*: bool
    params*: StoreParams
    err*: string

proc hasDatabase(dir: string): bool {.role: parser, tag: "storageIo|read".} =
  ## dir: true when the folder already holds a database file or a params file.
  if not dirExists(dir):
    return false
  for f in walkFiles(dir / "*.ge1st*"):
    return true
  for f in walkFiles(dir / ("*" & paramsSuffix)):
    return true
  result = false

proc storeHasData*(dir, name: string): bool {.role: parser, tag: "storageIo|read".} =
  ## dir/name: true when the database `name` already has a data file in the folder.
  for f in walkFiles(dir / (name & ".ge1st*")):
    return true
  result = false

proc databaseNamesIn*(dir: string): seq[string] {.role: parser,
    tag: "storageIo|read".} =
  ## dir: the name of every database in the folder, each once. A name shows in a data
  ## file (`<name>.ge1st...`) or in its parameters file (`<name>.params`).
  var
    base: string = ""
    name: string = ""
  if not dirExists(dir):
    return
  for f in walkFiles(dir / "*.ge1st*"):
    base = extractFilename(f)
    name = base[0 ..< base.find(".ge1st")]
    if name notin result:
      result.add name
  for f in walkFiles(dir / ("*" & paramsSuffix)):
    base = extractFilename(f)
    name = base[0 ..< base.len - paramsSuffix.len]
    if name notin result:
      result.add name

proc folderFilesOf(dir: string): tuple[version, permissions: string] {.
    role: helper, tag: "storageIo".} =
  result.version = dir / folderVersionName
  result.permissions = dir / folderPermissionsName

proc writeAtomic(path, text: string) {.role: dataWriter, tag: "storageIo|write".} =
  ## path/text: the file is written beside its name and renamed into place, so a
  ## crash leaves the old file or the new one, never half of each.
  replaceDurable(path, text).orRaise(IOError)

proc parseFlag(value: string): tuple[ok: bool, allow: bool] {.role: parser.} =
  ## value: "allow" or "deny". Anything else is not a flag.
  case value
  of "allow":
    result = (true, true)
  of "deny":
    result = (true, false)
  else:
    result = (false, false)

proc checkFolder*(dir: string, forWrite: bool): FolderCheck {.role: parser,
    tag: "storageIo|read".} =
  ## dir/forWrite: may this folder be used for the purpose? Fail closed: anything
  ## that is not clearly valid is an error, and the error says what to do.
  ##
  ## A folder with no data and only one of the two files is being created: by another
  ## process this very moment, or by one that lost power half way. `writeFolderFiles`
  ## finishes it. The data is looked for FIRST: it is written last, so a folder that
  ## shows data has had both files before.
  var
    files: tuple[version, permissions: string] = folderFilesOf(dir)
    version: Answer[Table[string, string]] =
      Answer[Table[string, string]](ok: false, value: initTable[string, string](), err: "")
    perms: Answer[Table[string, string]] =
      Answer[Table[string, string]](ok: false, value: initTable[string, string](), err: "")
    flag: tuple[ok: bool, allow: bool] = (false, false)
    format: int = 0
    held: bool = hasDatabase(dir)
  result.policy = FolderPolicy(read: true, write: true, sidecars: true)
  if not held and not (fileExists(files.version) and fileExists(files.permissions)):
    result.ok = true
    result.fresh = true
    return
  if not fileExists(files.version) and not fileExists(files.permissions):
    result.err = "the folder " & dir & " holds Geist data but has no " &
      folderVersionName & " or " & folderPermissionsName & ", so it is refused " &
      "for reading and for writing. Check the data, then run `geist folder " &
      "adopt " & dir & "` to create the files."
    return
  if not fileExists(files.version) or not fileExists(files.permissions):
    result.err = "the folder " & dir & " has one of " & folderVersionName & " and " &
      folderPermissionsName & " but not both, so it is refused"
    return
  version = parseKeyFile(readFile(files.version))
  if not version.ok:
    result.err = folderVersionName & ": " & version.err
    return
  result.entries = version.value
  if not version.value.hasKey("format"):
    result.err = folderVersionName & " names no format"
    return
  try:
    format = parseInt(version.value["format"])
  except ValueError:
    result.err = folderVersionName & " names a format that is not a number"
    return
  if format > changeFileFormat:
    result.err = "the folder uses format " & $format & ", newer than this build " &
      "reads (" & $changeFileFormat & "); refused"
    return
  perms = parseKeyFile(readFile(files.permissions))
  if not perms.ok:
    result.err = folderPermissionsName & ": " & perms.err
    return
  for key in ["read", "write", "sidecars"]:
    if not perms.value.hasKey(key):
      result.err = folderPermissionsName & " does not say whether " & key &
        " is allowed"
      return
    flag = parseFlag(perms.value[key])
    if not flag.ok:
      result.err = folderPermissionsName & ": " & key & " must be allow or deny"
      return
    case key
    of "read": result.policy.read = flag.allow
    of "write": result.policy.write = flag.allow
    else: result.policy.sidecars = flag.allow
  if forWrite and not result.policy.write:
    result.err = "the folder " & dir & " is read-only: " & folderPermissionsName &
      " says write = deny"
    return
  if not forWrite and not result.policy.read:
    result.err = "the folder " & dir & " may not be read: " & folderPermissionsName &
      " says read = deny"
    return
  result.ok = true

proc folderFormatOf(dir: string): int {.role: parser, tag: "storageIo|read".} =
  ## dir: the format its data needs.
  result = int(geistFormatVersion)
  for f in walkFiles(dir / "*.tail.g*"):
    return changeFileFormat

proc writeFolderFiles*(dir: string, policy: FolderPolicy) {.role: dataWriter,
    tag: "storageIo|write".} =
  ## dir/policy: create the two folder files with the given permissions, unless
  ## they exist already. Nothing here overwrites a folder that was checked.
  var
    files: tuple[version, permissions: string] = folderFilesOf(dir)
    pairs: seq[tuple[key, value: string]] = @[]
  if not dirExists(dir):
    createDir(dir)
  if not fileExists(files.version):
    pairs = @[("geist-version", "1"), ("format", $folderFormatOf(dir)),
      ("library", "2.0.0"), ("created", $getTime().toUnix())]
    writeAtomic(files.version, renderFile(pairs))
  if not fileExists(files.permissions):
    pairs = @[("geist-permissions", "1"),
      ("read", (if policy.read: "allow" else: "deny")),
      ("write", (if policy.write: "allow" else: "deny")),
      ("sidecars", (if policy.sidecars: "allow" else: "deny"))]
    writeAtomic(files.permissions, renderFile(pairs))

proc paramsPath(dir, name: string): string {.role: helper, tag: "storageIo".} =
  ## dir/name: where a database's parameters file lives.
  result = dir / (name & paramsSuffix)

proc paramsOf*(c: GeistConfig): StoreParams {.role: parser, tag: "appApi|db|read".} =
  ## c: a configuration. Its reading-relevant values, as a parameters record.
  result.contentHash = c.contentHash
  result.contentHashBytes = c.contentHashBytes
  result.treeHash = c.treeHash
  result.treeHashBytes = c.treeHashBytes
  result.chainHash = c.chainHash
  result.cipher = c.cipher
  result.batchRows = c.batchRows
  result.autoCollapse = c.autoCollapse
  result.rowIdentity = c.rowIdentity

proc applyParams*(c: GeistConfig, p: StoreParams): GeistConfig {.role: configurator,
    tag: "appApi|db|read".} =
  ## c/p: the reader's configuration with the store's own values put over it. The
  ## store decides how its bytes are read. Everything else in c is untouched.
  result = c
  result.contentHash = p.contentHash
  result.contentHashBytes = p.contentHashBytes
  result.treeHash = p.treeHash
  result.treeHashBytes = p.treeHashBytes
  result.chainHash = p.chainHash
  result.cipher = p.cipher
  result.batchRows = p.batchRows
  result.autoCollapse = p.autoCollapse
  result.rowIdentity = p.rowIdentity

proc saveParams*(dir, name: string, c: GeistConfig) {.role: dataWriter,
    tag: "storageIo|write".} =
  ## dir/name/c: write the parameters file of a new database.
  var
    p: StoreParams = paramsOf(c)
    pairs: seq[tuple[key, value: string]] = @[
      ("geist-params", "1"),
      ("contentHash", $p.contentHash),
      ("contentHashBytes", $p.contentHashBytes),
      ("treeHash", $p.treeHash),
      ("treeHashBytes", $p.treeHashBytes),
      ("chainHash", $p.chainHash),
      ("cipher", $p.cipher),
      ("batchRows", $p.batchRows),
      ("autoCollapse", (if p.autoCollapse: "true" else: "false")),
      ("rowIdentity", (if p.rowIdentity: "true" else: "false"))]
  writeAtomic(paramsPath(dir, name), renderFile(pairs))

proc loadParams*(dir, name: string): ParamsLoad {.role: parser, tag: "storageIo|read".} =
  ## dir/name: the parameters file of a database. found is false when there is
  ## none, which is how a database made before parameters existed looks.
  var
    path: string = paramsPath(dir, name)
    got: Answer[Table[string, string]] =
      Answer[Table[string, string]](ok: false, value: initTable[string, string](), err: "")
  if not fileExists(path):
    result.ok = true
    return
  result.found = true
  got = parseKeyFile(readFile(path))
  if not got.ok:
    result.err = name & paramsSuffix & ": " & got.err
    return
  try:
    result.params.contentHash = parseEnum[HashKind](got.value["contentHash"])
    result.params.contentHashBytes = uint8(parseInt(got.value["contentHashBytes"]))
    result.params.treeHash = parseEnum[HashKind](got.value["treeHash"])
    result.params.treeHashBytes = uint8(parseInt(got.value["treeHashBytes"]))
    result.params.chainHash = parseEnum[HashKind](got.value["chainHash"])
    result.params.cipher = parseEnum[CipherKind](got.value["cipher"])
    result.params.batchRows = uint32(parseInt(got.value["batchRows"]))
    result.params.autoCollapse = got.value["autoCollapse"] == "true"
    result.params.rowIdentity = got.value["rowIdentity"] == "true"
  except CatchableError as e:
    result.err = name & paramsSuffix & " does not hold a value this build knows: " &
      e.msg
    return
  result.ok = true

proc adoptFolder*(dir: string, policy: FolderPolicy = FolderPolicy(read: true,
    write: true, sidecars: true)): Outcome {.role: dataWriter,
    tag: "storageIo|write".} =
  ## dir/policy: give an existing folder its two files, so it can be used again.
  ## Refused when the folder already has files, because adopting must never
  ## replace a check that was made. The data is not opened here.
  if fileExists(dir / folderVersionName) or fileExists(dir / folderPermissionsName):
    return failed("the folder already has " & folderVersionName & " or " &
      folderPermissionsName & "; nothing was changed")
  writeFolderFiles(dir, policy)
  result = succeeded()

proc describeFolder*(dir: string, asJson: bool): string {.role: helper,
    tag: "storageIo|read".} =
  ## dir/asJson: what the folder's files say, read without any check.
  var
    files: tuple[version, permissions: string] = folderFilesOf(dir)
    report: JsonNode = newJObject()
    names: JsonNode = newJArray()
    text: string = ""
  for path in [files.version, files.permissions]:
    if fileExists(path):
      report[extractFilename(path)] = %readFile(path)
    else:
      report[extractFilename(path)] = %"(missing)"
  for f in walkFiles(dir / "*" & paramsSuffix):
    names.add %extractFilename(f)
  report["params"] = names
  if asJson:
    result = report.pretty()
  else:
    for key, value in report.pairs:
      text.add "== " & key & "\n" & value.getStr() & "\n"
    result = text

proc inspectRows(path: string): JsonNode {.role: parser, tag: "storageIo|read".} =
  ## path: a live data file. Its rows as JSON, one object per row, without the
  ## checks. A sealed file is named as sealed, because its rows need a password.
  var
    opened: Answer[SeekHandle] = openSeek(path)
  result = newJArray()
  if not opened.ok:
    result.add %("cannot open: " & opened.err)
    return
  if looksSealed(opened.value):
    result.add %"sealed: the rows need the password, which inspect does not take"
    return
  var
    rows = opened.value.seekRange(0'u32, opened.value.rowCount)
    i: int = 0
    fields: JsonNode = nil
    texts: seq[string] = @[]
  while i < rows.len:
    texts = renderRow(opened.value.schema, rows[i].data)
    fields = newJObject()
    for j in 0 ..< opened.value.schema.slots.len:
      fields[nameOf(opened.value.schema, opened.value.schema.slots[j].nameId)] = %texts[j]
    result.add %*{"row": i, "fields": fields}
    i = i + 1

proc inspectFolder*(dir: string, asJson: bool): string {.role: orchestrator,
    tag: "storageIo|read".} =
  ## dir/asJson: force read. Shows the folder's files and every database's rows, as
  ## text or as JSON. The checks are NOT made: this is for a person who needs to see
  ## what is there, and it writes nothing.
  var
    report: JsonNode = newJObject()
    dbs: JsonNode = newJObject()
    name: string = ""
    base: string = ""
  result = describeFolder(dir, asJson)
  if not asJson:
    for f in walkFiles(dir / "*.ge1st*"):
      base = extractFilename(f)
      result.add "\n== data " & base & "\n" & hexOf(cast[seq[uint8]](
        readFile(f)[0 ..< min(64, readFile(f).len)])) & "\n"
    return
  for f in walkFiles(dir / "*.ge1st*"):
    name = extractFilename(f)
    dbs[name] = inspectRows(f)
  report["folder"] = %dir
  report["files"] = %(describeFolder(dir, true).parseJson())
  report["rows"] = dbs
  result = report.pretty()

## ------------------------- versions and metadata -------------------------
##
## A program that keeps its own data in a Geist folder (nebel, for one) records what
## it is in the folder's version file, beside Geist's own lines:
##
##   geist.version:
##     format = 4                    Geist's format (not ours to change)
##     version.nebel = 1             a version a program added
##     meta.note = made by nebel     a value a program wants kept with the folder
##     digest = ...
##
## Both are written only through the functions below, which first run the folder
## check (Def. 1): a folder that fails the check is not changed.

const
  versionPrefix*: string = "version."
  metaPrefix*: string = "meta."

proc validEntryName(name: string): bool {.role: sanitizer.} =
  ## name: what follows the prefix. Lower case letters, digits, '-' and '_' only.
  result = name.len > 0
  for c in name:
    if c notin {'a'..'z', '0'..'9', '-', '_'}:
      result = false

proc orderedPairs(text: string): seq[tuple[key, value: string]] {.role: parser,
    tag: "storageIo|read".} =
  ## text: a key file's lines in the order they are written, without the digest.
  var
    at: int = 0
  for line in text.splitLines():
    at = line.find(" = ")
    if at < 0 or line[0 ..< at] == "digest":
      continue
    result.add (key: line[0 ..< at], value: line[at + 3 .. ^1])

proc putFolderEntry(dir, key, value: string): Outcome {.
    role: dataWriter, tag: "storageIo|write".} =
  ## dir/key/value: set one line in the folder's version file, after the folder check.
  ## A new key is added at the end; an existing one is replaced in place.
  var
    check: FolderCheck = checkFolder(dir, forWrite = true)
    # otter: door reread only joins the file names; the folder is judged once, by checkFolder
    files: tuple[version, permissions: string] = folderFilesOf(dir)
    pairs: seq[tuple[key, value: string]] = @[]
    replaced: bool = false
  if not check.ok:
    return failed(check.err)
  if check.fresh:
    writeFolderFiles(dir, FolderPolicy(read: true, write: true, sidecars: true))
  pairs = orderedPairs(readFile(files.version))
  for i in 0 ..< pairs.len:
    if pairs[i].key == key:
      pairs[i].value = value
      replaced = true
  if not replaced:
    pairs.add (key: key, value: value)
  writeAtomic(files.version, renderFile(pairs))
  result = succeeded()

proc markChangeFiles*(dir: string): Outcome {.role: dataWriter,
    tag: "storageIo|write".} =
  ## dir: a store folder about to get its first change file (changefile.nim). Its
  ## version file says so from now on.
  # otter: door reread only joins the file names; the folder is judged once, by checkFolder
  var got: Table[string, string] = parseKeyFile(readFile(folderFilesOf(dir).version)).orReturn
  if got.getOrDefault("format", "") == $changeFileFormat:
    return succeeded()
  result = putFolderEntry(dir, "format", $changeFileFormat)

proc setFolderVersion*(dir, name: string, version: int): Outcome {.
    role: dataWriter, tag: "storageIo|write".} =
  ## dir/name/version: record that the folder holds data of program `name` at this
  ## version. Geist's own format is not changed. A program uses its own name, such as
  ## "nebel". Refused when the folder fails the check, or the name is not a plain word.
  if not validEntryName(name):
    return failed("a version name is lower case letters, digits, - or _: '" & name &
      "'")
  if version < 0:
    return failed("a version is not negative")
  result = putFolderEntry(dir, versionPrefix & name, $version)

proc folderVersionOf*(dir, name: string): Answer[int] {.
    role: parser, tag: "storageIo|read".} =
  ## dir/name: the version of program `name` recorded in the folder; 0 when there is
  ## none, or when the folder holds no data yet. A folder that fails the check is an
  ## error: its files cannot be believed.
  var
    check: FolderCheck = checkFolder(dir, forWrite = false)
  if not check.ok:
    return failed(check.err)
  if check.entries.hasKey(versionPrefix & name):
    try:
      result.value = parseInt(check.entries[versionPrefix & name])
    except ValueError:
      result.err = "the version of " & name & " is not a number"
      return
  result.ok = true

proc setFolderMeta*(dir, key, value: string): Outcome {.
    role: dataWriter, tag: "storageIo|write".} =
  ## dir/key/value: keep a value with the folder (a note of who made it, for one). The
  ## value is one line of text. Refused like setFolderVersion.
  if not validEntryName(key):
    return failed("a metadata key is lower case letters, digits, - or _: '" & key &
      "'")
  if value.contains('\n') or value.contains('\r'):
    return failed("a metadata value is one line of text")
  result = putFolderEntry(dir, metaPrefix & key, value)

proc folderMetaOf*(dir, key: string): tuple[ok: bool, found: bool, value: string,
    err: string] {.role: parser, tag: "storageIo|read".} =
  ## dir/key: the metadata value kept with the folder. `found` is false when there is none.
  var
    check: FolderCheck = checkFolder(dir, forWrite = false)
  if not check.ok:
    return (false, false, "", check.err)
  result.ok = true
  result.found = check.entries.hasKey(metaPrefix & key)
  if result.found:
    result.value = check.entries[metaPrefix & key]

proc folderFilesOf*(dir, name: string): seq[string] {.role: parser,
    tag: "storageIo|read".} =
  ## dir/name: the small files a copy of store `name` needs to open elsewhere
  ## (the folder's version and permissions, the store's parameters). Only
  ## those that exist. Mirrors and snapshots copy them beside the data.
  for p in [dir / folderVersionName, dir / folderPermissionsName, paramsPath(dir, name)]:
    if fileExists(p):
      result.add(p)
