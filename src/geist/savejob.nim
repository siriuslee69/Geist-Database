## ---------------------------------------------------------------------
## Save job <- what one save writes, and writing it, on any thread
## ---------------------------------------------------------------------
##
##   session ──planSave──▶ SavePlan ──runSave──▶ files ──adopt──▶ session
##           (copies what     │      (no session     │   (what is on the disk now)
##            is to be saved) │       is touched)    │
##                            └── here, or on another thread ──┘
##
## Def. 1 (whole save): every row into a new file, checked, then named current.
## Def. 2 (change save): only the new rows, behind the last ones (changefile.nim).
##
##   whole    main.ge1st.gN+1 ─▶ fsync ─▶ read back ─▶ `current` renamed ─▶ gN-1 goes
##   change   main.tail.gN  … │ new record ─▶ fsync
##
## A plan owns copies of everything it writes. So the session takes new rows and
## answers questions while the plan is being written, and neither waits.

import std/[atomics, os]

import runePragmas
import ./types
import ./format
import ./store
import ./sidecar
import ./config
import ./backup
import ./changefile
import ./folder
import ./keys
import ./lease
import ./mirrorcopy
import ./crypto/batch
import ./crypto/column
import protocols/containers/answer

const
  savedRoles*: array[3, ClusterRole] = [crMeta, crJournal, crEntry]
    ## The clusters of a store file, in file order. C and L below follow it.
  meta* = 0
  journal* = 1
  entries* = 2

type
  SavePlan* {.role: decision, expectedCount: [0, 1], lifeCycle: lcJob.} = object
    ## whole: Def. 1, else Def. 2.
    ## generation: the live one; a whole save publishes the next.
    ## payloads: sidecar files the rows name that still wait for the disk.
    ## records/ciphers: a change save's new records, not sealed yet.
    ## C/L: a whole save's clusters and their ledgers (see `savedRoles`).
    ## upTo: rows of each cluster that are on the disk once this is done.
    ## published: the whole save is the live one, even if a later step failed.
    whole*: bool
    published*: bool
    encrypted*: bool
    baseDir*: string
    baseName*: string
    password*: string
    generation*: uint64
    config*: GeistConfig
    keys*: KeySet
    payloads*: seq[string]
    changes*: ChangeWriter
    records*: seq[ByteSeq]
    ciphers*: seq[CipherKind]
    C*: array[3, ClusterBuild]
    L*: array[3, Ledger]
    upTo*: array[3, uint32]
    policy*: BackupPolicy
    backup*: BackupState
    stems*: seq[string]
    lease*: Lease
    leaseDue*: bool
    outcome*: Outcome
    mirrorError*: string

  SaveRunObj {.role: orchestrator.} = object
    ## One plan on another thread. started: the thread must be waited for.
    ## over: the plan is done; `plan` may be read again.
    plan*: SavePlan
    over: Atomic[bool]
    started: bool
    when compileOption("threads"):
      worker: Thread[ptr SaveRunObj]

  SaveRun* = ref SaveRunObj

proc `=destroy`(r: var SaveRunObj) {.role: actor.} =
  ## r: a session dropped without `close` still waits, or the thread would write from
  ## memory that is gone.
  when compileOption("threads"):
    if r.started:
      joinThread(r.worker)
      r.started = false
  `=destroy`(r.plan)

proc verifyGeneration*(baseDir, baseName: string, n: uint64,
    encrypted: bool): Outcome {.role: parser,
    tag: "db|keyLifecycle|read|storageIo".} =
  ## baseDir/baseName/n: the generation being checked, before or after it is
  ##   published.
  ## encrypted: whether a key file and ledger belong to the set.
  ##
  ## Reads the header and cluster index -- a few hundred bytes -- and the
  ## ledger's own integrity hash. It cannot prove every row is intact, and
  ## it is not meant to: it catches the failure that actually happens, which
  ## is a write that stopped halfway. Publishing a truncated generation is
  ## the one mistake the manifest cannot undo.
  var
    g: Generation = default(Generation)
    idx: GeistFile = default(GeistFile)
  g = generationPaths(baseDir, baseName, n)
  idx = readIndex(g.dataPath).orReturn("generation " & $n & " is unreadable: ")
  if idx.header.generation != n:
    return failed("generation " & $n & " carries header generation " &
      $idx.header.generation)
  if not encrypted:
    return succeeded()
  if not fileExists(g.keyPath):
    return failed("generation " & $n & " has no key file")
  discard readLedgerFile(g.ledgerPath).orReturn("generation " & $n & " ledger: ")
  result = succeeded()

proc publishGeneration*(baseDir, baseName: string, live: uint64, encrypted: bool,
    staged: Outcome): Outcome {.role: orchestrator,
    tag: "db|keyLifecycle|orchestrator|storageIo|write".} =
  ## baseDir/baseName/encrypted: the store. live: the generation being replaced; the
  ##   next one is already on the disk under its own name.
  ## staged: how the writing went. A failure is passed straight through
  ##   here rather than checked by every caller, so the cleanup of a
  ##   half-written generation lives in ONE place.
  ##
  ## The second half of every publish, whatever produced the bytes -- a
  ## save, or a restore from a backup slot:
  ##
  ##   verify -> commit the manifest -> retire N-1
  ##
  ## Nothing before the commit is visible to a reader, so any failure up to
  ## that point throws the staged generation away and leaves the live one
  ## exactly as it was.
  var step: Outcome = staged
  # Verify BEFORE publishing. A generation that cannot be read back is
  # thrown away here, while the live one is still whatever it was.
  if step.ok:
    step = verifyGeneration(baseDir, baseName, live + 1'u64, encrypted)
  if step.ok:
    step = commitManifest(baseDir, live + 1'u64)
  if not step.ok:
    discard retireGeneration(baseDir, baseName, live + 1'u64)
    return step
  # N-1 is no longer anyone's fallback -- N is.
  discard retireGeneration(baseDir, baseName, live - 1'u64)
  result = succeeded()

proc sealWhole(p: var SavePlan) {.role: encryptor, tag: "cryptoBoundary|db".} =
  ## p: its clusters sealed in place; its ledgers count one epoch up.
  ## Rows that vary have no column-range geometry, so the whole row is the unit
  ## (crypto/column.nim). Meta and journal carry `Record`, whose rows always vary.
  var
    keyRef: KeyId = if p.keys.records.len > 0: p.keys.records[0].keyId else: 1'u64
    on: array[3, bool] = [p.config.sealMeta, p.config.sealJournal, true]
  for i in 0 .. 2:
    if on[i] and p.C[i].varyingRows() and (i == entries or p.L[i].groups.len > 0):
      sealPacked(p.keys.master, p.L[i], p.C[i].schema, p.C[i].rows, p.C[i].rowOffsets,
        p.C[i].rowCount, p.L[i].databaseId, geistFormatVersion, p.config.cipher, keyRef,
        p.config.treeHash)
    elif on[i] and p.L[i].groups.len > 0:
      sealCluster(p.keys.master, p.L[i], p.C[i].schema, p.C[i].rows, p.C[i].rowCount,
        p.L[i].databaseId, geistFormatVersion, p.config.cipher, keyRef,
        p.config.treeHash)

proc mirrored(p: var SavePlan, got: Outcome): Outcome {.role: helper.} =
  ## got: how the mirrors went. The rows are saved here either way, so it fails the
  ## save only when the configuration says a mirror is required.
  p.mirrorError = got.err
  if not got.ok and p.config.mirrorRequired:
    return failed("saved here, but not to a mirror: " & got.err)
  result = succeeded()

proc writeWhole(p: var SavePlan): Outcome {.role: orchestrator,
    tag: "db|storageIo|write".} =
  ## p: Def. 1. Nothing is ever written over the live file. A reader that opened
  ## generation N keeps reading a complete N while N+1 is being built, and a crash at
  ## any point leaves N exactly as it was.
  var
    g: Generation = generationPaths(p.baseDir, p.baseName, p.generation + 1'u64)
    done: BackupResult = default(BackupResult)
  if p.encrypted:
    sealWhole(p)
  result = writeGeistFile(g.dataPath, p.C, g.number)
  if result.ok and p.encrypted:
    result = sealKeyFile(g.keyPath, p.password, p.keys)
  if result.ok and p.encrypted:
    result = writeLedgerFile(g.ledgerPath, [p.L[entries], p.L[meta], p.L[journal]])
  publishGeneration(p.baseDir, p.baseName, p.generation, p.encrypted, result).orReturn
  p.published = true
  done = runBackup(generationArtifacts(p.baseDir, p.baseName, g.number, p.encrypted),
    p.stems, p.policy, p.backup)
  if done.err.len > 0:
    return failed(done.err)
  result = p.mirrored(copyToMirrors(p.config.mirrors, p.baseDir, p.baseName,
    generationArtifacts(p.baseDir, p.baseName, g.number, p.encrypted)))

proc writeChange(p: var SavePlan): Outcome {.role: orchestrator,
    tag: "db|storageIo|write".} =
  ## p: Def. 2. The first change file of a folder raises the folder's format, so a
  ## Geist that does not know change files refuses it instead of missing rows.
  if p.records.len == 0:
    return succeeded()
  if p.changes.bytes == 0:
    markChangeFiles(p.baseDir).orReturn
  if p.encrypted:
    addRecords(p.changes, p.records, p.ciphers, addr p.keys.master).orReturn
  else:
    addRecords(p.changes, p.records, p.ciphers, nil).orReturn
  p.published = true
  result = p.mirrored(growMirrors(p.config.mirrors, p.baseDir, p.baseName,
    p.changes.id.path, generationArtifacts(p.baseDir, p.baseName, p.generation,
    p.encrypted)))

proc runSave*(p: var SavePlan) {.role: orchestrator, tag: "db|storageIo|write",
    raises: [].} =
  ## p: written; `outcome` says how it went.
  try:
    # Publishing is proof of life: a writer that saves regularly can never
    # look abandoned to a process wondering whether to break the lease.
    if p.leaseDue:
      p.lease.refreshLease()
    p.outcome = settlePayloads(p.payloads)
    if p.outcome.ok:
      p.outcome = if p.whole: writeWhole(p) else: writeChange(p)
  except Exception as e:
    # Faults too: on another thread nobody else would hear of one.
    p.outcome = (false, e.msg)

proc work(r: ptr SaveRunObj) {.role: orchestrator, thread, nimcall.} =
  ## r: owned by the session, which joins this thread before it touches the plan.
  runSave(r.plan)
  r.over.store(true)

proc startSave*(p: sink SavePlan): SaveRun {.role: orchestrator.} =
  ## p: written on another thread. Without threads it is done when this returns.
  result = SaveRun(plan: p)
  when compileOption("threads"):
    result.started = true
    createThread(result.worker, work, addr result[])
  else:
    work(addr result[])

proc isOver*(r: SaveRun): bool {.role: parser.} =
  ## r: written, well or not? Never waits.
  result = r.over.load()

proc waitFor*(r: SaveRun) {.role: actor.} =
  ## r: comes back when it is written.
  when compileOption("threads"):
    if r.started:
      joinThread(r.worker)
      r.started = false
