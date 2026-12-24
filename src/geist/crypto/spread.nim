## ---------------------------------------------------------------------
## Spread <- many equal pieces of work, on as many cores as they are worth
## ---------------------------------------------------------------------
##
##   pieces   0 1 2 3 4 5 6 7 …
##              │ │ │
##   core A ◀──┘ │ │        each core takes the next piece nobody has taken,
##   core B ◀────┘ │        so a slow piece holds up one core, not all
##   core C ◀──────┘
##
## Starting a thread costs about 30 microseconds. Work under `worthBytes` for each
## thread is done where it is.

import std/[atomics, cpuinfo]

import runePragmas

const
  worthBytes* = 256 * 1024
    ## Bytes a thread must have to do before it is started.
  mostThreads* = 16

type
  PieceWork* = proc (env: pointer, i: int) {.nimcall, gcsafe.}
    ## env: what the work needs, owned by the caller. i: which piece.

  Shared {.role: truthState.} = object
    ## next: the first piece nobody has taken. stopped: a piece failed.
    ## err: why, written by the first one that failed. wasValue: it was a ValueError.
    next: Atomic[int]
    stopped: Atomic[bool]
    failedOnce: Atomic[bool]
    count: int
    run: PieceWork
    env: pointer
    err: string
    wasValue: bool

var
  spreading {.threadvar.}: bool
    ## This thread is doing pieces already. Work inside a piece is not spread again:
    ## the cores are taken.

proc work(s: ptr Shared) {.role: orchestrator, thread, nimcall.} =
  ## s: pieces taken one after the other until none is left.
  var
    i: int = s.next.fetchAdd(1)
    before: bool = spreading
  spreading = true
  while i < s.count and not s.stopped.load():
    try:
      s.run(s.env, i)
    except CatchableError as e:
      if not s.failedOnce.exchange(true):
        s.err = e.msg
        s.wasValue = e of ValueError
      s.stopped.store(true)
    i = s.next.fetchAdd(1)
  spreading = before

proc spread*(count, bytes: int, env: pointer, run: PieceWork) {.role: orchestrator.} =
  ## count: how many pieces. bytes: how much all of them handle together.
  ## Comes back when every piece is done. When one failed, the first reason is raised
  ## here: as a ValueError if it was one, else as an IOError.
  var
    s: Shared
    n: int = min(min(mostThreads, countProcessors()), min(count, bytes div worthBytes))
  s.count = count
  s.run = run
  s.env = env
  when compileOption("threads"):
    if n > 1 and not spreading:
      var T: seq[Thread[ptr Shared]] = newSeq[Thread[ptr Shared]](n - 1)
      for i in 0 ..< n - 1:
        createThread(T[i], work, addr s)
      work(addr s)
      joinThreads(T)
    else:
      work(addr s)
  else:
    work(addr s)
  if s.stopped.load() and s.wasValue:
    raise newException(ValueError, s.err)
  if s.stopped.load():
    raise newException(IOError, s.err)
