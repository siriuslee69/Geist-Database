## ---------------------------------------------------------------------
## Spread <- many equal pieces of work, on as many cores as they are worth
## ---------------------------------------------------------------------
##
##   pieces   0 1 2 3 4 5 6 7      3 cores are worth it:
##            │ │ │ │ │ │ │ │        core A   0 3 6
##            A B C A B C A B        core B   1 4 7
##                                   core C   2 5
##
## The threads are Fylgia's (threads/auto_thread.nim): one budget for the whole program,
## FYLGIA_THREADS caps it, and work inside a piece finds the cores taken and stays put.
## What this adds is the question whether a thread is worth its start (about 30
## microseconds): one is asked for per `worthBytes` of work.

import std/[atomics, strutils]

import runePragmas
import protocols/threads/auto_thread

const
  worthBytes* = 256 * 1024
    ## Bytes a thread must have to do before it is started.

type
  PieceWork* = proc (env: pointer, i: int) {.nimcall, gcsafe.}
    ## env: what the work needs, owned by the caller. i: which piece.

  Shares {.role: preparedData.} = object
    ## count pieces dealt out to `hands`. wasValue: one was refused with a ValueError.
    count, hands: int
    run: PieceWork
    env: pointer
    wasValue: Atomic[bool]

proc workShare(p: pointer, hand: int) {.role: orchestrator, nimcall, gcsafe.} =
  ## p: the shares. hand: whose pieces: hand, hand + hands, hand + 2 * hands …
  var
    s: ptr Shares = cast[ptr Shares](p)
    i: int = hand
  while i < s.count:
    try:
      s.run(s.env, i)
    except ValueError as e:
      s.wasValue.store(true)
      raise e
    i = i + s.hands

proc spread*(count, bytes: int, env: pointer, run: PieceWork) {.role: orchestrator.} =
  ## count: how many pieces. bytes: how much all of them handle together.
  ## Comes back when every piece is done. When one failed, the first reason is raised
  ## here: as a ValueError if one was, else as an IOError.
  var
    s: Shares = Shares(count: count, hands: max(1, min(count, bytes div worthBytes)),
      run: run, env: env)
    E: seq[string] = runIndexed(s.hands, workShare, addr s)
    why: string = E.join("\n").strip().splitLines()[0]
  if why.len > 0 and s.wasValue.load():
    raise newException(ValueError, why)
  if why.len > 0:
    raise newException(IOError, why)
