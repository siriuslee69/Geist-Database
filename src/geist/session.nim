## ---------------------------------------------------------------------
## Session <- an open database: clusters, keys, ledger, backup, changefeed
## ---------------------------------------------------------------------
##
##   openSession -> put / find / save / checkpoint -> close
##                        `-> subscribe / poll for change following
##
## A session owns one artifact SET (data + keys + ledger) under one store
## root, plus the sidecar folder. Everything that must swap together is
## reachable from here, which is what makes the generation manifest the
## single atomic commit point.
##
## The Session is one type in seven modules, gathered here so a caller
## imports one name:
##
##   sessioncore   open, put / set / delete, save, compact, close, restore
##   sessionread   counts, get, byId, find: what the live view holds
##   replicate     rowsSince, applyRows, subscribe, poll
##   observe       observe, observeStore, followStore
##   sessionsweep  sweepSidecar, sidecarRefs
##   sessionview   show, visibleRow, the transposed search copy
##   sessiontable  exportTable, importTable: the rows as a JSON or TOML file
##
## The core never calls the last five; they build on it.

import ./sessioncore
import ./replicate
import ./observe
import ./sessionsweep
import ./sessionview
import ./sessiontable

export sessioncore, replicate, observe, sessionsweep, sessionview,
  sessiontable
