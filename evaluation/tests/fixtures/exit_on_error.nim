## Fixture for test_durability_lease: a program that ends BECAUSE of an error, with a
## writable session still open.
##
##   exit_on_error <store root>   -> the error's own message, exit code 1, no second
##                                   crash, and no .geist-lock left

import std/os

import runePragmas
import geist

type
  Note = object
    id: int

when isMainModule:
  var
    db: Session = openGeist[Note](paramStr(1), appConfig())
  discard db.put(Note(id: 1))
  raise newException(IOError, "stopped on purpose")
