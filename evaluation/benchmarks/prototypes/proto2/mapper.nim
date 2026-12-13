## ---------------------------------------------------------------
## Mapper <- the ONLY ingestion path: T <-> seq[Node] via fieldPairs
## ---------------------------------------------------------------

import runePragmas
import ./nodes

proc emit(dst: var seq[Node], t: var NameTable, nm: string, v: string) {.
    role: truthBuilder.} =
  dst.add Node(role: nrField, nameId: t.intern(nm), kind: nkText, text: v)
proc emit(dst: var seq[Node], t: var NameTable, nm: string, v: SomeInteger) {.
    role: truthBuilder.} =
  dst.add Node(role: nrField, nameId: t.intern(nm), kind: nkInt, num: int64(v))
proc emit(dst: var seq[Node], t: var NameTable, nm: string, v: bool) {.
    role: truthBuilder.} =
  dst.add Node(role: nrField, nameId: t.intern(nm), kind: nkInt,
    num: int64(ord(v)))
proc emit(dst: var seq[Node], t: var NameTable, nm: string, v: SomeFloat) {.
    role: truthBuilder.} =
  dst.add Node(role: nrField, nameId: t.intern(nm), kind: nkFloat,
    f: float64(v))
proc emit(dst: var seq[Node], t: var NameTable, nm: string, v: seq[uint8]) {.
    role: truthBuilder.} =
  dst.add Node(role: nrField, nameId: t.intern(nm), kind: nkBytes, bytes: v)

proc toNodesB[T: object](x: T, t: var NameTable, prefix: string): seq[Node]

proc toNodes*[T: object](x: T, t: var NameTable,
    prefix: string = ""): seq[Node] {.role: truthBuilder.} =
  for fa, va in fieldPairs(x):
    var na = if prefix.len > 0: prefix & "." & fa else: fa
    when va is seq[uint8]: result.emit(t, na, va)
    elif va is enum:
      result.add Node(role: nrField, nameId: t.intern(na), kind: nkInt,
        num: int64(ord(va)))
    elif va is object: result.add toNodesB(va, t, na)
    else: result.emit(t, na, va)

proc toNodesB[T: object](x: T, t: var NameTable, prefix: string): seq[Node] {.
    role: truthBuilder.} =
  ## Alternating twin: fieldPairs unrolls lexically, so each nesting
  ## level needs its own loop-variable identifiers.
  for fb, vb in fieldPairs(x):
    var nb = if prefix.len > 0: prefix & "." & fb else: fb
    when vb is seq[uint8]: result.emit(t, nb, vb)
    elif vb is enum:
      result.add Node(role: nrField, nameId: t.intern(nb), kind: nkInt,
        num: int64(ord(vb)))
    elif vb is object: result.add toNodes(vb, t, nb)
    else: result.emit(t, nb, vb)

proc findNode(N: seq[Node], t: NameTable, nm: string): int {.role: parser.} =
  result = -1
  for i in 0 ..< N.len:
    if t.name(N[i].nameId) == nm: return i

proc takeNode[V](v: var V, N: seq[Node], at: int) {.role: parser.} =
  ## v/N/at: the field filled from its node; left alone when there is none (at -1)
  ## or when it is of another kind.
  if at < 0: return
  when V is seq[uint8]:
    if N[at].kind == nkBytes: v = N[at].bytes
  elif V is string:
    if N[at].kind == nkText: v = N[at].text
  elif V is SomeFloat:
    if N[at].kind == nkFloat: v = V(N[at].f)
  elif V is bool:
    if N[at].kind == nkInt: v = N[at].num != 0
  else:
    if N[at].kind == nkInt: v = V(N[at].num)

proc fromNodes*[T: object](N: seq[Node], t: NameTable,
    prefix: string = ""): T {.role: parser.} =
  for fa, va in fieldPairs(result):
    var na = if prefix.len > 0: prefix & "." & fa else: fa
    when va is object:
      va = fromNodes[type(va)](N, t, na)
    else:
      takeNode(va, N, findNode(N, t, na))
