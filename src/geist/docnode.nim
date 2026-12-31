## ---------------------------------------------------------------------
## Doc node <- the words a settings file is described with
## ---------------------------------------------------------------------
##
## Turning an object into a JSON tree and back is Fylgia's
## (`protocols/io/records`: toJson, fromJson, collectUnknown), so every repo
## has the same one. Here is what only a settings FILE needs: which text it
## becomes, its comments, its largest size. ./doc does the work.
##
##   T  --toJson-->  JsonNode  --./doc-->  TOML or JSON text

import protocols/io/records
import runePragmas

export records

const
  docIndentUnit* = "  "
    ## What one level of nesting costs in a rendered TOML file. Only
    ## array-of-table bodies indent; top-level tables do not, because TOML
    ## headers carry their own full path and indenting them buys nothing.
  maxDocBytes* = 4 * 1024 * 1024
    ## The largest settings file that will be read. A config that has
    ## grown past four mebibytes is a database, and there is one of those
    ## in the next module along.

type
  DocFormat* {.role: configurator, tag: "config|types".} = enum
    ## Which text the object becomes. Chosen from the file extension by
    ## `formatOf`, so a caller normally never names one.
    dfToml, dfJson

  DocNote* {.role: configurator, tag: "config|docs|types".} =
      object
    ## One comment, attached to a dotted field path.
    ##
    ##   DocNote(field: "storage.transposeEverySeconds",
    ##           note: "0 means never; only used when transpose = interval")
    ##
    ## Attached by PATH rather than declared beside the field because the
    ## objects being written are ordinary Nim objects that other modules
    ## own, and a settings writer has no business demanding pragmas on
    ## them.
    field*: string
    note*: string

  DocStyle* {.role: configurator, tag: "config|docs|types".} =
      object
    ## header: lines written at the top of the file, each prefixed `# `.
    ## notes: per-field comments.
    ## keepUnknown: write back keys the object does not have. On by
    ##   default -- see the second rule above.
    header*: seq[string]
    notes*: seq[DocNote]
    keepUnknown*: bool

  DocReport* = ReadReport
    ## What happened while a file was read: ok, err, path, missing, unknown,
    ## mistyped. `ok` is false only when the file could not be PARSED.

proc defaultDocStyle*(): DocStyle {.role: configurator, stage: stDone,
    tag: "config|docs".} =
  ## No header, no notes, unknown keys preserved.
  result.keepUnknown = true

proc noteOn*(S: var DocStyle, field, note: string) {.role: configurator,
    inline, tag: "config|docs".} =
  ## S/field/note: attach one comment to one dotted path.
  S.notes.add DocNote(field: field, note: note)

