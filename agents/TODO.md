# To do

What is still to do in this repo. Rules: Agent-Conventions/WORKFLOW.md, section 8.
An item that is done is removed here and named in PROGRESS.md.

- [ ] Teaching project: this repo has items in ../Vegvisir-TeachingPlan/plan/repos/Backbone.md (G1 to G5).
  why: the class room, room share and mail for teaching stand on them; their order across repos is kept in one place, not here.
  start: read ../Vegvisir-TeachingPlan/plan/STATUS.md, then the file above
  done when: that file holds no item for this repo.
  needs: nobody
  plan: ../Vegvisir-TeachingPlan/README.md, "How to use this repo": claim one item, do it here, close it there.

- [ ] boxlog.nim has 10 routines spread over 375 lines that `compactBox` calls as its steps (Otter: LAYOUT, 31 places in all).
  why: a reader has to jump through the file to follow one routine.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/otter-gate.sh --force . | grep -A12 LAYOUT
  done when: Otter no longer lists boxlog.nim:74.
  needs: nobody
  plan: move the helpers of compactBox (logPath, sealBody, syncBox, newLogId, headerBytes, closeBoxFile, openBoxFile, copyFrame, liveSlots, removeOrphanBlobs) directly above it, one file per pass.

- [ ] Opening a store whose rows were written with FEWER fields than the type now has crashes.
  why: a program that adds one field to its row type (ExpertForge wanted `image` on ModelLabel, 2026-11-25) loses its whole catalog: `find` raises IndexDefect ("index 10 not in 0 .. 9", row.nim rawAt), which no caller can catch, and the process then segfaults at exit in lease.nim dropLockFile.
  start: copy a store written by a 9-field object, open it with the same object plus one string field, call find (ExpertForge-ui build/probe_geist_column.nim shows the shape).
  done when: a column missing from the stored schema reads as the field's default (or open refuses with an Outcome naming the field); no Defect; a test holds both.
  needs: nobody
  plan: compare schemaFor[T]() with the stored schema on open; map stored slots by name; fill absent fields with default(T) values in fromRowBytes. The exit crash in releaseHeldLeases is a second fix: a lease whose session died by a Defect must not dereference nil.
