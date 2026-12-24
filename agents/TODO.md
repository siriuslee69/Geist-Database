# To do

What is still to do in this repo. Rules: Agent-Conventions/WORKFLOW.md, section 8.
An item that is done is removed here and named in PROGRESS.md.

- [ ] Teaching project: this repo has items in ../Vegvisir-TeachingPlan/plan/repos/Backbone.md (G1 to G5).
  why: the class room, room share and mail for teaching stand on them; their order across repos is kept in one place, not here.
  start: read ../Vegvisir-TeachingPlan/plan/STATUS.md, then the file above
  done when: that file holds no item for this repo.
  needs: nobody
  plan: ../Vegvisir-TeachingPlan/README.md, "How to use this repo": claim one item, do it here, close it there.

- [ ] Routines no test reaches.
  why: 179 of 1159 routines are reached by no test.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/otter-gate.sh --force . | grep Coverage
  done when: every routine that reads a file or bytes from outside has one.
  needs: nobody
  plan: the sanitizers and parsers first; the command line handlers last.

- [ ] Two sign-in stores do one job: `users.nim` (the server sees the password, hashes it with Argon2id; Eris and Fjord bridges use it) and `accounts.nim` (the password never leaves the device; Nebel's door uses it).
  why: two places to fix every login rule (lockout, second factor, one stored hash form); an app picks one by chance.
  start: grep -rl "openUsers\|geist/users" src ../Eris-Messenger/src ../Fjord-Mail-S/src
  done when: one store holds every account and its login factors; Eris and Fjord sign in through it.
  needs: nobody
  plan: part of the login-factors work: accounts.nim becomes the one store, with factor records from Heimdall; "server sees the password" becomes one factor kind (for web forms and SMTP/IMAP logins), not a second store.

- [ ] A program that stops on an error that escaped `openSession` crashes once more while exiting (SIGSEGV in releaseHeldLeases -> dropLockFile).
  why: the exit shows a second, confusing crash after the real error; the lock file may stay behind until its staleness window ends.
  start: open a folder that holds data but no geist.version, let the IOError escape main; see the trace end in lease.nim releaseHeldLeases
  done when: the same program ends with only the IOError and no lock file is left.
  needs: nobody
  plan: check whether a claim is registered before the open fails and its strings are freed before the exit proc runs; register the claim only after the open succeeded, or copy the path into the shared registry.

- [ ] BLAKE3 in Tyr uses the wide CPU instructions only when the build says `-d:avx2`.
  why: hashing is the largest part of a whole save (about 520 MB/s now); AES and ChaCha20 already pick them while running.
  start: ../Tyr-Crypto/src/tyr/hashes/blake3/blake3.nim, `when defined(avx2)`
  done when: `geistHash(hkBlake3, ..)` of 20 MB takes under 15 ms in a build without flags.
  needs: nobody
  plan: the same run-time choice as Tyr's cpu ways of AES-256 (commit eb62e91), then move the pin here.

- [ ] `geist verify` says DAMAGED for a store that is simply not sealed.
  why: a healthy plain store looks broken, and a script that reads the exit code thinks so too.
  start: geist --path <a plain store> verify
  done when: a plain store says "not sealed, N records checked" and exits 0; a damaged change file still exits 1.
  needs: nobody
  plan: in verify.nim give IntegrityReport a list of notes beside `problems`, and put "not sealed" there.
