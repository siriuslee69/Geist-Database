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
