# Contributing

Thanks for considering it. Ground rules, short version:

- **Bugs & features**: GitHub Issues. Reproduction beats prose.
- **Security**: never an Issue — use the private channel in
  [SECURITY.md](SECURITY.md).
- **Pull requests**: run `./scripts/run-tests.sh` (containerized, CI parity)
  before pushing; the pre-commit/pre-push hooks in `.githooks/` are
  mandatory (`git config core.hooksPath .githooks`). CI gates are enforcing
  — a red build is a red build.
- **Claims rule**: documentation states only what the code does. The
  language lint blocks compliance overclaims; README numbers are guarded by
  tests. Write accordingly.
- Solo-maintainer project: response times are best-effort (see README
  Support). Small, focused PRs merge fastest.
