# Upgrade guide

One version, everywhere: a release tag `vX.Y.Z` equals `pyproject.toml`
equals the image tag on GHCR equals what `/health` reports outside
production. If those disagree on your deployment, stop and find out why
before upgrading — support triage starts with that number.

## Before every upgrade

1. **Back up**: `./scripts/backup.sh` (produces an age-encrypted dump;
   verify you can read it: `scripts/verify-restore.sh`).
2. **Read the release notes** for migration call-outs.
3. Know your rollback: the previously running image tag + the backup from
   step 1. Keep the old image (`docker tag` it) until the new one has served
   real traffic.

## Migration policy — pick one deliberately

Schema changes are governed by `RUN_MIGRATIONS`:

| Value | Behavior | For |
|---|---|---|
| `auto` (default) | `alembic upgrade head` runs at container start | single-node compose, dev, small teams |
| `never` | container refuses to touch the schema; you run migrations yourself | regulated/change-managed environments |

With `never`, the upgrade procedure is:

```bash
./scripts/backup.sh
docker compose pull gateway            # or: docker pull ghcr.io/...:vX.Y.Z
docker compose stop gateway
docker compose run --rm gateway alembic upgrade head   # the deliberate step
docker compose up -d gateway
curl -fsS localhost:8000/health
```

Downgrade of the schema is **not supported** (migrations are forward-only);
rollback = previous image + restore of the pre-upgrade backup
(`AGE_IDENTITY=<key> ./scripts/restore.sh backups/<file>.sql.gz.age`).

## What CI guarantees about upgrades

The `migration-upgrade-path` CI job builds the schema at the **previous
release tag** and then runs the current tree's `alembic upgrade head` over
that same database — so "migrations are green" means *the upgrade from the
version customers actually run works*, not merely "a fresh install works".

## Verifying what you deploy

Every release image is signed keyless; verify before you run it:

```bash
cosign verify ghcr.io/vojtahampl/ai-governance-gateway:vX.Y.Z \
  --certificate-identity-regexp \
    '^https://github.com/vojtahampl/ai-governance-gateway/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The CycloneDX SBOM is attached to the GitHub Release — diff it against the
previous release as part of your change review.

## Version support

Current minor line only (see SECURITY.md). There is no LTS; upgrading is
the support path.
