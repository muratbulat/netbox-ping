# Repository rules

## Branches

This repository has exactly two branches, locally and on GitHub: `main` and `dev`.

- Do all development, fixes and improvements on `dev`.
- `main` holds stable code only. It is the source of GitHub releases and PyPI publications.
- Merge `dev` into `main` only after the tests pass locally and every required CI check has passed on the `dev`
  commit being merged. Merge by fast-forward, so `main` receives exactly the tested commit.
- Never create another branch. This includes feature, release and hotfix branches, and tools that create one
  themselves (for example agent worktree isolation).
- Never force-push, rewrite published history, move or delete tags, or bypass hooks, branch protection or other
  security checks.

## Releases

1. On `dev`: set the version in `pyproject.toml` and `netbox_ping/__init__.py`, and date the `CHANGELOG.md` entry.
2. Merge into `main` as above.
3. Push the tag `vX.Y.Z` on that `main` commit. The publish workflow rejects a tag that is not on `main` or does not
   match the package version.

Releasing and publishing need the maintainer's explicit approval.

## Checks

```bash
ruff check .
python -m pytest -q                        # no NetBox needed
python manage.py test netbox_ping.tests    # inside a NetBox installation with this plugin enabled
```

Tests, fixtures, documentation and screenshots use synthetic data only (RFC 5737 and RFC 3849 addresses,
`example.com`).
