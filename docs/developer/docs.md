# Working on the docs

This site is [MkDocs](https://www.mkdocs.org) with the
[Material](https://squidfunk.github.io/mkdocs-material/) theme. Its
source is `docs/`, its configuration `mkdocs.yml`.

```bash
make docs-serve     # live preview on http://127.0.0.1:8000
make docs-build     # strict build into site/; fails on broken links
```

Both create a Python virtualenv in `bin/docs-venv` from
`hack/docs-requirements.txt` on first use.

## Layout

| Path | For |
|---|---|
| `docs/operator/` | People **running** the operator: install, features, security, reference, day 2 |
| `docs/operator/features/` | **One page per feature**: what it does, configuration, what it protects against, limits |
| `docs/developer/` | People **changing** the operator |
| `docs/background/` | Threat research and upstream bug reports |

A new feature gets its own page under `operator/features/`, an entry in
`operator/features/index.md`, and a line in the `nav` in `mkdocs.yml`.

## Generated pages

`docs/operator/reference/api.md` and `flags.md` are generated. Don't edit
them by hand.

```bash
make docs-reference
```

`hack/gen-reference-docs.py` reads the CRDs in `config/crd` and the
output of `manager -h` and `manager honey -h`. CI fails if the committed
pages are out of date, so run it after changing the API or flags.

`metrics.md` and `conditions.md` are written by hand: update them when you
add a metric or condition.

## Publishing

`.github/workflows/docs.yaml` builds the site on every push to `main` and
publishes it to GitHub Pages. In the repository's settings, set
**Pages → Source** to **GitHub Actions** once.

The site is published at https://matt-simons.github.io/decoy-operator/ (`site_url` in `mkdocs.yml`).
