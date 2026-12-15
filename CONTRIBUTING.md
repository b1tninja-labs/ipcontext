# Contributing

The gates, all of which must pass:

```bash
ruff check . && ruff format --check .
mypy addratlas tests
python -m pytest -q
python -O -m pytest -q
```

1. **No `assert` on an input path.** The last gate strips asserts.
2. **A behaviour change updates its `ROADMAP.md` row in the same commit.** A row is `[ok]` only with a named test.
3. **Cite a document only if it was read,** and record it in `docs/rfc-map.md`.
4. **Ship no data.** Fixtures are hand-written with documentation addresses and AS numbers.
