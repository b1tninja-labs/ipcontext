# Instructions for coding agents

`addrspy` enriches an IP address from open data. Run these from this directory; all must pass:

    python -m pytest
    ruff check .
    ruff format --check .
    mypy addrspy

- `addrspy/records.py` is the contract between `sources/` parsers and `store.py`. Parsers open no sockets; `fetch.py` and `live.py` are the only network code.
- Standard library and `bgpspy` only; `namespy` and `registrata` are optional and imported lazily.
- Ship no data and commit none. Test fixtures are hand-written with documentation addresses and ASNs.
- Every download and geofeed URL is untrusted: keep the https-only, public-address and size checks.
- Commit messages carry no AI attribution trailer.
