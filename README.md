# OFAC SDN crypto addresses

`scrape.py` pulls the OFAC SDN XML and writes EVM, TRON and BTC addresses to `docs/`. GitHub Actions runs it every 6 hours and commits when the lists change; GitHub Pages serves `docs/`.

Run locally: `python3 scrape.py`
