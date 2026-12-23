# Vendored sources

Copies of the repositories the kit composes, each at one commit. Nothing here is edited by hand.

| file | content |
|---|---|
| `sources.json` | for each source: its URL, the commit, which files are taken, which patches apply |
| `patches/` | the numbered patches, each with its reason at the top |
| `lock.json` | the SHA-256 of every patch and of every file after the patches, written by the tool |

Check that nothing was edited:

```bash
python3 tools/vendor.py check
```

Fetch the sources again and compare the result with this directory:

```bash
python3 tools/vendor.py verify
```

To take a newer commit or change a patch, edit `sources.json` or `patches/` and run
`python3 tools/vendor.py sync`. The commit message says what changed in the source.

Each tree keeps its own licence files. scheme3, scheme5, scheme666 and kem-agi are Apache-2.0; scheme3,
scheme5 and scheme666 also place their specification and vectors under CC0. chalametpir is BSD-3-Clause:
the kit takes its client's sources, at the commit that chalametpir_client 0.8.0 was published from, and
builds them with its own manifest in `crates/pir/chalametpir-client`.
