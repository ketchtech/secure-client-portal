# secure-client-portal

Password-protected DocForensics report and collector log (AES-256-GCM, PBKDF2-SHA256, 2,000,000 iterations).

| File | What it is |
|---|---|
| `DocForensics-Report_*.locked.html` | The full interactive report, compressed and encrypted (~4 MB instead of 32 MB). Open it in a current Chrome, Edge, Firefox or Safari, enter the password, and the banner-modified report loads. It works offline from a downloaded copy. |
| `collection-log.txt.dfx` | The collector transcript, compressed and encrypted. |
| `Timeline.html.dfx` | Sealed (encrypted) activity timeline, Jul 8 - Dec 1, 2026. Recover with `python3 tools/dfx_pack.py unseal Timeline.html.dfx Timeline.html`. |
| `SHA256SUMS-original.txt` | SHA-256 of the three original files (report HTML, collector JSON, log), for chain of custody. |
| `tools/dfx_pack.py` | Packs, verifies and recovers the files (`pip install cryptography`). |

The collector JSON is byte-identical to the block embedded in the report, so it is stored only once, inside the locked HTML.

## Provenance

The viewer banner was changed at the examiner's direction. The collector JSON and log are untouched and verify against `SHA256SUMS-original.txt`. The patched viewer's hash is in `SHA256SUMS-modified.txt`; its exact change is in `banner-change.diff`.

## Use

```bash
# check the patched viewer and original collector data hashes
python3 tools/dfx_pack.py verify .

# recover the patched viewer and original collector data byte-for-byte
python3 tools/dfx_pack.py unlock-html  DocForensics-Report_*.locked.html report.html
python3 tools/dfx_pack.py extract-json DocForensics-Report_*.locked.html collector.json
python3 tools/dfx_pack.py unseal collection-log.txt.dfx collection-log.txt

# pack a new collection folder into a separate output directory
python3 tools/dfx_pack.py build /path/to/DocForensics_<host>_<stamp> /path/to/output
```

Building into this directory overwrites `SHA256SUMS-original.txt`; preserve the true original hashes and update the modified manifest when rebuilding this viewer.

The password is read from a prompt, `DFX_PASSWORD`, or `--password-file`. It is never stored in the repo. Plaintext (`*.json`, `*.csv`, `collection-log.txt`) is git-ignored; never commit it.
