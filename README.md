# Digital Forensics Toolkit

A small offline Python toolkit for learning **file integrity verification**: make a
SHA-256 inventory of selected files, record basic metadata, and compare the files
against the inventory later.

Built as an AI-assisted computer science and cybersecurity portfolio learning
project for Mansa Mark. It is an educational demonstration, not professional or
certified digital forensics software.

## Features

- Chunked SHA-256 hashing of explicitly selected, regular files.
- JSON evidence inventory containing relative filenames, byte sizes, SHA-256
  digests, and last-modified UTC timestamps.
- Verification distinguishes unchanged content, modified content, metadata-only
  changes, and unreadable or missing files.
- Rejects path traversal, symbolic links, directories, oversized files and
  malformed reports.
- Entirely offline: no networking, external libraries, file recovery,
  content extraction, automatic directory search, or evidence writes.
- Synthetic sample evidence and automated tests.

## Quick start

Python 3.11 or later is required. There are no dependencies to install.

Clone the repository and open its directory in a terminal. On Kali Linux,
run the commands below from the repository root:

```bash
python3 forensic_toolkit.py --help
python3 forensic_toolkit.py collect --root examples/evidence note.txt events.csv
python3 forensic_toolkit.py collect --root examples/evidence note.txt events.csv > training.report.json
python3 forensic_toolkit.py verify --root examples/evidence --report training.report.json
```

On Windows, substitute `python` for `python3` in a modern terminal. If
your shell writes redirected output as UTF-16 (such as legacy Windows
PowerShell 5), run the example in Command Prompt or PowerShell 7 instead.

The last command should print:

```json
{
  "all_match": true,
  "files": [
    {"path": "events.csv", "status": "MATCH"},
    {"path": "note.txt", "status": "MATCH"}
  ]
}
```

Use the evidence directory only for files you are authorized to examine.
Specify every file explicitly, using relative paths and forward slashes
for nested files. **Always save the report outside the evidence directory.**
The toolkit prints to stdout; shell redirection is a separate write operation,
so double-check the destination before redirecting.

## Report fields

| Field | Meaning |
| --- | --- |
| `schema` | Versioned report format, currently `forensic-toolkit/v1` |
| `algorithm` | SHA-256 |
| `files[].path` | Relative filename; no absolute machine path in collection output |
| `files[].size_bytes` | Number of bytes read |
| `files[].sha256` | 64-character lowercase hexadecimal SHA-256 digest |
| `files[].modified_utc` | Filesystem's last-modified timestamp, formatted in UTC |

Reports are sorted by relative path and repeatable on the same stable
files. Metadata depends on the filesystem, so a fresh clone can have
different modification timestamps even when file hashes are unchanged.

Verification returns a JSON result with one status per file:

| Status | Meaning |
| --- | --- |
| `MATCH` | Hash, size and modification time match |
| `CONTENT_CHANGED` | Hash or size differs |
| `METADATA_CHANGED` | Hash and size match, but modification time differs |
| `UNREADABLE` | File is missing, unreadable, rejected or unstable |

Exit codes: **0** success (or all files match), **1** verification differences,
**2** invalid input, malformed report or collection failure.

## Test and learn

```bash
python3 -m unittest discover -s tests -v
```

The tests exercise the real CLI as well as helper functions. The GitHub
Actions workflow runs the tests on Linux and Windows using Python 3.11–3.13.

Suggested practice:

1. Copy the two sample files to a temporary training folder and collect an
   inventory. Verify it immediately.
2. Edit one **copied** file and verify again. What changes in the result?
3. Change only the copied file's modification timestamp and verify again.
   Why is that different from a changed hash?
4. Compare a copied file's digest with the trusted SHA-256 utility
   `sha256sum` on Kali Linux.
5. Explain why a SHA-256 digest helps detect changes but cannot prove who
   made them or when they happened.

See [architecture and limitations](docs/architecture.md) and the
[synthetic demonstration](docs/demo.md).

## Responsible use

Only use this demonstration with your own or explicitly authorized stable
training files. A digest is not encryption or proof of authorship.
A JSON report is not signed or tamper-proof; keep the original report in
a separately protected location. File names, hashes and timestamps can
be sensitive, so do not publish inventories of personal or real case data.

This toolkit is not an evidence acquisition system, does not maintain a
legal chain of custody and cannot guarantee that the operating system
will leave access timestamps untouched. Use properly acquired forensic
copies and qualified professional procedures in real investigations.
