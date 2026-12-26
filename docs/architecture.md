# Architecture and limitations

## Data flow

```text
Explicit evidence root and relative filenames
    -> validate path components and reject links
    -> check regular file and size
    -> open read-only and compare file identity
    -> read in 64 KiB chunks and compute SHA-256
    -> confirm size and metadata were stable during reading
    -> emit JSON inventory to stdout

Saved JSON inventory + explicitly selected evidence root
    -> parse and validate report schema, record values and paths
    -> re-read each file and compare size, SHA-256 and modified time
    -> emit JSON comparison results and exit status
```

## Source layout

- `forensic_toolkit.py`: entry point, validation, inventory and verification.
- `examples/evidence/`: fictional training documents.
- `tests/test_toolkit.py`: unit and subprocess CLI tests.
- `.github/workflows/ci.yml`: test matrix.
- `docs/demo.md`: a repeatable exercise.

## Design decisions

The program never recursively enumerates files. The root is explicitly
chosen by the operator and resolved to an absolute directory. Each file
must be specified by a relative path without parent traversal. Links and,
where supported, junctions under that root are rejected. No file content
appears in the inventory.

For manageable classroom runs, collection accepts at most 100 files,
each at most 100 MiB, and verification accepts report JSON at most 1 MiB.
Streaming uses bounded 64 KiB memory for file content. Missing or unstable
files fail collection rather than creating an incomplete baseline.
Verification instead marks each affected file as unreadable and continues.

Timestamps record the filesystem modification time in UTC; the
nanosecond formatting does not imply the underlying filesystem has
nanosecond accuracy. Creation time, owner, access time, permissions,
hidden data, and device identifiers are deliberately not exported.

## Threat model and limitations

The expected input is a trusted local directory holding stable training
copies. The tool makes a best-effort check for concurrent changes using
file identity, size, modification time, and inode change time while
reading, where available. On POSIX, pathname and descriptor snapshots
are compared directly as well as independently. On Windows, pathname
stat and descriptor fstat may expose different file IDs and timestamp
precision; the toolkit compares each source against itself before and
after reading, and checks regular-file type and size across sources.
It therefore cannot establish that the pathname and descriptor refer to
the same file as strongly on Windows. The reported modification time
comes from the stable pathname snapshot on both platforms.
This is not a secure sandbox against another process actively
replacing ancestor directories or changing files during the operation.
Platform differences, hardlinks, mounted filesystems and filesystem
metadata limitations can weaken assumptions about file identity. Run
only on a stable, authorized copy, not a hostile or shared live tree.

SHA-256 comparison demonstrates integrity relative to an existing trusted
baseline. It cannot diagnose malicious activity, recover overwritten data,
identify a person, establish chronology, or guarantee evidence authenticity.
Someone who can change both the file and its report can create a false
match. Report signatures, trusted acquisition, protected storage,
access controls and documented chain of custody are outside this
project's scope.

Reading may update operating-system access times. The program does not
write evidence, but a shell command redirecting stdout can overwrite a
file; write results only outside the evidence directory. Do not use this
tool on original evidence where preserving metadata is critical.
