# Safe classroom demonstration (Kali Linux)

This exercise operates on a temporary copy of the fictional fixtures.
Run from the repository root:

```bash
demo_dir="$(mktemp -d)"
mkdir "$demo_dir/evidence"
cp examples/evidence/* "$demo_dir/evidence/"
python3 forensic_toolkit.py collect --root "$demo_dir/evidence" note.txt events.csv > "$demo_dir/inventory.report.json"
python3 forensic_toolkit.py verify --root "$demo_dir/evidence" --report "$demo_dir/inventory.report.json"
echo "Extra fictional note" >> "$demo_dir/evidence/note.txt"
python3 forensic_toolkit.py verify --root "$demo_dir/evidence" --report "$demo_dir/inventory.report.json"
echo "Verification exit code: $?"
```

Expected initial verification: two `MATCH` records and exit code 0.

After the change: `events.csv` stays `MATCH`; `note.txt` becomes
`CONTENT_CHANGED`, `all_match` is false, and exit code is 1.
The original fixture directory remains unchanged.

Try deleting the *temporary copied note* to observe the `UNREADABLE`
status. Deleting files is not a function of the toolkit.

For interviews, explain why collecting a digest before editing the file
is necessary, and why a separate protected copy of the original report
is needed to make the comparison meaningful.
