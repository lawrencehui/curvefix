# Adding a rule

Each `*.py` file here exports `RULES`, a list of `curvefix_core.Rule`:

```python
Rule(id, stack, description, applies_to(path) -> bool, scan(path, text) -> Iterable[Finding])
```

A `Finding` is auto-fixable when it sets `fixable=True`, `span=(start, end)`
(character offsets of the text to replace) and `replacement`. Only P0
key-exchange findings should be fixable. If your fix rewrites an OpenSSL group
list, use `curvefix_core.fix_group_list`, which refuses to drop a group.

Every rule needs:

1. A fixture: `tests/fixtures/<case>/before/`, `after/` and `expected.txt`
   (one `rule_id path:line` per finding). Include a case that must not change.
2. A primary source for the fix and its version gate in `references/<stack>.md`.
3. For a key-exchange fix, a handshake test in `tests/handshake/` that shows a
   hybrid-capable client gets the hybrid after the fix and old clients still
   connect. `tests/handshake/check.py` enforces this.

Run `python3 -m unittest discover tests` before opening a pull request.
