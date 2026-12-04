# go.mod survey

How many popular Go modules declare a go line below 1.24, which leaves
GODEBUG tlsmlkem at 0 and post-quantum TLS off.

Run 2026-12-04 with `python3 survey.py 300 rows.json` (needs an authenticated `gh`).

- Population: the 300 most-starred repositories with `language:Go`, from the
  GitHub search API on that date. Root `go.mod` on the default branch only.
- 261 had a root go.mod with a go line. 51 (19.5%) were below 1.24; none of
  those set `godebug tlsmlkem=1`. One repo in the whole set (OpenTofu, go 1.27.4)
  sets `tlsmlkem=0` explicitly.
- 197 look like programs (root `main.go` or a `cmd/` directory), the case where
  the go line matters; 29 of those (14.7%) were below 1.24.

What this does not show: the most-starred repos are not a random sample of Go
code; nested modules and non-root go.mod files are not counted; whether each
program actually makes or serves TLS connections was not checked.
