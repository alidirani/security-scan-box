# subfinder JSON lines (read raw: jq -R) to one lowercase name per line. A malformed line or name
# is skipped.
fromjson? | select(type == "object" and has("host")) | .host | tostring | ascii_downcase | sub("\\.$"; "")
| select(test("^[a-z0-9.-]+$"))
