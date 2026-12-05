# naabu JSON lines (read raw: jq -R) to address and port, tab-separated. A malformed line is
# skipped.
fromjson? | select(type == "object")
| [ ((.ip // .host // "") | tostring | gsub("[^0-9.]"; "")),
    (((.port | if type == "object" then (.Port // .port) else . end) // "") | tostring | gsub("[^0-9]"; "")) ]
| select(.[0] != "" and .[1] != "")
| @tsv
