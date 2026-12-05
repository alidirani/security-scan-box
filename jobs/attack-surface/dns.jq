# dnsx JSON lines (read raw: jq -R) to name, status, A, AAAA, CNAME, tab-separated. A malformed
# line is skipped. Only name, address and status characters survive.
def name: tostring | ascii_downcase | sub("\\.$"; "") | gsub("[^a-z0-9.-]"; "");
def addr: tostring | ascii_downcase | gsub("[^0-9a-f.:]"; "");
fromjson? | select(type == "object" and has("host"))
| [ (.host | name),
    ((.status_code // (if ((.a // []) | length) > 0 then "NOERROR" else "" end)) | tostring | ascii_upcase | gsub("[^A-Z]"; "")),
    ((.a // []) | map(addr) | join(",")),
    ((.aaaa // []) | map(addr) | join(",")),
    ((.cname // []) | map(name) | join(",")) ]
| @tsv
