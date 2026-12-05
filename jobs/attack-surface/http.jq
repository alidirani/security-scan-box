# httpx JSON lines (read raw: jq -R) to host, port, scheme, status, certificate issuer, server and
# title, tab-separated, for each probe that got a response. Headers and bodies aren't kept; text
# from the server is cut short and anything unusual becomes _.
def clean: tostring | gsub("[^A-Za-z0-9._:/@+()=, -]"; "_");
fromjson? | select(type == "object" and (.failed // false) == false and ((.status_code // 0) | tonumber? // 0) > 0)
| [ ((.input // .host // "") | tostring | ascii_downcase | sub(":[0-9]+$"; "") | gsub("[^a-z0-9.-]"; "")),
    ((.port // "") | tostring | gsub("[^0-9]"; "")),
    ((.scheme // "") | tostring | gsub("[^a-z]"; "")),
    (.status_code | tostring | gsub("[^0-9]"; "")),
    ((.tls.issuer_org // .tls.issuer_cn // "-") | (if type == "array" then (.[0] // "-") else . end) | clean | .[0:60]),
    ((.webserver // "") | clean | .[0:40]),
    ((.title // "") | clean | .[0:80]) ]
| @tsv
