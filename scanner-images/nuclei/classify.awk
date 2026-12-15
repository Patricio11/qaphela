# Sorts nuclei HTTP templates by the request methods they send, so a profile can be held to its
# promise by what is selected, not by hope:
#
#   read-only.txt   every request is GET, HEAD or OPTIONS
#   no-write.txt    as above, and POST is allowed too; never PUT, DELETE, PATCH or anything else
#
# A template that asks for a method in a second place, such as `X-HTTP-Method-Override: PUT` or
# `_method=PUT`, is sorted by that method too. The egress proxy would refuse it in any case.
#
# A template whose method cannot be read (none found, or one filled in from a variable) goes in
# neither list. The lists are appended to, because xargs may run this more than once.
function note(method) {
  method = toupper(method)
  known[FILENAME] = 1
  if (method == "GET" || method == "HEAD" || method == "OPTIONS") return
  if (method == "POST") posts[FILENAME] = 1
  else writes[FILENAME] = 1
}
FNR == 1 { files[FILENAME] = 1 }
/^[ \t]*(- )?method:[ \t]*/ {
  value = $0
  sub(/^[ \t]*(- )?method:[ \t]*/, "", value)
  gsub(/["' \t\r]/, "", value)
  if (value ~ /^[A-Za-z]+$/) note(value)
  else writes[FILENAME] = 1
}
/^[ \t]*["']?[Xx]-([Hh][Tt][Tt][Pp]-)?[Mm][Ee][Tt][Hh][Oo][Dd](-[Oo][Vv][Ee][Rr][Rr][Ii][Dd][Ee])?["']?:[ \t]*/ {
  value = $0
  sub(/^[^:]*:[ \t]*/, "", value)
  gsub(/["' \t\r]/, "", value)
  if (value ~ /^[A-Za-z]+$/) note(value)
}
/_method=(PUT|DELETE|PATCH|put|delete|patch)/ { writes[FILENAME] = 1 }
# A raw request line: METHOD target HTTP/1.1
/^[ \t]+[A-Z]+ [^ \t]+.* HTTP\/[0-9.]+[ \t\r]*$/ { note($1) }
END {
  for (file in files) {
    if (!(file in known) || (file in writes)) continue
    print file >> "no-write.txt"
    if (!(file in posts)) print file >> "read-only.txt"
  }
}
