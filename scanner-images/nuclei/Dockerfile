# nuclei with its templates baked in. A scan network has no route out, so nuclei cannot download
# templates when it runs; and a scan must be reproducible, so the template set is pinned here:
# the engine by image digest, the templates by release tag and archive checksum.
#
# Only the HTTP templates are kept. DNS, network and TLS templates would bypass the egress proxy
# (they do not speak HTTP), so they are not shipped at all. Neither are the template families that
# no profile may run (Rule 7 and "no target data to a third party"): password guessing
# (default-logins, credential-stuffing), token checks against third-party services (token-spray),
# lookups on third-party sites (osint) and wordlist fuzzing.
#
# kev.txt lists the CVE templates tagged as known to be exploited (CISA KEV). The Standard profile
# runs those and leaves the rest of the CVE set to Deep, to keep the default scan to minutes.
#
# The templates are then sorted by the HTTP methods they send (classify.awk), and each profile is
# given a list file, so what a profile may send is decided here and not at run time:
#   standard.txt  exposures, misconfiguration, takeovers and the KEV CVEs, and only those whose
#                 every request is GET, HEAD or OPTIONS (Rule 2: only reads). The 2,740 templates
#                 that only ask "is this some other product's login panel or technology" are
#                 left to Deep: they were more than half of what Standard sent, almost all of it
#                 to paths that do not exist, and that volume alone took a fragile target down.
#   deep.txt      the whole HTTP set, less every template that sends PUT, DELETE, PATCH or any
#                 method other than GET, HEAD, OPTIONS and POST (Rule 7: nothing that overwrites
#                 or deletes)
FROM projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
COPY classify.awk /tmp/classify.awk
ADD --checksum=sha256:403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2 \
    https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.4.tar.gz /tmp/templates.tar.gz
RUN mkdir -p /opt/nuclei-templates \
 && tar -xzf /tmp/templates.tar.gz -C /opt/nuclei-templates --strip-components=1 \
 && rm /tmp/templates.tar.gz \
 && cd /opt/nuclei-templates \
 && find . -mindepth 1 -maxdepth 1 ! -name http ! -name helpers ! -name .nuclei-ignore ! -name LICENSE.md -exec rm -rf {} + \
 && rm -rf http/default-logins http/credential-stuffing http/token-spray http/osint http/fuzzing \
 && grep -rlE '^\s*tags:.*\bkev\b' http/cves | sort | sed 's#^#/opt/nuclei-templates/#' > kev.txt \
 && find /opt/nuclei-templates/http -name '*.yaml' | sort | xargs awk -f /tmp/classify.awk \
 && sort -o read-only.txt read-only.txt && sort -o no-write.txt no-write.txt \
 && { grep -E '^/opt/nuclei-templates/http/(exposures|misconfiguration|miscellaneous|takeovers|vulnerabilities/generic)/' read-only.txt; grep -Fxf kev.txt read-only.txt; } | sort -u > standard.txt \
 && cp no-write.txt deep.txt \
 && echo "templates: $(find http -name '*.yaml' | wc -l) http, $(wc -l < read-only.txt) read-only, $(wc -l < no-write.txt) no-write, $(wc -l < standard.txt) standard, $(wc -l < deep.txt) deep, $(wc -l < kev.txt) kev" | tee counts.txt \
 && test -s standard.txt && test -s deep.txt \
 && chmod -R a+rX /opt/nuclei-templates
