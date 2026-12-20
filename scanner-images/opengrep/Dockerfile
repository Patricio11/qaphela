# Opengrep with Qaphela's own rules baked in. Opengrep publishes no image, so the engine is its release
# binary, pinned by release tag and checksum. It is one static file. The base (node:24-alpine, by digest,
# the same as the out-of-band listener) only gives it a shell, a user and a place for temporary files.
#
# The rules are ours, written for this project (scanner-images/opengrep/rules). No rulepack of Semgrep
# or of anybody else is shipped: their licence allows internal use only. A rule from a third party needs
# its licence checked and recorded here before it is added.
#
# It runs without a network, on a source folder that is mounted read-only. It never runs anything of
# the source: it reads the files as text.
FROM node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
# v2.1.0 of 2026-11-25. Not the newest: v2.2.0 was four days old when this was pinned (2026-12-20).
ADD --checksum=sha256:d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 --chmod=0755 \
    https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86 /usr/local/bin/opengrep
COPY rules /opt/qaphela-rules
# The rules for one framework each. A scan names the files of the packs that it picked (lib/engine/stack.ts).
COPY packs /opt/qaphela-packs
USER node
ENTRYPOINT ["opengrep"]
