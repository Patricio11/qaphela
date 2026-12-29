# What a disposable target itself sends (ROADMAP.md, Phase 8). Base: node:24-alpine, pinned by digest, the
# same as the out-of-band listener. TShark is the package of that Alpine release, pinned by version.
#
# This is the one image that is started with a capability (NET_RAW, to read packets), and only by
# `startCapture` in lib/docker/run.ts. The package gives dumpcap more than that by file capabilities, which
# the sandbox does not allow and the kernel then refuses to start. A plain copy of the file has none.
FROM node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
RUN apk add --no-cache tshark=4.6.11-r0 \
    && cp /usr/bin/dumpcap /usr/bin/dumpcap.plain \
    && mv /usr/bin/dumpcap.plain /usr/bin/dumpcap \
    && chmod 0755 /usr/bin/dumpcap
WORKDIR /capture
COPY facts.ts capture.ts ./
# Root inside, because a capability does not reach another user without a file capability. It has no other.
USER 0:0
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "/capture/capture.ts"]
