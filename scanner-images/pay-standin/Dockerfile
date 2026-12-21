# The Qaphela stand-in payment provider. Base: node:24-alpine, pinned by digest.
FROM node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
WORKDIR /standin
COPY standin.ts ./standin.ts
USER node
EXPOSE 8080
# Node runs the TypeScript file directly (type stripping); there is no build step and no dependency.
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "/standin/standin.ts"]
