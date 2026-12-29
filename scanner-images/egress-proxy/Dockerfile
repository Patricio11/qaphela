# The Qaphela egress proxy. Base: node:24-alpine, pinned by digest.
FROM node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
WORKDIR /proxy
COPY proxy.ts certs.ts identity.ts guard.ts hold.ts roles.ts otp.ts routing.ts routing-names.ts session-check.ts second-step.ts recipes.ts graphql.ts ledger.ts recovery-rules.ts recovery-check.ts payment-rules.ts payment-check.ts reach.ts ports.ts hellos.ts ./
USER node
EXPOSE 8080
# Node runs the TypeScript file directly (type stripping); there is no build step and no dependency.
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "/proxy/proxy.ts"]
