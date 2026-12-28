# Vocabulary stage: canonical scope vocabulary from lucos_auth_scopes.
# Named stage so Dependabot can track the tag + digest. Pinned to the same
# version as server/Dockerfile's "scopes" stage — keep both pins in sync.
FROM lucas42/lucos_auth_scopes:1.4.0@sha256:8cefc9ab6ea7b943652a3bb54bf25dee0be6e720b0b3442f3dfb86c32ee54ef0 AS scopes

FROM node:26.15.1-alpine
ARG VERSION
ENV VERSION=$VERSION

WORKDIR /usr/src/app
RUN apk add openssh
RUN mkdir ~/.ssh
COPY ssh-config /root/.ssh/config

COPY package* ./

RUN npm ci

COPY src .
COPY webpack.config.js .
# Inject canonical scopes.yaml from the vocabulary stage (above).
# The committed src/scopes.yaml is overwritten here so Docker builds always
# use the pinned-version vocabulary, not the committed test stub.
COPY --from=scopes /scopes.yaml ./scopes.yaml

## Run the build step and then delete everything which only gets used for the build
RUN npm run build

RUN rm -rf node_modules client service-worker webpack*
RUN npm ci --omit=dev

ENV NODE_ENV production

CMD [ "npm", "start" ]