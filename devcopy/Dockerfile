# The container that ./dev runs shelloe and its checks in.

FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS npm
WORKDIR /opt/npm
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

FROM golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93 AS golangci-lint

FROM golang:1.26-trixie@sha256:b2c8c53becd3d01a624909c470eb30447fd04bbdd6785b24dfc6ec9842f73045 AS base
LABEL shelloe.image=
RUN apt-get update \
  && apt-get install -y --no-install-recommends chromium fonts-noto-cjk fonts-noto-color-emoji less openssh-client openssh-server python3 tmux \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /run/sshd \
  && useradd --create-home --shell /bin/bash dev \
  && install -d -o dev -g dev /cache /results /src \
  && echo 'export LANG=C.UTF-8' >/etc/profile.d/locale.sh
ENV LANG=C.UTF-8 GOCACHE=/cache/go-build GOMODCACHE=/cache/go-mod SHELLOE_SSHD=/usr/sbin/sshd SHELLOE_CHROME=/usr/bin/chromium

FROM base AS xterm
COPY scripts/vendor-xterm.json scripts/vendor-xterm.py /opt/xterm/scripts/
RUN /opt/xterm/scripts/vendor-xterm.py --types

# The programs, and the page as it ships.
FROM base AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd cmd
COPY devcopy devcopy
COPY internal internal
COPY web web
COPY --from=xterm /opt/xterm/web/vendor web/vendor
RUN --mount=type=cache,id=shelloe-cache,target=/cache \
  export CGO_ENABLED=0 \
  && mkdir -p /opt/shelloe/bin \
  && go build -o /opt/shelloe/bin/ ./cmd/shelloe ./devcopy \
  && GOOS=js GOARCH=wasm go build -o web/shelloe.wasm ./cmd/shelloe-wasm \
  && cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/ \
  && rm web/vendor/*.d.ts web/vendor/*.d.mts \
  && mv web /opt/shelloe/web

# What ./dev up runs.
FROM base AS copy
COPY devcopy/home.sh /opt/shelloe/home.sh
USER dev
WORKDIR /home/dev
RUN sh /opt/shelloe/home.sh
COPY --from=build /opt/shelloe /opt/shelloe
ENV SHELLOE_BIN=/opt/shelloe/bin/shelloe SHELLOE_WEB=/opt/shelloe/web
CMD ["/opt/shelloe/bin/devcopy", "serve"]

# The source, and the tools that check it.
FROM base AS source
COPY --from=npm /usr/local/bin/node /usr/local/bin/
COPY --from=npm /opt/npm/node_modules /opt/npm/node_modules
COPY --from=golangci-lint /usr/bin/golangci-lint /usr/local/bin/
ENV PATH=/opt/npm/node_modules/.bin:$PATH GOLANGCI_LINT_CACHE=/cache/golangci-lint
USER dev
WORKDIR /src
COPY --chown=dev:dev . .
COPY --chown=dev:dev --from=xterm /opt/xterm/web/vendor web/vendor

# The source, with the built program and page that the browser tests use, and
# the development copy's home for its pictures.
FROM source AS tests
COPY --from=copy /home/dev /home/dev
COPY --from=build /opt/shelloe /opt/shelloe
ENV SHELLOE_BIN=/opt/shelloe/bin/shelloe SHELLOE_WEB=/opt/shelloe/web SHELLOE_PICTURES=/results
