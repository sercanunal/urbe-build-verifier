FROM node:24-bookworm-slim

WORKDIR /app

ARG GITLEAKS_VERSION=8.24.2
ARG TRUFFLEHOG_VERSION=3.90.6

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl tar gzip \
  && arch="$(dpkg --print-architecture)" \
  && case "$arch" in \
      amd64) gitleaks_arch="x64"; trufflehog_arch="amd64" ;; \
      arm64) gitleaks_arch="arm64"; trufflehog_arch="arm64" ;; \
      *) echo "unsupported architecture: $arch" && exit 1 ;; \
    esac \
  && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
  && curl -fsSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${trufflehog_arch}.tar.gz" \
    | tar -xz -C /usr/local/bin trufflehog \
  && chmod +x /usr/local/bin/gitleaks /usr/local/bin/trufflehog \
  && apt-get purge -y --auto-remove curl tar gzip \
  && rm -rf /var/lib/apt/lists/*

COPY package.json ./
COPY server.js ./
COPY verifier.js ./

ENV NODE_ENV=production
ENV PORT=8080

EXPOSE 8080

CMD ["node", "server.js"]
