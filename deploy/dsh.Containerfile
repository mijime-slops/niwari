FROM archlinux:latest

ARG DSH_VERSION=0.2.1-rc.5

ENV DSH_HOME=/data \
    HOME=/data \
    TMPDIR=/data/tmp \
    NPM_CONFIG_UPDATE_NOTIFIER=false

RUN pacman -Syu --noconfirm --needed \
      ca-certificates \
      catatonit \
      curl \
      git \
      iproute2 \
      nodejs \
      npm \
      procps-ng \
      ripgrep \
    && pacman -Scc --noconfirm

RUN npm install -g \
      --allow-scripts=@deepseek-ai/dsh-subprocess-local,koffi,node-pty,protobufjs \
      pnpm@11 "@deepseek-ai/dsh@${DSH_VERSION}" \
    && npm cache clean --force

RUN mkdir -p /data /data/tmp /workspace

WORKDIR /data

EXPOSE 3080

ENTRYPOINT ["/usr/bin/catatonit", "--"]
CMD ["dsh", "--profile", "web", "--patch", "/config/dsh-provider.patch.yml", "--no-open", "--host", "127.0.0.1", "--port", "3080"]
