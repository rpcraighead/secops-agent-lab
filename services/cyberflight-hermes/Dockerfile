FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HERMES_INSTALL_DIR=/opt/hermes/hermes-agent \
    HERMES_RUNTIME_DIR=/opt/hermes/tools \
    HERMES_HOME=/home/cyberflight/.hermes

# Lean headless runtime (no Xvnc / Chromium / noVNC)
RUN apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
      ca-certificates curl git procps jq iputils-ping \
      libatomic1 libffi-dev libssl-dev python3 python3-venv python-is-python3 xz-utils && \
    rm -rf /var/lib/apt/lists/*

RUN groupadd -g 1001 cyberflight && \
    useradd -m -u 1001 -g 1001 -s /bin/bash cyberflight && \
    mkdir -p /opt/hermes/seed-skills/cyberflight-agent /home/cyberflight/.hermes && \
    chown -R cyberflight:cyberflight /opt/hermes /home/cyberflight

USER cyberflight
WORKDIR /home/cyberflight
RUN curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh -o /tmp/install.sh && \
    bash /tmp/install.sh --non-interactive --skip-setup --dir /opt/hermes/hermes-agent --hermes-home /home/cyberflight/.hermes && \
    rm -f /tmp/install.sh && \
    if [ -d /home/cyberflight/.hermes/skills ]; then cp -a /home/cyberflight/.hermes/skills/. /opt/hermes/seed-skills/; fi && \
    rm -rf /home/cyberflight/.hermes/cache /home/cyberflight/.cache /opt/hermes/hermes-agent/.git

USER root
RUN ln -sf /opt/hermes/hermes-agent/.hermes/bin/hermes /usr/local/bin/hermes

COPY --chown=cyberflight:cyberflight config.yaml.tmpl /opt/hermes/config.yaml.tmpl
COPY --chown=cyberflight:cyberflight entrypoint.sh /opt/hermes/entrypoint.sh
COPY --chown=cyberflight:cyberflight skill/SKILL.md /opt/hermes/seed-skills/cyberflight-agent/SKILL.md
RUN chmod 0755 /opt/hermes/entrypoint.sh

USER cyberflight
WORKDIR /home/cyberflight

EXPOSE 8642 9119

ENTRYPOINT ["/opt/hermes/entrypoint.sh"]
