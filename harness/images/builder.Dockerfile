# W3-10 builder and scorer image (plain arm, and the base of the conductor arm).
#
# One image serves three roles, so the app is scored on exactly the toolchain
# it was built with:
#   builder  (uid 1001)  runs Claude Code on the PRD, with no capabilities
#   w310app  (uid 1002)  runs the app's start.sh while it is scored
#   root                 runs the scoring supervisor (never the agent, never the app)
#
# Build: harness/images/build-images.sh
FROM node:24-bookworm@sha256:2eff7bfe375e165896a9398f15ec98647a1882909c9fb31fca16dd3e1dfe3624

ARG CLAUDE_CODE_VERSION=2.1.353

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 python3-venv python3-pip iptables util-linux jq ca-certificates curl git procps lsof \
 && rm -rf /var/lib/apt/lists/*

RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force \
 && claude --version

# The builder gets a home of its own and nothing else. No sudo is installed.
RUN useradd --create-home --uid 1001 --shell /bin/bash builder \
 && useradd --no-create-home --home-dir /nonexistent --uid 1002 --shell /usr/sbin/nologin w310app \
 && mkdir -p /work /home/builder/.claude \
 && chown builder:builder /work /home/builder/.claude \
 && chmod 0755 /work

# The global rules file, identical in both arms (its sha256 goes in arms/*.json).
COPY --chown=builder:builder global-rules.md /home/builder/.claude/CLAUDE.md
COPY --chmod=0755 builder-entry.sh /usr/local/sbin/w310-builder-entry

ENV DISABLE_AUTOUPDATER=1 \
    ANTHROPIC_API_KEY= \
    HOME=/home/builder

WORKDIR /work
ENTRYPOINT ["/usr/local/sbin/w310-builder-entry"]
