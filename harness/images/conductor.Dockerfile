# W3-10 conductor-arm image: the plain builder image plus the released Conductor
# plugins, installed from the BulletproofSoftwareAI marketplace at a pinned commit.
# The catalog at that commit pins each plugin to a release tag and its commit sha;
# build-images.sh checks the installed shas, and that this image is built on the
# recorded plain image, against arms/*.json.
ARG BASE=w310-builder:1
FROM ${BASE}

ARG MARKETPLACE_SHA=a25e2222045e06a7adb43a97a2f1edc1e32992ee

USER root
RUN git clone --quiet https://github.com/BulletproofSoftwareAI/bulletproof-marketplace /opt/w310-marketplace \
 && git -C /opt/w310-marketplace checkout --quiet "${MARKETPLACE_SHA}" \
 && chmod -R a+rX /opt/w310-marketplace

USER builder
RUN claude plugin marketplace add /opt/w310-marketplace \
 && claude plugin install conductor-kernel@bulletproof \
 && claude plugin install conductor-dev@bulletproof \
 && claude plugin list --json > /home/builder/.claude/w310-plugins.json

USER root
