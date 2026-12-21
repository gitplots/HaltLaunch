# HaltLaunch container image: the pinned official Node image plus the pinned Aikido Safe Chain.
# Built only by "run-isolated -BuildImage", which passes the three values below.
ARG NODE_IMAGE
ARG PYTHON_IMAGE
FROM ${NODE_IMAGE}
ARG SAFE_CHAIN_VERSION
RUN npm install -g --ignore-scripts @aikidosec/safe-chain@${SAFE_CHAIN_VERSION} \
    && npm cache clean --force
RUN node --version && safe-chain --version
LABEL haltlaunch=local-image
