# HaltLaunch container image: the pinned official Python image plus Node (copied from the
# pinned official Node image) and the pinned Aikido Safe Chain, which needs Node to run.
# Built only by "run-isolated -BuildImage", which passes the three values below.
ARG NODE_IMAGE
ARG PYTHON_IMAGE
FROM ${NODE_IMAGE} AS node
ARG SAFE_CHAIN_VERSION
RUN npm install -g --ignore-scripts @aikidosec/safe-chain@${SAFE_CHAIN_VERSION}

FROM ${PYTHON_IMAGE}
COPY --from=node /usr/local/bin/node /usr/local/bin/node
# Node needs this one library, which the slim Python image does not have. Same Debian release.
COPY --from=node /usr/lib/x86_64-linux-gnu/libatomic.so.1 /usr/lib/x86_64-linux-gnu/libatomic.so.1
COPY --from=node /usr/local/lib/node_modules/@aikidosec /usr/local/lib/node_modules/@aikidosec
RUN ln -s ../lib/node_modules/@aikidosec/safe-chain/bin/safe-chain.js /usr/local/bin/safe-chain
RUN node --version && safe-chain --version && python --version
LABEL haltlaunch=local-image
