FROM python:3.13-slim-bookworm AS pqc-runtime

RUN apt-get update \
    && apt-get install --no-install-recommends -y git cmake ninja-build build-essential libffi-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

ENV OQS_INSTALL_PATH=/opt/oqs
ENV LD_LIBRARY_PATH=/opt/oqs/lib
COPY backend/python/requirements.txt /tmp/pqc-requirements.txt
COPY backend/python/build_liboqs.sh /tmp/build_liboqs.sh
COPY backend/python/pqc_conformance.py /tmp/pqc_conformance.py
RUN OQS_INSTALL_PATH=/opt/oqs bash /tmp/build_liboqs.sh \
    && python -m venv /opt/devassist-venv \
    && /opt/devassist-venv/bin/pip install --no-cache-dir -r /tmp/pqc-requirements.txt \
    && OQS_INSTALL_PATH=/opt/oqs LD_LIBRARY_PATH=/opt/oqs/lib /opt/devassist-venv/bin/python /tmp/pqc_conformance.py

FROM node:24-bookworm-slim

RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates libssl3 libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=pqc-runtime /usr/local /usr/local
COPY --from=pqc-runtime /opt/devassist-venv /opt/devassist-venv
COPY --from=pqc-runtime /opt/oqs /opt/oqs

WORKDIR /app
COPY backend/package*.json ./backend/
RUN cd backend && npm ci --omit=dev
COPY backend/ ./backend/
COPY schemas/ ./schemas/
COPY tests/ ./tests/

RUN mkdir -p /var/lib/devassist420 \
    && chown -R node:node /var/lib/devassist420

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV ALLOW_CONTAINER_BIND=true
ENV PORT=9897
ENV DEVASSIST_PYTHON=/opt/devassist-venv/bin/python
ENV OQS_INSTALL_PATH=/opt/oqs
ENV LD_LIBRARY_PATH=/opt/oqs/lib
ENV DEVASSIST_PQC_KEY_DIR=/var/lib/devassist420/keys
ENV DEVASSIST_STATE_PATH=/var/lib/devassist420/state.json
ENV DEVASSIST_EVIDENCE_PATH=/var/lib/devassist420/evidence.jsonl

WORKDIR /app/backend
USER node
EXPOSE 9897
CMD ["npm", "start"]
