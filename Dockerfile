# tlscliff — single CLI container. No venv on the host.
#
#   docker build -t tlscliff .
#   docker run --rm tlscliff --help
#   docker run --rm -v "$HOME/.aws:/root/.aws:ro" -v "$PWD:/work" -w /work \
#     -e AWS_PROFILE=your-profile \
#     tlscliff aws scan --regions eu-central-1 --execute -o inventory.json
#
FROM python:3.12-slim-bookworm

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY src ./src
COPY rules ./rules
COPY data ./data
COPY iam ./iam
COPY docs ./docs
COPY scripts ./scripts

RUN python scripts/sync_share.py \
    && pip install --no-cache-dir . \
    && rm -rf /root/.cache/pip /app/scripts

WORKDIR /work
ENTRYPOINT ["tlscliff"]
CMD ["--help"]
