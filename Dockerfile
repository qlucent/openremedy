# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --upgrade pip \
    && pip wheel --no-cache-dir --wheel-dir /wheels ".[server,postgres]"

FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && addgroup --system openremedy \
    && adduser --system --ingroup openremedy openremedy

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

WORKDIR /workspace
RUN mkdir -p /workspace /data && chown -R openremedy:openremedy /workspace /data
USER openremedy

EXPOSE 8080

ENTRYPOINT ["openremedy"]
CMD ["--help"]
