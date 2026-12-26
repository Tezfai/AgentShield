# Hardened minimal ephemeral Python tool runner image for AgentShield Phase 4.
# Executed with: --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true
# --pids-limit=32 --memory=128m --memory-swap=128m --cpus=0.5 --user=65532:65532
FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONNOUSERSITE=1 \
    HOME=/sandbox \
    TMPDIR=/sandbox

RUN addgroup -g 65532 -S sandbox \
    && adduser -u 65532 -S -G sandbox -h /sandbox -s /sbin/nologin sandbox \
    && mkdir -p /app /sandbox \
    && chown root:root /app \
    && chmod 0555 /app \
    && chown 65532:65532 /sandbox \
    && chmod 0700 /sandbox

COPY --chown=root:root --chmod=0444 runner.py /app/runner.py

USER 65532:65532
WORKDIR /sandbox

ENTRYPOINT ["python3", "-I", "/app/runner.py"]
