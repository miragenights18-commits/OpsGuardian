FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/opsguardian

RUN groupadd --gid 65532 opsguardian \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin opsguardian

WORKDIR /opt/opsguardian
COPY --chown=65532:65532 lab/__init__.py /opt/opsguardian/lab/__init__.py
COPY --chown=65532:65532 lab/application/ /opt/opsguardian/lab/application/
COPY --chown=65532:65532 lab/fixtures/config.json /opt/opsguardian/lab/fixtures/config.json

USER 65532:65532
ENTRYPOINT ["python", "-m", "lab.application.server"]
