FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/opsguardian:/opt/opsguardian/src

RUN groupadd --gid 65532 opsguardian \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin opsguardian \
    && python -m pip install --no-cache-dir --no-deps \
        pydantic==2.14.4 \
        pydantic-core==2.50.5 \
        annotated-types==0.8.0 \
        typing-extensions==4.16.0 \
        typing-inspection==0.4.5

WORKDIR /opt/opsguardian
COPY --chown=65532:65532 lab/__init__.py /opt/opsguardian/lab/__init__.py
COPY --chown=65532:65532 lab/application/__init__.py /opt/opsguardian/lab/application/__init__.py
COPY --chown=65532:65532 lab/application/config.py /opt/opsguardian/lab/application/config.py
COPY --chown=65532:65532 lab/gateway/ /opt/opsguardian/lab/gateway/
COPY --chown=65532:65532 src/opsguardian/__init__.py /opt/opsguardian/src/opsguardian/__init__.py
COPY --chown=65532:65532 src/opsguardian/domain/ /opt/opsguardian/src/opsguardian/domain/

USER 65532:65532
ENTRYPOINT ["python", "-m", "lab.gateway.server"]
