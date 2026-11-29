# Fixture image for the cveradar detection lab.
#
# Not a target and not a service: it answers 200 on /public and 403 on /admin,
# and it is built from stdlib Python only. Non-root, read-only root filesystem
# (set in docker-compose.yml), no shell in the entrypoint.

FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN adduser -D -H -u 10001 lab

WORKDIR /app
COPY --chown=10001:10001 server.py /app/server.py

USER 10001

EXPOSE 9000

ENTRYPOINT ["python", "/app/server.py"]
CMD ["--host", "0.0.0.0", "--port", "9000"]
