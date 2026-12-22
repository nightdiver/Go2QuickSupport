FROM python:3.12-slim

RUN useradd --system --uid 10001 --create-home audit \
    && mkdir -p /data \
    && chown audit:audit /data
WORKDIR /app
COPY audit_server.py /app/audit_server.py
USER audit
EXPOSE 8080
VOLUME ["/data"]
CMD ["python", "/app/audit_server.py"]
