FROM python:3.12-alpine
RUN adduser -D -u 10001 appuser && mkdir -p /var/log/app && chown 10001:10001 /var/log/app
WORKDIR /app
COPY server.py /app/server.py
USER 10001
EXPOSE 5000
CMD ["python3", "-u", "/app/server.py"]
