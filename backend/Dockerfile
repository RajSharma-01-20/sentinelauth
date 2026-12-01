FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home app
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY *.py ./
COPY alembic.ini ./
COPY alembic/ ./alembic/
USER 10001
EXPOSE 8000
# --proxy-headers: the nginx container (the only thing that can reach this port)
# sets X-Forwarded-For from the real socket address, so rate limiting and audit
# logs see client IPs. Never expose this port directly with `*` trusted.
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips '*' "]
