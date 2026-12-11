FROM python:3.12-slim AS c-builder

RUN apt-get update && apt-get install -y --no-install-recommends gcc make libc6-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY c_lib /build/c_lib
COPY data/public /build/data/public
RUN make -C /build/c_lib clean all test

FROM python:3.12-slim

WORKDIR /app
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY --from=c-builder /build/c_lib/libcalllog.so /app/c_lib/libcalllog.so
COPY data/public /app/data/public
COPY backend /app/backend

RUN useradd -m -u 1000 appuser && mkdir -p /app/data/uploads && chown -R appuser:appuser /app
USER appuser

ENV PYTHONPATH=/app/backend
EXPOSE 8000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
