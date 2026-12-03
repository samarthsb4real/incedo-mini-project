FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends gcc make libc6-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY c_lib /app/c_lib
RUN make -C /app/c_lib all

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY data /app/data
COPY backend /app/backend

ENV PYTHONPATH=/app/backend
ENV C_LIB_PATH=/app/c_lib/libcalllog.so

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
