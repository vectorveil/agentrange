FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./backend/
COPY frontend/ ./frontend/

EXPOSE 8600
ENV LLM_URL=http://host.docker.internal:11434 \
    LLM_MODEL=qwen3.5:4b
CMD ["sh", "-c", "exec uvicorn backend.main:app --host ${LAB_HOST:-0.0.0.0} --port ${LAB_PORT:-8600}"]
