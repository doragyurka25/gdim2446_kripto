FROM python:3.11-slim

WORKDIR /app
ENV PYTHONPATH=/app
ENV PORT=8080

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY lab2/ ./lab2/
COPY lab3/ ./lab3/

CMD ["sh", "-c", "exec python -u ${APP_SCRIPT}"]