FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -g 10001 appuser && useradd -r -u 10001 -g appuser -s /sbin/nologin appuser

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py make_samples.py ./
RUN mkdir -p /signing /verify && chown appuser:appuser /signing /verify

USER appuser
EXPOSE 8000
CMD ["python3", "main.py"]
