FROM python:3.11-slim

WORKDIR /app

# iputils-ping so the admin "test the server" tool can actually ping a host.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

RUN groupadd --system notesapp \
    && useradd --system --gid notesapp --home-dir /app --no-create-home \
        --shell /usr/sbin/nologin notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp \
    && chmod 0640 /var/log/notesapp/app.log \
    && chmod -R go-w /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER notesapp

EXPOSE 5000

CMD ["python", "app.py"]
