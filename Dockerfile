FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /app
COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir -r requirements.txt -c requirements.lock
COPY muse_icloud ./muse_icloud
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "muse_icloud.server:create_server", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
