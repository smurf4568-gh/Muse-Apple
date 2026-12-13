FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
WORKDIR /app
COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir -r requirements.txt -c requirements.lock
COPY muse_icloud ./muse_icloud
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "muse_icloud.server:create_server", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
