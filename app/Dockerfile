FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common/ common/
COPY banking_api/ banking_api/
COPY citizen_api/ citizen_api/
COPY portal/ portal/
COPY certs/t1_ca_cert.pem certs/t1_ca_cert.pem
RUN useradd --system --create-home app && mkdir -p data logs && chown -R app /app
USER app
ARG APP="banking_api.app:create_app()"
ARG PORT=5001
ENV APP=${APP} PORT=${PORT}
CMD ["sh", "-c", "gunicorn -b 0.0.0.0:${PORT} \"${APP}\""]
