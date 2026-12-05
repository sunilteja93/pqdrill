FROM python:3.13-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir . && useradd --create-home --uid 10001 pqdrill
USER pqdrill
ENTRYPOINT ["pqdrill"]
CMD ["capabilities"]
