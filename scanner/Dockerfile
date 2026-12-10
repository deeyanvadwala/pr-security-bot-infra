FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scan.py .

# Run as a non-root user, since the scanned code is untrusted.
RUN useradd --create-home scanner
USER scanner

# Hard stop after 10 minutes in case the Python timer can't fire.
ENTRYPOINT ["timeout", "--signal=KILL", "600", "python", "/app/scan.py"]
