FROM python:3.12-slim
ARG NUCLEI_VERSION=3.3.10
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && python3 -c "import platform, urllib.request, zipfile, os; arch = 'arm64' if platform.machine() in ('aarch64','arm64') else 'amd64'; url = f'https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_{arch}.zip'; urllib.request.urlretrieve(url, '/tmp/nuclei.zip'); zipfile.ZipFile('/tmp/nuclei.zip').extract('nuclei', '/usr/local/bin'); os.chmod('/usr/local/bin/nuclei', 0o755); os.remove('/tmp/nuclei.zip')" \
    && adduser --system --uid 1001 --group --no-create-home cyberflight
COPY --chown=cyberflight:cyberflight agent.py workflows.py scanner.py notifier.py cve_evaluator.py ./
COPY --chown=cyberflight:cyberflight nuclei-templates/ ./nuclei-templates/
COPY --chown=cyberflight:cyberflight static/ ./static/
USER 1001:1001
EXPOSE 8300
CMD ["uvicorn", "agent:app", "--host", "0.0.0.0", "--port", "8300"]
