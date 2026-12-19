FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && adduser --system --uid 1001 --group --no-create-home cyberflight
COPY --chown=cyberflight:cyberflight agent.py workflows.py ./
COPY --chown=cyberflight:cyberflight static/ ./static/
USER 1001:1001
EXPOSE 8300
CMD ["uvicorn", "agent:app", "--host", "0.0.0.0", "--port", "8300"]
