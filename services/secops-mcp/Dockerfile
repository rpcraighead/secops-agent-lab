FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && adduser --system --uid 1001 --group --no-create-home cyberflight
COPY --chown=cyberflight:cyberflight guardrails.py iris_client.py app.py ./
USER 1001:1001
EXPOSE 8100
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8100"]
