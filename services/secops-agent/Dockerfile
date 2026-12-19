FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agent.py workflows.py ./
COPY static/ ./static/
EXPOSE 8300
CMD ["uvicorn", "agent:app", "--host", "0.0.0.0", "--port", "8300"]
