FROM python:3.12-slim

WORKDIR /app

# Copy requirements first for layer caching
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy the full project
COPY . .

EXPOSE 5000

CMD ["python", "-m", "flask", "--app", "scamFlow/scamFlow_backend/flask_server.py", "run", "--host", "0.0.0.0", "--port", "5000"]
