FROM python:3.12-slim

WORKDIR /app

COPY . .

ENV PYTHONUNBUFFERED=1

EXPOSE 3001

CMD ["python", "server.py"]
