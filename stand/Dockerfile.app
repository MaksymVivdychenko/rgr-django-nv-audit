# Образ цілі аудиту: django.nV (Django 1.8.3 потребує Python <= 3.5).
FROM python:3.5-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .
COPY stand/seed.py stand/entrypoint.sh /srv/stand/
EXPOSE 8000
CMD ["sh", "/srv/stand/entrypoint.sh"]
