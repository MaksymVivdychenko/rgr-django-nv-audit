# Образ цілі аудиту: django.nV (Django 1.8.3 потребує Python <= 3.5).
# APP_SRC обирає версію застосунку: app_vulnerable (before) або app_fixed (after).
FROM python:3.5-slim
ARG APP_SRC=app_fixed
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/app
COPY ${APP_SRC}/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ${APP_SRC}/ .
COPY stand/seed.py stand/entrypoint.sh /srv/stand/
EXPOSE 8000
CMD ["sh", "/srv/stand/entrypoint.sh"]
