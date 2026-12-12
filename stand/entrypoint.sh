#!/bin/sh
# Чиста БД при кожному старті: однаковий початковий стан для кожного прогону PoC.
set -e
rm -f db.sqlite3
python manage.py migrate --noinput >/dev/null
python manage.py loaddata fixtures/*.json
python /srv/stand/seed.py
exec python manage.py runserver 0.0.0.0:8000
