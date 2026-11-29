FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --system --create-home --uid 10001 vulnvoice \
    && install -d -m 0750 -o vulnvoice -g vulnvoice /var/lib/vulnvoice
COPY . .
RUN python manage.py collectstatic --noinput

USER vulnvoice
EXPOSE 8000
CMD ["sh", "-c", "python manage.py migrate --noinput && exec gunicorn config.wsgi:application --bind 0.0.0.0:8000 --workers 1 --threads 4 --timeout 360 --graceful-timeout 30"]
