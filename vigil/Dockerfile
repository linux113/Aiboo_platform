FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/vigil
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PYTHONPATH=/srv
RUN useradd --system --uid 10001 --create-home vigil \
    && mkdir -p /var/lib/vigil/evidence \
    && chown -R vigil:vigil /srv/vigil /var/lib/vigil
USER 10001:10001
EXPOSE 5055
CMD ["sh", "-c", "alembic upgrade head && uvicorn vigil.api.main:app --host 0.0.0.0 --port 5055"]
