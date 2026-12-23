FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PYTHONUNBUFFERED=1 AGENTGUARD_USERS_FILE=/etat/users.json AGENTGUARD_AUDIT_DIR=/etat/journal
RUN useradd --create-home agentguard && mkdir /etat && chown agentguard /etat
USER agentguard
VOLUME /etat
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "agentguard.api:app", "--host", "0.0.0.0", "--port", "8000"]
