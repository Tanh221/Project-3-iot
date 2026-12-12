FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY pki_client.py entrypoint.py mqtt_client.py handshake.py d2d_client.py aead.py secure_channel.py ascon.py revocation.py ./
ENTRYPOINT ["python", "entrypoint.py"]