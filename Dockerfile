FROM python:3.11-slim

LABEL maintainer="your-github-username"
LABEL description="HoneyShield — Multi-Protocol Honeypot & Threat Intelligence"

WORKDIR /app

# No external deps needed — stdlib only
COPY honeypot.py analyzer.py ./

RUN mkdir -p logs

# Expose honeypot ports
EXPOSE 22 80 21

CMD ["python", "honeypot.py"]
