FROM python:3.12-slim

WORKDIR /opt/artexpot
COPY control_bridge ./control_bridge

ENV PYTHONUNBUFFERED=1
EXPOSE 18090

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"EVAL_IP_PORT\", \"18090\")}/health', timeout=2)"

CMD ["python3", "-m", "control_bridge.server"]
