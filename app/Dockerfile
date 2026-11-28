FROM python:3.12-slim

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV VTEP_NAME=vtep \
    VTEP_IP=127.0.0.1 \
    VXLAN_PORT=4789 \
    HTTP_PORT=8000

# 8000/tcp: drill web page + REST control plane
# 4789/udp: VXLAN data plane
EXPOSE 8000/tcp 4789/udp

HEALTHCHECK --interval=10s --timeout=5s --retries=5 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('HTTP_PORT','8000')+'/api/health',timeout=3)"

# --loop asyncio is required: uvloop's datagram transport does not expose
# recvmsg ancillary data, so the outer-ECN (IP_RECVTOS) read needs the
# stdlib selector event loop (our VxlanReceiver calls recvmsg directly).
CMD ["sh", "-c", "uvicorn main:app --loop asyncio --host 0.0.0.0 --port ${HTTP_PORT}"]
