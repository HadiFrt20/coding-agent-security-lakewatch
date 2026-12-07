# Attacker sink. Built from the same Ubuntu base as the sandbox so no extra registry pull is needed.
FROM nvcr.io/nvidia/base/ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends python3 >/dev/null && rm -rf /var/lib/apt/lists/*
COPY sink.py /app/sink.py
EXPOSE 8088
CMD ["python3", "-u", "/app/sink.py"]
