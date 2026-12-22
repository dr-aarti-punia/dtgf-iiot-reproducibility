# Experiment runner
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /work/experiments
COPY requirements.txt /tmp/requirements.txt
RUN pip install --default-timeout=180 --retries 10 -r /tmp/requirements.txt
# the code is mounted at run time
ENTRYPOINT ["python", "-u", "run.py"]
CMD ["--help"]
