ARG PYTHON_BASE=python@sha256:70729b46c69b4f1e97c4822c1af3df53a1476cf5ddc6c087c0c10bc3a5678c2f
FROM ${PYTHON_BASE}

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY agent.py manifest_source.py workload_source.py /app/
COPY tests/test_agent.py /tmp/tests/test_agent.py
COPY tests/test_workload_source.py /tmp/tests/test_workload_source.py
RUN python3 -m unittest discover -s /tmp/tests -v && rm -rf /tmp/tests
USER 65532:65532
ENTRYPOINT ["python3", "/app/agent.py"]
