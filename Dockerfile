FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY agentshield ./agentshield
COPY dashboard.py ./
RUN pip install --no-cache-dir '.[ui,graph,workflow,llm]' && useradd --create-home --uid 10001 labuser
USER labuser
EXPOSE 8501
CMD ["streamlit", "run", "dashboard.py", "--server.address=0.0.0.0", "--server.port=8501"]
