FROM python:3.12-slim
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock README.md ./
COPY src/ src/
RUN uv sync --frozen --no-dev
ENV MCP_HTTP_MODE=1
EXPOSE 8080
CMD ["uv", "run", "huckleberry-mcp"]
