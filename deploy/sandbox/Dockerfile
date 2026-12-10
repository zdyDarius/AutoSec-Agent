# 安全沙箱镜像：供 dataAgent DockerSandboxManager 创建任务容器使用。
# 构建：docker build -t dataagent-sandbox:latest deploy/sandbox
#
# 运行规格由 app/sandbox 写死：read_only / user 1000:1000 / network none /
# cap_drop ALL / 2G / 2C / 256 PID。因此镜像内的工具必须能在只读根文件系统下运行，
# 临时文件统一写 /tmp（tmpfs 256MB）。

FROM node:22-bookworm

ENV PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip \
        git curl ca-certificates \
        openjdk-17-jre-headless maven \
        golang-go procps \
    && rm -rf /var/lib/apt/lists/*

# Semgrep 放在独立 venv，避免污染系统 Python（Debian PEP 668）
RUN python3 -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir semgrep
ENV PATH="/opt/semgrep/bin:${PATH}"

# dataAgent 以 uid=1000 运行；node 官方镜像已有 uid=1000 的 node 用户
RUN mkdir -p /data /workspace \
    && chown -R 1000:1000 /data /workspace

WORKDIR /data
USER 1000:1000
