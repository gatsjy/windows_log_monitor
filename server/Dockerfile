# 빌드 컨텍스트는 저장소 루트 (docker-compose.yml 참고)

FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
# 기반 이미지가 다시 게시되기 전에 나온 Debian 보안 수정까지 (들어간 버전은 make-bundle.sh 가 images/OS-PACKAGES.txt 에 적는다).
# --error-on=any: 목록을 받지 못해도 apt-get update 는 0 으로 끝나 고치지 않은 이미지가 조용히 만들어진다
RUN apt-get update --error-on=any \
  && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# root 가 아닌 전용 계정으로 실행 (ISMS: 최소 권한)
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin wlm
# 정확한 버전과 파일 해시로만 설치한다 — 빌드한 날에 따라 버전이 달라지지 않고, PyPI 의 파일이 바뀌면 멈춘다 (만들기: tools/lock_requirements.py)
COPY server/requirements.txt server/requirements.lock ./
RUN pip install --require-hashes --only-binary :all: -r requirements.lock && pip check
COPY server/app ./app
COPY server/migrations ./migrations
COPY web ./web
COPY config ./config
# 에이전트 스크립트 — 수집 PC 화면에서 설정이 채워진 설치 묶음(zip)으로 내려준다
COPY agent ./agent
RUN mkdir -p /app/archive && chown -R wlm:wlm /app/config /app/archive
# 8000 화면·API(WLM_TLS=on 이면 HTTPS), 8001 평문 수집, 8002 TLS 수집 (app/serve.py). 8003 은 수집기 전용 내부(게시 안 함)
EXPOSE 8000 8001 8002
# TLS 를 켜면 화면 포트가 https 만 받으므로 설정을 읽는 모듈로 확인한다 (앱 전체는 불러오지 않음)
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python", "-m", "app.healthcheck"]

# 개발용: 테스트 도구 + 코드 변경 시 자동 재시작
FROM base AS dev
COPY server/requirements-dev.txt server/requirements-dev.lock ./
RUN pip install --require-hashes --only-binary :all: -r requirements-dev.lock && pip check
COPY server/tests ./tests
COPY server/pyproject.toml ./pyproject.toml
USER wlm
CMD ["watchfiles", "--filter", "python", "python -m app.serve", "/app/app"]

# 운영용. pip 은 뺀다: 실행 중에 쓰지 않고, 안에 든 라이브러리(urllib3·msgpack 등)의 취약점까지 이 이미지의 것으로 잡힌다.
# ensurepip 도 — pip 을 다시 풀어 놓는 모듈이다
FROM base AS runtime
RUN pip uninstall -y --root-user-action=ignore pip \
  && python -c "import ensurepip, os, shutil; shutil.rmtree(os.path.dirname(ensurepip.__file__))"
USER wlm
CMD ["python", "-m", "app.serve"]
