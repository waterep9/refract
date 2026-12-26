# Refract 常用开发/验证命令。
# Windows 下若没有 make，可直接参考 README 中的原始命令（或 make PY=.venv/Scripts/python.exe）。

PY ?= python3
DB ?= data/refract.db
TOKENS ?= data/demo_tokens.json

.PHONY: install lint test scenarios bench seed serve verify info docker-build compose-up compose-down

install:
	$(PY) -m pip install -e ".[dev]"

lint:
	$(PY) -m pyflakes src tests scripts

test:
	$(PY) -m pytest tests --tb=short

scenarios:
	$(PY) scripts/scenarios.py

bench:
	$(PY) scripts/bench.py

seed:
	$(PY) -m refract --db $(DB) seed --tokens-file $(TOKENS)

serve:
	$(PY) -m refract --db $(DB) serve --host 127.0.0.1 --port 8080

verify:
	$(PY) -m refract --db $(DB) verify

info:
	$(PY) -m refract --db $(DB) info

docker-build:
	docker build -t refract:local .

compose-up:
	docker compose up --build -d

compose-down:
	docker compose down
