.PHONY: help up down restart logs ps bootstrap-graylog deploy-iris reindex cve-sweep infra-review reset-demo verify

help:
	@echo "secops-agent-lab targets:"
	@echo "  make up                Build and start the core Docker Compose stack"
	@echo "  make down              Stop the stack (keeps volumes)"
	@echo "  make restart           Restart secops-mcp and secops-agent"
	@echo "  make ps                Show container status"
	@echo "  make logs              Tail agent/mcp/ragd logs"
	@echo "  make bootstrap-graylog Create Graylog Syslog/Beats/GELF inputs"
	@echo "  make deploy-iris       Deploy DFIR-IRIS v2.4.29 on port 8443"
	@echo "  make reindex           Reindex policies/runbooks in CyberFlight RAGD"
	@echo "  make cve-sweep         Run CISA KEV + OSV.dev CVE correlation sweep"
	@echo "  make infra-review      Run scoped non-destructive target posture review"
	@echo "  make reset-demo        Reset Living Risk Register back to baseline"
	@echo "  make verify            Run quick health checks across services"

up:
	docker compose up -d --build

down:
	docker compose down

restart:
	docker compose up -d --force-recreate secops-mcp secops-agent

ps:
	docker compose ps

logs:
	docker compose logs -f --tail=100 secops-ragd secops-mcp secops-agent

bootstrap-graylog:
	python3 graylog/bootstrap_inputs.py

deploy-iris:
	bash scripts/deploy-iris.sh

reindex:
	curl -fsS -X POST http://127.0.0.1:8200/reindex | jq .

cve-sweep:
	curl -fsS -X POST http://127.0.0.1:8300/api/workflows/cve-sweep | jq .

infra-review:
	curl -fsS -X POST http://127.0.0.1:8300/api/workflows/infra-review | jq .

reset-demo:
	bash demo/reset_demo_state.sh

verify:
	@echo "--- Grafana ---" && curl -fsS http://127.0.0.1:3000/api/health && echo
	@echo "--- Prometheus ---" && curl -fsS http://127.0.0.1:9090/-/healthy && echo
	@echo "--- secops-ragd ---" && curl -fsS http://127.0.0.1:8200/health && echo
	@echo "--- secops-mcp ---" && curl -fsS http://127.0.0.1:8100/health && echo
	@echo "--- secops-agent ---" && curl -fsS http://127.0.0.1:8300/health && echo
	@echo "--- Graylog ---" && curl -fsS http://127.0.0.1:9000/api/system/lbstatus && echo
