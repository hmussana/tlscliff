.PHONY: help test docker binary sync-share clean

IMAGE ?= tlscliff
BINARY ?= dist/tlscliff

help:
	@echo "Targets:"
	@echo "  make test         Run pytest"
	@echo "  make docker       Build docker image '$(IMAGE)' (CLI entrypoint)"
	@echo "  make binary       Build one-file CLI at $(BINARY)"
	@echo "  make sync-share   (packaging only) embed rules into tlscliff/share"

test:
	python -m pytest -q

sync-share:
	python scripts/sync_share.py

docker:
	docker build -t $(IMAGE) .

binary: sync-share
	python scripts/build_binary.py --output $(BINARY)

clean:
	rm -rf build dist src/tlscliff/share *.egg-info src/*.egg-info
