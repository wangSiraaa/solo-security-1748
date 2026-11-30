.PHONY: all demo build online review mutation verify audit-review audit-demo clean

all: demo

demo:
	./run_demo.sh

build:
	./coop build

online:
	python3 scripts/online_flow.py

review:
	python3 scripts/external_review.py
	python3 scripts/mutation_sequence.py

mutation:
	python3 scripts/mutation_sequence.py

audit-review:
	python3 scripts/audit_external_review.py

audit-demo: audit-review
	@echo "Subscription-payment audit bundles are under deliverables/audits/bundles/"
	@echo "Independent verifier: deliverables/audit_independent.py"

verify:
	@test -n "$(BUNDLE)" || (echo "usage: make verify BUNDLE=path [ORIGINAL=path]"; exit 2)
	./verify_independent.py "$(BUNDLE)" $(if $(ORIGINAL),--original "$(ORIGINAL)",)

clean:
	rm -rf cabinet/private/keys cabinet/private/originals cabinet/private/witness-log
	rm -rf deliverables/bundles/* deliverables/reader-originals/* deliverables/trust/*
	rm -rf deliverables/audits cabinet/private/cashier deliverables/audit-policy.json
