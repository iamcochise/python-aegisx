include config.mk
python.envdir = $(CURDIR)/env
python.version ?= 3.13
python = python$(python.version)
python.pip = $(python.envdir)/bin/pip
ifneq ($(wildcard $(python.envdir)/bin/python),)
python = $(python.envdir)/bin/python
endif


env:
	@$(python) -m venv $(python.envdir)
	@$(python.pip) install -U sphinx sphinx-autodoc-sphinx python-docs-theme
	@$(foreach m, $(python.devmodules), $(python.pip) install -e '$(m)[develop]';)


docker-image:
	@docker build -t cochise/python-aegisx:playground .


docker-push: docker-image
	@docker push cochise/python-aegisx:playground


docs:
	@$(python.envdir)/bin/sphinx-build -M dirhtml src/docs docs
