FROM python:3.14

WORKDIR /usr/local/src/python-aegisx
COPY . /usr/local/src/python-aegisx
RUN python -m venv /usr/local/src/python-aegisx/env
RUN env/bin/pip install -e src/main[develop]
RUN env/bin/pip install -e src/ext/jwk[develop]

CMD ["/usr/local/src/python-aegisx/env/bin/python"]
