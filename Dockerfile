FROM python:3.14

WORKDIR /usr/local/src/python-aegisx
COPY . /usr/local/src/python-aegisx
RUN pip install -e src/main[develop]
RUN pip install -e src/ext/jwa[develop]
RUN pip install -e src/ext/jwk[develop]
RUN pip install -e src/ext/jwt[develop]

CMD ["/usr/local/bin/python"]
