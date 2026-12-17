# Dev-only seed job, on the same Red Hat Hardened Images as the app.
ARG PY_BUILDER=registry.access.redhat.com/hi/python:3.14-builder@sha256:b2e7c52d6914b41a39e38666687c3cc91dbf962f13e75f798e6d95ac302d1c5f
ARG PY_RUNTIME=registry.access.redhat.com/hi/python:3.14@sha256:582faaa33278353a411a5123f77ae9324cda84333b1073f8de5e72a2f9ec54cd

ARG TOFU=ghcr.io/opentofu/opentofu:1.13.10-minimal@sha256:5c6cef27227e50060139fec7122c83d14088b5dd2677162545f0e699e1f6196c

ARG JDK_BUILDER=registry.access.redhat.com/hi/openjdk:21-builder@sha256:5d1f278356ba507743da7a8ae01b9e0a136bd342f2561d93d4ca3452402f17f1

# Real Java keystores made by keytool, so the JKS/JCEKS reader is tested against genuine files.
FROM ${JDK_BUILDER} AS keystores
USER 0
WORKDIR /ks
RUN set -e; P=changeit; \
    keytool -genkeypair -alias partner-ca -keyalg RSA -keysize 2048 -validity 3650 -ext bc:c \
      -dname "CN=Partner CA,O=Partner Ltd" -keystore ca.p12 -storetype PKCS12 -storepass $P; \
    keytool -exportcert -rfc -alias partner-ca -keystore ca.p12 -storepass $P -file partner-ca.pem; \
    keytool -genkeypair -alias app -keyalg EC -groupname secp256r1 -validity 365 \
      -dname "CN=jks-app.example.com,O=Example Corp" -ext SAN=dns:jks-app.example.com \
      -keystore app.jks -storetype JKS -storepass $P -keypass $P; \
    keytool -importcert -noprompt -alias partner-ca -file partner-ca.pem -keystore app.jks -storetype JKS -storepass $P; \
    keytool -importkeystore -noprompt -srckeystore app.jks -srcstoretype JKS -srcstorepass $P \
      -destkeystore app.jceks -deststoretype JCEKS -deststorepass $P -destkeypass $P -srcalias app; \
    keytool -importcert -noprompt -alias partner-ca -file partner-ca.pem -keystore app.jceks -storetype JCEKS -storepass $P; \
    keytool -importcert -noprompt -alias partner-ca -file partner-ca.pem -keystore trust.jks -storetype JKS -storepass $P; \
    chmod 644 /ks/*

FROM ${TOFU} AS tofu

FROM ${PY_BUILDER} AS build
USER 0
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir httpx==0.28.1 cryptography==50.0.2 \
 && /opt/venv/bin/pip uninstall -y pip
# Policies and auth roles are OpenTofu (tofu/). Bake the vault provider in, checked against the
# lock file, so seeding never downloads anything.
COPY --from=tofu /usr/local/bin/tofu /usr/local/bin/tofu
COPY tofu /tofu
RUN tofu -chdir=/tofu/access providers mirror /opt/tofu/providers

FROM ${PY_RUNTIME}
COPY --from=build /opt/venv /opt/venv
COPY --from=tofu /usr/local/bin/tofu /usr/local/bin/tofu
COPY --from=build /opt/tofu/providers /opt/tofu/providers
COPY seed.py seed_k8s.py codify_check.py script_check.py /seed/
COPY tofu /seed/tofu
COPY --from=keystores /ks/app.jks /ks/app.jceks /ks/trust.jks /seed/fixtures/
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 TF_CLI_CONFIG_FILE=/seed/tofu/tofurc TF_IN_AUTOMATION=1
USER 65532
WORKDIR /seed
ENTRYPOINT ["python", "/seed/seed.py"]
