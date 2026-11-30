# Code Security Analyzer, web mode, for an Oracle Cloud Ampere A1 (ARM64) VM.
# Build context: repository root (see docker-compose.yml). Works on amd64 too.

# ---------- build ----------
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY mvnw pom.xml ./
COPY .mvn .mvn
RUN chmod +x mvnw && ./mvnw -q -B dependency:go-offline
COPY src src
RUN ./mvnw -q -B -DskipTests -Dstart-class=com.analyzer.CodeSecurityAnalyzerApplication package \
 && cp target/vulnerability-detector-*.jar /app.jar

# ---------- runtime ----------
# A JDK (not a JRE) is required: the fix preview compiles candidates with javac (it never runs them).
FROM eclipse-temurin:21-jdk
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/semgrep \
 && /opt/semgrep/bin/pip install --no-cache-dir semgrep \
 && useradd --system --create-home --home-dir /home/analyzer analyzer
COPY --from=build /app.jar /opt/analyzer/app.jar
WORKDIR /home/analyzer
USER analyzer
ENV SEMGREP_SEND_METRICS=off
EXPOSE 8080
# server.address=0.0.0.0 is reachable only inside the compose network: the port is not published,
# the only way in is the Caddy proxy with a password.
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=60", \
  "-Danalyzer.semgrep.executable=/opt/semgrep/bin/semgrep", \
  "-jar", "/opt/analyzer/app.jar", "--web", \
  "--server.address=0.0.0.0", "--server.port=8080", \
  "--ollama.url=http://ollama:11434"]
