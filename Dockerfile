# CSC API V2.2 RSSP Server — Dockerfile
# Multi-stage build: Gradle build → minimal JRE runtime

FROM eclipse-temurin:17-jdk-alpine AS builder
WORKDIR /build

# Copy Gradle wrapper and build files first (layer caching)
COPY gradle/ gradle/
COPY gradlew gradlew
COPY settings.gradle build.gradle ./

# Copy module build files
COPY common/build.gradle common/build.gradle
COPY auth/build.gradle auth/build.gradle
COPY credentials/build.gradle credentials/build.gradle
COPY signatures/build.gradle signatures/build.gradle
COPY hsm/build.gradle hsm/build.gradle
COPY cert/build.gradle cert/build.gradle
COPY app/build.gradle app/build.gradle

# Download dependencies (cached layer)
RUN ./gradlew dependencies --no-daemon 2>/dev/null || true

# Copy source code
COPY common/src common/src
COPY auth/src auth/src
COPY credentials/src credentials/src
COPY signatures/src signatures/src
COPY hsm/src hsm/src
COPY cert/src cert/src
COPY app/src app/src

# Build the application JAR
RUN ./gradlew :app:bootJar --no-daemon -x test

# ---- Runtime stage ----
FROM eclipse-temurin:17-jre-alpine AS runtime
WORKDIR /app

# Security: run as non-root user
RUN addgroup -S csc && adduser -S -G csc csc

# Copy the built JAR
COPY --from=builder /build/app/build/libs/csc-rssp.jar app.jar
RUN chown csc:csc app.jar

USER csc

# Application port (HTTPS)
EXPOSE 8443

ENTRYPOINT ["java", \
    "-server", \
    "-XX:+UseG1GC", \
    "-XX:MaxRAMPercentage=70.0", \
    "-Djava.security.egd=file:/dev/./urandom", \
    "-jar", "app.jar"]
