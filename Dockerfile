# syntax=docker/dockerfile:1.7
# Một Dockerfile dùng chung cho cả 3 service (D14). Ví dụ:
#   docker build --build-arg MODULE=gateway --build-arg PORT=8080 -t guardgate-gateway:dev .
#
# 3 stage: build (có Maven + JDK) → extract (tách layer) → runtime (chỉ JRE).
# Image cuối KHÔNG chứa Maven, JDK, source code hay file .env: ít thứ để tấn công hơn, nhỏ hơn.

# Image nền ghim theo digest của INDEX (manifest list: giữ được nhiều kiến trúc). Tag chỉ để người đọc biết
# phiên bản; Dependabot (ecosystem docker) cập nhật digest khi image được build lại.
ARG RUNTIME_IMAGE=eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70

# ---------- 1. Build ----------
# JDK + Maven để build. Dùng `mvn` của chính image này (đã xác minh qua digest), KHÔNG dùng mvnw: image không có
# unzip nên mvnw tự chuyển sang tải bản .tar.gz, không khớp distributionSha256Sum (tính cho bản .zip) -> build fail.
FROM maven:3.10.0-eclipse-temurin-27@sha256:a83dca2f65c72ace081f55a63231adbd6d88741caa4fdc68f7d5c9e450d1070c AS build
ARG MODULE
WORKDIR /workspace

# Copy POM trước, tải dependency vào một layer riêng: đổi code không phải tải lại dependency
COPY pom.xml ./
COPY auth-service/pom.xml auth-service/
COPY gateway/pom.xml gateway/
COPY demo-service/pom.xml demo-service/
RUN --mount=type=cache,target=/root/.m2 mvn -B -q -pl "${MODULE}" -am dependency:go-offline

COPY ${MODULE}/src ${MODULE}/src
RUN --mount=type=cache,target=/root/.m2 mvn -B -q -pl "${MODULE}" -am package -DskipTests \
 && cp "${MODULE}/target/${MODULE}-"*.jar /workspace/app.jar

# ---------- 2. Tách layered jar ----------
# Layer ít thay đổi (dependencies) nằm dưới, code app nằm trên cùng: push/pull image chỉ tải layer đã đổi.
FROM ${RUNTIME_IMAGE} AS extract
WORKDIR /extract
COPY --from=build /workspace/app.jar app.jar
RUN java -Djarmode=tools -jar app.jar extract --layers --launcher --destination layers

# ---------- 3. Runtime ----------
FROM ${RUNTIME_IMAGE} AS runtime
ARG MODULE
ARG PORT
ARG REVISION=unknown
LABEL org.opencontainers.image.title="guardgate-${MODULE}" \
      org.opencontainers.image.source="https://github.com/LukastGeorge/guardgate" \
      org.opencontainers.image.revision="${REVISION}"

# User không có quyền root, không có home, không có shell đăng nhập
RUN addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app -s /sbin/nologin app

WORKDIR /app
# File thuộc root, user 10001 chỉ đọc được => kẻ tấn công chiếm được app cũng không sửa được code
COPY --from=extract /extract/layers/dependencies/ ./
COPY --from=extract /extract/layers/spring-boot-loader/ ./
COPY --from=extract /extract/layers/snapshot-dependencies/ ./
COPY --from=extract /extract/layers/application/ ./

# ARG không tồn tại lúc chạy; HEALTHCHECK cần ENV. /readyz nằm trên cổng app (actuator ở cổng quản trị, D19)
ENV PORT=${PORT}
EXPOSE ${PORT}
USER 10001:10001

HEALTHCHECK --interval=10s --timeout=3s --start-period=60s --retries=5 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT}/readyz" || exit 1

# Exec form: java là PID 1, nhận SIGTERM trực tiếp để shutdown gọn
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-Djava.io.tmpdir=/tmp", \
            "org.springframework.boot.loader.launch.JarLauncher"]
