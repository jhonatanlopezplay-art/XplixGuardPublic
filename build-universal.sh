#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
JDK17="${JDK17_HOME:-$HOME/.jdks/jdk-17.0.20.1+1}"
JDK21="${JDK21_HOME:-$HOME/.jdks/temurin-21.0.12.1}"

echo "==> [1/3] Compilando Forge 1.20.1 (Java 17)..."
(cd "$ROOT_DIR/forge" && sh ./gradlew build --no-daemon -Dorg.gradle.java.home="$JDK17")

echo "==> [2/3] Compilando NeoForge 1.21.1 (Java 21)..."
(cd "$ROOT_DIR/neoforge" && sh ./gradlew build --no-daemon -Dorg.gradle.java.installations.paths="$JDK21")

echo "==> [3/3] Compilando Fabric 1.21.1 + empaquetando JAR Universal..."
(cd "$ROOT_DIR" && sh ./gradlew build universalJar --no-daemon)

echo ""
echo "Listo! Artefacto universal generado en:"
ls -lh "$ROOT_DIR/build/libs/xplixguard-universal-"*.jar
sha256sum "$ROOT_DIR/build/libs/xplixguard-universal-"*.jar
