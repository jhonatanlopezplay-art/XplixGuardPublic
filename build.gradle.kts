plugins {
	id("net.fabricmc.fabric-loom-remap")
	`maven-publish`
}

repositories {

	maven("https://raw.githubusercontent.com/settingdust/maven/main/repository/")
	// Add repositories to retrieve artifacts from in here.
	// You should only use this when depending on other mods because
	// Loom adds the essential maven repositories to download Minecraft and libraries from automatically.
	// See https://docs.gradle.org/current/userguide/declaring_repositories.html
	// for more information about repositories.
}

loom {
	splitEnvironmentSourceSets()

	mods {
		register("xplix-guard") {
			sourceSet(sourceSets.main.get())
			sourceSet(sourceSets.getByName("client"))
		}
	}
}

fabricApi {
	configureDataGeneration {
		client = true
	}
}

dependencies {
	// To change the versions see the gradle.properties file
	minecraft("com.mojang:minecraft:${providers.gradleProperty("minecraft_version").get()}")
	mappings("net.fabricmc:yarn:${providers.gradleProperty("yarn_mappings").get()}:v2")
	modImplementation("net.fabricmc:fabric-loader:${providers.gradleProperty("loader_version").get()}")

	// Fabric API. This is technically optional, but you probably want it anyway.
	modImplementation("net.fabricmc.fabric-api:fabric-api:${providers.gradleProperty("fabric_api_version").get()}")
	implementation("settingdust.preloading_tricks:PreloadingTricks:3.5.9")
}

tasks.processResources {
	val version = version
	inputs.property("version", version)

	filesMatching("fabric.mod.json") {
		expand("version" to version)
	}
}

// La generación de CdnConfig.java (URL del CDN horneada en Base64 desde
// local.properties) se sacó de acá — el mod ahora es público y la URL
// del server la manda cada comunidad en su propio pack-sync.json
// (campo "api"), no algo fijo compilado dentro del jar. Podés borrar
// local.properties, local.properties.example y
// src/main/templates/CdnConfig.java.template — ya no los usa nada.

tasks.withType<JavaCompile>().configureEach {
	options.release = 21
}

java {
	// Loom will automatically attach sourcesJar to a RemapSourcesJar task and to the "build" task
	// if it is present.
	// If you remove this line, sources will not be generated.
	withSourcesJar()

	sourceCompatibility = JavaVersion.VERSION_21
	targetCompatibility = JavaVersion.VERSION_21
}

tasks.jar {
	val projectName = project.name
	inputs.property("projectName", projectName)

	from("LICENSE") {
		rename { "${it}_$projectName" }
	}
}

// JAR universal único (Fabric 1.21.1 + Forge 1.20.1 + NeoForge 1.21.1):
// Requiere haber compilado antes los subproyectos `forge/` y `neoforge/` (o usar ./build-universal.sh).
tasks.register<Jar>("universalJar") {
	dependsOn(tasks.named("remapJar"))
	archiveBaseName.set("xplixguard-universal")
	archiveVersion.set(project.version.toString())
	archiveClassifier.set("")
	destinationDirectory.set(layout.buildDirectory.dir("libs"))
	duplicatesStrategy = DuplicatesStrategy.EXCLUDE

	val modVer = project.version.toString()
	val forgeCoreClasses = file("forge/build/classes/java/core")
	val forgeLocatorClasses = file("forge/build/classes/java/locator")
	val forgeLocatorResources = file("forge/build/resources/locator")
	val forgeRuntimeJar = file("forge/build/libs/xplixguard-forge-runtime-1.20.1-${modVer}.jar")

	val neoLocatorClasses = file("neoforge/build/classes/java/locator")
	val neoLocatorResources = file("neoforge/build/resources/locator")
	val neoRuntimeJar = file("neoforge/build/libs/xplixguard-neoforge-runtime-1.21.1-${modVer}.jar")

	doFirst {
		val required = listOf(
			forgeCoreClasses, forgeLocatorClasses, forgeLocatorResources, forgeRuntimeJar,
			neoLocatorClasses, neoLocatorResources, neoRuntimeJar
		)
		val missing = required.filter { !it.exists() }
		if (missing.isNotEmpty()) {
			throw GradleException(
				"Faltan artefactos de Forge/NeoForge para armar el JAR universal: ${missing.joinToString { it.path }}. " +
					"Ejecutá primero los builds de forge/ y neoforge/ (o ./build-universal.sh)."
			)
		}
	}

	// 1. Núcleo compartido compilado en Java 17 (compatible con Java 17 en Forge 1.20.1 y Java 21 en Fabric/NeoForge 1.21.1)
	from(forgeCoreClasses)

	// 2. Locator + servicios SPI de Forge 1.20.1 y NeoForge 1.21.1
	from(forgeLocatorClasses)
	from(forgeLocatorResources)
	from(neoLocatorClasses)
	from(neoLocatorResources)

	// 3. Runtimes embebidos (montados en RAM por su respectivo locator, cero split-packages JPMS)
	from(forgeRuntimeJar) {
		into("META-INF")
		rename { "xplixguard-forge-runtime.jar" }
	}
	from(neoRuntimeJar) {
		into("META-INF")
		rename { "xplixguard-neoforge-runtime.jar" }
	}

	// 4. Adaptador Fabric 1.21.1 remapeado a Intermediary + fabric.mod.json + mixins + PreloadingEntrypoint SPI
	val fabricJar = tasks.named("remapJar").map { it.outputs.files.singleFile }
	from(fabricJar.map { zipTree(it) }) {
		exclude("xplix/adrian/core/**")
		exclude("META-INF/MANIFEST.MF")
		exclude("META-INF/services/java.*")
	}

	manifest {
		attributes(
			mapOf(
				"Specification-Title" to "XplixGuard Universal",
				"Specification-Vendor" to "Xplix",
				"Specification-Version" to "1",
				"Implementation-Title" to "XplixGuard Universal (Fabric 1.21.1 / Forge 1.20.1 / NeoForge 1.21.1)",
				"Implementation-Version" to modVer,
				"Implementation-Vendor" to "Xplix",
				"Automatic-Module-Name" to "xplixguard.universal"
			)
		)
	}
}

// configure the maven publication
publishing {
	publications {
		register<MavenPublication>("mavenJava") {
			from(components["java"])
		}
	}

	// See https://docs.gradle.org/current/userguide/publishing_maven.html for information on how to set up publishing.
	repositories {
		// Add repositories to publish to here.
		// Notice: This block does NOT have the same function as the block in the top level.
		// The repositories here will be used for publishing your artifact, not for
		// retrieving dependencies.
	}
}