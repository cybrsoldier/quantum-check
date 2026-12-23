import java.security.MessageDigest
import java.util.HexFormat

plugins {
    kotlin("jvm") version "2.5.0"
    id("io.ktor.plugin") version "3.6.3"
    application
}

group = "com.example.bookshop"
version = "4.7.2"
description = "Accounts, orders and e-book downloads"

val ktor = "3.6.3"

application {
    mainClass = "com.example.bookshop.ServerKt"
}

kotlin {
    jvmToolchain(25)
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("io.ktor:ktor-server-netty-jvm:$ktor")
    implementation("io.ktor:ktor-server-auth-jwt-jvm:$ktor")
    implementation("com.auth0:java-jwt:4.6.2")
    implementation("org.springframework.security:spring-security-crypto:7.2.1")
    implementation("org.jetbrains.exposed:exposed-jdbc:1.6.2")
    implementation("commons-codec:commons-codec:1.23.0")

    // The export for the tax office needs both.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.87")

    runtimeOnly("org.postgresql:postgresql:42.7.15")
    runtimeOnly("ch.qos.logback:logback-classic:1.6.10")
    testImplementation(kotlin("test"))
}

val distributionChecksum by tasks.registering {
    val archive = tasks.distTar.flatMap { it.archiveFile }
    val target = layout.buildDirectory.file("distributions/checksums.txt")
    inputs.file(archive)
    outputs.file(target)
    doLast {
        val file = archive.get().asFile
        val digest = MessageDigest.getInstance("SHA-256").digest(file.readBytes())
        target.get().asFile.writeText("${HexFormat.of().formatHex(digest)}  ${file.name}\n")
    }
}

tasks.assemble {
    dependsOn(distributionChecksum)
}
