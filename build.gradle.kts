import org.gradle.api.tasks.compile.JavaCompile
import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    alias(libs.plugins.spotless)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "Protocol-agnostic WebSocket frame capture, mutation, injection and replay for ZAP."

val websocketAddonJar =
    providers.gradleProperty("websocketAddonJar").getOrElse(
        "${System.getProperty("user.home")}/.ZAP/plugin/websocket-release-38.zap",
    )

// The Automation Framework add-on. The build uses it only to compile the optional job.
val automationAddonJar =
    providers.gradleProperty("automationAddonJar").getOrElse(
        "${System.getProperty("user.home")}/.ZAP/plugin/automation-beta-0.62.0.zap",
    )

zapAddOn {
    addOnName.set("Crimson WebSocket")
    addOnStatus.set(AddOnStatus.ALPHA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/crimsonwebsocket")
        extensions {
            register("com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket")
            // ZAP loads this extension only when the automation add-on is present.
            register("com.crimsonwall.crimsonwebsocket.af.ExtensionCrimsonWebSocketAutomation") {
                classnames {
                    allowed.set(listOf("com.crimsonwall.crimsonwebsocket.af"))
                }
                dependencies {
                    addOns {
                        register("automation") {
                            version.set(">= 0.62.0")
                        }
                    }
                }
            }
            // ZAP loads this extension only when the WebSocket fuzzer is available.
            register("com.crimsonwall.crimsonwebsocket.websocketfuzz.ExtensionCrimsonWebSocketFuzzer") {
                classnames {
                    allowed.set(listOf("com.crimsonwall.crimsonwebsocket.websocketfuzz"))
                }
                dependencies {
                    addOns {
                        register("websocket") {
                            version.set(">= 38")
                        }
                        register("fuzz") {
                            version.set(">= 13.17.0")
                        }
                    }
                }
            }
        }
        dependencies {
            addOns {
                register("websocket") {
                    version.set(">= 38")
                }
            }
        }
    }
}

repositories {
    mavenCentral()
}

group = "org.zaproxy.addon"

configure<JavaPluginExtension> {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs = options.compilerArgs + "-Xlint:processing"
    options.compilerArgs = options.compilerArgs - "-Werror"
}

dependencies {
    compileOnly("org.zaproxy:zap:2.17.0")
    compileOnly(files(websocketAddonJar))
    compileOnly(files(automationAddonJar))
    // The automation classes use these annotations. This removes compiler warnings.
    compileOnly("com.fasterxml.jackson.core:jackson-annotations:2.18.2")
    compileOnly("biz.aQute.bnd:biz.aQute.bnd.annotation:7.2.3")
    compileOnly("com.google.code.findbugs:findbugs-annotations:3.0.1")

    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.zaproxy:zap:2.17.0")
    testImplementation(files(websocketAddonJar))
    testImplementation(files(automationAddonJar))
    testImplementation("org.mockito:mockito-core:5.14.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}

tasks.named<JavaCompile>("compileJava") {
    doFirst {
        if (!file(automationAddonJar).exists()) {
            throw GradleException(
                "Automation add-on jar not found: $automationAddonJar. " +
                    "Set -PautomationAddonJar=<path> to the automation add-on .zap file.",
            )
        }
        if (!file(websocketAddonJar).exists()) {
            throw GradleException(
                "WebSocket add-on jar not found: $websocketAddonJar. " +
                    "Set -PwebsocketAddonJar=<path> to the websocket add-on .zap file.",
            )
        }
    }
}

spotless {
    java {
        clearSteps()
        licenseHeader(
            """
            /*
             * CrimsonWebSocket - protocol-agnostic WebSocket frame capture and mutation for ZAP.
             *
             * Renico Koen / Crimson Wall / 2026.
             *
             * Licensed under the Apache License, Version 2.0 (the "License");
             * you may not use this file except in compliance with the License.
             * You may obtain a copy of the License at
             *
             *     http://www.apache.org/licenses/LICENSE-2.0
             *
             * Unless required by applicable law or agreed to in writing, software
             * distributed under the License is distributed on an "AS IS" BASIS,
             * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
             * See the License for the specific language governing permissions and
             * limitations under the License.
             */
            """.trimIndent(),
        )
    }
}
