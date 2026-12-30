plugins {
    kotlin("jvm")
    application
}

dependencies {
    implementation(project(":common"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

application {
    mainClass.set("j2c.classrebuilder.MainKt")
}
