plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

/** Runs `native.py`, which builds the Rust parts. Cargo itself knows what is up to date. */
abstract class NativeBuild : DefaultTask() {
    @get:Input abstract val what: Property<String>
    @get:Input abstract val abis: ListProperty<String>
    @get:Internal abstract val script: RegularFileProperty
    @get:OutputDirectory abstract val out: DirectoryProperty
    @get:Inject abstract val exec: ExecOperations

    init {
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun build() {
        exec.exec {
            commandLine("python3", script.get().asFile, what.get(), "--out", out.get().asFile)
            args(abis.get().flatMap { listOf("--abi", it) })
        }
    }
}

/** The phones' own ABI and the one of emulators, or those of `-Pabis=x86_64`. */
val wantedAbis = providers.gradleProperty("abis").orElse("arm64-v8a,x86_64").map { it.split(",") }

fun native(name: String, part: String) =
    tasks.register<NativeBuild>(name) {
        what = part
        abis = wantedAbis
        script = rootProject.layout.projectDirectory.file("native.py")
    }

val workspaceVersion = providers
    .fileContents(rootProject.layout.projectDirectory.file("../../Cargo.toml")).asText
    .map { Regex("""(?m)^version = "(.*)"$""").find(it)!!.groupValues[1] }

android {
    namespace = "io.github.saanuregh.syncroh"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = "io.github.saanuregh.syncroh"
        minSdk = 30
        targetSdk = 37
        versionName = workspaceVersion.get()
        // 1.2.3 becomes 10203.
        versionCode = versionName!!.substringBefore('-').split(".")
            .fold(0) { code, part -> code * 100 + part.toInt() }
        ndk.abiFilters += wantedAbis.get()
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        testInstrumentationRunnerArguments += "clearPackageData" to "false"
    }
    // Without a key the release APK stays unsigned.
    val keystore = providers.environmentVariable("ANDROID_KEYSTORE").orNull
    val releaseKey = keystore?.let {
        signingConfigs.create("release") {
            storeFile = file(it)
            storePassword = providers.environmentVariable("ANDROID_KEYSTORE_PASSWORD").get()
            keyAlias = "syncroh"
            keyPassword = storePassword
        }
    }
    buildTypes {
        release {
            signingConfig = releaseKey
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    // Compressed, which makes the download less than half as large; the phone unpacks them once.
    packaging.jniLibs.useLegacyPackaging = true
    buildFeatures {
        compose = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
    lint {
        warningsAsErrors = true
        // Versions are pinned and updated on purpose; `abis` can leave out the one of Chromebooks.
        disable += listOf("ChromeOsAbiSupport", "GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }
}

val library = native("nativeLibrary", "library")
val bindings = native("nativeBindings", "bindings")
val testPrograms = native("nativeTests", "tests")

androidComponents.onVariants { variant ->
    variant.sources.jniLibs!!.addGeneratedSourceDirectory(library, NativeBuild::out)
    variant.sources.kotlin!!.addGeneratedSourceDirectory(bindings, NativeBuild::out)
    variant.deviceTests.values.forEach { tests ->
        tests.sources.jniLibs!!.addGeneratedSourceDirectory(testPrograms, NativeBuild::out)
    }
}

dependencies {
    implementation(platform(libs.compose.bom))
    implementation(libs.activity.compose)
    implementation(libs.camera.camera2)
    implementation(libs.camera.lifecycle)
    implementation(libs.camera.view)
    implementation(libs.compose.material3)
    implementation(libs.coroutines.android)
    implementation(libs.jna) { artifact { type = "aar" } }
    implementation(libs.lifecycle.runtime.compose)
    implementation(libs.work.runtime)
    implementation(libs.zxing.core)

    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.compose.bom))
    androidTestImplementation(libs.compose.ui.test.junit4)
    androidTestImplementation(libs.test.junit)
    androidTestImplementation(libs.test.runner)
    debugImplementation(libs.compose.ui.test.manifest)
}
