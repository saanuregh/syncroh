# JNA and the generated bindings find each other by name.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class io.github.saanuregh.syncroh.engine.** { *; }
-dontwarn java.awt.**
