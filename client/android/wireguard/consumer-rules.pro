# AVPN (Android userspace RU split, §28-A): libwg-go's jni.c calls DirectSplitProtector.protect(int) by name ("(I)Z");
# keep it through any minification of the app.
-keep interface org.amnezia.awg.DirectSplitProtector { boolean protect(int); }
-keepclassmembers class * implements org.amnezia.awg.DirectSplitProtector { boolean protect(int); }
