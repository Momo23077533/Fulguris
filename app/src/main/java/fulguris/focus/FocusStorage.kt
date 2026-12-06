package fulguris.focus

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.core.content.ContextCompat
import timber.log.Timber
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Encrypts Focus rules/locks with AES-256-GCM bound to device ANDROID_ID
 * and mirrors them across 3 hidden external directories + 1 internal cache file
 * with automatic self-healing so Clear Data or deleting a single copy cannot wipe locks.
 */
object FocusStorage {

    private const val SALT = "FG_SHIELD_V1::net.momo.safebrowser"
    private const val IV_LEN = 12
    private const val TAG_BITS = 128

    private val secureRandom = SecureRandom()

    fun hasAllFilesPermission(context: Context): Boolean {
        return when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R -> Environment.isExternalStorageManager()
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.M -> {
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE
                ) == PackageManager.PERMISSION_GRANTED
            }
            else -> true
        }
    }

    @Suppress("DEPRECATION")
    private fun storageTargets(context: Context): List<File> {
        val extRoot = Environment.getExternalStorageDirectory()
        val docs = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS)
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        return listOf(
            File(File(extRoot, ".fg_core"), ".state.dat"),
            File(File(docs, ".sys_meta"), ".cfg.bin"),
            File(File(downloads, ".cache_idx"), ".store.dat"),
            File(context.applicationContext.filesDir, ".fg_local.dat")
        )
    }

    fun countHealthyExternalCopies(context: Context): Int {
        if (!hasAllFilesPermission(context)) return 0
        val targets = storageTargets(context).dropLast(1)
        var ok = 0
        for (file in targets) {
            if (readDecrypted(context, file) != null) ok++
        }
        return ok
    }

    fun loadAndHeal(context: Context): FocusConfig {
        val hasPerm = hasAllFilesPermission(context)
        if (!hasPerm) {
            // Do not create or persist a blank config before external storage access is granted,
            // so a fresh internal cache file can never shadow surviving hidden external backups.
            val internalOnly = readDecrypted(context, storageTargets(context).last())
            return internalOnly ?: FocusConfig(revision = 0L, updatedAtMs = 0L)
        }

        val targets = storageTargets(context)
        val externalTargets = targets.dropLast(1)
        val loaded = ArrayList<Pair<File, FocusConfig>>()

        for (file in targets) {
            val cfg = readDecrypted(context, file)
            if (cfg != null) {
                loaded.add(file to cfg)
            }
        }

        if (loaded.isEmpty()) {
            val fresh = FocusConfig(
                revision = 1L,
                updatedAtMs = System.currentTimeMillis()
            )
            saveAll(context, fresh)
            return fresh
        }

        val externalPaths = externalTargets.map { it.absolutePath }.toSet()
        val best = loaded.maxWithOrNull(
            compareBy<Pair<File, FocusConfig>> { it.second.revision }
                .thenBy { if (it.first.absolutePath in externalPaths) 1 else 0 }
                .thenBy { it.second.updatedAtMs }
        )!!.second

        // Auto-heal any missing, corrupted, or stale locations
        val healthyPaths = loaded
            .filter { it.second.revision == best.revision && it.second.updatedAtMs == best.updatedAtMs }
            .map { it.first.absolutePath }
            .toSet()

        if (healthyPaths.size < targets.size) {
            val payload = encrypt(context, best.toJsonString())
            if (payload != null) {
                for (target in targets) {
                    if (target.absolutePath !in healthyPaths) {
                        writeBytesSafe(target, payload)
                    }
                }
            }
        }

        return best
    }

    fun saveAll(context: Context, config: FocusConfig) {
        if (!hasAllFilesPermission(context)) return
        val payload = encrypt(context, config.toJsonString()) ?: return
        for (target in storageTargets(context)) {
            writeBytesSafe(target, payload)
        }
    }

    private fun readDecrypted(context: Context, file: File): FocusConfig? {
        return try {
            if (!file.exists() || !file.isFile || file.length() <= IV_LEN + 16) return null
            val bytes = file.readBytes()
            val plain = decrypt(context, bytes) ?: return null
            FocusConfig.fromJsonString(plain)
        } catch (e: Exception) {
            Timber.d("FocusStorage unreadable ${file.name}: ${e.message}")
            null
        }
    }

    private fun writeBytesSafe(file: File, payload: ByteArray) {
        try {
            val parent = file.parentFile ?: return
            if (!parent.exists()) {
                parent.mkdirs()
            }
            if (!parent.exists()) return
            val nomedia = File(parent, ".nomedia")
            if (!nomedia.exists()) {
                try {
                    nomedia.createNewFile()
                } catch (_: Exception) {
                }
            }
            file.writeBytes(payload)
        } catch (e: Exception) {
            Timber.d("FocusStorage write skipped for ${file.absolutePath}: ${e.message}")
        }
    }

    @SuppressLint("HardwareIds")
    private fun deriveKey(context: Context): SecretKeySpec {
        val androidId = try {
            Settings.Secure.getString(
                context.applicationContext.contentResolver,
                Settings.Secure.ANDROID_ID
            ) ?: "fallback"
        } catch (_: Exception) {
            "fallback"
        }
        val material = "$SALT::$androidId"
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(material.toByteArray(StandardCharsets.UTF_8))
        return SecretKeySpec(digest, "AES")
    }

    private fun encrypt(context: Context, plaintext: String): ByteArray? {
        return try {
            val iv = ByteArray(IV_LEN)
            secureRandom.nextBytes(iv)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, deriveKey(context), GCMParameterSpec(TAG_BITS, iv))
            val encrypted = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
            ByteArray(IV_LEN + encrypted.size).apply {
                System.arraycopy(iv, 0, this, 0, IV_LEN)
                System.arraycopy(encrypted, 0, this, IV_LEN, encrypted.size)
            }
        } catch (e: Exception) {
            Timber.e(e, "FocusStorage encryption error")
            null
        }
    }

    private fun decrypt(context: Context, input: ByteArray): String? {
        return try {
            if (input.size <= IV_LEN + 16) return null
            val iv = input.copyOfRange(0, IV_LEN)
            val ciphertext = input.copyOfRange(IV_LEN, input.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, deriveKey(context), GCMParameterSpec(TAG_BITS, iv))
            val plain = cipher.doFinal(ciphertext)
            String(plain, StandardCharsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }
}
