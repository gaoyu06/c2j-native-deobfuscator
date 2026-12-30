package j2c.common

import com.fasterxml.jackson.core.JsonParser
import com.fasterxml.jackson.databind.DeserializationFeature
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING

/** Local to the two result-producing commands. Other readers keep their existing defaults. */
object ResultFiles {
    val reader = JsonIO.mapper.reader()
        .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
        .with(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)

    fun run(command: String, work: () -> Unit): Int = try {
        work()
        0
    } catch (failure: Exception) {
        System.err.println("$command failed: ${failure.message ?: failure.javaClass.simpleName}")
        1
    }

    /** Keep the destination intact until the producer has closed and validated the file. */
    fun <T> file(destination: Path, produce: (Path) -> T): T {
        val target = destination.toAbsolutePath()
        val temporary = Files.createTempFile(target.parent, ".result-", ".tmp")
        try {
            val result = produce(temporary)
            Files.move(temporary, target, ATOMIC_MOVE, REPLACE_EXISTING)
            return result
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    /** Only publish a complete, flat set. Never combine results from different runs. */
    fun directory(destination: Path, produce: (Path) -> Unit) {
        val target = destination.toAbsolutePath().normalize()
        if (Files.exists(target, NOFOLLOW_LINKS)) {
            require(Files.isDirectory(target, NOFOLLOW_LINKS) &&
                Files.newDirectoryStream(target).use { !it.iterator().hasNext() }) {
                "Choose a new or empty output directory: $target"
            }
        }
        val parent = target.parent ?: throw IOException("Cannot replace a filesystem root")
        Files.createDirectories(parent)
        val temporary = Files.createTempDirectory(parent, ".results-")
        try {
            produce(temporary)
            // An existing empty directory is supported for callers that create it first.
            Files.move(temporary, target, REPLACE_EXISTING)
        } finally {
            if (Files.exists(temporary)) {
                Files.newDirectoryStream(temporary).use { children ->
                    children.forEach { Files.deleteIfExists(it) }
                }
                Files.deleteIfExists(temporary)
            }
        }
    }
}
