package j2c.classrebuilder

import org.junit.jupiter.api.Assertions.*
import picocli.CommandLine
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

class ResultValidationTest {
    @TempDir lateinit var dir: Path
    private val output get() = dir.resolve("out.jar")
    private val input get() = dir.resolve("in.jar")
    private val result = """{"owner":"Sample","name":"work","desc":"()V",
        "source":"static","instructions":[{"op":"RETURN"}]}"""

    private fun compile(extra: String = "") {
        val src = Files.writeString(dir.resolve("Sample.java"), "class Sample { native void work(); $extra }")
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, src.toString()))
        JarOutputStream(Files.newOutputStream(input)).use {
            it.putNextEntry(JarEntry("Sample.class"))
            Files.copy(dir.resolve("Sample.class"), it)
            it.closeEntry()
        }
    }

    private fun execute(data: String, target: Path = output): Int {
        val command = ClassRebuilderCmd()
        command.input = input
        command.output = target
        command.recoveredDir = Files.writeString(dir.resolve("method.json"), data)
        return command.call()
    }

    @Test fun rejectsMissingEmptyDuplicateOrCorruptResults() {
        compile()
        for (data in listOf("[]", "[$result,$result]", "$result {}", "{", result.replace("work", "wrong"),
                result.replace("""{"op":"RETURN"}""", ""))) {
            assertNotEquals(0, execute(data))
            assertFalse(Files.exists(output))
        }
    }

    @Test fun missingMethodPreservesOldFileAfterWritingStarts() {
        compile("native void missing();")
        Files.writeString(output, "prior")
        assertNotEquals(0, execute(result))
        assertEquals("prior", Files.readString(output))
        assertFalse(Files.list(dir).use { files -> files.anyMatch { it.fileName.toString().startsWith(".result-") } })
    }

    @Test fun invalidStackFailsByDefault() {
        compile()
        assertNotEquals(0, execute(result.replace("RETURN", "IRETURN")))
        assertFalse(Files.exists(output))
    }

    @Test fun explicitOptInAppliesOnlyToVerificationFailures() {
        compile()
        fun invoke(data: String): Int {
            val path = Files.writeString(dir.resolve("method.json"), data)
            return CommandLine(ClassRebuilderCmd()).execute(
                "--input", input.toString(), "--recovered", path.toString(),
                "--output", output.toString(), "--allow-unverified-classes=true"
            )
        }
        assertNotEquals(0, invoke("[]"))
        assertFalse(Files.exists(output))
        assertEquals(0, invoke(result.replace("RETURN", "IRETURN")))
        assertTrue(Files.isRegularFile(output))
    }

    @Test fun protectsInputAndPublishesGoodArchive() {
        compile()
        val before = Files.readAllBytes(input)
        assertNotEquals(0, execute(result, input))
        assertArrayEquals(before, Files.readAllBytes(input))
        Files.writeString(output, "prior")
        assertEquals(0, execute(result))
        JarFile(output.toFile()).use { assertNotNull(it.getEntry("Sample.class")) }
    }
}
