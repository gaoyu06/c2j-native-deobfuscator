package j2c.tracetobc

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class TraceValidationTest {
    @TempDir lateinit var dir: Path
    private val output get() = dir.resolve("out")
    private val enter = """{"ev":"enter","thr":1,"owner":"Sample","name":"work","desc":"()V"}"""
    private val exit = enter.replace("enter", "exit")
    private val valid = "$enter\n$exit"

    private fun execute(data: String, config: String = """{"classes":[]}"""): Int {
        val command = TraceToBytecodeCmd()
        command.trace = Files.writeString(dir.resolve("trace.jsonl"), data)
        command.manifest = Files.writeString(dir.resolve("manifest.json"), config)
        command.output = output
        return command.call()
    }

    @Test fun rejectsCorruptionEvenAfterValidRecords() {
        for (suffix in listOf("{", "{}", "null", "$enter {}", """{"ev":"a","ev":"b"}""",
                """{"ev":"truncate"}""", """{"ev":"jni","thr":1}""", enter, exit,
                enter.replace("\"thr\":1", "\"thr\":null"), "$enter\n${exit.replace("work", "wrong")}")) {
            assertNotEquals(0, execute("$valid\n$suffix"), suffix)
            assertFalse(Files.exists(output))
        }
    }

    @Test fun noResultsOrMissingRequiredMethod() {
        assertNotEquals(0, execute("\n"))
        val config = """{"classes":[{"name":"Sample","methods":[
            {"name":"other","desc":"()V","access":0,"isObfuscatedNative":true}]}]}"""
        assertNotEquals(0, execute(valid, config))
        assertFalse(Files.exists(output))
    }

    @Test fun writesCompleteSetAndRejectsStaleOutput() {
        Files.createDirectory(output)
        assertEquals(0, execute("\n$valid\n"))
        val result = Files.list(output).use { it.toList().single() }
        val original = Files.readString(result)
        assertTrue(original.contains("work"))
        assertNotEquals(0, execute(valid.replace("work", "next")))
        assertEquals(original, Files.readString(result))
        assertEquals(1L, Files.list(output).use { it.count() })
    }

    @Test fun filenameCollisionLeavesNoPartialDirectory() {
        val first = valid.replace("Sample", "Example/Class")
        val second = valid.replace("Sample", "Example_Class")
        assertNotEquals(0, execute("$first\n$second"))
        assertFalse(Files.exists(output))
        assertFalse(Files.list(dir).use { files -> files.anyMatch { it.fileName.toString().startsWith(".results-") } })
    }
}
