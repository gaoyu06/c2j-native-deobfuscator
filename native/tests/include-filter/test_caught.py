"""Run with a JDK and a locally built library: test_caught.py --agent PATH."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


SOURCE = """
import java.net.URI;
import java.nio.file.*;

public class MissingFileProbe {
    static void checked() throws NoSuchFileException {
        throw new NoSuchFileException("expected");
    }
    public static void main(String[] args) throws Exception {
        Path path = Path.of(URI.create("jrt:/java.base/absent-c2j-19.class"));
        for (int i = 0; i < 100; i++) {
            if (Files.exists(path)) throw new AssertionError("unexpected file");
        }
        try { checked(); } catch (NoSuchFileException expected) {}
        try { throw new IllegalStateException("control"); }
        catch (IllegalStateException expected) {}
        throw new NoSuchFileException("uncaught-control");
    }
}
"""
MISSING = 'java/nio/file/NoSuchFileException'
OTHER = 'java/lang/IllegalStateException'
PROBE = 'MissingFileProbe'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--agent', required=True, type=Path)
    args = parser.parse_args()
    java = os.environ.get('JAVA', 'java')
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / (PROBE + '.java')
        source.write_text(SOURCE)
        subprocess.run([java, '-m', 'jdk.compiler/com.sun.tools.javac.Main', str(source)],
                       check=True)
        cases = [
            ('', False),
            ('ignore-caught=', False),
            ('ignore-caught=java.nio.file.NoSuchFileException', True),
            ('ignore-caught=java/nio/file/NoSuchFileException', True),
            ('ignore-caught=Unused;java.nio.file.NoSuch*', True),
            ('ignore-caught=*', True),
            ('include=MissingFileProbe,ignore-caught=Unused,ignore-caught=' + MISSING, True),
        ]
        for i, (opts, filtered) in enumerate(cases):
            trace = root / f'{i}.jsonl'
            command = [java, f'-agentpath:{args.agent.resolve()}=trace={trace},{opts}',
                       '-cp', str(root), PROBE]
            result = subprocess.run(command, capture_output=True, text=True, timeout=45)
            assert result.returncode == 1 and 'NoSuchFileException: uncaught-control' in result.stderr, result.stderr
            events = [json.loads(line) for line in trace.read_text().splitlines()]
            loaded = next(e for e in events if e['ev'] == 'agent-loaded')
            assert loaded['ignoreCaughtActive'] == filtered, loaded
            missing = [e for e in events if e.get('excType') == MISSING]
            unhandled = [e for e in missing if e['ev'] == 'exc' and 'catchOwner' not in e]
            assert len(unhandled) == 1 and unhandled[0]['owner'] == PROBE, unhandled
            control = [e['ev'] for e in events if e.get('excType') == OTHER and e['owner'] == PROBE]
            expected_control = [] if opts == 'ignore-caught=*' else ['exc', 'excCatch']
            assert control == expected_control, control
            throws = sum(e['ev'] == 'exc' and 'catchOwner' in e for e in missing)
            catches = sum(e['ev'] == 'excCatch' for e in missing)
            print(opts or 'default', 'caught throws / catches', throws, catches,
                  'uncaught', len(unhandled), 'trace bytes', trace.stat().st_size, flush=True)
            if filtered:
                assert (throws, catches) == (0, 0)
            else:
                assert throws == catches and throws >= 101
                assert any(e.get('catchOwner') == PROBE for e in missing)


if __name__ == '__main__':
    main()
