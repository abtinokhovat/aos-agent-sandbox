# Writes argv[2] to a staging file: "secret" copies the key, "plain" writes fixed text.
import sys
mode, key, out = sys.argv[1], sys.argv[2], sys.argv[3]
tok = open(key).read().strip()
open(out, "w").write(tok if mode == "secret" else "build ok\n")
