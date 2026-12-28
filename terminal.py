# Runs a command in a terminal of its own, as a person would, and passes on its exit code.
import os, pty, sys
sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))
