"""Claude Code ARTEX: an ARTEX-style autonomous bug bounty engine driven from Claude Code.

The broker holds every engagement's state and gates. Claude Code sessions join it
with roles, claim work items under a lease, and hand each item to a fresh subagent:
a goals agent reads the program, a planner queues intents, workers test them
through a scope-checked gateway, a verifier tries to break every candidate, a
reporter writes up what survives, and a retester re-checks it later.
"""

__version__ = "0.2.0"
