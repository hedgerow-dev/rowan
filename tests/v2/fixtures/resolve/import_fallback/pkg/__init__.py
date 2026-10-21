# The optional modules (cloud, fast) are absent, so the except branches run.
try:
    from pkg.cloud import Client
except ImportError:
    from pkg.base import Client

try:
    from .fast import helper
except ImportError:

    def helper(cmd):
        return cmd
