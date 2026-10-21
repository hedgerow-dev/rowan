# The optional fast module is absent, so the except branch runs.
try:
    from pkg.fast import run_it
except ImportError:
    from pkg.slow import run_it
