import subprocess


def run_impl(cmd):
    subprocess.run(cmd, shell=True)


alias_fn = run_impl
