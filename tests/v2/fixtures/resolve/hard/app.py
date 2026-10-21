import pkg.impl as m
from pkg import execute, impl
from pkg.impl import alias_fn
from runner import Runner, make, make_untyped, maybe, run_it, run_plain
from svc import Svc


def h_deco(q):
    run_it(q)
    run_plain(q)


def h_reexport(q):
    execute(q)
    m.run_impl(q)
    impl.run_impl(q)
    alias_fn(q)


def h_factory(q):
    make().run(q)
    r = make()
    r.run(q)
    u = make_untyped()
    u.run(q)
    o = maybe()
    if o is not None:
        o.run(q)


def h_inherit(q):
    Runner().base_m(q)
    Runner().over(q)
    Runner.st(q)
    Runner.build().run(q)


def h_param(r: Runner, rs: list[Runner], q):
    r.run(q)
    for x in rs:
        x.run(q)


def h_with(q):
    with Runner() as r:
        r.run(q)


def h_callback(q):
    fn = run_it
    fn(q)


def h_svc(q):
    s = Svc()
    s.go(q)
    s.go_late(q)
    s.go_classattr(q)
    s.go_chain(q)
    s.go_self(q)
