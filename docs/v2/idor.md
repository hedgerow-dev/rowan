# IDOR: an object fetched by the caller's id with no owner check

Status: built 2026-11-02 (rowan2.authz, rule `py-object-without-owner-check`), opt-in
under `--authz`, Python FastAPI and Flask first.

## The bug

A logged-in user asks for `/notes/42`. The route loads note 42 and returns it (or
changes or deletes it), but never checks that note 42 belongs to that user. Any user can
read or change anyone's notes by changing the number. CWE-639 (authorization bypass
through a user-controlled key).

v1 found these with regex: a route with an id parameter, a database call, and no
ownership-looking text in the function. That is cheap but noisy, so v2 uses dataflow.

## When a route is reported

All of these hold:

1. **It is a route** of a FastAPI or Flask app (the same route discovery as the admin
   check, `py_routes`): a route decorator on a router made in the file or imported
   from another module, or an HTTP-method method of a Flask-RESTful or RESTX resource
   registered with `@ns.route(path)` or `add_resource(Cls, path)` (or a wrapper named
   `add_..._resource`), whose `decorators` and `method_decorators` lists (its bases'
   included) count as its decorators.
2. **It knows the caller.** Its dependency chain holds a login dependency (the admin
   check's chain and LOGIN names: `Depends(get_current_user)`, an `Annotated` alias such
   as `CurrentUser`, `@login_required`), and the parameter or name that dependency gives
   the handler is the **principal**. Flask's `current_user`, `g.user` and
   `request.user` are principals too. A route with no login is not reported: a public
   object read is often intended, and an unauthenticated one is a different bug.
3. **A request value picks the object.** A path parameter, or a query parameter whose
   name is `id` or ends `_id`, `_uuid` or `_key`, reaches the key of a **record
   lookup**: in the handler, or in a repo function it passes the value to (followed by
   name, as the admin check follows dependencies, a few calls deep). A record lookup is an ORM read from stores.yaml (`session.get(Model,
   id)`, `Model.query.get(id)`, `Model.objects.get(pk=id)`, `select(Model).where(...)`,
   `.filter(...)`, `.filter_by(...)`) whose chain names an **owned** repo model: a
   class declaring Column, mapped_column, Mapped or Django model fields, one of them
   named as a reference to an owner (owner, user_id, account_id, author, created_by,
   tenant_id, org_id, workspace_id, team_id, member_id; not `username`), or with a
   foreign key to an owned model (a task of a project). A relationship() to child
   rows does not make a model owned, so the users table itself is not. A model class passed to a generic helper (`_by_id(Note, note_id)`) counts
   inside it, and the lookup is reported at that call.
4. **The principal never scopes it.** No principal-derived value (the principal itself
   or one of its attributes such as `user.id`, `user.org_id`) reaches:
   * an argument of that lookup, or of a filter on the same query (`filter_by(id=x,
     owner_id=user.id)`, `get_object_or_404(Note, pk=x, user=request.user)`), or
   * a comparison with the fetched record, or one of its fields, that guards the
     response: an `if` with a branch that raises, returns or aborts (`if note.owner_id
     != user.id: raise HTTPException(403)`, or an else that denies), an `assert`, or a
     check call given both (`ensure_owner(note, user)`: a name with check, ensure,
     verify, require, can or a privilege word).

   A check of the request id itself against the caller that ends the request
   (`if current_user().id != id: abort(403)`) scopes every lookup keyed by it.

   Flask's caller is `current_user` (also called, as Flask-HTTPAuth's
   `auth.current_user()`), `request.user`, or an attribute of `flask.g` named for a
   user (`g.user`, `g.user_id`), behind any login decorator.

   A role gate as defined for the admin check (`is_admin`, `has_permission(...)`) on the
   path also suppresses the route: an admin-only route may read anything.

## What is not reported

* Lookups by a value that is not from the request (`user.id` itself, a constant).
* Records with no owner (a published article): not another user's.
* A record the principal reaches through a relation: `user.notes`, or a query on a
  table whose filter already holds the principal.
* Routes whose object is scoped by a dependency that loads it with the principal
  (`note: Note = Depends(get_owned_note)` where get_owned_note filters by the user):
  the scoping check runs in the dependency, which is followed the same way.
* Test files, as everywhere.

## Evidence and severity

Everything is syntax and the missing check is an absence, so the tier is pattern-only.
The rule's base is high; the assumption below lowers it to medium. Assumptions:

* `owner-check-not-found`: no principal value reached the lookup or a guard. A check
  done somewhere the walks do not follow (a database row policy, a middleware that
  loads the object, a service the resolver cannot reach) is not seen.
* `name-match-...`: as elsewhere, when a call on the path was followed by name.

## Known limits (later)

* Django and DRF (permission classes, `get_queryset` scoping).
* A check that only runs in some branches (`if export_format == "pdf": check(...)`):
  reported as checked for now.
* Mass assignment (CWE-915), a separate rule.
* Tenancy set outside the code (row-level security, a session-scoped tenant filter).
* Custom stores that are not an ORM (in-memory repositories, raw SQL): no model, so
  no lookup.
* A check result returned as a flag for the caller to branch on (`return note,
  allowed`).

## Fixtures (tests/v2/test_authz.py, `# expect` on reported lines)

Vulnerable:
* FastAPI: `get_note(note_id, user=Depends(get_current_user))` returns
  `db.get(Note, note_id)`.
* FastAPI: the same through a repo function `notes_repo.fetch(db, note_id)`.
* FastAPI: delete by id with no check.
* Flask: `@login_required` view, `Note.query.get_or_404(note_id)`.
* A check on the wrong thing: `if user.is_active:` only.

Safe:
* Filtered by owner: `db.query(Note).filter_by(id=note_id, owner_id=user.id).first()`.
* Compared after the fetch, raising 403 on mismatch.
* Compared in a repo function the route calls.
* Loaded through a dependency that filters by the user.
* A role gate on the route.
* No login at all (public route).
* Lookup by `user.id` only (`/me`).

Pending (written, not yet required):
* The check only in a non-default branch.
