# IDOR: an object fetched by the caller's id with no owner check

Status: built 2026-11-02 (rowan2.authz, rule `py-object-without-owner-check`), on by
default (`--no-authz` turns it off), Python FastAPI, Flask and Django.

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
   included) count as its decorators, or a Django function view named by `path()`,
   `re_path()` or `url()` in a module that imports django (method ANY).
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
   class declaring Column, mapped_column, Mapped or Django model fields, or a SQLModel
   class with `table=True` (its annotated names are columns, `Field(foreign_key=...)`
   a foreign key, its table its name in lower case), one of them
   named as a reference to an owner (owner, user_id, account_id, author, created_by,
   tenant_id, org_id, workspace_id, team_id, member_id; not `username`), or with a
   foreign key to an owned model (a task of a project). A relationship() to child
   rows does not make a model owned, so the users table itself is not. A model class passed to a generic helper (`_by_id(Note, note_id)`) counts
   inside it, and the lookup is reported at that call.
   On raw SQL (sqlite3, psycopg, pymysql) a record lookup is an `execute` of a
   literal `SELECT ... FROM t`, or the fetch on it, where table `t` is **owned**: its
   CREATE TABLE, or an INSERT or UPDATE into it, written as a string literal, names an
   owner column by the same names. A SELECT fixed to public rows (`AND state =
   'released'`, `AND is_public = 1`) is no lookup, as a model without an owner is not.
   SQL held in a variable is not read.
   A call is followed by name only where it can run: a bare-name call into the
   function of that name in the caller's file, else the one it imports; a method call
   into the receiver's class, as the caller annotates it (`vault: Vault`, or an
   `Annotated` alias of it) or builds it (`Shelf(conn).get(i)`), and for a
   `typing.Protocol` into each class defining all its methods; with neither, only
   when one class alone defines a method by that name.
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
   (`if current_user().id != id: abort(403)`) scopes every lookup keyed by it. So does
   a flag set from a record-and-caller comparison and tested later (`allowed =
   note.owner_id == user.id`, also one a helper returns as `note, allowed`), and a
   lookup that raises when nothing matches and takes both the record and the caller
   (`get_object_or_404(Member, project=project, user=request.user)`).

   A check counts only if it runs on every path: not under an `if` about something
   else (`if mode == "strict":`), not in a loop, and with no `and` part about
   something else (`enforce and note.owner_id != user.id`). The record's own variable
   is never the caller, so `if note is None: return` checks nothing.

   A role gate here means roles only (admin, superuser, staff, permission...): a
   handler that compares ownership is judged by the checks above, not skipped.

   Flask's caller is `current_user` (also called, as Flask-HTTPAuth's
   `auth.current_user()`), `request.user`, or an attribute of `flask.g` named for a
   user (`g.user`, `g.user_id`), behind any login decorator. A Django view's caller is
   its `request`: what a helper returns from it (`check = _get_check_for_user(request,
   code)`, also unpacked from a tuple) is the caller's.

   Django's single-object generic views (DetailView, UpdateView, DeleteView) and DRF's
   (ModelViewSet, Retrieve...APIView) look the pk up themselves: such a view is reported
   at its `model` or `queryset` when that names an owned model, it requires a login
   (LoginRequiredMixin, a login class decorator, IsAuthenticated in permission_classes
   or REST_FRAMEWORK's DEFAULT_PERMISSION_CLASSES), it has no other permission class
   or permission mixin, and no get_queryset or get_object along its bases reads
   `request.user`.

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

* Repository classes whose base methods read `self.model` (needs the receiver's type).
* Django `include()` prefixes are not added to paths, and class views are not tied to
  their URL.
* Mass assignment (CWE-915), a separate rule.
* Tenancy set outside the code (row-level security, a session-scoped tenant filter).
* Custom stores that are neither an ORM nor raw SQL (in-memory repositories): no
  model, so no lookup. Raw SQL tables owned only through a foreign key are not owned.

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

Also covered: the check only in a non-default branch (reported), check flags,
SQLModel tables, resources, imported blueprints, Django function and class views,
DRF viewsets, and membership lookups.
