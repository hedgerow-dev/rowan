from app_models import FooSerializer, Material, UploadChunk, db_session
from flask import Flask, request

app = Flask(__name__)


@app.post("/unlink")
def unlink_serializer() -> str:
    FooSerializer(request.json).unlink()
    return "ok"


@app.get("/material")
def open_material() -> str:
    url = request.args.get("url", "")
    row = Material.query.filter_by(url=url).first()
    return open(row.relative_path).read()


@app.get("/django-obj")
def open_django_obj() -> str:
    name = request.args.get("name", "")
    row = Material.objects.get(name=name)
    return open(row.relative_path).read()


@app.get("/sa-session")
def open_sa_session() -> str:
    key = request.args.get("key", "")
    row = db_session.query(Material).filter(Material.query == key).one()
    return open(row.relative_path).read()


@app.get("/tortoise")
def open_tortoise() -> str:
    uid = request.args.get("uid", "")
    row = UploadChunk.filter(upload_id=uid).first()
    return open(row.relative_path).read()
