import docx
import pypdf
from fastapi import FastAPI

app = FastAPI()


@app.get("/pdf")
def read_pdf(path: str):
    return str(len(pypdf.PdfReader(path).pages))  # expect: http_input


@app.get("/doc")
def read_doc(path: str):
    return str(len(docx.Document(path).paragraphs))  # expect: http_input
