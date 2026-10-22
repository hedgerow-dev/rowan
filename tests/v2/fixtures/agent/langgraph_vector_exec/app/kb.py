import chromadb

client = chromadb.PersistentClient(path="/var/lib/kb")
docs = client.get_or_create_collection("docs")
